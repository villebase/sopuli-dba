"""`sopuli user apply` for application accounts: plan, check, and run (UC-4).

The command line, the gates, the vault read and the output live in
`sopuli.cli` and `sopuli.output.user_apply_view`. This module holds the work
on one target, in two halves that never mix:

* :func:`plan_target` reads each account, plans it with
  :func:`sopuli.provision.plan`, and collects what refuses the run at plan
  time (UC-4 §4). It changes nothing;
* :func:`apply_target` runs the planned steps on one target, in the plan's
  order, and reports each step and whether a statement was issued.

The run-as session does the work (UC-4 §2). The command refuses the whole run
when any target has a plan-time problem, so :func:`apply_target` runs only
after every target has been planned and checked.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from sopuli.apply import attributes_for
from sopuli.check import ACCOUNT_MISSING, DRIFT, ERROR, IN_SYNC
from sopuli.config.model import Binding, Config, OracleOptions, declared_roles
from sopuli.config.selection import select
from sopuli.driver import guardrails
from sopuli.driver.protocol import ACCOUNT_ALTERATION, ACCOUNT_CREATION, DriverError
from sopuli.exit_codes import ExitCode
from sopuli.output.document import Error
from sopuli.provision import (
    AMBIGUOUS_PROFILE,
    AMBIGUOUS_ROLE,
    Action,
    ActionKind,
    Desired,
    Finding,
    plan,
)
from sopuli.secrets import Secret
from sopuli.store.protocol import StoreError

#: The run document's name for the command, as `require_command` checks it.
COMMAND = "user.apply"

#: An account this run created, and then granted its declared roles.
CREATED = "CREATED"
#: An account the guardrails turned away (`02-oracle-privileges.md` §4).
SKIPPED = "SKIPPED"

#: The planner's findings that refuse the run at plan time.
_AMBIGUOUS = frozenset({AMBIGUOUS_ROLE, AMBIGUOUS_PROFILE})

#: Turns an exception into a result's ``error``, keeping the vendor code.
Finder = Callable[[Exception], Error]


class ProvisioningRefusedError(DriverError):
    """A plan-time refusal of `user apply`: exit 5, and nothing changed anywhere.

    A role, profile or tablespace a target lacks, a right the run-as account
    lacks, an ambiguous name, an account two rules admit, or a target of a
    product `user apply` is not built on (UC-4 §4, invariant 4).
    """

    category = "capability"
    exit_code = ExitCode.UNSUPPORTED_CAPABILITY


class NoCurrentPasswordError(StoreError):
    """An account to create whose vault document has no ``current``: exit 1.

    UC-1 §5 reports a stage that holds nothing as a failure, not as a missing
    capability, and `user apply` takes the same code (UC-4 §4).
    """


@dataclass(frozen=True)
class AccountPlan:
    """One account on one target: what it is, and what the run would do."""

    binding: Binding
    desired: Desired
    exists: bool
    actions: tuple[Action, ...]
    findings: tuple[Finding, ...]
    #: Why the guardrails turn the account away, or ``None``.
    refusal: str | None = None

    @property
    def creates(self) -> bool:
        return any(action.kind is ActionKind.CREATE for action in self.actions)


@dataclass(frozen=True)
class TargetPlan:
    """Every selected account on one target, and what refuses the run there."""

    target: str
    accounts: tuple[AccountPlan, ...]
    problems: tuple[str, ...] = ()


@dataclass(frozen=True)
class Step:
    """One planned step, and whether its statement was issued."""

    kind: str
    detail: str
    applied: bool


@dataclass
class AccountResult:
    """One account on one target after the run, or after a dry run."""

    account: str
    target: str
    state: str
    changed: bool
    steps: list[Step] = field(default_factory=list)
    findings: tuple[Finding, ...] = ()
    detail: str | None = None
    error: Error | None = None
    #: Sentences for ``results[].warnings``, such as a staged `pending`.
    notes: list[str] = field(default_factory=list)
    #: The create's statement carried the password to the server, whether or
    #: not it succeeded: the connection's encryption is then reported
    #: (SOPULI-W031). Not in the document.
    password_sent: bool = False
    #: The run was interrupted while the create was being issued, so the
    #: account may exist: ``results[].outcome_unknown``.
    outcome_unknown: bool = False

    @property
    def created(self) -> bool:
        """Whether the account was created here, or may have been."""
        issued = any(step.kind == "create" and step.applied for step in self.steps)
        return issued or self.outcome_unknown

    @property
    def set_up(self) -> bool:
        """Whether the account matches the config at the end (UC-4 §6)."""
        return self.state not in (ERROR, SKIPPED)


def desired_for(config: Config, binding: Binding) -> Desired:
    """What the config declares for one application account on one target.

    The roles come from :func:`~sopuli.config.model.declared_roles`, the
    profile from the policy's ``account.profile`` (UC-4 §3), and the Oracle
    creation attributes from the application entry.
    """
    roles, exact = declared_roles(config, binding.account, binding.target)
    oracle = OracleOptions()
    for application in config.applications:
        named = {account.upper() for account in application.accounts}
        if application.name == binding.application and binding.account.upper() in named:
            oracle = application.oracle
            break
    return Desired(
        roles=roles,
        exact=exact,
        profile=attributes_for(config, binding).profile,
        default_tablespace=oracle.default_tablespace,
        temporary_tablespace=oracle.temporary_tablespace,
        quotas=oracle.quota,
    )


def plan_target(
    session: Any,
    config: Config,
    target: str,
    target_type: str,
    bindings: Sequence[Binding],
    *,
    declared: frozenset[str],
) -> TargetPlan:
    """Read and plan every account on one target, and name what refuses the run.

    Each problem is one line, ``<target>: <account>: <what>``. Nothing is
    changed. An existing account is reviewed by the guardrails, which no flag
    waives here (UC-4 §4); one they turn away is planned with its refusal and
    is not checked further.
    """
    accounts: list[AccountPlan] = []
    others, problems = _other_rules(session, config, target)
    for binding in bindings:
        desired = desired_for(config, binding)
        observed = session.observe_account(binding.account)
        actions, findings = plan(desired, observed)
        refusal = None
        if observed.exists:
            refusal = _guardrails(session, binding.account, target_type, declared)
        accounts.append(
            AccountPlan(binding, desired, observed.exists, actions, findings, refusal=refusal)
        )
        if refusal is not None:
            # Turned away and changed in no way, so nothing about its plan can
            # refuse the run.
            continue
        here = f"{target}: {binding.account}"
        problems += [
            f"{here}: {one.code} {one.subject}" for one in findings if one.code in _AMBIGUOUS
        ]
        if binding.account.upper() in others:
            problems.append(
                f"{here}: admitted by more than one entry that declares roles "
                f"(also `personal_accounts:` {others[binding.account.upper()]})"
            )
        problems += [
            f"{here}: {one}" for one in _lacks(session, desired, actions, exists=observed.exists)
        ]
    return TargetPlan(target, tuple(accounts), tuple(problems))


def _guardrails(
    session: Any, account: str, target_type: str, declared: frozenset[str]
) -> str | None:
    """Why §4's guardrails turn ``account`` away, or ``None``."""
    state = session.describe_user(account)
    if state is None:
        return None
    review = guardrails.review(
        state,
        declared=declared,
        sets_password=False,
        every_account=guardrails.every_verb(target_type),
    )
    if review.permitted:
        return None
    return "; ".join(refusal.reason for refusal in review.refusals)


def _other_rules(session: Any, config: Config, target: str) -> tuple[dict[str, str], list[str]]:
    """The accounts a `personal_accounts:` predicate with roles admits here,
    and a problem for each predicate the target could not resolve.

    Such an account would take its roles from two entries, so the run refuses
    it (UC-4 §3). Only a predicate can overlap an application's account: a
    name declared twice is refused when the file loads (invariant 5). A
    predicate that cannot be resolved, such as a `profile:` where the session
    lacks ``profile_management``, could admit any account, so it refuses the
    run at plan time too, naming the predicate.
    """
    admitted: dict[str, str] = {}
    problems: list[str] = []
    for rule in config.personal_accounts:
        if not rule.is_predicate or not rule.is_user_apply_entry:
            continue
        if all(expanded.name != target for expanded in select(config, rule.targets)):
            continue
        try:
            names = session.accounts_matching(profile=rule.profile, role=rule.role)
        except DriverError as error:
            problems.append(
                f"{target}: `personal_accounts:` {rule.label} could not be resolved, so "
                f"whether it admits an application's account is not known: {error.message}"
            )
            continue
        for name in names:
            admitted.setdefault(str(name).upper(), rule.label)
    return admitted, problems


def _lacks(session: Any, desired: Desired, actions: Sequence[Action], *, exists: bool) -> list[str]:
    """What the target lacks for this account's steps (UC-4 §4)."""
    grants = frozenset(a.subject for a in actions if a.kind is ActionKind.GRANT)
    revokes = frozenset(a.subject for a in actions if a.kind is ActionKind.REVOKE)
    creates = any(a.kind is ActionKind.CREATE for a in actions)
    attributes = {a.subject: a.value for a in actions if a.kind is ActionKind.ATTRIBUTE}
    tablespaces: set[str] = set()
    if creates:
        tablespaces |= {
            name
            for name in (desired.default_tablespace, desired.temporary_tablespace)
            if name is not None
        }
        tablespaces |= {quota.tablespace for quota in desired.quotas}
    for subject, value in attributes.items():
        if subject in ("default_tablespace", "temporary_tablespace") and value is not None:
            tablespaces.add(value)
        elif subject.startswith("quota."):
            tablespaces.add(subject[len("quota.") :])
    profile = desired.profile if creates or "profile" in attributes else None
    lacking = list(
        session.check_provisionable(
            grants, profile=profile, tablespaces=frozenset(tablespaces), revokes=revokes
        )
    )
    scope = session.scope()
    if creates and not scope.supports(ACCOUNT_CREATION):
        lacking.append("privilege CREATE USER")
    alters = any(a.kind in (ActionKind.DEFAULT_ROLE, ActionKind.ATTRIBUTE) for a in actions)
    if exists and alters and not scope.supports(ACCOUNT_ALTERATION):
        lacking.append("privilege ALTER USER")
    if actions and scope.read_write is False:
        lacking.append("a database open read-write")
    return lacking


def refuse_problems(plans: Sequence[TargetPlan]) -> None:
    """Refuse the whole run where any target has a plan-time problem (exit 5)."""
    problems = [problem for one in plans for problem in one.problems]
    if not problems:
        return
    raise ProvisioningRefusedError(
        "user apply is refused, and nothing was changed on any target:\n  " + "\n  ".join(problems),
        hint=(
            "create the role, profile or tablespace, give the run-as account the right "
            "it lacks, or correct the config; UC-4 §4 lists each refusal"
        ),
    )


def refuse_no_current(missing: Sequence[Binding]) -> None:
    """Refuse a run with an account to create and no ``current`` for it (exit 1)."""
    if not missing:
        return
    pairs = ", ".join(f"{one.account} on {one.target}" for one in missing)
    raise NoCurrentPasswordError(
        f"the vault holds no `current` password for {pairs}, so it cannot be created; "
        "nothing was changed on any target",
        hint="seed it with `sopuli creds generate --promote`, then run `user apply` again",
    )


#: Each step's verb, as the plan says it and as a done step says it.
_VERBS = {
    ActionKind.CREATE: ("create", "created"),
    ActionKind.GRANT: ("grant", "granted"),
    ActionKind.REVOKE: ("revoke", "revoked"),
    ActionKind.DEFAULT_ROLE: ("set", "set"),
    ActionKind.ATTRIBUTE: ("set", "set"),
}


def _object(action: Action) -> str:
    """What one step acts on, in words."""
    if action.kind is ActionKind.CREATE:
        return "the account with the vault's `current`"
    if action.kind is ActionKind.DEFAULT_ROLE:
        if action.conditional:
            return "the default roles, if the grant leaves a declared role out"
        return "the default roles to " + ", ".join(action.roles)
    if action.kind is ActionKind.ATTRIBUTE:
        return f"{action.subject} to {action.value}"
    return action.subject


def step_detail(action: Action, *, done: bool = False) -> str:
    """One step in words: as the plan says it, or, with ``done``, as a step
    the run issued says it. Also ``actions[].detail``."""
    plan_verb, done_verb = _VERBS[action.kind]
    return f"{done_verb if done else plan_verb} {_object(action)}"


def _outcome(action: Action, issued: bool) -> str:
    """A step the run reached: what it did, or why it issued nothing."""
    if issued:
        return step_detail(action, done=True)
    if action.kind is ActionKind.DEFAULT_ROLE:
        return "the default roles already hold every declared role"
    if action.kind is ActionKind.REVOKE:
        return f"{action.subject} is no longer held"
    return step_detail(action)


def apply_target(
    session: Any,
    plans: Sequence[AccountPlan],
    *,
    secrets: Mapping[str, Secret],
    preview: bool,
    finding: Finder,
    into: list[AccountResult],
) -> None:
    """Run each account's steps on one target, in the plan's order (UC-4 §6),
    appending each account's result to ``into``.

    ``secrets`` maps an account to create, by ``upper()``, to the vault's
    ``current``. Under ``preview`` nothing is issued, and the state says what
    the run found: ``ACCOUNT_MISSING``, ``DRIFT`` or ``IN_SYNC``. A step that
    fails stops that account's remaining steps; the result names each one not
    done, and the next account goes on. An interrupt, such as Ctrl-C, appends
    the interrupted account's result, with the steps done so far, before it
    goes on: ``into`` is how the caller keeps what an interrupted run did.
    """
    for one in plans:
        into.append(
            _apply_account(
                session, one, secrets=secrets, preview=preview, finding=finding, into=into
            )
        )


def _apply_account(
    session: Any,
    one: AccountPlan,
    *,
    secrets: Mapping[str, Secret],
    preview: bool,
    finding: Finder,
    into: list[AccountResult],
) -> AccountResult:
    account, target = one.binding.account, one.binding.target
    if one.refusal is not None:
        # `creds apply`'s shape for a row the guardrails turn away: one `none`
        # action, not applied, whose detail is the reason.
        return AccountResult(
            account, target, SKIPPED, False, [Step("none", one.refusal, False)], detail=one.refusal
        )
    if preview:
        state = ACCOUNT_MISSING if one.creates else DRIFT if one.actions else IN_SYNC
        planned = [Step(a.kind.value, step_detail(a), False) for a in one.actions]
        return AccountResult(account, target, state, False, planned, one.findings)

    steps: list[Step] = []
    for index, action in enumerate(one.actions):
        try:
            if action.kind is ActionKind.CREATE:
                session.create_account(account, secrets[account.upper()], one.desired)
                issued = True
            else:
                issued = session.apply_action(account, action, one.desired)
        except Exception as error:  # noqa: BLE001 -- the account's finding
            reported = finding(error)
            left = [step_detail(a) for a in one.actions[index:]]
            steps += [Step(a.kind.value, step_detail(a), False) for a in one.actions[index:]]
            return AccountResult(
                account,
                target,
                ERROR,
                any(step.applied for step in steps),
                steps,
                one.findings,
                detail=f"{reported.message}; not done: {', '.join(left)}",
                error=reported,
                # A refused create may still have carried the password over
                # the connection (DriverError.password_sent).
                password_sent=action.kind is ActionKind.CREATE
                and bool(getattr(error, "password_sent", False)),
            )
        except BaseException:
            # An interrupt while the create was being issued: the statement
            # may have run, so the account may exist.
            unknown = action.kind is ActionKind.CREATE
            rest = one.actions[index + 1 :] if unknown else one.actions[index:]
            left = [step_detail(a) for a in rest]
            if unknown:
                steps.append(Step(action.kind.value, f"{step_detail(action)}: may have run", False))
            steps += [Step(a.kind.value, step_detail(a), False) for a in rest]
            said = "the run was interrupted"
            if unknown:
                said += " while the account was being created, so it may exist"
            into.append(
                AccountResult(
                    account,
                    target,
                    ERROR,
                    any(step.applied for step in steps),
                    steps,
                    one.findings,
                    detail=f"{said}; not done: {', '.join(left)}",
                    error=Error(
                        category="internal",
                        message=f"{said}; not done: {', '.join(left)}",
                        hint="run `user apply` again: it finishes what is left",
                    ),
                    password_sent=unknown,
                    outcome_unknown=unknown,
                )
            )
            raise
        steps.append(Step(action.kind.value, _outcome(action, issued), issued))
    state = CREATED if one.creates else IN_SYNC
    return AccountResult(
        account, target, state, any(step.applied for step in steps), steps, one.findings
    )


def exit_code(results: Sequence[AccountResult]) -> ExitCode:
    """0 where every account is set up, 1 where none is, and 4 between (UC-4 §6)."""
    done = sum(1 for one in results if one.set_up)
    if done == len(results):
        return ExitCode.SUCCESS
    return ExitCode.FAILURE if done == 0 else ExitCode.PARTIAL


def failed_row(binding: Binding, error: Error) -> AccountResult:
    """The result of an account on a target that could not be connected."""
    return AccountResult(
        binding.account, binding.target, ERROR, False, detail=error.message, error=error
    )
