"""`sopuli user apply`: plan, check, and run (UC-4).

The command line, the gates, the vault read, the delivery and the output live
in `sopuli.cli` and `sopuli.output.user_apply_view`. This module holds the
work on one target, in two halves that never mix:

* :func:`plan_target` reads each account, plans it with
  :func:`sopuli.provision.plan`, and collects what refuses the run at plan
  time (UC-4 §4). It changes nothing;
* :func:`apply_target` runs the planned steps on one target, in the plan's
  order, and reports each step and whether a statement was issued.

An application account is created with the vault's `current` (UC-4 §5.1). A
personal account is created with a password drawn and delivered first (§5.2):
the caller passes the step that does that, so this module never reaches a
delivery store.

The run-as session does the work (UC-4 §2). The command refuses the whole run
when any target has a plan-time problem, so :func:`apply_target` runs only
after every target has been planned and checked.
"""

from __future__ import annotations

import contextlib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any

from sopuli.apply import attributes_for
from sopuli.check import ACCOUNT_MISSING, DRIFT, ERROR, IN_SYNC
from sopuli.config import ExpandedTarget
from sopuli.config.errors import ConfigError
from sopuli.config.model import (
    Binding,
    Config,
    MssqlOptions,
    OracleOptions,
    PasswordPolicy,
    PersonalAccountRule,
    declared_roles,
)
from sopuli.config.products import account_matcher, fold_mysql_host, mysql_account
from sopuli.config.selection import select
from sopuli.config.targets import MSSQL
from sopuli.delivery import Receipt
from sopuli.driver import guardrails
from sopuli.driver.mssql.errors import ALREADY_EXISTS, SESSION_KILLED
from sopuli.driver.mysql_family.errors import CANNOT_USER
from sopuli.driver.postgres.errors import DUPLICATE_OBJECT
from sopuli.driver.postgres.roles import ascii_lower
from sopuli.driver.protocol import ACCOUNT_ALTERATION, ACCOUNT_CREATION, DriverError
from sopuli.driver.registry import DRIVERS
from sopuli.exit_codes import ExitCode
from sopuli.lock.errors import LockError
from sopuli.output.document import Error
from sopuli.passwords import ByteLimit, require_feasible
from sopuli.personal import admits, bound_by_application, policy_named, rules_admitting, rules_for
from sopuli.provision import (
    AMBIGUOUS_PROFILE,
    AMBIGUOUS_ROLE,
    NOINHERIT,
    NOT_INHERITED,
    Action,
    ActionKind,
    Desired,
    Finding,
    Observed,
    hold_flags,
    plan,
    sets_flags,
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
_REFUSED = frozenset({AMBIGUOUS_ROLE, AMBIGUOUS_PROFILE, NOT_INHERITED, NOINHERIT})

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


class DeliveredNotCreatedError(Exception):
    """A personal account's create that failed after its password was delivered.

    The store then holds a value that logs in nowhere (UC-4 §6), and the next
    run draws and delivers a new one. ``cause`` is what the create raised, and
    ``receipt`` the delivery's, which says what it could not delete.
    """

    def __init__(self, cause: Exception, receipt: Receipt | None) -> None:
        super().__init__(str(cause))
        self.cause = cause
        self.receipt = receipt


#: What a create that failed after its delivery leaves (UC-4 §6).
LOGS_IN_NOWHERE = (
    "the new password was delivered, and it logs in nowhere: the next run draws "
    "and delivers another"
)

#: The same, where the create's statement went out and its outcome is not
#: known: the server may have created the account with the delivered value.
MAY_LOG_IN_NOWHERE = (
    "the new password was delivered, and it may log in nowhere: the statement "
    "went out and no answer came back, so the server may have created the "
    "account with it, and its hand-over is printed"
)

#: A personal create interrupted after its delivery: the hand-over is still
#: made, because the account may exist with that password.
INTERRUPTED_AFTER_DELIVERY = (
    "the new password was delivered, and its hand-over is printed: the account may hold it"
)

#: Why a missing account that only a `profile:` or `role:` entry could admit
#: is not created (UC-4 §3).
PREDICATE_CREATES_NOTHING = (
    "the account does not exist; only an entry that names it in `accounts:` creates "
    "it, and a `profile:` or `role:` entry admits existing accounts only"
)

#: Why an existing account no `user apply` entry admits is left alone.
NOT_ADMITTED = (
    "no `personal_accounts:` entry with `roles` or Oracle attributes admits this "
    "account here, so `user apply` does not change it"
)

#: The state of an existing account that nothing declares on its target:
#: `report accounts`' word for an account the file does not declare.
UNDECLARED = "UNDECLARED"

#: An account the run did not reach because it stopped first, on a lock
#: another run took: `sql run`'s word for a target not tried.
NOT_ATTEMPTED = "NOT_ATTEMPTED"


@dataclass(frozen=True)
class Delivered:
    """A personal account's first password, handed over (UC-4 §5.2).

    ``secret`` is the drawn password. It is kept only so that the record's
    write can check that the record does not hold it (invariant 2), and it
    renders as ``***``. ``receipt`` holds the retrieval credential, a
    :class:`~sopuli.secrets.Secret` too.
    """

    method: str
    receipt: Receipt | None
    secret: Secret


@dataclass(frozen=True)
class CreatedElsewhere:
    """A personal account the plan found missing, and that exists when it is
    read again under UC-2's lock: another run created it in between.

    ``observed`` is the fresh read, which the account's remaining steps are
    planned from. ``declared`` is its name as the guardrails' check 1 takes it.
    """

    observed: Observed
    declared: frozenset[str]


#: The create step's detail where another run created the account first.
CREATED_ELSEWHERE = (
    "not created: the account exists now, created after the plan, so nothing was "
    "delivered and its roles and attributes are set as for an existing account"
)

#: Reads the account again under the lock, then draws, delivers and creates
#: one personal account on its target's session, and says what it handed
#: over, or that the account now exists. Raises where either fails. Before
#: the create it appends what it delivered to the list it is given, so an
#: interrupt during the create still leaves the hand-over with the caller.
PersonalCreate = Callable[[Any, "AccountPlan", list[Delivered]], "Delivered | CreatedElsewhere"]


@dataclass(frozen=True)
class PersonalCandidate:
    """An account named by `--account`, on a target where a personal entry
    that `user apply` acts on could declare it.

    ``named`` is the entry that names the account in ``accounts:``, the only
    kind that can create it. ``None`` where only a predicate could admit it.
    """

    account: str
    target: str
    named: PersonalAccountRule | None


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
    #: A `personal_accounts:` account (UC-4 §5.2). Its create draws a
    #: password and delivers it, and nothing reads the vault.
    personal: bool = False
    #: Why nothing declares the named account on this target, or ``None``: a
    #: missing account only a predicate could admit, or an existing one no
    #: entry admits. Its row is informational (#1749).
    undeclared: str | None = None
    #: The policy a personal create draws from, and the target's byte limit.
    policy: PasswordPolicy | None = None
    limit: ByteLimit | None = None
    #: The delivery method a personal create hands its password over by.
    delivery: str | None = None
    #: The target's product, for the guardrails of a personal account that
    #: another run created after the plan.
    target_type: str | None = None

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
    #: A personal account's first password, where the create succeeded: the
    #: caller hands it over, notifies and records it after the account's
    #: steps, whatever happened to its grants (UC-4 §6).
    delivered: Delivered | None = None
    #: Why a 1Password item a delivery shared could not be deleted
    #: (SOPULI-W061). Not in the document.
    left_behind: str | None = None
    #: Why the reset record or the notification failed, set by the caller
    #: (SOPULI-W025, SOPULI-W026). Not in the document.
    record_error: Any = None
    notify_error: str | None = None
    #: An account nothing declares on this target, which the run read
    #: because `--account` named it: it never changes the exit code (#1749).
    informational: bool = False

    @property
    def created(self) -> bool:
        """Whether the account was created here, or may have been."""
        issued = any(step.kind == "create" and step.applied for step in self.steps)
        return issued or self.outcome_unknown

    @property
    def set_up(self) -> bool:
        """Whether the account matches the config at the end (UC-4 §6)."""
        return self.state not in (ERROR, SKIPPED, NOT_ATTEMPTED)


def observe(
    session: Any, account: str, target_type: str | None, databases: Sequence[str] = ()
) -> Observed:
    """``account`` as the session reads it for `user apply`. A SQL Server
    login has a part in each database its entry lists (UC-4 §7.5), so its
    session takes ``databases`` on every read; a read that asks only whether
    the login exists passes none."""
    if target_type == MSSQL:
        found: Observed = session.observe_account(account, databases)
    else:
        found = session.observe_account(account)
    return found


def desired_for(config: Config, binding: Binding) -> Desired:
    """What the config declares for one application account on one target.

    The roles come from :func:`~sopuli.config.model.declared_roles`, the
    profile from the policy's ``account.profile`` (UC-4 §3), and the Oracle
    creation attributes from the application entry.
    """
    roles, exact = declared_roles(config, binding.account, binding.target)
    oracle = OracleOptions()
    plugin = None
    mssql = MssqlOptions()
    for application in config.applications:
        named = {account.upper() for account in application.accounts}
        if application.name == binding.application and binding.account.upper() in named:
            oracle = application.oracle
            plugin = application.mariadb.plugin
            mssql = application.mssql
            break
    return Desired(
        roles=_in_databases(roles, mssql),
        exact=exact,
        profile=attributes_for(config, binding).profile,
        default_tablespace=oracle.default_tablespace,
        temporary_tablespace=oracle.temporary_tablespace,
        quotas=oracle.quota,
        plugin=plugin,
        databases=mssql.databases,
        check_policy=mssql.policy,
        check_expiration=mssql.expiration,
    )


def _in_databases(roles: frozenset[str], mssql: MssqlOptions) -> frozenset[str]:
    """The declared roles, each keyed ``<database>.<role>`` for each database
    ``mssql.databases`` lists, since a SQL Server role is a database role
    (`sopuli.provision`). Unchanged where the block lists none: the config
    refuses the block on another product, and `roles` without it on SQL
    Server."""
    if not mssql.databases:
        return roles
    return frozenset(f"{database}.{role}" for database in mssql.databases for role in roles)


def desired_for_rule(
    config: Config, rule: PersonalAccountRule, account: str, target: str
) -> Desired:
    """What one `personal_accounts:` entry declares for an account it admits.

    The roles, the Oracle attributes, the MariaDB plugin and the SQL Server
    databases and flags are the entry's. The profile is its policy's
    ``account.profile``, the entry's ``policy:`` or ``defaults.policy``
    (UC-4 §3). An existing login's flags are compared only where the entry
    names its accounts: a predicate entry gets roles only (UC-4 §7.5).
    """
    binding = Binding(account=account, target=target, policy=rule.policy)
    return Desired(
        roles=_in_databases(frozenset(role.upper() for role in rule.roles), rule.mssql),
        exact=rule.roles_exact,
        profile=attributes_for(config, binding).profile,
        default_tablespace=rule.oracle.default_tablespace,
        temporary_tablespace=rule.oracle.temporary_tablespace,
        quotas=rule.oracle.quota,
        plugin=rule.mariadb.plugin,
        databases=rule.mssql.databases,
        check_policy=rule.mssql.policy,
        check_expiration=rule.mssql.expiration,
        compare_flags=not rule.is_predicate,
    )


def personal_candidates(
    config: Config, account: str, targets: Sequence[ExpandedTarget]
) -> list[PersonalCandidate]:
    """Where ``account`` could be a personal account `user apply` acts on.

    ``config`` is the whole file, so an application that binds the account on
    a target takes it there, whatever the selection (invariant 5, #1056). On
    the others, a target counts where an entry with ``roles`` or Oracle
    attributes names the account, or where such an entry is a predicate,
    which only the target can answer. Pure: nothing is read.
    """
    found: list[PersonalCandidate] = []
    for expanded in targets:
        if bound_by_application(config, account, expanded.name) is not None:
            continue
        rules = [rule for rule in rules_for(config, expanded.name) if rule.is_user_apply_entry]
        same = account_matcher(expanded.target.type)
        named = next(
            (rule for rule in rules if not rule.is_predicate and admits(rule, account, same=same)),
            None,
        )
        if named is None and not any(rule.is_predicate for rule in rules):
            continue
        found.append(PersonalCandidate(account, expanded.name, named))
    return found


def _create_policy(
    config: Config, rule: PersonalAccountRule, account: str, target: str
) -> PasswordPolicy:
    """The policy a personal account's first password is drawn from: the
    entry's ``policy:``, then ``defaults.policy``. Refused, exit 9, where
    neither names one."""
    name = rule.policy or config.defaults.policy
    policy = policy_named(config, name) if name is not None else None
    if policy is None:
        raise ConfigError(
            f"no password policy for {account} on {target}, so its first password cannot be drawn",
            hint=(
                "name one on the `personal_accounts:` entry that declares it, or set "
                "`defaults.policy:`"
            ),
        )
    return policy


def plan_personal(
    session: Any,
    config: Config,
    candidate: PersonalCandidate,
    target_type: str,
    *,
    declared: frozenset[str] = frozenset(),
    flags_held: Callable[[PersonalCandidate], bool] | None = None,
) -> tuple[AccountPlan, list[str]]:
    """Read and plan one personal account, and name what refuses the run.
    ``declared`` is every account the config declares on the target
    (:func:`declared_on`).

    ``flags_held`` says whether UC-2's reset record holds an existing
    login's policy flags: an unseen reset turned its policy off and could not
    set the flags back, and the next reset sets them back itself. It is asked
    only where the plan sets them and the login's ``CHECK_POLICY`` reads
    off, as the reset uses the record only then, and before the plan-time
    check, so a held step needs no right; the step becomes
    ``POLICY_FLAGS_HELD`` (UC-4 §7.5).

    A missing account is created only where an entry names it (UC-4 §3); the
    policy it is drawn from must fit the target's byte limit, which is asked
    without drawing (UC-2 §4.2). An existing one is planned with the one
    entry with ``roles`` that admits it, and refused where two do. Nothing is
    changed.
    """
    account, target = candidate.account, candidate.target
    binding = Binding(account=account, target=target)
    here = f"{target}: {account}"
    nothing = Desired(frozenset(), False, None, None, None, ())
    read_in = () if candidate.named is None else candidate.named.mssql.databases
    observed = observe(session, account, target_type, read_in)
    if not observed.exists:
        rule = candidate.named
        if rule is None:
            return AccountPlan(
                binding,
                nothing,
                False,
                (),
                (),
                personal=True,
                undeclared=PREDICATE_CREATES_NOTHING,
            ), []
        desired = desired_for_rule(config, rule, account, target)
        actions, findings = plan(desired, observed)
        policy = _create_policy(config, rule, account, target)
        limit = session.byte_limit()
        require_feasible(policy, limit=limit, target=target)
        problems = [f"{here}: {one.code} {one.subject}" for one in findings if one.code in _REFUSED]
        problems += [
            f"{here}: {one}"
            for one in _lacks(
                session,
                desired,
                actions,
                exists=False,
                account=account,
                target_type=target_type,
                declared=declared,
            )
        ]
        # A `profile:` or `role:` entry that would admit the account once it
        # holds what the create gives it: the next run would refuse it as
        # admitted by two entries, so this one refuses it now.
        for other in rules_for(config, target):
            if not other.is_predicate or not other.is_user_apply_entry:
                continue
            if admits(other, account, profile=desired.profile, roles=desired.roles):
                problems.append(
                    f"{here}: once created it would be admitted by more than one entry that "
                    f"declares roles ({rule.label}; {other.label})"
                )
        method = config.delivery.method if config.delivery is not None else None
        return AccountPlan(
            binding,
            desired,
            False,
            actions,
            findings,
            personal=True,
            policy=policy,
            limit=limit,
            delivery=method,
            target_type=target_type,
        ), problems

    state = session.describe_user(account)
    admitting = (
        ()
        if state is None
        else tuple(
            rule
            for rule in rules_admitting(
                config, state.name, target, profile=state.profile, roles=state.roles
            )
            if rule.is_user_apply_entry
        )
    )
    if not admitting:
        return AccountPlan(
            binding, nothing, True, (), (), personal=True, undeclared=NOT_ADMITTED
        ), []
    assert state is not None  # an entry admitted it, so it was read
    desired = desired_for_rule(config, admitting[0], account, target)
    if target_type == MSSQL and desired.databases != read_in:
        # A predicate entry lists its own databases, which the first read
        # could not know.
        observed = observe(session, account, target_type, desired.databases)
    actions, findings = plan(desired, observed)
    refusal = _guardrails(session, account, target_type, frozenset({state.name}))
    # A reset keeps the recorded flags only while the login's policy reads
    # off: one that reads on stopped before its change, and the next reset
    # reads the login again rather than the record.
    if (
        refusal is None
        and sets_flags(actions)
        and observed.check_policy is False
        and flags_held is not None
        and flags_held(candidate)
    ):
        actions, findings = hold_flags(actions, findings)
    planned = AccountPlan(binding, desired, True, actions, findings, refusal=refusal, personal=True)
    if refusal is not None:
        return planned, []
    problems = [f"{here}: {one.code} {one.subject}" for one in findings if one.code in _REFUSED]
    if len(admitting) > 1:
        problems.append(
            f"{here}: admitted by more than one entry that declares roles ("
            + "; ".join(rule.label for rule in admitting)
            + ")"
        )
    problems += [
        f"{here}: {one}"
        for one in _lacks(
            session, desired, actions, exists=True, account=account, target_type=target_type
        )
    ]
    return planned, problems


def declared_on(config: Config, target: str) -> frozenset[str]:
    """Every account the whole config declares on ``target``: each
    application's, and each one a personal entry names in ``accounts:``. Not
    narrowed by a selector (invariant 5). Pure: nothing is read."""
    found = {binding.account for binding in config.bindings if binding.target == target}
    found |= {account for rule in rules_for(config, target) for account in rule.accounts}
    return frozenset(found)


def plan_target(
    session: Any,
    config: Config,
    target: str,
    target_type: str,
    bindings: Sequence[Binding],
    *,
    declared: frozenset[str],
    personal: Sequence[PersonalCandidate] = (),
    flags_held: Callable[[Binding], bool] | None = None,
    personal_flags_held: Callable[[PersonalCandidate], bool] | None = None,
) -> TargetPlan:
    """Read and plan every account on one target, and name what refuses the run.

    Each problem is one line, ``<target>: <account>: <what>``. Nothing is
    changed. An existing account is reviewed by the guardrails, which no flag
    waives here (UC-4 §4); one they turn away is planned with its refusal and
    is not checked further. ``personal`` are the personal accounts to plan
    after the application accounts.

    ``flags_held`` says whether the vault holds UC-1's record of an
    application login's policy flags. It is asked only where the plan sets
    them, on SQL Server, and before the plan-time check, so a held step
    needs no right. Where it does, the step becomes ``POLICY_FLAGS_HELD``: a
    password change in progress turned the policy off and sets the recorded
    flags back itself, and a later run compares them again (UC-4 §7.5).
    ``personal_flags_held`` asks the same of UC-2's reset record of a
    personal login.
    """
    accounts: list[AccountPlan] = []
    on_target = declared_on(config, target)
    # A predicate's overlap with an application account is asked only where
    # the target has one.
    others, problems = _other_rules(session, config, target) if bindings else ({}, [])
    for binding in bindings:
        desired = desired_for(config, binding)
        observed = observe(session, binding.account, target_type, desired.databases)
        actions, findings = plan(desired, observed)
        refusal = None
        if observed.exists:
            refusal = _guardrails(session, binding.account, target_type, declared)
        asks = refusal is None and sets_flags(actions)
        if asks and flags_held is not None and flags_held(binding):
            actions, findings = hold_flags(actions, findings)
        accounts.append(
            AccountPlan(binding, desired, observed.exists, actions, findings, refusal=refusal)
        )
        if refusal is not None:
            # Turned away and changed in no way, so nothing about its plan can
            # refuse the run.
            continue
        here = f"{target}: {binding.account}"
        problems += [
            f"{here}: {one.code} {one.subject}" for one in findings if one.code in _REFUSED
        ]
        if binding.account.upper() in others:
            problems.append(
                f"{here}: admitted by more than one entry that declares roles "
                f"(also `personal_accounts:` {others[binding.account.upper()]})"
            )
        problems += [
            f"{here}: {one}"
            for one in _lacks(
                session,
                desired,
                actions,
                exists=observed.exists,
                account=binding.account,
                target_type=target_type,
                declared=on_target,
            )
        ]
    for candidate in personal:
        planned, found = plan_personal(
            session,
            config,
            candidate,
            target_type,
            declared=on_target,
            flags_held=personal_flags_held,
        )
        accounts.append(planned)
        problems += found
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


#: Products whose driver names the right a create needs in its own
#: ``check_provisionable``: on PostgreSQL `CREATEROLE`, which a grant and a
#: revoke need too (UC-4 §7.2), on MySQL and MariaDB `CREATE USER` (§7.3,
#: §7.4), and on SQL Server `ALTER ANY LOGIN` (§7.5). Elsewhere it is
#: Oracle's `CREATE USER`, named here from the scope.
_DRIVER_NAMES_CREATE_RIGHT = frozenset({"postgresql", "mysql", "mariadb", MSSQL})

#: The right ``account_alteration`` stands for, where it is not Oracle's
#: `ALTER USER`: on MySQL, `SET DEFAULT ROLE` on another account needs
#: `CREATE USER` (UC-4 §7.3).
_ALTER_RIGHT = {"mysql": "CREATE USER"}

#: Products whose driver names that right itself for an account that gets a
#: grant, since every grant is followed by the default-role step.
_DRIVER_NAMES_ALTER_RIGHT = frozenset({"mysql"})

#: Products whose driver names that right itself for every step that needs
#: it: on MariaDB, `UPDATE` on the `mysql` schema, for `SET DEFAULT ROLE`
#: (UC-4 §7.4, #1786), and on SQL Server `ALTER ANY LOGIN`, for a login's
#: policy flags (§7.5).
_DRIVER_NAMES_EVERY_ALTER_RIGHT = frozenset({"mariadb", MSSQL})


def _lacks(
    session: Any,
    desired: Desired,
    actions: Sequence[Action],
    *,
    exists: bool,
    account: str | None = None,
    target_type: str | None = None,
    declared: frozenset[str] = frozenset(),
) -> list[str]:
    """What the target lacks for this account's steps (UC-4 §4). ``account``
    is the account's name. A create needs it free: on Oracle a role of the
    same name refuses it. An existing account is checked by it too: on
    PostgreSQL a role of that name with members is a group role (§7.2).
    ``target_type`` names the right a create needs in the product's words.
    ``declared`` is every account the config declares on the target: on
    MySQL a create is refused where the user exists at a host none of them
    names (§7.3)."""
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
            grants,
            profile=profile,
            tablespaces=frozenset(tablespaces),
            revokes=revokes,
            create=account if creates else None,
            account=account if exists else None,
            declared=declared,
            desired=desired,
            sets_default=any(a.kind is ActionKind.DEFAULT_ROLE for a in actions),
            attributes=frozenset(attributes),
        )
    )
    scope = session.scope()
    driver = DRIVERS.get(target_type or "")
    if desired.profile is not None and driver is not None and driver.no_profiles is not None:
        # Asked of every account, not only of one to create: a product with
        # no profiles, as PostgreSQL, has no profile step to check, and the
        # declared profile would be ignored (UC-4 §7.2). Where the product has
        # profiles, the driver's own check reads the one a step sets.
        lacking.append(
            f"profile {desired.profile}: the product has no profiles, so the policy's "
            "`account.profile` cannot be set"
        )
    if (
        creates
        and target_type not in _DRIVER_NAMES_CREATE_RIGHT
        and not scope.supports(ACCOUNT_CREATION)
    ):
        lacking.append("privilege CREATE USER")
    alters = any(a.kind in (ActionKind.DEFAULT_ROLE, ActionKind.ATTRIBUTE) for a in actions)
    # On MySQL the right is CREATE USER, which the driver names already where
    # the account gets a grant (UC-4 §7.3).
    named_by_driver = target_type in _DRIVER_NAMES_EVERY_ALTER_RIGHT or (
        target_type in _DRIVER_NAMES_ALTER_RIGHT and bool(grants)
    )
    if exists and alters and not named_by_driver and not scope.supports(ACCOUNT_ALTERATION):
        lacking.append(f"privilege {_ALTER_RIGHT.get(target_type or '', 'ALTER USER')}")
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
    ActionKind.CREATE_USER: ("create", "created"),
    ActionKind.GRANT: ("grant", "granted"),
    ActionKind.REVOKE: ("revoke", "revoked"),
    ActionKind.DEFAULT_ROLE: ("set", "set"),
    ActionKind.ATTRIBUTE: ("set", "set"),
}


def _object(action: Action, delivery: str | None = None) -> str:
    """What one step acts on, in words. ``delivery`` is a personal create's
    method."""
    if action.kind is ActionKind.CREATE:
        if delivery is not None:
            return f"the account with a new password, delivered by `{delivery}`"
        return "the account with the vault's `current`"
    if action.kind is ActionKind.CREATE_USER:
        return f"the login's user in database {action.subject}"
    if action.kind is ActionKind.DEFAULT_ROLE:
        if action.conditional:
            return "the default roles, if the grant leaves a declared role out"
        return "the default roles to " + ", ".join(action.roles)
    if action.kind is ActionKind.ATTRIBUTE:
        return f"{action.subject} to {action.value}"
    return action.subject


def step_detail(action: Action, *, done: bool = False, delivery: str | None = None) -> str:
    """One step in words: as the plan says it, or, with ``done``, as a step
    the run issued says it. ``delivery`` names a personal create's delivery
    method. Also ``actions[].detail``."""
    plan_verb, done_verb = _VERBS[action.kind]
    return f"{done_verb if done else plan_verb} {_object(action, delivery)}"


def _outcome(action: Action, issued: bool, delivery: str | None = None) -> str:
    """A step the run reached: what it did, or why it issued nothing."""
    if issued:
        return step_detail(action, done=True, delivery=delivery)
    if action.kind is ActionKind.DEFAULT_ROLE:
        return "the default roles already hold every declared role"
    if action.kind is ActionKind.REVOKE:
        return f"{action.subject} is no longer held"
    return step_detail(action, delivery=delivery)


def apply_target(
    session: Any,
    plans: Sequence[AccountPlan],
    *,
    secrets: Mapping[str, Secret],
    preview: bool,
    finding: Finder,
    into: list[AccountResult],
    create_personal: PersonalCreate | None = None,
) -> None:
    """Run each account's steps on one target, in the plan's order (UC-4 §6),
    appending each account's result to ``into``.

    ``secrets`` maps an application account to create, by ``upper()``, to
    the vault's ``current``. ``create_personal`` creates a personal account:
    it draws, delivers, then creates (§5.2). Under ``preview`` nothing is
    issued, and the state says what the run found: ``ACCOUNT_MISSING``,
    ``DRIFT`` or ``IN_SYNC``. A step that fails stops that account's
    remaining steps; the result names each one not done, and the next account
    goes on. An interrupt, such as Ctrl-C, appends the interrupted account's
    result, with the steps done so far, before it goes on: ``into`` is how
    the caller keeps what an interrupted run did.
    """
    for one in plans:
        into.append(
            _apply_account(
                session,
                one,
                secrets=secrets,
                preview=preview,
                finding=finding,
                into=into,
                create_personal=create_personal,
            )
        )


#: How a failed personal create was settled (#1749): the account exists, it
#: does not, or nobody can tell.
_EXISTS, _ABSENT, _UNKNOWN = "exists", "absent", "unknown"

#: Errors after which the session cannot answer a read: the connection or
#: the session is gone, or the call was cancelled part way. These are
#: Oracle's. PostgreSQL's driver categorizes a lost or ended session, class
#: ``08`` and ``57P``, as ``connectivity``, which :func:`_settle` reads first.
#: A cancelled statement there, ``57014``, leaves a session that can read.
#: MySQL's and MariaDB's drivers categorize a server gone or a connection
#: lost, ``2006`` and ``2013``, as ``connectivity`` too
#: (`driver/mysql_family/errors.py`). SQL Server's driver categorizes a
#: connection gone, SQLSTATE class ``08``, as ``connectivity``. A session the
#: server ended, as a ``KILL`` does, answers ``596``, which is listed here
#: (`driver/mssql/errors.py`).
_SESSION_LOST = frozenset(
    {
        "ORA-03113",
        "ORA-03114",
        "ORA-03135",
        "ORA-00028",
        "ORA-01013",
        "DPY-4011",
        "DPI-1080",
        str(SESSION_KILLED),
    }
)

#: Each product's answer to a create whose name another account or role has:
#: ORA-01920 to Oracle's `CREATE USER` (`driver/oracle/errors.py`), and
#: ``42710``, ``duplicate_object``, to PostgreSQL's `CREATE ROLE`
#: (`driver/postgres/errors.py`), and ``1396`` to MySQL's and MariaDB's
#: `CREATE USER` (`driver/mysql_family/errors.py`, measured in #1774 and
#: #1786), and ``15025`` to SQL Server's `CREATE LOGIN`
#: (`driver/mssql/errors.py`, measured in #1791).
NAME_CONFLICT = {
    "oracle": "ORA-01920",
    "postgresql": DUPLICATE_OBJECT,
    "mysql": str(CANNOT_USER),
    "mariadb": str(CANNOT_USER),
    "mssql": str(ALREADY_EXISTS),
}


def created_name(account: str, product: str) -> str:
    """The spelling the create gives ``account`` on ``product``, the name a
    store that keeps the database's name (``stored_name``) writes under:
    upper case on Oracle, as an unquoted `CREATE USER` folds it, and lower case
    on PostgreSQL (#1759), ``A`` to ``Z`` only, with the driver's own
    :func:`~sopuli.driver.postgres.roles.ascii_lower`. On MySQL the user part
    as typed (#1773) and the host in lower case, as the server stores it
    (measured on 8.4.13: ``MyHost.Example.COM`` is kept as
    ``myhost.example.com``), which is the name a later reset reads. The same on
    MariaDB, which keeps the host in lower case too (#1786, UA5). As typed on
    any other product."""
    if product == "oracle":
        return account.upper()
    if product == "postgresql":
        return ascii_lower(account)
    if product in ("mysql", "mariadb") and (split := mysql_account(account)) is not None:
        user, host = split
        return f"{user}@{fold_mysql_host(host)}"
    return account


#: A create another actor beat to it: the account exists, and not with the
#: password this run delivered.
CREATED_BY_ANOTHER = (
    "the account exists, created by another actor after the read under the lock, with "
    "a password this run did not set; the delivered value logs in nowhere, and nothing "
    "was handed over"
)

#: A create that raised, after which the account exists.
CREATED_DESPITE_ERROR = (
    "the account exists, so the create took effect and its owner holds the delivered "
    "password, which is handed over"
)


def _settle(session: Any, account: str, cause: BaseException, target_type: str | None) -> str:
    """Whether a personal create that raised after its statement went out
    took effect: read the account again where the session can still answer.

    Without an answer from a read, the outcome is not known: the session is
    gone (a connectivity error, a lost or killed session, a cancelled call),
    or the read itself fails.
    """
    if (
        getattr(cause, "category", None) == "connectivity"
        or getattr(cause, "code", None) in _SESSION_LOST
        or bool(getattr(session, "connection_lost", False))
    ):
        return _UNKNOWN
    try:
        observed = observe(session, account, target_type)
    except Exception:  # noqa: BLE001 -- an unanswered read settles nothing
        return _UNKNOWN
    return _EXISTS if observed.exists else _ABSENT


def _may_exist_hint(account: str, target: str) -> str:
    """What to do about a personal account whose create may have committed
    with a password that was delivered and handed over."""
    return (
        f"check whether {account} exists on {target}: where it does, its "
        "owner may hold the delivered password, or give it a new one with "
        f"`sopuli account reset-password --account {account} --target {target}`; "
        "where it does not, run `user apply` again"
    )


def _create(
    session: Any,
    one: AccountPlan,
    secrets: Mapping[str, Secret],
    create_personal: PersonalCreate | None,
    held: list[Delivered],
) -> Delivered | CreatedElsewhere | None:
    """The create step: the vault's ``current`` for an application account,
    and a drawn, delivered password for a personal one. ``held`` receives a
    personal account's hand-over before its create is issued."""
    if not one.personal:
        account = one.binding.account
        session.create_account(account, secrets[account.upper()], one.desired)
        return None
    if create_personal is None:
        raise RuntimeError("a personal account's create was reached with no step to run it")
    return create_personal(session, one, held)


def _apply_account(
    session: Any,
    one: AccountPlan,
    *,
    secrets: Mapping[str, Secret],
    preview: bool,
    finding: Finder,
    into: list[AccountResult],
    create_personal: PersonalCreate | None = None,
) -> AccountResult:
    account, target = one.binding.account, one.binding.target
    if one.refusal is not None:
        # `creds apply`'s shape for a row the guardrails turn away: one `none`
        # action, not applied, whose detail is the reason.
        return AccountResult(
            account, target, SKIPPED, False, [Step("none", one.refusal, False)], detail=one.refusal
        )
    if one.undeclared is not None:
        # Nothing declares the account here, so the row only says what the
        # run found (#1749).
        return AccountResult(
            account,
            target,
            UNDECLARED if one.exists else ACCOUNT_MISSING,
            False,
            detail=one.undeclared,
            informational=True,
        )
    how = one.delivery if one.personal else None
    if preview:
        state = ACCOUNT_MISSING if one.creates else DRIFT if one.actions else IN_SYNC
        planned = [Step(a.kind.value, step_detail(a, delivery=how), False) for a in one.actions]
        return AccountResult(account, target, state, False, planned, one.findings)

    steps: list[Step] = []
    delivered: Delivered | None = None
    # A personal create's hand-over, kept from before its statement is issued.
    held: list[Delivered] = []
    # The steps still to run, which a personal account that another run
    # created after the plan replaces (UC-4 §5.2).
    actions = list(one.actions)
    findings = one.findings
    created = one.creates
    index = 0
    while index < len(actions):
        action = actions[index]
        try:
            if action.kind is ActionKind.CREATE:
                made = _create(session, one, secrets, create_personal, held)
                if isinstance(made, CreatedElsewhere):
                    # Read again under the lock: another run created it after
                    # the plan. Nothing is delivered or created, and the
                    # account gets its roles and attributes, as an existing
                    # one does.
                    refusal = (
                        _guardrails(session, account, one.target_type, made.declared)
                        if one.target_type is not None
                        else None
                    )
                    steps.append(Step(action.kind.value, CREATED_ELSEWHERE, False))
                    fresh, findings = plan(one.desired, made.observed)
                    if refusal is None:
                        # The plan-time checks, asked of the steps planned now
                        # (UC-4 §4): nothing changes on an account they find
                        # something on.
                        found = [
                            f"{each.code} {each.subject}"
                            for each in findings
                            if each.code in _REFUSED
                        ]
                        found += _lacks(
                            session,
                            one.desired,
                            fresh,
                            exists=True,
                            account=account,
                            target_type=one.target_type,
                        )
                        if found:
                            refusal = "; ".join(found)
                    if refusal is not None:
                        # `creds apply`'s shape for a row turned away: a
                        # `none` action whose detail is the reason.
                        steps.append(Step("none", refusal, False))
                        return AccountResult(
                            account, target, SKIPPED, False, steps, findings, detail=refusal
                        )
                    actions[index + 1 :] = list(fresh)
                    created = False
                    index += 1
                    continue
                delivered = made
                issued = True
            else:
                issued = session.apply_action(account, action, one.desired)
        except LockError:
            # A lock this run held was taken by another run (UC-2 §3.3): the
            # caller stops the whole run, as `account reset-password` does.
            raise
        except Exception as error:  # noqa: BLE001 -- the account's finding
            undelivered = isinstance(error, DeliveredNotCreatedError)
            cause = error.cause if isinstance(error, DeliveredNotCreatedError) else error
            reported = finding(cause)
            sent = action.kind is ActionKind.CREATE and bool(getattr(cause, "password_sent", False))
            # A personal create whose statement went out is settled by reading
            # the account again (#1749): it exists, so the create took effect;
            # it does not, so the delivered value logs in nowhere; or the
            # session is gone or the read fails, so nobody can tell.
            # The product's name conflict, such as ORA-01920, says another
            # actor created the account between the read under the lock and
            # this create: it holds a password this run did not set, so
            # nothing is handed over or recorded.
            beaten = (
                undelivered
                and one.personal
                and one.target_type is not None
                and getattr(cause, "code", None) == NAME_CONFLICT.get(one.target_type)
            )
            if beaten:
                # On Oracle a role of the same name raises ORA-01920 too:
                # where no account exists, nobody beat the create, and the
                # read below settles it as one that logs in nowhere. On
                # PostgreSQL every role of the name is the account (#1759).
                # On MySQL a role is an account, and the read finds it; a
                # `1396` where no account exists is settled by the read
                # below too, on MariaDB as on MySQL. On SQL Server `15025`
                # answers any server principal of the name, a server role
                # too, and the read settles it the same way.
                with contextlib.suppress(Exception):
                    beaten = bool(observe(session, account, one.target_type).exists)
            settled = (
                _settle(session, account, cause, one.target_type)
                if undelivered and sent and one.personal and not beaten
                else None
            )
            uncertain = settled == _UNKNOWN
            took = settled == _EXISTS
            left = [step_detail(a, delivery=how) for a in actions[index:]]
            if uncertain:
                ran = f"{step_detail(action, delivery=how)}: may have run"
                steps.append(Step(action.kind.value, ran, False))
                left = left[1:]
            elif took:
                done = f"{step_detail(action, done=True, delivery=how)}, though the server "
                steps.append(Step(action.kind.value, f"{done}reported an error", True))
                left = left[1:]
            steps += [
                Step(a.kind.value, step_detail(a, delivery=how), False)
                for a in actions[index + (1 if uncertain or took else 0) :]
            ]
            detail = f"{reported.message}; not done: {', '.join(left)}"
            if took:
                detail = f"{reported.message}; {CREATED_DESPITE_ERROR}; not done: {', '.join(left)}"
            elif beaten:
                detail = f"{reported.message}; {CREATED_BY_ANOTHER}; not done: {', '.join(left)}"
                reported = replace(
                    reported,
                    hint=(
                        f"the account's owner does not hold its password: give them one with "
                        f"`sopuli account reset-password --account {account} --target {target}`, "
                        "then run `user apply` again for its roles"
                    ),
                )
            elif undelivered:
                detail = f"{detail}; {MAY_LOG_IN_NOWHERE if uncertain else LOGS_IN_NOWHERE}"
            receipt = error.receipt if isinstance(error, DeliveredNotCreatedError) else None
            if uncertain or took:
                # The account exists, or may: its owner needs the token.
                delivered = delivered or (held[0] if held else None)
            if uncertain:
                reported = replace(reported, hint=_may_exist_hint(account, target))
            elif took:
                reported = replace(
                    reported,
                    hint="run `user apply` again: it grants the rest and does not touch the "
                    "password",
                )
            return AccountResult(
                account,
                target,
                ERROR,
                any(step.applied for step in steps),
                steps,
                findings,
                detail=detail,
                error=reported,
                # A refused create may still have carried the password over
                # the connection (DriverError.password_sent).
                password_sent=sent,
                outcome_unknown=uncertain,
                # A grant that fails after the create leaves an account whose
                # owner holds its password, so it is still handed over; so
                # does a create that may have committed.
                delivered=delivered,
                left_behind=receipt.left_behind if receipt is not None else None,
            )
        except BaseException:
            # An interrupt while the create was being issued: the statement
            # may have run, so the account may exist. A personal create's
            # statement is issued only once its hand-over is held; before
            # that, during the fence or the delivery, nothing was created.
            unknown = action.kind is ActionKind.CREATE and (not one.personal or bool(held))
            rest = actions[index + 1 :] if unknown else actions[index:]
            left = [step_detail(a, delivery=how) for a in rest]
            if unknown:
                steps.append(
                    Step(
                        action.kind.value,
                        f"{step_detail(action, delivery=how)}: may have run",
                        False,
                    )
                )
            steps += [Step(a.kind.value, step_detail(a, delivery=how), False) for a in rest]
            said = "the run was interrupted"
            if unknown:
                said += " while the account was being created, so it may exist"
            # A personal create interrupted after its delivery: the account
            # may exist with the delivered password, so it is handed over.
            delivered = delivered or (held[0] if held else None)
            message = f"{said}; not done: {', '.join(left)}"
            hint = "run `user apply` again: it finishes what is left"
            if unknown and one.personal:
                if delivered is not None:
                    message = f"{message}; {INTERRUPTED_AFTER_DELIVERY}"
                hint = _may_exist_hint(account, target)
            into.append(
                AccountResult(
                    account,
                    target,
                    ERROR,
                    any(step.applied for step in steps),
                    steps,
                    findings,
                    detail=message,
                    error=Error(category="internal", message=message, hint=hint),
                    password_sent=unknown,
                    outcome_unknown=unknown,
                    delivered=delivered,
                )
            )
            raise
        steps.append(Step(action.kind.value, _outcome(action, issued, how), issued))
        index += 1
    state = CREATED if created else IN_SYNC
    return AccountResult(
        account,
        target,
        state,
        any(step.applied for step in steps),
        steps,
        findings,
        delivered=delivered,
    )


def exit_code(results: Sequence[AccountResult]) -> ExitCode:
    """0 where every account is set up, 1 where none is, and 4 between (UC-4 §6).

    A row for an account nothing declares on its target is informational and
    is not counted (#1749).
    """
    counted = [one for one in results if not one.informational]
    done = sum(1 for one in counted if one.set_up)
    if done == len(counted):
        return ExitCode.SUCCESS
    return ExitCode.FAILURE if done == 0 else ExitCode.PARTIAL


def nothing_declared(plans: Sequence[TargetPlan]) -> bool:
    """Whether the run read accounts and every one of them is undeclared on
    its target: a name no selected target declares (#1749)."""
    accounts = [one for plan in plans for one in plan.accounts]
    return bool(accounts) and all(one.undeclared is not None for one in accounts)


def not_attempted(
    plans: Sequence[TargetPlan], done: Sequence[AccountResult], reason: str
) -> list[AccountResult]:
    """A row for each planned account the run did not reach, because it
    stopped on a lost lock: ``results[]`` then covers the plan's units. An
    account nothing declares on its target keeps its informational row,
    which the run would have changed nothing on anyway (#1749)."""
    reached = {(one.target, one.account.upper()) for one in done}
    rows: list[AccountResult] = []
    for each in plans:
        for one in each.accounts:
            account, target = one.binding.account, one.binding.target
            if (target, account.upper()) in reached:
                continue
            if one.undeclared is not None:
                rows.append(
                    AccountResult(
                        account,
                        target,
                        UNDECLARED if one.exists else ACCOUNT_MISSING,
                        False,
                        detail=one.undeclared,
                        informational=True,
                    )
                )
                continue
            rows.append(
                AccountResult(
                    account, target, NOT_ATTEMPTED, False, detail=f"not attempted: {reason}"
                )
            )
    return rows


def failed_row(binding: Binding, error: Error) -> AccountResult:
    """The result of an account on a target that could not be connected."""
    return AccountResult(
        binding.account, binding.target, ERROR, False, detail=error.message, error=error
    )
