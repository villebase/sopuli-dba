"""`sopuli user apply` as a document and as text (UC-4 §9).

The decisions are in :mod:`sopuli.user_apply`; this module only shows them.
Nothing here can show a password: a result holds the steps' words, and the
create's step says which vault stage or delivery method it used, never the
value. A personal account's retrieval credential is printed by the command,
never put in the document.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from sopuli.diagnostics import CREATED_DURING_ROTATION
from sopuli.output.document import Diagnostic, Summary
from sopuli.output.palette import Role, paint, state_cell
from sopuli.output.reset_view import handover_entry
from sopuli.output.table import Column, render_table
from sopuli.provision import Finding
from sopuli.user_apply import NOT_ATTEMPTED, AccountPlan, AccountResult, step_detail

#: Column widths, in the sibling views' units.
_ACCOUNT = 24
_TARGET = 28
_STATE = 16

#: Each finding in words, for the text. The JSON carries the code.
_FOUND = {
    "EXTRA_ROLE": "kept {}, which the config does not list",
    "COMMON_ROLE_KEPT": "kept {}, granted commonly, so it cannot be revoked here",
    "DIRECT_PRIVILEGE": "{} is granted directly, and is not revoked",
    "TABLESPACE_NOT_MOVED": "default tablespace not changed: the account owns segments",
    "GRANT_KEPT": "kept {}, granted by another role, so it cannot be revoked here",
    "NOT_INHERITED": "{} is granted but not inherited, so it is not in effect at logon",
    "NOINHERIT": "the account has NOINHERIT, so no granted role is in effect at logon",
    "PLUGIN_NOT_CHANGED": "plugin {} not changed: another plugin needs a new password",
    "MUST_CHANGE_PENDING": (
        "policy flags not changed: MUST_CHANGE is pending, and the server turns no flag "
        "off until the owner changes the password"
    ),
    "POLICY_FLAGS_HELD": (
        "policy flags not changed: the vault records them while a password change is in "
        "progress, by `creds apply` or an unseen reset, whose next run sets the recorded "
        "flags back; `user apply` sets the declared ones after it"
    ),
}


def found(finding: Finding) -> str:
    """One finding in words."""
    return _FOUND.get(finding.code, "{}: " + finding.code).format(finding.subject)


def build_result(one: AccountResult) -> dict[str, Any]:
    """One ``results[]`` entry.

    ``actions[].applied`` is whether the statement was issued. ``changed`` is
    whether any was, so a second run over a converged account reports
    ``changed: false`` (invariant 9).
    """
    entry: dict[str, Any] = {
        "account": one.account,
        "target": one.target,
        "state": one.state,
        "changed": one.changed,
        "actions": [
            {"kind": step.kind, "applied": step.applied, "detail": step.detail}
            for step in one.steps
        ],
    }
    if (
        not one.steps
        and one.detail is not None
        and (one.informational or one.state == NOT_ATTEMPTED)
    ):
        # The reason the run left the account alone, in `creds apply`'s shape
        # for a row turned away: one `none` action whose detail says why.
        entry["actions"] = [{"kind": "none", "applied": False, "detail": one.detail}]
    if one.findings:
        entry["provision_findings"] = [
            {"code": finding.code, "subject": finding.subject} for finding in one.findings
        ]
    if one.notes:
        # The one note a result carries is a staged `pending` (UC-4 §5.1).
        entry["warnings"] = [
            Diagnostic(
                level="warning",
                message=note,
                code=CREATED_DURING_ROTATION,
                target=one.target,
                account=one.account,
            ).to_dict()
            for note in one.notes
        ]
    if one.delivered is not None:
        # A personal account's first password (UC-4 §5.2): the method, and
        # what an auditor can act on about the hand-over. Never the token.
        entry["delivered"] = one.delivered.method
        if one.delivered.receipt is not None:
            entry["handover"] = handover_entry(one.delivered.receipt.reported())
    if one.error is not None:
        entry["error"] = one.error.to_dict()
    if one.outcome_unknown:
        entry["outcome_unknown"] = True
    return entry


def summarise(results: Sequence[AccountResult]) -> Summary:
    """``summary``: an account turned away or failed is not set up. A row for
    an account nothing declares on its target is counted apart, in
    ``not_declared``, and left out of the other counters but ``by_state``
    (#1749)."""
    counted = [one for one in results if not one.informational]
    failed = sum(1 for one in counted if not one.set_up)
    by_state: dict[str, int] = {}
    for one in results:
        by_state[one.state] = by_state.get(one.state, 0) + 1
    return Summary(
        total=len(counted),
        ok=len(counted) - failed,
        changed=sum(1 for one in counted if one.changed),
        failed=failed,
        not_declared=len(results) - len(counted),
        by_state=by_state,
    )


def render_steps(plans: Sequence[AccountPlan]) -> str:
    """The steps the run would take, one row each, before anything is issued.

    A conditional default-role step says it depends on the grant. An account
    with nothing to do has one row that says so.
    """
    rows: list[list[Any]] = []
    for one in plans:
        account, target = one.binding.account, one.binding.target
        if one.refusal is not None:
            rows.append([account, target, f"turned away: {one.refusal}"])
            continue
        if one.undeclared is not None:
            rows.append([account, target, one.undeclared])
            continue
        how = one.delivery if one.personal else None
        steps = [step_detail(action, delivery=how) for action in one.actions]
        steps += [found(finding) for finding in one.findings]
        rows += [[account, target, step] for step in steps or ["nothing to change"]]
    columns = [Column("ACCOUNT", _ACCOUNT), Column("TARGET", _TARGET), Column("STEP")]
    return "\n".join(render_table(columns, rows))


def render(results: Sequence[AccountResult], *, preview: bool) -> str:
    """The result table and the closing line."""
    table = render_table(
        [
            Column("ACCOUNT", _ACCOUNT),
            Column("TARGET", _TARGET),
            Column("STATE", _STATE),
            Column("DETAIL"),
        ],
        [[one.account, one.target, state_cell(one.state), _detail(one)] for one in results],
    )
    return "\n".join([*table, "", _verdict(results, preview=preview)])


def _detail(one: AccountResult) -> str:
    """Each step, done or planned, then what the run found and kept."""
    if one.detail is not None:
        return one.detail
    parts = [step.detail for step in one.steps] or ["nothing to change"]
    return "; ".join([*parts, *(found(finding) for finding in one.findings)])


def _verdict(results: Sequence[AccountResult], *, preview: bool) -> str:
    if not results:
        return "nothing to apply"
    counted = [one for one in results if not one.informational]
    # Rows for an account nothing declares on its target say what the run
    # found, and are counted apart (#1749).
    undeclared = len(results) - len(counted)
    tail = f"; {undeclared} not declared" if undeclared else ""
    if preview:
        # A row turned away carries one `none` step, which changes nothing.
        would = sum(1 for one in counted if any(step.kind != "none" for step in one.steps))
        return paint(f"would change {would} of {len(counted)} accounts{tail}", Role.HEADING)
    changed = sum(1 for one in counted if one.changed)
    failed = sum(1 for one in counted if not one.set_up)
    line = f"{changed} of {len(counted)} accounts changed" if changed else "nothing changed"
    if failed:
        line = f"{line}; {failed} not set up"
    return paint(f"{line}{tail}", Role.HEADING)
