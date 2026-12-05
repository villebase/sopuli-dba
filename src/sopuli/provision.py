"""The pure planner for ``user apply`` (UC-4 §4 and §7.1).

It compares what the config declares for one account on one target with what
the target holds, and returns the actions that close the gap, plus findings the
run reports and never acts on. It does no I/O and imports nothing from
``sopuli.driver``: a driver reads :class:`Observed` and runs the actions.

Names are matched by ``upper()`` (invariant 5). No action touches a password:
the password is set at create only, and the create carries the attributes in
the same statement, so a missing account yields no ``attribute`` action.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from sopuli.config.model import Quota

EXTRA_ROLE = "EXTRA_ROLE"
DIRECT_PRIVILEGE = "DIRECT_PRIVILEGE"
TABLESPACE_NOT_MOVED = "TABLESPACE_NOT_MOVED"


@dataclass(frozen=True)
class RoleGrantState:
    """One role granted directly to the account, and whether it is a default role."""

    role: str
    default: bool

    def __post_init__(self) -> None:
        object.__setattr__(self, "role", self.role.upper())


@dataclass(frozen=True)
class Observed:
    """What the target holds for the account. ``roles`` are direct grants only.

    ``maintained_roles`` are the Oracle-maintained roles on the target, which
    ``exact`` never revokes. ``profile`` is the account's profile.
    """

    exists: bool
    roles: tuple[RoleGrantState, ...]
    direct_privileges: tuple[str, ...]
    default_tablespace: str | None
    temporary_tablespace: str | None
    quotas: tuple[Quota, ...]
    owns_segments: bool
    maintained_roles: frozenset[str]
    profile: str | None = None


@dataclass(frozen=True)
class Desired:
    """What the config declares. ``profile`` is the policy's ``account.profile``."""

    roles: frozenset[str]
    exact: bool
    profile: str | None
    default_tablespace: str | None
    temporary_tablespace: str | None
    quotas: tuple[Quota, ...]


class ActionKind(StrEnum):
    CREATE = "create"
    GRANT = "grant"
    REVOKE = "revoke"
    DEFAULT_ROLE = "default_role"
    ATTRIBUTE = "attribute"


@dataclass(frozen=True)
class Action:
    """One step. ``subject`` is a role, ``account`` (create), ``roles``
    (default_role) or an attribute name such as ``default_tablespace`` or
    ``quota.<TABLESPACE>``. A ``default_role`` value is the full sorted set,
    joined with ``,``."""

    kind: ActionKind
    subject: str
    value: str | None


@dataclass(frozen=True)
class Finding:
    """Something the run reports and does not act on."""

    code: str
    subject: str


def _same(a: str | None, b: str | None) -> bool:
    return (a or "").upper() == (b or "").upper()


def plan(desired: Desired, observed: Observed) -> tuple[tuple[Action, ...], tuple[Finding, ...]]:
    """Plan the steps for one account: create, grant, revoke, default_role, attribute."""
    wanted = {r.upper() for r in desired.roles}
    if not observed.exists:
        grants = tuple(Action(ActionKind.GRANT, r, None) for r in sorted(wanted))
        return (Action(ActionKind.CREATE, "account", None), *grants), ()

    held = {g.role: g.default for g in observed.roles}
    maintained = {r.upper() for r in observed.maintained_roles}
    extras = sorted(set(held) - wanted)
    findings: list[Finding] = []
    actions: list[Action] = []

    actions += [Action(ActionKind.GRANT, r, None) for r in sorted(wanted - set(held))]

    if desired.exact:
        revoked = [r for r in extras if r not in maintained]
        kept = {r for r in extras if r in maintained}
        actions += [Action(ActionKind.REVOKE, r, None) for r in revoked]
    else:
        revoked = []
        kept = set(extras)
        findings += [Finding(EXTRA_ROLE, r) for r in extras if r not in maintained]

    # ALTER USER ... DEFAULT ROLE replaces the whole set, so it names the declared
    # roles and every kept role that is already default (UC-4 §7.1).
    target = wanted | {r for r in kept if held[r]}
    current = {r for r, default in held.items() if default and r not in revoked}
    if target != current:
        actions.append(Action(ActionKind.DEFAULT_ROLE, "roles", ",".join(sorted(target))))

    findings += [Finding(DIRECT_PRIVILEGE, p) for p in sorted(observed.direct_privileges)]

    if desired.profile and not _same(desired.profile, observed.profile):
        actions.append(Action(ActionKind.ATTRIBUTE, "profile", desired.profile))
    if desired.temporary_tablespace and not _same(
        desired.temporary_tablespace, observed.temporary_tablespace
    ):
        actions.append(
            Action(ActionKind.ATTRIBUTE, "temporary_tablespace", desired.temporary_tablespace)
        )
    if desired.default_tablespace and not _same(
        desired.default_tablespace, observed.default_tablespace
    ):
        if observed.owns_segments:
            findings.append(Finding(TABLESPACE_NOT_MOVED, "default_tablespace"))
        else:
            actions.append(
                Action(ActionKind.ATTRIBUTE, "default_tablespace", desired.default_tablespace)
            )
    have = {q.tablespace.upper(): q.limit.upper() for q in observed.quotas}
    for q in sorted(desired.quotas, key=lambda q: q.tablespace.upper()):
        ts = q.tablespace.upper()
        if have.get(ts) != q.limit.upper():
            actions.append(Action(ActionKind.ATTRIBUTE, f"quota.{ts}", q.limit))

    return tuple(actions), tuple(findings)
