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

from dataclasses import dataclass, replace
from enum import StrEnum

from sopuli.config.model import Quota

EXTRA_ROLE = "EXTRA_ROLE"
COMMON_ROLE_KEPT = "COMMON_ROLE_KEPT"
DIRECT_PRIVILEGE = "DIRECT_PRIVILEGE"
TABLESPACE_NOT_MOVED = "TABLESPACE_NOT_MOVED"


@dataclass(frozen=True)
class RoleGrantState:
    """One role granted directly to the account, and whether it is a default role."""

    role: str
    default: bool
    common: bool = False
    """Granted commonly (``CONTAINER=ALL``): a PDB session cannot revoke it."""

    def __post_init__(self) -> None:
        object.__setattr__(self, "role", self.role.upper())


def _merge_roles(roles: tuple[RoleGrantState, ...]) -> dict[str, tuple[bool, bool]]:
    """One ``(default, common)`` pair for each role.

    A role can have two rows, a common grant and a local one. The merged role is
    default if any row is, and common if any row is, whatever the row order.
    """
    merged: dict[str, tuple[bool, bool]] = {}
    for g in roles:
        default, common = merged.get(g.role, (False, False))
        merged[g.role] = (default or g.default, common or g.common)
    return merged


def _kept_extras(desired: Desired, observed: Observed) -> tuple[set[str], set[str], set[str]]:
    """The roles the config does not list, as ``(extras, kept, revoked)``.

    Add-only keeps every extra. ``exact`` keeps an Oracle-maintained role and a
    common grant, and revokes the rest.
    """
    wanted = {r.upper() for r in desired.roles}
    held = _merge_roles(observed.roles)
    maintained = {r.upper() for r in observed.maintained_roles}
    extras = set(held) - wanted
    if not desired.exact:
        return extras, extras, set()
    kept = {r for r in extras if r in maintained or held[r][1]}
    return extras, kept, extras - kept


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
    profile: str | None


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
    joined with ``,``.

    ``conditional`` marks a ``default_role`` step with no value: the plan grants
    a role to an existing account, and whether the grant leaves it out of the
    default set shows only afterwards. The executor re-reads the account after
    the grants, calls :func:`default_roles_after`, and issues the statement only
    if that returns a value. A ``default_role`` with a value and ``conditional``
    false is planned now, and the executor still re-reads after the grants."""

    kind: ActionKind
    subject: str
    value: str | None
    conditional: bool = False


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

    held = _merge_roles(observed.roles)
    maintained = {r.upper() for r in observed.maintained_roles}
    _, kept, revoked = _kept_extras(desired, observed)
    findings: list[Finding] = []
    actions: list[Action] = []

    new_grants = sorted(wanted - set(held))
    actions += [Action(ActionKind.GRANT, r, None) for r in new_grants]
    actions += [Action(ActionKind.REVOKE, r, None) for r in sorted(revoked)]
    for r in sorted(kept - maintained):
        code = COMMON_ROLE_KEPT if desired.exact else EXTRA_ROLE
        findings.append(Finding(code, r))

    # The default-role step. A declared role already held and not default plans
    # the statement now. A role this run grants is checked after the grant: the
    # views cannot show whether the account's default is ALL, and a fixed list
    # would replace ALL, so the executor re-reads and calls default_roles_after.
    value = default_roles_after(desired, observed)
    if new_grants:
        after = replace(
            observed,
            roles=(*observed.roles, *(RoleGrantState(r, False) for r in new_grants)),
        )
        if value is None:
            actions.append(Action(ActionKind.DEFAULT_ROLE, "roles", None, conditional=True))
        else:
            value = default_roles_after(desired, after)
            actions.append(Action(ActionKind.DEFAULT_ROLE, "roles", value))
    elif value is not None:
        actions.append(Action(ActionKind.DEFAULT_ROLE, "roles", value))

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
    # Oracle may drop the DBA_TS_QUOTAS row after QUOTA 0, so no row is 0 bytes.
    have = {q.tablespace.upper(): quota_bytes(q.limit) for q in observed.quotas}
    for q in sorted(desired.quotas, key=lambda q: q.tablespace.upper()):
        ts = q.tablespace.upper()
        if have.get(ts, 0) != quota_bytes(q.limit):
            actions.append(Action(ActionKind.ATTRIBUTE, f"quota.{ts}", q.limit))

    return tuple(actions), tuple(findings)


_UNITS = {"K": 1024, "M": 1024**2, "G": 1024**3, "T": 1024**4}


def quota_bytes(limit: str) -> int | None:
    """A quota limit in bytes; ``None`` means unlimited.

    ``unlimited`` and ``-1`` (``DBA_TS_QUOTAS.MAX_BYTES``) are unlimited. A
    suffix ``K``, ``M``, ``G`` or ``T`` is a power of 1024, and a bare number is
    bytes. Digits are ASCII only: ``str.isdigit`` also takes other scripts'
    digits, and the limit goes into a statement's text. Anything else raises
    ``ValueError``.
    """
    text = limit.strip().upper()
    if not text.isascii():
        raise ValueError(f"not a quota limit: {limit!r}")
    if text in ("UNLIMITED", "-1"):
        return None
    if text[-1:] in _UNITS and text[:-1].isdigit():
        return int(text[:-1]) * _UNITS[text[-1]]
    if text.isdigit():
        return int(text)
    raise ValueError(f"not a quota limit: {limit!r}")


def default_roles_after(desired: Desired, observed: Observed) -> str | None:
    """The default-role set the account must have, or ``None`` if none is needed.

    ``observed`` is the account as it stands, so a driver calls this again after
    the grants. ``None`` means every declared role the account holds is already a
    default role. A declared role the account does not hold is ignored: it is not
    granted yet. Otherwise the value is the full sorted set, joined with ``,``,
    because ``ALTER USER ... DEFAULT ROLE`` replaces the whole set: the declared
    roles held, plus the kept roles that are already default. Under add-only a
    kept role is every other role held. Under ``exact`` it is only an
    Oracle-maintained role, as the rest are revoked.
    """
    wanted = {r.upper() for r in desired.roles}
    held = _merge_roles(observed.roles)
    mine = wanted & set(held)
    if all(held[r][0] for r in mine):
        return None
    _, kept, _ = _kept_extras(desired, observed)
    return ",".join(sorted(mine | {r for r in kept if held[r][0]}))
