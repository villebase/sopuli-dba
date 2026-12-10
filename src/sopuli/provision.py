"""The pure planner for ``user apply`` (UC-4 §4 and §7.1).

It compares what the config declares for one account on one target with what
the target holds, and returns the actions that close the gap, plus findings the
run reports and never acts on. It does no I/O and imports nothing from
``sopuli.driver``: a driver reads :class:`Observed` and runs the actions.

Names are matched by ``upper()`` (invariant 5). A declared role is compared
by its upper-cased key. On Oracle that key is the spelling an unquoted name
has, and the plan names the role by it. With :attr:`Observed.spelling_exact`
false, on the other products, the key only matches the role: the plan names
it as the config spells it, and the driver resolves it to the server's own
spelling before it sends a grant (#1784). A held role keeps the spelling
the target gave, and is compared through :attr:`RoleGrantState.key`, so a revoke
and a default-role list name it as the target spells it. No action touches a
password: the password is set at create only, and the create carries the
attributes in the same statement, so a missing account yields no ``attribute``
action.

Findings:

* ``EXTRA_ROLE``: a role the config does not list, kept under add-only;
* ``COMMON_ROLE_KEPT``: a common grant ``roles_exact`` cannot revoke;
* ``DIRECT_PRIVILEGE``: a system privilege granted directly, never revoked;
* ``TABLESPACE_NOT_MOVED``: a default tablespace left as it is, because the
  account owns segments;
* ``AMBIGUOUS_ROLE``: the account holds two roles whose names differ only in
  case, such as ``"hand_role"`` and ``HAND_ROLE``, or holds a declared role
  only in another spelling: ``acme_lower_role`` declared means
  ``ACME_LOWER_ROLE``, and ``"acme_lower_role"`` is another role. They compare
  equal, so the plan cannot tell which one the config means. Its subject lists
  the spellings, the declared one included. The plan grants and revokes none of
  them, and plans no default-role step, because that statement would name the
  whole set. The command refuses the target at plan time;
* ``AMBIGUOUS_PROFILE``: the account's profile has the declared profile's key
  in another spelling. Its subject lists both. The plan assigns nothing, and the
  command refuses the target at plan time;
* ``GRANT_KEPT``: on PostgreSQL 16 and later, a role another role granted,
  which the session cannot revoke, kept under ``exact`` (#1759);
* ``NOT_INHERITED``: on PostgreSQL, a declared role held through a membership
  that is not inherited, so not in effect at logon. The plan does not grant
  it again, and the command refuses the target at plan time (UC-4 §7.2);
* ``NOINHERIT``: on PostgreSQL 13 to 15, an existing account with the
  ``NOINHERIT`` attribute, so no declared role is in effect at logon. Its
  subject is ``account``. The command refuses the target at plan time;
* ``PLUGIN_NOT_CHANGED``: on MariaDB, an existing account whose plugin is not
  the declared one. Its subject is the account's plugin. A new plugin needs a
  new password, so the plan leaves it (UC-4 §7.4);
* ``MUST_CHANGE_PENDING``: on SQL Server, an existing login whose policy
  flags differ from the declared ones while ``MUST_CHANGE`` is pending. The
  server refuses to turn a flag off until the owner changes the password, so
  the plan leaves them (UC-4 §7.5, #1790 Q2). Its subject is
  ``policy_flags``;
* ``POLICY_FLAGS_HELD``: on SQL Server, the same, while the vault holds UC-1's
  or UC-2's record of the login's flags: a password change in progress set them, and
  sets them back. The planner never returns it: the command reads the vault
  after the plan and puts it in place of the ``policy_flags`` step
  (:func:`hold_flags`).

On SQL Server an account has a part in each database ``mssql.databases``
names (UC-4 §7.5). :attr:`Desired.databases` lists them, and
:attr:`Observed.users` the ones where the login already has a user. The plan
has a ``create_user`` step for each listed database without one, after the
create and before the grants, whether the login is new or not, so a run that
stopped after the create converges on the next (§6). A role there is keyed by
its database, ``<database>.<role>``, in both :attr:`Desired.roles` and
:attr:`Observed.roles`, so add-only and ``exact`` compare as on the other
products. The caller builds each key from a database ``mssql.databases``
lists and reads roles only there, so a key's database is always a listed one,
and the first ``.`` ends it: a database name with a ``.`` is refused when the
config loads (#1794). An existing login whose ``CHECK_POLICY`` or
``CHECK_EXPIRATION`` differs from the declared one has a ``policy_flags``
attribute step, which sets both (#1790, S-B).

A product without default roles, PostgreSQL, says so in
:attr:`Observed.default_role_step`: the plan has no ``default_role`` step and
no attribute step there. A product where a granted role is not a default role
until a statement names it, MySQL, says so in :attr:`Observed.grants_default`:
the plan then names the default set after its grants, for a new account too.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, replace
from enum import StrEnum

from sopuli.config.model import Quota

EXTRA_ROLE = "EXTRA_ROLE"
COMMON_ROLE_KEPT = "COMMON_ROLE_KEPT"
DIRECT_PRIVILEGE = "DIRECT_PRIVILEGE"
TABLESPACE_NOT_MOVED = "TABLESPACE_NOT_MOVED"
AMBIGUOUS_ROLE = "AMBIGUOUS_ROLE"
AMBIGUOUS_PROFILE = "AMBIGUOUS_PROFILE"
GRANT_KEPT = "GRANT_KEPT"
NOT_INHERITED = "NOT_INHERITED"
NOINHERIT = "NOINHERIT"
PLUGIN_NOT_CHANGED = "PLUGIN_NOT_CHANGED"
MUST_CHANGE_PENDING = "MUST_CHANGE_PENDING"
POLICY_FLAGS_HELD = "POLICY_FLAGS_HELD"

#: The subject of SQL Server's flags step and of its two findings.
POLICY_FLAGS = "policy_flags"


@dataclass(frozen=True)
class RoleGrantState:
    """One role granted directly to the account, and whether it is a default role.

    ``role`` is the spelling the target gave. Compare through :attr:`key`.
    """

    role: str
    default: bool
    """In effect at logon: a default role on Oracle, an inherited membership on
    PostgreSQL."""
    common: bool = False
    """Granted commonly (``CONTAINER=ALL``): a PDB session cannot revoke it."""
    others: bool = False
    """Granted by another role, on PostgreSQL 16 and later: the session cannot
    revoke it, so ``exact`` keeps it (UC-4 §7.2, #1759)."""

    @property
    def key(self) -> str:
        """The name as roles are compared: ``upper()``."""
        return self.role.upper()


@dataclass(frozen=True)
class _Held:
    """One held role after merging its rows: its spelling, and its state."""

    spelling: str
    default: bool
    common: bool
    others: bool = False


def _merge_roles(desired: Desired, observed: Observed) -> tuple[dict[str, _Held], dict[str, str]]:
    """The held roles by key, and the ambiguous keys with their spellings.

    A role can have two rows, a common grant and a local one. The merged role is
    default if any row is, and common if any row is, whatever the row order. A
    key is ambiguous where two spellings of it are held, which are two roles, or
    where it is declared and held only in a spelling other than the declared
    name, ``upper()``. An ambiguous key is left out of the first map, and the
    second names its spellings, the declared one included.
    """
    wanted = {r.upper() for r in desired.roles}
    spellings: dict[str, set[str]] = {}
    merged: dict[str, _Held] = {}
    for g in observed.roles:
        spellings.setdefault(g.key, set()).add(g.role)
        was = merged.get(g.key, _Held(g.role, False, False))
        merged[g.key] = _Held(
            g.role, was.default or g.default, was.common or g.common, was.others or g.others
        )
    for key, held in spellings.items():
        if key in wanted and observed.spelling_exact:
            held.add(key)
    ambiguous = {k: ", ".join(sorted(s)) for k, s in spellings.items() if len(s) > 1}
    return {k: h for k, h in merged.items() if k not in ambiguous}, ambiguous


def _named(desired: Desired, observed: Observed) -> dict[str, str]:
    """Each declared role's key, and the name the plan shows it by (#1784).

    With :attr:`Observed.spelling_exact`, on Oracle, a declared name means
    its upper-cased spelling, so that is its name. Elsewhere the key only
    matches it, and the name is the config's spelling: the driver resolves it
    to the server's when it sends a statement. Two spellings of one key in
    the config are one role, named by the first in sorted order.
    """
    if observed.spelling_exact:
        return {r.upper(): r.upper() for r in desired.roles}
    named: dict[str, str] = {}
    for role in sorted(desired.roles):
        named.setdefault(role.upper(), role)
    return named


def _kept_extras(desired: Desired, observed: Observed) -> tuple[set[str], set[str], set[str]]:
    """The keys of the roles the config does not list, as ``(extras, kept, revoked)``.

    Add-only keeps every extra. ``exact`` keeps a built-in role, a common grant
    and a grant another role made, and revokes the rest. An ambiguous key is in
    none of them.
    """
    wanted = {r.upper() for r in desired.roles}
    held, _ = _merge_roles(desired, observed)
    maintained = {r.upper() for r in observed.maintained_roles}
    extras = set(held) - wanted
    if not desired.exact:
        return extras, extras, set()
    kept = {r for r in extras if r in maintained or held[r].common or held[r].others}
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
    default_role_step: bool = True
    """``False`` on a product with no default roles, PostgreSQL: a declared
    role is in effect when its membership is inherited, the plan has no
    ``default_role`` step, and a declared role held but not inherited is
    ``NOT_INHERITED``."""
    noinherit: bool = False
    """The account has ``NOINHERIT``, on PostgreSQL 13 to 15, where that
    attribute decides whether every membership is inherited. From 16 each
    membership has its own ``inherit_option``, read into
    :attr:`RoleGrantState.default`, and the driver grants ``WITH INHERIT
    TRUE``, so the attribute does not decide and this stays false."""
    spelling_exact: bool = True
    """A declared role means its upper-cased spelling only, as an unquoted
    name does on Oracle, so a held role with the same key in another spelling
    is another role (``AMBIGUOUS_ROLE``). ``False`` on PostgreSQL, where a
    declared role matches a held one by ``upper()`` alone, and the driver
    refuses a name that matches two roles (UC-4 §7.2)."""
    grants_default: bool = True
    """A role granted is a default role at once, as on Oracle, where a new
    account's default is ``ALL``. ``False`` on MySQL, where a role is default
    only once ``SET DEFAULT ROLE`` names it, and a new account has none (UC-4
    §7.3). The plan then names the full default set after its grants, also
    for an account it creates."""
    plugin: str | None = None
    """The account's authentication plugin, read on MariaDB only, where the
    config names the one a create uses (UC-4 §7.4). ``None`` elsewhere."""
    users: frozenset[str] = frozenset()
    """On SQL Server, the databases where the login has a database user, by
    ``upper()``: a user mapped to the login by its SID, whatever its name
    (UC-4 §7.5). Empty elsewhere, and for a login that does not exist."""
    check_policy: bool | None = None
    """On SQL Server, the login's ``CHECK_POLICY``. ``None`` elsewhere, for a
    login that does not exist, and for a login that is not a SQL login, which
    has no flags."""
    check_expiration: bool | None = None
    """On SQL Server, the login's ``CHECK_EXPIRATION``, as :attr:`check_policy`."""
    must_change: bool | None = False
    """On SQL Server, whether ``MUST_CHANGE`` is pending on the login: the
    server then refuses to turn either flag off. ``None`` where the session
    could not read it; ``False`` elsewhere and for a login with no flags."""


@dataclass(frozen=True)
class Desired:
    """What the config declares. ``profile`` is the policy's ``account.profile``.
    ``plugin`` is the authentication plugin a MariaDB account is created with
    (UC-4 §7.4); no other product reads it."""

    roles: frozenset[str]
    exact: bool
    profile: str | None
    default_tablespace: str | None
    temporary_tablespace: str | None
    quotas: tuple[Quota, ...]
    plugin: str | None = None
    databases: tuple[str, ...] = ()
    """On SQL Server, ``mssql.databases``: where the login gets a user, in
    the config's order. Empty elsewhere."""
    check_policy: bool = True
    """On SQL Server, ``CHECK_POLICY``, which the create sends (#1790, S-B).
    The default is the server's. No other product reads it."""
    check_expiration: bool = False
    """On SQL Server, ``CHECK_EXPIRATION``, as :attr:`check_policy`."""
    compare_flags: bool = True
    """Whether an existing login's flags are compared with these. ``False``
    for a personal entry declared by a predicate, which gets roles only
    (UC-4 §7.5)."""


class ActionKind(StrEnum):
    CREATE = "create"
    CREATE_USER = "create_user"
    GRANT = "grant"
    REVOKE = "revoke"
    DEFAULT_ROLE = "default_role"
    ATTRIBUTE = "attribute"


@dataclass(frozen=True)
class Action:
    """One step. ``subject`` is a role, ``account`` (create), a database
    (create_user), ``roles`` (default_role) or an attribute name such as ``default_tablespace`` or
    ``quota.<TABLESPACE>``. ``value`` is an attribute's value and ``None`` for
    every other kind. A ``default_role`` step names the full set in ``roles``,
    one name each, so a role whose name holds a ``,`` stays one name.

    ``conditional`` marks a ``default_role`` step with no roles: the plan grants
    a role to an existing account, and whether the grant leaves it out of the
    default set shows only afterwards. The executor re-reads the account after
    the grants, calls :func:`default_roles_after`, and issues the statement only
    if that returns roles. A ``default_role`` with roles and ``conditional``
    false is planned now, and the executor still re-reads after the grants."""

    kind: ActionKind
    subject: str
    value: str | None
    conditional: bool = False
    roles: tuple[str, ...] = ()


@dataclass(frozen=True)
class Finding:
    """Something the run reports and does not act on."""

    code: str
    subject: str


def _same(a: str | None, b: str | None) -> bool:
    return (a or "").upper() == (b or "").upper()


def _users(desired: Desired, observed: Observed) -> list[Action]:
    """A ``create_user`` step for each listed database where the login has no
    user, in the config's order, each database once."""
    steps: list[Action] = []
    seen = {database.upper() for database in observed.users}
    for database in desired.databases:
        if database.upper() not in seen:
            seen.add(database.upper())
            steps.append(Action(ActionKind.CREATE_USER, database, None))
    return steps


def flags_value(check_policy: bool, check_expiration: bool) -> str:
    """The ``policy_flags`` step's value, in the server's words."""
    policy = "ON" if check_policy else "OFF"
    expiration = "ON" if check_expiration else "OFF"
    return f"CHECK_POLICY = {policy}, CHECK_EXPIRATION = {expiration}"


def _flags(desired: Desired, observed: Observed) -> Action | Finding | None:
    """On SQL Server, the step that sets an existing login's policy flags,
    the finding that keeps them, or ``None`` where they match, the login
    has none, or the entry declares its logins by a predicate (UC-4 §7.5).

    With ``MUST_CHANGE`` pending the server refuses to turn a flag off, and a
    pending ``MUST_CHANGE`` holds both on, so any difference turns one off:
    the plan keeps them and reports ``MUST_CHANGE_PENDING`` (#1790, Q2).
    Where the session could not read ``MUST_CHANGE`` the step is planned, and
    the driver's plan-time check refuses it where both flags are on, so that
    it may be pending, as it refuses a run-as login without ALTER ANY LOGIN,
    which the step needs.
    """
    if not desired.compare_flags:
        return None
    if observed.check_policy is None or observed.check_expiration is None:
        return None
    declared = (desired.check_policy, desired.check_expiration)
    if (observed.check_policy, observed.check_expiration) == declared:
        return None
    if observed.must_change:
        return Finding(MUST_CHANGE_PENDING, POLICY_FLAGS)
    return Action(ActionKind.ATTRIBUTE, POLICY_FLAGS, flags_value(*declared))


def hold_flags(
    actions: tuple[Action, ...], findings: tuple[Finding, ...]
) -> tuple[tuple[Action, ...], tuple[Finding, ...]]:
    """The plan with its ``policy_flags`` step replaced by
    ``POLICY_FLAGS_HELD``, for a login whose flags UC-1 or UC-2 has recorded
    in the vault while a password change is in progress. That change sets
    them back when it ends, and a step here would set them under it (UC-4
    §7.5)."""
    if not sets_flags(actions):
        return actions, findings
    kept = tuple(action for action in actions if not _is_flags(action))
    return kept, (*findings, Finding(POLICY_FLAGS_HELD, POLICY_FLAGS))


def sets_flags(actions: Sequence[Action]) -> bool:
    """Whether the plan has SQL Server's ``policy_flags`` step."""
    return any(_is_flags(action) for action in actions)


def _is_flags(action: Action) -> bool:
    return action.kind is ActionKind.ATTRIBUTE and action.subject == POLICY_FLAGS


def plan(desired: Desired, observed: Observed) -> tuple[tuple[Action, ...], tuple[Finding, ...]]:
    """Plan the steps for one account: create, create_user, grant, revoke,
    default_role, attribute."""
    wanted = {r.upper() for r in desired.roles}
    named = _named(desired, observed)
    if not observed.exists:
        grants = tuple(Action(ActionKind.GRANT, named[r], None) for r in sorted(wanted))
        made = (
            Action(ActionKind.CREATE, "account", None),
            *_users(desired, replace(observed, users=frozenset())),
            *grants,
        )
        if observed.default_role_step and not observed.grants_default and wanted:
            every = tuple(named[r] for r in sorted(wanted))
            made += (Action(ActionKind.DEFAULT_ROLE, "roles", None, roles=every),)
        return made, ()

    held, ambiguous = _merge_roles(desired, observed)
    maintained = {r.upper() for r in observed.maintained_roles}
    _, kept, revoked = _kept_extras(desired, observed)
    findings = [Finding(AMBIGUOUS_ROLE, ambiguous[k]) for k in sorted(ambiguous)]
    actions: list[Action] = _users(desired, observed)

    new_grants = sorted(wanted - set(held) - set(ambiguous))
    actions += [Action(ActionKind.GRANT, named[r], None) for r in new_grants]
    actions += [Action(ActionKind.REVOKE, held[k].spelling, None) for k in sorted(revoked)]
    for k in sorted(kept - maintained):
        if not desired.exact:
            code = EXTRA_ROLE
        elif held[k].common:
            code = COMMON_ROLE_KEPT
        else:
            code = GRANT_KEPT
        findings.append(Finding(code, held[k].spelling))

    flags = _flags(desired, observed)
    if isinstance(flags, Finding):
        findings.append(flags)
    elif flags is not None:
        actions.append(flags)

    if not observed.default_role_step:
        # PostgreSQL: a declared role is in effect when its membership is
        # inherited, and nothing the run may do changes that (UC-4 §7.2).
        # NOINHERIT is the one cause where it applies, so each held declared
        # role is not named again as NOT_INHERITED.
        if observed.noinherit and wanted:
            findings.append(Finding(NOINHERIT, "account"))
        else:
            findings += [
                Finding(NOT_INHERITED, held[k].spelling)
                for k in sorted(wanted & set(held))
                if not held[k].default
            ]
        findings += [Finding(DIRECT_PRIVILEGE, p) for p in sorted(observed.direct_privileges)]
        return tuple(actions), tuple(findings)

    # The default-role step. A declared role already held and not default plans
    # the statement now. A role this run grants is checked after the grant: the
    # views cannot show whether the account's default is ALL, and a fixed list
    # would replace ALL, so the executor re-reads and calls default_roles_after.
    # With an ambiguous role held there is none: the list would name the set,
    # so default_roles_after returns None and no conditional step is planned.
    roles = default_roles_after(desired, observed)
    if new_grants and not ambiguous:
        after = replace(
            observed,
            roles=(*observed.roles, *(RoleGrantState(r, False) for r in new_grants)),
        )
        if roles is None and observed.grants_default:
            actions.append(Action(ActionKind.DEFAULT_ROLE, "roles", None, conditional=True))
        else:
            actions.append(
                Action(
                    ActionKind.DEFAULT_ROLE,
                    "roles",
                    None,
                    roles=default_roles_after(desired, after) or (),
                )
            )
    elif roles is not None:
        actions.append(Action(ActionKind.DEFAULT_ROLE, "roles", None, roles=roles))

    findings += [Finding(DIRECT_PRIVILEGE, p) for p in sorted(observed.direct_privileges)]

    # The profile is compared by its spelling: the declared one is upper-cased,
    # and a held profile with the same key in another spelling is another one.
    if desired.profile and desired.profile.upper() != observed.profile:
        if _same(desired.profile, observed.profile):
            spellings = sorted({desired.profile.upper(), observed.profile or ""})
            findings.append(Finding(AMBIGUOUS_PROFILE, ", ".join(spellings)))
        else:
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
    # A new plugin needs a new password, which user apply never sets on an
    # existing account (UC-4 §7.4).
    if desired.plugin and observed.plugin and desired.plugin != observed.plugin:
        findings.append(Finding(PLUGIN_NOT_CHANGED, observed.plugin))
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


def default_roles_after(desired: Desired, observed: Observed) -> tuple[str, ...] | None:
    """The default-role set the account must have, or ``None`` if none is needed.

    ``observed`` is the account as it stands, so a driver calls this again after
    the grants. ``None`` means every declared role the account holds is already a
    default role, or that the product has no default roles
    (:attr:`Observed.default_role_step` false), where :func:`plan` reports a
    declared role that is not in effect instead. A declared role the account
    does not hold is ignored: it is not granted yet. Otherwise the value is the
    full set, one name each, because ``ALTER USER ... DEFAULT ROLE`` replaces
    the whole set: the declared roles held, plus the kept roles that are
    already default. Under add-only a kept role is every other role held.
    Under ``exact`` it is only an Oracle-maintained role, as the rest are
    revoked. A declared role is named as :func:`_named` names it, and a kept
    role in its held spelling, sorted by key. Where the account holds an ambiguous role
    (``AMBIGUOUS_ROLE``) it is ``None``: no list can name the set.
    """
    if not observed.default_role_step:
        return None
    wanted = {r.upper() for r in desired.roles}
    held, ambiguous = _merge_roles(desired, observed)
    if ambiguous:
        return None
    mine = wanted & set(held)
    if all(held[r].default for r in mine):
        return None
    _, kept, _ = _kept_extras(desired, observed)
    named = _named(desired, observed)
    names = {k: named[k] for k in mine} | {k: held[k].spelling for k in kept if held[k].default}
    return tuple(names[k] for k in sorted(names))
