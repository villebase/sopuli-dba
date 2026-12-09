"""What `user apply` reads on MariaDB and checks at plan time (UC-4 §7.4).
Tier 0.

Three jobs, the reads given a cursor so they run in tier 0 against a fake one:

* :func:`observe` reads one account into :class:`~sopuli.provision.Observed`,
  for the planner;
* :func:`missing` names what the server lacks for the run. The command
  refuses a target with anything missing at plan time, exit 5 (invariant 4);
* :func:`grant_role`, :func:`revoke_role` and :func:`set_default_role` build
  the role statements the session sends. The create, which carries a value,
  is built in :mod:`sopuli.driver.mariadb.password`, beside the other
  statements that carry a value.

**Names** follow #1785. The account is found as the config writes it: the
user exactly, the host without case. A MariaDB role has no host, so a declared
role is named alone and matched by ``upper()``; a role that two roles match is
refused. A create is refused where the server has an account whose user part
differs only in case, or the same user at a host the config does not declare
on the target.

**One default role.** An account has one default role, the view's
``default_role`` column, and ``SET DEFAULT ROLE`` names one role
(``19_user_apply_probe.py``, UA3). A role is in effect at logon only when the
account holds it and it is that column's value: a revoke leaves the column
set, and the account logs in with no role until the role is granted again
(UA3, UA4).

**What is read**, as the run-as account: the ``mysql.user`` view's ``User``,
``Host``, ``is_role``, ``default_role`` and ``*_priv`` columns,
``mysql.roles_mapping``, the grant tables guardrail 9 reads
(:mod:`~sopuli.driver.mariadb.admin`), ``information_schema.plugins`` and the
session's own ``SHOW GRANTS``. ``mysql.global_priv`` is never read: it holds
every account's stored value (#1785). ``SHOW GRANTS`` holds the run-as
account's own stored value; :func:`run_as_rights` keeps only the privileges
and where they apply.

**``PUBLIC``** is a role every account holds, always active. It is
``maintained_roles``, so ``roles_exact`` never revokes it, and a declared role
that ``PUBLIC`` reaches is refused, exit 9
(:class:`~sopuli.driver.mariadb.roles.PublicRoleError`).
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from sopuli.driver.mariadb import admin
from sopuli.driver.mariadb.password import SHAPES
from sopuli.driver.mariadb.roles import PublicRoleError, public_reach
from sopuli.driver.mysql import grants as grants_module
from sopuli.driver.mysql_family.accounts import Principal, current_user, same_host, split, text
from sopuli.driver.mysql_family.grant_tables import follow
from sopuli.driver.protocol import Cursor
from sopuli.provision import Observed, RoleGrantState

#: The accounts and roles whose user part matches one name by ``upper()``,
#: and every one whose user part is not ASCII, which Python compares instead:
#: the server's ``UPPER()`` and Python's differ outside ASCII.
SAME_NAME = (
    "select User, Host, is_role from mysql.user where upper(User) = upper(%s) "
    "or length(User) <> char_length(User)"
)

#: Every account, not a role, with this exact user part, at any host.
SAME_USER = "select User, Host from mysql.user where User = %s and is_role = 'N'"

#: The account's default role: empty where it has none.
DEFAULT_ROLE = "select default_role from mysql.user where User = %s and Host = %s"

#: The account's authentication plugin, a column the tool account's grant
#: names (`02-mariadb-privileges.md` §2.1).
PLUGIN = "select plugin from mysql.user where User = %s and Host = %s"

#: Whether the account holds the role with ``ADMIN OPTION``, by a direct grant.
#: A grant through another role is not counted, as on MySQL.
ADMIN_OPTION = (
    "select count(*) from mysql.roles_mapping where Role = %s and User = %s "
    "and Host = %s and Admin_option = 'Y'"
)

#: Whether an authentication plugin is loaded. ``ed25519`` is not, on a new
#: server, and a create that names it fails, ``1524`` (UA4).
PLUGIN_ACTIVE = (
    "select count(*) from information_schema.plugins where plugin_name = %s "
    "and plugin_type = 'AUTHENTICATION' and plugin_status = 'ACTIVE'"
)

#: The longest user part the server keeps, in characters: the view's ``User``
#: is ``char(128)`` on 10.11.19 to 12.3.3.
USER_CHARACTERS = 128

#: How many of a role's global privileges a refusal names.
SHOWN = 3

#: ``ALL PRIVILEGES``, as ``SHOW GRANTS`` prints it.
ALL = "ALL PRIVILEGES"


@dataclass(frozen=True)
class RunAsRights:
    """What the run-as session may do for `user apply`, from its own grants."""

    create_user: bool
    """``CREATE USER`` on ``*.*``: to create an account."""
    mysql_update: bool
    """``UPDATE`` on ``*.*`` or ``mysql.*``: to set another account's default
    role (#1786)."""


def run_as_rights(cursor: Cursor) -> RunAsRights:
    """The session's rights, from ``SHOW GRANTS``, which lists the account's
    own grants and those of its active role: the rights a statement it sends
    has. The ``IDENTIFIED BY PASSWORD`` part of a line is not kept."""
    cursor.execute(grants_module.OWN_GRANTS)
    parsed = [grants_module.parse(text(row[0])) for row in cursor.fetchall()]
    held = [grant for grant in parsed if grant is not None and grant.on is not None]

    def has(name: str, *on: str) -> bool:
        return any(g.on in on and (name in g.names() or ALL in g.names()) for g in held)

    return RunAsRights(
        create_user=has("CREATE USER", grants_module.GLOBAL),
        mysql_update=has("UPDATE", grants_module.GLOBAL, "mysql.*"),
    )


def _rows(cursor: Cursor, query: str, args: tuple[str, ...]) -> list[tuple[str, ...]]:
    cursor.execute(query, args)
    return [tuple(text(value) for value in row) for row in cursor.fetchall()]


def find_role(cursor: Cursor, role: str) -> list[str]:
    """The roles a declared name matches by ``upper()``. More than one is
    ambiguous (#1785)."""
    rows = _rows(cursor, SAME_NAME, (role,))
    return sorted(
        user for user, _, is_role in rows if is_role == "Y" and user.upper() == role.upper()
    )


def find_account(cursor: Cursor, account: str) -> Principal | None:
    """The declared account as the server spells it: the user exactly, the
    host without case. ``None`` where it does not exist."""
    user, host = split(account)
    found = (Principal(u, h) for u, h in _rows(cursor, SAME_USER, (user,)))
    return next((p for p in found if same_host(p.host, host)), None)


def held_roles(cursor: Cursor, account: Principal) -> list[str]:
    """The roles granted to the account directly, by name, sorted."""
    return sorted(role for role, _ in _rows(cursor, admin.ROLE_EDGES, (account.user, account.host)))


def default_role(cursor: Cursor, account: Principal) -> str:
    """The account's stored default role, or ``""``. Read raw, so a SQL
    ``NULL`` is no role and a role named ``None`` is that role."""
    cursor.execute(DEFAULT_ROLE, (account.user, account.host))
    row = cursor.fetchone()
    return "" if row is None or row[0] is None else text(row[0])


def account_plugin(cursor: Cursor, account: Principal) -> str | None:
    """The account's authentication plugin, or ``None`` where the row is gone."""
    cursor.execute(PLUGIN, (account.user, account.host))
    row = cursor.fetchone()
    return None if row is None or row[0] is None else text(row[0])


def direct_privileges(cursor: Cursor, account: Principal) -> tuple[str, ...]:
    """The global privileges granted to the account itself, read as check 9
    reads them: the ``*_priv`` columns of the ``mysql.user`` view. Reported,
    never changed (UC-4 §7.4)."""
    cursor.execute(admin.GLOBAL_ROW, (account.user, account.host))
    row = cursor.fetchone()
    return tuple(
        sorted(
            admin.privilege(column)
            for column, flag in zip(admin.VIEW_PRIV_COLUMNS, row or (), strict=False)
            if text(flag) == "Y"
        )
    )


def observe(cursor: Cursor, account: str) -> Observed:
    """``account`` on this server, found as :func:`find_account` finds it."""
    found = find_account(cursor, account)
    if found is None:
        return _observed(exists=False)
    stored = default_role(cursor, found)
    roles = tuple(RoleGrantState(role, role == stored) for role in held_roles(cursor, found))
    return _observed(
        exists=True,
        roles=roles,
        direct=direct_privileges(cursor, found),
        plugin=account_plugin(cursor, found),
    )


def _observed(
    *,
    exists: bool,
    roles: tuple[RoleGrantState, ...] = (),
    direct: tuple[str, ...] = (),
    plugin: str | None = None,
) -> Observed:
    return Observed(
        exists=exists,
        roles=roles,
        direct_privileges=direct,
        default_tablespace=None,
        temporary_tablespace=None,
        quotas=(),
        owns_segments=False,
        maintained_roles=frozenset({admin.PUBLIC.user}),
        profile=None,
        spelling_exact=False,
        grants_default=False,
        plugin=plugin,
    )


def missing(
    cursor: Cursor,
    *,
    roles: Iterable[str],
    revokes: Iterable[str],
    tablespaces: Iterable[str],
    rights: RunAsRights,
    target: str,
    declared_roles: Iterable[str] = (),
    sets_default: bool = False,
    plugin: str | None = None,
    create: str | None = None,
    account: str | None = None,
    declared: Iterable[str] = (),
) -> tuple[str, ...]:
    """What the server lacks for the run, one name each, in a fixed order.

    ``roles`` are the roles the run would grant, and ``declared_roles`` every
    role the entry declares, both matched by ``upper()``. ``revokes`` are the
    roles it would revoke, in the spelling the read gave. ``sets_default`` is
    whether the plan has a default-role step. ``plugin`` is the plugin a
    create names. ``create`` is the account the run would create, ``account``
    the existing one it would change, and ``declared`` every account the
    config declares on this target.

    The run-as account needs ``CREATE USER`` to create an account, ``ADMIN
    OPTION`` on each role it grants or revokes, and ``UPDATE`` on the
    ``mysql`` schema to set a default role (``19_user_apply_probe.py``, UA3,
    UA6; #1786). A grant of a role that does not exist is refused, ``1959``,
    so each role is read here first (UA4). A declared role guardrail 9 would
    count is named: UC-4 never hands one out. A role ``PUBLIC`` reaches raises
    :class:`~sopuli.driver.mariadb.roles.PublicRoleError`, exit 9.
    """
    found: list[str] = []
    wanted = sorted({r.upper(): r for r in declared_roles}.values(), key=str.upper)
    if len(wanted) > 1:
        found.append(
            f"roles {', '.join(wanted)}: a MariaDB account has one default role, so an "
            "entry declares one role; grant the others to it, and declare that one"
        )
    if create is not None:
        found += _create_problems(cursor, create, declared, plugin)
        if not rights.create_user:
            found.append("the run-as account: no CREATE USER (UC-4 §7.4)")
    revoked = sorted(set(revokes))
    if account is not None:
        found += _held_problems(cursor, account, wanted, revoked)
    stored = _stored_default(cursor, account)
    if (sets_default or (stored and stored in revoked)) and not rights.mysql_update:
        found.append(
            "the run-as account: no UPDATE on the mysql schema, which SET DEFAULT ROLE "
            "for another account needs (UC-4 §7.4, #1786)"
        )
    grants = sorted({r.upper(): r for r in roles}.values(), key=str.upper)
    me = Principal(*split(current_user(cursor))) if grants or revoked else None
    reach = public_reach(cursor) if grants else {}
    for role in grants:
        problem = _declared_problem(cursor, role, me=me, reach=reach, target=target)
        if problem is not None:
            found.append(problem)
    for role in revoked:
        if me is not None and not _admin_option(cursor, role, me):
            found.append(f"role {role}: {_NO_ADMIN}")
    for tablespace in sorted(set(tablespaces)):
        found.append(f"tablespace {tablespace}: user apply sets none on MariaDB")
    return tuple(found)


_NO_ADMIN = "the run-as account does not hold it WITH ADMIN OPTION"


def _stored_default(cursor: Cursor, account: str | None) -> str:
    if account is None:
        return ""
    found = find_account(cursor, account)
    return "" if found is None else default_role(cursor, found)


def _create_problems(
    cursor: Cursor, create: str, declared: Iterable[str], plugin: str | None
) -> list[str]:
    user, host = split(create)
    problems: list[str] = []
    if len(user) > USER_CHARACTERS:
        problems.append(
            f"account {create}: the user part is longer than {USER_CHARACTERS} "
            "characters, the longest MariaDB keeps"
        )
    if plugin is None:
        problems.append(
            f"account {create}: no `mariadb.plugin` names its plugin, a key an "
            "`applications:` or `personal_accounts:` entry takes (UC-4 §7.4)"
        )
    elif plugin not in SHAPES:
        problems.append(f"account {create}: user apply creates no account with {plugin}")
    elif not _plugin_active(cursor, plugin):
        problems.append(
            f"plugin {plugin}: not loaded on the server, so an account cannot use it; "
            f"INSTALL SONAME 'auth_{plugin}' loads it"
        )
    rows = _rows(cursor, SAME_NAME, (user,))
    others = sorted(
        f"{u}@{h}"
        for u, h, is_role in rows
        if is_role == "N" and u != user and u.upper() == user.upper()
    )
    if others:
        problems.append(
            f"account {create}: the server has {', '.join(others)}, whose user part differs "
            "only in case; user apply does not create a second account a DBA reads as the "
            "same name"
        )
    hosts = [host] + [h for u, h in map(split, declared) if u == user]
    elsewhere = sorted(
        f"{u}@{h}"
        for u, h in _rows(cursor, SAME_USER, (user,))
        if not any(same_host(h, x) for x in hosts)
    )
    if elsewhere:
        problems.append(
            f"account {create}: the server has {', '.join(elsewhere)}, which the config does "
            "not declare on this target; creating the account moves the logins of the "
            "clients its host matches more closely"
        )
    return problems


def _held_problems(
    cursor: Cursor, account: str, wanted: list[str], revoked: list[str]
) -> list[str]:
    """An existing account's own refusals: two held roles that differ only in
    case, and, under add-only, a default role that is an extra role, which
    setting the declared role would take out of effect (UC-4 §7.4)."""
    found = find_account(cursor, account)
    if found is None:
        return []
    problems: list[str] = []
    held = held_roles(cursor, found)
    by_key: dict[str, list[str]] = {}
    for role in held:
        by_key.setdefault(role.upper(), []).append(role)
    for same in (names for names in by_key.values() if len(names) > 1):
        problems.append(
            f"account {found}: holds {', '.join(same)}, whose names differ only in case"
        )
    stored = default_role(cursor, found)
    keys = {role.upper() for role in wanted}
    if wanted and stored in held and stored.upper() not in keys and stored not in revoked:
        problems.append(
            f"account {found}: its default role {stored} is not declared; setting the "
            "declared role would take it out of effect. Declare it, or set roles_exact"
        )
    return problems


def _declared_problem(
    cursor: Cursor, role: str, *, me: Principal | None, reach: dict[str, str], target: str
) -> str | None:
    """Why the declared ``role`` cannot be granted, or ``None``."""
    matches = find_role(cursor, role)
    if not matches:
        return f"role {role}"
    if len(matches) > 1:
        return f"role {role}: matches more than one role: {', '.join(matches)}"
    (spelled,) = matches
    if spelled in reach:
        raise PublicRoleError(spelled, through=reach[spelled], target=target)
    held = sorted(role_privileges(cursor, spelled))
    if held:
        more = f" and {len(held) - SHOWN} more" if len(held) > SHOWN else ""
        shown = ", ".join(held[:SHOWN])
        return f"role {spelled}: holds {shown}{more}, which guardrail check 9 refuses"
    if me is not None and not _admin_option(cursor, spelled, me):
        return f"role {spelled}: {_NO_ADMIN}"
    return None


def role_privileges(cursor: Cursor, role: str) -> frozenset[str]:
    """What guardrail 9 would find that an account gains by holding ``role``:
    the role's own privileges of :mod:`~sopuli.driver.mariadb.admin`'s kind,
    and those of each role granted to it, to the end. Not ``PUBLIC``'s, which
    every account holds already."""
    start = Principal(role, "")
    columns = admin.db_columns(cursor)
    found = set(admin.held_by(cursor, start, columns))
    below = follow(cursor, [start], admin.ROLE_EDGES)
    below.pop(start.key(), None)
    for inner in sorted(below.values()):
        found |= {f"{held} through {inner.user}" for held in admin.held_by(cursor, inner, columns)}
    return frozenset(found)


def _admin_option(cursor: Cursor, role: str, me: Principal) -> bool:
    cursor.execute(ADMIN_OPTION, (role, me.user, me.host))
    row = cursor.fetchone()
    return bool(row and row[0])


def _plugin_active(cursor: Cursor, plugin: str) -> bool:
    cursor.execute(PLUGIN_ACTIVE, (plugin,))
    row = cursor.fetchone()
    return bool(row and row[0])


# --------------------------------------------------------- the statements ---
# An account is named `user`@`host` and a role `role`, between backquotes:
# GRANT takes no bind values. The create is built in
# :mod:`sopuli.driver.mariadb.password`, beside the other statements that
# carry a value.


def _role_sql(role: str) -> str:
    return "`" + role.replace("`", "``") + "`"


def grant_role(role: str, account: Principal) -> str:
    return f"GRANT {_role_sql(role)} TO {account.sql()}"


def revoke_role(role: str, account: Principal) -> str:
    return f"REVOKE {_role_sql(role)} FROM {account.sql()}"


def set_default_role(role: str | None, account: Principal) -> str:
    """``SET DEFAULT ROLE <role> FOR …``, or ``NONE`` where ``role`` is
    ``None``: the account has one default role, and this replaces it."""
    named = "NONE" if role is None else _role_sql(role)
    return f"SET DEFAULT ROLE {named} FOR {account.sql()}"
