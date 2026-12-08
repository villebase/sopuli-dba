"""What `user apply` reads on MySQL and checks at plan time (UC-4 §7.3).
Tier 0.

Three jobs, the reads given a cursor so they run in tier 0 against a fake one:

* :func:`observe` reads one account into :class:`~sopuli.provision.Observed`,
  for the planner;
* :func:`missing` names what the server lacks for the run. The command
  refuses a target with anything missing at plan time, exit 5 (invariant 4);
* :func:`create_user`, :func:`grant_role`, :func:`revoke_role` and
  :func:`set_default_roles` build the statements the session sends.

**Names** follow #1773. The account is found as the config writes it: the
user exactly, the host without case, as the server compares them. A declared
role is matched by ``upper()``, and a role that two roles match is refused. A
create is refused where the server has an account whose user part differs only
in case, or the same user at a host the config does not declare on the target.

**What is read.** ``mysql.user``, ``mysql.role_edges``, ``mysql.default_roles``
and ``mysql.global_grants``, and for a declared role the grant tables
guardrail 9 reads (:mod:`~sopuli.driver.mysql.admin`). The run-as account
needs ``SELECT`` on each, the reads ``02-mysql-privileges.md`` §2.1 gives the
tool account and ``mysql.default_roles`` (§9). A role is not in effect at
logon until it is a default role, so ``default_roles`` decides whether the run
sets them.

**Mandatory roles.** The server gives every account the roles in
``@@global.mandatory_roles``, with no row in ``role_edges``. They are
``maintained_roles``, so ``roles_exact`` never revokes one. One set as a
default role has a ``default_roles`` row, and is read as a held default role,
so the run's ``SET DEFAULT ROLE``, which replaces the whole set, keeps it.
"""

from __future__ import annotations

from collections.abc import Iterable

from sopuli.driver.mysql import admin
from sopuli.driver.mysql.accounts import SUPPORTED_PLUGIN as PLUGIN
from sopuli.driver.mysql.roles import MEMBERS
from sopuli.driver.mysql_family.accounts import Principal, current_user, same_host, split, text
from sopuli.driver.mysql_family.grant_tables import follow
from sopuli.driver.protocol import Cursor, DriverError
from sopuli.exit_codes import ExitCode
from sopuli.provision import Observed, RoleGrantState

#: The accounts and roles whose user part matches one name by ``upper()``,
#: and every one whose user part is not ASCII, which Python compares instead:
#: the server's ``UPPER()`` and Python's differ outside ASCII.
SAME_NAME = (
    "select User, Host from mysql.user where upper(User) = upper(%s) "
    "or length(User) <> char_length(User)"
)

#: Every account with this exact user part, at any host.
SAME_USER = "select User, Host from mysql.user where User = %s"

#: The account's default roles.
DEFAULT_ROLES = (
    "select DEFAULT_ROLE_USER, DEFAULT_ROLE_HOST from mysql.default_roles "
    "where USER = %s and HOST = %s"
)

#: Whether the account holds the role ``WITH ADMIN OPTION``, by a direct grant.
#: A grant through another role is not counted, as on Oracle (UC-4 §7.1).
ADMIN_OPTION = (
    "select count(*) from mysql.role_edges where FROM_USER = %s and FROM_HOST = %s "
    "and TO_USER = %s and TO_HOST = %s and WITH_ADMIN_OPTION = 'Y'"
)

#: The longest user part the server keeps, in characters: ``mysql.user.User``
#: is ``char(32)``.
USER_CHARACTERS = 32

#: How many of a role's global privileges a refusal names.
SHOWN = 3


class MandatoryRoleDeclaredError(DriverError):
    """A declared role is in ``@@global.mandatory_roles``, or a mandatory role
    holds it. Every account holds it already, and ``roles_exact`` never
    revokes it. ``config``, exit 9: the fix is in the config (UC-4 §7.3)."""

    category = "config"
    exit_code = ExitCode.CONFIG_INVALID

    def __init__(self, role: str, *, through: str, target: str) -> None:
        how = "is" if role == through else f"is held by {through}, which is"
        super().__init__(
            f'target "{target}": the declared role "{role}" {how} in '
            "@@global.mandatory_roles, so every account holds it already",
            hint="remove it from the entry's `roles:`",
        )


def _named(rows: Iterable[tuple[object, ...]]) -> list[Principal]:
    return [Principal(text(user), text(host)) for user, host in rows]


def _same_name(cursor: Cursor, user: str) -> list[Principal]:
    """The accounts and roles whose user part is ``user`` by ``upper()``."""
    cursor.execute(SAME_NAME, (user,))
    return [p for p in _named(cursor.fetchall()) if p.user.upper() == user.upper()]


def find_role(cursor: Cursor, role: str) -> list[Principal]:
    """The roles a declared ``user@host`` matches: the user by ``upper()``,
    the host without case. More than one is ambiguous (#1773)."""
    user, host = split(role)
    return [p for p in _same_name(cursor, user) if same_host(p.host, host)]


def find_account(cursor: Cursor, account: str) -> Principal | None:
    """The declared account as the server spells it: the user exactly, the
    host without case. ``None`` where it does not exist."""
    user, host = split(account)
    cursor.execute(SAME_USER, (user,))
    return next((p for p in _named(cursor.fetchall()) if same_host(p.host, host)), None)


def direct_privileges(cursor: Cursor, account: Principal) -> tuple[str, ...]:
    """The global privileges granted to the account itself: the static ones
    in ``mysql.user`` and the dynamic ones in ``mysql.global_grants``. Reported,
    never changed (UC-4 §7.3)."""
    args = (account.user, account.host)
    cursor.execute(admin.GLOBAL_ROW, args)
    row = cursor.fetchone()
    found = [
        name
        for name, flag in zip(admin.PRIV_COLUMNS.values(), row or (), strict=False)
        if text(flag) == "Y"
    ]
    cursor.execute(admin.DYNAMIC, args)
    found += [text(priv) for (priv,) in cursor.fetchall()]
    return tuple(sorted(found))


def observe(cursor: Cursor, account: str) -> Observed:
    """``account`` on this server, found as :func:`find_account` finds it."""
    mandatory = admin.read_mandatory_roles(cursor)
    found = find_account(cursor, account)
    if found is None:
        return _observed(exists=False, mandatory=mandatory)
    args = (found.user, found.host)
    cursor.execute(admin.ROLE_EDGES, args)
    held = _named(cursor.fetchall())
    cursor.execute(DEFAULT_ROLES, args)
    defaults = {p.key() for p in _named(cursor.fetchall())}
    edges = {p.key() for p in held}
    # A mandatory role set as a default role has no role_edges row.
    held += [m for m in mandatory if m.key() in defaults and m.key() not in edges]
    roles = tuple(RoleGrantState(str(p), p.key() in defaults) for p in sorted(held))
    return _observed(
        exists=True,
        mandatory=mandatory,
        roles=roles,
        direct=direct_privileges(cursor, found),
    )


def _observed(
    *,
    exists: bool,
    mandatory: Iterable[Principal],
    roles: tuple[RoleGrantState, ...] = (),
    direct: tuple[str, ...] = (),
) -> Observed:
    return Observed(
        exists=exists,
        roles=roles,
        direct_privileges=direct,
        default_tablespace=None,
        temporary_tablespace=None,
        quotas=(),
        owns_segments=False,
        maintained_roles=frozenset(str(m) for m in mandatory),
        profile=None,
        spelling_exact=False,
        grants_default=False,
    )


def missing(
    cursor: Cursor,
    *,
    roles: Iterable[str],
    revokes: Iterable[str],
    tablespaces: Iterable[str],
    create_user: bool,
    role_admin: bool,
    target: str,
    create: str | None = None,
    account: str | None = None,
    declared: Iterable[str] = (),
) -> tuple[str, ...]:
    """What the server lacks for the run, one name each, in a fixed order.

    ``roles`` are the roles the run would grant, as the config declares them,
    matched by ``upper()``. ``revokes`` are the roles it would revoke, in the
    spelling the read gave. ``create_user`` and ``role_admin`` are the
    session's ``account_creation`` and ``role_admin`` capabilities. ``create``
    is the account the run would create, ``account`` the existing one it would
    change, and ``declared`` every account the config declares on this target.

    The run-as account needs ``CREATE USER`` to create an account and to set
    its default roles, and ``WITH ADMIN OPTION`` on each role it grants or
    revokes, or ``ROLE_ADMIN`` (``14_user_apply_probe.py``, UA3). A grant of a
    role that does not exist is refused with the same ``1227`` as one the
    account may not grant, so each role is read here first (UA4).

    A declared role guardrail 9 refuses, one that holds a global privilege, is
    named: UC-4 never hands one out. A mandatory role raises
    :class:`MandatoryRoleDeclaredError`, exit 9. A tablespace is named: MySQL
    has none to set. A profile is not: the verb names it for every account.
    """
    found: list[str] = []
    if create is not None:
        found += _create_problems(cursor, create, declared)
    if account is not None:
        found += _held_problems(cursor, account)
    grants = sorted({r.upper(): r for r in roles}.values(), key=str.upper)
    revoked = sorted(set(revokes))
    # A grant is followed by SET DEFAULT ROLE, which needs CREATE USER. A
    # revoke needs only the right to the role, also of a default role, whose
    # default the server drops with it (measured on 8.4.13, #1780).
    if (create is not None or grants) and not create_user:
        found.append("the run-as account: no CREATE USER (UC-4 §7.3)")
    me = Principal(*split(current_user(cursor))) if grants or revoked else None
    # Each role a mandatory role is or holds, with that mandatory role.
    through: dict[tuple[str, str], Principal] = {}
    for root in admin.read_mandatory_roles(cursor) if grants else ():
        for key in follow(cursor, [root], admin.ROLE_EDGES):
            through.setdefault(key, root)
    for role in grants:
        problem = _declared_problem(
            cursor, role, me=me, role_admin=role_admin, through=through, target=target
        )
        if problem is not None:
            found.append(problem)
    for role in revoked:
        held = Principal(*split(role))
        if me is not None and not role_admin and not _admin_option(cursor, held, me):
            found.append(f"role {held}: {_NO_ADMIN}")
    for tablespace in sorted(set(tablespaces)):
        found.append(f"tablespace {tablespace}: user apply sets none on MySQL")
    return tuple(found)


_NO_ADMIN = "no WITH ADMIN OPTION, and the run-as account has no ROLE_ADMIN"


def _create_problems(cursor: Cursor, create: str, declared: Iterable[str]) -> list[str]:
    user, host = split(create)
    problems: list[str] = []
    if len(user) > USER_CHARACTERS:
        problems.append(
            f"account {create}: the user part is longer than {USER_CHARACTERS} "
            "characters, the longest MySQL keeps"
        )
    others = sorted(p for p in _same_name(cursor, user) if p.user != user)
    if others:
        problems.append(
            f"account {create}: the server has {', '.join(map(str, others))}, whose user "
            "part differs only in case; user apply does not create a second account a DBA "
            "reads as the same name"
        )
    hosts = [host] + [h for u, h in map(split, declared) if u == user]
    cursor.execute(SAME_USER, (user,))
    elsewhere = [
        p for p in _named(cursor.fetchall()) if not any(same_host(p.host, h) for h in hosts)
    ]
    if elsewhere:
        problems.append(
            f"account {create}: the server has {', '.join(map(str, sorted(elsewhere)))}, "
            "which the config does not declare on this target; creating the account "
            "moves the logins of the clients its host matches more closely"
        )
    return problems


def _held_problems(cursor: Cursor, account: str) -> list[str]:
    found = find_account(cursor, account)
    if found is None:
        return []
    cursor.execute(MEMBERS, (found.user, found.host))
    holders = sorted(_named(cursor.fetchall()))
    if not holders:
        return []
    return [
        f"account {found}: held as a role by {', '.join(map(str, holders))}, which would "
        "gain every role user apply grants it"
    ]


def _declared_problem(
    cursor: Cursor,
    role: str,
    *,
    me: Principal | None,
    role_admin: bool,
    through: dict[tuple[str, str], Principal],
    target: str,
) -> str | None:
    """Why the declared ``role`` cannot be granted, or ``None``."""
    matches = find_role(cursor, role)
    if not matches:
        return f"role {role}"
    if len(matches) > 1:
        return f"role {role}: matches more than one role: {', '.join(map(str, sorted(matches)))}"
    (spelled,) = matches
    if spelled.key() in through:
        raise MandatoryRoleDeclaredError(
            str(spelled), through=str(through[spelled.key()]), target=target
        )
    held = sorted(role_privileges(cursor, spelled))
    if held:
        more = f" and {len(held) - SHOWN} more" if len(held) > SHOWN else ""
        shown = ", ".join(held[:SHOWN])
        return f"role {spelled}: holds {shown}{more}, which guardrail check 9 refuses"
    if me is not None and not role_admin and not _admin_option(cursor, spelled, me):
        return f"role {spelled}: {_NO_ADMIN}"
    return None


def role_privileges(cursor: Cursor, role: Principal) -> frozenset[str]:
    """What guardrail 9 would find that an account gains by holding ``role``:
    the role's own privileges of :mod:`~sopuli.driver.mysql.admin`'s kind, and
    those of each role granted to it, to the end. Not the mandatory roles,
    which :func:`~sopuli.driver.mysql.admin.global_privileges` follows: every
    account holds them already, so granting ``role`` adds none of them."""
    cursor.execute(admin.PARTIAL_REVOKES)
    row = cursor.fetchone()
    literal_db = bool(row and row[0] and int(row[0]))
    found = set(admin.held_by(cursor, role, literal_db=literal_db))
    below = follow(cursor, [role], admin.ROLE_EDGES)
    below.pop(role.key(), None)
    for inner in sorted(below.values()):
        inherited = admin.held_by(cursor, inner, literal_db=literal_db)
        found |= {f"{held} through {inner}" for held in inherited}
    return frozenset(found)


def _admin_option(cursor: Cursor, role: Principal, me: Principal) -> bool:
    cursor.execute(ADMIN_OPTION, (role.user, role.host, me.user, me.host))
    row = cursor.fetchone()
    return bool(row and row[0])


# --------------------------------------------------------- the statements ---
# Each names an account and a role as `user`@`host`, between backquotes
# (Principal.sql): GRANT and CREATE USER take no bind values.


def holds(cursor: Cursor, account: Principal, role: Principal) -> bool:
    """Whether ``account`` holds ``role`` by a direct grant, both as the
    server spells them. Read before a revoke and after a grant: the server
    answers a grant of a role already held, and a revoke of one not held,
    with success (``14_user_apply_probe.py``, UA4)."""
    cursor.execute(admin.ROLE_EDGES, (account.user, account.host))
    return role.key() in {p.key() for p in _named(cursor.fetchall())}


def create_user(account: Principal, stored: bytes) -> str:
    """``CREATE USER … IDENTIFIED WITH caching_sha2_password AS 0x…``, and no
    other attribute (UC-4 §7.3). ``stored`` must be a hash from
    :func:`~sopuli.driver.mysql.password.caching_sha2_hash`; anything else is
    refused, so a password cannot reach this statement by mistake
    (invariant 15)."""
    if not stored.startswith(b"$A$"):
        raise ValueError("refusing to send a value that is not a caching_sha2_password hash")
    return f"CREATE USER {account.sql()} IDENTIFIED WITH {PLUGIN} AS 0x{stored.hex()}"


def grant_role(role: Principal, account: Principal) -> str:
    return f"GRANT {role.sql()} TO {account.sql()}"


def revoke_role(role: Principal, account: Principal) -> str:
    return f"REVOKE {role.sql()} FROM {account.sql()}"


def set_default_roles(roles: Iterable[Principal], account: Principal) -> str:
    """``SET DEFAULT ROLE … TO …``, which replaces the account's whole set.
    ``roles`` is the full set, never empty: the planner names the declared
    roles and every kept role that is already default."""
    named = ", ".join(role.sql() for role in roles)
    if not named:
        raise ValueError("a default-role statement names at least one role")
    return f"SET DEFAULT ROLE {named} TO {account.sql()}"
