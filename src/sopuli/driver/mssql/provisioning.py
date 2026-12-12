"""What `user apply` reads on SQL Server, checks at plan time and sends
(UC-4 §7.5). Tier 0.

Three jobs, each given a cursor so it runs in tier 0 against a fake one:

* :func:`observe` reads one login into :class:`~sopuli.provision.Observed`,
  for the planner, its policy flags among it;
* :func:`missing` names what the server lacks for the run. The command refuses
  a target with anything missing at plan time, exit 5 (invariant 4);
* :func:`step` turns one planned step into the statements that run it, from
  the server's state read again: its own ``USE``, then ``CREATE USER`` or
  ``ALTER ROLE``, or, for the login's policy flags, ``ALTER LOGIN`` alone.
  The create, which carries the password's value, is
  :func:`~sopuli.driver.mssql.statements.create_login`.

**One login, several databases.** A login has a part in each database
``mssql.databases`` lists: a database user, mapped to it by SID, whatever
the user's name (#1790, S-D). A role is a database role, keyed
``<database>.<role>`` in the server's spelling of both, so add-only and
``roles_exact`` compare as on the other products (:mod:`sopuli.provision`).
Each database's catalog is read by its three-part name, so no read moves the
session; the run-as login needs a user in each listed database anyway
(``18_user_apply_probe.py``, RA1).

**Names** are matched by ``upper()``, as on PostgreSQL and MySQL (#1790,
S-A). A declared role that two roles match, possible only under a
case-sensitive collation, is refused, and so is a database name the config
lists that two databases match.

**What the run-as login needs** (RA1 to RA8): ``ALTER ANY LOGIN`` for the
login; in each listed database a user, ``ALTER ANY USER`` where the login has
no user yet, ``ALTER`` on each user-defined role it adds a member to or drops
one from, and membership of ``db_owner`` for a fixed role. To read the
roles and users it needs ``VIEW DEFINITION`` in each, or ``VIEW ANY
DEFINITION`` on the server, which implies it. Each right is read
as the server evaluates it, implied rights included, with
``HAS_PERMS_BY_NAME`` in the database's own context.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from sopuli.driver.mssql.admin import bracketed
from sopuli.driver.mssql.statements import quoted_name
from sopuli.driver.protocol import Cursor
from sopuli.provision import (
    POLICY_FLAGS,
    Action,
    ActionKind,
    Desired,
    Observed,
    RoleGrantState,
)

#: The roles guardrail check 4 refuses by name (#1790, S-H): each lets its
#: holder manage other users in the database.
REFUSED_ROLES = frozenset({"DB_OWNER", "DB_SECURITYADMIN", "DB_ACCESSADMIN"})

#: The database permissions check 4 refuses, as the server evaluates them:
#: ``CONTROL`` and ``ALTER`` on the database imply the three ``ALTER ANY``
#: (#1790, the review's Q3).
REFUSED_ON_DATABASE = (
    "CONTROL",
    "ALTER",
    "ALTER ANY USER",
    "ALTER ANY ROLE",
    "ALTER ANY APPLICATION ROLE",
)

#: The permissions on a database principal check 4 refuses: ``IMPERSONATE``,
#: and ``CONTROL``, which implies it.
REFUSED_ON_PRINCIPAL = ("CONTROL", "IMPERSONATE")

#: ``sys.database_permissions.class`` of the database and of a principal.
DATABASE_CLASS = 0
PRINCIPAL_CLASS = 4

#: The roles every database has that ``roles_exact`` never revokes:
#: ``public`` and the fixed roles.
FIXED = "type = 'R' AND (is_fixed_role = 1 OR name = 'public')"

#: The databases whose name matches one by ``upper()``, with what decides
#: whether a run can change one: its state, whether it is read-only, its
#: user access, whether it is in an Availability Group, and whether this
#: replica is the primary (#1790, S-C and S-G).
DATABASE = (
    "SELECT name, state_desc, is_read_only, user_access_desc, "
    "CASE WHEN replica_id IS NULL THEN 0 ELSE 1 END, "
    "CASE WHEN replica_id IS NULL THEN 1 "
    "ELSE ISNULL(sys.fn_hadr_is_primary_replica(name), 0) END "
    "FROM sys.databases WHERE upper(name) = upper(?)"
)

#: The server principals whose name matches one by ``upper()``, with the SID
#: and whether each is a server role rather than a login.
LOGIN = (
    "SELECT name, sid, CASE WHEN type = 'R' THEN 1 ELSE 0 END "
    "FROM sys.server_principals WHERE upper(name) = upper(?)"
)

#: A SQL login's two policy flags, and whether ``MUST_CHANGE`` is pending,
#: by its SID. A login of another type has no row: it has no flags.
FLAGS = (
    "SELECT is_policy_checked, is_expiration_checked, "
    "CAST(LOGINPROPERTY(name, 'IsMustChange') AS int) "
    "FROM sys.sql_logins WHERE sid = ?"
)

#: Whether a SQL login's password is expired, by its SID, as the server
#: evaluates it now: with ``CHECK_EXPIRATION`` on, against the maximum
#: password age of the host's or the domain's policy.
IS_EXPIRED = (
    "SELECT CAST(LOGINPROPERTY(name, 'IsExpired') AS int) FROM sys.sql_logins WHERE sid = ?"
)

#: Ends the trial's transaction, also where its ``ALTER LOGIN`` failed.
ROLLBACK = "IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION"

#: Why a login whose password the declared flags would expire is refused.
EXPIRES_AT_ONCE = (
    "turning CHECK_EXPIRATION on would expire its password at once: it is older than "
    "the maximum password age of the server's Windows policy (UC-4 §7.5)"
)

#: What to do about it.
EXPIRES_HINT = (
    "rotate the login's password first, with creds rotate or account reset-password, "
    "then run user apply again"
)

#: Whether the run-as login may create a login, and may see every login, as
#: the server evaluates both.
ALTER_ANY_LOGIN = "SELECT HAS_PERMS_BY_NAME(NULL, NULL, 'ALTER ANY LOGIN')"

#: Whether the run-as login can enter a database at all, asked before any
#: read of its catalog: without it, a three-part read is refused, ``916``.
HAS_ACCESS = "SELECT HAS_DBACCESS(?)"

#: ``sys.database_principals.principal_id`` of ``guest``.
GUEST_ID = 2
SEES_LOGINS = (
    "SELECT CASE WHEN HAS_PERMS_BY_NAME(NULL, NULL, 'ALTER ANY LOGIN') = 1 "
    "OR HAS_PERMS_BY_NAME(NULL, NULL, 'VIEW ANY DEFINITION') = 1 THEN 1 ELSE 0 END"
)

#: What the run-as login may do in one database, read in that database's
#: context: create a user, whether it is a member of ``db_owner``, and
#: whether it may see every principal there. Without ``VIEW DEFINITION`` the
#: catalog shows a login only the principals it owns or holds a right on, so a
#: role or a user would read as missing (measured on 16.0.4325.4, #1793).
#: The last column is whether it entered as a user rather than as ``guest``:
#: a ``sysadmin`` login enters as ``dbo``, and a login can enter through a
#: Windows group's user, so its own SID is not what decides.
#: Each name is passed through ``QUOTENAME``: ``HAS_PERMS_BY_NAME`` parses
#: its first argument as a name that may have parts, so a bare name with a
#: ``.``, a ``[`` or a space would read as another securable.
_IN_DATABASE = (
    "SELECT HAS_PERMS_BY_NAME(QUOTENAME(DB_NAME()), ''DATABASE'', ''ALTER ANY USER''), "
    "IS_ROLEMEMBER(''db_owner''), "
    "HAS_PERMS_BY_NAME(QUOTENAME(DB_NAME()), ''DATABASE'', ''VIEW DEFINITION''), "
    f"CASE WHEN DATABASE_PRINCIPAL_ID() = {GUEST_ID} THEN 0 ELSE 1 END"
)

#: Whether the run-as login may change one role's members, read in the
#: role's database.
_ALTER_ROLE = "SELECT HAS_PERMS_BY_NAME(QUOTENAME(@role), ''ROLE'', ''ALTER'')"


def user_query(database: str) -> str:
    """The login's user in ``database``, by SID."""
    return (
        "SELECT principal_id, name "
        f"FROM {bracketed(database)}.sys.database_principals WHERE sid = ?"
    )


def same_name_query(database: str) -> str:
    """The principals in ``database`` whose name matches one by ``upper()``."""
    return (
        "SELECT name, sid "
        f"FROM {bracketed(database)}.sys.database_principals WHERE upper(name) = upper(?)"
    )


def held_query(database: str) -> str:
    """The roles one principal of ``database`` is a direct member of."""
    db = bracketed(database)
    return (
        "SELECT r.principal_id, r.name "
        f"FROM {db}.sys.database_role_members AS m "
        f"JOIN {db}.sys.database_principals AS r ON r.principal_id = m.role_principal_id "
        "WHERE m.member_principal_id = ?"
    )


def fixed_query(database: str) -> str:
    return f"SELECT name FROM {bracketed(database)}.sys.database_principals WHERE {FIXED}"


def role_query(database: str) -> str:
    """The roles of ``database`` whose name matches one by ``upper()``."""
    return (
        "SELECT principal_id, name, is_fixed_role "
        f"FROM {bracketed(database)}.sys.database_principals "
        "WHERE type = 'R' AND upper(name) = upper(?)"
    )


def direct_query(database: str) -> str:
    """The permissions granted to one principal of ``database``, but
    ``CONNECT``, which every user has (#1790, S-F)."""
    return (
        "SELECT permission_name, class_desc "
        f"FROM {bracketed(database)}.sys.database_permissions "
        "WHERE grantee_principal_id = ? AND state IN ('G', 'W') "
        "AND permission_name <> 'CONNECT'"
    )


def refused_query(database: str) -> str:
    """The permissions check 4 refuses that one principal of ``database`` holds."""
    on_database = ", ".join(f"'{p}'" for p in REFUSED_ON_DATABASE)
    on_principal = ", ".join(f"'{p}'" for p in REFUSED_ON_PRINCIPAL)
    return (
        "SELECT permission_name, class_desc "
        f"FROM {bracketed(database)}.sys.database_permissions "
        "WHERE grantee_principal_id = ? AND state IN ('G', 'W') AND ("
        f"(class = {DATABASE_CLASS} AND permission_name IN ({on_database})) OR "
        f"(class = {PRINCIPAL_CLASS} AND permission_name IN ({on_principal})))"
    )


def in_database_query(database: str) -> str:
    """:data:`_IN_DATABASE`, run in ``database``'s context."""
    return f"EXEC {bracketed(database)}.sys.sp_executesql N'{_IN_DATABASE}'"


def alter_role_query(database: str) -> str:
    """:data:`_ALTER_ROLE`, run in ``database``'s context, the role bound."""
    return (
        f"EXEC {bracketed(database)}.sys.sp_executesql N'{_ALTER_ROLE}', "
        "N'@role sysname', @role = ?"
    )


@dataclass(frozen=True)
class Database:
    """One row of :data:`DATABASE`."""

    name: str
    state: str
    read_only: bool
    user_access: str
    in_group: bool
    primary: bool

    def refusal(self) -> str | None:
        """Why a run cannot change this database, or ``None`` (#1790, S-C)."""
        if self.state != "ONLINE":
            return f"is {self.state}, not ONLINE"
        if self.read_only:
            return "is read-only"
        if self.user_access != "MULTI_USER":
            return f"is in {self.user_access} mode, not MULTI_USER"
        if not self.primary:
            return "is on a replica that is not the primary"
        return None


def _text(value: object) -> str:
    return "" if value is None else str(value)


def _databases(cursor: Cursor, name: str) -> list[Database]:
    """The databases the server matches to ``name`` by its own ``upper()``.
    Its rows are taken as they come: Python's ``upper()`` differs from the
    server's for some letters, such as ``ß``."""
    cursor.execute(DATABASE, (name,))
    return [
        Database(_text(n), _text(s), bool(ro), _text(ua), bool(g), bool(p))
        for n, s, ro, ua, g, p in cursor.fetchall()
    ]


def _enters(cursor: Cursor, database: str) -> bool:
    """Whether the run-as login can enter ``database``, asked before its
    catalog is read."""
    cursor.execute(HAS_ACCESS, (database,))
    row = cursor.fetchone()
    return bool(row and row[0])


def _same_name(cursor: Cursor, account: str) -> list[tuple[str, bytes, bool]]:
    """The server principals whose name is ``account`` by ``upper()``, each
    with its SID and whether it is a server role."""
    cursor.execute(LOGIN, (account,))
    return [(_text(n), bytes(sid), bool(role)) for n, sid, role in cursor.fetchall()]


def _login(cursor: Cursor, account: str) -> tuple[str, bytes] | None:
    """The login's name as the server spells it, and its SID, where exactly
    one login matches."""
    logins = [(name, sid) for name, sid, role in _same_name(cursor, account) if not role]
    return logins[0] if len(logins) == 1 else None


def expires_at_once(cursor: Cursor, login: str, sid: bytes, desired: Desired) -> bool:
    """Whether setting ``desired``'s flags would expire the login's password
    the moment they are set.

    The server takes the maximum password age from the Windows policy, which
    no catalog view shows, so the flags are tried instead: ``ALTER LOGIN``
    in a transaction, a read of ``IsExpired``, and a rollback (#1814). The
    server accepts ``ALTER LOGIN`` in a user transaction, and the rollback
    restores the flags; that ``IsExpired`` reads 1 inside the transaction
    for an aged password is ``20_password_age_probe.py``'s PA5, not run
    yet. Without the
    trial, a password older than that age is expired at once and the login
    is refused, ``18487``, with no error at the ``ALTER LOGIN`` (PA3). The
    trial needs ``ALTER ANY LOGIN``, as the step does, and a server audit
    may record its ``ALTER LOGIN``, also on ``--dry-run``.

    Only ``CHECK_EXPIRATION`` turned on can expire a password, so any other
    change is not tried."""
    if not desired.check_expiration:
        return False
    cursor.execute("BEGIN TRANSACTION")
    try:
        cursor.execute(alter_flags(login, check_policy=desired.check_policy, check_expiration=True))
        cursor.execute(IS_EXPIRED, (sid,))
        row = cursor.fetchone()
    finally:
        cursor.execute(ROLLBACK)
    return bool(row and row[0])


@dataclass(frozen=True)
class Flags:
    """A SQL login's ``CHECK_POLICY`` and ``CHECK_EXPIRATION``, and whether
    ``MUST_CHANGE`` is pending."""

    check_policy: bool
    check_expiration: bool
    must_change: bool | None
    """``None`` where ``IsMustChange`` could not be read."""

    @property
    def may_be_pending(self) -> bool:
        """``MUST_CHANGE`` could not be read, and may be pending: it holds
        both flags on (``19_login_flags_probe.py``, FL5), so a login with
        either off has none to refuse a change with ``15128``."""
        return self.must_change is None and self.check_policy and self.check_expiration


def _flags(cursor: Cursor, sid: bytes) -> Flags | None:
    """The login's flags, or ``None`` for a login that is not a SQL login.
    A session that sees the login reads ``IsMustChange`` too, with ``ALTER
    ANY LOGIN`` or ``VIEW ANY DEFINITION`` (``19_login_flags_probe.py``,
    FL5, FL6). A ``NULL`` there is kept as unknown, and the step refuses
    it as it refuses a pending one: the server refuses a flag turned off
    while it is pending, ``15128``."""
    cursor.execute(FLAGS, (sid,))
    row = cursor.fetchone()
    if row is None:
        return None
    policy, expiration, must_change = row
    return Flags(bool(policy), bool(expiration), None if must_change is None else bool(must_change))


def _listed(databases: Iterable[str]) -> list[str]:
    """``databases`` once each by ``upper()``, in the config's order."""
    seen: set[str] = set()
    names: list[str] = []
    for name in databases:
        if name.upper() not in seen:
            seen.add(name.upper())
            names.append(name)
    return names


def _user(cursor: Cursor, database: str, sid: bytes) -> tuple[int, str] | None:
    cursor.execute(user_query(database), (sid,))
    row = cursor.fetchone()
    return (int(row[0]), _text(row[1])) if row else None


def key(database: str, role: str) -> str:
    """A role's key, ``<database>.<role>``."""
    return f"{database}.{role}"


def split_key(subject: str) -> tuple[str, str]:
    """A key's database and role. A listed database never holds a ``.``
    (#1794), so the first one ends it."""
    database, _, role = subject.partition(".")
    return database, role


def observe(cursor: Cursor, account: str, databases: Sequence[str]) -> Observed:
    """``account`` on this server: its user in each listed database, the
    roles that user is a member of, and its permissions there. A database
    that does not exist, that two databases match, that a run cannot change
    or that the run-as login cannot enter is read as holding nothing, and
    its catalog is not read, which the server would refuse; :func:`missing`
    names it."""
    login = _login(cursor, account)
    if login is None:
        return _observed(exists=False)
    sid = login[1]
    flags = _flags(cursor, sid)
    users: set[str] = set()
    roles: list[RoleGrantState] = []
    fixed: set[str] = set()
    direct: list[str] = []
    for listed in _listed(databases):
        found = _databases(cursor, listed)
        if len(found) != 1 or found[0].refusal() is not None:
            continue
        name = found[0].name
        if not _enters(cursor, name):
            continue
        cursor.execute(fixed_query(name))
        fixed |= {key(name, _text(r)) for (r,) in cursor.fetchall()}
        user = _user(cursor, name, sid)
        if user is None:
            continue
        users.add(name.upper())
        principal_id, _ = user
        cursor.execute(held_query(name), (principal_id,))
        roles += [RoleGrantState(key(name, _text(r)), True) for _, r in cursor.fetchall()]
        cursor.execute(direct_query(name), (principal_id,))
        direct += [f"{name}: {_text(p)} on {_text(c)}" for p, c in cursor.fetchall()]
    return _observed(
        exists=True,
        roles=tuple(sorted(roles, key=lambda r: r.role)),
        direct=tuple(sorted(direct)),
        maintained=frozenset(fixed),
        users=frozenset(users),
        flags=flags,
    )


def _observed(
    *,
    exists: bool,
    roles: tuple[RoleGrantState, ...] = (),
    direct: tuple[str, ...] = (),
    maintained: frozenset[str] = frozenset(),
    users: frozenset[str] = frozenset(),
    flags: Flags | None = None,
) -> Observed:
    return Observed(
        exists=exists,
        roles=roles,
        direct_privileges=direct,
        default_tablespace=None,
        temporary_tablespace=None,
        quotas=(),
        owns_segments=False,
        maintained_roles=maintained,
        profile=None,
        default_role_step=False,
        spelling_exact=False,
        users=users,
        check_policy=None if flags is None else flags.check_policy,
        check_expiration=None if flags is None else flags.check_expiration,
        must_change=False if flags is None else flags.must_change,
    )


def missing(
    cursor: Cursor,
    *,
    account: str,
    desired: Desired,
    grants: Iterable[str],
    revokes: Iterable[str],
    create: bool,
    tablespaces: Iterable[str] = (),
    flags: bool = False,
    trial: bool = True,
) -> tuple[str, ...]:
    """What the server lacks for the run, one name each, in a fixed order.

    ``grants`` are the keys the run would grant, as the config declares
    them, and ``revokes`` those it would revoke, in the server's spelling.
    ``create`` is whether the run creates the login, and ``flags`` whether
    the plan sets an existing login's policy flags: not where it found them
    as declared, ``MUST_CHANGE`` pending, or the vault's record holding them.
    ``trial`` is whether the session may try the flags
    (:func:`expires_at_once`): not in a session found read-only, which the
    plan refuses anyway.
    """
    found: list[str] = []
    if create:
        found += _create_problems(cursor, account)
    login = None if create else _login(cursor, account)
    sid = None if login is None else login[1]
    if not create and login is None:
        # The plan read the login. The catalog shows a login only to one with
        # a right on it, so either the run-as login lacks that right, or the
        # login was dropped since, or another login now matches it.
        cursor.execute(SEES_LOGINS)
        row = cursor.fetchone()
        if row and row[0]:
            return (
                f"login {account}: not found, or more than one login matches it; "
                "run user apply again",
            )
        return (
            f"login {account}: the run-as login cannot see it; it needs ALTER ANY LOGIN "
            "or VIEW ANY DEFINITION",
        )
    if flags and login is not None:
        found += _flags_problems(cursor, account, login, desired if trial else None)
    listed: dict[str, Database] = {}
    for name in _listed(desired.databases):
        problem, database = _database_problem(cursor, name, sid=sid, account=account)
        if problem is not None:
            found.append(problem)
        if database is not None:
            listed[database.name.upper()] = database
    changed = sorted({k.upper(): k for k in grants}.values(), key=str.upper)
    for subject in changed:
        found += _grant_problems(cursor, subject, listed)
    for subject in sorted(set(revokes)):
        found += _revoke_problems(cursor, subject, listed)
    for tablespace in sorted(set(tablespaces)):
        found.append(f"tablespace {tablespace}: user apply sets none on SQL Server")
    return tuple(found)


def _flags_problems(
    cursor: Cursor, account: str, login: tuple[str, bytes], desired: Desired | None
) -> list[str]:
    """What the run lacks for the plan's ``policy_flags`` step. It needs
    ALTER ANY LOGIN, and a ``MUST_CHANGE`` the session cannot read refuses
    it, since the server refuses a flag turned off while it is pending
    (``15128``). A login whose password the declared flags would expire at
    once is refused (:func:`expires_at_once`), where ``desired`` is given.
    A login that is no longer a SQL login is left to the step, which
    refuses it."""
    cursor.execute(ALTER_ANY_LOGIN)
    row = cursor.fetchone()
    if not (row and row[0]):
        return [
            "the run-as login: no ALTER ANY LOGIN, which a login's policy flags need (UC-4 §7.5)"
        ]
    name, sid = login
    flags = _flags(cursor, sid)
    if flags is None:
        return []
    if flags.may_be_pending:
        return [
            f"login {account}: whether MUST_CHANGE is pending could not be read, so its "
            "policy flags cannot be set (UC-4 §7.5)"
        ]
    if (
        desired is not None
        and not flags.check_expiration
        and expires_at_once(cursor, name, sid, desired)
    ):
        return [f"login {account}: {EXPIRES_AT_ONCE}; {EXPIRES_HINT}"]
    return []


def _create_problems(cursor: Cursor, account: str) -> list[str]:
    problems: list[str] = []
    cursor.execute(ALTER_ANY_LOGIN)
    row = cursor.fetchone()
    if not (row and row[0]):
        problems.append("the run-as login: no ALTER ANY LOGIN (UC-4 §7.5)")
    same = _same_name(cursor, account)
    exact = sorted(n for n, _, _ in same if n == account)
    others = sorted(n for n, _, _ in same if n != account)
    if exact:
        problems.append(
            f"login {account}: the server has a principal of that name already, a login "
            "made since the plan or a server role"
        )
    if others:
        problems.append(
            f"login {account}: the server has {', '.join(others)}, whose name differs only "
            "in case; user apply does not create a second login a DBA reads as the same name"
        )
    return problems


def _database_problem(
    cursor: Cursor, name: str, *, sid: bytes | None, account: str
) -> tuple[str | None, Database | None]:
    """Why the run cannot use the listed database ``name``, or ``None``, and
    the database where its roles can be read: exactly one matches, the run
    can change it, and the run-as login may see its principals."""
    found = _databases(cursor, name)
    if not found:
        return f"database {name}", None
    if len(found) > 1:
        names = ", ".join(sorted(d.name for d in found))
        return f"database {name}: matches more than one database: {names}", None
    (database,) = found
    refusal = database.refusal()
    if refusal is not None:
        return f"database {database.name}: {refusal} (UC-4 §7.5)", None
    if not _enters(cursor, database.name):
        return f"database {database.name}: the run-as login has no user there", None
    cursor.execute(in_database_query(database.name))
    rights = cursor.fetchone()
    if not (rights and rights[3]):
        return f"database {database.name}: the run-as login has no user there", None
    if not rights[2]:
        return (
            f"database {database.name}: the run-as login has no VIEW DEFINITION there, so "
            "it cannot read the roles and users",
            None,
        )
    if sid is not None and _user(cursor, database.name, sid) is not None:
        return None, database
    if database.in_group:
        return (
            f"database {database.name}: in an Availability Group, where a user created on "
            "the primary maps to no login after a failover (UC-4 §7.5)",
            database,
        )
    cursor.execute(same_name_query(database.name), (account,))
    taken = sorted(_text(n) for n, _ in cursor.fetchall())
    if taken:
        return (
            f"database {database.name}: has a user {taken[0]} mapped to another login, or to "
            "none; user apply does not create a second user",
            database,
        )
    if not rights[0]:
        return f"database {database.name}: the run-as login has no ALTER ANY USER", database
    return None, database


def _grant_problems(cursor: Cursor, subject: str, listed: dict[str, Database]) -> list[str]:
    name, role = split_key(subject)
    database = listed.get(name.upper())
    if database is None:
        # The database itself is named, or not listed; a role there is not read.
        return []
    cursor.execute(role_query(database.name), (role,))
    matches = [(int(i), _text(n), bool(f)) for i, n, f in cursor.fetchall()]
    if not matches:
        return [f"role {key(database.name, role)}"]
    if len(matches) > 1:
        names = ", ".join(sorted(key(database.name, n) for _, n, _ in matches))
        return [f"role {key(database.name, role)}: matches more than one role: {names}"]
    ((principal_id, spelled, is_fixed),) = matches
    shown = key(database.name, spelled)
    refused = _check4(cursor, database.name, principal_id, spelled)
    if refused is not None:
        return [f"role {shown}: {refused}, which guardrail check 4 refuses"]
    return _right_to_change(cursor, database.name, spelled, fixed=is_fixed, shown=shown)


def _revoke_problems(cursor: Cursor, subject: str, listed: dict[str, Database]) -> list[str]:
    name, role = split_key(subject)
    database = listed.get(name.upper())
    if database is None:
        return []
    cursor.execute(role_query(database.name), (role,))
    rows = [bool(f) for _, n, f in cursor.fetchall() if _text(n) == role]
    if not rows:
        # Dropped since the read: the membership went with it, so the revoke
        # has nothing to do and the step issues nothing.
        return []
    return _right_to_change(cursor, database.name, role, fixed=rows[0], shown=subject)


def _right_to_change(
    cursor: Cursor, database: str, role: str, *, fixed: bool, shown: str
) -> list[str]:
    """Whether the run-as login may add a member to ``role`` or drop one: a
    fixed role needs ``db_owner`` (RA8), any other ``ALTER`` on it."""
    if fixed:
        cursor.execute(in_database_query(database))
        row = cursor.fetchone()
        if row and row[1]:
            return []
        return [f"role {shown}: a fixed role, and the run-as login is not a member of db_owner"]
    cursor.execute(alter_role_query(database), (role,))
    row = cursor.fetchone()
    if row and row[0]:
        return []
    return [f"role {shown}: the run-as login has no ALTER on it"]


def _check4(cursor: Cursor, database: str, principal_id: int, role: str) -> str | None:
    """What makes ``role`` one check 4 refuses: a refused role it is or is a
    member of, at any depth, or a refused permission one of them holds."""
    seen: dict[int, str] = {principal_id: role}
    queue = [principal_id]
    while queue:
        current = queue.pop()
        cursor.execute(held_query(database), (current,))
        for parent_id, parent in cursor.fetchall():
            if int(parent_id) not in seen:
                seen[int(parent_id)] = _text(parent)
                queue.append(int(parent_id))
    for current, name in sorted(seen.items(), key=lambda item: item[1]):
        through = "" if current == principal_id else f" through {name}"
        if name.upper() in REFUSED_ROLES:
            return f"is {name}" if current == principal_id else f"is a member of {name}"
        cursor.execute(refused_query(database), (current,))
        held = sorted(f"{_text(p)} on {_text(c)}" for p, c in cursor.fetchall())
        if held:
            return f"holds {held[0]}{through}"
    return None


class ChangedSinceReadError(Exception):
    """The server changed after the plan read it, so a step cannot run as
    planned. The message names what changed. ``hint`` replaces the advice to
    run again where a new run would be refused the same way."""

    def __init__(self, message: str, *, hint: str | None = None) -> None:
        super().__init__(message)
        self.hint = hint


#: Why a run again does not help a login whose ``MUST_CHANGE`` is pending.
MUST_CHANGE_KEPT = (
    "the server refuses to turn a flag off until the login's owner changes the password at "
    "the next logon (15128); the flags stay as they are until then, and a later run sets them"
)


@dataclass(frozen=True)
class Step:
    """One planned step as the server's state now has it: the database whose
    ``USE`` comes first, as the server spells it, and the statement. A step
    on the login itself has no database, and sends no ``USE``."""

    database: str | None
    statement: str


def use(database: str) -> str:
    """``USE``, sent as a batch of its own (RA3)."""
    return f"USE {bracketed(database)}"


def create_user(user: str, login: str) -> str:
    """The login's user, with ``dbo`` its default schema (#1790, S-E)."""
    return (
        f"CREATE USER {quoted_name(user)} FOR LOGIN {quoted_name(login)} "
        "WITH DEFAULT_SCHEMA = [dbo]"
    )


def add_member(role: str, user: str) -> str:
    return f"ALTER ROLE {bracketed(role)} ADD MEMBER {quoted_name(user)}"


def drop_member(role: str, user: str) -> str:
    return f"ALTER ROLE {bracketed(role)} DROP MEMBER {quoted_name(user)}"


def alter_flags(login: str, *, check_policy: bool, check_expiration: bool) -> str:
    """Both policy flags in one statement. Expiration on with the policy off
    is refused when the config loads, and the server refuses it too."""
    if check_expiration and not check_policy:
        raise ValueError("CHECK_EXPIRATION = ON needs CHECK_POLICY = ON")
    return (
        f"ALTER LOGIN {quoted_name(login)} WITH "
        f"CHECK_POLICY = {'ON' if check_policy else 'OFF'}, "
        f"CHECK_EXPIRATION = {'ON' if check_expiration else 'OFF'}"
    )


def spelled_database(cursor: Cursor, name: str) -> str:
    """The one database ``name`` matches, as the server spells it, for the
    create's ``DEFAULT_DATABASE``: under a case-sensitive collation the
    config's spelling may name no database. Raises
    :class:`ChangedSinceReadError` where none or several match now."""
    found = _databases(cursor, name)
    if len(found) != 1:
        raise ChangedSinceReadError(
            f"database {name}: not found, or more than one database matches it"
        )
    return found[0].name


def _flags_step(cursor: Cursor, login: str, sid: bytes, desired: Desired | None) -> Step | None:
    """The ``policy_flags`` step: ``ALTER LOGIN`` with the declared flags,
    or ``None`` where the login has them by now."""
    if desired is None:
        raise ValueError("the policy_flags step needs the declared flags")
    flags = _flags(cursor, sid)
    if flags is None:
        raise ChangedSinceReadError(f"login {login}: not a SQL login, so it has no policy flags")
    if (flags.check_policy, flags.check_expiration) == (
        desired.check_policy,
        desired.check_expiration,
    ):
        return None
    if flags.may_be_pending:
        raise ChangedSinceReadError(
            f"login {login}: whether MUST_CHANGE is pending could not be read, so its "
            "policy flags are kept",
            hint="give the run-as login ALTER ANY LOGIN, which reads it (UC-4 §7.5)",
        )
    if flags.must_change:
        raise ChangedSinceReadError(
            f"login {login}: MUST_CHANGE is pending, so its policy flags are kept",
            hint=MUST_CHANGE_KEPT,
        )
    if not flags.check_expiration and expires_at_once(cursor, login, sid, desired):
        raise ChangedSinceReadError(f"login {login}: {EXPIRES_AT_ONCE}", hint=EXPIRES_HINT)
    return Step(
        None,
        alter_flags(
            login, check_policy=desired.check_policy, check_expiration=desired.check_expiration
        ),
    )


def step(
    cursor: Cursor, account: str, action: Action, desired: Desired | None = None
) -> Step | None:
    """The statement that runs ``action`` for ``account``, read from the
    server now, or ``None`` where its target state holds already.

    The server's answer does not say what changed: it takes an add of a
    member already in a role and a drop of one not in it, and answers a role
    that does not exist as it answers one the run-as login may not change,
    ``15151`` (RA3, RA4). So the state is read before each step:

    * a ``create_user`` in a database where the login has a user by now
      sends nothing;
    * a ``grant`` names the declared role and the login's user, each as the
      server spells it, and sends nothing where the user is a member by now;
    * a ``revoke`` names the role as the plan read it, and sends nothing
      where the user is no longer a member of it;
    * a ``policy_flags`` attribute sets both of ``desired``'s flags in one
      ``ALTER LOGIN``, with no database, and sends nothing where the login
      has them by now. A login with ``MUST_CHANGE`` pending by now is
      refused, since the server refuses either flag off then (#1790, Q2).

    Raises :class:`ChangedSinceReadError` for a login, database, role or
    user that is gone or ambiguous since the plan, and for each refusal the
    plan-time check makes that holds by now: a database the run can no
    longer change, or the run-as login can no longer enter as a user or
    read, asked before its catalog is read; a ``create_user`` in an
    Availability Group; and a role check 4 refuses.
    """
    logins = [(name, sid) for name, sid, role in _same_name(cursor, account) if not role]
    if len(logins) != 1:
        raise ChangedSinceReadError(
            f"login {account}: not found, or more than one login matches it"
        )
    ((login, sid),) = logins
    if action.kind is ActionKind.ATTRIBUTE and action.subject == POLICY_FLAGS:
        return _flags_step(cursor, login, sid, desired)
    if action.kind is ActionKind.CREATE_USER:
        listed, role = action.subject, ""
    elif action.kind in (ActionKind.GRANT, ActionKind.REVOKE):
        listed, role = split_key(action.subject)
    else:
        raise ValueError(f"no SQL Server statement for the action {action}")
    found = _databases(cursor, listed)
    if len(found) != 1:
        raise ChangedSinceReadError(
            f"database {listed}: not found, or more than one database matches it"
        )
    database = found[0].name
    refusal = found[0].refusal()
    if refusal is not None:
        raise ChangedSinceReadError(f"database {database}: {refusal}")
    no_user = f"database {database}: the run-as login has no user there"
    if not _enters(cursor, database):
        raise ChangedSinceReadError(no_user)
    cursor.execute(in_database_query(database))
    rights = cursor.fetchone()
    if not (rights and rights[3]):
        raise ChangedSinceReadError(no_user)
    if not rights[2]:
        raise ChangedSinceReadError(
            f"database {database}: the run-as login has no VIEW DEFINITION there, so it "
            "cannot read the roles and users"
        )
    user = _user(cursor, database, sid)
    if action.kind is ActionKind.CREATE_USER:
        if user is not None:
            return None
        if found[0].in_group:
            raise ChangedSinceReadError(
                f"database {database}: in an Availability Group, where a user created on "
                "the primary maps to no login after a failover (UC-4 §7.5)"
            )
        return Step(database, create_user(login, login))
    if user is None:
        if action.kind is ActionKind.REVOKE:
            return None
        raise ChangedSinceReadError(f"database {database}: login {login} has no user there")
    user_id, user_name = user
    cursor.execute(held_query(database), (user_id,))
    held = {int(i): _text(n) for i, n in cursor.fetchall()}
    if action.kind is ActionKind.REVOKE:
        return Step(database, drop_member(role, user_name)) if role in held.values() else None
    cursor.execute(role_query(database), (role,))
    roles = [(int(i), _text(n)) for i, n, _ in cursor.fetchall()]
    if len(roles) != 1:
        raise ChangedSinceReadError(
            f"role {action.subject}: not found, or more than one role matches it"
        )
    ((role_id, spelled),) = roles
    if role_id in held:
        return None
    reason = _check4(cursor, database, role_id, spelled)
    if reason is not None:
        raise ChangedSinceReadError(
            f"role {database}.{spelled}: {reason}, which guardrail check 4 refuses"
        )
    return Step(database, add_member(spelled, user_name))
