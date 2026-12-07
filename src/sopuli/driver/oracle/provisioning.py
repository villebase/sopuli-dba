"""What `user apply` reads on Oracle, and what it checks at plan time (UC-4 §7.1).

Two jobs, both reads, both given a cursor so they are tier 0 with a fake one:

* :func:`observe` reads one account into :class:`~sopuli.provision.Observed`,
  for the planner;
* :func:`missing` names what the target lacks for the run: a role, a profile,
  a tablespace, or the right to grant a role. The command refuses a target
  with anything missing at plan time, exit 5 (invariant 4).

The session runs these as the run-as account, never as the service account
(`02-oracle-privileges.md` §10), so a view that cannot be read names that
account's grant. Names are bound upper-cased, never interpolated: a role,
tablespace or profile name in the config means the one Oracle stores for its
unquoted spelling, as :func:`~sopuli.driver.oracle.accounts.resolve_profile`
reads one.

The roles are read from ``DBA_ROLE_PRIVS`` here rather than through
:data:`~sopuli.driver.oracle.grants.ROLE_GRANTS_QUERY`, because the planner
needs whether a grant is common, which that query does not read.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from sopuli.config.model import Quota
from sopuli.driver.oracle.accounts import (
    ADMIN_ROLES,
    PROFILE_NAME_QUERY,
    DictionaryUnreadableError,
    RolesUnreadableError,
    roles_held,
)
from sopuli.driver.oracle.errors import from_error
from sopuli.driver.oracle.statements import (
    Identifier,
    Statement,
    alter_user_attributes,
    alter_user_profile,
    grant_role,
    revoke_role,
)
from sopuli.driver.protocol import Cursor, DriverError, Scope, UnsupportedCapabilityError
from sopuli.provision import Action, ActionKind, Observed, RoleGrantState

#: The account's tablespaces and profile: (username, default_tablespace,
#: temporary_tablespace, profile).
USER_QUERY = (
    "select username, default_tablespace, temporary_tablespace, profile "
    "from dba_users where username = :name"
)

#: The roles granted directly: (granted_role, default_role, common). Tried in
#: order, and the next one is asked only where the server answers
#: ``ORA-00904``: ``INHERITED`` marks a common grant seen from a PDB on a
#: release that has the column, ``COMMON`` is the older column, and a release
#: with neither has no containers, so no grant there is common.
ROLE_PRIVS_QUERIES = (
    "select granted_role, default_role, "
    "case when common = 'YES' or inherited = 'YES' then 'YES' else 'NO' end "
    "from dba_role_privs where grantee = :name",
    "select granted_role, default_role, common from dba_role_privs where grantee = :name",
    "select granted_role, default_role, 'NO' from dba_role_privs where grantee = :name",
)

#: The system privileges granted directly, which the run reports and never revokes.
SYS_PRIVS_QUERY = "select privilege from dba_sys_privs where grantee = :name"

#: The quotas: (tablespace_name, max_bytes). ``-1`` is unlimited.
QUOTAS_QUERY = "select tablespace_name, max_bytes from dba_ts_quotas where username = :name"

#: Whether the account owns a segment, which keeps its default tablespace.
SEGMENTS_QUERY = "select count(*) from dba_segments where owner = :name and rownum = 1"

#: The roles ``roles_exact`` never revokes.
MAINTAINED_QUERY = "select role from dba_roles where oracle_maintained = 'Y'"

#: A declared role, and how it is enabled.
ROLE_QUERY = "select role, authentication_type from dba_roles where role = :role"

#: A role named as an account to create. Users and roles share one namespace,
#: so `CREATE USER` with that name fails with ORA-01920.
ROLE_NAMED_QUERY = "select role from dba_roles where role = :name"

#: A declared tablespace.
TABLESPACE_QUERY = "select tablespace_name from dba_tablespaces where tablespace_name = :tablespace"

#: A declared profile, as UC-1 reads one.
PROFILE_QUERY = PROFILE_NAME_QUERY

#: The roles the run-as account holds directly ``WITH ADMIN OPTION``. Read
#: once, and only where the session lacks ``GRANT ANY ROLE``.
ADMIN_OPTION_QUERY = "select granted_role from user_role_privs where admin_option = 'YES'"

#: The roles granted directly, by name only, for the spelling a revoke names.
HELD_ROLES_QUERY = "select granted_role from dba_role_privs where grantee = :name"

#: The authentication types a default role may have. A role enabled by a
#: package (``APPLICATION``), by the operating system (``EXTERNAL``) or by a
#: directory (``GLOBAL``) cannot be a default role, so it is refused.
DEFAULT_ROLE_TYPES = frozenset({"NONE", "PASSWORD"})

#: What a refused read of a view says, and the code a missing column says.
_GRANT_CODES = frozenset({"ORA-00942", "ORA-01031", "ORA-41900"})
_NO_SUCH_COLUMN = "ORA-00904"

#: Why the run is refused on a release whose ``DBA_ROLES`` has no
#: ``ORACLE_MAINTAINED``.
MAINTAINED_UNREADABLE = "DBA_ROLES.ORACLE_MAINTAINED"


class _NoSuchColumnError(Exception):
    """A query named a column this release does not have."""


def _rows(
    cursor: Cursor, statement: str, view: str, *, column_check: bool = False, **binds: Any
) -> list[Any]:
    """Every row of one read, or a raised error naming ``view``.

    With ``column_check``, ``ORA-00904`` raises :class:`_NoSuchColumnError`, for
    the caller that has a narrower query to try or refuses on it. Without it,
    ``ORA-00904`` is mapped like any other code, so its code, category and hint
    survive. A refused grant names the run-as account's grant.
    """
    try:
        cursor.execute(statement, binds or None)
        return list(cursor.fetchall())
    except Exception as error:  # noqa: BLE001 -- classified, never swallowed
        diagnosis = from_error(error)
        if column_check and diagnosis.code == _NO_SUCH_COLUMN:
            raise _NoSuchColumnError(view) from error
        if diagnosis.code in _GRANT_CODES:
            raise DictionaryUnreadableError(
                f"could not read {view}: {diagnosis.first_line}",
                code=diagnosis.code,
                hint=(
                    f"GRANT SELECT ON SYS.{view} to the run-as account "
                    "(02-oracle-privileges.md section 10); a DBA's account with the DBA "
                    "role can read it"
                ),
            ) from error
        raise diagnosis.as_error() from error


def _yes(value: Any) -> bool:
    return str(value or "").upper() == "YES"


def _limit(max_bytes: Any) -> str:
    """``DBA_TS_QUOTAS.MAX_BYTES`` as a quota limit: ``UNLIMITED`` or bytes."""
    size = int(max_bytes)
    return "UNLIMITED" if size == -1 else str(size)


def _roles(cursor: Cursor, name: str) -> tuple[RoleGrantState, ...]:
    for statement in ROLE_PRIVS_QUERIES:
        try:
            rows = _rows(cursor, statement, "DBA_ROLE_PRIVS", column_check=True, name=name)
        except _NoSuchColumnError:
            continue
        return tuple(RoleGrantState(str(r[0]), _yes(r[1]), _yes(r[2])) for r in rows)
    raise DriverError(
        "could not read DBA_ROLE_PRIVS: the server has none of the columns the tool reads",
        hint="report this with the server's release; `sopuli doctor` prints it",
    )


def _maintained(cursor: Cursor, target: str) -> frozenset[str]:
    try:
        rows = _rows(cursor, MAINTAINED_QUERY, "DBA_ROLES", column_check=True)
    except _NoSuchColumnError:
        raise UnsupportedCapabilityError(
            MAINTAINED_UNREADABLE,
            target=target,
            hint=(
                "this release's DBA_ROLES has no ORACLE_MAINTAINED column, so the tool "
                "cannot tell a built-in role from one granted by hand, and refuses rather "
                "than guess (UC-4 §7.1)"
            ),
        ) from None
    return frozenset(str(r[0]) for r in rows)


def observe(cursor: Cursor, account: str, *, target: str) -> Observed:
    """``account`` on this target, looked up by ``upper()``.

    ``ORACLE_MAINTAINED`` is read for a missing account too, so a release
    without the column refuses a create as well (UC-4 §7.1). Nothing else is
    read for a missing account. ``target`` names the target in a refusal.
    """
    name = account.upper()
    users = _rows(cursor, USER_QUERY, "DBA_USERS", name=name)
    maintained = _maintained(cursor, target)
    if not users:
        return Observed(
            exists=False,
            roles=(),
            direct_privileges=(),
            default_tablespace=None,
            temporary_tablespace=None,
            quotas=(),
            owns_segments=False,
            maintained_roles=maintained,
            profile=None,
        )
    _, default_ts, temporary_ts, profile = users[0]
    roles = _roles(cursor, name)
    privileges = _rows(cursor, SYS_PRIVS_QUERY, "DBA_SYS_PRIVS", name=name)
    quotas = _rows(cursor, QUOTAS_QUERY, "DBA_TS_QUOTAS", name=name)
    segments = _rows(cursor, SEGMENTS_QUERY, "DBA_SEGMENTS", name=name)
    return Observed(
        exists=True,
        roles=roles,
        direct_privileges=tuple(str(r[0]) for r in privileges),
        default_tablespace=_text(default_ts),
        temporary_tablespace=_text(temporary_ts),
        quotas=tuple(Quota(str(r[0]), _limit(r[1])) for r in quotas),
        owns_segments=bool(segments and segments[0][0]),
        maintained_roles=maintained,
        profile=_text(profile),
    )


def _text(value: Any) -> str | None:
    return str(value) if value else None


def missing(
    cursor: Cursor,
    *,
    roles: Iterable[str],
    revokes: Iterable[str],
    profile: str | None,
    tablespaces: Iterable[str],
    role_admin: bool,
    create: str | None = None,
) -> tuple[str, ...]:
    """What the target lacks for the run, one name each, in a fixed order.

    ``create`` is the account the run would create, if any. Oracle keeps
    users and roles in one namespace, and :func:`observe` reads only
    ``DBA_USERS``, so a role with the account's name plans as a missing
    account whose `CREATE USER` then fails with ORA-01920. Such a role is
    named first.

    ``roles`` are the roles the run would grant, as the config declares them,
    and are upper-cased. ``revokes`` are those it would revoke, in the held
    spelling the plan carries, and are matched exactly (:func:`_admin_problems`).
    ``role_admin`` is whether
    the session holds ``GRANT ANY ROLE``; without it each of both needs
    ``ADMIN OPTION``.

    A role that guardrail check 4 refuses is named and not read further: UC-4
    never hands one out. That is one of :data:`ADMIN_ROLES`, or a role that
    holds one through other roles, read with the guardrail's own traversal
    (:func:`~sopuli.driver.oracle.accounts.roles_held`). Where that read is
    refused, the role is named too, rather than guessed safe.
    """
    found: list[str] = []
    if create is not None and _rows(cursor, ROLE_NAMED_QUERY, "DBA_ROLES", name=create.upper()):
        found.append(
            f"account {create.upper()}: a role of that name exists, so CREATE USER "
            "would fail with ORA-01920"
        )
    needs_admin: list[str] = []
    for role in sorted({r.upper() for r in roles}):
        if role in ADMIN_ROLES:
            found.append(f"role {role}: an administrative role, which guardrail check 4 refuses")
            continue
        problem = _role_problem(cursor, role) or _admin_role_problem(cursor, role)
        if problem is not None:
            found.append(problem)
            continue
        needs_admin.append(role)
    if not role_admin:
        found += _admin_problems(cursor, grants=needs_admin, revokes=sorted(set(revokes)))
    if profile is not None and not _rows(
        cursor, PROFILE_QUERY, "DBA_PROFILES", profile=profile.upper()
    ):
        found.append(f"profile {profile.upper()}")
    for tablespace in sorted({t.upper() for t in tablespaces}):
        if not _rows(cursor, TABLESPACE_QUERY, "DBA_TABLESPACES", tablespace=tablespace):
            found.append(f"tablespace {tablespace}")
    return tuple(found)


def _role_problem(cursor: Cursor, role: str) -> str | None:
    """Why ``role`` cannot be granted as a default role, or ``None``."""
    try:
        rows = _rows(cursor, ROLE_QUERY, "DBA_ROLES", column_check=True, role=role)
    except _NoSuchColumnError:
        return f"role {role}: DBA_ROLES.AUTHENTICATION_TYPE cannot be read"
    if not rows:
        return f"role {role}"
    authentication = str(rows[0][1] or "").upper()
    if authentication not in DEFAULT_ROLE_TYPES:
        return f"role {role}: identified {authentication or 'by an unknown method'}"
    return None


def _admin_role_problem(cursor: Cursor, role: str) -> str | None:
    """Why guardrail check 4 refuses ``role``, which holds an administrative
    role through other roles, or ``None``."""
    try:
        held = roles_held(cursor, role)
    except RolesUnreadableError:
        return f"role {role}: DBA_ROLE_PRIVS cannot be read, so guardrail check 4 cannot be checked"
    admin = sorted(held & ADMIN_ROLES)
    if admin:
        return f"role {role}: holds {', '.join(admin)}, which guardrail check 4 refuses"
    return None


def holds_role(cursor: Cursor, account: str, role: str) -> bool:
    """Whether ``account`` still holds ``role`` directly, in that exact spelling.

    A revoke of a role the account no longer holds has nothing to do: the
    target state is reached already.
    """
    rows = _rows(cursor, HELD_ROLES_QUERY, "DBA_ROLE_PRIVS", name=account)
    return any(str(r[0]) == role for r in rows)


def _admin_problems(cursor: Cursor, *, grants: list[str], revokes: list[str]) -> list[str]:
    """Each role the run-as account cannot grant or revoke for want of ADMIN OPTION.

    A grant names a declared role, upper-cased, and a revoke a held role, as
    the dictionary spells it. Each needs ADMIN OPTION on that exact spelling. A
    name held in two spellings never reaches here: the planner reports it as
    ``AMBIGUOUS_ROLE`` and plans no action for it.
    """
    if not grants and not revokes:
        return []
    held = {str(r[0]) for r in _rows(cursor, ADMIN_OPTION_QUERY, "USER_ROLE_PRIVS")}
    return [f"role {role}: no ADMIN OPTION" for role in [*grants, *revokes] if role not in held]


#: The prefix of a quota attribute's subject, ``quota.<TABLESPACE>``.
_QUOTA = "quota."


def statement_for(action: Action, account: Identifier, *, scope: Scope) -> Statement:
    """The statement for one planned ``grant``, ``revoke`` or ``attribute`` step.

    A role to grant, a profile and a tablespace come from the config, and are
    upper-cased: the plan found them by that spelling (:func:`missing`). A role
    to revoke is the held spelling the plan carries from the read, and is used
    as given. A ``create`` goes through
    :func:`~sopuli.driver.oracle.statements.create_user`, and a
    ``default_role`` step through
    :func:`~sopuli.driver.oracle.statements.default_roles` after a re-read, so
    neither is built here.
    """
    if action.kind is ActionKind.GRANT:
        return grant_role(Identifier(action.subject.upper()), account, scope=scope)
    if action.kind is ActionKind.REVOKE:
        return revoke_role(Identifier(action.subject), account, scope=scope)
    if action.kind is ActionKind.ATTRIBUTE and action.value is not None:
        value = action.value
        if action.subject == "profile":
            return alter_user_profile(account, Identifier(value.upper()), scope=scope)
        if action.subject == "default_tablespace":
            return alter_user_attributes(
                account, scope=scope, default_tablespace=Identifier(value.upper())
            )
        if action.subject == "temporary_tablespace":
            return alter_user_attributes(
                account, scope=scope, temporary_tablespace=Identifier(value.upper())
            )
        if action.subject.startswith(_QUOTA):
            tablespace = Identifier(action.subject[len(_QUOTA) :].upper())
            return alter_user_attributes(account, scope=scope, quotas=((tablespace, value),))
    raise ValueError(f"no single statement for the action {action}")
