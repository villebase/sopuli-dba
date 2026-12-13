"""What `user apply` reads on PostgreSQL, checks at plan time, and sends (UC-4 §7.2).
Tier 0.

Three jobs, each given a cursor so it runs in tier 0 against a fake one:

* :func:`observe` reads one account into :class:`~sopuli.provision.Observed`,
  for the planner;
* :func:`missing` names what the cluster lacks for the run: a role, the run-as
  role's ``CREATEROLE`` or ``ADMIN OPTION`` on a role, a role guardrail check 4
  refuses, a declared role that matches two roles, and an account that is a
  group role. The command refuses a target with anything missing at plan time,
  exit 5 (invariant 4);
* :func:`create_role`, :func:`grant_role` and :func:`revoke_role` build the
  statements the session sends.

Every catalog read here is of ``pg_roles``, ``pg_auth_members`` or
``pg_attribute``, which any role can read, so the run-as role needs no grant to
plan.

**Names.** A name from the config is matched by Python's ``str.upper()``, as
:mod:`sopuli.driver.postgres.roles` matches one, and a statement names a role
in the spelling ``pg_roles`` gives back. A new account is created in lower case,
the spelling an unquoted ``CREATE ROLE`` gives (#1759).

**Releases are told apart by** ``pg_auth_members``' ``inherit_option`` column,
never by a version number (invariant 3). It exists from 16. Where it does, a
membership is in effect at logon when its ``inherit_option`` is true, a grant
says ``WITH INHERIT TRUE``, and a membership another role granted cannot be
revoked by the run-as role. Where it does not, every membership follows the
member's ``INHERIT`` attribute, and the run-as role can revoke any membership.

**psycopg is imported where it is used**, as in
:mod:`sopuli.driver.postgres.password` (ADR-006 rule 1).
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING, Any

from sopuli.config.products import ascii_lower
from sopuli.driver.postgres.password import PREFIX
from sopuli.driver.postgres.roles import (
    FIRST_NORMAL_OID,
    GUARDED_ROLES,
    ROLE_NAME_QUERY,
    _one_match,
    spelled_as_declared,
)
from sopuli.driver.protocol import Cursor, DriverError
from sopuli.exit_codes import ExitCode
from sopuli.provision import Observed, RoleGrantState

if TYPE_CHECKING:
    from psycopg.sql import Composed

#: Whether ``pg_auth_members`` has ``inherit_option``: a server of 16 or later.
INHERIT_OPTION_ROW = (
    "select exists (select 1 from pg_attribute "
    "where attrelid = 'pg_catalog.pg_auth_members'::regclass "
    "and attname = 'inherit_option' and not attisdropped)"
)

#: The role attributes reported as direct privileges (#1759), each with its
#: ``pg_roles`` column. They are never changed.
DIRECT_PRIVILEGES = {
    "CREATEDB": "rolcreatedb",
    "CREATEROLE": "rolcreaterole",
    "REPLICATION": "rolreplication",
    "BYPASSRLS": "rolbypassrls",
}

#: The candidates for one account, as :data:`~sopuli.driver.postgres.roles.ROLE_NAME_QUERY`
#: finds them: the name, the direct privileges in :data:`DIRECT_PRIVILEGES`'
#: order, and ``rolinherit``.
ACCOUNT_QUERY = (
    f"select rolname, {', '.join(DIRECT_PRIVILEGES.values())}, rolinherit "
    "from pg_roles where upper(rolname) = upper(%s) "
    "or octet_length(rolname) <> char_length(rolname)"
)

#: The roles the account is a direct member of, one row per role: its name,
#: whether ``initdb`` made it, whether any of its grants is inherited, and
#: whether any was granted by a role other than ``current_user`` where the
#: server records an ``inherit_option`` (16 and later). From 16 one role can be
#: granted to a member more than once, by different grantors, so the rows are
#: grouped. Before 16 a grant is inherited when the member has ``INHERIT``.
#: Read through ``to_jsonb``, so one query serves both (invariant 3).
MEMBERSHIPS_QUERY = (
    f"select g.rolname, g.oid < {FIRST_NORMAL_OID}, "
    "bool_or(coalesce((to_jsonb(m) ->> 'inherit_option')::boolean, a.rolinherit)), "
    "bool_or((to_jsonb(m) ->> 'inherit_option') is not null "
    "and m.grantor <> (select oid from pg_roles where rolname = current_user)) "
    "from pg_auth_members m join pg_roles g on g.oid = m.roleid "
    "join pg_roles a on a.oid = m.member where a.rolname = %s "
    "group by g.rolname, g.oid order by g.rolname"
)

#: The roles that are members of a role through a grant that makes them one:
#: ``INHERIT`` or ``SET`` from 16, any grant before. From 16 the role that
#: created a role holds it with ``ADMIN OPTION`` alone, and so does the tool
#: account for a role it manages (``02-postgres-privileges.md`` §2.2). That
#: manages the role and is not membership, so it is not counted. Nor is
#: ``current_user``: with ``createrole_self_grant`` set to ``inherit`` or
#: ``set``, the run-as role is a full member of each role it creates, and
#: that would make every account the run created a group role.
MEMBERS_QUERY = (
    "select a.rolname from pg_auth_members m join pg_roles g on g.oid = m.roleid "
    "join pg_roles a on a.oid = m.member where g.rolname = %s "
    "and a.rolname <> current_user "
    "and coalesce((to_jsonb(m) ->> 'inherit_option')::boolean "
    "or (to_jsonb(m) ->> 'set_option')::boolean, true) "
    "group by a.rolname order by a.rolname"
)

#: The candidates for one declared role, with what guardrail check 4 and the
#: grant need of it: the name, ``rolsuper``, the three attributes check 4
#: refuses, the superuser roles and guarded roles it holds through any chain of
#: grants whatever their options, and whether ``current_user`` holds it with
#: ``ADMIN OPTION``. The first parameter is :data:`GUARDED_ROLES`.
DECLARED_ROLE_QUERY = (
    "select r.rolname, r.rolsuper, r.rolreplication, r.rolbypassrls, r.rolcreaterole, "
    "array(with recursive held(oid) as ("
    "select m.roleid from pg_auth_members m where m.member = r.oid "
    "union select m.roleid from pg_auth_members m join held on m.member = held.oid"
    ") select b.rolname from held join pg_roles b on b.oid = held.oid "
    "where b.rolsuper or b.rolname = any(%s) order by b.rolname), "
    "pg_has_role(current_user, r.oid, 'USAGE WITH ADMIN OPTION') "
    "from pg_roles r where upper(r.rolname) = upper(%s) "
    "or octet_length(r.rolname) <> char_length(r.rolname)"
)

#: Whether ``current_user`` holds a role, named exactly, with ``ADMIN OPTION``.
#: For a revoke, whose role is the spelling the read gave.
ADMIN_OPTION_QUERY = (
    "select pg_has_role(current_user, oid, 'USAGE WITH ADMIN OPTION') "
    "from pg_roles where rolname = %s"
)

#: Whether the account, named exactly, is still a direct member of the role,
#: named exactly. Read before and after a revoke.
HOLDS_QUERY = (
    "select exists (select 1 from pg_auth_members m "
    "join pg_roles g on g.oid = m.roleid join pg_roles a on a.oid = m.member "
    "where a.rolname = %s and g.rolname = %s)"
)

#: The attributes check 4 refuses, as ``ALTER ROLE`` spells them, in
#: :data:`DECLARED_ROLE_QUERY`'s column order.
_GUARDED_ATTRIBUTES = ("REPLICATION", "BYPASSRLS", "CREATEROLE")

#: ``NAMEDATALEN`` less one: the longest name the server keeps, in bytes.
NAME_BYTES = 63


class NameTooLongError(DriverError):
    """A declared account's name is longer than the server keeps. ``config``,
    exit 9: the fix is in the config."""

    category = "config"
    exit_code = ExitCode.CONFIG_INVALID


def _matches(rows: Iterable[Any], name: str) -> list[tuple[Any, ...]]:
    """The rows whose first column matches ``name`` by ``str.upper()``."""
    folded = name.upper()
    return [tuple(row) for row in rows if str(row[0]).upper() == folded]


def _spellings(rows: list[tuple[Any, ...]]) -> str:
    return ", ".join(sorted(f'"{row[0]}"' for row in rows))


def has_inherit_option(cursor: Cursor) -> bool:
    """Whether the server records ``inherit_option``: 16 and later."""
    cursor.execute(INHERIT_OPTION_ROW)
    return bool(cursor.fetchone()[0])


def account_spelling(cursor: Cursor, account: str) -> tuple[str | None, str | None]:
    """The account's spelling in ``pg_roles``, or why there is none to use.

    ``(spelling, None)`` for the declared role, ``(None, None)`` for no role,
    and ``(None, problem)`` when more than one role matches ``account`` by
    ``upper()``, or the one that does is not :func:`spelled_as_declared`
    (#1850). ``problem`` follows the account's name in a message.
    """
    cursor.execute(ROLE_NAME_QUERY, (account,))
    rows = _matches(cursor.fetchall(), account)
    if len(rows) > 1:
        return None, f"matches more than one role: {_spellings(rows)}"
    if not rows:
        return None, None
    spelling = str(rows[0][0])
    if not spelled_as_declared(spelling, account):
        return None, f'matches only the role "{spelling}", which is another role'
    return spelling, None


def observe(cursor: Cursor, account: str, *, target: str) -> Observed:
    """``account`` on this cluster, looked up by ``upper()``.

    A ``NOLOGIN`` role is an existing account: ``account suspend`` makes one.
    Two roles that match are refused, as :func:`~sopuli.driver.postgres.roles.describe`
    refuses them. ``target`` names the target in that refusal.
    """
    cursor.execute(ACCOUNT_QUERY, (account,))
    row = _one_match(cursor.fetchall(), account, target=target)
    if row is None:
        return Observed(
            exists=False,
            roles=(),
            direct_privileges=(),
            default_tablespace=None,
            temporary_tablespace=None,
            quotas=(),
            owns_segments=False,
            maintained_roles=frozenset(),
            profile=None,
            default_role_step=False,
            spelling_exact=False,
        )
    name, *privileges, inherits = row
    options = has_inherit_option(cursor)
    cursor.execute(MEMBERSHIPS_QUERY, (str(name),))
    memberships = list(cursor.fetchall())
    return Observed(
        exists=True,
        roles=tuple(
            RoleGrantState(str(role), bool(default), others=bool(others))
            for role, _, default, others in memberships
        ),
        direct_privileges=tuple(
            word for word, has in zip(DIRECT_PRIVILEGES, privileges, strict=True) if has
        ),
        default_tablespace=None,
        temporary_tablespace=None,
        quotas=(),
        owns_segments=False,
        maintained_roles=frozenset(str(role) for role, built_in, _, _ in memberships if built_in),
        profile=None,
        default_role_step=False,
        spelling_exact=False,
        noinherit=not options and not inherits,
    )


def missing(
    cursor: Cursor,
    *,
    roles: Iterable[str],
    revokes: Iterable[str],
    profile: str | None,
    tablespaces: Iterable[str],
    createrole: bool,
    account: str | None = None,
    create: str | None = None,
    declared_roles: Iterable[str] = (),
) -> tuple[str, ...]:
    """What the cluster lacks for the run, one name each, in a fixed order.

    ``declared_roles`` are every role the config declares for the account,
    granted by this run or not. One that matches only a role spelled another
    way is named (#1850): the planner compares held roles by ``upper()``, so
    without this an account that holds ``"ACME_ROLE"`` would count as holding
    a declared ``acme_role``, and no grant would be planned to check.

    ``roles`` are the roles the run would grant, as the config declares them,
    matched by ``upper()``. ``revokes`` are the roles it would revoke, in the
    spelling the read gave, matched exactly. ``createrole`` is whether
    ``current_user`` has ``CREATEROLE``, the ``account_creation`` capability.
    ``account`` is the existing account the run would change. ``create`` is
    the account the run would create, named here where the server would cut
    its name short (:func:`new_role_name`), so the run refuses it before any
    target changes.

    The run-as role needs ``CREATEROLE`` to create, grant or revoke, and ``ADMIN
    OPTION`` on each role it grants or revokes. The verb leaves the create's
    right to this check, so ``CREATEROLE`` is named once. From 16 the server asks for
    both; on 13 to 15 it asks only for ``CREATEROLE``, and the tool asks for
    ``ADMIN OPTION`` too (UC-4 §7.2).

    A declared role guardrail check 4 refuses is named and not read further:
    one with ``REPLICATION``, ``BYPASSRLS`` or ``CREATEROLE``, a superuser, and
    one that holds a superuser role or a role of
    :data:`~sopuli.driver.postgres.roles.GUARDED_ROLES` through any chain of
    grants (``02-postgres-privileges.md`` §5). UC-4 never hands one out.

    An account with members is a group role, not an account, and is named
    with its members (UC-4 §7.2). A tablespace is named too: `user apply`
    sets no tablespace on a cluster. A profile is not: the verb names it for
    every account, since a cluster has none, and ``profile`` is ignored here.
    """
    found: list[str] = []
    if create is not None:
        try:
            new_role_name(create)
        except NameTooLongError as error:
            found.append(f"account {create}: {error.message}")
    if account is not None:
        found += _group_problems(cursor, account)
    # The config's spelling, which decides whether a role is the declared one
    # (#1850). Two spellings of one key are one role, named by the first in
    # sorted order, as the planner names it.
    named: dict[str, str] = {}
    for role in sorted(roles):
        named.setdefault(role.upper(), role)
    grants = sorted(named.values())
    revoked = sorted(set(revokes))
    if (create is not None or grants or revoked) and not createrole:
        found.append("the run-as role: no CREATEROLE (UC-4 §7.2)")
    for role in grants:
        problem = _declared_problem(cursor, role)
        if problem is not None:
            found.append(problem)
    for role in _not_granted(declared_roles, named):
        problem = _spelling_problem(cursor, role)
        if problem is not None:
            found.append(problem)
    for role in revoked:
        cursor.execute(ADMIN_OPTION_QUERY, (role,))
        row = cursor.fetchone()
        if row is None:
            found.append(f'role "{role}"')
        elif not row[0]:
            found.append(f'role "{role}": no ADMIN OPTION')
    for tablespace in sorted(set(tablespaces)):
        found.append(f"tablespace {tablespace}: user apply sets none on PostgreSQL")
    return tuple(found)


def _group_problems(cursor: Cursor, account: str) -> list[str]:
    spelling, problem = account_spelling(cursor, account)
    if problem is not None:
        return [f"account {account}: {problem}"]
    if spelling is None:
        return []
    cursor.execute(MEMBERS_QUERY, (spelling,))
    members = [f'"{row[0]}"' for row in cursor.fetchall()]
    if not members:
        return []
    return [
        f'account "{spelling}": a group role, with members {", ".join(members)}; '
        "user apply provisions login accounts, not group roles"
    ]


def _not_granted(declared_roles: Iterable[str], granted: dict[str, str]) -> list[str]:
    """The declared roles this run does not grant, one spelling each, as
    :func:`missing` names its grants."""
    named: dict[str, str] = {}
    for role in sorted(declared_roles):
        if role.upper() not in granted:
            named.setdefault(role.upper(), role)
    return sorted(named.values())


def _spelling_problem(cursor: Cursor, role: str) -> str | None:
    """Why a declared ``role`` the run does not grant is not the role the
    account holds, or ``None``. Only its spelling is read: a role the run
    does not grant needs no ``ADMIN OPTION``. Two roles that match are named
    as the grant check names them: the planner names them only where the
    account holds both, and an account that holds only ``"ACME_ROLE"`` beside
    an ``acme_role`` would otherwise count as holding the declared role."""
    cursor.execute(ROLE_NAME_QUERY, (role,))
    rows = _matches(cursor.fetchall(), role)
    if not rows:
        return None
    if len(rows) > 1:
        return f"role {role}: matches more than one role: {_spellings(rows)}"
    name = str(rows[0][0])
    if spelled_as_declared(name, role):
        return None
    return f'role {role}: matches only the role "{name}", which is another role'


def _declared_problem(cursor: Cursor, role: str) -> str | None:
    """Why the declared ``role`` cannot be granted, or ``None``."""
    cursor.execute(DECLARED_ROLE_QUERY, (sorted(GUARDED_ROLES), role))
    rows = _matches(cursor.fetchall(), role)
    if not rows:
        return f"role {role}"
    if len(rows) > 1:
        return f"role {role}: matches more than one role: {_spellings(rows)}"
    name, superuser, *attributes, held, admin = rows[0]
    if not spelled_as_declared(str(name), role):
        return f'role {role}: matches only the role "{name}", which is another role'
    if superuser:
        return f'role "{name}": a superuser, which guardrail check 6 refuses'
    guarded = [word for word, has in zip(_GUARDED_ATTRIBUTES, attributes, strict=True) if has]
    if guarded:
        return f'role "{name}": has {", ".join(guarded)}, which guardrail check 4 refuses'
    if held:
        return (
            f'role "{name}": holds {", ".join(str(h) for h in held)}, '
            "which guardrail check 4 refuses"
        )
    if not admin:
        return f'role "{name}": no ADMIN OPTION'
    return None


def holds(cursor: Cursor, account: str, role: str) -> bool:
    """Whether ``account`` is a direct member of ``role``, both named exactly."""
    cursor.execute(HOLDS_QUERY, (account, role))
    return bool(cursor.fetchone()[0])


def new_role_name(account: str) -> str:
    """The name a new account is created with: lower case, as an unquoted
    ``CREATE ROLE`` folds it (#1759). Only ``A`` to ``Z`` are folded, as the
    server folds an identifier in a multibyte encoding such as UTF-8.

    A name longer than :data:`NAME_BYTES` is refused: the server would cut it
    short, and no later verb would find the account by its declared name.
    """
    name = ascii_lower(account)
    if len(name.encode("utf-8")) > NAME_BYTES:
        raise NameTooLongError(
            f'"{account}" is longer than {NAME_BYTES} bytes, the longest role name '
            "PostgreSQL keeps, so it cannot be created",
            hint="declare a shorter name",
        )
    return name


def create_role(role: str, computed: str) -> Composed:
    """``CREATE ROLE "<role>" LOGIN PASSWORD '<verifier>'``, and no other
    attribute (UC-4 §7.2). ``computed`` must come from
    :func:`~sopuli.driver.postgres.password.verifier`; anything else is
    refused, so a password cannot reach this statement by mistake
    (invariant 15)."""
    if not computed.startswith(PREFIX):
        raise ValueError("refusing to send a password that is not a SCRAM-SHA-256 verifier")
    from psycopg import sql

    return sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
        sql.Identifier(role), sql.Literal(computed)
    )


def grant_role(role: str, account: str, *, inherit_option: bool) -> Composed:
    """``GRANT "<role>" TO "<account>"``, with ``WITH INHERIT TRUE`` where the
    server records the option, so the role is in effect at logon whatever the
    account's ``INHERIT`` attribute."""
    from psycopg import sql

    statement = sql.SQL("GRANT {} TO {}").format(sql.Identifier(role), sql.Identifier(account))
    return statement + sql.SQL(" WITH INHERIT TRUE") if inherit_option else statement


def revoke_role(role: str, account: str) -> Composed:
    """``REVOKE "<role>" FROM "<account>"``. From 16 the server accepts this
    for a membership another role granted, warns, and removes nothing, so the
    caller reads the membership again afterwards (#1760)."""
    from psycopg import sql

    return sql.SQL("REVOKE {} FROM {}").format(sql.Identifier(role), sql.Identifier(account))
