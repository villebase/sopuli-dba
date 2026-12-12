"""One PostgreSQL role as the cluster describes it. Tier 0.

``describe_user`` on PostgreSQL. One statement over ``pg_roles``, which any role
can read, so describing a role needs no grant. The guardrails read the result
(``02-oracle-privileges.md`` §4, with the PostgreSQL facts in
``02-postgres-privileges.md`` §5): this module reports facts and refuses nothing.

**How the facts map onto** :class:`~sopuli.driver.protocol.UserState`:

==============================  ===============================================
field                           PostgreSQL
==============================  ===============================================
``superuser``                   ``rolsuper`` (check 6)
``vendor_maintained``           an oid below 16384, ``FirstNormalObjectId``:
                                the bootstrap superuser and every ``pg_*`` role
                                (check 2)
``admin_roles``                 ``REPLICATION``, ``BYPASSRLS``, ``CREATEROLE``,
                                and membership in a role of
                                :data:`GUARDED_ROLES` through any grant
                                (check 4)
``roles``                       membership through grants with ``INHERIT``
                                or ``SET``, which a `role:` predicate
                                admits by (#1201)
``session_account``             the role is ``session_user`` (check 7)
``reserved_by``                 ``supautils.reserved_roles`` names the role
                                (check 8)
``password_file_member``        ``False``: PostgreSQL has no password file
``locked``                      ``rolcanlogin`` is false (``NOLOGIN``)
``expired``                     ``rolvaliduntil`` is in the past
``password_expires_at``         ``rolvaliduntil``, where it is finite
``password_changed_at``         ``None``: PostgreSQL does not record it
==============================  ===============================================

**``NOLOGIN`` is reported as locked**, so `check` does not try a login that
cannot succeed and `apply` does not change a password it cannot confirm. It is
not a lock in Oracle's sense, and nothing here unlocks it.

**A past ``VALID UNTIL`` is reported as expired.** The role cannot log in with
any password until somebody moves the date, so a new password does not fix it.
``-infinity`` is expired with no date, because no ``datetime`` holds it: the
status still says ``EXPIRED``.

**A role in ``supautils.reserved_roles`` is reserved.** supautils is a
library Supabase preloads, so it is not in ``pg_extension``. It refuses any
change to a role on that list by anyone but a superuser, and the tool never
connects as one. Reading the setting is the capability probe: any role can
read it, and it is ``NULL`` on a server where nothing defines it (invariant 3).
An entry may end in ``*``, which lets the privileged role change the role's
settings. The role is reserved either way, so the ``*`` is dropped. The list is
read as supautils reads it (:func:`reserved_names`): a list of identifiers, as
``search_path`` is, so an unquoted name is lower-cased, and the result is
compared exactly.

**The name is matched by Python's** ``str.upper()``, the comparison the config
uses (invariant 5), and the role keeps the spelling ``pg_roles`` gives back:
that is the only spelling that may reach a statement. The server's ``upper()``
follows the database's ``LC_CTYPE`` and can disagree on a non-ASCII name, so
the query returns the ASCII candidates by the server's ``upper()`` and every
non-ASCII name besides, and the match is made here. Two roles that match one
declared name are refused rather than guessed between.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sopuli.driver.protocol import Cursor, DriverError, UserState
from sopuli.exit_codes import ExitCode

#: The built-in roles whose members guardrail 4 refuses
#: (``02-postgres-privileges.md`` §5). Each one
#: reaches past the database: server files, server programs, every table's data,
#: or other sessions. ``pg_monitor`` and ``pg_read_all_stats`` are not here: an
#: application account in them is ordinary, unlike the tool account, which
#: :data:`~sopuli.driver.postgres.privileges.FORBIDDEN_ROLES` covers.
GUARDED_ROLES = frozenset(
    {
        "pg_execute_server_program",
        "pg_read_server_files",
        "pg_write_server_files",
        "pg_read_all_data",
        "pg_write_all_data",
        "pg_signal_backend",
    }
)

#: The attributes guardrail 4 refuses, spelled as ``ALTER ROLE`` spells them.
GUARDED_ATTRIBUTES = ("REPLICATION", "BYPASSRLS", "CREATEROLE")

#: ``FirstNormalObjectId``: every oid below it was made by ``initdb``.
FIRST_NORMAL_OID = 16384

#: The supautils setting that lists the roles only a superuser may change.
RESERVED_ROLES = "supautils.reserved_roles"

#: Why :attr:`UserState.password_changed_at` is always ``None`` here.
NO_CHANGE_DATE = "PostgreSQL does not record when a role's password was changed"

#: Status words, for `creds status` and the messages that quote the status.
OPEN = "OPEN"
NOLOGIN = "NOLOGIN"
EXPIRED = "EXPIRED"

#: One row per candidate role: an ASCII name that matches by the server's
#: ``upper()``, and every non-ASCII name, which :func:`describe` matches itself
#: (module docstring). A multibyte character makes ``octet_length`` and
#: ``char_length`` differ. ``isfinite`` keeps ``infinity`` and ``-infinity``
#: out of the date column, which Python's ``datetime`` cannot hold.
#:
#: A grant that makes its member a member for a `role:` predicate: one with
#: ``INHERIT`` or ``SET`` (#1201). From PostgreSQL 16 a role's creator holds
#: it with ``ADMIN OPTION`` and, under the default ``createrole_self_grant``,
#: neither, which lets it manage the role's members and nothing else. A server
#: without the two columns gives ``NULL`` for both, and every grant there
#: counts, as every member could ``SET ROLE``.
#: Read through ``to_jsonb`` so that one query serves both, with no probe and
#: no version (invariant 3).
COUNTING_GRANT = (
    "coalesce((to_jsonb(m) ->> 'inherit_option')::boolean "
    "or (to_jsonb(m) ->> 'set_option')::boolean, true)"
)


def _held(condition: str) -> str:
    """The roles ``r`` holds, walking ``pg_auth_members`` up through every
    grant that meets ``condition``."""
    return (
        "array(with recursive held(oid) as ("
        f"select m.roleid from pg_auth_members m where m.member = r.oid and {condition} "
        "union select m.roleid from pg_auth_members m join held on m.member = held.oid "
        f"where {condition}"
        ") select b.rolname from held join pg_roles b on b.oid = held.oid order by b.rolname)"
    )


#: Whether the role ``r`` was made by ``initdb``. `report accounts` shares it.
BUILT_IN = f"r.oid < {FIRST_NORMAL_OID}"

#: Whether the role ``r``'s ``VALID UNTIL`` has passed, by the server's clock.
#: `report accounts` shares it, so it and `creds status` agree.
EXPIRED_NOW = "coalesce(r.rolvaliduntil < now(), false)"

#: The memberships are walked twice. The first walk follows every chain of
#: grants whatever their options, for guardrail 4: a member that holds a
#: guarded role only with ``ADMIN OPTION`` can still grant it on, so it is
#: refused either way. The second follows only :data:`COUNTING_GRANT` grants,
#: and is what a `role:` predicate admits by. Walking the grants that exist,
#: rather than asking ``pg_has_role`` of every role in the cluster, costs the
#: role's own memberships, and does not report a superuser as a member of
#: everything.
#:
#: The last column is :data:`RESERVED_ROLES`, ``missing_ok`` so that a server
#: without supautils gives ``NULL`` rather than an error.
ROLE_QUERY = (
    "select r.rolname, r.rolsuper, r.rolcanlogin, r.rolreplication, r.rolbypassrls, "
    f"r.rolcreaterole, {BUILT_IN}, r.rolname = session_user, "
    "case when isfinite(r.rolvaliduntil) then r.rolvaliduntil end, "
    f"{EXPIRED_NOW}, "
    f"{_held('true')}, {_held(COUNTING_GRANT)}, "
    f"current_setting('{RESERVED_ROLES}', true) "
    "from pg_roles r where upper(r.rolname) = upper(%s) "
    "or octet_length(r.rolname) <> char_length(r.rolname)"
)


#: Every role whose name may match a declared role name: the ASCII names that
#: match by the server's ``upper()``, and every non-ASCII name, which
#: :func:`resolve_role` matches itself, for :data:`ROLE_QUERY`'s reason.
ROLE_NAME_QUERY = (
    "select rolname from pg_roles where upper(rolname) = upper(%s) "
    "or octet_length(rolname) <> char_length(rolname)"
)

#: Every role that is a member of the named role through a chain of
#: :data:`COUNTING_GRANT` grants (#1201): :data:`ROLE_QUERY`'s second walk,
#: run the other way. The name is the spelling :func:`resolve_role` gave back,
#: so it is compared exactly.
MEMBERS_QUERY = (
    "with recursive members(oid) as ("
    "select m.member from pg_auth_members m join pg_roles g on g.oid = m.roleid "
    f"where g.rolname = %s and {COUNTING_GRANT} "
    "union select m.member from pg_auth_members m join members on m.roleid = members.oid "
    f"where {COUNTING_GRANT}"
    ") select r.rolname from members join pg_roles r on r.oid = members.oid order by r.rolname"
)


class AmbiguousRoleError(DriverError):
    """Two roles answer to one declared name, differing only in case.

    ``config`` and exit 9, as every configuration error a driver raises: the
    fix is in the config or the cluster, and running again changes nothing.
    """

    category = "config"
    exit_code = ExitCode.CONFIG_INVALID


class RoleSpellingError(DriverError):
    """The one role that answers to a declared name is spelled another way.

    PostgreSQL role names are case-sensitive. A declared ``acme_app`` names
    the role ``acme_app``, and ``ACME_APP`` names it too, as an unquoted
    ``CREATE ROLE ACME_APP`` folds to it. A quoted ``"ACME_APP"`` is a
    different role, which the config does not declare (#1850). ``config`` and
    exit 9, as :class:`AmbiguousRoleError`.
    """

    category = "config"
    exit_code = ExitCode.CONFIG_INVALID


def spelled_as_declared(role: str, name: str) -> bool:
    """Whether the server's ``role`` is the role the declared ``name`` names.

    It is when the server spells it as the config does, or as PostgreSQL folds
    an unquoted ``name``: :func:`ascii_lower`. Any other spelling that matches
    only by ``upper()`` is another role (#1850).
    """
    return role in (name, ascii_lower(name))


def spelling_refusal(role: str, name: str, *, target: str) -> RoleSpellingError:
    """The refusal for a declared ``name`` whose only match is ``role``."""
    return RoleSpellingError(
        f'target "{target}": "{name}" matches only the role "{role}", which is '
        "another role: PostgreSQL role names are case-sensitive",
        hint=(
            f'if it is the account you mean, name it as the server spells it, "{role}", '
            "in the config or on the command line; otherwise leave it out of the config"
        ),
    )


def describe(cursor: Cursor, account: str, *, target: str) -> UserState | None:
    """The role ``account`` names on ``target``, or ``None`` if there is none.

    ``None`` is UC-1's ``ACCOUNT_MISSING``, as on Oracle: the tool does not
    create roles. ``target`` is for the message only.
    """
    cursor.execute(ROLE_QUERY, (account,))
    row = _one_match(cursor.fetchall(), account, target=target)
    return None if row is None else state_of(row)


def resolve_role(cursor: Cursor, role: str, *, target: str) -> str | None:
    """The role ``role`` names on ``target``, as ``pg_roles`` spells it, or
    ``None`` if there is none.

    Matched as :func:`describe` matches an account, so a `role:` predicate
    names a role the way the config names an account. Two roles that match
    are refused, and so is one spelled another way, as they are there.
    """
    cursor.execute(ROLE_NAME_QUERY, (role,))
    row = _one_match(cursor.fetchall(), role, target=target)
    return None if row is None else str(row[0])


def members_of(cursor: Cursor, role: str) -> tuple[str, ...]:
    """Every role that is a member of ``role``, directly or through another
    role, by :data:`COUNTING_GRANT` grants, sorted by name.

    ``role`` is the spelling :func:`resolve_role` gave back. A role is a member
    whether or not it can log in: a group role in the chain is listed, and so
    is a suspended person's ``NOLOGIN`` role. A listing must show exactly the
    accounts a mutating verb would admit (``Session.accounts_matching``), and
    the verb admits by :attr:`UserState.roles`, which :func:`describe` fills
    from the same kind of grant.
    """
    cursor.execute(MEMBERS_QUERY, (role,))
    return tuple(str(row[0]) for row in cursor.fetchall())


def _one_match(rows: Any, name: str, *, target: str) -> tuple[Any, ...] | None:
    """The one row whose first column matches ``name`` by ``str.upper()``,
    ``None`` for none, and :class:`AmbiguousRoleError` for more than one.

    The one row must also be :func:`spelled_as_declared`, or
    :class:`RoleSpellingError` is raised: ``upper()`` finds the candidates,
    and PostgreSQL's own folding decides whether one is the declared role.
    """
    folded = name.upper()
    matches = [row for row in rows if str(row[0]).upper() == folded]
    if not matches:
        return None
    if len(matches) > 1:
        names = ", ".join(sorted(f'"{row[0]}"' for row in matches))
        raise AmbiguousRoleError(
            f'target "{target}": "{name}" matches more than one role: {names}',
            hint=(
                "the config compares role names by upper(), so it cannot tell these "
                "apart; rename one of the roles, or leave both out of the config"
            ),
        )
    role = str(matches[0][0])
    if not spelled_as_declared(role, name):
        raise spelling_refusal(role, name, target=target)
    return tuple(matches[0])


def state_of(row: tuple[Any, ...]) -> UserState:
    """One :data:`ROLE_QUERY` row as a :class:`UserState`."""
    (
        name,
        superuser,
        can_login,
        replication,
        bypassrls,
        createrole,
        built_in,
        session_account,
        valid_until,
        expired,
        member_of,
        counted_in,
        reserved_roles,
    ) = row
    attributes = dict(zip(GUARDED_ATTRIBUTES, (replication, bypassrls, createrole), strict=True))
    held = frozenset(str(role) for role in member_of or ())
    counted = frozenset(str(role) for role in counted_in or ())
    return UserState(
        name=str(name),
        status=_status(can_login=bool(can_login), expired=bool(expired)),
        locked=not can_login,
        deliberately_locked=not can_login,
        expired=bool(expired),
        password_expires_at=valid_until if isinstance(valid_until, datetime) else None,
        password_changed_unknown=NO_CHANGE_DATE,
        vendor_maintained=bool(built_in),
        password_file_member=False,
        roles=frozenset(role.upper() for role in counted),
        admin_roles=frozenset(word for word, has in attributes.items() if has)
        | frozenset(role.upper() for role in held & GUARDED_ROLES),
        superuser=bool(superuser),
        session_account=bool(session_account),
        reserved_by=RESERVED_ROLES if str(name) in reserved_names(reserved_roles) else None,
    )


def reserved_names(setting: str | None) -> frozenset[str]:
    """The role names in a ``supautils.reserved_roles`` value, read as
    supautils reads them.

    supautils splits the value with PostgreSQL's ``SplitIdentifierString``,
    removes one trailing ``*`` from each name, and compares the result with
    ``strcmp``. This follows ``SplitIdentifierString``: spaces around a name are
    dropped, a name in double quotes keeps its case and ``""`` inside it is one
    quote, and an unquoted name is lower-cased. Only ``A`` to ``Z`` are
    lower-cased, as the server does in a multibyte encoding such as UTF-8. Each
    name is cut to 63 bytes. A syntax error stops the split, and supautils keeps
    the names read before it. ``None`` and ``''`` reserve nothing.
    """
    names: list[str] = []
    text = setting or ""
    at = _skip_spaces(text, 0)
    while at < len(text):
        if text[at] == '"':
            name, at = _quoted(text, at)
            if name is None:
                break
        else:
            end = at
            while end < len(text) and text[end] != "," and text[end] not in _SPACES:
                end += 1
            if end == at:
                break
            name, at = ascii_lower(text[at:end]), end
        at = _skip_spaces(text, at)
        if at < len(text) and text[at] != ",":
            break
        names.append(_without_wildcard(_truncate(name)))
        if at == len(text):
            break
        at = _skip_spaces(text, at + 1)
        if at == len(text):
            break
    return frozenset(names)


#: ``NAMEDATALEN`` less one: the longest name the server keeps, in bytes.
_NAME_BYTES = 63

#: What the server's ``scanner_isspace`` counts as a space.
_SPACES = " \t\n\r\f"


def _skip_spaces(text: str, at: int) -> int:
    while at < len(text) and text[at] in _SPACES:
        at += 1
    return at


def _without_wildcard(name: str) -> str:
    """supautils' ``remove_ending_wildcard``: one trailing ``*`` goes, except
    from a name that is only ``*``."""
    return name[:-1] if len(name.encode("utf-8")) > 1 and name.endswith("*") else name


def _quoted(text: str, at: int) -> tuple[str | None, int]:
    """The name in the double quotes that open at ``at``, and where it ends.
    ``None`` where the quote is not closed."""
    parts: list[str] = []
    start = at + 1
    while True:
        close = text.find('"', start)
        if close == -1:
            return None, len(text)
        parts.append(text[start:close])
        if close + 1 < len(text) and text[close + 1] == '"':
            parts.append('"')
            start = close + 2
            continue
        return "".join(parts), close + 1


def ascii_lower(name: str) -> str:
    """``name`` with ``A`` to ``Z`` in lower case, and nothing else, as the
    server folds an unquoted identifier in a multibyte encoding such as UTF-8."""
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in name)


def _truncate(name: str) -> str:
    """``name`` cut to :data:`_NAME_BYTES` bytes of UTF-8, on a character boundary."""
    encoded = name.encode("utf-8")
    if len(encoded) <= _NAME_BYTES:
        return name
    return encoded[:_NAME_BYTES].decode("utf-8", errors="ignore")


def _status(*, can_login: bool, expired: bool) -> str:
    """``NOLOGIN`` before ``EXPIRED``: a role that cannot log in is that first,
    whatever its date says."""
    if not can_login:
        return NOLOGIN
    if expired:
        return EXPIRED
    return OPEN
