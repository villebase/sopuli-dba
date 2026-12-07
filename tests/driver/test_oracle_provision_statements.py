"""UC-4 on Oracle, tier 0: the statements `user apply` sends, the reads it
makes, and the refusals it names (UC-4 §4 and §7.1, `02-oracle-privileges.md`
§10).

The statement tests are about text, as in ``test_oracle_statements.py``: what
``CREATE USER`` is, what it is never wrapped in (invariant 13), and what it
refuses (invariant 11). The read and check tests use a fake cursor that
answers by statement, so they pin which views are asked and how an answer, or
a missing column, is read.
"""

from __future__ import annotations

import re
from typing import Any

import pytest

from sopuli.config.model import Quota
from sopuli.driver.oracle import provisioning
from sopuli.driver.oracle.accounts import NAME_QUERY, ROLES_QUERY
from sopuli.driver.oracle.errors import RULES, classify
from sopuli.driver.oracle.provisioning import (
    ADMIN_OPTION_QUERY,
    HELD_ROLES_QUERY,
    MAINTAINED_QUERY,
    QUOTAS_QUERY,
    ROLE_PRIVS_QUERIES,
    ROLE_QUERY,
    SEGMENTS_QUERY,
    SYS_PRIVS_QUERY,
    TABLESPACE_QUERY,
    USER_QUERY,
    missing,
    observe,
    statement_for,
)
from sopuli.driver.oracle.statements import (
    CONTAINER_ALL,
    Identifier,
    IdentifierError,
    PasswordNotAdmissibleError,
    alter_user_attributes,
    create_user,
    default_roles,
    grant_role,
    revoke_role,
)
from sopuli.driver.protocol import (
    ACCOUNT_CREATION,
    CAPABILITIES,
    ROLE_ADMIN,
    DriverError,
    Provisioner,
    Scope,
    UnsupportedCapabilityError,
)
from sopuli.passwords import ByteLimit
from sopuli.provision import Action, ActionKind, Desired, RoleGrantState
from sopuli.secrets import REDACTED, Secret

UTF8 = ByteLimit(max_bytes=128, encoding="utf-8")
PDB = Scope(type="pdb", container="FREEPDB1")
ROOT = Scope(type="cdb_root", container="CDB$ROOT")

ACCOUNT = Identifier("ACME_APP_USER")
COMMON = Identifier("C##ACME_APP_USER")
PASSWORD = Secret("Zx7-Quarry-Lantern-42")

WRAPPERS = re.compile(r"\b(begin|declare|execute\s+immediate)\b", re.IGNORECASE)


def _create(account: Identifier = ACCOUNT, scope: Scope = PDB, secret: Secret = PASSWORD) -> Any:
    return create_user(
        account,
        secret,
        scope=scope,
        limit=UTF8,
        profile=Identifier("ACME_APP_PROFILE"),
        default_tablespace=Identifier("ACME_DATA"),
        temporary_tablespace=Identifier("TEMP"),
        quotas=((Identifier("ACME_DATA"), "unlimited"),),
    )


# --------------------------------------------------------------- statements ---


def test_create_user_text() -> None:
    statement = _create()

    assert statement.redacted == (
        f'CREATE USER "ACME_APP_USER" IDENTIFIED BY {REDACTED} DEFAULT TABLESPACE "ACME_DATA" '
        'TEMPORARY TABLESPACE "TEMP" QUOTA UNLIMITED ON "ACME_DATA" PROFILE "ACME_APP_PROFILE"'
    )
    assert str(statement) == statement.redacted
    assert repr(statement) == statement.redacted
    sent = statement.reveal()
    assert sent.startswith('CREATE USER "ACME_APP_USER" IDENTIFIED BY "Zx7-Quarry-Lantern-42" ')
    # Invariant 13: issued directly, never inside a block.
    assert not WRAPPERS.search(sent.replace('"Zx7-Quarry-Lantern-42"', ""))
    assert statement.scrub("ORA-20000: Zx7-Quarry-Lantern-42") == f"ORA-20000: {REDACTED}"


def test_create_user_with_no_attributes_is_the_bare_statement() -> None:
    statement = create_user(
        ACCOUNT,
        PASSWORD,
        scope=PDB,
        limit=UTF8,
        profile=None,
        default_tablespace=None,
        temporary_tablespace=None,
        quotas=(),
    )

    assert statement.redacted == f'CREATE USER "ACME_APP_USER" IDENTIFIED BY {REDACTED}'


def test_create_user_renders_a_sized_quota() -> None:
    statement = create_user(
        ACCOUNT,
        PASSWORD,
        scope=PDB,
        limit=UTF8,
        profile=None,
        default_tablespace=None,
        temporary_tablespace=None,
        quotas=((Identifier("ACME_DATA"), "10m"), (Identifier("USERS"), "4096")),
    )

    assert statement.redacted.endswith('QUOTA 10M ON "ACME_DATA" QUOTA 4096 ON "USERS"')


def test_create_user_refuses_a_quota_that_is_not_a_limit() -> None:
    with pytest.raises(IdentifierError, match="quota"):
        create_user(
            ACCOUNT,
            PASSWORD,
            scope=PDB,
            limit=UTF8,
            profile=None,
            default_tablespace=None,
            temporary_tablespace=None,
            quotas=((Identifier("ACME_DATA"), "1 ON SYSTEM"),),
        )


def test_create_user_refuses_double_quote_password() -> None:
    with pytest.raises(PasswordNotAdmissibleError) as caught:
        _create(secret=Secret('Zx7"Quarry-Lantern'))

    assert "Quarry" not in str(caught.value)


def test_create_user_container_clause_on_common_user() -> None:
    statement = _create(account=COMMON, scope=ROOT)

    assert statement.redacted.endswith('PROFILE "ACME_APP_PROFILE"' + CONTAINER_ALL)
    assert statement.reveal().endswith(CONTAINER_ALL)


def test_grant_revoke_default_roles_text() -> None:
    role = Identifier("ACME_APP_ROLE")

    assert grant_role(role, ACCOUNT, scope=PDB).redacted == (
        'GRANT "ACME_APP_ROLE" TO "ACME_APP_USER"'
    )
    assert revoke_role(role, ACCOUNT, scope=PDB).redacted == (
        'REVOKE "ACME_APP_ROLE" FROM "ACME_APP_USER"'
    )
    assert default_roles(ACCOUNT, (role, Identifier("CONNECT")), scope=PDB).redacted == (
        'ALTER USER "ACME_APP_USER" DEFAULT ROLE "ACME_APP_ROLE", "CONNECT"'
    )
    assert grant_role(role, COMMON, scope=ROOT).redacted.endswith(CONTAINER_ALL)


def test_default_roles_refuses_an_empty_list() -> None:
    with pytest.raises(ValueError, match="role"):
        default_roles(ACCOUNT, (), scope=PDB)


def test_alter_user_attributes_text() -> None:
    statement = alter_user_attributes(
        ACCOUNT,
        scope=PDB,
        default_tablespace=Identifier("ACME_DATA"),
        temporary_tablespace=Identifier("TEMP"),
        quotas=((Identifier("ACME_DATA"), "0"),),
    )

    assert statement.redacted == (
        'ALTER USER "ACME_APP_USER" DEFAULT TABLESPACE "ACME_DATA" '
        'TEMPORARY TABLESPACE "TEMP" QUOTA 0 ON "ACME_DATA"'
    )
    with pytest.raises(ValueError, match="attribute"):
        alter_user_attributes(ACCOUNT, scope=PDB)


# ------------------------------------------------------------------- errors ---


@pytest.mark.parametrize(
    "code",
    ["ORA-01920", "ORA-01919", "ORA-01924", "ORA-00959", "ORA-02380", "ORA-01932"],
)
def test_errors_map_new_ora_codes(code: str) -> None:
    message = f"{code}: what the server said"
    found = classify(code, message)

    assert code in RULES
    assert found.category in {"config", "authorization", "database"}
    assert found.message == message
    assert found.hint


# ------------------------------------------------------------- capabilities ---


def test_capabilities_are_named() -> None:
    assert ACCOUNT_CREATION == "account_creation"
    assert ROLE_ADMIN == "role_admin"
    assert {ACCOUNT_CREATION, ROLE_ADMIN} <= CAPABILITIES


def test_the_oracle_session_is_a_provisioner() -> None:
    session_module = pytest.importorskip("sopuli.driver.oracle.session")

    for name in ("observe_account", "check_provisionable", "create_account", "apply_action"):
        assert callable(getattr(session_module.OracleSession, name))
    assert Provisioner is not None


# --------------------------------------------------------------------- reads ---


class _Cursor:
    """Answers by statement: a list of rows, or an exception to raise."""

    def __init__(self, answers: dict[str, Any]) -> None:
        self.answers = answers
        self.asked: list[tuple[str, Any]] = []
        self._rows: list[tuple[Any, ...]] = []

    def execute(self, sql: str, parameters: Any = None, /) -> _Cursor:
        self.asked.append((sql, parameters))
        answer = self.answers.get(sql, [])
        if isinstance(answer, Exception):
            raise answer
        self._rows = list(answer)
        return self

    def fetchone(self) -> tuple[Any, ...] | None:
        return self._rows[0] if self._rows else None

    def fetchall(self) -> list[tuple[Any, ...]]:
        return list(self._rows)


def _ora(code: str) -> RuntimeError:
    return RuntimeError(f"{code}: the server said no")


def _account(**overrides: Any) -> dict[str, Any]:
    answers: dict[str, Any] = {
        USER_QUERY: [("ACME_APP_USER", "ACME_DATA", "TEMP", "ACME_APP_PROFILE")],
        ROLE_PRIVS_QUERIES[0]: [
            ("ACME_APP_ROLE", "YES", "NO"),
            ("CONNECT", "NO", "YES"),
        ],
        SYS_PRIVS_QUERY: [("CREATE SESSION",)],
        QUOTAS_QUERY: [("ACME_DATA", -1), ("USERS", 1048576)],
        SEGMENTS_QUERY: [(0,)],
        MAINTAINED_QUERY: [("CONNECT",), ("RESOURCE",)],
    }
    answers.update(overrides)
    return answers


def test_observe_reads_every_part_of_the_account() -> None:
    cursor = _Cursor(_account())

    observed = observe(cursor, "acme_app_user", target="t1")

    assert observed.exists is True
    assert observed.roles == (
        RoleGrantState("ACME_APP_ROLE", True, False),
        RoleGrantState("CONNECT", False, True),
    )
    assert observed.direct_privileges == ("CREATE SESSION",)
    assert observed.default_tablespace == "ACME_DATA"
    assert observed.temporary_tablespace == "TEMP"
    assert observed.profile == "ACME_APP_PROFILE"
    assert observed.quotas == (Quota("ACME_DATA", "UNLIMITED"), Quota("USERS", "1048576"))
    assert observed.owns_segments is False
    assert observed.maintained_roles == frozenset({"CONNECT", "RESOURCE"})
    # The account is bound upper-cased, never interpolated.
    assert cursor.asked[0] == (USER_QUERY, {"name": "ACME_APP_USER"})


def test_observe_a_missing_account() -> None:
    cursor = _Cursor({USER_QUERY: []})

    observed = observe(cursor, "acme_app_user", target="t1")

    assert observed.exists is False
    assert observed.roles == ()
    assert [sql for sql, _ in cursor.asked] == [USER_QUERY, MAINTAINED_QUERY]


def test_observe_refuses_a_missing_account_where_dba_roles_has_no_oracle_maintained() -> None:
    """A create is refused on such a release too (UC-4 §7.1)."""
    cursor = _Cursor({USER_QUERY: [], MAINTAINED_QUERY: _ora("ORA-00904")})

    with pytest.raises(UnsupportedCapabilityError):
        observe(cursor, "acme_app_user", target="t1")


def test_observe_sets_owns_segments() -> None:
    cursor = _Cursor(_account(**{SEGMENTS_QUERY: [(1,)]}))

    assert observe(cursor, "acme_app_user", target="t1").owns_segments is True


def test_observe_falls_back_where_role_privs_has_no_inherited_column() -> None:
    cursor = _Cursor(
        _account(
            **{
                ROLE_PRIVS_QUERIES[0]: _ora("ORA-00904"),
                ROLE_PRIVS_QUERIES[1]: _ora("ORA-00904"),
                ROLE_PRIVS_QUERIES[2]: [("ACME_APP_ROLE", "NO", "NO")],
            }
        )
    )

    observed = observe(cursor, "acme_app_user", target="t1")

    assert observed.roles == (RoleGrantState("ACME_APP_ROLE", False, False),)


def test_observe_refuses_where_dba_roles_has_no_oracle_maintained() -> None:
    cursor = _Cursor(_account(**{MAINTAINED_QUERY: _ora("ORA-00904")}))

    with pytest.raises(UnsupportedCapabilityError) as caught:
        observe(cursor, "acme_app_user", target="t1")

    assert "t1" in str(caught.value)
    assert "ORACLE_MAINTAINED" in str(caught.value)


def test_observe_names_the_view_it_cannot_read() -> None:
    cursor = _Cursor(_account(**{QUOTAS_QUERY: _ora("ORA-00942")}))

    with pytest.raises(DriverError) as caught:
        observe(cursor, "acme_app_user", target="t1")

    assert "DBA_TS_QUOTAS" in str(caught.value)
    assert caught.value.category == "authorization"


# ------------------------------------------------------------------- checks ---


def _present(**overrides: Any) -> dict[str, Any]:
    answers: dict[str, Any] = {
        ROLE_QUERY: [("ACME_APP_ROLE", "NONE")],
        TABLESPACE_QUERY: [("ACME_DATA",)],
        provisioning.PROFILE_QUERY: [("ACME_APP_PROFILE",)],
        ADMIN_OPTION_QUERY: [("ACME_APP_ROLE",)],
    }
    answers.update(overrides)
    return answers


def _missing(cursor: _Cursor, **kwargs: Any) -> tuple[str, ...]:
    arguments: dict[str, Any] = {
        "roles": frozenset({"acme_app_role"}),
        "revokes": frozenset(),
        "profile": "acme_app_profile",
        "tablespaces": frozenset({"acme_data"}),
        "role_admin": False,
    }
    arguments.update(kwargs)
    return missing(cursor, **arguments)


def test_check_passes_where_everything_is_there() -> None:
    assert _missing(_Cursor(_present())) == ()


def test_check_names_each_missing_thing() -> None:
    cursor = _Cursor(
        _present(**{ROLE_QUERY: [], TABLESPACE_QUERY: [], provisioning.PROFILE_QUERY: []})
    )

    assert _missing(cursor) == (
        "role ACME_APP_ROLE",
        "profile ACME_APP_PROFILE",
        "tablespace ACME_DATA",
    )


def test_check_names_a_role_that_holds_the_account_s_name() -> None:
    """Users and roles share one namespace: a role named like the account to
    create is named first, and the query is asked only for a create."""
    cursor = _Cursor(_present(**{provisioning.ROLE_NAMED_QUERY: [("ACME_CLASH_ROLE",)]}))

    found = _missing(cursor, create="acme_clash_role")

    assert found[0].startswith("account ACME_CLASH_ROLE: a role of that name exists")
    assert "ORA-01920" in found[0]
    plain = _Cursor(_present(**{provisioning.ROLE_NAMED_QUERY: [("ACME_CLASH_ROLE",)]}))
    assert _missing(plain) == ()
    assert provisioning.ROLE_NAMED_QUERY not in [sql for sql, _ in plain.asked]


def test_check_names_a_role_without_admin_option() -> None:
    cursor = _Cursor(_present(**{ADMIN_OPTION_QUERY: [("ACME_OTHER_ROLE",)]}))

    assert _missing(cursor) == ("role ACME_APP_ROLE: no ADMIN OPTION",)
    assert _missing(_Cursor(_present(**{ADMIN_OPTION_QUERY: []}))) == (
        "role ACME_APP_ROLE: no ADMIN OPTION",
    )


def test_a_grant_needs_the_admin_option_on_its_exact_spelling() -> None:
    """A declared role is upper-cased, and the plan checked that spelling exists."""
    cursor = _Cursor(_present(**{ADMIN_OPTION_QUERY: [("acme_app_role",)]}))

    assert _missing(cursor) == ("role ACME_APP_ROLE: no ADMIN OPTION",)


def test_the_admin_option_is_read_once() -> None:
    cursor = _Cursor(_present())

    _missing(cursor, revokes=frozenset({"ACME_APP_ROLE", "ACME_HAND_ROLE"}))

    assert [sql for sql, _ in cursor.asked].count(ADMIN_OPTION_QUERY) == 1


def test_grant_any_role_stands_in_for_admin_option() -> None:
    cursor = _Cursor(_present(**{ADMIN_OPTION_QUERY: []}))

    assert _missing(cursor, role_admin=True) == ()
    assert ADMIN_OPTION_QUERY not in [sql for sql, _ in cursor.asked]


def test_check_names_a_revoke_without_admin_option() -> None:
    cursor = _Cursor(_present(**{ADMIN_OPTION_QUERY: []}))

    assert _missing(cursor, roles=frozenset(), revokes=frozenset({"ACME_HAND_ROLE"})) == (
        "role ACME_HAND_ROLE: no ADMIN OPTION",
    )


def test_a_revoke_passes_on_the_admin_held_role_of_its_exact_spelling() -> None:
    """The plan names a held role as the dictionary spells it, so a revoke
    needs ADMIN OPTION on that exact spelling."""
    cursor = _Cursor(_present(**{ADMIN_OPTION_QUERY: [("ACME_APP_ROLE",), ("hand_role",)]}))

    assert _missing(cursor, revokes=frozenset({"hand_role"})) == ()
    assert _missing(cursor, revokes=frozenset({"HAND_ROLE"})) == (
        "role HAND_ROLE: no ADMIN OPTION",
    )


def test_a_revoke_with_no_admin_held_role_is_refused() -> None:
    cursor = _Cursor(_present())

    assert _missing(cursor, revokes=frozenset({"hand_role"})) == (
        "role hand_role: no ADMIN OPTION",
    )


def test_check_refuses_a_role_that_holds_an_administrative_role() -> None:
    """Guardrail check 4 refuses an account holding DBA through another role,
    so a declared role that holds one is refused too."""
    cursor = _Cursor(_present(**{ROLES_QUERY: [("ACME_ADMIN_WRAPPER",), ("DBA",)]}))

    assert _missing(cursor) == ("role ACME_APP_ROLE: holds DBA, which guardrail check 4 refuses",)
    assert (ROLES_QUERY, {"name": "ACME_APP_ROLE"}) in cursor.asked


def test_check_refuses_where_the_roles_a_role_holds_cannot_be_read() -> None:
    cursor = _Cursor(_present(**{ROLES_QUERY: _ora("ORA-00942")}))

    assert _missing(cursor) == (
        "role ACME_APP_ROLE: DBA_ROLE_PRIVS cannot be read, so guardrail check 4 cannot be checked",
    )


# --------------------------------------------------------- statement_for ---

GRANT_ROLE = Action(ActionKind.GRANT, "acme_app_role", None)


@pytest.mark.parametrize(
    ("action", "text"),
    [
        (GRANT_ROLE, 'GRANT "ACME_APP_ROLE" TO "ACME_APP_USER"'),
        (
            Action(ActionKind.REVOKE, "hand_role", None),
            'REVOKE "hand_role" FROM "ACME_APP_USER"',
        ),
        (
            Action(ActionKind.ATTRIBUTE, "profile", "acme_app_profile"),
            'ALTER USER "ACME_APP_USER" PROFILE "ACME_APP_PROFILE"',
        ),
        (
            Action(ActionKind.ATTRIBUTE, "default_tablespace", "acme_data"),
            'ALTER USER "ACME_APP_USER" DEFAULT TABLESPACE "ACME_DATA"',
        ),
        (
            Action(ActionKind.ATTRIBUTE, "temporary_tablespace", "temp"),
            'ALTER USER "ACME_APP_USER" TEMPORARY TABLESPACE "TEMP"',
        ),
        (
            Action(ActionKind.ATTRIBUTE, "quota.ACME_DATA", "10M"),
            'ALTER USER "ACME_APP_USER" QUOTA 10M ON "ACME_DATA"',
        ),
    ],
)
def test_statement_for_each_action(action: Action, text: str) -> None:
    assert statement_for(action, ACCOUNT, scope=PDB).redacted == text


def test_statement_for_refuses_a_step_with_no_single_statement() -> None:
    with pytest.raises(ValueError, match="no single statement"):
        statement_for(
            Action(ActionKind.DEFAULT_ROLE, "roles", None, roles=("A",)), ACCOUNT, scope=PDB
        )


# ------------------------------------------------------------ the session ---


class _Connection:
    """A connection whose cursors share one :class:`_Cursor`."""

    def __init__(self, cursor: _Cursor) -> None:
        self._cursor = cursor

    def cursor(self) -> Any:
        connection = self

        class _Context:
            def __enter__(self) -> _Cursor:
                return connection._cursor

            def __exit__(self, *_: object) -> None:
                return None

        return _Context()


def _session(cursor: _Cursor, capabilities: frozenset[str] = frozenset()) -> Any:
    session_module = pytest.importorskip("sopuli.driver.oracle.session")
    session = session_module.OracleSession(
        connection=_Connection(cursor), target=_Target(), correlation_id="test"
    )
    session._scope = Scope(
        type="pdb", container="FREEPDB1", read_write=True, capabilities=capabilities
    )
    session._limit = UTF8
    return session


class _Target:
    name = "t1"


DESIRED = Desired(
    roles=frozenset({"acme_app_role"}),
    exact=False,
    profile=None,
    default_tablespace=None,
    temporary_tablespace=None,
    quotas=(),
)


def _ddl(cursor: _Cursor) -> list[str]:
    verbs = ("ALTER", "GRANT", "REVOKE", "CREATE")
    return [sql for sql, _ in cursor.asked if sql.split()[0] in verbs]


def _existing(**overrides: Any) -> dict[str, Any]:
    answers = _account(**{ROLE_PRIVS_QUERIES[0]: [("ACME_APP_ROLE", "YES", "NO")]})
    answers[NAME_QUERY] = [("ACME_APP_USER",)]
    answers[HELD_ROLES_QUERY] = [("ACME_APP_ROLE",), ("hand_role",)]
    answers.update(overrides)
    return answers


def test_create_account_needs_account_creation() -> None:
    cursor = _Cursor({})

    with pytest.raises(UnsupportedCapabilityError) as caught:
        _session(cursor).create_account("acme_app_user", PASSWORD, DESIRED)

    assert ACCOUNT_CREATION in str(caught.value)
    assert cursor.asked == []


def test_create_account_issues_create_user() -> None:
    cursor = _Cursor({})

    _session(cursor, frozenset({ACCOUNT_CREATION})).create_account(
        "acme_app_user", PASSWORD, DESIRED
    )

    assert _ddl(cursor) == ['CREATE USER "ACME_APP_USER" IDENTIFIED BY "Zx7-Quarry-Lantern-42"']


@pytest.mark.parametrize(
    ("action", "text"),
    [
        (
            Action(ActionKind.ATTRIBUTE, "profile", "acme_app_profile"),
            'ALTER USER "ACME_APP_USER" PROFILE "ACME_APP_PROFILE"',
        ),
        (
            Action(ActionKind.ATTRIBUTE, "default_tablespace", "acme_data"),
            'ALTER USER "ACME_APP_USER" DEFAULT TABLESPACE "ACME_DATA"',
        ),
        (
            Action(ActionKind.ATTRIBUTE, "temporary_tablespace", "temp"),
            'ALTER USER "ACME_APP_USER" TEMPORARY TABLESPACE "TEMP"',
        ),
        (
            # The plan names a held role in its own spelling, used as given.
            Action(ActionKind.REVOKE, "hand_role", None),
            'REVOKE "hand_role" FROM "ACME_APP_USER"',
        ),
    ],
)
def test_apply_action_issues_one_statement(action: Action, text: str) -> None:
    cursor = _Cursor(_existing())

    assert _session(cursor).apply_action("acme_app_user", action, DESIRED) is True
    assert _ddl(cursor) == [text]


@pytest.mark.parametrize("held", [[("ACME_APP_ROLE",)], [("ACME_APP_ROLE",), ("HAND_ROLE",)]])
def test_a_revoke_of_a_role_no_longer_held_issues_nothing(held: list[Any]) -> None:
    """The target state is reached already; only the exact spelling counts."""
    cursor = _Cursor(_existing(**{HELD_ROLES_QUERY: held}))
    action = Action(ActionKind.REVOKE, "hand_role", None)

    assert _session(cursor).apply_action("acme_app_user", action, DESIRED) is False
    assert _ddl(cursor) == []


def test_a_kept_lower_case_default_role_is_named_in_its_spelling() -> None:
    cursor = _Cursor(
        _existing(
            **{ROLE_PRIVS_QUERIES[0]: [("ACME_APP_ROLE", "NO", "NO"), ("hand_role", "YES", "NO")]}
        )
    )
    action = Action(ActionKind.DEFAULT_ROLE, "roles", None, roles=("ACME_APP_ROLE", "hand_role"))

    assert _session(cursor).apply_action("acme_app_user", action, DESIRED) is True
    assert _ddl(cursor) == ['ALTER USER "ACME_APP_USER" DEFAULT ROLE "ACME_APP_ROLE", "hand_role"']


def test_a_kept_role_named_with_a_comma_is_quoted_whole() -> None:
    cursor = _Cursor(
        _existing(**{ROLE_PRIVS_QUERIES[0]: [("ACME_APP_ROLE", "NO", "NO"), ("a,b", "YES", "NO")]})
    )
    action = Action(ActionKind.DEFAULT_ROLE, "roles", None, roles=("a,b", "ACME_APP_ROLE"))

    assert _session(cursor).apply_action("acme_app_user", action, DESIRED) is True
    assert _ddl(cursor) == ['ALTER USER "ACME_APP_USER" DEFAULT ROLE "a,b", "ACME_APP_ROLE"']


def test_a_missing_column_elsewhere_is_the_mapped_error() -> None:
    """Only a read with a narrower query to try reads ORA-00904 as a missing
    column; anywhere else it keeps its code, category and hint."""
    cursor = _Cursor({USER_QUERY: _ora("ORA-00904")})

    with pytest.raises(DriverError) as caught:
        observe(cursor, "acme_app_user", target="t1")

    assert caught.value.code == "ORA-00904"
    assert caught.value.category == "database"


def test_the_shared_hints_do_not_assume_user_apply() -> None:
    for code in ("ORA-01919", "ORA-01924", "ORA-00959", "ORA-02380"):
        hint = RULES[code].hint or ""
        assert "plan" not in hint
        assert "user apply" not in hint


def test_a_conditional_default_role_that_is_already_default_issues_nothing() -> None:
    cursor = _Cursor(_existing())
    action = Action(ActionKind.DEFAULT_ROLE, "roles", None, conditional=True)

    assert _session(cursor).apply_action("acme_app_user", action, DESIRED) is False
    assert _ddl(cursor) == []


def test_a_default_role_step_issues_the_list_the_re_read_gives() -> None:
    cursor = _Cursor(_existing(**{ROLE_PRIVS_QUERIES[0]: [("ACME_APP_ROLE", "NO", "NO")]}))
    action = Action(ActionKind.DEFAULT_ROLE, "roles", None, roles=("ACME_APP_ROLE",))

    assert _session(cursor).apply_action("acme_app_user", action, DESIRED) is True
    assert _ddl(cursor) == ['ALTER USER "ACME_APP_USER" DEFAULT ROLE "ACME_APP_ROLE"']


def test_check_refuses_an_administrative_role() -> None:
    found = _missing(_Cursor(_present()), roles=frozenset({"dba", "acme_app_role"}))

    assert found == ("role DBA: an administrative role, which guardrail check 4 refuses",)


@pytest.mark.parametrize("authentication", ["APPLICATION", "EXTERNAL", "GLOBAL"])
def test_check_refuses_a_role_that_cannot_be_a_default_role(authentication: str) -> None:
    cursor = _Cursor(_present(**{ROLE_QUERY: [("ACME_APP_ROLE", authentication)]}))

    assert _missing(cursor) == (f"role ACME_APP_ROLE: identified {authentication}",)


def test_a_password_role_can_be_a_default_role() -> None:
    assert _missing(_Cursor(_present(**{ROLE_QUERY: [("ACME_APP_ROLE", "PASSWORD")]}))) == ()


def test_check_refuses_where_authentication_type_cannot_be_read() -> None:
    cursor = _Cursor(_present(**{ROLE_QUERY: _ora("ORA-00904")}))

    assert _missing(cursor) == ("role ACME_APP_ROLE: DBA_ROLES.AUTHENTICATION_TYPE cannot be read",)
