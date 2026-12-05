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
from sopuli.driver.oracle.errors import RULES, classify
from sopuli.driver.oracle.provisioning import (
    ADMIN_OPTION_QUERY,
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
from sopuli.provision import RoleGrantState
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
    assert len(cursor.asked) == 1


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
        ADMIN_OPTION_QUERY: [("YES",)],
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


def test_check_names_a_role_without_admin_option() -> None:
    cursor = _Cursor(_present(**{ADMIN_OPTION_QUERY: [("NO",)]}))

    assert _missing(cursor) == ("role ACME_APP_ROLE: no ADMIN OPTION",)
    assert _missing(_Cursor(_present(**{ADMIN_OPTION_QUERY: []}))) == (
        "role ACME_APP_ROLE: no ADMIN OPTION",
    )


def test_grant_any_role_stands_in_for_admin_option() -> None:
    cursor = _Cursor(_present(**{ADMIN_OPTION_QUERY: []}))

    assert _missing(cursor, role_admin=True) == ()
    assert ADMIN_OPTION_QUERY not in [sql for sql, _ in cursor.asked]


def test_check_names_a_revoke_without_admin_option() -> None:
    cursor = _Cursor(_present(**{ADMIN_OPTION_QUERY: []}))

    assert _missing(cursor, roles=frozenset(), revokes=frozenset({"acme_hand_role"})) == (
        "role ACME_HAND_ROLE: no ADMIN OPTION",
    )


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
