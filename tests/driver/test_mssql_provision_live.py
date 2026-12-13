"""What `user apply` reads and checks on a live SQL Server (#1793).

Tier 1. `sa` makes a database with two roles: one a run-as login may change,
and one that holds `ALTER` on the database, which guardrail check 4 refuses.
It makes a login with a user there, a member of the first role, and a
run-as login with the rights UC-4 §7.5 names, read through the driver's own
session. Everything this file makes starts `w2_` and is dropped after.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import replace
from typing import Any

import pytest

pytest.importorskip("pyodbc")
session_module = pytest.importorskip("sopuli.driver.mssql.session")

from sopuli.config.model import ExpandedTarget, Target, TargetMssql  # noqa: E402
from sopuli.driver.protocol import Credential, DriverError  # noqa: E402
from sopuli.provision import (  # noqa: E402
    POLICY_FLAGS,
    Action,
    ActionKind,
    Desired,
    RoleGrantState,
)
from sopuli.secrets import Secret  # noqa: E402

DB = "w2_acme_up_db"
ACCOUNT, NEW = "w2_acme_up_app", "w2_acme_up_new"
RUN_AS, BARE, VIEWER = "w2_acme_up_dba", "w2_acme_up_bare", "w2_acme_up_viewer"
#: A login with server rights and no user in the database, and a sysadmin
#: login with none, which enters as dbo.
OUTSIDER, ADMIN = "w2_acme_up_outsider", "w2_acme_up_admin"
PASSWORD = "W2-run-as-pw1"

#: A role whose name ``HAS_PERMS_BY_NAME`` would parse as two parts, unquoted.
DOTTED = "acme.read role"


def _sa(live_mssql: Any, *statements: str, database: str = "master") -> None:
    connection = live_mssql.connect()
    try:
        cursor = connection.cursor()
        if database != "master":
            cursor.execute(f"USE [{database}]")
        for statement in statements:
            cursor.execute(statement)
    finally:
        connection.close()


def _drop(live_mssql: Any) -> None:
    _sa(
        live_mssql,
        f"IF DB_ID(N'{DB}') IS NOT NULL BEGIN ALTER DATABASE [{DB}] SET SINGLE_USER "
        f"WITH ROLLBACK IMMEDIATE; DROP DATABASE [{DB}]; END",
        *(
            f"IF SUSER_ID(N'{name}') IS NOT NULL DROP LOGIN [{name}]"
            for name in (ACCOUNT, NEW, RUN_AS, BARE, VIEWER, OUTSIDER, ADMIN)
        ),
    )


@pytest.fixture
def made(live_mssql: Any) -> Iterator[Any]:
    _drop(live_mssql)
    try:
        _sa(
            live_mssql,
            f"CREATE DATABASE [{DB}]",
            f"CREATE LOGIN [{ACCOUNT}] WITH PASSWORD = N'W2-app-pw1', CHECK_POLICY = OFF",
            f"CREATE LOGIN [{RUN_AS}] WITH PASSWORD = N'{PASSWORD}', CHECK_POLICY = OFF",
            f"GRANT ALTER ANY LOGIN TO [{RUN_AS}]",
            f"CREATE LOGIN [{BARE}] WITH PASSWORD = N'{PASSWORD}', CHECK_POLICY = OFF",
            f"CREATE LOGIN [{VIEWER}] WITH PASSWORD = N'{PASSWORD}', CHECK_POLICY = OFF",
            f"GRANT VIEW ANY DEFINITION TO [{VIEWER}]",
            f"CREATE LOGIN [{OUTSIDER}] WITH PASSWORD = N'{PASSWORD}', CHECK_POLICY = OFF",
            f"GRANT ALTER ANY LOGIN TO [{OUTSIDER}]",
            f"GRANT VIEW ANY DEFINITION TO [{OUTSIDER}]",
            f"CREATE LOGIN [{ADMIN}] WITH PASSWORD = N'{PASSWORD}', CHECK_POLICY = OFF",
            f"ALTER SERVER ROLE sysadmin ADD MEMBER [{ADMIN}]",
        )
        _sa(
            live_mssql,
            "CREATE ROLE acme_app_role",
            "CREATE ROLE acme_ops_role",
            "GRANT ALTER TO acme_ops_role",
            f"CREATE USER [{ACCOUNT}] FOR LOGIN [{ACCOUNT}]",
            f"ALTER ROLE acme_app_role ADD MEMBER [{ACCOUNT}]",
            f"CREATE USER [{RUN_AS}] FOR LOGIN [{RUN_AS}]",
            f"GRANT ALTER ANY USER TO [{RUN_AS}]",
            f"GRANT ALTER ON ROLE::acme_app_role TO [{RUN_AS}]",
            f"CREATE ROLE [{DOTTED}]",
            f"GRANT ALTER ON ROLE::[{DOTTED}] TO [{RUN_AS}]",
            f"GRANT VIEW DEFINITION TO [{RUN_AS}]",
            f"CREATE USER [{BARE}] FOR LOGIN [{BARE}]",
            f"CREATE USER [{VIEWER}] FOR LOGIN [{VIEWER}]",
            f"GRANT VIEW DEFINITION TO [{VIEWER}]",
            database=DB,
        )
        yield live_mssql
    finally:
        _drop(live_mssql)


def _session(live_mssql: Any, login: str = RUN_AS, password: str = PASSWORD) -> Any:
    target = ExpandedTarget(
        target=Target(
            name="tier1-mssql",
            type="mssql",
            dsn=live_mssql.dsn,
            mssql=TargetMssql(trust_server_certificate=True),
        )
    )
    driver = session_module.MssqlDriver(correlation_id="tier1")
    return driver.connect(target, Credential(login, Secret(password)))


def _desired(roles: frozenset[str] = frozenset()) -> Desired:
    return Desired(
        roles=roles,
        exact=False,
        profile=None,
        default_tablespace=None,
        temporary_tablespace=None,
        quotas=(),
        databases=(DB,),
    )


def _check(live_mssql: Any, login: str = RUN_AS, **kw: Any) -> tuple[str, ...]:
    args: dict[str, Any] = {"profile": None, "tablespaces": frozenset(), "desired": _desired()}
    args.update(kw)
    roles = args.pop("roles", frozenset())
    session = _session(live_mssql, login)
    try:
        return tuple(session.check_provisionable(roles, **args))
    finally:
        session.close()


def test_a_login_is_read_with_its_user_and_its_role(made: Any) -> None:
    session = _session(made)
    try:
        observed = session.observe_account(ACCOUNT, (DB,))
    finally:
        session.close()
    assert observed.exists
    assert observed.users == frozenset({DB.upper()})
    assert observed.roles == (RoleGrantState(f"{DB}.acme_app_role", True),)
    assert f"{DB}.public" in observed.maintained_roles
    assert f"{DB}.db_owner" in observed.maintained_roles


def test_a_login_that_does_not_exist_is_read_as_absent(made: Any) -> None:
    session = _session(made)
    try:
        assert not session.observe_account(NEW, (DB,)).exists
    finally:
        session.close()


def test_a_create_with_the_rights_uc4_names_lacks_nothing(made: Any) -> None:
    found = _check(made, create=NEW, roles=frozenset({f"{DB}.ACME_APP_ROLE".upper()}))
    assert found == ()


def test_check_4_refuses_a_role_with_alter_on_the_database(made: Any) -> None:
    found = _check(made, create=NEW, roles=frozenset({f"{DB}.ACME_OPS_ROLE".upper()}))
    assert found == (
        f"role {DB}.acme_ops_role: holds ALTER on DATABASE, which guardrail check 4 refuses",
    )


def test_a_fixed_role_needs_db_owner(made: Any) -> None:
    found = _check(made, create=NEW, roles=frozenset({f"{DB}.DB_DATAREADER".upper()}))
    assert found == (
        f"role {DB}.db_datareader: a fixed role, and the run-as login is not a member of db_owner",
    )


def test_a_login_that_cannot_see_the_principals_is_refused_before_any_role(
    made: Any,
) -> None:
    """Without VIEW DEFINITION the catalog hides the roles, so none is read."""
    found = _check(made, BARE, create=NEW, roles=frozenset({f"{DB}.ACME_APP_ROLE".upper()}))
    assert found == (
        "the run-as login: no ALTER ANY LOGIN (UC-4 §7.5)",
        f"database {DB}: the run-as login has no VIEW DEFINITION there, so it cannot read "
        "the roles and users",
    )


def test_a_login_without_the_rights_is_named_for_each(made: Any) -> None:
    found = _check(made, VIEWER, create=NEW, roles=frozenset({f"{DB}.ACME_APP_ROLE".upper()}))
    assert found == (
        "the run-as login: no ALTER ANY LOGIN (UC-4 §7.5)",
        f"database {DB}: the run-as login has no ALTER ANY USER",
        f"role {DB}.acme_app_role: the run-as login has no ALTER on it",
    )


def test_an_existing_login_with_its_user_needs_no_alter_any_user(made: Any) -> None:
    assert _check(made, VIEWER, account=ACCOUNT) == ()


def test_an_existing_login_whose_flags_differ_needs_alter_any_login(made: Any) -> None:
    """The login was made with the policy off, the default declares it on,
    and the plan's step is named to the check."""
    step = frozenset({POLICY_FLAGS})
    assert _check(made, VIEWER, account=ACCOUNT, attributes=step) == (
        "the run-as login: no ALTER ANY LOGIN, which a login's policy flags need (UC-4 §7.5)",
    )
    assert _check(made, account=ACCOUNT, attributes=step) == ()
    # Held for the vault's record, the plan has no step, and needs no right.
    assert _check(made, VIEWER, account=ACCOUNT) == ()


def test_expiration_turned_on_is_tried_and_rolled_back_at_plan_time(made: Any) -> None:
    """The plan tries the flags in a transaction it rolls back (#1814). The
    Linux images have no maximum password age (CT5), so the password is not
    expired, and the login keeps the flags it had."""
    declared = replace(_desired(), check_expiration=True)
    step = frozenset({POLICY_FLAGS})
    assert _check(made, account=ACCOUNT, attributes=step, desired=declared) == ()
    assert _flags(made, ACCOUNT)[:2] == (0, 0)
    _session(made, ACCOUNT, "W2-app-pw1").close()


def test_a_role_whose_name_holds_a_dot_and_a_space_is_checked_as_one_name(made: Any) -> None:
    found = _check(made, create=NEW, roles=frozenset({f"{DB}.{DOTTED}".upper()}))
    assert found == ()


def test_a_login_the_run_as_login_cannot_see_is_named(made: Any) -> None:
    assert _check(made, BARE, account=ACCOUNT) == (
        f"login {ACCOUNT}: the run-as login cannot see it; it needs ALTER ANY LOGIN or "
        "VIEW ANY DEFINITION",
    )


def test_a_login_with_no_user_in_the_database_is_named_not_refused_by_the_server(
    made: Any,
) -> None:
    """Without a user, a read of the database's catalog is refused, 916, so
    the check asks first."""
    found = _check(made, OUTSIDER, create=NEW, roles=frozenset({f"{DB}.ACME_APP_ROLE".upper()}))
    assert found == (f"database {DB}: the run-as login has no user there",)


def test_a_sysadmin_login_enters_as_dbo_and_lacks_nothing(made: Any) -> None:
    found = _check(made, ADMIN, create=NEW, roles=frozenset({f"{DB}.DB_DATAREADER".upper()}))
    assert found == ()


# ------------------------------------------------------------------ apply ---

NEW_PASSWORD = "W2-new-pw1-Acme"


def _flags(live_mssql: Any, login: str) -> tuple[int, int, str]:
    connection = live_mssql.connect()
    try:
        cursor = connection.cursor()
        cursor.execute(
            "SELECT is_policy_checked, is_expiration_checked, default_database_name "
            "FROM sys.sql_logins WHERE name = ?",
            login,
        )
        policy, expiration, database = cursor.fetchone()
        return int(policy), int(expiration), str(database)
    finally:
        connection.close()


def _step(session: Any, kind: ActionKind, subject: str) -> bool:
    return bool(session.apply_action(NEW, Action(kind, subject, None), _desired()))


def test_a_login_is_created_given_a_user_and_a_role_and_converges(made: Any) -> None:
    """Each step reads the server first, so a second run sends nothing."""
    role = f"{DB}.ACME_APP_ROLE"
    session = _session(made)
    try:
        session.create_account(NEW, Secret(NEW_PASSWORD), _desired())
        assert _step(session, ActionKind.CREATE_USER, DB)
        assert _step(session, ActionKind.GRANT, role)
        observed = session.observe_account(NEW, (DB,))
        assert not _step(session, ActionKind.CREATE_USER, DB)
        assert session._read(lambda cursor: cursor.execute("SELECT DB_NAME()").fetchone()[0]) == (
            "master"
        )
    finally:
        session.close()
    assert observed.users == frozenset({DB.upper()})
    assert observed.roles == (RoleGrantState(f"{DB}.acme_app_role", True),)
    assert _flags(made, NEW) == (1, 0, DB)
    # The value the client computed logs in, with the policy on (CT0).
    _session(made, NEW, NEW_PASSWORD).close()


def test_a_revoke_drops_the_role_once(made: Any) -> None:
    session = _session(made)
    try:
        session.create_account(NEW, Secret(NEW_PASSWORD), _desired())
        _step(session, ActionKind.CREATE_USER, DB)
        _step(session, ActionKind.GRANT, f"{DB}.ACME_APP_ROLE")
        assert _step(session, ActionKind.REVOKE, f"{DB}.acme_app_role")
        assert not _step(session, ActionKind.REVOKE, f"{DB}.acme_app_role")
        assert session.observe_account(NEW, (DB,)).roles == ()
    finally:
        session.close()


def test_a_create_without_databases_leaves_master_the_default(made: Any) -> None:
    session = _session(made)
    try:
        session.create_account(
            NEW, Secret(NEW_PASSWORD), replace(_desired(), databases=(), check_expiration=True)
        )
    finally:
        session.close()
    assert _flags(made, NEW) == (1, 1, "master")


def test_a_login_that_exists_is_refused_with_the_value_left_out(made: Any) -> None:
    session = _session(made)
    try:
        with pytest.raises(DriverError) as raised:
            session.create_account(ACCOUNT, Secret(NEW_PASSWORD), _desired())
    finally:
        session.close()
    assert raised.value.code == "15025"
    assert raised.value.password_sent
    assert "0x" not in str(raised.value)
    assert "run `user apply` again" in (raised.value.hint or "")


def test_a_fixed_role_without_db_owner_is_answered_15151_with_its_hint(made: Any) -> None:
    session = _session(made)
    try:
        session.create_account(NEW, Secret(NEW_PASSWORD), _desired())
        _step(session, ActionKind.CREATE_USER, DB)
        with pytest.raises(DriverError) as raised:
            _step(session, ActionKind.GRANT, f"{DB}.DB_DATAREADER")
        start = session._read(lambda cursor: cursor.execute("SELECT DB_NAME()").fetchone()[0])
    finally:
        session.close()
    assert raised.value.code == "15151"
    assert "db_owner" in (raised.value.hint or "")
    assert start == "master"


# ------------------------------------------------------------ policy flags ---

FLAGS = Action(ActionKind.ATTRIBUTE, "policy_flags", "on, on")


def test_a_logins_flags_are_read_and_set_in_one_statement_once(made: Any) -> None:
    """ACCOUNT was made with the policy off. The run-as login, with ALTER ANY
    LOGIN, turns both flags on, and a second step sends nothing (#1794)."""
    declared = replace(_desired(), check_expiration=True)
    session = _session(made)
    try:
        before = session.observe_account(ACCOUNT, (DB,))
        assert session.apply_action(ACCOUNT, FLAGS, declared)
        assert not session.apply_action(ACCOUNT, FLAGS, declared)
    finally:
        session.close()
    assert (before.check_policy, before.check_expiration, before.must_change) == (
        False,
        False,
        False,
    )
    assert _flags(made, ACCOUNT)[:2] == (1, 1)
    _session(made, ACCOUNT, "W2-app-pw1").close()


def test_a_login_with_must_change_pending_keeps_its_flags(made: Any) -> None:
    """The server refuses either flag off while MUST_CHANGE is pending, so
    the step is refused before it is sent (#1790, Q2)."""
    _sa(
        made,
        f"ALTER LOGIN [{ACCOUNT}] WITH PASSWORD = N'W2-app-pw2' MUST_CHANGE, "
        "CHECK_POLICY = ON, CHECK_EXPIRATION = ON",
    )
    session = _session(made)
    try:
        assert session.observe_account(ACCOUNT, (DB,)).must_change
        with pytest.raises(DriverError, match="MUST_CHANGE is pending"):
            session.apply_action(ACCOUNT, FLAGS, _desired())
    finally:
        session.close()
    assert _flags(made, ACCOUNT)[:2] == (1, 1)
