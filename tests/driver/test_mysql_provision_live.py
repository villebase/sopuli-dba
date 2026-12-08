"""What `user apply` reads and checks on the tier-1 `mysql` service (#1775).

Tier 1. What only a server can answer: that a run-as account with §2.1's reads
and ``SELECT`` on ``mysql.default_roles`` reads an account, its roles and
which are default; that ``upper()`` on ``mysql.user.User`` finds a name that
differs only in case; and that each plan-time refusal of UC-4 §7.3 fires on
the rows the server really has. The run-as account holds ``CREATE USER``,
``acme_*_r1`` ``WITH ADMIN OPTION`` and not ``acme_*_r2``.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from contextlib import suppress
from dataclasses import dataclass
from typing import Any

import pytest

from sopuli.config.model import ExpandedTarget, Target, TargetMysql
from sopuli.driver.protocol import (
    ACCOUNT_ALTERATION,
    ACCOUNT_CREATION,
    ROLE_ADMIN,
    Credential,
    DriverError,
)
from sopuli.exit_codes import ExitCode
from sopuli.provision import ActionKind, Desired, RoleGrantState, plan
from sopuli.secrets import Secret

pymysql = pytest.importorskip("pymysql")
session_module = pytest.importorskip("sopuli.driver.mysql.session")
provisioning = pytest.importorskip("sopuli.driver.mysql.provisioning")


@dataclass
class Estate:
    session: Any
    names: dict[str, str]
    live: Any

    def admin(self, *statements: str) -> None:
        """Statements as root, with no bind values, so a `%` is literal."""
        with self.live.connect() as admin, admin.cursor() as cursor:
            for statement in statements:
                cursor.execute(statement)

    def check(self, **kw: Any) -> tuple[str, ...]:
        args: dict[str, Any] = {"profile": None, "tablespaces": frozenset()}
        args.update(kw)
        roles = args.pop("roles", frozenset())
        return tuple(self.session.check_provisionable(frozenset(roles), **args))


def _connect(live: Any, user: str, password: str) -> Any:
    target = ExpandedTarget(
        target=Target(
            name="tier1-mysql",
            type="mysql",
            dsn=live.dsn,
            mysql=TargetMysql(ssl_mode="REQUIRED"),
        )
    )
    return session_module.MysqlDriver(correlation_id="tier1").connect(
        target, Credential(username=user, secret=Secret(password))
    )


@pytest.fixture
def estate(live_mysql: Any) -> Iterator[Estate]:
    suffix = uuid.uuid4().hex[:8]
    names = {
        "runas": f"sopuli_runas_{suffix}",
        "r1": f"acme_{suffix}_r1",
        "r2": f"acme_{suffix}_r2",
        "app": f"acme_{suffix}_app",
        "other": f"acme_{suffix}_other",
    }
    password = uuid.uuid4().hex
    with live_mysql.connect() as admin, admin.cursor() as cursor:
        cursor.execute("create user %s@'%%' identified by %s", (names["runas"], password))
        cursor.execute("create role %s@'%%', %s@'%%'", (names["r1"], names["r2"]))
        cursor.execute("grant %s@'%%' to %s@'%%' with admin option", (names["r1"], names["runas"]))
    live_mysql.grant_section_2(names["runas"])
    with live_mysql.connect() as admin, admin.cursor() as cursor:
        cursor.execute("grant select on mysql.default_roles to %s@'%%'", (names["runas"],))
    session = _connect(live_mysql, names["runas"], password)
    try:
        yield Estate(session=session, names=names, live=live_mysql)
    finally:
        session.close()
        with live_mysql.connect() as admin, admin.cursor() as cursor:
            cursor.execute("select User, Host from mysql.user where User like %s", (f"%{suffix}%",))
            for user, host in cursor.fetchall():
                with suppress(pymysql.Error):
                    cursor.execute("drop user %s@%s", (user, host))


def test_the_run_as_account_can_create_and_alter_and_lacks_role_admin(estate: Estate) -> None:
    scope = estate.session.scope()
    assert scope.supports(ACCOUNT_CREATION)
    assert scope.supports(ACCOUNT_ALTERATION)
    assert not scope.supports(ROLE_ADMIN)


def test_a_missing_account_is_planned_with_its_default_roles_after_the_grants(
    estate: Estate,
) -> None:
    names = estate.names
    app = f"{names['app']}@%"

    seen = estate.session.observe_account(app)

    assert seen.exists is False
    assert seen.grants_default is False
    assert estate.check(roles={f"{names['r1']}@%"}, create=app) == ()


def test_an_account_reads_its_roles_which_are_default_and_its_global_privileges(
    estate: Estate,
) -> None:
    n = estate.names
    estate.admin(
        f"create user `{n['app']}`@`%` identified by 'Acme-pw1'",
        f"grant `{n['r1']}`@`%`, `{n['r2']}`@`%` to `{n['app']}`@`%`",
        f"set default role `{n['r1']}`@`%` to `{n['app']}`@`%`",
        f"grant process, backup_admin on *.* to `{n['app']}`@`%`",
    )

    seen = estate.session.observe_account(f"{n['app']}@%")

    assert seen.exists is True
    assert seen.roles == (
        RoleGrantState(f"{n['r1']}@%", True),
        RoleGrantState(f"{n['r2']}@%", False),
    )
    assert seen.direct_privileges == ("BACKUP_ADMIN", "PROCESS")


def test_a_role_the_run_as_account_does_not_administer_is_named(estate: Estate) -> None:
    r2 = f"{estate.names['r2']}@%"
    assert estate.check(roles={r2}) == (
        f"role {r2}: no WITH ADMIN OPTION, and the run-as account has no ROLE_ADMIN",
    )
    assert estate.check(revokes={r2}) == (
        f"role {r2}: no WITH ADMIN OPTION, and the run-as account has no ROLE_ADMIN",
    )


def test_a_declared_role_matches_by_upper_and_a_role_at_another_host_is_missing(
    estate: Estate,
) -> None:
    r1 = estate.names["r1"]
    assert estate.check(roles={f"{r1.upper()}@%"}) == ()
    assert estate.check(roles={f"{r1}@localhost"}) == (f"role {r1}@localhost",)


def test_a_role_that_matches_two_roles_is_refused(estate: Estate) -> None:
    r1 = estate.names["r1"]
    estate.admin(f"create role `{r1.upper()}`@`%`")
    assert estate.check(roles={f"{r1}@%"}) == (
        f"role {r1}@%: matches more than one role: {r1.upper()}@%, {r1}@%",
    )


def test_a_create_is_refused_where_a_user_part_differs_only_in_case(estate: Estate) -> None:
    app = estate.names["app"]
    estate.admin(f"create user `{app.upper()}`@`192.0.2.5` identified by 'Acme-pw1'")
    found = estate.check(create=f"{app}@%")
    assert found == (
        f"account {app}@%: the server has {app.upper()}@192.0.2.5, whose user part differs "
        "only in case; user apply does not create a second account a DBA reads as the same "
        "name",
    )


def test_a_create_at_a_closer_host_is_refused_unless_both_are_declared(estate: Estate) -> None:
    app = estate.names["app"]
    estate.admin(f"create user `{app}`@`%` identified by 'Acme-pw1'")
    assert len(estate.check(create=f"{app}@10.%")) == 1
    declared = frozenset({f"{app}@%", f"{app}@10.%"})
    assert estate.check(create=f"{app}@10.%", declared=declared) == ()


def test_an_account_another_account_holds_is_refused(estate: Estate) -> None:
    n = estate.names
    estate.admin(
        f"create user `{n['app']}`@`%` identified by 'Acme-pw1'",
        f"create user `{n['other']}`@`%` identified by 'Acme-pw1'",
        f"grant `{n['app']}`@`%` to `{n['other']}`@`%`",
    )
    assert estate.check(account=f"{n['app']}@%") == (
        f"account {n['app']}@%: held as a role by {n['other']}@%, which would gain every "
        "role user apply grants it",
    )


def test_a_declared_mandatory_role_is_a_config_error(estate: Estate) -> None:
    r1 = estate.names["r1"]
    with estate.live.connect() as admin, admin.cursor() as cursor:
        cursor.execute("select @@global.mandatory_roles")
        (saved,) = cursor.fetchone()
    estate.admin(f"set global mandatory_roles = '`{r1}`@`%`'")
    try:
        with pytest.raises(provisioning.MandatoryRoleDeclaredError) as caught:
            estate.check(roles={f"{r1}@%"})
    finally:
        with estate.live.connect() as admin, admin.cursor() as cursor:
            cursor.execute("set global mandatory_roles = %s", (saved or "",))
    assert caught.value.exit_code == ExitCode.CONFIG_INVALID


def test_a_run_as_account_that_cannot_read_default_roles_is_told_which_grants(
    estate: Estate,
) -> None:
    n = estate.names
    estate.admin(
        f"create user `{n['app']}`@`%` identified by 'Acme-pw1'",
        f"revoke select on mysql.default_roles from `{n['runas']}`@`%`",
    )
    with pytest.raises(DriverError) as caught:
        estate.session.observe_account(f"{n['app']}@%")
    assert caught.value.code == "1142"
    assert "section 9" in str(caught.value.hint)


# ----------------------------------------------------------- the statements ---


def _desired(*roles: str, exact: bool = False) -> Desired:
    return Desired(
        roles=frozenset(roles),
        exact=exact,
        profile=None,
        default_tablespace=None,
        temporary_tablespace=None,
        quotas=(),
    )


def _run(estate: Estate, account: str, desired: Desired, secret: Secret) -> list[bool]:
    """Plan ``account`` and run every step, as `user apply` does."""
    actions, _ = plan(desired, estate.session.observe_account(account))
    went = []
    for action in actions:
        if action.kind is ActionKind.CREATE:
            estate.session.create_account(account, secret, desired)
            went.append(True)
        else:
            went.append(estate.session.apply_action(account, action, desired))
    return went


def test_a_created_account_converges_logs_in_and_a_second_plan_is_empty(
    estate: Estate,
) -> None:
    """Create, grant, set the default roles; then nothing to do (invariant 9).
    The account is created as the config writes it, and its default role is
    named in the server's spelling though declared in upper case."""
    n = estate.names
    app = f"{n['app']}@%"
    password = f"Acme-Create-{uuid.uuid4().hex[:12]}"
    desired = _desired(f"{n['r1'].upper()}@%")

    assert _run(estate, app, desired, Secret(password)) == [True, True, True]

    seen = estate.session.observe_account(app)
    assert seen.roles == (RoleGrantState(f"{n['r1']}@%", True),)
    assert plan(desired, seen) == ((), ())
    estate.live.connect_as(n["app"], password).close()


def test_with_every_role_active_at_login_the_default_roles_are_still_set(
    estate: Estate,
) -> None:
    """UC-4 §7.3: the tool sets them anyway, so the account stays set up if
    the variable is turned off, and a second run is in sync."""
    n = estate.names
    app = f"{n['app']}@%"
    with estate.live.connect() as admin, admin.cursor() as cursor:
        cursor.execute("select @@global.activate_all_roles_on_login")
        (saved,) = cursor.fetchone()
    estate.admin("set global activate_all_roles_on_login = ON")
    try:
        desired = _desired(f"{n['r1']}@%")
        _run(estate, app, desired, Secret("Acme-Active-pw1"))
        seen = estate.session.observe_account(app)
    finally:
        estate.admin(f"set global activate_all_roles_on_login = {int(saved)}")
    assert seen.roles == (RoleGrantState(f"{n['r1']}@%", True),)
    assert plan(desired, seen) == ((), ())


def test_exact_revokes_a_hand_granted_role_and_a_second_revoke_sends_nothing(
    estate: Estate,
) -> None:
    n = estate.names
    app = f"{n['app']}@%"
    estate.admin(
        f"create user `{n['app']}`@`%` identified by 'Acme-pw1'",
        f"grant `{n['r1']}`@`%` to `{n['app']}`@`%`",
        f"set default role `{n['r1']}`@`%` to `{n['app']}`@`%`",
        f"grant `{n['r1']}`@`%` to `{n['runas']}`@`%` with admin option",
    )
    actions, _ = plan(_desired(exact=True), estate.session.observe_account(app))
    (revoke,) = actions

    assert estate.session.apply_action(app, revoke, _desired(exact=True)) is True
    assert estate.session.observe_account(app).roles == ()
    assert estate.session.apply_action(app, revoke, _desired(exact=True)) is False


def test_a_kept_default_role_is_named_as_held_beside_a_role_differing_in_case(
    estate: Estate,
) -> None:
    """#1781: a kept role is named as the account holds it, not looked up by
    upper(), which would find its twin too and fail after the grant went."""
    n = estate.names
    app = f"{n['app']}@%"
    kept, twin = f"{n['r2']}_k", f"{n['r2'].upper()}_K"
    estate.admin(
        f"create role `{kept}`@`%`, `{twin}`@`%`",
        f"create user `{n['app']}`@`%` identified by 'Acme-pw1'",
        f"grant `{kept}`@`%` to `{n['app']}`@`%`",
        f"set default role `{kept}`@`%` to `{n['app']}`@`%`",
    )
    try:
        desired = _desired(f"{n['r1']}@%")
        assert _run(estate, app, desired, Secret("Acme-Kept-pw1")) == [True, True]
        seen = estate.session.observe_account(app)
    finally:
        estate.admin(f"drop role `{kept}`@`%`, `{twin}`@`%`")
    assert seen.roles == (
        RoleGrantState(f"{n['r1']}@%", True),
        RoleGrantState(f"{kept}@%", True),
    )


def test_a_grant_without_the_right_to_the_role_names_the_run_as_account(
    estate: Estate,
) -> None:
    """The run-as account holds r2 without WITH ADMIN OPTION: 1227, with
    user apply's hint rather than the tool account's."""
    n = estate.names
    app = f"{n['app']}@%"
    estate.admin(f"create user `{n['app']}`@`%` identified by 'Acme-pw1'")
    desired = _desired(f"{n['r2']}@%")
    actions, _ = plan(desired, estate.session.observe_account(app))
    grant = next(a for a in actions if a.kind is ActionKind.GRANT)
    with pytest.raises(DriverError) as caught:
        estate.session.apply_action(app, grant, desired)
    assert caught.value.code == "1227"
    assert "run-as account lacks the right to the role" in str(caught.value.hint)


def test_a_create_reaches_no_log_with_the_password_and_logs_in(estate: Estate) -> None:
    """Invariant 15 for the create. With the general log on, written to a
    table, and the long statement history on, the run-as account creates the
    account. Both hold the statement, and neither holds the password."""
    n = estate.names
    password = f"Acme-Leak-{uuid.uuid4().hex[:12]}"
    consumer = (
        "select enabled from performance_schema.setup_consumers "
        "where name = 'events_statements_history_long'"
    )
    with estate.live.connect() as admin, admin.cursor() as cursor:
        cursor.execute("select @@global.log_output, @@global.general_log")
        log_output, general_log = cursor.fetchone()
        cursor.execute(consumer)
        (enabled,) = cursor.fetchone()
    estate.admin(
        "set global log_output = 'TABLE'",
        "set global general_log = 'ON'",
        "update performance_schema.setup_consumers set enabled = 'YES' "
        "where name = 'events_statements_history_long'",
    )
    try:
        estate.session.create_account(f"{n['app']}@%", Secret(password), _desired())
        with estate.live.connect() as admin, admin.cursor() as cursor:
            cursor.execute(
                "select convert(argument using utf8mb4) from mysql.general_log "
                "where convert(argument using utf8mb4) like %s",
                (f"%{n['app']}%",),
            )
            logged = [row[0] for row in cursor.fetchall()]
            cursor.execute(
                "select sql_text from performance_schema.events_statements_history_long "
                "where sql_text like %s",
                (f"%{n['app']}%",),
            )
            history = [row[0] for row in cursor.fetchall()]
    finally:
        with estate.live.connect() as admin, admin.cursor() as cursor:
            cursor.execute("set global general_log = 'OFF'")
            cursor.execute("truncate table mysql.general_log")
            cursor.execute("set global log_output = %s", (log_output,))
            cursor.execute("set global general_log = %s", (general_log,))
            cursor.execute(
                "update performance_schema.setup_consumers set enabled = %s "
                "where name = 'events_statements_history_long'",
                (enabled,),
            )

    assert any("CREATE USER" in line for line in logged), "the log saw the statement"
    assert any("CREATE USER" in line for line in history), "the history saw it"
    assert not any(password in line for line in [*logged, *history])
    estate.live.connect_as(n["app"], password).close()


def test_a_create_of_a_name_that_exists_keeps_the_servers_code(estate: Estate) -> None:
    """Another actor created it after the plan read: 1396, the code #1777
    reads as a create someone beat (probe 14, UA4)."""
    n = estate.names
    estate.admin(f"create user `{n['app']}`@`%` identified by 'Acme-pw1'")
    with pytest.raises(DriverError) as caught:
        estate.session.create_account(f"{n['app']}@%", Secret("Acme-Beat-pw1"), _desired())
    assert caught.value.code == "1396"
    assert caught.value.password_sent is True
    assert "0x" not in str(caught.value)
