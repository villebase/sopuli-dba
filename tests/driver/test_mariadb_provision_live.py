"""What `user apply` reads, checks and sends on the tier-1 `mariadb` service
(#1787).

Tier 1. What only a server can answer: that a run-as account with §2.1's
reads finds an account, its roles and its one default role; that each
plan-time refusal of UC-4 §7.4 fires on the rows the server really has; and
that a create, its grant and its default role converge, so a second plan is
empty. The run-as account holds ``CREATE USER``, ``UPDATE`` on ``mysql.*``,
and ``acme_*_r1`` ``WITH ADMIN OPTION``, and not ``acme_*_r2``.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from contextlib import suppress
from dataclasses import dataclass
from typing import Any

import pytest

from sopuli.config.model import ExpandedTarget, Target, TargetMysql
from sopuli.driver.protocol import Credential, DriverError, UnsupportedCapabilityError
from sopuli.provision import ActionKind, Desired, RoleGrantState, plan
from sopuli.secrets import Secret

pymysql = pytest.importorskip("pymysql")
session_module = pytest.importorskip("sopuli.driver.mariadb.session")

NATIVE = "mysql_native_password"


@dataclass
class Estate:
    session: Any
    names: dict[str, str]
    live: Any
    password: str

    def admin(self, *statements: str) -> None:
        """Statements as root, with no bind values, so a `%` is literal."""
        with self.live.connect() as admin, admin.cursor() as cursor:
            for statement in statements:
                cursor.execute(statement)

    def check(self, desired: Desired, **kw: Any) -> tuple[str, ...]:
        args: dict[str, Any] = {"profile": None, "tablespaces": frozenset(), "desired": desired}
        args.update(kw)
        roles = args.pop("roles", desired.roles)
        return tuple(self.session.check_provisionable(frozenset(roles), **args))

    def reconnect(self) -> None:
        """A new session, after a grant to the run-as account: its rights
        are read once per session."""
        self.session.close()
        self.session = _connect(self.live, self.names["runas"], self.password)


def _connect(live: Any, user: str, password: str) -> Any:
    target = ExpandedTarget(
        target=Target(
            name="tier1-mariadb",
            type="mariadb",
            dsn=live.dsn,
            mariadb=TargetMysql(ssl_mode="REQUIRED"),
        )
    )
    return session_module.MariadbDriver(correlation_id="tier1").connect(
        target, Credential(username=user, secret=Secret(password))
    )


@pytest.fixture
def estate(live_mariadb: Any) -> Iterator[Estate]:
    suffix = uuid.uuid4().hex[:8]
    names = {
        "runas": f"sopuli_runas_{suffix}",
        "r1": f"acme_{suffix}_r1",
        "r2": f"acme_{suffix}_r2",
        "app": f"acme_{suffix}_app",
    }
    password = uuid.uuid4().hex
    with live_mariadb.connect() as admin, admin.cursor() as cursor:
        cursor.execute("create user %s@'%%' identified by %s", (names["runas"], password))
        cursor.execute(f"create role `{names['r1']}`")
        cursor.execute(f"create role `{names['r2']}`")
        # The roles are created by root, which gets each WITH ADMIN OPTION;
        # the run-as account gets r1 that way and r2 not at all.
        cursor.execute(f"grant `{names['r1']}` to `{names['runas']}`@`%` with admin option")
        cursor.execute(f"grant update on mysql.* to `{names['runas']}`@`%`")
    live_mariadb.grant_section_2(names["runas"])
    with live_mariadb.connect() as admin, admin.cursor() as cursor:
        cursor.execute("grant select (default_role) on mysql.user to %s@'%%'", (names["runas"],))
    session = _connect(live_mariadb, names["runas"], password)
    estate = Estate(session=session, names=names, live=live_mariadb, password=password)
    try:
        yield estate
    finally:
        estate.session.close()
        with live_mariadb.connect() as admin, admin.cursor() as cursor:
            cursor.execute(
                # User is compared exactly, and some names are upper-cased.
                "select User, Host, is_role from mysql.user where lower(User) like %s",
                (f"%{suffix.lower()}%",),
            )
            for user, host, is_role in cursor.fetchall():
                with suppress(pymysql.Error):
                    if is_role == "Y":
                        cursor.execute(f"drop role `{user}`")
                    else:
                        cursor.execute(f"drop user `{user}`@`{host}`")


def _desired(*roles: str, exact: bool = False, plugin: str | None = NATIVE) -> Desired:
    return Desired(
        roles=frozenset(roles),
        exact=exact,
        profile=None,
        default_tablespace=None,
        temporary_tablespace=None,
        quotas=(),
        plugin=plugin,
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


# ------------------------------------------------------------------ reads ---


def test_a_missing_account_is_planned_with_its_default_role_after_the_grant(
    estate: Estate,
) -> None:
    n = estate.names
    app = f"{n['app']}@%"
    desired = _desired(n["r1"].upper())

    seen = estate.session.observe_account(app)
    actions, _ = plan(desired, seen)

    assert seen.exists is False
    assert [a.kind for a in actions] == [
        ActionKind.CREATE,
        ActionKind.GRANT,
        ActionKind.DEFAULT_ROLE,
    ]
    assert estate.check(desired, create=app, sets_default=True) == ()


def test_an_account_reads_its_roles_its_one_default_and_its_global_privileges(
    estate: Estate,
) -> None:
    n = estate.names
    estate.admin(
        f"create user `{n['app']}`@`%` identified by 'Acme-pw1'",
        f"grant `{n['r1']}` to `{n['app']}`@`%`",
        f"grant `{n['r2']}` to `{n['app']}`@`%`",
        f"set default role `{n['r1']}` for `{n['app']}`@`%`",
        f"grant process on *.* to `{n['app']}`@`%`",
    )

    seen = estate.session.observe_account(f"{n['app']}@%")

    assert seen.exists is True
    assert seen.roles == (RoleGrantState(n["r1"], True), RoleGrantState(n["r2"], False))
    assert seen.direct_privileges == ("PROCESS",)


# -------------------------------------------------------------- refusals ---


def test_a_role_the_run_as_account_does_not_administer_is_named(estate: Estate) -> None:
    n = estate.names
    desired = _desired(n["r2"].upper())

    assert estate.check(desired) == (
        f"role {n['r2']}: the run-as account does not hold it WITH ADMIN OPTION",
    )


def test_a_role_that_matches_two_spellings_is_refused(estate: Estate) -> None:
    n = estate.names
    twin = n["r1"].upper()
    estate.admin(f"create role `{twin}`")

    (lacking,) = estate.check(_desired(twin))

    assert lacking == f"role {twin}: matches more than one role: {twin}, {n['r1']}"


def test_a_create_is_refused_where_a_user_part_differs_only_in_case(estate: Estate) -> None:
    n = estate.names
    estate.admin(f"create user `{n['app'].upper()}`@`%` identified by 'Acme-pw1'")

    (lacking,) = estate.check(_desired(), create=f"{n['app']}@%")

    assert lacking.startswith(f"account {n['app']}@%: the server has {n['app'].upper()}@%")


def test_a_create_at_a_closer_host_is_refused_unless_both_are_declared(estate: Estate) -> None:
    n = estate.names
    estate.admin(f"create user `{n['app']}`@`192.0.2.%` identified by 'Acme-pw1'")
    app = f"{n['app']}@%"

    assert estate.check(_desired(), create=app) != ()
    assert estate.check(_desired(), create=app, declared={app, f"{n['app']}@192.0.2.%"}) == ()


def test_a_plugin_that_is_not_loaded_is_refused_at_plan_time(estate: Estate) -> None:
    """The stack's server has ``ed25519`` loaded or not; the check reads
    which, and a create naming it is refused only where it is not."""
    with estate.live.connect() as admin, admin.cursor() as cursor:
        cursor.execute(
            "select count(*) from information_schema.plugins "
            "where plugin_name = 'ed25519' and plugin_status = 'ACTIVE'"
        )
        (loaded,) = cursor.fetchone()

    lacking = estate.check(_desired(plugin="ed25519"), create=f"{estate.names['app']}@%")

    assert (lacking == ()) is bool(loaded)


def test_an_undeclared_default_role_under_add_only_is_refused(estate: Estate) -> None:
    n = estate.names
    app = f"{n['app']}@%"
    estate.admin(
        f"create user `{n['app']}`@`%` identified by 'Acme-pw1'",
        f"grant `{n['r2']}` to `{n['app']}`@`%`",
        f"set default role `{n['r2']}` for `{n['app']}`@`%`",
    )

    (lacking,) = estate.check(_desired(n["r1"].upper()), account=app, sets_default=True)

    assert f"its default role {n['r2']} is not declared" in lacking


def test_a_run_as_account_without_update_on_mysql_is_refused_the_default_step(
    estate: Estate,
) -> None:
    n = estate.names
    estate.admin(f"revoke update on mysql.* from `{n['runas']}`@`%`")
    estate.reconnect()

    (lacking,) = estate.check(_desired(n["r1"].upper()), sets_default=True)

    assert "no UPDATE on the mysql schema" in lacking


def test_a_create_without_create_user_is_refused_before_anything_is_sent(
    estate: Estate,
) -> None:
    n = estate.names
    estate.admin(f"revoke create user on *.* from `{n['runas']}`@`%`")
    estate.reconnect()

    assert "the run-as account: no CREATE USER (UC-4 §7.4)" in estate.check(
        _desired(), create=f"{n['app']}@%"
    )
    with pytest.raises(UnsupportedCapabilityError):
        estate.session.create_account(f"{n['app']}@%", Secret("Acme-pw1-xyz"), _desired())


# ------------------------------------------------------------ statements ---


def test_a_created_account_converges_logs_in_and_a_second_plan_is_empty(
    estate: Estate,
) -> None:
    """Create, grant, set the default role; then nothing to do (invariant 9).
    The role is declared upper-cased and named in the server's spelling."""
    n = estate.names
    app = f"{n['app']}@%"
    password = f"Acme-Create-{uuid.uuid4().hex[:12]}"
    desired = _desired(n["r1"].upper())

    assert _run(estate, app, desired, Secret(password)) == [True, True, True]

    seen = estate.session.observe_account(app)
    assert seen.roles == (RoleGrantState(n["r1"], True),)
    assert plan(desired, seen) == ((), ())
    with estate.live.connect_as(n["app"], password) as login, login.cursor() as cursor:
        cursor.execute("select current_role()")
        assert cursor.fetchone() == (n["r1"],)


def test_exact_revokes_the_default_role_clears_it_and_a_second_revoke_sends_nothing(
    estate: Estate,
) -> None:
    """A revoked default role stays stored, and a later grant would make it
    active again (UA3), so the revoke clears it too."""
    n = estate.names
    app = f"{n['app']}@%"
    estate.admin(
        f"create user `{n['app']}`@`%` identified by 'Acme-pw1'",
        f"grant `{n['r1']}` to `{n['app']}`@`%`",
        f"set default role `{n['r1']}` for `{n['app']}`@`%`",
    )
    desired = _desired(exact=True)
    (revoke,) = plan(desired, estate.session.observe_account(app))[0]

    assert estate.session.apply_action(app, revoke, desired) is True
    assert estate.session.observe_account(app).roles == ()
    with estate.live.connect() as admin, admin.cursor() as cursor:
        cursor.execute("select default_role from mysql.user where User = %s", (n["app"],))
        assert cursor.fetchone() == ("",)
    assert estate.session.apply_action(app, revoke, desired) is False


def test_a_grant_without_admin_option_keeps_the_servers_code(estate: Estate) -> None:
    """1698, SQLSTATE 28000, on an open session: a missing right (UA3)."""
    n = estate.names
    app = f"{n['app']}@%"
    estate.admin(f"create user `{n['app']}`@`%` identified by 'Acme-pw1'")
    desired = _desired(n["r2"].upper())
    actions, _ = plan(desired, estate.session.observe_account(app))
    grant = next(a for a in actions if a.kind is ActionKind.GRANT)

    with pytest.raises(DriverError) as caught:
        estate.session.apply_action(app, grant, desired)

    assert caught.value.code == "1698"
    assert caught.value.category == "authorization"
    assert "ADMIN OPTION" in str(caught.value.hint)


def test_a_create_reaches_no_log_with_the_password(estate: Estate) -> None:
    """Invariant 15 for the create. With the general log on, written to a
    table, and the long statement history on, the run-as account creates the
    account. Both hold the statement, and neither holds the password."""
    n = estate.names
    password = f"Acme-Leak-{uuid.uuid4().hex[:12]}"
    consumers = ("events_statements_current", "events_statements_history_long")
    with estate.live.connect() as admin, admin.cursor() as cursor:
        cursor.execute("select @@global.log_output, @@global.general_log")
        log_output, general_log = cursor.fetchone()
        cursor.execute(
            "select name, enabled from performance_schema.setup_consumers where name in (%s, %s)",
            consumers,
        )
        saved = dict(cursor.fetchall())
    estate.admin(
        "set global log_output = 'TABLE'",
        "set global general_log = 'ON'",
        "update performance_schema.setup_consumers set enabled = 'YES' "
        f"where name in ('{consumers[0]}', '{consumers[1]}')",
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
            for name, enabled in saved.items():
                cursor.execute(
                    "update performance_schema.setup_consumers set enabled = %s where name = %s",
                    (enabled, name),
                )

    assert any("CREATE USER" in line for line in logged), "the log saw the statement"
    assert any("CREATE USER" in line for line in history), "the history saw it"
    assert not any(password in line for line in [*logged, *history])
    estate.live.connect_as(n["app"], password).close()


def test_a_create_of_a_name_that_exists_keeps_the_servers_code(estate: Estate) -> None:
    """Another actor created it after the plan read: 1396 (UA4)."""
    n = estate.names
    estate.admin(f"create user `{n['app']}`@`%` identified by 'Acme-pw1'")

    with pytest.raises(DriverError) as caught:
        estate.session.create_account(f"{n['app']}@%", Secret("Acme-Beat-pw1"), _desired())

    assert caught.value.code == "1396"
    assert caught.value.password_sent is True
    assert "*" not in str(caught.value).replace("***", "")
