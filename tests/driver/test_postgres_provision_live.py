"""UC-4's Provisioner against the tier-1 `postgres` service (#1762).

Tier 1. Each test makes a run-as role with ``CREATEROLE`` that is not a
superuser, as UC-4 §7.2 asks, with ``ADMIN OPTION`` on the roles it may grant,
and connects as it. The superuser makes the fixtures and plays the other
grantor. What differs between releases is told apart by ``pg_auth_members``'
``inherit_option`` column, as the driver tells it (invariant 3): run these
against a 13 to 15 server by pointing ``SOPULI_TEST_POSTGRES_PORT`` at one of
the ``postgres-matrix`` services.

Every role name is unique to the test, and every role is dropped afterwards.
"""

from __future__ import annotations

import os
import time
import uuid
from collections.abc import Iterator
from contextlib import suppress
from dataclasses import dataclass, replace
from typing import Any

import pytest

from sopuli.config.model import ExpandedTarget, Runtime, Target, TargetPostgres
from sopuli.driver.protocol import (
    ACCOUNT_CREATION,
    ROLE_ADMIN,
    Credential,
    DriverContext,
    DriverError,
)
from sopuli.provision import Action, ActionKind, Desired, RoleGrantState, plan
from sopuli.secrets import Secret

LOG_FILE = "log/postgresql.log"
DESIRED = Desired(
    roles=frozenset(),
    exact=True,
    profile=None,
    default_tablespace=None,
    temporary_tablespace=None,
    quotas=(),
)


def _superuser(live_postgres: Any) -> Any:
    import psycopg

    return psycopg.connect(
        host=live_postgres.host,
        port=live_postgres.port,
        user=live_postgres.user,
        password=live_postgres.password,
        dbname="postgres",
        sslmode="disable",
        autocommit=True,
    )


@dataclass
class Cluster:
    """The roles one test uses, and the run-as session."""

    admin: Any
    session: Any
    runas: str
    account: str
    app_role: str
    hand_role: str
    guarded_role: str
    options: bool
    stack: Any
    password: str

    def run(self, statement: str, *names: str) -> None:
        from psycopg import sql

        self.admin.execute(sql.SQL(statement).format(*(sql.Identifier(n) for n in names)))

    def memberships(self) -> list[tuple[str, str]]:
        """The account's memberships, with each grantor."""
        rows = self.admin.execute(
            "select g.rolname, gr.rolname from pg_auth_members m "
            "join pg_roles g on g.oid = m.roleid join pg_roles a on a.oid = m.member "
            "join pg_roles gr on gr.oid = m.grantor where a.rolname = %s order by 1, 2",
            (self.account,),
        ).fetchall()
        return [(str(r[0]), str(r[1])) for r in rows]


def _connect(live_postgres: Any, user: str, password: str) -> Any:
    from sopuli.driver.postgres.session import build_driver

    driver = build_driver(DriverContext(env=os.environ, correlation_id="uc4-pg", runtime=Runtime()))
    target = ExpandedTarget(
        target=Target(
            name="tier1-postgres",
            type="postgresql",
            dsn=live_postgres.dsn,
            postgres=TargetPostgres(sslmode="disable"),
        )
    )
    return driver.connect(target, Credential(username=user, secret=Secret(password)))


@pytest.fixture
def cluster(live_postgres: Any) -> Iterator[Cluster]:
    import psycopg
    from psycopg import sql

    suffix = uuid.uuid4().hex[:8]
    runas = f"sopuli_runas_{suffix}"
    password = uuid.uuid4().hex
    names = {
        "account": f"acme_{suffix}_user",
        "app_role": f"acme_{suffix}_app_role",
        "hand_role": f"acme_{suffix}_hand_role",
        "guarded_role": f"acme_{suffix}_guarded_role",
    }
    admin = _superuser(live_postgres)
    (options,) = admin.execute(
        "select exists (select 1 from pg_attribute "
        "where attrelid = 'pg_catalog.pg_auth_members'::regclass "
        "and attname = 'inherit_option')"
    ).fetchone()
    session = None
    try:
        admin.execute(
            sql.SQL("create role {} login createrole password {}").format(
                sql.Identifier(runas), sql.Literal(password)
            )
        )
        admin.execute(
            sql.SQL("alter role {} set log_statement = 'all'").format(sql.Identifier(runas))
        )
        for role in ("app_role", "hand_role", "guarded_role"):
            admin.execute(sql.SQL("create role {}").format(sql.Identifier(names[role])))
        admin.execute(
            sql.SQL("grant pg_read_server_files to {}").format(
                sql.Identifier(names["guarded_role"])
            )
        )
        # ADMIN OPTION on the role it may grant, and on the guarded role, so
        # that only check 4 refuses the second. From 16 the grant gives no
        # privilege of the role, as the tool account's does (§2.2).
        tail = " with admin option" + (", inherit false, set false" if options else "")
        for role in ("app_role", "guarded_role"):
            admin.execute(
                sql.SQL("grant {} to {}" + tail).format(
                    sql.Identifier(names[role]), sql.Identifier(runas)
                )
            )
        session = _connect(live_postgres, runas, password)
        yield Cluster(
            admin,
            session,
            runas,
            options=bool(options),
            stack=live_postgres,
            password=password,
            **names,
        )
    finally:
        if session is not None:
            session.close()
        for role in (*names.values(), runas):
            with suppress(psycopg.Error):
                admin.execute(sql.SQL("drop role {}").format(sql.Identifier(role)))
        admin.close()


def test_the_run_as_role_reports_account_creation_and_never_role_admin(cluster: Cluster) -> None:
    scope = cluster.session.scope()

    assert scope.supports(ACCOUNT_CREATION)
    assert not scope.supports(ROLE_ADMIN)


def test_create_grant_and_read_back(cluster: Cluster) -> None:
    """The account is created in lower case from an upper-case declaration,
    holds the role it was granted in effect at logon, and logs in with the
    password whose verifier was sent."""
    import psycopg

    declared = cluster.account.upper()
    assert cluster.session.observe_account(declared).exists is False
    assert (
        cluster.session.check_provisionable(
            frozenset({cluster.app_role.upper()}),
            profile=None,
            tablespaces=frozenset(),
            create=declared,
        )
        == ()
    )

    password = f"Uc4-{uuid.uuid4().hex}"
    cluster.session.create_account(declared, Secret(password), DESIRED)
    issued = cluster.session.apply_action(
        declared, Action(ActionKind.GRANT, cluster.app_role.upper(), None), DESIRED
    )

    seen = cluster.session.observe_account(declared)
    assert issued is True
    assert seen.exists is True
    assert seen.roles == (RoleGrantState(cluster.app_role, True),)
    assert seen.direct_privileges == ()
    assert seen.default_role_step is False
    assert seen.noinherit is False
    assert cluster.memberships() == [(cluster.app_role, cluster.runas)]
    # The planner reads the role declared in upper case as the one held in
    # lower case, so a second run plans nothing (invariant 9).
    again = replace(DESIRED, roles=frozenset({cluster.app_role.upper()}))
    assert plan(again, seen) == ((), ())
    with psycopg.connect(
        host=cluster.stack.host,
        port=cluster.stack.port,
        user=cluster.account,
        password=password,
        dbname="postgres",
        sslmode="disable",
    ) as login:
        assert login.execute("select current_user").fetchone() == (cluster.account,)


def test_a_role_without_admin_option_and_a_guarded_role_are_named(cluster: Cluster) -> None:
    found = cluster.session.check_provisionable(
        frozenset({cluster.hand_role, cluster.guarded_role, "acme_no_such_role"}),
        profile=None,
        tablespaces=frozenset(),
    )

    assert found == (
        f'role "{cluster.guarded_role}": holds pg_read_server_files, which guardrail '
        "check 4 refuses",
        f'role "{cluster.hand_role}": no ADMIN OPTION',
        "role acme_no_such_role",
    )


def test_a_revoke_removes_the_runs_own_grant_and_then_has_nothing_to_do(
    cluster: Cluster,
) -> None:
    cluster.session.create_account(cluster.account, Secret(f"Uc4-{uuid.uuid4().hex}"), DESIRED)
    cluster.session.apply_action(
        cluster.account, Action(ActionKind.GRANT, cluster.app_role, None), DESIRED
    )
    revoke = Action(ActionKind.REVOKE, cluster.app_role, None)

    assert cluster.session.apply_action(cluster.account, revoke, DESIRED) is True
    assert cluster.memberships() == []
    assert cluster.session.apply_action(cluster.account, revoke, DESIRED) is False


def test_a_membership_another_role_granted(cluster: Cluster) -> None:
    """From 16 it is ``others``, and a REVOKE the server accepts removes
    nothing, so the run raises with the server's warning (#1760). On 13 to 15
    the run-as role revokes it."""
    cluster.session.create_account(cluster.account, Secret(f"Uc4-{uuid.uuid4().hex}"), DESIRED)
    cluster.run("grant {} to {}", cluster.app_role, cluster.account)

    seen = cluster.session.observe_account(cluster.account)
    revoke = Action(ActionKind.REVOKE, cluster.app_role, None)

    if cluster.options:
        assert seen.roles == (RoleGrantState(cluster.app_role, True, others=True),)
        with pytest.raises(DriverError) as failed:
            cluster.session.apply_action(cluster.account, revoke, DESIRED)
        assert failed.value.code == "01000"
        assert "has not been granted membership" in failed.value.message
        assert cluster.memberships() == [(cluster.app_role, "postgres")]
    else:
        assert seen.roles == (RoleGrantState(cluster.app_role, True),)
        assert cluster.session.apply_action(cluster.account, revoke, DESIRED) is True
        assert cluster.memberships() == []


def test_a_role_granted_by_two_grantors_is_one_row_and_others(cluster: Cluster) -> None:
    if not cluster.options:
        pytest.skip("before 16 a role is granted to a member once")
    cluster.session.create_account(cluster.account, Secret(f"Uc4-{uuid.uuid4().hex}"), DESIRED)
    cluster.session.apply_action(
        cluster.account, Action(ActionKind.GRANT, cluster.app_role, None), DESIRED
    )
    cluster.run("grant {} to {} granted by postgres", cluster.app_role, cluster.account)

    assert len(cluster.memberships()) == 2
    assert cluster.session.observe_account(cluster.account).roles == (
        RoleGrantState(cluster.app_role, True, others=True),
    )


def test_noinherit_is_read_where_the_server_has_no_inherit_option(cluster: Cluster) -> None:
    """A plain grant to a ``NOINHERIT`` role is not in effect at logon on any
    release: from 16 its ``inherit_option`` takes the member's attribute."""
    cluster.run("create role {} login noinherit", cluster.account)
    cluster.run("grant {} to {}", cluster.app_role, cluster.account)

    seen = cluster.session.observe_account(cluster.account)

    assert seen.noinherit is not cluster.options
    assert seen.roles == (RoleGrantState(cluster.app_role, False, others=cluster.options),)


def test_a_nologin_role_is_an_existing_account_and_createdb_a_direct_privilege(
    cluster: Cluster,
) -> None:
    cluster.run("create role {} nologin createdb", cluster.account)

    seen = cluster.session.observe_account(cluster.account.upper())

    assert seen.exists is True
    assert seen.direct_privileges == ("CREATEDB",)


def test_a_group_role_is_named_with_its_members(cluster: Cluster) -> None:
    """The run-as role's own ``ADMIN OPTION`` on the account it created, from
    16, does not make the account a group role."""
    cluster.session.create_account(cluster.account, Secret(f"Uc4-{uuid.uuid4().hex}"), DESIRED)
    args: dict[str, Any] = {"profile": None, "tablespaces": frozenset(), "account": cluster.account}

    assert cluster.session.check_provisionable(frozenset(), **args) == ()

    cluster.run("grant {} to {}", cluster.account, cluster.hand_role)

    assert cluster.session.check_provisionable(frozenset(), **args) == (
        f'account "{cluster.account}": a group role, with members "{cluster.hand_role}"; '
        "user apply provisions login accounts, not group roles",
    )


def test_a_run_as_role_that_is_a_full_member_of_its_account_is_not_a_member(
    cluster: Cluster,
) -> None:
    """From 16, ``createrole_self_grant = 'set, inherit'`` makes the run-as
    role an ``INHERIT`` and ``SET`` member of each role it creates. The account
    is still not a group role."""
    if not cluster.options:
        pytest.skip("createrole_self_grant exists from 16")
    cluster.run("alter role {} set createrole_self_grant = 'set, inherit'", cluster.runas)
    session = _connect(cluster.stack, cluster.runas, cluster.password)
    try:
        session.create_account(cluster.account, Secret(f"Uc4-{uuid.uuid4().hex}"), DESIRED)
        (member,) = cluster.admin.execute(
            "select bool_or(m.inherit_option and m.set_option) from pg_auth_members m "
            "join pg_roles g on g.oid = m.roleid join pg_roles a on a.oid = m.member "
            "where g.rolname = %s and a.rolname = %s",
            (cluster.account, cluster.runas),
        ).fetchone()
        assert member is True, "the setting made the run-as role a full member"

        assert (
            session.check_provisionable(
                frozenset(), profile=None, tablespaces=frozenset(), account=cluster.account
            )
            == ()
        )
    finally:
        session.close()


def test_a_create_whose_name_is_taken_fails_with_42710(cluster: Cluster) -> None:
    cluster.run("create role {}", cluster.account)

    with pytest.raises(DriverError) as failed:
        cluster.session.create_account(cluster.account, Secret(f"Uc4-{uuid.uuid4().hex}"), DESIRED)

    assert failed.value.code == "42710"
    assert failed.value.password_sent is True


def test_the_password_of_a_create_reaches_neither_the_log_nor_pg_stat_statements(
    cluster: Cluster,
) -> None:
    """Invariant 15: the server keeps the create's text, and what it keeps is
    the verifier. The run-as role logs every statement (fixture)."""
    collector = cluster.admin.execute("show logging_collector").fetchone()[0]
    preload = cluster.admin.execute("show shared_preload_libraries").fetchone()[0]
    if collector != "on" or "pg_stat_statements" not in preload:
        pytest.skip(
            "the server runs without the logging collector or pg_stat_statements; "
            "recreate it from test/compose.yaml"
        )
    cluster.admin.execute("create extension if not exists pg_stat_statements")
    offset = int(
        cluster.admin.execute("select size from pg_stat_file(%s)", (LOG_FILE,)).fetchone()[0]
    )

    password = f"Inv15-{uuid.uuid4().hex}"
    cluster.session.create_account(cluster.account, Secret(password), DESIRED)

    def log() -> str:
        return str(
            cluster.admin.execute(
                "select pg_read_file(%s, %s, 1048576)", (LOG_FILE, offset)
            ).fetchone()[0]
        )

    deadline = time.monotonic() + 30
    logged = log()
    while "CREATE ROLE" not in logged and time.monotonic() < deadline:
        time.sleep(0.5)
        logged = log()
    statements = [
        str(row[0])
        for row in cluster.admin.execute(
            "select s.query from pg_stat_statements s "
            "join pg_roles r on r.oid = s.userid where r.rolname = %s",
            (cluster.runas,),
        ).fetchall()
    ]

    assert f'CREATE ROLE "{cluster.account}" LOGIN PASSWORD \'SCRAM-SHA-256$' in logged, (
        "the log is working: it keeps the create, verifier included"
    )
    assert any("SCRAM-SHA-256$" in text for text in statements)
    assert password not in logged
    assert not any(password in text for text in statements)
