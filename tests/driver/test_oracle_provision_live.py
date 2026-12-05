"""UC-4 on Oracle against a real database. Tier 1.

The statements' text is tier 0 (``test_oracle_provision_statements.py``).
What only a server answers is whether the reads and the statements agree: an
account created and granted from a plan reads back as converged, so a second
plan is empty (invariant 9), and what the server keeps of the ``CREATE USER``
text (`02-oracle-privileges.md` §4).

Each test connects as the tier-1 account through the ``session`` fixture,
creates the roles ``ACME_APP_ROLE`` and ``ACME_HAND_ROLE`` in setup, and drops
what it created in teardown. Without a stack, every test skips.
"""

from __future__ import annotations

import contextlib
import os
from collections.abc import Iterator
from typing import Any

import pytest

from oracle_harness import Environment
from sopuli.config.model import AdminAuth, AdminCredential, ExpandedTarget, Quota, Runtime, Target
from sopuli.driver.protocol import Credential, DriverContext
from sopuli.provision import AMBIGUOUS_ROLE, Action, ActionKind, Desired, Finding, plan
from sopuli.secrets import Secret

ACCOUNT = "ACME_PROV_USER"
RUN_AS = "ACME_RUNAS_USER"
APP_ROLE = "ACME_APP_ROLE"
HAND_ROLE = "ACME_HAND_ROLE"
ADMIN_WRAPPER = "ACME_ADMIN_WRAPPER"
#: A role created quoted, in lower case.
LOWER_ROLE = "acme_lower_role"

#: Distinct, so a search for it finds only this run's statement.
PASSWORD = "Prov1sion-Kestrel-7731"
RUN_AS_PASSWORD = "Run4s-Heron-5502"

CORRELATION_ID = "2f6c8a41-9d3b-4e75-b1a0-6c4e2d8f9a13"


def _run(session: Any, *statements: str) -> None:
    with session.connection.cursor() as cursor:
        for statement in statements:
            cursor.execute(statement)


def _rows(session: Any, query: str, **binds: Any) -> list[Any]:
    with session.connection.cursor() as cursor:
        cursor.execute(query, binds or None)
        return list(cursor.fetchall())


def _drop(session: Any) -> None:
    for statement in (
        f"drop user {ACCOUNT} cascade",
        f"drop user {RUN_AS} cascade",
        f"drop role {APP_ROLE}",
        f"drop role {HAND_ROLE}",
        f"drop role {ADMIN_WRAPPER}",
        f'drop role "{LOWER_ROLE}"',
    ):
        with contextlib.suppress(Exception):
            _run(session, statement)


def _default_tablespaces(session: Any) -> tuple[str, str]:
    """The database's default permanent and temporary tablespaces."""
    found = dict(
        _rows(
            session,
            "select property_name, property_value from database_properties where "
            "property_name in ('DEFAULT_PERMANENT_TABLESPACE', 'DEFAULT_TEMP_TABLESPACE')",
        )
    )
    return str(found["DEFAULT_PERMANENT_TABLESPACE"]), str(found["DEFAULT_TEMP_TABLESPACE"])


@pytest.fixture
def estate(session: Any) -> Iterator[Any]:
    """The two roles, and nothing else; dropped afterwards with the accounts."""
    _drop(session)
    _run(session, f"create role {APP_ROLE}", f"create role {HAND_ROLE}")
    try:
        yield session
    finally:
        _drop(session)


def _desired(session: Any, *, quota: str = "unlimited", **overrides: Any) -> Desired:
    permanent, temporary = _default_tablespaces(session)
    values: dict[str, Any] = {
        "roles": frozenset({APP_ROLE.lower()}),
        "exact": False,
        "profile": None,
        "default_tablespace": permanent,
        "temporary_tablespace": temporary,
        "quotas": (Quota(permanent, quota),),
    }
    values.update(overrides)
    return Desired(**values)


def _apply(session: Any, desired: Desired) -> tuple[Action, ...]:
    """Plan and run every step, as `user apply` will; return the plan."""
    actions, _ = plan(desired, session.observe_account(ACCOUNT))
    for action in actions:
        if action.kind is ActionKind.CREATE:
            session.create_account(ACCOUNT, Secret(PASSWORD), desired)
        else:
            session.apply_action(ACCOUNT, action, desired)
    return actions


def test_observe_missing_account(estate: Any) -> None:
    observed = estate.observe_account(ACCOUNT.lower())

    assert observed.exists is False


def test_create_then_observe_converged(estate: Any) -> None:
    desired = _desired(estate)

    first = _apply(estate, desired)
    observed = estate.observe_account(ACCOUNT)
    second, findings = plan(desired, observed)

    assert [a.kind for a in first] == [ActionKind.CREATE, ActionKind.GRANT]
    assert observed.exists is True
    assert [(g.role, g.default) for g in observed.roles] == [(APP_ROLE, True)]
    assert observed.quotas[0].limit == "UNLIMITED"
    assert "CONNECT" in observed.maintained_roles
    assert second == ()
    assert findings == ()


def test_default_role_none_observed_not_default(estate: Any) -> None:
    """Review Focus 3: a role that is granted and not default is planned, and
    the step converges."""
    desired = _desired(estate)
    _apply(estate, desired)
    _run(estate, f"alter user {ACCOUNT} default role none")

    observed = estate.observe_account(ACCOUNT)
    actions, _ = plan(desired, observed)

    assert [(g.role, g.default) for g in observed.roles] == [(APP_ROLE, False)]
    assert actions == (Action(ActionKind.DEFAULT_ROLE, "roles", None, roles=(APP_ROLE,)),)
    assert estate.apply_action(ACCOUNT, actions[0], desired) is True
    assert plan(desired, estate.observe_account(ACCOUNT))[0] == ()


def test_a_conditional_default_role_after_a_grant_to_default_all_issues_nothing(
    estate: Any,
) -> None:
    """An account whose default is ALL keeps ALL: the grant makes the role
    default, so the re-read finds nothing to issue."""
    desired = _desired(estate)
    _apply(estate, desired)
    with_hand = _desired(estate, roles=frozenset({APP_ROLE, HAND_ROLE}))

    actions, _ = plan(with_hand, estate.observe_account(ACCOUNT))

    assert actions == (
        Action(ActionKind.GRANT, HAND_ROLE, None),
        Action(ActionKind.DEFAULT_ROLE, "roles", None, conditional=True),
    )
    assert estate.apply_action(ACCOUNT, actions[0], with_hand) is True
    assert estate.apply_action(ACCOUNT, actions[1], with_hand) is False


def test_quota_zero_converges(estate: Any) -> None:
    """After ``QUOTA 0`` the plan converges. Measured on 23.26.3.0.0:
    ``DBA_TS_QUOTAS`` then has no row for the tablespace, and the planner reads
    a missing row as 0 bytes."""
    _apply(estate, _desired(estate, quota="10M"))
    zero = _desired(estate, quota="0")

    actions = _apply(estate, zero)
    observed = estate.observe_account(ACCOUNT)

    assert [a.kind for a in actions] == [ActionKind.ATTRIBUTE]
    assert plan(zero, observed)[0] == ()


@pytest.fixture
def run_as(estate: Any, live_oracle: Environment, session_module: Any) -> Iterator[Any]:
    """A second run-as account that holds ``ACME_APP_ROLE`` without ADMIN OPTION,
    and can read the dictionary, opened as its own session."""
    _run(
        estate,
        f'create user {RUN_AS} identified by "{RUN_AS_PASSWORD}"',
        f"grant create session, select any dictionary to {RUN_AS}",
        f"grant {APP_ROLE} to {RUN_AS}",
    )
    driver = session_module.build_driver(
        DriverContext(env=os.environ, correlation_id=CORRELATION_ID, runtime=Runtime())
    )
    opened = driver.connect(
        ExpandedTarget(
            target=Target(
                name="tier1-oracle-run-as",
                type="oracle",
                dsn=live_oracle.dsn,
                admin=AdminCredential(username=RUN_AS, auth=AdminAuth(method="env")),
            ),
            index=0,
        ),
        Credential(username=RUN_AS, secret=Secret(RUN_AS_PASSWORD)),
    )
    try:
        yield opened
    finally:
        opened.close()


def test_check_provisionable_names_missing_role_and_admin_option(run_as: Any) -> None:
    """Review Focus 4."""
    found = run_as.check_provisionable(
        frozenset({APP_ROLE, "ACME_NO_SUCH_ROLE"}),
        profile="ACME_NO_SUCH_PROFILE",
        tablespaces=frozenset({"ACME_NO_SUCH_DATA"}),
        revokes=frozenset({HAND_ROLE}),
    )

    assert found == (
        "role ACME_NO_SUCH_ROLE",
        f"role {APP_ROLE}: no ADMIN OPTION",
        f"role {HAND_ROLE}: no ADMIN OPTION",
        "profile ACME_NO_SUCH_PROFILE",
        "tablespace ACME_NO_SUCH_DATA",
    )


def test_roles_exact_revokes_a_lower_case_role_by_its_own_spelling(estate: Any) -> None:
    """A quoted lower-case role keeps its spelling from the read to the revoke."""
    desired = _desired(estate)
    _apply(estate, desired)
    _run(estate, f'create role "{LOWER_ROLE}"', f'grant "{LOWER_ROLE}" to {ACCOUNT}')
    exact = _desired(estate, exact=True)

    actions, _ = plan(exact, estate.observe_account(ACCOUNT))

    assert actions == (Action(ActionKind.REVOKE, LOWER_ROLE, None),)
    # The tier-1 account holds GRANT ANY ROLE, so this covers that path only;
    # the next test covers ADMIN OPTION.
    revokes = frozenset({actions[0].subject})
    assert (
        estate.check_provisionable(
            frozenset(), profile=None, tablespaces=frozenset(), revokes=revokes
        )
        == ()
    )
    assert estate.apply_action(ACCOUNT, actions[0], exact) is True
    assert plan(exact, estate.observe_account(ACCOUNT))[0] == ()
    # Revoked already: the target state is reached, and nothing is sent.
    assert estate.apply_action(ACCOUNT, actions[0], exact) is False


def test_a_kept_lower_case_default_role_keeps_its_spelling_in_default_role(estate: Any) -> None:
    """Add-only keeps a default role the config does not list, so the DEFAULT
    ROLE list names it, in its own spelling, beside the declared role."""
    desired = _desired(estate)
    _apply(estate, desired)
    _run(
        estate,
        f'create role "{LOWER_ROLE}"',
        f'grant "{LOWER_ROLE}" to {ACCOUNT}',
        f'alter user {ACCOUNT} default role "{LOWER_ROLE}"',
    )

    actions, _ = plan(desired, estate.observe_account(ACCOUNT))

    roles = (APP_ROLE, LOWER_ROLE)
    assert actions == (Action(ActionKind.DEFAULT_ROLE, "roles", None, roles=roles),)
    assert estate.apply_action(ACCOUNT, actions[0], desired) is True
    observed = estate.observe_account(ACCOUNT)
    assert sorted((g.role, g.default) for g in observed.roles) == [
        (APP_ROLE, True),
        (LOWER_ROLE, True),
    ]
    assert plan(desired, observed)[0] == ()


def test_a_declared_role_held_only_in_another_spelling_is_ambiguous(estate: Any) -> None:
    """``acme_lower_role`` declared means ``ACME_LOWER_ROLE``. An account that
    holds only the quoted ``"acme_lower_role"`` holds another role with the same
    key: the plan names it and grants, revokes and sets nothing for it."""
    _apply(estate, _desired(estate))
    _run(estate, f'create role "{LOWER_ROLE}"', f'grant "{LOWER_ROLE}" to {ACCOUNT}')
    for exact in (False, True):
        desired = _desired(estate, roles=frozenset({APP_ROLE, LOWER_ROLE}), exact=exact)

        actions, findings = plan(desired, estate.observe_account(ACCOUNT))

        assert actions == ()
        assert findings == (Finding(AMBIGUOUS_ROLE, f"{LOWER_ROLE.upper()}, {LOWER_ROLE}"),)


def test_a_role_that_holds_dba_is_refused(estate: Any) -> None:
    """Guardrail check 4 refuses an account holding DBA through another role,
    so UC-4 refuses to grant such a role."""
    _run(estate, f"create role {ADMIN_WRAPPER}", f"grant dba to {ADMIN_WRAPPER}")

    found = estate.check_provisionable(
        frozenset({ADMIN_WRAPPER}), profile=None, tablespaces=frozenset()
    )

    assert found == (f"role {ADMIN_WRAPPER}: holds DBA, which guardrail check 4 refuses",)


def test_a_revoke_passes_on_a_lower_case_admin_role(estate: Any, run_as: Any) -> None:
    """The plan names a held role in its own spelling; a run-as account that
    holds the quoted lower-case role WITH ADMIN OPTION may revoke it."""
    _run(
        estate, f'create role "{LOWER_ROLE}"', f'grant "{LOWER_ROLE}" to {RUN_AS} with admin option'
    )

    found = run_as.check_provisionable(
        frozenset(),
        profile=None,
        tablespaces=frozenset(),
        revokes=frozenset({LOWER_ROLE, HAND_ROLE}),
    )

    assert found == (f"role {HAND_ROLE}: no ADMIN OPTION",)


def test_the_tier1_account_can_provision(estate: Any) -> None:
    """The tier-1 account holds GRANT ANY ROLE through DBA, so nothing is missing."""
    permanent, _ = _default_tablespaces(estate)

    assert (
        estate.check_provisionable(
            frozenset({APP_ROLE}), profile="DEFAULT", tablespaces=frozenset({permanent})
        )
        == ()
    )


#: The shared-pool views §4 searches for a statement's text.
SQL_VIEWS = (
    ("V$SQL", "sql_fulltext"),
    ("V$SQLAREA", "sql_fulltext"),
    ("V$SQLSTATS", "sql_fulltext"),
)


def _text(value: Any) -> str:
    """A column's text. ``SQL_FULLTEXT`` is a CLOB, whose ``str`` is not its text."""
    return str(value.read()) if hasattr(value, "read") else str(value)


def test_create_user_password_not_in_v_sql(estate: Any) -> None:
    """After a create, search the shared pool for the password (invariant 13).

    The search binds the account's name, never the password (invariant 14), and
    compares the text in Python. Measured on 23.26.3.0.0: no row in any of the
    three views names the account, so the ``CREATE USER`` left no cursor at
    all, as `02-oracle-privileges.md` §4 says of ``ALTER USER``. The assertion
    is only on the password, so a release that keeps a masked text still
    passes.
    """
    try:
        _rows(estate, "select count(*) from v$sql where rownum = 1")
    except Exception as error:  # noqa: BLE001 -- the reason is the skip's
        pytest.skip(f"V$SQL cannot be read here: {error}")

    estate.create_account(ACCOUNT, Secret(PASSWORD), _desired(estate))

    for view, column in SQL_VIEWS:
        texts = [
            _text(row[0])
            for row in _rows(
                estate,
                f"select {column} from {view} where instr(upper({column}), :name) > 0",
                name=ACCOUNT,
            )
        ]
        # A bool, so a failure cannot print the text that holds the password.
        leaked = any(PASSWORD in text for text in texts)
        assert not leaked, f"{view} keeps the password"
