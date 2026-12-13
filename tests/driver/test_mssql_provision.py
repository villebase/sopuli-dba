"""What `user apply` reads and checks on SQL Server (#1793). Tier 0, on a
scripted cursor.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from sopuli.driver.mssql.provisioning import (
    ALTER_ANY_LOGIN,
    DATABASE,
    EXPIRES_AT_ONCE,
    EXPIRES_HINT,
    FLAGS,
    HAS_ACCESS,
    IS_EXPIRED,
    LOGIN,
    MUST_CHANGE_KEPT,
    ROLLBACK,
    SEES_LOGINS,
    ChangedSinceReadError,
    Database,
    Step,
    alter_flags,
    alter_role_query,
    direct_query,
    fixed_query,
    held_query,
    in_database_query,
    missing,
    observe,
    refused_query,
    role_query,
    same_name_query,
    spelled_database,
    split_key,
    step,
    user_query,
)
from sopuli.provision import POLICY_FLAGS, Action, ActionKind, Desired, RoleGrantState

SID = b"\x01\x02"
Answers = dict[Any, list[tuple[Any, ...]]]


class _Cursor:
    """Answers each query with the rows scripted for it, by query and
    parameters, or by query alone. A query with no script answers no rows."""

    def __init__(self, answers: Answers) -> None:
        self._answers = answers
        self._rows: list[tuple[Any, ...]] = []
        self.sent: list[tuple[str, Any]] = []

    def execute(self, query: str, params: Any = None, /) -> None:
        self.sent.append((query, params))
        key = (query, tuple(params)) if params is not None else query
        self._rows = list(self._answers.get(key, self._answers.get(query, [])))

    def fetchone(self) -> Any:
        return self._rows[0] if self._rows else None

    def fetchall(self) -> Any:
        return self._rows


def _db(name: str, **kw: Any) -> Answers:
    """``name`` exists, is usable, and the run-as login has a user there and
    every right in it."""
    row = (
        name,
        kw.get("state", "ONLINE"),
        kw.get("read_only", 0),
        kw.get("access", "MULTI_USER"),
        kw.get("group", 0),
        kw.get("primary", 1),
    )
    return {
        (DATABASE, (name,)): [row],
        (HAS_ACCESS, (name,)): [(kw.get("access_ok", 1),)],
        in_database_query(name): [
            (
                kw.get("alter_any_user", 1),
                kw.get("db_owner", 0),
                kw.get("view", 1),
                kw.get("as_user", 1),
            )
        ],
    }


def _login(name: str = "acme_app") -> Answers:
    return {(LOGIN, (name,)): [(name, SID, 0)]}


def _user(database: str, principal_id: int = 5) -> Answers:
    return {(user_query(database), (SID,)): [(principal_id, "acme_app")]}


def _role(database: str, role: str, principal_id: int = 7, *, fixed: bool = False) -> Answers:
    """``role`` exists as spelled, asked for by its upper-cased key as the
    planner gives it, and the run-as login may alter it."""
    return {
        (role_query(database), (role.upper(),)): [(principal_id, role, int(fixed))],
        (alter_role_query(database), (role,)): [(1,)],
    }


def _desired(*databases: str, roles: frozenset[str] = frozenset()) -> Desired:
    return Desired(
        roles=roles,
        exact=False,
        profile=None,
        default_tablespace=None,
        temporary_tablespace=None,
        quotas=(),
        databases=databases,
    )


def _missing(answers: Answers, *databases: str, **kw: Any) -> tuple[str, ...]:
    args: dict[str, Any] = {
        "account": "acme_app",
        "desired": _desired(*databases),
        "grants": (),
        "revokes": (),
        "create": False,
    }
    args.update(kw)
    return missing(_Cursor({ALTER_ANY_LOGIN: [(1,)], **answers}), **args)


# ---------------------------------------------------------------- observe ---


def test_a_login_that_does_not_exist_is_observed_as_absent() -> None:
    observed = observe(_Cursor({}), "acme_app", ("acme",))
    assert not observed.exists
    assert not observed.default_role_step


def test_a_login_is_observed_in_each_listed_database() -> None:
    """Its user where it has one, the roles keyed by database, and every
    database's fixed roles and public as maintained."""
    cursor = _Cursor(
        {
            **_login(),
            **_db("acme"),
            **_db("acme_hist"),
            **_user("acme"),
            (held_query("acme"), (5,)): [(7, "acme_app_role")],
            (direct_query("acme"), (5,)): [("SELECT", "SCHEMA")],
            fixed_query("acme"): [("public",), ("db_datareader",)],
            fixed_query("acme_hist"): [("public",)],
        }
    )
    observed = observe(cursor, "acme_app", ("acme", "acme_hist"))
    assert observed.exists
    assert observed.users == frozenset({"ACME"})
    assert observed.roles == (RoleGrantState("acme.acme_app_role", True),)
    assert observed.direct_privileges == ("acme: SELECT on SCHEMA",)
    assert observed.maintained_roles == frozenset(
        {"acme.public", "acme.db_datareader", "acme_hist.public"}
    )


def test_a_database_that_is_not_there_is_observed_as_holding_nothing() -> None:
    observed = observe(_Cursor(_login()), "acme_app", ("acme",))
    assert observed.exists
    assert observed.users == frozenset()


@pytest.mark.parametrize("kw", [{"state": "OFFLINE"}, {"access_ok": 0}])
def test_a_database_a_run_cannot_use_is_not_read(kw: dict[str, Any]) -> None:
    """Its catalog read would fail on the server; the check names it."""
    cursor = _Cursor({**_login(), **_db("acme", **kw), **_user("acme")})
    assert observe(cursor, "acme_app", ("acme",)).users == frozenset()
    assert fixed_query("acme") not in [query for query, _ in cursor.sent]


# --------------------------------------------------------------- missing ---


def test_a_usable_database_where_the_login_has_a_user_lacks_nothing() -> None:
    assert _missing({**_login(), **_db("acme"), **_user("acme")}, "acme") == ()


def test_an_existing_login_the_run_as_login_cannot_see_is_named() -> None:
    """The catalog shows a login only to a login with a right on it."""
    assert _missing(_db("acme"), "acme") == (
        "login acme_app: the run-as login cannot see it; it needs ALTER ANY LOGIN or "
        "VIEW ANY DEFINITION",
    )


def test_an_existing_login_a_login_that_sees_every_login_cannot_find_is_gone() -> None:
    """Dropped since the plan read it, or another login now matches it."""
    assert _missing({SEES_LOGINS: [(1,)], **_db("acme")}, "acme") == (
        "login acme_app: not found, or more than one login matches it; run user apply again",
    )


def test_a_create_beside_a_principal_of_the_same_name_is_refused() -> None:
    """A server role of the name, or a login made since the plan."""
    found = _missing({(LOGIN, ("acme_app",)): [("acme_app", SID, 1)]}, create=True)
    assert found == (
        "login acme_app: the server has a principal of that name already, a login made "
        "since the plan or a server role",
    )


def test_a_database_listed_twice_by_case_is_read_once() -> None:
    assert _missing(_login(), "acme", "ACME") == ("database acme",)


def test_a_revoke_of_a_role_dropped_since_the_read_needs_nothing() -> None:
    answers = {**_login(), **_db("acme"), **_user("acme")}
    assert _missing(answers, "acme", revokes={"acme.gone_role"}) == ()


def test_a_create_needs_alter_any_login() -> None:
    found = _missing({ALTER_ANY_LOGIN: [(0,)]}, create=True)
    assert found == ("the run-as login: no ALTER ANY LOGIN (UC-4 §7.5)",)


def test_a_create_is_refused_beside_a_login_whose_name_differs_only_in_case() -> None:
    found = _missing({(LOGIN, ("acme_app",)): [("ACME_APP", SID, 0)]}, create=True)
    assert found == (
        "login acme_app: the server has ACME_APP, whose name differs only in case; user "
        "apply does not create a second login a DBA reads as the same name",
    )


@pytest.mark.parametrize(
    ("kw", "why"),
    [
        ({"state": "OFFLINE"}, "is OFFLINE, not ONLINE"),
        ({"read_only": 1}, "is read-only"),
        ({"access": "SINGLE_USER"}, "is in SINGLE_USER mode, not MULTI_USER"),
        ({"group": 1, "primary": 0}, "is on a replica that is not the primary"),
    ],
)
def test_a_database_a_run_cannot_change_refuses_the_target(kw: dict[str, Any], why: str) -> None:
    found = _missing({**_login(), **_db("acme", **kw)}, "acme")
    assert found == (f"database acme: {why} (UC-4 §7.5)",)


def test_a_database_that_does_not_exist_is_named() -> None:
    assert _missing(_login(), "acme") == ("database acme",)


def test_a_database_the_run_as_login_cannot_reach_is_named() -> None:
    """Asked before the catalog is read: the server refuses that read, 916."""
    cursor = _Cursor({ALTER_ANY_LOGIN: [(1,)], **_login(), **_db("acme", access_ok=0)})
    found = missing(
        cursor, account="acme_app", desired=_desired("acme"), grants=(), revokes=(), create=False
    )
    assert found == ("database acme: the run-as login has no user there",)
    assert in_database_query("acme") not in [query for query, _ in cursor.sent]


def test_a_run_as_login_that_enters_only_as_guest_has_no_user_there() -> None:
    found = _missing({**_login(), **_db("acme", as_user=0)}, "acme")
    assert found == ("database acme: the run-as login has no user there",)


def test_a_user_to_create_in_an_availability_group_database_is_refused() -> None:
    found = _missing({**_login(), **_db("acme", group=1)}, "acme")
    assert found[0].startswith("database acme: in an Availability Group")


def test_a_user_of_the_logins_name_with_another_sid_is_refused() -> None:
    answers = {
        **_login(),
        **_db("acme"),
        (same_name_query("acme"), ("acme_app",)): [("acme_app", b"\x09")],
    }
    found = _missing(answers, "acme")
    assert found == (
        "database acme: has a user acme_app mapped to another login, or to none; user "
        "apply does not create a second user",
    )


def test_a_user_to_create_needs_alter_any_user() -> None:
    found = _missing({**_login(), **_db("acme", alter_any_user=0)}, "acme")
    assert found == ("database acme: the run-as login has no ALTER ANY USER",)


def test_a_run_as_login_that_cannot_see_the_principals_is_refused_before_any_role() -> None:
    """Without VIEW DEFINITION a role reads as missing, so none is read."""
    found = _missing({**_login(), **_db("acme", view=0)}, "acme", grants={"ACME.ACME_APP_ROLE"})
    assert found == (
        "database acme: the run-as login has no VIEW DEFINITION there, so it cannot read "
        "the roles and users",
    )


def test_a_role_that_is_not_there_is_named() -> None:
    found = _missing(
        {**_login(), **_db("acme"), **_user("acme")}, "acme", grants={"ACME.ACME_APP_ROLE"}
    )
    assert found == ("role acme.ACME_APP_ROLE",)


def test_a_role_two_roles_match_is_refused() -> None:
    answers = {
        **_login(),
        **_db("acme"),
        **_user("acme"),
        (role_query("acme"), ("ACME_APP_ROLE",)): [
            (7, "acme_app_role", 0),
            (8, "Acme_App_Role", 0),
        ],
    }
    found = _missing(answers, "acme", grants={"ACME.ACME_APP_ROLE"})
    assert found == (
        "role acme.ACME_APP_ROLE: matches more than one role: acme.Acme_App_Role, "
        "acme.acme_app_role",
    )


def test_a_role_that_may_be_granted_lacks_nothing() -> None:
    answers = {
        **_login(),
        **_db("acme"),
        **_user("acme"),
        **_role("acme", "ACME_APP_ROLE"),
    }
    assert _missing(answers, "acme", grants={"ACME.ACME_APP_ROLE"}) == ()


def test_check_4_refuses_a_role_that_is_a_member_of_db_owner() -> None:
    answers = {
        **_login(),
        **_db("acme"),
        **_user("acme"),
        **_role("acme", "ACME_APP_ROLE"),
        (held_query("acme"), (7,)): [(16384, "db_owner")],
    }
    found = _missing(answers, "acme", grants={"ACME.ACME_APP_ROLE"})
    assert found == (
        "role acme.ACME_APP_ROLE: is a member of db_owner, which guardrail check 4 refuses",
    )


def test_check_4_refuses_alter_on_the_database_held_through_another_role() -> None:
    """ALTER on the database implies ALTER ANY USER (#1790, the review's Q3)."""
    answers = {
        **_login(),
        **_db("acme"),
        **_user("acme"),
        **_role("acme", "ACME_APP_ROLE"),
        (held_query("acme"), (7,)): [(9, "acme_ops_role")],
        (refused_query("acme"), (9,)): [("ALTER", "DATABASE")],
    }
    found = _missing(answers, "acme", grants={"ACME.ACME_APP_ROLE"})
    assert found == (
        "role acme.ACME_APP_ROLE: holds ALTER on DATABASE through acme_ops_role, which "
        "guardrail check 4 refuses",
    )


def test_check_4_refuses_db_securityadmin_itself() -> None:
    answers = {
        **_login(),
        **_db("acme"),
        **_user("acme"),
        **_role("acme", "db_securityadmin", 16390, fixed=True),
    }
    found = _missing(answers, "acme", grants={"ACME.DB_SECURITYADMIN"})
    assert found == (
        "role acme.db_securityadmin: is db_securityadmin, which guardrail check 4 refuses",
    )


def test_a_fixed_role_needs_db_owner() -> None:
    """RA8: only a member of db_owner adds to a fixed role."""
    answers = {
        **_login(),
        **_db("acme"),
        **_user("acme"),
        **_role("acme", "db_datareader", 16390, fixed=True),
    }
    found = _missing(answers, "acme", grants={"ACME.DB_DATAREADER"})
    assert found == (
        "role acme.db_datareader: a fixed role, and the run-as login is not a member of db_owner",
    )
    answers.update(_db("acme", db_owner=1))
    assert _missing(answers, "acme", grants={"ACME.DB_DATAREADER"}) == ()


def test_a_role_the_run_as_login_may_not_alter_is_named() -> None:
    answers = {
        **_login(),
        **_db("acme"),
        **_user("acme"),
        **_role("acme", "ACME_APP_ROLE"),
        (alter_role_query("acme"), ("ACME_APP_ROLE",)): [(0,)],
    }
    found = _missing(answers, "acme", grants={"ACME.ACME_APP_ROLE"})
    assert found == ("role acme.ACME_APP_ROLE: the run-as login has no ALTER on it",)


def test_a_revoke_needs_the_right_to_the_role_as_the_read_spelled_it() -> None:
    answers = {
        **_login(),
        **_db("acme"),
        **_user("acme"),
        (role_query("acme"), ("hand_role",)): [(9, "hand_role", 0)],
        (alter_role_query("acme"), ("hand_role",)): [(0,)],
    }
    found = _missing(answers, "acme", revokes={"acme.hand_role"})
    assert found == ("role acme.hand_role: the run-as login has no ALTER on it",)


def test_a_role_in_a_database_already_named_is_not_read() -> None:
    found = _missing(_login(), "acme", grants={"ACME.ACME_APP_ROLE"})
    assert found == ("database acme",)


def test_a_tablespace_is_named() -> None:
    found = _missing({**_login(), **_db("acme"), **_user("acme")}, "acme", tablespaces={"users"})
    assert found == ("tablespace users: user apply sets none on SQL Server",)


def test_a_key_splits_at_its_first_dot() -> None:
    assert split_key("acme.role.with.dots") == ("acme", "role.with.dots")


def test_a_usable_database_has_no_refusal() -> None:
    assert Database("acme", "ONLINE", False, "MULTI_USER", True, True).refusal() is None


# ------------------------------------------------------------------- step ---


def _step(answers: Answers, kind: ActionKind, subject: str) -> Step | None:
    return step(_Cursor(answers), "acme_app", Action(kind, subject, None))


def test_a_create_user_names_the_login_with_dbo_its_schema() -> None:
    found = _step({**_login(), **_db("acme")}, ActionKind.CREATE_USER, "acme")
    assert found == Step(
        "acme", "CREATE USER [acme_app] FOR LOGIN [acme_app] WITH DEFAULT_SCHEMA = [dbo]"
    )


def test_a_create_user_where_the_login_has_a_user_by_now_sends_nothing() -> None:
    assert (
        _step({**_login(), **_db("acme"), **_user("acme")}, ActionKind.CREATE_USER, "acme") is None
    )


def test_a_grant_names_the_role_and_the_user_as_the_server_spells_them() -> None:
    answers = {**_login(), **_db("acme"), **_user("acme"), **_role("acme", "Acme_App_Role")}
    found = _step(answers, ActionKind.GRANT, "acme.ACME_APP_ROLE")
    assert found == Step("acme", "ALTER ROLE [Acme_App_Role] ADD MEMBER [acme_app]")


def test_a_grant_of_a_role_with_a_dot_and_a_bracket_is_quoted() -> None:
    answers = {**_login(), **_db("acme"), **_user("acme"), **_role("acme", "acme.read]role")}
    found = _step(answers, ActionKind.GRANT, "acme.ACME.READ]ROLE")
    assert found == Step("acme", "ALTER ROLE [acme.read]]role] ADD MEMBER [acme_app]")


def test_a_grant_of_a_role_the_user_holds_by_now_sends_nothing() -> None:
    """The server takes an add of a member already in the role (RA4)."""
    answers = {
        **_login(),
        **_db("acme"),
        **_user("acme"),
        **_role("acme", "acme_app_role"),
        (held_query("acme"), (5,)): [(7, "acme_app_role")],
    }
    assert _step(answers, ActionKind.GRANT, "acme.ACME_APP_ROLE") is None


@pytest.mark.parametrize(
    ("kw", "message"),
    [
        ({"state": "OFFLINE"}, "database acme: is OFFLINE, not ONLINE"),
        ({"access_ok": 0}, "database acme: the run-as login has no user there"),
        ({"as_user": 0}, "database acme: the run-as login has no user there"),
        ({"view": 0}, "database acme: the run-as login has no VIEW DEFINITION there"),
    ],
)
def test_a_database_that_changed_since_the_plan_is_not_read(
    kw: dict[str, Any], message: str
) -> None:
    """Its catalog read would be refused, 916 or 942; the step says to run
    again instead."""
    cursor = _Cursor({**_login(), **_db("acme", **kw), **_user("acme")})
    with pytest.raises(ChangedSinceReadError, match=message):
        step(cursor, "acme_app", Action(ActionKind.CREATE_USER, "acme", None))
    assert user_query("acme") not in [query for query, _ in cursor.sent]


def test_a_create_user_in_a_database_now_in_a_group_is_refused() -> None:
    with pytest.raises(ChangedSinceReadError, match="in an Availability Group"):
        _step({**_login(), **_db("acme", group=1)}, ActionKind.CREATE_USER, "acme")


def test_a_grant_of_a_role_check_4_refuses_by_now_is_refused() -> None:
    """A DBA made the role a member of db_owner after the plan."""
    answers = {
        **_login(),
        **_db("acme"),
        **_user("acme"),
        **_role("acme", "acme_app_role"),
        (held_query("acme"), (7,)): [(16384, "db_owner")],
    }
    with pytest.raises(ChangedSinceReadError, match="is a member of db_owner"):
        _step(answers, ActionKind.GRANT, "acme.ACME_APP_ROLE")


def test_the_default_database_is_spelled_as_the_server_does() -> None:
    """Under a case-sensitive collation the config's spelling names none."""
    answers = {(DATABASE, ("ACME",)): [("acme", "ONLINE", 0, "MULTI_USER", 0, 1)]}
    assert spelled_database(_Cursor(answers), "ACME") == "acme"
    with pytest.raises(ChangedSinceReadError, match="database other: not found"):
        spelled_database(_Cursor(answers), "other")


def test_a_revoke_drops_a_role_the_user_holds_as_the_plan_read_it() -> None:
    answers = {
        **_login(),
        **_db("acme"),
        **_user("acme"),
        (held_query("acme"), (5,)): [(7, "acme_app_role")],
    }
    found = _step(answers, ActionKind.REVOKE, "acme.acme_app_role")
    assert found == Step("acme", "ALTER ROLE [acme_app_role] DROP MEMBER [acme_app]")


def test_a_revoke_of_a_role_no_longer_held_sends_nothing() -> None:
    """The server takes a drop of a member not in the role (RA4), so the
    answer would not say; the read does."""
    answers = {**_login(), **_db("acme"), **_user("acme")}
    assert _step(answers, ActionKind.REVOKE, "acme.acme_app_role") is None


@pytest.mark.parametrize(
    ("answers", "subject", "message"),
    [
        ({}, "acme.R", "login acme_app: not found"),
        (_login(), "acme.R", "database acme: not found"),
        ({**_login(), **_db("acme")}, "acme.R", "login acme_app has no user there"),
        ({**_login(), **_db("acme"), **_user("acme")}, "acme.R", "role acme.R: not found"),
    ],
)
def test_a_grant_of_what_changed_since_the_plan_is_refused(
    answers: Answers, subject: str, message: str
) -> None:
    with pytest.raises(ChangedSinceReadError, match=message):
        _step(answers, ActionKind.GRANT, subject)


def test_a_step_no_sql_server_statement_runs_is_a_fault() -> None:
    with pytest.raises(ValueError, match="no SQL Server statement"):
        _step(_login(), ActionKind.DEFAULT_ROLE, "roles")


# ------------------------------------------------------------ policy flags ---


def _flags(policy: int, expiration: int, must_change: int | None = 0) -> Answers:
    return {(FLAGS, (SID,)): [(policy, expiration, must_change)]}


def _declared(*, policy: bool = True, expiration: bool = False) -> Desired:
    return replace(_desired(), check_policy=policy, check_expiration=expiration)


def _flags_step(answers: Answers, desired: Desired | None) -> Step | None:
    action = Action(ActionKind.ATTRIBUTE, POLICY_FLAGS, "on, off")
    return step(_Cursor({**_login(), **answers}), "acme_app", action, desired)


def test_a_login_is_observed_with_its_policy_flags() -> None:
    observed = observe(_Cursor({**_login(), **_flags(1, 0, 1)}), "acme_app", ())
    assert (observed.check_policy, observed.check_expiration, observed.must_change) == (
        True,
        False,
        True,
    )


def test_a_login_that_is_not_a_sql_login_has_no_flags() -> None:
    observed = observe(_Cursor(_login()), "acme_app", ())
    assert (observed.check_policy, observed.check_expiration, observed.must_change) == (
        None,
        None,
        False,
    )


def test_must_change_the_session_could_not_read_is_unknown() -> None:
    """A ``NULL`` is neither pending nor not: the planner can tell the two."""
    observed = observe(_Cursor({**_login(), **_flags(1, 1, None)}), "acme_app", ())
    assert observed.must_change is None


@pytest.mark.parametrize(
    ("policy", "expiration", "statement"),
    [
        (True, False, "CHECK_POLICY = ON, CHECK_EXPIRATION = OFF"),
        (True, True, "CHECK_POLICY = ON, CHECK_EXPIRATION = ON"),
        (False, False, "CHECK_POLICY = OFF, CHECK_EXPIRATION = OFF"),
    ],
)
def test_the_flags_step_sets_both_flags_on_the_login(
    policy: bool, expiration: bool, statement: str
) -> None:
    found = _flags_step(
        _flags(0, 0) if policy else _flags(1, 1), _declared(policy=policy, expiration=expiration)
    )
    assert found == Step(None, f"ALTER LOGIN [acme_app] WITH {statement}")


def test_the_flags_step_sends_nothing_where_the_login_has_them_by_now() -> None:
    assert _flags_step(_flags(1, 0), _declared()) is None


def test_the_flags_step_is_refused_where_must_change_is_pending_by_now() -> None:
    """A run again would be refused the same way, so the hint says why."""
    with pytest.raises(ChangedSinceReadError, match="MUST_CHANGE is pending") as raised:
        _flags_step(_flags(1, 1, 1), _declared())
    assert raised.value.hint == MUST_CHANGE_KEPT


def test_the_flags_step_is_refused_where_must_change_could_not_be_read() -> None:
    with pytest.raises(ChangedSinceReadError, match="could not be read") as raised:
        _flags_step(_flags(1, 1, None), _declared())
    assert "ALTER ANY LOGIN" in (raised.value.hint or "")


def test_an_unread_must_change_with_a_flag_off_cannot_be_pending() -> None:
    """A pending MUST_CHANGE holds both flags on (FL5), so the step is sent."""
    sent = _flags_step(_flags(0, 0, None), _declared())
    assert sent is not None
    assert sent.statement == alter_flags("acme_app", check_policy=True, check_expiration=False)
    assert _flags_missing(_flags(1, 0, None)) == ()


def test_a_race_keeps_the_advice_to_run_again() -> None:
    """A login that is no longer a SQL login is planned anew by a new run."""
    with pytest.raises(ChangedSinceReadError) as raised:
        _flags_step({}, _declared())
    assert raised.value.hint is None


def test_the_flags_step_is_refused_for_a_login_that_is_not_a_sql_login() -> None:
    with pytest.raises(ChangedSinceReadError, match="not a SQL login"):
        _flags_step({}, _declared())


def test_the_flags_step_needs_the_declared_flags() -> None:
    with pytest.raises(ValueError, match="declared flags"):
        _flags_step(_flags(0, 0), None)


def test_expiration_without_the_policy_is_never_sent() -> None:
    with pytest.raises(ValueError, match="needs CHECK_POLICY = ON"):
        alter_flags("acme_app", check_policy=False, check_expiration=True)


_NO_ALTER_ANY_LOGIN = (
    "the run-as login: no ALTER ANY LOGIN, which a login's policy flags need (UC-4 §7.5)"
)


def _flags_missing(
    flags: Answers, *, alter_any_login: int = 1, step: bool = True
) -> tuple[str, ...]:
    """``step`` is whether the plan sets the flags."""
    answers = {**_login(), **_db("acme"), **_user("acme"), **flags}
    return _missing({**answers, ALTER_ANY_LOGIN: [(alter_any_login,)]}, "acme", flags=step)


def test_flags_to_set_need_alter_any_login() -> None:
    assert _flags_missing(_flags(0, 0), alter_any_login=0) == (_NO_ALTER_ANY_LOGIN,)


def test_flags_to_set_with_alter_any_login_lack_nothing() -> None:
    assert _flags_missing(_flags(0, 0)) == ()


def test_flags_the_plan_does_not_set_need_no_right() -> None:
    """The plan decides: the flags as declared, a pending MUST_CHANGE, or
    the vault's record holding them. The flags here differ from the
    declared ones, as a held login's do."""
    assert _flags_missing(_flags(0, 0), alter_any_login=0, step=False) == ()


_EXPIRED = {(IS_EXPIRED, (SID,)): [(1,)]}
_NOT_EXPIRED = {(IS_EXPIRED, (SID,)): [(0,)]}
_TRIAL = [
    "BEGIN TRANSACTION",
    "ALTER LOGIN [acme_app] WITH CHECK_POLICY = ON, CHECK_EXPIRATION = ON",
    IS_EXPIRED,
    ROLLBACK,
]


def _expiration_missing(answers: Answers, **kw: Any) -> tuple[tuple[str, ...], list[str]]:
    """What the plan lacks where the config turns CHECK_EXPIRATION on, and
    the statements it sent."""
    cursor = _Cursor(
        {**_login(), **_db("acme"), **_user("acme"), ALTER_ANY_LOGIN: [(1,)], **answers}
    )
    args: dict[str, Any] = {
        "account": "acme_app",
        "desired": replace(_desired("acme"), check_expiration=True),
        "grants": (),
        "revokes": (),
        "create": False,
        "flags": True,
    }
    args.update(kw)
    found = missing(cursor, **args)
    return found, [query for query, _ in cursor.sent]


def test_flags_that_would_expire_the_password_are_refused_at_plan_time() -> None:
    """On Windows a password older than the policy's maximum age is expired
    the moment CHECK_EXPIRATION is on, and the server says nothing (#1814,
    PA3). The plan tries the flags in a transaction it rolls back."""
    found, sent = _expiration_missing({**_flags(1, 0), **_EXPIRED})
    assert found == (f"login acme_app: {EXPIRES_AT_ONCE}; {EXPIRES_HINT}",)
    assert _tried(sent)


def test_flags_that_leave_the_password_unexpired_lack_nothing() -> None:
    found, sent = _expiration_missing({**_flags(1, 0), **_NOT_EXPIRED})
    assert found == ()
    assert _tried(sent)


def _tried(sent: list[str]) -> bool:
    """The trial's four statements were sent together, in order."""
    start = sent.index("BEGIN TRANSACTION")
    return sent[start : start + 4] == _TRIAL


def test_flags_that_turn_the_policy_on_too_are_tried_with_both() -> None:
    """CHECK_EXPIRATION on needs CHECK_POLICY on in the same statement."""
    found, sent = _expiration_missing({**_flags(0, 0), **_EXPIRED})
    assert found
    assert _TRIAL[1] in sent


@pytest.mark.parametrize(
    ("flags", "desired", "kw"),
    [
        pytest.param(_flags(1, 1), True, {}, id="expiration already on"),
        pytest.param(_flags(0, 0), False, {}, id="expiration declared off"),
        pytest.param(_flags(1, 0), True, {"trial": False}, id="read-only session"),
        pytest.param(_flags(1, 0), True, {"flags": False}, id="no flags step"),
    ],
)
def test_flags_are_not_tried_where_expiration_is_not_turned_on(
    flags: Answers, desired: bool, kw: dict[str, Any]
) -> None:
    args: dict[str, Any] = {
        "desired": replace(_desired("acme"), check_expiration=desired),
        **kw,
    }
    found, sent = _expiration_missing({**flags, **_EXPIRED}, **args)
    assert found == ()
    assert "BEGIN TRANSACTION" not in sent


class _FailingAlter(_Cursor):
    """Refuses the trial's ALTER LOGIN, as the server would refuse a write."""

    def execute(self, query: str, params: Any = None, /) -> None:
        super().execute(query, params)
        if query.startswith("ALTER LOGIN"):
            raise RuntimeError("refused")


def test_the_trial_is_rolled_back_where_its_alter_fails() -> None:
    cursor = _FailingAlter({**_login(), **_flags(1, 0), ALTER_ANY_LOGIN: [(1,)]})
    with pytest.raises(RuntimeError):
        missing(
            cursor,
            account="acme_app",
            desired=replace(_desired(), check_expiration=True),
            grants=(),
            revokes=(),
            create=False,
            flags=True,
        )
    assert cursor.sent[-1][0] == ROLLBACK


def test_the_flags_step_is_refused_where_the_password_would_expire_by_now() -> None:
    with pytest.raises(ChangedSinceReadError, match="expire its password at once") as raised:
        _flags_step({**_flags(1, 0), **_EXPIRED}, _declared(expiration=True))
    assert raised.value.hint == EXPIRES_HINT


def test_the_flags_step_is_sent_where_the_password_would_not_expire() -> None:
    found = _flags_step({**_flags(1, 0), **_NOT_EXPIRED}, _declared(expiration=True))
    assert found == Step(None, _TRIAL[1])


def test_flags_to_set_where_must_change_could_not_be_read_are_refused() -> None:
    """The server refuses a flag turned off while it is pending, 15128, so
    an unknown one refuses the plan rather than the run part way."""
    assert _flags_missing(_flags(1, 1, None)) == (
        "login acme_app: whether MUST_CHANGE is pending could not be read, so its policy "
        "flags cannot be set (UC-4 §7.5)",
    )
