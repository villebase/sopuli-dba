"""What `user apply` reads, checks and builds on PostgreSQL (#1762). Tier 0, on
a scripted cursor. The statements need psycopg, and skip without it.
"""

from __future__ import annotations

from typing import Any

import pytest

from sopuli.driver.postgres import provisioning
from sopuli.driver.postgres.provisioning import (
    ACCOUNT_QUERY,
    ADMIN_OPTION_QUERY,
    DECLARED_ROLE_QUERY,
    INHERIT_OPTION_ROW,
    MEMBERS_QUERY,
    MEMBERSHIPS_QUERY,
    NameTooLongError,
    missing,
    new_role_name,
    observe,
)
from sopuli.driver.postgres.roles import GUARDED_ROLES, ROLE_NAME_QUERY, AmbiguousRoleError
from sopuli.exit_codes import ExitCode
from sopuli.provision import RoleGrantState


class _Cursor:
    """Answers each query with the rows scripted for it, by query and first
    parameter where the parameter is a string."""

    def __init__(self, answers: dict[Any, list[tuple[Any, ...]]]) -> None:
        self._answers = answers
        self._rows: list[tuple[Any, ...]] = []
        self.sent: list[tuple[str, Any]] = []

    def execute(self, query: Any, params: Any = None, /) -> None:
        self.sent.append((query, params))
        last = params[-1] if params else None
        key = (query, last) if (query, last) in self._answers else query
        self._rows = list(self._answers[key])

    def fetchone(self) -> Any:
        return self._rows[0] if self._rows else None

    def fetchall(self) -> Any:
        return self._rows


def _account(
    name: str = "acme_app_user",
    *,
    createdb: bool = False,
    createrole: bool = False,
    inherit: bool = True,
) -> tuple[Any, ...]:
    return (name, createdb, createrole, False, False, inherit)


# ---------------------------------------------------------------- observe ---


def test_a_missing_account_is_not_an_error_and_has_no_default_role_step() -> None:
    cursor = _Cursor({ACCOUNT_QUERY: [("other_role", False, False, False, False, True)]})

    seen = observe(cursor, "acme_app_user", target="pg-dev")

    assert seen.exists is False
    assert seen.default_role_step is False
    assert seen.spelling_exact is False
    assert seen.maintained_roles == frozenset()
    assert [query for query, _ in cursor.sent] == [ACCOUNT_QUERY]


def test_an_account_is_found_by_upper_and_its_memberships_are_read_by_its_spelling() -> None:
    cursor = _Cursor(
        {
            ACCOUNT_QUERY: [_account("acme_app_user", createdb=True)],
            INHERIT_OPTION_ROW: [(True,)],
            MEMBERSHIPS_QUERY: [
                ("acme_app_role", False, True, False),
                ("acme_hand_role", False, True, True),
                ("acme_set_role", False, False, False),
                ("pg_monitor", True, True, False),
            ],
        }
    )

    seen = observe(cursor, "ACME_APP_USER", target="pg-dev")

    assert seen.exists is True
    assert seen.roles == (
        RoleGrantState("acme_app_role", True),
        RoleGrantState("acme_hand_role", True, others=True),
        RoleGrantState("acme_set_role", False),
        RoleGrantState("pg_monitor", True),
    )
    assert seen.direct_privileges == ("CREATEDB",)
    assert seen.maintained_roles == frozenset({"pg_monitor"})
    assert seen.default_role_step is False
    assert seen.spelling_exact is False
    assert seen.noinherit is False
    assert seen.profile is None
    assert seen.quotas == ()
    assert cursor.sent[-1] == (MEMBERSHIPS_QUERY, ("acme_app_user",))


def test_every_direct_privilege_is_reported_in_alter_roles_spelling() -> None:
    cursor = _Cursor(
        {
            ACCOUNT_QUERY: [("acme_app_user", True, True, True, True, True)],
            INHERIT_OPTION_ROW: [(True,)],
            MEMBERSHIPS_QUERY: [],
        }
    )

    assert observe(cursor, "acme_app_user", target="pg-dev").direct_privileges == (
        "CREATEDB",
        "CREATEROLE",
        "REPLICATION",
        "BYPASSRLS",
    )


@pytest.mark.parametrize(
    ("options", "inherit", "noinherit"),
    [(False, False, True), (False, True, False), (True, False, False)],
)
def test_noinherit_is_reported_only_where_grants_have_no_inherit_option(
    options: bool, inherit: bool, noinherit: bool
) -> None:
    """From 16 each grant's ``inherit_option`` decides, so the attribute is
    not a finding there (UC-4 §7.2)."""
    cursor = _Cursor(
        {
            ACCOUNT_QUERY: [_account(inherit=inherit)],
            INHERIT_OPTION_ROW: [(options,)],
            MEMBERSHIPS_QUERY: [],
        }
    )

    assert observe(cursor, "acme_app_user", target="pg-dev").noinherit is noinherit


def test_two_roles_that_match_the_account_are_refused() -> None:
    cursor = _Cursor({ACCOUNT_QUERY: [_account("acme_app_user"), _account("ACME_APP_USER")]})

    with pytest.raises(AmbiguousRoleError):
        observe(cursor, "acme_app_user", target="pg-dev")


def test_the_memberships_query_groups_a_role_granted_twice() -> None:
    """From 16 a role can be granted to one member by two grantors. The role
    is one row, ``others`` if any grantor is not ``current_user``."""
    assert "group by g.rolname" in MEMBERSHIPS_QUERY
    assert "bool_or((to_jsonb(m) ->> 'inherit_option') is not null" in MEMBERSHIPS_QUERY
    assert "m.grantor <> (select oid from pg_roles where rolname = current_user)" in (
        MEMBERSHIPS_QUERY
    )


# ---------------------------------------------------------------- missing ---


def _declared(
    name: str,
    *,
    superuser: bool = False,
    attributes: tuple[bool, bool, bool] = (False, False, False),
    held: tuple[str, ...] = (),
    admin: bool = True,
) -> tuple[Any, ...]:
    return (name, superuser, *attributes, list(held), admin)


def _missing(answers: dict[Any, list[tuple[Any, ...]]], **kwargs: Any) -> tuple[str, ...]:
    arguments: dict[str, Any] = {
        "roles": frozenset(),
        "revokes": frozenset(),
        "profile": None,
        "tablespaces": frozenset(),
        "createrole": True,
    }
    arguments.update(kwargs)
    return missing(_Cursor(answers), **arguments)


def test_a_grantable_role_names_nothing() -> None:
    answers = {DECLARED_ROLE_QUERY: [_declared("acme_app_role")]}

    assert _missing(answers, roles=frozenset({"ACME_APP_ROLE"})) == ()


def test_a_declared_role_that_does_not_exist_is_named() -> None:
    answers: dict[Any, list[tuple[Any, ...]]] = {DECLARED_ROLE_QUERY: []}

    assert _missing(answers, roles=frozenset({"acme_app_role"})) == ("role acme_app_role",)


def test_a_declared_role_that_matches_two_roles_names_both() -> None:
    answers = {DECLARED_ROLE_QUERY: [_declared("acme_app_role"), _declared("ACME_APP_ROLE")]}

    assert _missing(answers, roles=frozenset({"acme_app_role"})) == (
        'role acme_app_role: matches more than one role: "ACME_APP_ROLE", "acme_app_role"',
    )


def test_a_declared_role_that_matches_only_another_spelling_is_named() -> None:
    """``"ACME_APP_ROLE"`` is not the declared ``acme_app_role`` (#1850)."""
    answers = {DECLARED_ROLE_QUERY: [_declared("ACME_APP_ROLE")]}

    assert _missing(answers, roles=frozenset({"acme_app_role"})) == (
        'role acme_app_role: matches only the role "ACME_APP_ROLE", which is another role',
    )


def test_a_quoted_role_declared_as_the_server_spells_it_is_grantable() -> None:
    """The config's spelling reaches the check, not its upper-cased key."""
    answers = {DECLARED_ROLE_QUERY: [_declared("Acme_App_Role")]}

    assert _missing(answers, roles=frozenset({"Acme_App_Role"})) == ()


def test_a_declared_role_held_only_in_another_spelling_is_named() -> None:
    """The account holds ``"ACME_ROLE"`` and the config declares ``acme_role``.
    The planner counts it as held, so no grant is planned; the check still
    reads every declared role's spelling (#1850)."""
    answers = {ROLE_NAME_QUERY: [("ACME_ROLE",)]}

    assert _missing(answers, roles=frozenset(), declared_roles=frozenset({"acme_role"})) == (
        'role acme_role: matches only the role "ACME_ROLE", which is another role',
    )


def test_a_declared_role_that_matches_two_roles_is_named_though_not_granted() -> None:
    """The cluster has ``acme_role`` and ``"ACME_ROLE"``, and the account holds
    only the second. The planner counts it as held and plans no grant."""
    answers = {ROLE_NAME_QUERY: [("acme_role",), ("ACME_ROLE",)]}

    assert _missing(answers, roles=frozenset(), declared_roles=frozenset({"acme_role"})) == (
        'role acme_role: matches more than one role: "ACME_ROLE", "acme_role"',
    )


def test_a_declared_role_held_as_declared_names_nothing() -> None:
    answers = {ROLE_NAME_QUERY: [("acme_role",)]}

    assert _missing(answers, roles=frozenset(), declared_roles=frozenset({"ACME_ROLE"})) == ()


def test_a_declared_role_the_run_grants_is_checked_once() -> None:
    """A role the run grants is read by the grant check, which names its
    spelling too, so it is not read again."""
    answers = {DECLARED_ROLE_QUERY: [_declared("ACME_ROLE")]}

    assert _missing(
        answers, roles=frozenset({"acme_role"}), declared_roles=frozenset({"acme_role"})
    ) == ('role acme_role: matches only the role "ACME_ROLE", which is another role',)


def test_an_account_that_matches_only_another_spelling_is_named() -> None:
    answers = {ROLE_NAME_QUERY: [("ACME_APP_USER",)]}

    assert _missing(answers, account="acme_app_user") == (
        'account acme_app_user: matches only the role "ACME_APP_USER", which is another role',
    )


@pytest.mark.parametrize(
    ("row", "named"),
    [
        (
            _declared("acme_rep_role", attributes=(True, False, False)),
            'role "acme_rep_role": has REPLICATION, which guardrail check 4 refuses',
        ),
        (
            _declared("acme_cr_role", attributes=(False, True, True)),
            'role "acme_cr_role": has BYPASSRLS, CREATEROLE, which guardrail check 4 refuses',
        ),
        (
            _declared("acme_data_role", held=("pg_read_all_data",)),
            'role "acme_data_role": holds pg_read_all_data, which guardrail check 4 refuses',
        ),
        (
            _declared("acme_su_role", superuser=True),
            'role "acme_su_role": a superuser, which guardrail check 6 refuses',
        ),
    ],
)
def test_a_role_the_guardrails_refuse_is_named(row: tuple[Any, ...], named: str) -> None:
    answers = {DECLARED_ROLE_QUERY: [row]}

    assert _missing(answers, roles=frozenset({str(row[0])})) == (named,)


def test_the_guarded_roles_are_bound_not_interpolated() -> None:
    cursor = _Cursor({DECLARED_ROLE_QUERY: [_declared("acme_app_role")]})
    missing(
        cursor,
        roles=frozenset({"acme_app_role"}),
        revokes=frozenset(),
        profile=None,
        tablespaces=frozenset(),
        createrole=True,
    )

    query, params = cursor.sent[0]
    assert query == DECLARED_ROLE_QUERY
    assert set(params[0]) == set(GUARDED_ROLES)
    assert params[1] == "acme_app_role"


def test_a_grant_without_admin_option_is_named_on_every_release() -> None:
    """On 13 to 15 the server asks only for CREATEROLE; the tool asks for
    ADMIN OPTION too (UC-4 §7.2)."""
    answers = {DECLARED_ROLE_QUERY: [_declared("acme_app_role", admin=False)]}

    assert _missing(answers, roles=frozenset({"acme_app_role"})) == (
        'role "acme_app_role": no ADMIN OPTION',
    )


def test_a_revoke_is_checked_for_admin_option_by_its_exact_spelling() -> None:
    answers = {
        (ADMIN_OPTION_QUERY, "acme_old_role"): [(False,)],
        (ADMIN_OPTION_QUERY, "acme_ok_role"): [(True,)],
        (ADMIN_OPTION_QUERY, "acme_gone_role"): [],
    }

    assert _missing(
        answers, revokes=frozenset({"acme_old_role", "acme_ok_role", "acme_gone_role"})
    ) == ('role "acme_gone_role"', 'role "acme_old_role": no ADMIN OPTION')


def test_a_run_as_role_without_createrole_is_named_once_for_a_grant() -> None:
    answers = {DECLARED_ROLE_QUERY: [_declared("acme_app_role")]}

    assert _missing(answers, roles=frozenset({"acme_app_role"}), createrole=False) == (
        "the run-as role: no CREATEROLE (UC-4 §7.2)",
    )


def test_a_run_as_role_without_createrole_is_named_once_for_a_create_and_a_grant() -> None:
    answers = {DECLARED_ROLE_QUERY: [_declared("acme_app_role")]}

    assert _missing(
        answers, create="acme_app_user", roles=frozenset({"acme_app_role"}), createrole=False
    ) == ("the run-as role: no CREATEROLE (UC-4 §7.2)",)


def test_nothing_to_create_grant_or_revoke_needs_no_createrole() -> None:
    assert _missing({}, createrole=False) == ()


def test_an_account_with_members_is_a_group_role() -> None:
    answers = {
        ROLE_NAME_QUERY: [("acme_app_user",)],
        MEMBERS_QUERY: [("acme_alpha_user",), ("acme_beta_user",)],
    }

    assert _missing(answers, account="ACME_APP_USER") == (
        'account "acme_app_user": a group role, with members "acme_alpha_user", '
        '"acme_beta_user"; user apply provisions login accounts, not group roles',
    )


def test_an_account_without_members_names_nothing() -> None:
    answers: dict[Any, list[tuple[Any, ...]]] = {
        ROLE_NAME_QUERY: [("acme_app_user",)],
        MEMBERS_QUERY: [],
    }

    assert _missing(answers, account="acme_app_user") == ()


def test_the_members_query_does_not_count_a_grant_that_only_manages_the_role() -> None:
    """From 16 the creator of a role holds it with ADMIN OPTION alone, and
    the tool account holds a managed role so too. Neither is a member. Nor is
    the run-as role, which ``createrole_self_grant`` can make a full member
    of each role it creates."""
    assert "coalesce((to_jsonb(m) ->> 'inherit_option')::boolean" in MEMBERS_QUERY
    assert "or (to_jsonb(m) ->> 'set_option')::boolean, true)" in MEMBERS_QUERY
    assert "a.rolname <> current_user" in MEMBERS_QUERY


def test_a_name_the_server_would_cut_short_is_named_at_plan_time() -> None:
    assert _missing({}, create="a" * 64) == (
        f'account {"a" * 64}: "{"a" * 64}" is longer than 63 bytes, the longest role '
        "name PostgreSQL keeps, so it cannot be created",
    )
    assert _missing({}, create="acme_app_user") == ()


def test_a_tablespace_is_named_and_a_profile_is_left_to_the_verb() -> None:
    assert _missing({}, profile="acme_profile", tablespaces=frozenset({"acme_data"})) == (
        "tablespace acme_data: user apply sets none on PostgreSQL",
    )


# ------------------------------------------------------------- statements ---


def test_a_new_account_is_lower_cased_ascii_only() -> None:
    assert new_role_name("ACME_App_User") == "acme_app_user"
    assert new_role_name("ACME_ÄPP") == "acme_Äpp"


def test_a_name_the_server_would_cut_short_is_refused() -> None:
    with pytest.raises(NameTooLongError) as refused:
        new_role_name("a" * 64)

    assert refused.value.exit_code == ExitCode.CONFIG_INVALID
    assert new_role_name("a" * 63) == "a" * 63


def _text(statement: Any) -> str:
    return str(statement.as_string(None))


def test_create_role_sends_the_verifier_and_login_only() -> None:
    pytest.importorskip("psycopg")
    statement = provisioning.create_role("acme_app_user", "SCRAM-SHA-256$4096:c2FsdA==$a:b")

    assert _text(statement) == (
        "CREATE ROLE \"acme_app_user\" LOGIN PASSWORD 'SCRAM-SHA-256$4096:c2FsdA==$a:b'"
    )


def test_create_role_refuses_anything_but_a_verifier() -> None:
    """Invariant 15: a password cannot reach the statement by mistake."""
    with pytest.raises(ValueError, match="not a SCRAM-SHA-256 verifier"):
        provisioning.create_role("acme_app_user", "Hunter2-password")


@pytest.mark.parametrize(
    ("inherit_option", "text"),
    [
        (True, 'GRANT "Acme_Role" TO "acme_app_user" WITH INHERIT TRUE'),
        (False, 'GRANT "Acme_Role" TO "acme_app_user"'),
    ],
)
def test_a_grant_says_with_inherit_true_where_the_server_has_the_option(
    inherit_option: bool, text: str
) -> None:
    pytest.importorskip("psycopg")
    statement = provisioning.grant_role("Acme_Role", "acme_app_user", inherit_option=inherit_option)

    assert _text(statement) == text


def test_a_revoke_names_the_held_spelling() -> None:
    pytest.importorskip("psycopg")

    assert _text(provisioning.revoke_role("Acme_Role", "acme_app_user")) == (
        'REVOKE "Acme_Role" FROM "acme_app_user"'
    )
