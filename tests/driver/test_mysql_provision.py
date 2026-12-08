"""What `user apply` reads and checks on MySQL (#1775). Tier 0, on a
scripted cursor.
"""

from __future__ import annotations

from typing import Any

import pytest

from sopuli.driver.mysql import admin
from sopuli.driver.mysql.password import caching_sha2_hash
from sopuli.driver.mysql.provisioning import (
    ADMIN_OPTION,
    DEFAULT_ROLES,
    SAME_NAME,
    SAME_USER,
    MandatoryRoleDeclaredError,
    create_user,
    grant_role,
    missing,
    observe,
    revoke_role,
    set_default_roles,
)
from sopuli.driver.mysql.roles import MEMBERS
from sopuli.driver.mysql_family.accounts import CURRENT_USER, Principal
from sopuli.exit_codes import ExitCode
from sopuli.provision import RoleGrantState
from sopuli.secrets import Secret

RUN_AS = ("acme_dba", "%")


class _Cursor:
    """Answers each query with the rows scripted for it, by query and
    parameters, or by query alone. A query with no script answers no rows,
    as a grant table with nothing in it does."""

    def __init__(self, answers: dict[Any, list[tuple[Any, ...]]]) -> None:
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


def _role(user: str, host: str = "%") -> dict[Any, list[tuple[Any, ...]]]:
    """The answer to :data:`SAME_NAME` for one role that exists."""
    return {(SAME_NAME, (user,)): [(user, host)]}


def _admin(user: str, host: str = "%") -> dict[Any, list[tuple[Any, ...]]]:
    """The run-as account holds the role WITH ADMIN OPTION."""
    return {(ADMIN_OPTION, (user, host, *RUN_AS)): [(1,)]}


def _missing(answers: dict[Any, list[tuple[Any, ...]]], **kw: Any) -> tuple[str, ...]:
    args: dict[str, Any] = {
        "roles": (),
        "revokes": (),
        "tablespaces": (),
        "create_user": True,
        "role_admin": False,
        "target": "mysql-dev",
    }
    args.update(kw)
    return missing(_Cursor({CURRENT_USER: [("acme_dba@%",)], **answers}), **args)


# ---------------------------------------------------------------- observe ---


def test_a_missing_account_plans_its_default_roles_after_the_grants() -> None:
    cursor = _Cursor({admin.MANDATORY_ROLES: [("public_role@%",)]})

    seen = observe(cursor, "acme_app_user@10.%")

    assert seen.exists is False
    assert seen.default_role_step is True
    assert seen.grants_default is False
    assert seen.spelling_exact is False
    assert seen.maintained_roles == frozenset({"public_role@%"})


def test_an_account_is_found_with_its_user_exact_and_its_host_without_case() -> None:
    cursor = _Cursor(
        {
            (SAME_USER, ("acme_app_user",)): [("acme_app_user", "LOCALHOST")],
            admin.MANDATORY_ROLES: [("",)],
            (admin.ROLE_EDGES, ("acme_app_user", "LOCALHOST")): [
                ("acme_read_role", "%"),
                ("hand_role", "%"),
            ],
            (DEFAULT_ROLES, ("acme_app_user", "LOCALHOST")): [("acme_read_role", "%")],
        }
    )

    seen = observe(cursor, "acme_app_user@localhost")

    assert seen.exists is True
    assert seen.roles == (
        RoleGrantState("acme_read_role@%", True),
        RoleGrantState("hand_role@%", False),
    )


def test_a_mandatory_role_set_as_a_default_role_is_held_so_the_default_set_keeps_it() -> None:
    """It has a default_roles row and no role_edges row (probe 11)."""
    cursor = _Cursor(
        {
            (SAME_USER, ("acme_app_user",)): [("acme_app_user", "%")],
            admin.MANDATORY_ROLES: [("public_role@%",)],
            (DEFAULT_ROLES, ("acme_app_user", "%")): [("public_role", "%")],
        }
    )

    seen = observe(cursor, "acme_app_user@%")

    assert seen.roles == (RoleGrantState("public_role@%", True),)
    assert seen.maintained_roles == frozenset({"public_role@%"})


def test_direct_privileges_are_the_static_and_dynamic_global_ones() -> None:
    flags = ["N"] * len(admin.PRIV_COLUMNS)
    flags[list(admin.PRIV_COLUMNS).index("Process_priv")] = "Y"
    cursor = _Cursor(
        {
            (SAME_USER, ("acme_app_user",)): [("acme_app_user", "%")],
            (admin.GLOBAL_ROW, ("acme_app_user", "%")): [tuple(flags)],
            (admin.DYNAMIC, ("acme_app_user", "%")): [("BACKUP_ADMIN",)],
        }
    )

    assert observe(cursor, "acme_app_user@%").direct_privileges == ("BACKUP_ADMIN", "PROCESS")


# ---------------------------------------------------------------- missing ---


def test_a_role_the_run_as_account_administers_is_grantable() -> None:
    answers = {**_role("acme_read_role"), **_admin("acme_read_role")}
    assert _missing(answers, roles={"acme_read_role@%"}) == ()


def test_a_declared_role_is_matched_by_upper_and_named_in_the_servers_spelling() -> None:
    answers = {(SAME_NAME, ("ACME_READ_ROLE",)): [("acme_read_role", "%")]}
    assert _missing(answers, roles={"ACME_READ_ROLE@%"}) == (
        "role acme_read_role@%: no WITH ADMIN OPTION, and the run-as account has no ROLE_ADMIN",
    )


def test_role_admin_stands_in_for_admin_option() -> None:
    assert _missing(_role("acme_read_role"), roles={"acme_read_role@%"}, role_admin=True) == ()


def test_a_role_that_does_not_exist_is_named() -> None:
    """The server answers 1227 to its grant, as to a role the run-as account
    may not grant (probe 14, UA4), so the plan reads it first."""
    assert _missing({}, roles={"acme_read_role@%"}) == ("role acme_read_role@%",)


def test_a_role_at_another_host_is_another_role() -> None:
    assert _missing(_role("acme_read_role", "localhost"), roles={"acme_read_role@%"}) == (
        "role acme_read_role@%",
    )


def test_a_role_that_matches_two_roles_is_refused_naming_both() -> None:
    answers = {
        (SAME_NAME, ("acme_role",)): [("acme_role", "%"), ("ACME_ROLE", "%")],
    }
    assert _missing(answers, roles={"acme_role@%"}) == (
        "role acme_role@%: matches more than one role: ACME_ROLE@%, acme_role@%",
    )


def test_a_mandatory_role_is_a_config_error() -> None:
    answers = {**_role("public_role"), admin.MANDATORY_ROLES: [("public_role@%",)]}
    with pytest.raises(MandatoryRoleDeclaredError) as caught:
        _missing(answers, roles={"public_role@%"})
    assert caught.value.exit_code == ExitCode.CONFIG_INVALID
    assert 'the declared role "public_role@%" is in @@global.mandatory_roles' in str(caught.value)


def test_a_role_a_mandatory_role_holds_is_a_config_error_naming_it() -> None:
    answers = {
        **_role("acme_read_role"),
        admin.MANDATORY_ROLES: [("public_role@%",)],
        (admin.ROLE_EDGES, ("public_role", "%")): [("acme_read_role", "%")],
    }
    with pytest.raises(MandatoryRoleDeclaredError, match="is held by public_role@%"):
        _missing(answers, roles={"acme_read_role@%"})


def test_a_role_with_a_global_privilege_is_refused_by_check_9() -> None:
    answers = {
        **_role("acme_ops_role"),
        **_admin("acme_ops_role"),
        (admin.DYNAMIC, ("acme_ops_role", "%")): [("BACKUP_ADMIN",)],
    }
    assert _missing(answers, roles={"acme_ops_role@%"}) == (
        "role acme_ops_role@%: holds BACKUP_ADMIN ON *.*, which guardrail check 9 refuses",
    )


def test_a_revoke_needs_admin_option_too() -> None:
    assert _missing({}, revokes={"hand_role@%"}) == (
        "role hand_role@%: no WITH ADMIN OPTION, and the run-as account has no ROLE_ADMIN",
    )
    assert _missing(_admin("hand_role"), revokes={"hand_role@%"}) == ()


def test_without_create_user_the_run_as_account_is_named_once() -> None:
    answers = {**_role("acme_read_role"), **_admin("acme_read_role")}
    found = _missing(
        answers, roles={"acme_read_role@%"}, create="acme_app_user@%", create_user=False
    )
    assert found == ("the run-as account: no CREATE USER (UC-4 §7.3)",)


def test_a_revoke_alone_needs_no_create_user() -> None:
    """A revoke needs only the right to the role, also of a default role (#1780)."""
    assert _missing(_admin("hand_role"), revokes={"hand_role@%"}, create_user=False) == ()


def test_a_mandatory_roles_privilege_does_not_refuse_another_declared_role() -> None:
    """Every account holds the mandatory role already, so granting another
    role adds nothing of it (#1780)."""
    answers = {
        **_role("acme_read_role"),
        **_admin("acme_read_role"),
        admin.MANDATORY_ROLES: [("public_role@%",)],
        (admin.DYNAMIC, ("public_role", "%")): [("BACKUP_ADMIN",)],
    }
    assert _missing(answers, roles={"acme_read_role@%"}) == ()


def test_a_privilege_of_a_role_the_declared_role_holds_is_refused_naming_it() -> None:
    answers = {
        **_role("acme_read_role"),
        **_admin("acme_read_role"),
        (admin.ROLE_EDGES, ("acme_read_role", "%")): [("acme_ops_role", "%")],
        (admin.DYNAMIC, ("acme_ops_role", "%")): [("BACKUP_ADMIN",)],
    }
    assert _missing(answers, roles={"acme_read_role@%"}) == (
        "role acme_read_role@%: holds BACKUP_ADMIN ON *.* through acme_ops_role@%, which "
        "guardrail check 9 refuses",
    )


def test_a_create_is_refused_where_a_user_part_differs_only_in_case() -> None:
    answers = {(SAME_NAME, ("acme_app_user",)): [("ACME_APP_USER", "192.0.2.5")]}
    assert _missing(answers, create="acme_app_user@%") == (
        "account acme_app_user@%: the server has ACME_APP_USER@192.0.2.5, whose user part "
        "differs only in case; user apply does not create a second account a DBA reads as "
        "the same name",
    )


def test_a_create_is_refused_where_the_user_exists_at_an_undeclared_host() -> None:
    answers = {(SAME_USER, ("acme_app_user",)): [("acme_app_user", "%")]}
    found = _missing(answers, create="acme_app_user@10.%")
    assert found == (
        "account acme_app_user@10.%: the server has acme_app_user@%, which the config does "
        "not declare on this target; creating the account moves the logins of the clients "
        "its host matches more closely",
    )


def test_a_create_goes_ahead_where_the_config_declares_the_other_host() -> None:
    answers = {(SAME_USER, ("acme_app_user",)): [("acme_app_user", "%")]}
    found = _missing(
        answers,
        create="acme_app_user@10.%",
        declared=frozenset({"acme_app_user@10.%", "acme_app_user@%"}),
    )
    assert found == ()


def test_a_user_part_longer_than_the_server_keeps_is_refused() -> None:
    name = "a" * 33
    assert _missing({}, create=f"{name}@%") == (
        f"account {name}@%: the user part is longer than 32 characters, the longest MySQL keeps",
    )


def test_an_account_other_accounts_hold_as_a_role_is_refused_naming_them() -> None:
    answers = {
        (SAME_USER, ("acme_app_user",)): [("acme_app_user", "%")],
        (MEMBERS, ("acme_app_user", "%")): [("acme_b_user", "%"), ("acme_a_user", "%")],
    }
    assert _missing(answers, account="acme_app_user@%") == (
        "account acme_app_user@%: held as a role by acme_a_user@%, acme_b_user@%, which "
        "would gain every role user apply grants it",
    )


def test_a_tablespace_is_named() -> None:
    assert _missing({}, tablespaces={"acme_data"}) == (
        "tablespace acme_data: user apply sets none on MySQL",
    )


# ------------------------------------------------------------ statements ---

APP = Principal("acme_app_user", "10.%")
READ = Principal("acme_read_role", "%")


def test_the_create_carries_only_the_hash_as_a_hex_literal() -> None:
    """Invariant 15: a hex literal always parses, so the statement history
    never keeps it as sent with a password in it (probe 14, UA1)."""
    stored = caching_sha2_hash(Secret("Acme-Create-pw1"), 5000, salt=b"A" * 20)

    statement = create_user(APP, stored)

    assert statement == (
        "CREATE USER `acme_app_user`@`10.%` IDENTIFIED WITH caching_sha2_password "
        f"AS 0x{stored.hex()}"
    )
    assert "Acme-Create-pw1" not in statement
    assert Secret("Acme-Create-pw1").reveal().encode().hex() not in statement


def test_the_create_refuses_anything_but_a_hash() -> None:
    with pytest.raises(ValueError, match="not a caching_sha2_password hash"):
        create_user(APP, b"Acme-Create-pw1")


def test_the_role_statements_name_each_part_between_backquotes() -> None:
    odd = Principal("acme`role", "%")
    assert grant_role(READ, APP) == "GRANT `acme_read_role`@`%` TO `acme_app_user`@`10.%`"
    assert revoke_role(odd, APP) == "REVOKE `acme``role`@`%` FROM `acme_app_user`@`10.%`"
    assert set_default_roles([READ, odd], APP) == (
        "SET DEFAULT ROLE `acme_read_role`@`%`, `acme``role`@`%` TO `acme_app_user`@`10.%`"
    )


def test_a_default_role_statement_names_at_least_one_role() -> None:
    """``SET DEFAULT ROLE NONE`` would drop every default; the planner never
    asks for an empty set."""
    with pytest.raises(ValueError, match="at least one role"):
        set_default_roles([], APP)
