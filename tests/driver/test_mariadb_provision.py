"""What `user apply` reads and checks on MariaDB (#1787). Tier 0, on a
scripted cursor.
"""

from __future__ import annotations

import re
from typing import Any

import pymysql
import pytest

from sopuli.driver.mariadb import admin
from sopuli.driver.mariadb.errors import RULES, from_error
from sopuli.driver.mariadb.password import create_user
from sopuli.driver.mariadb.provisioning import (
    ADMIN_OPTION,
    DEFAULT_ROLE,
    PLUGIN,
    PLUGIN_ACTIVE,
    SAME_NAME,
    SAME_USER,
    RunAsRights,
    default_role,
    grant_role,
    missing,
    observe,
    revoke_role,
    run_as_rights,
    set_default_role,
)
from sopuli.driver.mariadb.roles import PublicRoleError
from sopuli.driver.mysql import grants as grants_module
from sopuli.driver.mysql_family.accounts import CURRENT_USER, Principal
from sopuli.exit_codes import ExitCode
from sopuli.provision import RoleGrantState
from sopuli.secrets import Secret

RUN_AS = ("acme_dba", "%")
ALL_RIGHTS = RunAsRights(create_user=True, mysql_update=True)
NO_RIGHTS = RunAsRights(create_user=False, mysql_update=False)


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


def _role(name: str) -> dict[Any, list[tuple[Any, ...]]]:
    """One role that exists, the answer to :data:`SAME_NAME` for the name as
    the config declares it, upper-cased."""
    return {(SAME_NAME, (name.upper(),)): [(name, "", "Y")]}


def _admin(role: str) -> dict[Any, list[tuple[Any, ...]]]:
    """The run-as account holds the role WITH ADMIN OPTION."""
    return {(ADMIN_OPTION, (role, *RUN_AS)): [(1,)]}


def _account(
    user: str, host: str, *, held: tuple[str, ...] = (), default: str = ""
) -> dict[Any, list[tuple[Any, ...]]]:
    return {
        (SAME_USER, (user,)): [(user, host)],
        (admin.ROLE_EDGES, (user, host)): [(role, "") for role in held],
        (DEFAULT_ROLE, (user, host)): [(default,)],
    }


def _missing(answers: dict[Any, list[tuple[Any, ...]]], **kw: Any) -> tuple[str, ...]:
    args: dict[str, Any] = {
        "roles": (),
        "revokes": (),
        "tablespaces": (),
        "rights": ALL_RIGHTS,
        "target": "mariadb-dev",
    }
    args.update(kw)
    return missing(_Cursor({CURRENT_USER: [("acme_dba@%",)], **answers}), **args)


# ---------------------------------------------------------------- observe ---


def test_a_missing_account_is_observed_absent_with_no_default_granted() -> None:
    observed = observe(_Cursor({}), "acme_app_user@%")

    assert observed.exists is False
    assert observed.grants_default is False
    assert observed.spelling_exact is False
    assert observed.maintained_roles == frozenset({"PUBLIC"})


def test_an_existing_accounts_plugin_is_read() -> None:
    """The plan compares it with `mariadb.plugin` (UC-4 §7.4)."""
    answers = _account("acme_app_user", "%")
    answers[(PLUGIN, ("acme_app_user", "%"))] = [("mysql_native_password",)]

    assert observe(_Cursor(answers), "acme_app_user@%").plugin == "mysql_native_password"


def test_a_held_role_is_in_effect_only_when_it_is_the_default() -> None:
    """One default role (UA3): the one the column names is in effect, the
    others are held and not."""
    cursor = _Cursor(
        _account(
            "acme_app_user", "%", held=("acme_app_role", "acme_read_role"), default="acme_app_role"
        )
    )

    observed = observe(cursor, "acme_app_user@%")

    assert observed.roles == (
        RoleGrantState("acme_app_role", True),
        RoleGrantState("acme_read_role", False),
    )


def test_the_account_is_found_by_its_host_without_case() -> None:
    """The server stores the host in lower case (UA2)."""
    cursor = _Cursor(_account("acme_app_user", "app.example.com"))

    assert observe(cursor, "acme_app_user@App.Example.COM").exists is True


def test_a_user_part_that_differs_in_case_is_another_account() -> None:
    cursor = _Cursor(_account("ACME_APP_USER", "%"))

    assert observe(cursor, "acme_app_user@%").exists is False


def test_direct_privileges_come_from_the_view_columns() -> None:
    flags = ["N"] * len(admin.VIEW_PRIV_COLUMNS)
    flags[admin.VIEW_PRIV_COLUMNS.index("Create_user_priv")] = "Y"
    cursor = _Cursor({**_account("acme_app_user", "%"), admin.GLOBAL_ROW: [tuple(flags)]})

    observed = observe(cursor, "acme_app_user@%")

    assert observed.direct_privileges == ("CREATE USER",)
    assert all("global_priv" not in query for query, _ in cursor.sent)


# ---------------------------------------------------------------- missing ---


def test_a_create_with_every_right_lacks_nothing() -> None:
    answers = {
        **_role("acme_app_role"),
        **_admin("acme_app_role"),
        (PLUGIN_ACTIVE, ("mysql_native_password",)): [(1,)],
    }

    lacking = _missing(
        answers,
        roles={"ACME_APP_ROLE"},
        declared_roles={"ACME_APP_ROLE"},
        sets_default=True,
        plugin="mysql_native_password",
        create="acme_app_user@%",
    )

    assert lacking == ()


def test_more_than_one_declared_role_is_refused() -> None:
    lacking = _missing({}, declared_roles={"ACME_APP_ROLE", "ACME_READ_ROLE"})

    assert lacking[0].startswith("roles ACME_APP_ROLE, ACME_READ_ROLE: a MariaDB account")


def test_a_create_without_create_user_is_refused() -> None:
    answers = {(PLUGIN_ACTIVE, ("ed25519",)): [(1,)]}

    lacking = _missing(answers, rights=NO_RIGHTS, plugin="ed25519", create="acme_app_user@%")

    assert lacking == ("the run-as account: no CREATE USER (UC-4 §7.4)",)


def test_a_default_role_step_without_update_on_mysql_is_refused() -> None:
    answers = {**_role("acme_app_role"), **_admin("acme_app_role")}
    rights = RunAsRights(create_user=True, mysql_update=False)

    lacking = _missing(answers, roles={"ACME_APP_ROLE"}, rights=rights, sets_default=True)

    assert len(lacking) == 1
    assert "no UPDATE on the mysql schema" in lacking[0]


def test_a_plugin_not_loaded_is_refused_at_plan_time() -> None:
    """``ed25519`` is not loaded on a new server, and the create fails, 1524
    (UA4)."""
    lacking = _missing({}, plugin="ed25519", create="acme_app_user@%")

    assert lacking == (
        "plugin ed25519: not loaded on the server, so an account cannot use it; "
        "INSTALL SONAME 'auth_ed25519' loads it",
    )


def test_a_create_with_no_plugin_is_refused() -> None:
    lacking = _missing({}, create="acme_app_user@%")

    assert lacking == (
        "account acme_app_user@%: no `mariadb.plugin` names its plugin, a key an "
        "`applications:` or `personal_accounts:` entry takes (UC-4 §7.4)",
    )


def test_a_create_beside_a_user_part_that_differs_in_case_is_refused() -> None:
    answers: dict[Any, list[tuple[Any, ...]]] = {
        (PLUGIN_ACTIVE, ("ed25519",)): [(1,)],
        (SAME_NAME, ("acme_app_user",)): [("ACME_APP_USER", "%", "N")],
    }

    (lacking,) = _missing(answers, plugin="ed25519", create="acme_app_user@%")

    assert lacking.startswith("account acme_app_user@%: the server has ACME_APP_USER@%")


def test_a_create_beside_the_user_at_an_undeclared_host_is_refused() -> None:
    answers: dict[Any, list[tuple[Any, ...]]] = {
        (PLUGIN_ACTIVE, ("ed25519",)): [(1,)],
        (SAME_USER, ("acme_app_user",)): [
            ("acme_app_user", "192.0.2.%"),
            ("acme_app_user", "app.example.com"),
        ],
    }

    (lacking,) = _missing(
        answers,
        plugin="ed25519",
        create="acme_app_user@%",
        declared={"acme_app_user@%", "acme_app_user@App.Example.com"},
    )

    assert lacking.startswith("account acme_app_user@%: the server has acme_app_user@192.0.2.%,")


def test_a_role_that_matches_two_spellings_is_refused() -> None:
    answers = {
        (SAME_NAME, ("ACME_APP_ROLE",)): [("acme_app_role", "", "Y"), ("ACME_APP_ROLE", "", "Y")]
    }

    lacking = _missing(answers, roles={"ACME_APP_ROLE"})

    assert lacking == (
        "role ACME_APP_ROLE: matches more than one role: ACME_APP_ROLE, acme_app_role",
    )


def test_a_missing_role_is_named() -> None:
    assert _missing({}, roles={"ACME_APP_ROLE"}) == ("role ACME_APP_ROLE",)


def test_a_role_without_admin_option_is_refused() -> None:
    lacking = _missing(_role("acme_app_role"), roles={"ACME_APP_ROLE"})

    assert lacking == ("role acme_app_role: the run-as account does not hold it WITH ADMIN OPTION",)


def test_a_role_check_9_would_count_is_refused() -> None:
    columns = ("Select_priv", "Update_priv")
    answers = {
        **_role("acme_app_role"),
        **_admin("acme_app_role"),
        admin.DB_COLUMNS: [(c,) for c in columns],
        (admin.SCHEMA.format(columns=", ".join(columns)), ("acme_app_role", "")): [
            ("mysql", "N", "Y")
        ],
    }

    (lacking,) = _missing(answers, roles={"ACME_APP_ROLE"})

    assert lacking.startswith("role acme_app_role: holds ")
    assert lacking.endswith("which guardrail check 9 refuses")


def test_a_role_public_reaches_is_refused_exit_9() -> None:
    answers = {
        **_role("acme_app_role"),
        (admin.ROLE_EDGES, ("PUBLIC", "")): [("acme_app_role", "")],
    }

    with pytest.raises(PublicRoleError) as raised:
        _missing(answers, roles={"ACME_APP_ROLE"})

    assert raised.value.exit_code is ExitCode.CONFIG_INVALID


def test_two_held_roles_differing_only_in_case_are_refused() -> None:
    answers = _account("acme_app_user", "%", held=("acme_app_role", "ACME_APP_ROLE"))

    lacking = _missing(answers, account="acme_app_user@%")

    assert lacking == (
        "account acme_app_user@%: holds ACME_APP_ROLE, acme_app_role, "
        "whose names differ only in case",
    )


def test_an_undeclared_default_role_under_add_only_is_refused() -> None:
    answers = {
        **_account("acme_app_user", "%", held=("acme_read_role",), default="acme_read_role"),
        **_role("acme_app_role"),
        **_admin("acme_app_role"),
    }

    lacking = _missing(
        answers,
        roles={"ACME_APP_ROLE"},
        declared_roles={"ACME_APP_ROLE"},
        sets_default=True,
        account="acme_app_user@%",
    )

    assert len(lacking) == 1
    assert "its default role acme_read_role is not declared" in lacking[0]


def test_revoking_the_default_role_needs_update_on_mysql() -> None:
    """The revoke sends SET DEFAULT ROLE NONE too, which needs the right."""
    answers = {
        **_account("acme_app_user", "%", held=("acme_read_role",), default="acme_read_role"),
        **_admin("acme_read_role"),
    }
    rights = RunAsRights(create_user=True, mysql_update=False)

    lacking = _missing(
        answers, revokes={"acme_read_role"}, rights=rights, account="acme_app_user@%"
    )

    assert len(lacking) == 1
    assert "no UPDATE on the mysql schema" in lacking[0]


def test_a_revoke_without_admin_option_is_refused() -> None:
    lacking = _missing({}, revokes={"acme_read_role"})

    assert lacking == (
        "role acme_read_role: the run-as account does not hold it WITH ADMIN OPTION",
    )


def test_a_tablespace_is_refused() -> None:
    assert _missing({}, tablespaces={"ACME_DATA"}) == (
        "tablespace ACME_DATA: user apply sets none on MariaDB",
    )


# ------------------------------------------------------- run-as rights ---


def test_run_as_rights_come_from_the_sessions_own_grants() -> None:
    """``SHOW GRANTS`` as 11.8 prints it, its stored value included: only the
    privileges and where they apply are kept."""
    lines = [
        ("GRANT `acme_dba_role` TO `acme_dba`@`%` WITH ADMIN OPTION",),
        ("GRANT CREATE USER ON *.* TO `acme_dba`@`%` IDENTIFIED BY PASSWORD '*0123456789'",),
        ("GRANT UPDATE ON `mysql`.* TO `acme_dba`@`%`",),
    ]

    rights = run_as_rights(_Cursor({grants_module.OWN_GRANTS: lines}))

    assert rights == ALL_RIGHTS


def test_update_on_one_mysql_table_is_not_enough() -> None:
    """``UPDATE ON mysql.global_priv`` alone leaves SET DEFAULT ROLE refused,
    1044 (#1786)."""
    lines = [("GRANT UPDATE ON `mysql`.`global_priv` TO `acme_dba`@`%`",)]

    assert run_as_rights(_Cursor({grants_module.OWN_GRANTS: lines})) == NO_RIGHTS


def test_all_privileges_on_everything_is_every_right() -> None:
    lines = [("GRANT ALL PRIVILEGES ON *.* TO `root`@`%` WITH GRANT OPTION",)]

    assert run_as_rights(_Cursor({grants_module.OWN_GRANTS: lines})) == ALL_RIGHTS


# ------------------------------------------------------------ statements ---

ACCOUNT = Principal("acme_app_user", "%")


def test_the_create_carries_the_value_and_never_the_password() -> None:
    secret = Secret("Acme-app-0001-xyz")

    statement = create_user("acme_app_user", "%", "mysql_native_password", secret)

    assert re.fullmatch(
        r"CREATE USER `acme_app_user`@`%` IDENTIFIED VIA mysql_native_password "
        r"USING '\*[0-9A-F]{40}'",
        statement,
    )
    assert "Acme-app-0001-xyz" not in statement


def test_a_create_with_another_plugin_is_refused() -> None:
    with pytest.raises(ValueError, match="no account is created"):
        create_user("acme_app_user", "%", "unix_socket", Secret("Acme-app-0001-xyz"))


def test_the_role_statements_quote_each_name() -> None:
    assert grant_role("acme`role", ACCOUNT) == "GRANT `acme``role` TO `acme_app_user`@`%`"
    assert (
        revoke_role("acme_app_role", ACCOUNT) == "REVOKE `acme_app_role` FROM `acme_app_user`@`%`"
    )
    assert set_default_role("acme_app_role", ACCOUNT) == (
        "SET DEFAULT ROLE `acme_app_role` FOR `acme_app_user`@`%`"
    )
    assert set_default_role(None, ACCOUNT) == "SET DEFAULT ROLE NONE FOR `acme_app_user`@`%`"


@pytest.mark.parametrize(
    ("code", "category"),
    [(1524, "database"), (1698, "authorization"), (1959, "database"), (1962, "database")],
)
def test_the_user_apply_codes_are_mapped_by_number(code: int, category: str) -> None:
    """1698 carries SQLSTATE 28000, and is still a missing right, not a
    failed login (UA3)."""
    assert RULES[code].category == category


def test_1698_while_connecting_is_a_failed_login() -> None:
    """A unix_socket account reached by another OS user answers 1698 at
    login: that is a failed login, as 1045 is, exit 6."""
    failure = pymysql.err.OperationalError(1698, "Access denied for user 'acme'@'localhost'")
    assert from_error(failure, connecting=True).category == "authentication"
    assert from_error(failure).category == "authorization"


@pytest.mark.parametrize(("stored", "expected"), [(None, ""), ("", ""), ("None", "None")])
def test_the_default_role_is_read_raw(stored: Any, expected: str) -> None:
    """A SQL NULL is no default role; a role named None is that role."""
    account = Principal("acme_app_user", "%")
    cursor = _Cursor({(DEFAULT_ROLE, ("acme_app_user", "%")): [(stored,)]})
    assert default_role(cursor, account) == expected
