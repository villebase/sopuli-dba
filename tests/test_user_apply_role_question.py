"""`user apply` asks each `role:` entry's question before it plans a target,
as UC-2's verbs do (UC-4 §7.3 to §7.5). Tier 0.

On MySQL and MariaDB a role every account holds is refused, exit 9, and a
refused read names the run-as account's grants (#1816).
On SQL Server a run-as login without VIEW ANY DEFINITION sees no
user-defined server role, so every login would read as holding none and a
`role:` entry would admit nobody: the plan refuses the target instead, exit
5, and its hint says what the run-as login needs, by the driver's cause
(invariant 4). Asked of :func:`sopuli.cli._refuse_role_rules_for_user_apply`
directly, with a session that answers as the driver does: a `role:` entry
`user apply` acts on loads on SQL Server only with #1795, so these tests give
a loaded entry its `roles` themselves, and #1795's tests run the verb.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from sopuli import cli
from sopuli.config.loading import build_config
from sopuli.driver.mariadb.admin import RUN_AS_GRANT_HINT as MARIADB_RUN_AS_GRANT_HINT
from sopuli.driver.mariadb.roles import PublicRoleError
from sopuli.driver.mssql.admin import DENIED_SECURITY, PARTIAL_READ, ROLE_LOOKUP_REMEDY
from sopuli.driver.mysql.admin import RUN_AS_GRANT_HINT as MYSQL_RUN_AS_GRANT_HINT
from sopuli.driver.mysql.roles import MandatoryRoleError
from sopuli.driver.protocol import DriverError, UnsupportedCapabilityError
from sopuli.exit_codes import ExitCode

MSSQL = {
    "name": "mssql-dev",
    "type": "mssql",
    "environment": "dev",
    "dsn": "mssql-dev.example.com:1433",
    "admin": {"username": "sopuli_admin", "auth": "prompt"},
}

MYSQL = {
    "name": "mysql-dev",
    "type": "mysql",
    "environment": "dev",
    "dsn": "mysql-dev.example.com:3306",
    "admin": {"username": "sopuli_admin", "auth": "prompt"},
}

MARIADB = {
    "name": "mariadb-dev",
    "type": "mariadb",
    "environment": "dev",
    "dsn": "mariadb-dev.example.com:3306",
    "admin": {"username": "sopuli_admin", "auth": "prompt"},
}

ORACLE = {
    "name": "appdb-dev",
    "type": "oracle",
    "environment": "dev",
    "dsn": "appdb-dev.example.com:1521/DEV",
    "admin": {"username": "C##SOPULI_SVC", "auth": "prompt"},
}


def _config(target: dict[str, Any], role: str = "dev_hand_role", *, acts: bool = True) -> Any:
    """A config with one `role:` entry, given `roles` where ``acts``, which
    makes it an entry `user apply` acts on."""
    config = build_config(
        {"version": 1, "targets": [target], "personal_accounts": [{"role": role}]}
    )
    if not acts:
        return config
    (rule,) = config.personal_accounts
    return replace(config, personal_accounts=(replace(rule, roles=("db_datareader",)),))


class RoleSession:
    """Answers `resolve_role` with ``error``, or the role as named."""

    def __init__(self, error: Exception | None = None) -> None:
        self.error = error
        self.asked: list[str] = []

    def resolve_role(self, role: str) -> str:
        self.asked.append(role)
        if self.error is not None:
            raise self.error
        return role


def _refused(remedy: str | None) -> UnsupportedCapabilityError:
    config = _config(MSSQL)
    session = RoleSession(
        UnsupportedCapabilityError(
            "role_lookup",
            target="mssql-dev",
            hint="the tool login cannot see every server role",
            remedy=remedy,
        )
    )
    with pytest.raises(UnsupportedCapabilityError) as caught:
        cli._refuse_role_rules_for_user_apply(session, config, config.expanded_targets[0])
    assert session.asked == ["dev_hand_role"]
    assert caught.value.exit_code == ExitCode.UNSUPPORTED_CAPABILITY
    return caught.value


def test_a_run_as_login_without_the_grant_is_told_to_get_it() -> None:
    hint = _refused(ROLE_LOOKUP_REMEDY).hint or ""

    assert "GRANT VIEW ANY DEFINITION to the run-as login" in hint
    assert "02-mssql-privileges.md §9" in hint
    assert "tool login" not in hint


@pytest.mark.parametrize("cause", [DENIED_SECURITY, PARTIAL_READ])
def test_a_run_as_login_a_deny_blinds_is_told_the_drivers_cause(cause: str) -> None:
    """The grant may be held: a DENY, or a read to run again, is the fix."""
    hint = _refused(cause).hint or ""

    assert "GRANT VIEW ANY DEFINITION" not in hint
    assert "revoke" in hint
    assert "DENY" in hint
    assert "the run-as login" in hint
    assert "tool login" not in hint
    assert "this login" not in hint
    assert "role: names a server role" in hint
    assert "02-mssql-privileges.md §9" in hint


def test_a_role_every_login_holds_is_refused() -> None:
    """`public` admits every login, which is not a whitelist (invariant 5).
    The driver's refusal passes through unchanged."""
    config = _config(MSSQL, role="public")
    refusal = DriverError("a role: rule names public", code="public")
    session = RoleSession(refusal)

    with pytest.raises(DriverError) as caught:
        cli._refuse_role_rules_for_user_apply(session, config, config.expanded_targets[0])

    assert caught.value is refusal


def test_a_role_the_run_as_login_can_read_plans_on() -> None:
    config = _config(MSSQL)
    session = RoleSession()

    cli._refuse_role_rules_for_user_apply(session, config, config.expanded_targets[0])

    assert session.asked == ["dev_hand_role"]


def test_an_entry_user_apply_does_not_act_on_is_not_asked() -> None:
    """A UC-2 entry with no `roles` admits nothing `user apply` plans, so it
    asks the run-as login nothing."""
    config = _config(MSSQL, acts=False)
    session = RoleSession(AssertionError("asked"))

    cli._refuse_role_rules_for_user_apply(session, config, config.expanded_targets[0])

    assert session.asked == []


def test_another_product_is_not_asked() -> None:
    """Oracle has no role every account holds."""
    config = _config(ORACLE)
    session = RoleSession(AssertionError("asked"))

    cli._refuse_role_rules_for_user_apply(session, config, config.expanded_targets[0])

    assert session.asked == []


def test_the_question_is_asked_wherever_uc2_asks_it() -> None:
    """MySQL and MariaDB as SQL Server (#1816)."""
    assert cli.USER_APPLY_ROLE_QUESTION_TYPES == cli.EVERY_ACCOUNT_ROLE_TYPES
    assert frozenset({"mysql", "mariadb", "mssql"}) == cli.USER_APPLY_ROLE_QUESTION_TYPES


@pytest.mark.parametrize(
    ("target", "refusal"),
    [
        (
            MYSQL,
            MandatoryRoleError("acme_all_role", through="acme_all_role", target="mysql-dev"),
        ),
        (
            MARIADB,
            PublicRoleError("acme_all_role", through="acme_all_role", target="mariadb-dev"),
        ),
    ],
    ids=["mysql", "mariadb"],
)
def test_a_role_every_account_holds_is_refused_on_mysql_and_mariadb(
    target: dict[str, Any], refusal: DriverError
) -> None:
    """A mandatory role on MySQL, or one PUBLIC reaches on MariaDB, admits
    every account, which is not a whitelist (invariant 5): exit 9, the
    driver's refusal unchanged, as UC-2's verbs give it (#1816)."""
    role = _ROLE[target["type"]]
    config = _config(target, role=role)
    session = RoleSession(refusal)

    with pytest.raises(DriverError) as caught:
        cli._refuse_role_rules_for_user_apply(session, config, config.expanded_targets[0])

    assert caught.value is refusal
    assert caught.value.exit_code == ExitCode.CONFIG_INVALID
    assert session.asked == [role]


@pytest.mark.parametrize("target", [MYSQL, MARIADB], ids=["mysql", "mariadb"])
def test_a_role_on_mysql_and_mariadb_plans_on(target: dict[str, Any]) -> None:
    role = _ROLE[target["type"]]
    config = _config(target, role=role)
    session = RoleSession()

    cli._refuse_role_rules_for_user_apply(session, config, config.expanded_targets[0])

    assert session.asked == [role]


@pytest.mark.parametrize(
    ("target", "hint"),
    [(MYSQL, MYSQL_RUN_AS_GRANT_HINT), (MARIADB, MARIADB_RUN_AS_GRANT_HINT)],
    ids=["mysql", "mariadb"],
)
@pytest.mark.parametrize("code", ["1142", "1143"])
def test_a_refused_read_names_the_run_as_accounts_grants(
    target: dict[str, Any], hint: str, code: str
) -> None:
    """The read is the run-as account's, so the hint names its grants, not
    the tool account's that the driver's own hint names."""
    config = _config(target, role=_ROLE[target["type"]])
    refused = DriverError("SELECT command denied", code=code)
    refused.hint = "the tool account lacks a grant of section 2.1"
    session = RoleSession(refused)

    with pytest.raises(DriverError) as caught:
        cli._refuse_role_rules_for_user_apply(session, config, config.expanded_targets[0])

    assert caught.value is refused
    assert caught.value.hint == hint
    assert "run-as account" in hint


@pytest.mark.parametrize("target", [MYSQL, MARIADB], ids=["mysql", "mariadb"])
def test_another_error_keeps_the_drivers_hint(target: dict[str, Any]) -> None:
    config = _config(target, role=_ROLE[target["type"]])
    lost = DriverError("2013 (HY000): Lost connection", code="2013")
    lost.hint = "the driver's own"
    session = RoleSession(lost)

    with pytest.raises(DriverError):
        cli._refuse_role_rules_for_user_apply(session, config, config.expanded_targets[0])

    assert lost.hint == "the driver's own"


#: A `role:` entry's role on each product: a MySQL role names its host.
_ROLE = {"mysql": "acme_all_role@%", "mariadb": "acme_all_role"}
