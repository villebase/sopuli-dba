"""`user apply` asks each `role:` rule's question before it plans a personal
account, as UC-2's verbs do (UC-4 §7.5). Tier 0.

On SQL Server a run-as login without VIEW ANY DEFINITION sees no
user-defined server role, so every login would read as holding none and a
`role:` entry would admit nobody: the plan refuses the target instead, exit
5, and names the grant the run-as login needs (invariant 4). Asked of
:func:`sopuli.cli._refuse_role_rules_for_user_apply` directly, with a session
that answers as the driver does: a personal entry `user apply` acts on loads
on SQL Server only with #1795, whose tests run the verb.
"""

from __future__ import annotations

from typing import Any

import pytest

from sopuli import cli
from sopuli.config.loading import build_config
from sopuli.driver.mssql.session import PublicServerRoleError
from sopuli.driver.protocol import UnsupportedCapabilityError
from sopuli.exit_codes import ExitCode

MSSQL = {
    "name": "mssql-dev",
    "type": "mssql",
    "environment": "dev",
    "dsn": "mssql-dev.example.com:1433",
    "admin": {"username": "sopuli_admin", "auth": "prompt"},
}

ORACLE = {
    "name": "appdb-dev",
    "type": "oracle",
    "environment": "dev",
    "dsn": "appdb-dev.example.com:1521/DEV",
    "admin": {"username": "C##SOPULI_SVC", "auth": "prompt"},
}


def _config(target: dict[str, Any], role: str = "dev_hand_role") -> Any:
    return build_config({"version": 1, "targets": [target], "personal_accounts": [{"role": role}]})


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


def test_a_run_as_login_that_cannot_read_the_server_roles_is_refused() -> None:
    config = _config(MSSQL)
    session = RoleSession(
        UnsupportedCapabilityError(
            "role_lookup", target="mssql-dev", hint="the tool login cannot see every server role"
        )
    )

    with pytest.raises(UnsupportedCapabilityError) as caught:
        cli._refuse_role_rules_for_user_apply(session, config, config.expanded_targets[0])

    assert session.asked == ["dev_hand_role"]
    assert caught.value.exit_code == ExitCode.UNSUPPORTED_CAPABILITY
    assert "GRANT VIEW ANY DEFINITION to the run-as login" in (caught.value.hint or "")
    assert "tool login" not in (caught.value.hint or "")


def test_a_role_every_login_holds_is_refused() -> None:
    """`public` admits every login, which is not a whitelist (invariant 5)."""
    config = _config(MSSQL, role="public")
    session = RoleSession(PublicServerRoleError(target="mssql-dev"))

    with pytest.raises(PublicServerRoleError):
        cli._refuse_role_rules_for_user_apply(session, config, config.expanded_targets[0])


def test_a_role_the_run_as_login_can_read_plans_on() -> None:
    config = _config(MSSQL)
    session = RoleSession()

    cli._refuse_role_rules_for_user_apply(session, config, config.expanded_targets[0])

    assert session.asked == ["dev_hand_role"]


def test_another_product_is_not_asked() -> None:
    """Oracle has no role every account holds; MySQL and MariaDB are not
    asked by `user apply` yet (#1816)."""
    config = _config(ORACLE)
    session = RoleSession(AssertionError("asked"))

    cli._refuse_role_rules_for_user_apply(session, config, config.expanded_targets[0])

    assert session.asked == []


def test_the_question_is_asked_on_sql_server_only() -> None:
    assert frozenset({"mssql"}) == cli.USER_APPLY_ROLE_QUESTION_TYPES
    assert cli.USER_APPLY_ROLE_QUESTION_TYPES <= cli.EVERY_ACCOUNT_ROLE_TYPES
