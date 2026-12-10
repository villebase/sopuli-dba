"""`user apply` asks each `role:` entry's question before it plans a target,
as UC-2's verbs do (UC-4 §7.5). Tier 0.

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
from sopuli.driver.mssql.admin import DENIED_SECURITY, PARTIAL_READ, ROLE_LOOKUP_REMEDY
from sopuli.driver.protocol import DriverError, UnsupportedCapabilityError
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
    """Oracle has no role every account holds; MySQL and MariaDB are not
    asked by `user apply` yet (#1816)."""
    config = _config(ORACLE)
    session = RoleSession(AssertionError("asked"))

    cli._refuse_role_rules_for_user_apply(session, config, config.expanded_targets[0])

    assert session.asked == []


def test_the_question_is_asked_on_sql_server_only() -> None:
    assert frozenset({"mssql"}) == cli.USER_APPLY_ROLE_QUESTION_TYPES
    assert cli.USER_APPLY_ROLE_QUESTION_TYPES <= cli.EVERY_ACCOUNT_ROLE_TYPES
