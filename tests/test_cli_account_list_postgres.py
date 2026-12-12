"""`sopuli account list` on a PostgreSQL target, on a fake session (#1855). Tier 0.

What the command does on PostgreSQL: a role name is case-sensitive, so an
enumerated name and a `role:` predicate's member are one row only where the
verbs take them as one role, as the server spells it or as an unquoted name
folds (#1850).
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

import pytest
from click.testing import CliRunner, Result

from conftest import WriteConfig
from sopuli.cli import cli
from sopuli.driver.protocol import UserState
from sopuli.exit_codes import ExitCode

CONFIG = """version: 1
targets:
  - name: pg-dev
    type: postgresql
    environment: dev
    dsn: pg-dev.example.com:5432
    admin: {{ username: sopuli_svc, auth: {{ method: env }} }}
personal_accounts:
{rules}
"""


class FakeSession:
    """A server whose `role:` resolves to ``members``, every account open."""

    def __init__(self, members: Mapping[str, tuple[str, ...]]) -> None:
        self.members = members

    def resolve_role(self, role: str) -> str | None:
        return role if role in self.members else None

    def accounts_matching(self, *, role: str | None = None, **_: Any) -> tuple[str, ...]:
        assert role is not None
        return self.members[role]

    def describe_user(self, account: str) -> UserState:
        return UserState(name=account, status="OPEN", locked=False)

    def close(self) -> None:
        return None


@pytest.fixture
def members(monkeypatch: pytest.MonkeyPatch) -> dict[str, tuple[str, ...]]:
    found: dict[str, tuple[str, ...]] = {}
    monkeypatch.setattr("sopuli.cli._open_session", lambda target, run, config: FakeSession(found))
    return found


def listed(write_config: WriteConfig, rules: str) -> Result:
    config = write_config(CONFIG.format(rules=rules))
    return CliRunner().invoke(cli, ["--config", str(config), "--output", "json", "account", "list"])


def accounts(result: Result) -> list[str]:
    return [row["account"] for row in json.loads(result.output)["results"]]


def test_a_quoted_member_is_another_role_than_the_enumerated_name(
    write_config: WriteConfig, members: dict[str, tuple[str, ...]]
) -> None:
    """`acme_dev_alice` and a quoted `"ACME_DEV_ALICE"` are two roles, which
    `upper()` would fold into one row."""
    members["acme_dev_team"] = ("ACME_DEV_ALICE",)
    rules = "  - accounts: [acme_dev_alice]\n  - role: acme_dev_team"
    result = listed(write_config, rules)

    assert result.exit_code == ExitCode.SUCCESS, result.output
    assert accounts(result) == ["acme_dev_alice", "ACME_DEV_ALICE"]


@pytest.mark.parametrize("enumerated", ["acme_dev_alice", "ACME_DEV_ALICE"])
def test_a_name_that_folds_to_the_member_is_one_row(
    write_config: WriteConfig, members: dict[str, tuple[str, ...]], enumerated: str
) -> None:
    """An unquoted name folds to lower case, so it names the member's role."""
    members["acme_dev_team"] = ("acme_dev_alice",)
    rules = f"  - accounts: [{enumerated}]\n  - role: acme_dev_team"
    result = listed(write_config, rules)

    assert result.exit_code == ExitCode.SUCCESS, result.output
    assert accounts(result) == [enumerated]
