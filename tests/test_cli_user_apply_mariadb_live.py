"""`sopuli user apply` against the tier-1 MariaDB and Vault (UC-4 §7.4). Tier 1.

The tier-0 tests in `test_cli_user_apply.py` pin the gates on fake sessions,
and `tests/driver/test_mariadb_provision_live.py` the driver's statements.
This one runs the whole verb (#1788): `creds generate --promote` seeds
`current`, `user apply` creates the account with the entry's plugin and that
password, grants the role and makes it the default role, `creds check` logs
in with the vault's password, and a second `user apply` changes nothing
(invariant 9). An existing account on another plugin keeps it, and the run
reports it. Without a stack, it skips.
"""

from __future__ import annotations

import contextlib
import json
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner, Result

from conftest import WriteConfig
from sopuli.cli import cli
from sopuli.config.targets import ADMIN_PASSWORD_ENV
from sopuli.exit_codes import ExitCode

pytest.importorskip("pymysql")

TOOL_PASSWORD = "Tool-Kestrel-4417"
RUN_AS_PASSWORD = "Run4s-Plover-2208"
RUN_AS_ENV = "ACME_UA_DBA_PW"

CONFIG = """version: 1
defaults:
  policy: standard
  vault: vault-dev
  run_as: {{ username: {run_as}, auth: {{ method: env, password_env: {run_as_env} }} }}
vaults:
  vault-dev:
    type: hashicorp
    addr: {addr}
    mount: {mount}
    kv_version: 2
    auth: {{ method: token }}
targets:
  - name: mariadb-dev
    type: mariadb
    environment: dev
    dsn: "{dsn}"
    admin: {{ username: {tool}, auth: {{ method: env }} }}
    mariadb: {{ ssl_mode: REQUIRED }}
policies:
  standard:
    password:
      length: 24
      charset: alnum_safe
      first_char: alpha
      require: {{ upper: 1, lower: 1, digit: 1, special: 1 }}
applications:
  - name: acme
    accounts: ['{account}@%']
    secret_template: "vault-dev:acme/{{env}}/{{application}}#DB_CREDENTIALS/{{user}}"
    roles: ['{role}']
    mariadb: {{ plugin: {plugin} }}
"""


@dataclass
class Estate:
    """The names one test uses, all fresh, and root's session to the server."""

    live: Any
    tool: str
    run_as: str
    account: str
    role: str

    def sql(self, *statements: str) -> None:
        with self.live.connect() as admin, admin.cursor() as cursor:
            for statement in statements:
                cursor.execute(statement)

    def rows(self, query: str, *args: Any) -> list[tuple[Any, ...]]:
        with self.live.connect() as admin, admin.cursor() as cursor:
            cursor.execute(query, args)
            return [tuple(row) for row in cursor.fetchall()]


@pytest.fixture
def estate(live_mariadb: Any, monkeypatch: pytest.MonkeyPatch) -> Iterator[Estate]:
    """The tool account with §2.1's grants, and the run-as account with them,
    `SELECT (default_role)`, `UPDATE` on `mysql`, and the role `WITH ADMIN
    OPTION` (UC-4 §7.4). The account to create is absent. Each is dropped
    afterwards."""
    tag = uuid.uuid4().hex[:6]
    here = Estate(
        live=live_mariadb,
        tool=f"ua_tool_{tag}",
        run_as=f"ua_dba_{tag}",
        account=f"acme_ua_{tag}",
        role=f"acme_ua_role_{tag}",
    )
    tool, run_as = f"`{here.tool}`@`%`", f"`{here.run_as}`@`%`"
    here.sql(
        f"create user {tool} identified by '{TOOL_PASSWORD}'",
        f"create user {run_as} identified by '{RUN_AS_PASSWORD}'",
    )
    live_mariadb.grant_section_2(here.tool)
    live_mariadb.grant_section_2(here.run_as)
    here.sql(
        f"grant select (default_role) on mysql.user to {run_as}",
        f"grant update on mysql.* to {run_as}",
        f"create role `{here.role}`",
        f"grant `{here.role}` to {run_as} with admin option",
    )
    monkeypatch.setenv(ADMIN_PASSWORD_ENV, TOOL_PASSWORD)
    monkeypatch.setenv(RUN_AS_ENV, RUN_AS_PASSWORD)
    try:
        yield here
    finally:
        for statement in (
            f"drop user if exists `{here.account}`@`%`, {tool}, {run_as}",
            f"drop role if exists `{here.role}`",
        ):
            with contextlib.suppress(Exception):
                here.sql(statement)


def configure(
    write_config: WriteConfig,
    estate: Estate,
    vault_stack: Any,
    mount: str,
    monkeypatch: pytest.MonkeyPatch,
    *,
    plugin: str = "mysql_native_password",
) -> Path:
    monkeypatch.setenv("VAULT_TOKEN", vault_stack.token)
    return write_config(
        CONFIG.format(
            run_as=estate.run_as,
            run_as_env=RUN_AS_ENV,
            addr=vault_stack.addr,
            mount=mount,
            dsn=estate.live.dsn,
            tool=estate.tool,
            account=estate.account,
            role=estate.role,
            plugin=plugin,
        )
    )


def sopuli(path: Path, *args: str) -> Result:
    return CliRunner().invoke(cli, ["--config", str(path), "--output", "json", *args])


def loaded(result: Result) -> dict[str, Any]:
    found: dict[str, Any] = json.loads(result.stdout)
    return found


def test_user_apply_creates_and_converges_on_mariadb_live(
    write_config: WriteConfig,
    vault_stack: Any,
    private_mount: str,
    estate: Estate,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = configure(write_config, estate, vault_stack, private_mount, monkeypatch)

    seeded = sopuli(path, "creds", "generate", "--promote")
    assert seeded.exit_code == ExitCode.SUCCESS, seeded.output

    first = sopuli(path, "user", "apply")
    assert first.exit_code == ExitCode.SUCCESS, first.output
    (row,) = loaded(first)["results"]
    assert (row["state"], row["changed"]) == ("CREATED", True)
    assert [(a["kind"], a["applied"]) for a in row["actions"]] == [
        ("create", True),
        ("grant", True),
        ("default_role", True),
    ]
    assert estate.rows(
        "select plugin, default_role from mysql.user where User = %s", estate.account
    ) == [("mysql_native_password", estate.role)]

    checked = sopuli(path, "creds", "check")
    assert checked.exit_code == ExitCode.SUCCESS, checked.output
    assert [one["state"] for one in loaded(checked)["results"]] == ["IN_SYNC"]

    second = sopuli(path, "user", "apply")
    assert second.exit_code == ExitCode.SUCCESS, second.output
    again = loaded(second)
    assert [(one["state"], one["changed"]) for one in again["results"]] == [("IN_SYNC", False)]


def test_another_plugin_is_reported_and_kept_on_mariadb_live(
    write_config: WriteConfig,
    vault_stack: Any,
    private_mount: str,
    estate: Estate,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """#1785 R-C: an account on `mysql_native_password` where the entry names
    `ed25519` gets its role, keeps its plugin, and the result names the
    plugin. A second run reports it again and changes nothing. No create
    runs, so the plugin need not be loaded."""
    estate.sql(f"create user `{estate.account}`@`%` identified by 'Acme-pw-1'")
    path = configure(
        write_config, estate, vault_stack, private_mount, monkeypatch, plugin="ed25519"
    )

    first = sopuli(path, "user", "apply")
    second = sopuli(path, "user", "apply")

    assert first.exit_code == ExitCode.SUCCESS, first.output
    (row,) = loaded(first)["results"]
    finding = {"code": "PLUGIN_NOT_CHANGED", "subject": "mysql_native_password"}
    assert row["provision_findings"] == [finding]
    assert estate.rows(
        "select plugin, default_role from mysql.user where User = %s", estate.account
    ) == [("mysql_native_password", estate.role)]
    assert second.exit_code == ExitCode.SUCCESS, second.output
    (again,) = loaded(second)["results"]
    assert (again["changed"], again["provision_findings"]) == (False, row["provision_findings"])
