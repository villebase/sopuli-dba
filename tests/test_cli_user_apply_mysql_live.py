"""`sopuli user apply` against the tier-1 MySQL and Vault (UC-4 §7.3). Tier 1.

The tier-0 tests in `test_cli_user_apply.py` pin the gates on fake sessions,
and `tests/driver/test_mysql_provision_live.py` the driver's statements. This
one runs the whole verb (#1776): `creds generate --promote` seeds `current`,
`user apply` creates the account with it, grants the role and sets it as a
default role, `creds check` logs in with the vault's password, and a second
`user apply` changes nothing (invariant 9). Without a stack, it skips.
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

TOOL_PASSWORD = "Tool-Kestrel-4417"
RUN_AS_PASSWORD = "Run4s-Plover-2208"
RUN_AS_ENV = "ACME_UA_DBA_PW"

#: The reads 02-mysql-privileges.md §2.1 gives the tool account, which §9
#: gives the run-as account too.
READS = (
    "grant select (User, Host, plugin, account_locked, password_expired, "
    "password_last_changed, password_lifetime, Select_priv, Insert_priv, Update_priv, "
    "Delete_priv, Create_priv, Drop_priv, Reload_priv, Shutdown_priv, Process_priv, "
    "File_priv, Grant_priv, References_priv, Index_priv, Alter_priv, Show_db_priv, "
    "Super_priv, Create_tmp_table_priv, Lock_tables_priv, Execute_priv, Repl_slave_priv, "
    "Repl_client_priv, Create_view_priv, Show_view_priv, Create_routine_priv, "
    "Alter_routine_priv, Create_user_priv, Event_priv, Trigger_priv, "
    "Create_tablespace_priv, Create_role_priv, Drop_role_priv) on mysql.user to {who}",
    *(
        f"grant select on mysql.{table} to {{who}}"
        for table in (
            "global_grants",
            "db",
            "tables_priv",
            "columns_priv",
            "procs_priv",
            "proxies_priv",
            "role_edges",
        )
    ),
)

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
  - name: mysql-dev
    type: mysql
    environment: dev
    dsn: "{dsn}"
    admin: {{ username: {tool}, auth: {{ method: env }} }}
    mysql: {{ ssl_mode: REQUIRED }}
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
    roles: ['{role}@%']
{exact}"""


@dataclass
class Estate:
    """The names one test uses, all fresh, and root's session to the server."""

    live: Any
    tool: str
    run_as: str
    account: str
    role: str
    other: str

    def sql(self, *statements: str) -> None:
        with self.live.connect() as admin, admin.cursor() as cursor:
            for statement in statements:
                cursor.execute(statement)

    def rows(self, query: str, *args: Any) -> list[tuple[Any, ...]]:
        with self.live.connect() as admin, admin.cursor() as cursor:
            cursor.execute(query, args)
            return [tuple(row) for row in cursor.fetchall()]


@pytest.fixture
def estate(live_mysql: Any, monkeypatch: pytest.MonkeyPatch) -> Iterator[Estate]:
    """The tool account with §2.1's grants, the run-as account with §9's, and
    two roles it holds `WITH ADMIN OPTION`. The account to create is absent.
    Each is dropped afterwards."""
    tag = uuid.uuid4().hex[:6]
    here = Estate(
        live=live_mysql,
        tool=f"ua_tool_{tag}",
        run_as=f"ua_dba_{tag}",
        account=f"acme_ua_{tag}",
        role=f"acme_ua_role_{tag}",
        other=f"acme_ua_other_{tag}",
    )
    tool, run_as = f"`{here.tool}`@`%`", f"`{here.run_as}`@`%`"
    here.sql(
        f"create user {tool} identified by '{TOOL_PASSWORD}'",
        f"create user {run_as} identified by '{RUN_AS_PASSWORD}'",
        f"grant create user on *.* to {tool}, {run_as}",
        *(statement.format(who=f"{tool}, {run_as}") for statement in READS),
        f"grant select on mysql.default_roles to {run_as}",
        f"create role `{here.role}`@`%`, `{here.other}`@`%`",
        f"grant `{here.role}`@`%`, `{here.other}`@`%` to {run_as} with admin option",
    )
    monkeypatch.setenv(ADMIN_PASSWORD_ENV, TOOL_PASSWORD)
    monkeypatch.setenv(RUN_AS_ENV, RUN_AS_PASSWORD)
    try:
        yield here
    finally:
        for statement in (
            f"drop user if exists `{here.account}`@`%`, {tool}, {run_as}",
            f"drop role if exists `{here.role}`@`%`, `{here.other}`@`%`",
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
    exact: bool = False,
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
            exact="    roles_exact: true\n" if exact else "",
        )
    )


def sopuli(path: Path, *args: str) -> Result:
    return CliRunner().invoke(cli, ["--config", str(path), "--output", "json", *args])


def loaded(result: Result) -> dict[str, Any]:
    found: dict[str, Any] = json.loads(result.stdout)
    return found


def test_user_apply_creates_and_converges_on_mysql_live(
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

    checked = sopuli(path, "creds", "check")
    assert checked.exit_code == ExitCode.SUCCESS, checked.output
    assert [one["state"] for one in loaded(checked)["results"]] == ["IN_SYNC"]

    second = sopuli(path, "user", "apply")
    assert second.exit_code == ExitCode.SUCCESS, second.output
    again = loaded(second)
    assert [(one["state"], one["changed"]) for one in again["results"]] == [("IN_SYNC", False)]

    assert estate.rows(
        "select DEFAULT_ROLE_USER from mysql.default_roles where USER = %s", estate.account
    ) == [(estate.role,)]


def test_roles_exact_keeps_a_mandatory_role_on_mysql_live(
    write_config: WriteConfig,
    vault_stack: Any,
    private_mount: str,
    estate: Estate,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """UC-4 §7.3: a mandatory role is never revoked by `roles_exact`, even
    where it was also granted to the account by hand, and the config does
    not list it."""
    estate.sql(
        f"create user `{estate.account}`@`%` identified by 'Acme-pw-1'",
        f"grant `{estate.other}`@`%` to `{estate.account}`@`%`",
    )
    (saved,) = estate.rows("select @@global.mandatory_roles")[0]
    estate.sql(f"set global mandatory_roles = '`{estate.other}`@`%`'")
    try:
        path = configure(write_config, estate, vault_stack, private_mount, monkeypatch, exact=True)
        result = sopuli(path, "user", "apply")
        held = estate.rows(
            "select FROM_USER from mysql.role_edges where TO_USER = %s", estate.account
        )
    finally:
        with estate.live.connect() as admin, admin.cursor() as cursor:
            # NULL is not a value SET GLOBAL takes; the empty list is the default.
            cursor.execute("set global mandatory_roles = %s", (saved or "",))

    assert result.exit_code == ExitCode.SUCCESS, result.output
    (row,) = loaded(result)["results"]
    kinds = [(a["kind"], a.get("subject")) for a in row["actions"]]
    assert ("revoke", f"{estate.other}@%") not in kinds
    assert sorted(held) == sorted([(estate.role,), (estate.other,)])


def test_a_locked_account_gets_its_roles_and_keeps_its_lock_on_mysql_live(
    write_config: WriteConfig,
    vault_stack: Any,
    private_mount: str,
    estate: Estate,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`user apply` changes roles, never the lock (UC-4 §4)."""
    estate.sql(f"create user `{estate.account}`@`%` identified by 'Acme-pw-1' account lock")
    path = configure(write_config, estate, vault_stack, private_mount, monkeypatch)

    result = sopuli(path, "user", "apply")

    assert result.exit_code == ExitCode.SUCCESS, result.output
    assert estate.rows("select account_locked from mysql.user where User = %s", estate.account) == [
        ("Y",)
    ]
    assert estate.rows(
        "select DEFAULT_ROLE_USER from mysql.default_roles where USER = %s", estate.account
    ) == [(estate.role,)]
