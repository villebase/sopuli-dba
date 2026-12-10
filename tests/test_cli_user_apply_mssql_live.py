"""`sopuli user apply` against the tier-1 SQL Server and Vault (UC-4 §7.5). Tier 1.

The tier-0 tests in `test_cli_user_apply.py` pin the gates on fake sessions,
and `tests/driver/test_mssql_provision_live.py` the driver's statements.
This one runs the whole verb (#1794): `creds generate --promote` seeds
`current`, `user apply` creates the login with that password and the
declared flags, gives it a user in each listed database and grants the role
in each, `creds check` logs in with the vault's password, and a second
`user apply` changes nothing (invariant 9). A run-as login without `VIEW
DEFINITION` in a listed database is refused at plan time, exit 5, and
nothing changes. A personal login (#1795) is delivered through a Vault
wrapping token, created and recorded, and its owner logs in with the
unwrapped password; a `role:` entry grants its roles to a login that holds
the server role and leaves its flags alone. Without a stack, it skips.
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
from sopuli.config.model import ResetRecords
from sopuli.config.targets import ADMIN_PASSWORD_ENV
from sopuli.exit_codes import ExitCode
from sopuli.reset_record import record_path

pytest.importorskip("pyodbc")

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
  - name: mssql-dev
    type: mssql
    environment: dev
    dsn: "{dsn}"
    admin: {{ username: {tool}, auth: {{ method: env }} }}
    mssql: {{ trust_server_certificate: true }}
policies:
  standard:
    password:
      length: 24
      charset: alnum_safe
      first_char: alpha
      require: {{ upper: 1, lower: 1, digit: 1, special: 1 }}
applications:
  - name: acme
    accounts: ['{account}']
    secret_template: "vault-dev:acme/{{env}}/{{application}}#DB_CREDENTIALS/{{user}}"
    roles: ['{role}']
    mssql: {{ databases: [{first}, {second}], check_expiration: true }}
"""


@dataclass
class Estate:
    """The names one test uses, all fresh, and `sa`'s session to the server."""

    live: Any
    run_as: str
    account: str
    role: str
    first: str
    second: str

    def sql(self, *statements: str, database: str = "master") -> None:
        connection = self.live.connect()
        try:
            cursor = connection.cursor()
            cursor.execute(f"USE [{database}]")
            for statement in statements:
                cursor.execute(statement)
        finally:
            connection.close()

    def rows(self, query: str, *args: Any, database: str = "master") -> list[tuple[Any, ...]]:
        connection = self.live.connect()
        try:
            cursor = connection.cursor()
            cursor.execute(f"USE [{database}]")
            cursor.execute(query, *args)
            return [tuple(row) for row in cursor.fetchall()]
        finally:
            connection.close()


@pytest.fixture
def estate(live_mssql: Any, monkeypatch: pytest.MonkeyPatch) -> Iterator[Estate]:
    """Two databases, each with the role, and the run-as login with the
    rights UC-4 §7.5 names in both. The login to create is absent. Each is
    dropped afterwards."""
    tag = uuid.uuid4().hex[:6]
    here = Estate(
        live=live_mssql,
        run_as=f"ua_dba_{tag}",
        account=f"acme_ua_{tag}",
        role=f"acme_ua_role_{tag}",
        first=f"acme_ua_{tag}_db",
        second=f"acme_ua_{tag}_hist",
    )
    here.sql(
        f"CREATE LOGIN [{here.run_as}] WITH PASSWORD = N'{RUN_AS_PASSWORD}', CHECK_POLICY = OFF",
        f"GRANT ALTER ANY LOGIN TO [{here.run_as}]",
        f"CREATE DATABASE [{here.first}]",
        f"CREATE DATABASE [{here.second}]",
    )
    for database in (here.first, here.second):
        here.sql(
            f"CREATE ROLE [{here.role}]",
            f"CREATE USER [{here.run_as}] FOR LOGIN [{here.run_as}]",
            f"GRANT ALTER ANY USER TO [{here.run_as}]",
            f"GRANT ALTER ON ROLE::[{here.role}] TO [{here.run_as}]",
            f"GRANT VIEW DEFINITION TO [{here.run_as}]",
            database=database,
        )
    monkeypatch.setenv(ADMIN_PASSWORD_ENV, live_mssql.tool_password)
    monkeypatch.setenv(RUN_AS_ENV, RUN_AS_PASSWORD)
    try:
        yield here
    finally:
        for statement in (
            *(
                f"IF DB_ID(N'{database}') IS NOT NULL BEGIN ALTER DATABASE [{database}] "
                f"SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [{database}]; END"
                for database in (here.first, here.second)
            ),
            f"IF SUSER_ID(N'{here.account}') IS NOT NULL DROP LOGIN [{here.account}]",
            f"IF SUSER_ID(N'{here.run_as}') IS NOT NULL DROP LOGIN [{here.run_as}]",
        ):
            with contextlib.suppress(Exception):
                here.sql(statement)


def configure(
    write_config: WriteConfig,
    estate: Estate,
    vault_stack: Any,
    mount: str,
    monkeypatch: pytest.MonkeyPatch,
) -> Path:
    monkeypatch.setenv("VAULT_TOKEN", vault_stack.token)
    return write_config(
        CONFIG.format(
            run_as=estate.run_as,
            run_as_env=RUN_AS_ENV,
            addr=vault_stack.addr,
            mount=mount,
            dsn=estate.live.dsn,
            tool=estate.live.tool_user,
            account=estate.account,
            role=estate.role,
            first=estate.first,
            second=estate.second,
        )
    )


def sopuli(path: Path, *args: str) -> Result:
    return CliRunner().invoke(cli, ["--config", str(path), "--output", "json", *args])


def exit_of(result: Result) -> int:
    """The process's exit code. `CliRunner` calls `cli` without `main()`'s
    boundary, so a refusal arrives as the exception that carries it."""
    code = getattr(result.exception, "exit_code", None)
    return int(code) if code is not None else result.exit_code


def loaded(result: Result) -> dict[str, Any]:
    found: dict[str, Any] = json.loads(result.stdout)
    return found


def test_user_apply_creates_and_converges_on_sql_server_live(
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
        ("create_user", True),
        ("create_user", True),
        ("grant", True),
        ("grant", True),
    ]
    assert estate.rows(
        "SELECT is_policy_checked, is_expiration_checked, default_database_name "
        "FROM sys.sql_logins WHERE name = ?",
        estate.account,
    ) == [(True, True, estate.first)]
    for database in (estate.first, estate.second):
        assert estate.rows(
            "SELECT r.name FROM sys.database_role_members AS m "
            "JOIN sys.database_principals AS r ON r.principal_id = m.role_principal_id "
            "JOIN sys.database_principals AS u ON u.principal_id = m.member_principal_id "
            "WHERE u.name = ?",
            estate.account,
            database=database,
        ) == [(estate.role,)]

    checked = sopuli(path, "creds", "check")
    assert checked.exit_code == ExitCode.SUCCESS, checked.output
    assert [one["state"] for one in loaded(checked)["results"]] == ["IN_SYNC"]

    second = sopuli(path, "user", "apply")
    assert second.exit_code == ExitCode.SUCCESS, second.output
    again = loaded(second)
    assert [(one["state"], one["changed"]) for one in again["results"]] == [("IN_SYNC", False)]


def _flags(estate: Estate) -> list[tuple[Any, ...]]:
    return estate.rows(
        "SELECT is_policy_checked, is_expiration_checked FROM sys.sql_logins WHERE name = ?",
        estate.account,
    )


def _record_flags(vault_stack: Any, mount: str, account: str, record: dict[str, bool]) -> None:
    """UC-1's `policy_flags` record for mssql-dev, beside `current`, as a
    `creds apply` writes it while a change has the login's policy off."""
    url = f"/v1/{mount}/data/acme/dev/acme"
    headers = {"X-Vault-Token": vault_stack.token}
    read = vault_stack.client.get(url, headers=headers)
    read.raise_for_status()
    data = read.json()["data"]["data"]
    data["policy_flags"] = {account: {"mssql-dev": record}}
    vault_stack.client.post(url, headers=headers, json={"data": data}).raise_for_status()


def test_user_apply_sets_a_logins_flags_unless_the_vault_records_them_live(
    write_config: WriteConfig,
    vault_stack: Any,
    private_mount: str,
    estate: Estate,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A login a DBA changed by hand is set back to the declared flags in one
    step, and left alone while UC-1's record holds them (UC-4 §7.5)."""
    path = configure(write_config, estate, vault_stack, private_mount, monkeypatch)
    seeded = sopuli(path, "creds", "generate", "--promote")
    assert seeded.exit_code == ExitCode.SUCCESS, seeded.output
    created = sopuli(path, "user", "apply")
    assert created.exit_code == ExitCode.SUCCESS, created.output

    estate.sql(f"ALTER LOGIN [{estate.account}] WITH CHECK_EXPIRATION = OFF")
    set_back = sopuli(path, "user", "apply")
    assert set_back.exit_code == ExitCode.SUCCESS, set_back.output
    (row,) = loaded(set_back)["results"]
    assert (row["state"], row["changed"]) == ("IN_SYNC", True)
    assert row["actions"] == [
        {
            "kind": "attribute",
            "applied": True,
            "detail": "set policy_flags to CHECK_POLICY = ON, CHECK_EXPIRATION = ON",
        }
    ]
    assert _flags(estate) == [(True, True)]

    estate.sql(f"ALTER LOGIN [{estate.account}] WITH CHECK_POLICY = OFF")
    _record_flags(
        vault_stack, private_mount, estate.account, {"check_policy": True, "check_expiration": True}
    )
    held = sopuli(path, "user", "apply")
    assert held.exit_code == ExitCode.SUCCESS, held.output
    (row,) = loaded(held)["results"]
    assert (row["changed"], row["actions"]) == (False, [])
    assert row["provision_findings"] == [{"code": "POLICY_FLAGS_HELD", "subject": "policy_flags"}]
    assert _flags(estate) == [(False, False)]


def test_a_run_as_login_that_cannot_read_a_database_is_refused_on_sql_server_live(
    write_config: WriteConfig,
    vault_stack: Any,
    private_mount: str,
    estate: Estate,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Without `VIEW DEFINITION` the roles there would read as missing, so
    the plan refuses the target, exit 5, and creates nothing (#1793)."""
    estate.sql(f"REVOKE VIEW DEFINITION FROM [{estate.run_as}]", database=estate.second)
    path = configure(write_config, estate, vault_stack, private_mount, monkeypatch)
    seeded = sopuli(path, "creds", "generate", "--promote")
    assert seeded.exit_code == ExitCode.SUCCESS, seeded.output

    result = sopuli(path, "user", "apply")

    assert exit_of(result) == ExitCode.UNSUPPORTED_CAPABILITY, result.output
    assert f"database {estate.second}: the run-as login has no VIEW DEFINITION" in result.output
    assert estate.rows("SELECT name FROM sys.sql_logins WHERE name = ?", estate.account) == []


#: A personal login, delivered through a Vault wrapping token and recorded as
#: UC-2 records a reset (UC-4 §5.2, #1795), and a `role:` entry over a server
#: role, which gets roles only (UC-4 §7.5).
PERSONAL_CONFIG = (
    CONFIG.split("applications:")[0]
    + """personal_accounts:
  - accounts: ['{account}']
    roles: ['{role}']
    mssql: {{ databases: [{first}, {second}], check_expiration: true }}
  - role: {server_role}
    roles: ['{role}']
    mssql: {{ databases: [{first}] }}
delivery:
  method: vault_wrapped
  vault_wrapped:
    ttl: 15m
reset_records:
  vault: vault-dev
  prefix: sopuli/personal-resets
"""
)


def configure_personal(
    write_config: WriteConfig,
    estate: Estate,
    vault_stack: Any,
    mount: str,
    monkeypatch: pytest.MonkeyPatch,
    server_role: str | None,
) -> Path:
    """The personal config, without the `role:` entry where ``server_role``
    is ``None``: with one, the run-as login needs VIEW ANY DEFINITION."""
    monkeypatch.setenv("VAULT_TOKEN", vault_stack.token)
    text = PERSONAL_CONFIG
    if server_role is None:
        start = text.index("  - role: {server_role}")
        text = text[:start] + text[text.index("delivery:") :]
    return write_config(
        text.format(
            run_as=estate.run_as,
            run_as_env=RUN_AS_ENV,
            addr=vault_stack.addr,
            mount=mount,
            dsn=estate.live.dsn,
            tool=estate.live.tool_user,
            account=estate.account,
            role=estate.role,
            first=estate.first,
            second=estate.second,
            server_role=server_role,
        )
    )


def _token_in(text: str) -> str:
    """The wrapping token out of what the operator was shown."""
    found = [word for word in text.split() if word.startswith("hvs.")]
    assert len(found) == 1, f"expected exactly one token in the output, got {found}"
    return found[0]


def test_user_apply_creates_a_personal_login_on_sql_server_live(
    write_config: WriteConfig,
    vault_stack: Any,
    private_mount: str,
    estate: Estate,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """UC-4 §5.2 on SQL Server: deliver, create, grant, record. The token
    unwraps to the password, the owner logs in with it, the password is not
    expired, and the role is the owner's in each listed database. A second
    run draws nothing and changes nothing (invariant 9)."""
    path = configure_personal(write_config, estate, vault_stack, private_mount, monkeypatch, None)

    first = sopuli(path, "user", "apply", "--account", estate.account)

    assert first.exit_code == ExitCode.SUCCESS, first.output
    (row,) = loaded(first)["results"]
    assert (row["state"], row["changed"], row["delivered"]) == ("CREATED", True, "vault_wrapped")
    assert "hvs." not in first.stdout, "the token reached the document"
    answer = vault_stack.client.post(
        "/v1/sys/wrapping/unwrap", headers={"X-Vault-Token": _token_in(first.stderr)}, json={}
    )
    assert answer.status_code == 200, answer.text
    password = answer.json()["data"]["password"]
    assert password not in first.output
    assert estate.rows(
        "SELECT is_policy_checked, is_expiration_checked, "
        "CAST(LOGINPROPERTY(name, 'IsMustChange') AS int) FROM sys.sql_logins WHERE name = ?",
        estate.account,
    ) == [(True, True, 0)]

    owner = estate.live.connect_as(estate.account, password)
    try:
        cursor = owner.cursor()
        for database in (estate.first, estate.second):
            cursor.execute(f"USE [{database}]")
            cursor.execute("SELECT IS_ROLEMEMBER(?)", estate.role)
            assert cursor.fetchone()[0] == 1, database
    finally:
        owner.close()

    second = sopuli(path, "user", "apply", "--account", estate.account)
    assert second.exit_code == ExitCode.SUCCESS, second.output
    again = loaded(second)
    assert [(one["state"], one["changed"]) for one in again["results"]] == [("IN_SYNC", False)]
    assert "hvs." not in second.output


def _reset_record_flags(
    vault_stack: Any, mount: str, account: str, record: dict[str, bool] | None
) -> None:
    """UC-2's reset record of ``account`` on mssql-dev with ``record`` as its
    `policy_flags`, as an unseen reset leaves it when it cannot set the flags
    back, or without them, as the next reset leaves it."""
    path = record_path(
        ResetRecords(vault="vault-dev", prefix="sopuli/personal-resets"),
        target="mssql-dev",
        account=account,
        product="mssql",
    )
    url = f"/v1/{mount}/data/{path}"
    headers = {"X-Vault-Token": vault_stack.token}
    read = vault_stack.client.get(url, headers=headers)
    read.raise_for_status()
    data = read.json()["data"]["data"]
    data.pop("policy_flags", None)
    if record is not None:
        data["policy_flags"] = record
    vault_stack.client.post(url, headers=headers, json={"data": data}).raise_for_status()


def test_a_personal_logins_flags_are_held_while_a_reset_records_them_live(
    write_config: WriteConfig,
    vault_stack: Any,
    private_mount: str,
    estate: Estate,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """While UC-2's reset record keeps a login's flags, `user apply` leaves
    them, the next reset's to set back; once the record drops them, one run
    sets the declared flags and the next changes nothing (UC-4 §7.5)."""
    path = configure_personal(write_config, estate, vault_stack, private_mount, monkeypatch, None)
    created = sopuli(path, "user", "apply", "--account", estate.account)
    assert created.exit_code == ExitCode.SUCCESS, created.output

    estate.sql(f"ALTER LOGIN [{estate.account}] WITH CHECK_EXPIRATION = OFF, CHECK_POLICY = OFF")
    _reset_record_flags(
        vault_stack, private_mount, estate.account, {"check_policy": True, "check_expiration": True}
    )
    held = sopuli(path, "user", "apply", "--account", estate.account)
    assert held.exit_code == ExitCode.SUCCESS, held.output
    (row,) = loaded(held)["results"]
    assert (row["changed"], row["actions"]) == (False, [])
    assert row["provision_findings"] == [{"code": "POLICY_FLAGS_HELD", "subject": "policy_flags"}]
    assert _flags(estate) == [(False, False)]

    _reset_record_flags(vault_stack, private_mount, estate.account, None)
    set_back = sopuli(path, "user", "apply", "--account", estate.account)
    assert set_back.exit_code == ExitCode.SUCCESS, set_back.output
    (row,) = loaded(set_back)["results"]
    assert (row["state"], row["changed"]) == ("IN_SYNC", True)
    assert _flags(estate) == [(True, True)]

    again = sopuli(path, "user", "apply", "--account", estate.account)
    assert again.exit_code == ExitCode.SUCCESS, again.output
    (row,) = loaded(again)["results"]
    assert (row["state"], row["changed"], row["actions"]) == ("IN_SYNC", False, [])


def test_a_role_rule_grants_its_roles_and_keeps_the_flags_on_sql_server_live(
    write_config: WriteConfig,
    vault_stack: Any,
    private_mount: str,
    estate: Estate,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A login that holds the entry's server role gets the entry's roles, and
    keeps the flags a DBA set by hand (UC-4 §7.5, #1795)."""
    server_role = f"{estate.role}_srv"
    estate.sql(
        f"CREATE LOGIN [{estate.account}] WITH PASSWORD = N'{RUN_AS_PASSWORD}', "
        "CHECK_POLICY = ON, CHECK_EXPIRATION = ON",
        f"CREATE SERVER ROLE [{server_role}]",
        f"ALTER SERVER ROLE [{server_role}] ADD MEMBER [{estate.account}]",
    )
    estate.sql(
        f"CREATE USER [{estate.account}] FOR LOGIN [{estate.account}]", database=estate.first
    )
    path = configure_personal(
        write_config, estate, vault_stack, private_mount, monkeypatch, server_role
    )
    member = f"{estate.account}_m"
    path.write_text(
        path.read_text(encoding="utf-8").replace(f"['{estate.account}']", f"['{member}']"),
        encoding="utf-8",
    )
    try:
        # Without VIEW ANY DEFINITION the run-as login sees no user-defined
        # server role, so the plan refuses rather than admit nobody.
        blind = sopuli(path, "user", "apply", "--account", estate.account)
        assert exit_of(blind) == ExitCode.UNSUPPORTED_CAPABILITY, blind.output
        assert "GRANT VIEW ANY DEFINITION to the run-as login" in blind.output
        assert _flags(estate) == [(True, True)]

        estate.sql(f"GRANT VIEW ANY DEFINITION TO [{estate.run_as}]")
        result = sopuli(path, "user", "apply", "--account", estate.account)

        assert result.exit_code == ExitCode.SUCCESS, result.output
        (row,) = loaded(result)["results"]
        assert (row["state"], row["changed"]) == ("IN_SYNC", True)
        assert [(a["kind"], a["applied"]) for a in row["actions"]] == [("grant", True)]
        assert "delivered" not in row
        assert _flags(estate) == [(True, True)]
    finally:
        with contextlib.suppress(Exception):
            estate.sql(
                f"IF SUSER_ID(N'{estate.account}') IS NOT NULL DROP LOGIN [{estate.account}]"
            )
        with contextlib.suppress(Exception):
            estate.sql(f"DROP SERVER ROLE [{server_role}]")


def test_a_role_rule_naming_public_is_refused_as_config_on_sql_server_live(
    write_config: WriteConfig,
    vault_stack: Any,
    private_mount: str,
    estate: Estate,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`public` admits every login, which is a fault in the config: refused,
    exit 9, by a run-as login that cannot read the server roles too, so the
    operator is never told to widen its rights first (#1818)."""
    path = configure_personal(
        write_config, estate, vault_stack, private_mount, monkeypatch, "public"
    )

    result = sopuli(path, "user", "apply", "--account", estate.account)

    assert exit_of(result) == ExitCode.CONFIG_INVALID, result.output
    assert "every login holds the server role public" in result.output
    assert "VIEW ANY DEFINITION" not in result.output
