"""`sopuli user apply` against the tier-1 Oracle and Vault (UC-4). Tier 1.

The tier-0 tests in `test_cli_user_apply.py` pin the gates on fake sessions.
This one runs the whole verb: `creds generate --promote` seeds `current`,
`user apply` creates the account with it and grants the role, `creds check`
logs in with the vault's password, and a second `user apply` changes nothing
(invariant 9). Without a stack, it skips.
"""

from __future__ import annotations

import contextlib
import json
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner, Result

from conftest import WriteConfig
from oracle_harness import Environment
from sopuli.cli import cli
from sopuli.config.targets import ADMIN_PASSWORD_ENV
from sopuli.exit_codes import ExitCode

USER = os.environ.get("SOPULI_TEST_ORACLE_USER", "system")
PASSWORD = os.environ.get("SOPULI_TEST_ORACLE_PASSWORD", "sopuli-test")

ACCOUNT = "ACME_UA_USER"
ROLE = "ACME_UA_ROLE"
RUN_AS = "ACME_UA_DBA"
RUN_AS_PASSWORD = "Run4s-Plover-2208"
RUN_AS_ENV = "ACME_UA_DBA_PW"
#: A run-as account with every right `user apply` needs but `ALTER USER`.
LIMITED = "ACME_UA_LIMITED"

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
  - name: free-pdb
    type: oracle
    environment: dev
    dsn: "{dsn}"
    admin: {{ username: {user}, auth: {{ method: env }} }}
policies:
  standard:
    password:
      length: 24
      charset: alnum_safe
      first_char: alpha
      require: {{ upper: 1, lower: 1, digit: 1, special: 1 }}
applications:
  - name: acme
    accounts: [{account}]
    secret_template: "vault-dev:acme/{{env}}/{{application}}#DB_CREDENTIALS/{{account}}"
    roles: [{role}]
"""


@pytest.fixture
def estate(live_oracle: Environment, monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    """The role, which holds `CREATE SESSION`, and the run-as account, a DBA's
    own account with the `DBA` role. The account to create is absent. Each is
    dropped afterwards."""
    oracledb = pytest.importorskip("oracledb")
    connection = oracledb.connect(user=USER, password=PASSWORD, dsn=live_oracle.dsn)

    def sql(*statements: str) -> None:
        with connection.cursor() as cursor:
            for statement in statements:
                cursor.execute(statement)

    def drop() -> None:
        for statement in (
            f"drop user {ACCOUNT} cascade",
            f"drop user {RUN_AS} cascade",
            f"drop user {LIMITED} cascade",
            f"drop role {ROLE}",
        ):
            with contextlib.suppress(Exception):  # absent is the ordinary case
                sql(statement)

    monkeypatch.setenv(ADMIN_PASSWORD_ENV, PASSWORD)
    monkeypatch.setenv(RUN_AS_ENV, RUN_AS_PASSWORD)
    drop()
    sql(
        f"create role {ROLE}",
        f"grant create session to {ROLE}",
        f'create user {RUN_AS} identified by "{RUN_AS_PASSWORD}"',
        f"grant create session, dba to {RUN_AS}",
    )
    try:
        yield connection
    finally:
        try:
            drop()
        finally:
            connection.close()


def sopuli(path: Path, *args: str) -> Result:
    return CliRunner().invoke(cli, ["--config", str(path), "--output", "json", *args])


def loaded(result: Result) -> dict[str, Any]:
    found: dict[str, Any] = json.loads(result.stdout)
    return found


def test_user_apply_creates_and_converges_live(
    write_config: WriteConfig,
    live_oracle: Environment,
    vault_stack: Any,
    private_mount: str,
    estate: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("VAULT_TOKEN", vault_stack.token)
    path = write_config(
        CONFIG.format(
            run_as=RUN_AS.lower(),
            run_as_env=RUN_AS_ENV,
            addr=vault_stack.addr,
            mount=private_mount,
            dsn=live_oracle.dsn,
            user=USER,
            account=ACCOUNT.lower(),
            role=ROLE.lower(),
        )
    )

    seeded = sopuli(path, "creds", "generate", "--promote")
    assert seeded.exit_code == ExitCode.SUCCESS, seeded.output

    preview = sopuli(path, "user", "apply", "--dry-run")
    assert preview.exit_code == ExitCode.SUCCESS, preview.output
    assert [row["state"] for row in loaded(preview)["results"]] == ["ACCOUNT_MISSING"]

    first = sopuli(path, "user", "apply")
    assert first.exit_code == ExitCode.SUCCESS, first.output
    (row,) = loaded(first)["results"]
    assert (row["state"], row["changed"]) == ("CREATED", True)
    assert [(a["kind"], a["applied"]) for a in row["actions"]] == [
        ("create", True),
        ("grant", True),
    ]

    checked = sopuli(path, "creds", "check")
    assert checked.exit_code == ExitCode.SUCCESS, checked.output
    assert [one["state"] for one in loaded(checked)["results"]] == ["IN_SYNC"]

    second = sopuli(path, "user", "apply")
    assert second.exit_code == ExitCode.SUCCESS, second.output
    again = loaded(second)
    assert [(one["state"], one["changed"]) for one in again["results"]] == [("IN_SYNC", False)]
    assert again["summary"]["changed"] == 0

    with estate.cursor() as cursor:
        cursor.execute(
            "select granted_role, default_role from dba_role_privs where grantee = :1",
            [ACCOUNT],
        )
        assert cursor.fetchall() == [(ROLE, "YES")]


CLASH = "ACME_CLASH_ROLE"


def test_a_role_named_like_the_account_is_refused_at_plan_time_live(
    write_config: WriteConfig,
    live_oracle: Environment,
    estate: Any,
) -> None:
    """Users and roles share one namespace: an account to create whose name a
    role holds is refused at plan time, exit 5, naming the role, before the
    vault is read or anything is created."""
    with estate.cursor() as cursor:
        cursor.execute(f"create role {CLASH}")
    try:
        path = write_config(
            CONFIG.format(
                run_as=RUN_AS.lower(),
                run_as_env=RUN_AS_ENV,
                addr="http://127.0.0.1:8200",
                mount="kv",
                dsn=live_oracle.dsn,
                user=USER,
                account=CLASH.lower(),
                role=ROLE.lower(),
            )
        )

        result = sopuli(path, "user", "apply")

        assert result.exception is not None
        assert getattr(result.exception, "exit_code", None) == ExitCode.UNSUPPORTED_CAPABILITY
        assert "a role of that name exists" in str(result.exception)
        with estate.cursor() as cursor:
            cursor.execute("select count(*) from dba_users where username = :1", [CLASH])
            assert cursor.fetchone() == (0,)
    finally:
        with contextlib.suppress(Exception), estate.cursor() as cursor:
            cursor.execute(f"drop role {CLASH}")


def test_a_run_as_account_without_alter_user_is_refused_at_plan_time_live(
    write_config: WriteConfig,
    live_oracle: Environment,
    estate: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The account exists and lacks its role, so the run would grant it and
    check its default roles, which needs `ALTER USER`. The run-as account has
    `CREATE USER` and `GRANT ANY ROLE` and not that, so the run is refused at
    plan time, exit 5, and the account is unchanged. Nothing reads the vault."""
    password = "Limit3d-Avocet-4471"
    with estate.cursor() as cursor:
        for statement in (
            f'create user {ACCOUNT} identified by "Placeholder-Wren-1189"',
            f'create user {LIMITED} identified by "{password}"',
            f"grant create session, create user, grant any role, select any dictionary "
            f"to {LIMITED}",
        ):
            cursor.execute(statement)
    monkeypatch.setenv(RUN_AS_ENV, password)
    path = write_config(
        CONFIG.format(
            run_as=LIMITED.lower(),
            run_as_env=RUN_AS_ENV,
            addr="http://127.0.0.1:8200",
            mount="kv",
            dsn=live_oracle.dsn,
            user=USER,
            account=ACCOUNT.lower(),
            role=ROLE.lower(),
        )
    )

    result = sopuli(path, "user", "apply")

    assert result.exception is not None
    assert getattr(result.exception, "exit_code", None) == ExitCode.UNSUPPORTED_CAPABILITY
    assert "privilege ALTER USER" in str(result.exception)
    with estate.cursor() as cursor:
        cursor.execute("select count(*) from dba_role_privs where grantee = :1", [ACCOUNT])
        assert cursor.fetchone() == (0,)


PERSONAL = "DEV_ALPHA"

#: A personal account, delivered through a Vault wrapping token and recorded
#: as UC-2 records a reset (UC-4 §5.2).
PERSONAL_CONFIG = """version: 1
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
  - name: free-pdb
    type: oracle
    environment: dev
    dsn: "{dsn}"
    admin: {{ username: {user}, auth: {{ method: env }} }}
policies:
  standard:
    password:
      length: 24
      charset: alnum_safe
      first_char: alpha
      require: {{ upper: 1, lower: 1, digit: 1, special: 1 }}
personal_accounts:
  - accounts: [{account}]
    roles: [{role}]
delivery:
  method: vault_wrapped
  vault_wrapped:
    ttl: 15m
reset_records:
  vault: vault-dev
  prefix: sopuli/personal-resets
"""


def _token_in(text: str) -> str:
    """The wrapping token out of what the operator was shown."""
    found = [word for word in text.split() if word.startswith("hvs.")]
    assert len(found) == 1, f"expected exactly one token in the output, got {found}"
    return found[0]


def test_user_apply_personal_vault_wrapped_live(
    write_config: WriteConfig,
    live_oracle: Environment,
    vault_stack: Any,
    private_mount: str,
    estate: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """UC-4 §5.2 end to end: deliver, create, grant, record. The token
    unwraps to the password, the owner logs in with it, and the declared role
    is in effect in that session. A second run draws nothing and changes
    nothing (invariant 9)."""
    oracledb = pytest.importorskip("oracledb")
    with contextlib.suppress(Exception):  # absent is the ordinary case
        estate.cursor().execute(f"drop user {PERSONAL} cascade")
    monkeypatch.setenv("VAULT_TOKEN", vault_stack.token)
    path = write_config(
        PERSONAL_CONFIG.format(
            run_as=RUN_AS.lower(),
            run_as_env=RUN_AS_ENV,
            addr=vault_stack.addr,
            mount=private_mount,
            dsn=live_oracle.dsn,
            user=USER,
            account=PERSONAL.lower(),
            role=ROLE.lower(),
        )
    )
    try:
        preview = sopuli(path, "user", "apply", "--account", PERSONAL.lower(), "--dry-run")
        assert preview.exit_code == ExitCode.SUCCESS, preview.output
        (planned,) = loaded(preview)["results"]
        assert planned["state"] == "ACCOUNT_MISSING"
        assert "vault_wrapped" in planned["actions"][0]["detail"]

        first = sopuli(path, "user", "apply", "--account", PERSONAL.lower())
        assert first.exit_code == ExitCode.SUCCESS, first.output
        (row,) = loaded(first)["results"]
        assert (row["state"], row["changed"], row["delivered"]) == (
            "CREATED",
            True,
            "vault_wrapped",
        )
        assert "hvs." not in first.stdout, "the token reached the document"
        answer = vault_stack.client.post(
            "/v1/sys/wrapping/unwrap",
            headers={"X-Vault-Token": _token_in(first.stderr)},
            json={},
        )
        assert answer.status_code == 200, answer.text
        password = answer.json()["data"]["password"]
        assert password not in first.output

        with (
            oracledb.connect(user=PERSONAL, password=password, dsn=live_oracle.dsn) as owner,
            owner.cursor() as cursor,
        ):
            cursor.execute("select role from session_roles")
            assert (ROLE,) in cursor.fetchall()

        with estate.cursor() as cursor:
            cursor.execute("select account_status from dba_users where username = :1", [PERSONAL])
            assert cursor.fetchone() == ("OPEN",), "the first password was expired"

        second = sopuli(path, "user", "apply", "--account", PERSONAL.lower())
        assert second.exit_code == ExitCode.SUCCESS, second.output
        again = loaded(second)
        assert [(one["state"], one["changed"]) for one in again["results"]] == [("IN_SYNC", False)]
        assert "hvs." not in second.output
    finally:
        with contextlib.suppress(Exception):
            estate.cursor().execute(f"drop user {PERSONAL} cascade")
