"""`sopuli user apply` for personal accounts on Oracle, on fake sessions (UC-4 §5.2).

Tier 0. `test_cli_user_apply.py` pins the application path and the gates the
two paths share. Here: `--account`, the predicate that creates nothing, the
order deliver, create, grant, record, what each failure leaves, the lock, and
what a dry run does not do. The delivery is a fake backend, the journal a
:class:`~sopuli.store.MemoryStore`.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

import pytest
from click.testing import CliRunner, Result
from jsonschema import Draft202012Validator

from conftest import WriteConfig
from sopuli import user_apply
from sopuli.cli import cli
from sopuli.clock import utc_now
from sopuli.config.model import ResetRecords
from sopuli.delivery import Receipt
from sopuli.driver.mariadb.roles import PublicRoleError
from sopuli.driver.mysql.roles import MandatoryRoleError
from sopuli.driver.protocol import (
    ACCOUNT_ALTERATION,
    DriverError,
    UnsupportedCapabilityError,
    UserState,
)
from sopuli.exit_codes import ExitCode
from sopuli.lock import (
    Holder,
    LockDeniedError,
    LockKey,
    LockRecord,
    LockStolenError,
    lock_path,
)
from sopuli.passwords import ByteLimit
from sopuli.policy_flags import PolicyFlags
from sopuli.provision import Desired, RoleGrantState
from sopuli.reset_record import record_lock_key, record_path
from sopuli.secrets import Secret
from sopuli.store import MemoryStore
from sopuli.store.protocol import StoreError
from test_cli_user_apply import (
    RUN_AS,
    RUN_SCHEMA,
    ProvisionSession,
    converged,
    message,
)
from test_cli_user_apply import (
    estate as estate,  # noqa: F401 -- a fixture
)

ACCOUNT = "dev_alpha"
TARGET = "appdb-alpha"
TOKEN = "hvs.CAESIFAKEWRAPPINGTOKEN0001"
PREFIX = "sopuli/personal-resets"

CONFIG = """version: 1
defaults:
RUN_AS  vault: vault-dev
  policy: personal-standard
vaults:
  vault-dev:
    type: hashicorp
    addr: http://127.0.0.1:8200
    mount: kv
    kv_version: 2
    auth: { method: token }
policies:
  personal-standard:
    password:
      length: 20
      charset: alnum_safe
      first_char: alpha
      require: { upper: 1, lower: 1, digit: 1, special: 1 }
targets:
  - name: appdb-alpha
    type: oracle
    environment: dev
    dsn: db-alpha.example.com:1521/ALPHA
    admin: { username: C##SOPULI_SVC, auth: { method: env } }
personal_accounts:
  - accounts: [dev_alpha, dev_beta]
    roles: [acme_read_role]
  - role: acme_hand_role
    roles: [acme_read_role]
delivery:
  method: vault_wrapped
  vault_wrapped:
    ttl: 15m
""".replace("RUN_AS", RUN_AS)

BETA = "appdb-beta"

#: A second target, where the named entry does not reach and the `role:`
#: entry does: `dev_alpha` is declared on `appdb-alpha` only.
TWO = CONFIG.replace(
    "personal_accounts:\n  - accounts: [dev_alpha, dev_beta]\n",
    "personal_accounts:\n  - accounts: [dev_alpha, dev_beta]\n    targets: [appdb-alpha]\n",
).replace(
    "personal_accounts:",
    "  - name: appdb-beta\n"
    "    type: oracle\n"
    "    environment: dev\n"
    "    dsn: db-beta.example.com:1521/BETA\n"
    "    admin: { username: C##SOPULI_SVC, auth: { method: env } }\n"
    "personal_accounts:",
)

JOURNALLED = CONFIG + f"reset_records:\n  vault: vault-dev\n  prefix: {PREFIX}\n"

MANUAL = CONFIG.replace(
    "  method: vault_wrapped\n  vault_wrapped:\n    ttl: 15m\n",
    "  method: manual\n  manual:\n    force_expire: true\n",
)

#: Only `one_time_link` is permitted on the target, so `vault_wrapped` is
#: refused (exit 8).
NOT_ALLOWED = CONFIG.replace(
    "    environment: dev\n",
    "    environment: dev\n    safety: { delivery: { allowed_methods: [one_time_link] } }\n",
)


class PersonalSession(ProvisionSession):
    """:class:`ProvisionSession`, with the byte limit a draw is checked against,
    and every step written to a shared list so the order can be read."""

    def __init__(self, target: str, events: list[str], **kwargs: Any) -> None:
        super().__init__(target, **kwargs)
        self.events = events
        #: The roles `describe_user` reports, by account, which a `role:`
        #: entry admits by.
        self.roles_of: dict[str, tuple[str, ...]] = {}
        #: On this observe, counting from 1, the account appears, as if
        #: another run created it after the plan.
        self.appears_on: int | None = None
        self.observes = 0

    def observe_account(self, account: str, databases: Sequence[str] | None = None) -> Any:
        self.observes += 1
        if self.appears_on == self.observes:
            self.accounts[account.upper()] = self.appears_as or converged(roles=())
        if self.observe_error_on == self.observes:
            raise DriverError("ORA-03114: not connected to ORACLE", code="ORA-03114")
        return super().observe_account(account, databases)

    #: On this observe, counting from 1, the read fails.
    observe_error_on: int | None = None
    #: What the account that appears looks like.
    appears_as: Any = None
    #: The create takes effect, then raises `create_error` anyway.
    commits_then_raises = False

    def byte_limit(self) -> ByteLimit:
        return ByteLimit(max_bytes=30, encoding="ascii")

    def describe_user(self, account: str) -> UserState | None:  # type: ignore[override]
        if account.upper() not in self.accounts:
            return None
        return UserState(
            name=account.upper(),
            status="OPEN",
            password_file_member=False,
            roles=frozenset(self.roles_of.get(account.upper(), ())),
        )

    def create_account(self, account: str, secret: Secret, desired: Desired) -> None:
        self.events.append("create")
        if self.commits_then_raises and self.create_error is not None:
            self.accounts[account.upper()] = converged(roles=())
            raise self.create_error
        super().create_account(account, secret, desired)

    def apply_action(self, account: str, action: Any, desired: Desired) -> bool:
        self.events.append(action.kind.value)
        return super().apply_action(account, action, desired)


class FakeBackend:
    """An unseen delivery that writes into the shared list, or fails."""

    stored_name = False

    def __init__(self, events: list[str], *, fail: Exception | None = None) -> None:
        self.events = events
        self.fail = fail
        self.delivered: list[tuple[str, str]] = []

    def preflight(self, *, account: str, target: str) -> None:
        return None

    def deliver(self, secret: Secret, *, account: str, target: str) -> Receipt:
        if self.fail is not None:
            raise self.fail
        self.events.append("deliver")
        self.delivered.append((account, secret.reveal()))
        return Receipt(
            method="vault_wrapped",
            token=Secret(TOKEN),
            accessor="accessor-0001",
            expires_at=datetime(2026, 12, 6, 12, 15, tzinfo=UTC),
        )


@pytest.fixture
def personal(estate: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """`estate`, with a personal session on the target, a fake backend, and a
    journal. ``events`` is the order the steps ran in."""
    events: list[str] = []
    session = PersonalSession(TARGET, events)
    estate["sessions"][TARGET] = session
    backend = FakeBackend(events)
    journal = MemoryStore()
    built: list[str] = []

    def backends(run: Any, config: Any, delivery: Any, reached: Any, **_: Any) -> Any:
        built.append(delivery.method)
        if run.dry_run:
            return {}
        return {target.name: backend for target in reached}

    monkeypatch.setattr("sopuli.cli._delivery_backends", backends)
    monkeypatch.setattr("sopuli.cli._reset_journal", lambda run, config: journal)
    return {
        **estate,
        "events": events,
        "session": session,
        "backend": backend,
        "journal": journal,
        "built": built,
    }


def apply(
    write_config: WriteConfig, *args: str, config: str = CONFIG, json_out: bool = True
) -> Result:
    path = write_config(config)
    output = ["--output", "json"] if json_out else []
    return CliRunner().invoke(cli, ["--config", str(path), *output, "user", "apply", *args])


def rows(result: Result) -> list[dict[str, Any]]:
    loaded: dict[str, Any] = json.loads(result.stdout)
    Draft202012Validator(RUN_SCHEMA).validate(loaded)
    found: list[dict[str, Any]] = loaded["results"]
    return found


def record_at(account: str = ACCOUNT) -> str:
    records = ResetRecords(vault="vault-dev", prefix=PREFIX)
    return record_path(records, target=TARGET, account=account, product="oracle")


# ------------------------------------------------------------ the selection ---


def test_personal_requires_account_named(write_config: WriteConfig, personal: Any) -> None:
    """UC-4 §4: a selection with a personal entry names its one account,
    checked before anything connects."""
    result = apply(write_config, json_out=False)

    assert result.exit_code == ExitCode.USAGE, result.output
    assert "--account" in result.output
    assert personal["opened"] == []


def test_two_accounts_are_a_usage_error_too(write_config: WriteConfig, personal: Any) -> None:
    result = apply(write_config, "--account", ACCOUNT, "--account", "dev_beta", json_out=False)

    assert result.exit_code == ExitCode.USAGE, result.output
    assert "--account" in result.output
    assert personal["opened"] == []


def test_predicate_rule_creates_nothing(write_config: WriteConfig, personal: Any) -> None:
    """A missing account that only a `role:` entry could admit is reported
    `ACCOUNT_MISSING` and is not created (UC-4 §3). The row is informational,
    so the run exits 0 once what is declared is set up (#1749)."""
    result = apply(write_config, "--account", ACCOUNT, config=TWO)

    assert result.exit_code == ExitCode.SUCCESS, result.output
    states = {(row["target"], row["state"], row["changed"]) for row in rows(result)}
    assert states == {(TARGET, "CREATED", True), (BETA, "ACCOUNT_MISSING", False)}
    assert personal["session"].created != []
    assert personal["sessions"][BETA].changes == []


def test_an_account_no_entry_admits_is_undeclared_and_informational(
    write_config: WriteConfig, personal: Any
) -> None:
    """An existing account the `role:` entry does not admit is not declared
    there: `UNDECLARED`, nothing is changed on it, and the exit code does not
    count it (#1749)."""
    personal["sessions"][BETA] = ProvisionSession(BETA, accounts={ACCOUNT: converged()})

    result = apply(write_config, "--account", ACCOUNT, config=TWO)

    assert result.exit_code == ExitCode.SUCCESS, result.output
    states = {(row["target"], row["state"]) for row in rows(result)}
    assert states == {(TARGET, "CREATED"), (BETA, "UNDECLARED")}
    assert personal["sessions"][BETA].changes == []
    # The reason is in the document, as a `none` action.
    (beta,) = [row for row in rows(result) if row["target"] == BETA]
    ((none,),) = [beta["actions"]]
    assert (none["kind"], none["applied"]) == ("none", False)
    assert "admits this account" in none["detail"]


def test_a_name_nothing_declares_is_refused_after_the_plan(
    write_config: WriteConfig, personal: Any
) -> None:
    """A typo where only the `role:` entry could admit the name: every target
    is read, none admits it, and the run is refused as an unknown `--account`
    is, exit 2, before anything changes (#1749)."""
    personal["session"].accounts["DEV_ALPAH"] = converged(roles=())

    result = apply(write_config, "--account", "dev_alpah", json_out=False)

    assert getattr(result.exception, "exit_code", None) == ExitCode.USAGE, result.output
    assert "dev_alpah" in str(result.exception)
    assert personal["opened"] == [TARGET]
    assert personal["events"] == []


def test_a_name_nothing_could_declare_is_refused_before_connecting(
    write_config: WriteConfig, personal: Any
) -> None:
    """With no `profile:` or `role:` entry, the config alone says that no
    selected target declares the name (#1749)."""
    named_only = CONFIG.replace("  - role: acme_hand_role\n    roles: [acme_read_role]\n", "")

    result = apply(write_config, "--account", "dev_alpah", config=named_only, json_out=False)

    assert getattr(result.exception, "exit_code", None) == ExitCode.USAGE, result.output
    assert "dev_alpah" in str(result.exception)
    assert personal["opened"] == []


# ------------------------------------------------------------- the create ---


def test_deliver_then_create_order(write_config: WriteConfig, personal: Any) -> None:
    """UC-2 §6.4 and UC-4 §5.2: deliver, create, then grant."""
    result = apply(write_config, "--account", ACCOUNT, config=JOURNALLED)

    assert result.exit_code == ExitCode.SUCCESS, result.output
    assert personal["events"] == ["deliver", "create", "grant"]
    ((account, password),) = personal["backend"].delivered
    assert personal["session"].created == [(ACCOUNT, password)]
    (row,) = rows(result)
    assert (row["state"], row["changed"]) == ("CREATED", True)
    assert row["delivered"] == "vault_wrapped"
    assert row["handover"]["accessor"] == "accessor-0001"
    assert password not in result.output
    assert TOKEN not in result.stdout, "the token reached the document"
    assert TOKEN in result.stderr


def test_the_token_is_printed_after_the_table_in_text(
    write_config: WriteConfig, personal: Any
) -> None:
    result = apply(write_config, "--account", ACCOUNT, json_out=False)

    assert result.exit_code == ExitCode.SUCCESS, result.output
    assert TOKEN in result.stdout
    assert result.stdout.index("CREATED") < result.stdout.index(TOKEN)


def test_delivery_failure_creates_nothing(write_config: WriteConfig, personal: Any) -> None:
    personal["backend"].fail = StoreError("vault refused the wrap")

    result = apply(write_config, "--account", ACCOUNT, config=JOURNALLED)

    assert result.exit_code == ExitCode.FAILURE, result.output
    (row,) = rows(result)
    assert row["state"] == "ERROR"
    assert "vault refused the wrap" in row["error"]["message"]
    assert personal["session"].created == []
    assert personal["events"] == []
    assert personal["journal"].read(record_at()) is None


def test_create_failure_after_delivery_reports_value_logs_in_nowhere(
    write_config: WriteConfig, personal: Any
) -> None:
    personal["session"].create_error = DriverError(
        "ORA-01920: user name 'DEV_ALPHA' conflicts with another user or role name",
        code="ORA-01920",
    )

    result = apply(write_config, "--account", ACCOUNT, config=JOURNALLED, json_out=False)

    assert result.exit_code == ExitCode.FAILURE, result.output
    said = result.output
    assert "ORA-01920" in said
    assert "logs in nowhere" in said
    assert TOKEN not in result.output, "a token for a password that logs in nowhere was shown"
    assert personal["journal"].read(record_at()) is None


def test_a_create_whose_statement_went_out_may_log_in_somewhere(
    write_config: WriteConfig, personal: Any
) -> None:
    """A create that failed after its password crossed the connection may
    have committed, so the value may be the account's."""
    lost = DriverError("DPI-1080: connection was closed by ORA-03113", code="DPI-1080")
    lost.password_sent = True
    lost.category = "connectivity"
    personal["session"].create_error = lost

    result = apply(write_config, "--account", ACCOUNT, config=JOURNALLED, json_out=False)

    assert result.exit_code == ExitCode.FAILURE, result.output
    assert "may log in nowhere" in result.output


def test_a_create_that_may_have_committed_hands_the_token_over(
    write_config: WriteConfig, personal: Any
) -> None:
    """As after an interrupt: the account may exist with the delivered
    password, so the row is `outcome_unknown`, the token is handed over, the
    record is written, and the hint names `account reset-password`."""
    lost = DriverError("DPI-1080: connection was closed by ORA-03113", code="DPI-1080")
    lost.password_sent = True
    lost.category = "connectivity"
    personal["session"].create_error = lost

    result = apply(write_config, "--account", ACCOUNT, config=JOURNALLED)

    assert result.exit_code == ExitCode.FAILURE, result.output
    (row,) = rows(result)
    assert (row["state"], row["outcome_unknown"]) == ("ERROR", True)
    assert row["delivered"] == "vault_wrapped"
    assert "may have run" in row["actions"][0]["detail"]
    assert "account reset-password" in row["error"]["hint"]
    assert TOKEN in result.stderr
    assert TOKEN not in result.stdout, "the token reached the document"
    assert personal["journal"].read(record_at()) is not None


def test_a_create_refused_before_sending_hands_nothing_over(
    write_config: WriteConfig, personal: Any
) -> None:
    """A create refused before the password crossed logs in nowhere for
    certain, so nothing is handed over and nothing is recorded."""
    personal["session"].create_error = DriverError("ORA-01031: insufficient privileges")

    result = apply(write_config, "--account", ACCOUNT, config=JOURNALLED)

    (row,) = rows(result)
    assert "outcome_unknown" not in row
    assert "delivered" not in row
    assert TOKEN not in result.output
    assert personal["journal"].read(record_at()) is None


def test_a_dry_run_with_an_unreached_target_does_not_refuse_the_name(
    write_config: WriteConfig, personal: Any
) -> None:
    """Only a predicate could admit the name, and one target could not be
    reached: a dry run cannot tell that no target admits it, so it reports
    that target as failed rather than refusing the name (#1749)."""
    personal["refuse"][BETA] = DriverError("ORA-12541: no listener", code="ORA-12541")

    result = apply(write_config, "--account", "dev_gamma", "--dry-run", config=TWO)

    assert json.loads(result.stdout)["exit_code"] == ExitCode.FAILURE, result.output
    states = {(row["target"], row["state"]) for row in rows(result)}
    assert states == {(TARGET, "ACCOUNT_MISSING"), (BETA, "ERROR")}


def test_an_interrupt_during_the_create_still_hands_the_token_over(
    write_config: WriteConfig, personal: Any
) -> None:
    """Ctrl-C while `CREATE USER` is out, after the delivery: the account may
    exist with the delivered password, so the token is handed over, the row
    is `outcome_unknown`, its hint names `account reset-password`, and the
    interrupt still ends the run."""
    personal["session"].create_error = KeyboardInterrupt()

    result = apply(write_config, "--account", ACCOUNT, config=JOURNALLED)

    assert result.exit_code == ExitCode.ABORTED, result.output
    (row,) = rows(result)
    assert (row["state"], row["outcome_unknown"]) == ("ERROR", True)
    assert row["delivered"] == "vault_wrapped"
    assert "account reset-password" in row["error"]["hint"]
    assert "user apply` again: it finishes" not in row["error"]["hint"]
    assert TOKEN in result.stderr
    assert TOKEN not in result.stdout, "the token reached the document"
    assert personal["journal"].read(record_at()) is not None


def test_a_stolen_lock_stops_the_run_with_exit_7(
    write_config: WriteConfig, personal: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Another run took the lock before the delivery: the run stops as
    `account reset-password` stops, exit 7, and nothing is delivered."""

    def taken(self: Any, key: Any) -> None:
        raise LockStolenError("somebody else holds it now", key=key)

    monkeypatch.setattr("sopuli.lock.manager.LockManager.check", taken)

    result = apply(write_config, "--account", ACCOUNT, config=JOURNALLED)

    loaded = json.loads(result.stdout)
    assert loaded["exit_code"] == ExitCode.LOCK_HELD, result.output
    assert "SOPULI-" in json.dumps(loaded["diagnostics"])
    assert "somebody else holds it now" in json.dumps(loaded["diagnostics"])
    assert personal["events"] == []
    assert personal["backend"].delivered == []
    # The account whose lock was lost has a row, so results[] covers the plan.
    (row,) = loaded["results"]
    assert (row["state"], row["changed"]) == ("NOT_ATTEMPTED", False)
    assert loaded["summary"]["total"] == len(loaded["plan"]["units"]) == 1


def test_a_grant_that_fails_after_the_create_still_hands_the_password_over(
    write_config: WriteConfig, personal: Any
) -> None:
    """UC-4 §6: the account exists and its owner holds its password."""
    personal["session"].grant_error = DriverError(
        "ORA-01031: insufficient privileges", code="ORA-01031"
    )

    result = apply(write_config, "--account", ACCOUNT, config=JOURNALLED)

    assert result.exit_code == ExitCode.FAILURE, result.output
    (row,) = rows(result)
    assert row["state"] == "ERROR"
    assert row["delivered"] == "vault_wrapped"
    assert TOKEN in result.stderr
    assert personal["journal"].read(record_at()) is not None


def test_created_password_not_expired(write_config: WriteConfig, personal: Any) -> None:
    """UC-2 §4.1: only the owner holds it, so the record says not expired."""
    result = apply(write_config, "--account", ACCOUNT, config=JOURNALLED)

    assert result.exit_code == ExitCode.SUCCESS, result.output
    stored = personal["journal"].read(record_at())
    assert stored is not None
    assert (stored.data["expired"], stored.data["seen"]) == (False, False)
    assert stored.data["delivery"]["method"] == "vault_wrapped"
    assert TOKEN not in json.dumps(stored.data)


def test_manual_delivery_refused_for_create(write_config: WriteConfig, personal: Any) -> None:
    """UC-4 §5.2: the seen path is not offered for a create, exit 9."""
    result = apply(write_config, "--account", ACCOUNT, config=MANUAL)

    assert result.exception is not None
    assert getattr(result.exception, "exit_code", None) == ExitCode.CONFIG_INVALID
    assert "manual" in str(result.exception)
    assert personal["events"] == []


def test_manual_delivery_is_fine_for_an_existing_account(
    write_config: WriteConfig, personal: Any
) -> None:
    personal["session"].accounts["DEV_ALPHA"] = converged(roles=())

    result = apply(write_config, "--account", ACCOUNT, config=MANUAL)

    assert result.exit_code == ExitCode.SUCCESS, result.output
    assert personal["events"] == ["grant", "default_role"]


def test_a_method_the_safety_settings_forbid_is_refused(
    write_config: WriteConfig, personal: Any
) -> None:
    result = apply(write_config, "--account", ACCOUNT, config=NOT_ALLOWED)

    assert result.exception is not None
    assert getattr(result.exception, "exit_code", None) == ExitCode.ABORTED
    assert "allowed_methods" in str(result.exception)
    assert personal["events"] == []


# ------------------------------------------------- the record and the lock ---


def test_record_written_and_lock_taken(write_config: WriteConfig, personal: Any) -> None:
    result = apply(write_config, "--account", ACCOUNT, config=JOURNALLED)

    assert result.exit_code == ExitCode.SUCCESS, result.output
    assert personal["journal"].read(record_at()) is not None
    records = ResetRecords(vault="vault-dev", prefix=PREFIX)
    key = record_lock_key(records, target=TARGET, account=ACCOUNT, product="oracle")
    held = personal["journal"].read(lock_path(key))
    assert held is not None, "no lock was taken"
    assert held.data["command"] == "user apply"


def test_no_reset_records_writes_nothing_and_warns(
    write_config: WriteConfig, personal: Any
) -> None:
    result = apply(write_config, "--account", ACCOUNT)

    assert result.exit_code == ExitCode.SUCCESS, result.output
    loaded = json.loads(result.stdout)
    assert "SOPULI-W024" in [one.get("code") for one in loaded["diagnostics"]]
    assert personal["journal"].read(record_at()) is None


def test_a_held_lock_stops_the_run_before_any_delivery(
    write_config: WriteConfig, personal: Any
) -> None:
    """UC-2 §3.3's lock, held by a reset of the same account: exit 7, and
    nothing is delivered or created. The lock path is the one a first run
    took, so the store's compare-and-set is set up as a real run sets it."""
    first = apply(write_config, "--account", "dev_beta", config=JOURNALLED)
    assert first.exit_code == ExitCode.SUCCESS, first.output
    personal["events"].clear()
    records = ResetRecords(vault="vault-dev", prefix=PREFIX)
    key = record_lock_key(records, target=TARGET, account="dev_beta", product="oracle")
    held = personal["journal"].read(lock_path(key))
    assert held is not None
    personal["journal"].write(
        lock_path(LockKey(store=key.store, path=key.path)),
        LockRecord.acquired(
            correlation_id="01JSOMEBODYELSE",
            command="account reset-password",
            holder=Holder(host="ci-runner-3", pid=8821, os_user="svc_sopuli"),
            now=utc_now(),
        ).to_dict(),
        cas=held.version,
    )
    personal["session"].accounts.pop("DEV_BETA")

    result = apply(write_config, "--account", "dev_beta", config=JOURNALLED)

    assert isinstance(result.exception, LockDeniedError), result.output
    assert json.loads(result.stdout)["exit_code"] == ExitCode.LOCK_HELD
    assert personal["events"] == []


# ---------------------------------------------------------- the dry run ---


def test_dry_run_personal_no_delivery_no_record(write_config: WriteConfig, personal: Any) -> None:
    """UC-4 §4: a dry run plans the create and names the method, and delivers
    nothing, writes no record and takes no lock."""
    result = apply(write_config, "--account", ACCOUNT, "--dry-run", config=JOURNALLED)

    assert result.exit_code == ExitCode.SUCCESS, result.output
    (row,) = rows(result)
    assert row["state"] == "ACCOUNT_MISSING"
    create = row["actions"][0]
    assert (create["kind"], create["applied"]) == ("create", False)
    assert "vault_wrapped" in create["detail"]
    assert personal["events"] == []
    assert personal["backend"].delivered == []
    assert personal["journal"].read(record_at()) is None
    records = ResetRecords(vault="vault-dev", prefix=PREFIX)
    key = record_lock_key(records, target=TARGET, account=ACCOUNT, product="oracle")
    assert personal["journal"].read(lock_path(key)) is None


def test_a_dry_run_refuses_manual_as_the_run_would(
    write_config: WriteConfig, personal: Any
) -> None:
    result = apply(write_config, "--account", ACCOUNT, "--dry-run", config=MANUAL)

    assert getattr(result.exception, "exit_code", None) == ExitCode.CONFIG_INVALID


# ------------------------------------------------------- an existing account ---


def test_existing_personal_account_roles_only(write_config: WriteConfig, personal: Any) -> None:
    personal["session"].accounts["DEV_ALPHA"] = converged(roles=())

    result = apply(write_config, "--account", ACCOUNT, config=JOURNALLED)

    assert result.exit_code == ExitCode.SUCCESS, result.output
    assert personal["events"] == ["grant", "default_role"]
    assert personal["session"].created == []
    assert personal["backend"].delivered == []
    (row,) = rows(result)
    assert (row["state"], row["changed"]) == ("IN_SYNC", True)
    assert "delivered" not in row
    assert personal["journal"].read(record_at()) is None


def test_a_second_run_draws_nothing_and_changes_nothing(
    write_config: WriteConfig, personal: Any
) -> None:
    """Invariant 9: the second run sees the account and its role."""
    first = apply(write_config, "--account", ACCOUNT, config=JOURNALLED)
    assert first.exit_code == ExitCode.SUCCESS, first.output
    personal["events"].clear()

    second = apply(write_config, "--account", ACCOUNT, config=JOURNALLED)

    assert second.exit_code == ExitCode.SUCCESS, second.output
    (row,) = rows(second)
    assert (row["state"], row["changed"]) == ("IN_SYNC", False)
    assert personal["events"] == []
    assert len(personal["backend"].delivered) == 1


def test_an_account_two_entries_with_roles_admit_is_refused(
    write_config: WriteConfig, personal: Any
) -> None:
    """`dev_alpha` is named by one entry and holds the other's `role:`."""
    held = (RoleGrantState("ACME_HAND_ROLE", True),)
    personal["session"].accounts["DEV_ALPHA"] = converged(roles=held)
    personal["session"].roles_of = {"DEV_ALPHA": ("ACME_HAND_ROLE",)}

    result = apply(write_config, "--account", ACCOUNT)

    assert getattr(result.exception, "exit_code", None) == ExitCode.UNSUPPORTED_CAPABILITY
    assert "more than one" in str(result.exception)
    assert personal["events"] == []


# ------------------------------------------------------- the review of #1758 ---


def test_a_create_the_server_refused_logs_in_nowhere(
    write_config: WriteConfig, personal: Any
) -> None:
    """A server error after the password crossed: the statement did not
    commit, so nothing is handed over or recorded, and SOPULI-W031 still
    names the unencrypted connection the password crossed."""
    refused = DriverError(
        "ORA-28003: password verification for the specified password failed", code="ORA-28003"
    )
    refused.password_sent = True
    personal["session"].create_error = refused

    result = apply(write_config, "--account", ACCOUNT, config=JOURNALLED)

    loaded = json.loads(result.stdout)
    (row,) = rows(result)
    assert row["state"] == "ERROR"
    assert "outcome_unknown" not in row
    assert "delivered" not in row
    assert TOKEN not in result.output
    assert personal["journal"].read(record_at()) is None
    assert "SOPULI-W031" in [one.get("code") for one in loaded["diagnostics"]]
    text = apply(write_config, "--account", ACCOUNT, config=JOURNALLED, json_out=False)
    assert "it logs in nowhere" in text.output
    assert "may log in nowhere" not in text.output


def test_an_account_another_run_created_gets_its_roles_and_no_password(
    write_config: WriteConfig, personal: Any
) -> None:
    """Missing at plan time, present when read again under the lock: nothing
    is delivered or created, and the roles converge as for an existing
    account."""
    personal["session"].appears_on = 2

    result = apply(write_config, "--account", ACCOUNT, config=JOURNALLED)

    assert result.exit_code == ExitCode.SUCCESS, result.output
    assert personal["events"] == ["grant", "default_role"]
    assert personal["backend"].delivered == []
    assert personal["session"].created == []
    (row,) = rows(result)
    assert (row["state"], row["changed"]) == ("IN_SYNC", True)
    create = row["actions"][0]
    assert (create["kind"], create["applied"]) == ("create", False)
    assert "not created" in create["detail"]
    assert "delivered" not in row
    assert personal["journal"].read(record_at()) is None


def test_an_interrupt_before_the_create_is_issued_is_not_unknown(
    write_config: WriteConfig, personal: Any
) -> None:
    """Ctrl-C during the delivery: no `CREATE USER` went out, so the outcome
    is known, nothing crossed, and nothing is handed over."""
    personal["backend"].fail = KeyboardInterrupt()

    result = apply(write_config, "--account", ACCOUNT, config=JOURNALLED)

    assert result.exit_code == ExitCode.ABORTED, result.output
    (row,) = rows(result)
    assert row["state"] == "ERROR"
    assert "outcome_unknown" not in row
    assert "may have run" not in json.dumps(row["actions"])
    assert "delivered" not in row
    assert personal["session"].created == []
    loaded = json.loads(result.stdout)
    assert "SOPULI-W031" not in [one.get("code") for one in loaded["diagnostics"]]


#: `dev_alpha` named on both targets, so one run creates it twice.
BOTH = TWO.replace("    targets: [appdb-alpha]\n", "")


def test_a_lock_stolen_after_a_create_exits_4(
    write_config: WriteConfig, personal: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The first target's account was created and handed over before the
    second target's lock was found taken: exit 4, not 7."""
    personal["sessions"][BETA] = PersonalSession(BETA, personal["events"])
    calls = {"n": 0}

    def check(self: Any, key: Any) -> None:
        calls["n"] += 1
        if calls["n"] > 1:
            raise LockStolenError("somebody else holds it now", key=key)

    monkeypatch.setattr("sopuli.lock.manager.LockManager.check", check)

    result = apply(
        write_config,
        "--account",
        ACCOUNT,
        config=BOTH + f"reset_records:\n  vault: vault-dev\n  prefix: {PREFIX}\n",
    )

    loaded = json.loads(result.stdout)
    assert loaded["exit_code"] == ExitCode.PARTIAL, result.output
    states = [(row["target"], row["state"]) for row in loaded["results"]]
    assert states == [(TARGET, "CREATED"), (BETA, "NOT_ATTEMPTED")]
    assert loaded["summary"]["total"] == 2
    assert personal["backend"].delivered != []


#: A `roles_exact` predicate that reaches only `appdb-beta`.
EXACT_ELSEWHERE = TWO.replace(
    "delivery:\n",
    "  - role: acme_other_role\n"
    "    roles: [acme_other_role]\n"
    "    roles_exact: true\n"
    "    targets: [appdb-beta]\n"
    "delivery:\n",
)


def test_the_intent_names_revoke_only_for_an_entry_this_run_reaches(
    write_config: WriteConfig, personal: Any
) -> None:
    """The plan as the config gives it, kept for a target a dry run could
    not reach: `revoke` only where an entry with `roles_exact` could declare
    the account on a target this run reaches."""
    personal["refuse"][TARGET] = DriverError("ORA-12541: no listener", code="ORA-12541")
    personal["refuse"][BETA] = DriverError("ORA-12541: no listener", code="ORA-12541")

    here = apply(
        write_config, "--account", ACCOUNT, "--target", TARGET, "--dry-run", config=EXACT_ELSEWHERE
    )
    there = apply(
        write_config, "--account", ACCOUNT, "--target", BETA, "--dry-run", config=EXACT_ELSEWHERE
    )

    (unit,) = json.loads(here.stdout)["plan"]["units"]
    assert "revoke" not in unit["intent"]
    assert "revoke" in json.loads(there.stdout)["plan"]["units"][0]["intent"]


def test_the_summary_counts_undeclared_rows_apart(write_config: WriteConfig, personal: Any) -> None:
    """`summary.not_declared` counts the informational rows, which `total`
    and `ok` leave out, and the closing line says so."""
    personal["sessions"][BETA] = ProvisionSession(BETA, accounts={ACCOUNT: converged()})

    result = apply(write_config, "--account", ACCOUNT, config=TWO)
    text = apply(write_config, "--account", "dev_beta", config=TWO, json_out=False)

    summary = json.loads(result.stdout)["summary"]
    assert (summary["total"], summary["ok"], summary["not_declared"]) == (1, 1, 1)
    assert summary["by_state"] == {"CREATED": 1, "UNDECLARED": 1}
    assert "1 of 1 accounts changed; 1 not declared" in text.stdout


# ------------------------------------------------ the second review of #1758 ---


def _server_error() -> DriverError:
    """A server's answer to a `CREATE USER` that carried the password."""
    refused = DriverError("ORA-00959: tablespace 'ACME_DATA' does not exist", code="ORA-00959")
    refused.password_sent = True
    return refused


def test_a_failed_create_whose_account_exists_took_effect(
    write_config: WriteConfig, personal: Any
) -> None:
    """The create raised, and a read finds the account: it took effect, so
    the owner holds the delivered password, which is handed over and
    recorded. Never "logs in nowhere"."""
    personal["session"].create_error = _server_error()
    personal["session"].commits_then_raises = True

    result = apply(write_config, "--account", ACCOUNT, config=JOURNALLED)

    (row,) = rows(result)
    assert (row["state"], row["changed"]) == ("ERROR", True)
    assert "outcome_unknown" not in row
    assert row["delivered"] == "vault_wrapped"
    create = row["actions"][0]
    assert (create["kind"], create["applied"]) == ("create", True)
    assert "account reset-password" not in row["error"]["hint"]
    assert "logs in nowhere" not in result.output
    assert TOKEN in result.stderr
    assert personal["journal"].read(record_at()) is not None


def test_a_failed_create_whose_account_is_missing_logs_in_nowhere(
    write_config: WriteConfig, personal: Any
) -> None:
    """The create raised, and a read finds no account: nothing took effect."""
    personal["session"].create_error = _server_error()

    result = apply(write_config, "--account", ACCOUNT, config=JOURNALLED, json_out=False)

    assert "it logs in nowhere" in result.output
    assert TOKEN not in result.output
    assert personal["journal"].read(record_at()) is None


def test_a_failed_create_that_cannot_be_read_again_is_unknown(
    write_config: WriteConfig, personal: Any
) -> None:
    """The create raised a server error, and the read after it fails: nobody
    can tell, so the row is `outcome_unknown` and the token is handed over."""
    personal["session"].create_error = _server_error()
    # The plan's read, the read under the lock, then the settling read.
    personal["session"].observe_error_on = 3

    result = apply(write_config, "--account", ACCOUNT, config=JOURNALLED)

    (row,) = rows(result)
    assert (row["state"], row["outcome_unknown"]) == ("ERROR", True)
    assert row["delivered"] == "vault_wrapped"
    assert "account reset-password" in row["error"]["hint"]
    assert TOKEN in result.stderr
    assert personal["journal"].read(record_at()) is not None


#: The `role:` entry admits accounts that hold the role the named entry
#: grants, so a created `dev_alpha` would be admitted twice.
OVERLAP = CONFIG.replace("  - role: acme_hand_role\n", "  - role: acme_read_role\n")


def test_a_create_a_predicate_would_also_admit_is_refused(
    write_config: WriteConfig, personal: Any
) -> None:
    """UC-4 §4: the next run would refuse the account as admitted by two
    entries, so this one refuses the create at plan time, naming both."""
    result = apply(write_config, "--account", ACCOUNT, config=OVERLAP)

    assert getattr(result.exception, "exit_code", None) == ExitCode.UNSUPPORTED_CAPABILITY
    said = str(result.exception)
    assert "acme_read_role" in said
    assert "dev_alpha" in said
    assert personal["events"] == []
    assert personal["backend"].delivered == []


def test_an_account_another_run_created_is_checked_before_it_is_changed(
    write_config: WriteConfig, personal: Any
) -> None:
    """Read again under the lock, the account exists, and the steps planned
    then need `ALTER USER`, which the run-as account lacks: `SKIPPED` with the
    reason, and nothing changes."""
    session = personal["session"]
    session.appears_on = 2
    session.capabilities = session.capabilities - {ACCOUNT_ALTERATION}

    result = apply(write_config, "--account", ACCOUNT, config=JOURNALLED)

    (row,) = rows(result)
    assert row["state"] == "SKIPPED"
    assert "ALTER USER" in json.dumps(row)
    assert personal["events"] == []
    assert personal["backend"].delivered == []


# ------------------------------------------------------- fix round 5, #1758 ---


def test_a_create_another_actor_beat_hands_nothing_over(
    write_config: WriteConfig, personal: Any
) -> None:
    """ORA-01920: another actor created the account between the read under
    the lock and the create, with a password this run did not set. Nothing is
    handed over or recorded, though a read now finds the account, and the
    hint sends the owner to `account reset-password`."""
    beaten = DriverError(
        "ORA-01920: user name 'DEV_ALPHA' conflicts with another user or role name",
        code="ORA-01920",
    )
    beaten.password_sent = True
    personal["session"].create_error = beaten
    personal["session"].commits_then_raises = True

    result = apply(write_config, "--account", ACCOUNT, config=JOURNALLED)

    (row,) = rows(result)
    assert row["state"] == "ERROR"
    assert "delivered" not in row
    assert "outcome_unknown" not in row
    assert "ORA-01920" in row["error"]["message"]
    assert "account reset-password" in row["error"]["hint"]
    assert TOKEN not in result.output
    assert personal["journal"].read(record_at()) is None
    personal["session"].accounts.pop("DEV_ALPHA")
    personal["session"].observes = 0
    text = apply(write_config, "--account", ACCOUNT, config=JOURNALLED, json_out=False)
    assert "a password this run did not set" in text.output


def test_a_lost_lock_keeps_an_undeclared_row_informational(
    write_config: WriteConfig, personal: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The run stops on the first target's lock. The second target's account,
    which only a predicate could admit and is missing, keeps its
    informational row rather than `NOT_ATTEMPTED`."""

    def taken(self: Any, key: Any) -> None:
        raise LockStolenError("somebody else holds it now", key=key)

    monkeypatch.setattr("sopuli.lock.manager.LockManager.check", taken)

    result = apply(
        write_config,
        "--account",
        ACCOUNT,
        config=TWO + f"reset_records:\n  vault: vault-dev\n  prefix: {PREFIX}\n",
    )

    loaded = json.loads(result.stdout)
    states = {(row["target"], row["state"]) for row in loaded["results"]}
    assert states == {(TARGET, "NOT_ATTEMPTED"), (BETA, "ACCOUNT_MISSING")}
    summary = loaded["summary"]
    assert (summary["total"], summary["not_declared"]) == (1, 1)
    assert loaded["exit_code"] == ExitCode.LOCK_HELD
    # Each row says why, as a `none` action.
    reasons = {row["target"]: row["actions"] for row in loaded["results"]}
    assert reasons[TARGET][0]["kind"] == "none"
    assert "not attempted" in reasons[TARGET][0]["detail"]
    assert reasons[BETA][0]["kind"] == "none"
    assert "admits existing accounts only" in reasons[BETA][0]["detail"]


def test_a_skipped_re_plan_reports_its_findings(write_config: WriteConfig, personal: Any) -> None:
    """The account another run created holds the declared role in two
    spellings: `SKIPPED`, with the ambiguity in `provision_findings`."""
    session = personal["session"]
    session.appears_on = 2
    session.appears_as = converged(
        roles=(
            RoleGrantState("ACME_READ_ROLE", True),
            RoleGrantState("acme_read_role", True),
        )
    )

    result = apply(write_config, "--account", ACCOUNT, config=JOURNALLED)

    (row,) = rows(result)
    assert row["state"] == "SKIPPED"
    assert "AMBIGUOUS_ROLE" in [one["code"] for one in row["provision_findings"]]
    assert personal["events"] == []


# ------------------------------------------------- the final review, #1749 ---


def test_a_role_named_like_a_personal_account_refuses_at_plan_time(
    write_config: WriteConfig, personal: Any
) -> None:
    """A role holds the account's name, so `CREATE USER` would fail with
    ORA-01920 every run after a fresh delivery: refused at plan time, exit 5,
    before anything is delivered."""
    personal["session"].role_names = frozenset({"DEV_ALPHA"})

    result = apply(write_config, "--account", ACCOUNT, config=JOURNALLED)

    assert getattr(result.exception, "exit_code", None) == ExitCode.UNSUPPORTED_CAPABILITY
    assert "a role of that name exists" in str(result.exception)
    assert personal["events"] == []
    assert personal["backend"].delivered == []


def test_ora_01920_with_no_account_logs_in_nowhere(
    write_config: WriteConfig, personal: Any
) -> None:
    """ORA-01920 where a read then finds no account: nobody beat the create
    (a role holds the name), so the delivered value logs in nowhere, nothing
    is handed over or recorded, and the row does not say another actor
    created it."""
    clash = DriverError(
        "ORA-01920: user name 'DEV_ALPHA' conflicts with another user or role name",
        code="ORA-01920",
    )
    clash.password_sent = True
    personal["session"].create_error = clash

    result = apply(write_config, "--account", ACCOUNT, config=JOURNALLED, json_out=False)

    assert "it logs in nowhere" in result.output
    assert "created by another actor" not in result.output
    assert TOKEN not in result.output
    assert personal["journal"].read(record_at()) is None


# ------------------------------------------------------ PostgreSQL, #1764 ---

#: The target is a PostgreSQL cluster, under the same name, so the fixtures
#: serve it (UC-4 §7.2).
POSTGRES = JOURNALLED.replace(
    "    type: oracle\n    environment: dev\n    dsn: db-alpha.example.com:1521/ALPHA\n",
    "    type: postgresql\n    environment: dev\n    dsn: db-alpha.example.com:5432\n"
    "    postgres: { database: acme }\n",
)


def pg_record_at(account: str = ACCOUNT) -> str:
    records = ResetRecords(vault="vault-dev", prefix=PREFIX)
    return record_path(records, target=TARGET, account=account, product="postgresql")


def test_a_postgresql_personal_account_is_created(write_config: WriteConfig, personal: Any) -> None:
    """UC-4 §5.2 on PostgreSQL: deliver, create, grant, record, in that order."""
    assert "type: postgresql" in POSTGRES

    result = apply(write_config, "--account", ACCOUNT, config=POSTGRES)

    assert result.exit_code == ExitCode.SUCCESS, result.output
    (row,) = rows(result)
    assert (row["state"], row["changed"], row["delivered"]) == ("CREATED", True, "vault_wrapped")
    assert personal["events"] == ["deliver", "create", "grant"]
    assert personal["journal"].read(pg_record_at()) is not None


def test_a_postgresql_create_another_actor_beat_hands_nothing_over(
    write_config: WriteConfig, personal: Any
) -> None:
    """`42710` is PostgreSQL's answer to a `CREATE ROLE` whose name a role
    has: with a read that finds the account, another actor created it after
    the read under the lock, as ORA-01920 says on Oracle (UC-4 §6)."""
    beaten = DriverError('42710: role "dev_alpha" already exists', code="42710")
    beaten.password_sent = True
    personal["session"].create_error = beaten
    personal["session"].commits_then_raises = True

    result = apply(write_config, "--account", ACCOUNT, config=POSTGRES)

    (row,) = rows(result)
    assert row["state"] == "ERROR"
    assert "delivered" not in row
    assert "42710" in row["error"]["message"]
    assert "does not hold its password" in row["error"]["hint"]
    assert TOKEN not in result.output
    assert personal["journal"].read(pg_record_at()) is None


def test_ora_01920_is_not_postgresqls_name_conflict(
    write_config: WriteConfig, personal: Any
) -> None:
    """Each product's own code: on PostgreSQL an ORA- code says nothing about
    another actor, so a create that took effect is settled by the read."""
    other = DriverError("ORA-01920: not this product's code", code="ORA-01920")
    other.password_sent = True
    personal["session"].create_error = other
    personal["session"].commits_then_raises = True

    result = apply(write_config, "--account", ACCOUNT, config=POSTGRES)

    (row,) = rows(result)
    assert row["delivered"] == "vault_wrapped"
    assert "does not hold its password" not in row["error"]["hint"]
    assert personal["journal"].read(pg_record_at()) is not None


@pytest.mark.parametrize(("config", "stored"), [(JOURNALLED, "DEV_ALPHA"), (POSTGRES, "dev_alpha")])
def test_a_store_that_keeps_the_database_name_gets_the_created_spelling(
    write_config: WriteConfig, personal: Any, config: str, stored: str
) -> None:
    """`vault_path` writes under the name the database stores: upper case on
    Oracle, and lower case on PostgreSQL, where the create gives it (#1759)."""
    personal["backend"].stored_name = True

    result = apply(write_config, "--account", ACCOUNT, config=config)

    assert result.exit_code == ExitCode.SUCCESS, result.output
    assert [account for account, _ in personal["backend"].delivered] == [stored]


@pytest.mark.parametrize(
    ("product", "spelled"),
    [
        ("oracle", "DEV_ÄLPHA"),
        ("postgresql", "dev_Älpha"),
        ("mysql", "Dev_Älpha"),
    ],
)
def test_created_name_folds_as_the_product_does(product: str, spelled: str) -> None:
    """PostgreSQL folds `A` to `Z` only, as the driver creates the role."""
    assert user_apply.created_name("Dev_Älpha", product) == spelled


# ----------------------------------------------------------- MySQL, #1777 ---

MY_ACCOUNT = "dev_alpha@%"

#: The target is a MySQL server, under the same name, so the fixtures serve
#: it. Each account and role names its host (UC-4 §7.3).
MYSQL = (
    JOURNALLED.replace(
        "    type: oracle\n    environment: dev\n    dsn: db-alpha.example.com:1521/ALPHA\n",
        "    type: mysql\n    environment: dev\n    dsn: db-alpha.example.com:3306\n",
    )
    .replace("[dev_alpha, dev_beta]", "['dev_alpha@%', 'dev_beta@%']")
    .replace("[acme_read_role]", "['acme_read_role@%']")
    .replace("role: acme_hand_role", "role: 'acme_hand_role@%'")
)


def my_record_at(account: str = MY_ACCOUNT) -> str:
    records = ResetRecords(vault="vault-dev", prefix=PREFIX)
    return record_path(records, target=TARGET, account=account, product="mysql")


def test_a_mysql_personal_account_is_created(write_config: WriteConfig, personal: Any) -> None:
    """UC-4 §5.2 on MySQL: deliver, create, grant, record, in that order."""
    assert "type: mysql" in MYSQL

    result = apply(write_config, "--account", MY_ACCOUNT, config=MYSQL)

    assert result.exit_code == ExitCode.SUCCESS, result.output
    (row,) = rows(result)
    assert (row["state"], row["changed"], row["delivered"]) == ("CREATED", True, "vault_wrapped")
    assert personal["events"] == ["deliver", "create", "grant"]
    assert personal["journal"].read(my_record_at()) is not None


def test_a_mysql_role_rule_grants_to_an_existing_member(
    write_config: WriteConfig, personal: Any
) -> None:
    """A `role:` rule admits an existing account that holds its role, and
    `user apply` grants it the rule's roles. Nothing is drawn or delivered."""
    member = "dev_gamma@%"
    personal["session"].accounts[member.upper()] = converged(roles=())
    personal["session"].roles_of[member.upper()] = ("acme_hand_role@%",)

    result = apply(write_config, "--account", member, config=MYSQL)

    assert result.exit_code == ExitCode.SUCCESS, result.output
    (row,) = rows(result)
    assert (row["state"], row["changed"]) == ("IN_SYNC", True)
    assert personal["events"] == ["grant", "default_role"]
    assert personal["backend"].delivered == []


def test_a_mysql_create_another_actor_beat_hands_nothing_over(
    write_config: WriteConfig, personal: Any
) -> None:
    """`1396` is MySQL's answer to a `CREATE USER` whose account exists
    (#1774): with a read that finds the account, another actor created it
    after the read under the lock (UC-4 §6)."""
    beaten = DriverError("1396 (HY000): Operation CREATE USER failed for 'dev_alpha'@'%'")
    beaten.code = "1396"
    beaten.password_sent = True
    personal["session"].create_error = beaten
    personal["session"].commits_then_raises = True

    result = apply(write_config, "--account", MY_ACCOUNT, config=MYSQL)

    (row,) = rows(result)
    assert row["state"] == "ERROR"
    assert "delivered" not in row
    assert "1396" in row["error"]["message"]
    assert "does not hold its password" in row["error"]["hint"]
    assert TOKEN not in result.output
    assert personal["journal"].read(my_record_at()) is None


@pytest.mark.parametrize("code", ["ORA-01920", "42710"])
def test_another_products_code_is_not_mysqls_name_conflict(
    write_config: WriteConfig, personal: Any, code: str
) -> None:
    """Each product's own code: on MySQL another product's code says nothing
    about another actor, so a create that took effect is settled by the read."""
    other = DriverError(f"{code}: not this product's code", code=code)
    other.password_sent = True
    personal["session"].create_error = other
    personal["session"].commits_then_raises = True

    result = apply(write_config, "--account", MY_ACCOUNT, config=MYSQL)

    (row,) = rows(result)
    assert row["delivered"] == "vault_wrapped"
    assert "does not hold its password" not in row["error"]["hint"]
    assert personal["journal"].read(my_record_at()) is not None


def test_a_mysql_store_that_keeps_the_database_name_gets_user_at_host(
    write_config: WriteConfig, personal: Any
) -> None:
    """`vault_path` writes under the name the server stores, the config's
    spelling `user@host` (UC-2 §6.6)."""
    personal["backend"].stored_name = True

    result = apply(
        write_config,
        "--account",
        "Dev_Alpha@%",
        config=MYSQL.replace("'dev_alpha@%'", "'Dev_Alpha@%'"),
    )

    assert result.exit_code == ExitCode.SUCCESS, result.output
    assert [account for account, _ in personal["backend"].delivered] == ["Dev_Alpha@%"]


def test_created_name_folds_a_mysql_host_only() -> None:
    """MySQL keeps the user part as typed and stores the host in lower case
    (measured on 8.4.13), the name a later reset reads."""
    assert (
        user_apply.created_name("Dev_Alpha@MyHost.Example.COM", "mysql")
        == "Dev_Alpha@myhost.example.com"
    )


# --------------------------------------------------------- MariaDB, #1789 ---

#: The target is a MariaDB server, under the same name, so the fixtures serve
#: it. Each account names its host, a role does not, and the named entry gives
#: the plugin a create needs (UC-4 §7.4).
MARIADB = (
    JOURNALLED.replace(
        "    type: oracle\n    environment: dev\n    dsn: db-alpha.example.com:1521/ALPHA\n",
        "    type: mariadb\n    environment: dev\n    dsn: db-alpha.example.com:3306\n",
    )
    .replace("[dev_alpha, dev_beta]", "['dev_alpha@%', 'dev_beta@%']")
    .replace(
        "['dev_alpha@%', 'dev_beta@%']\n    roles: [acme_read_role]\n",
        "['dev_alpha@%', 'dev_beta@%']\n    roles: [acme_read_role]\n"
        "    mariadb: { plugin: ed25519 }\n",
    )
)


def maria_record_at(account: str = MY_ACCOUNT) -> str:
    records = ResetRecords(vault="vault-dev", prefix=PREFIX)
    return record_path(records, target=TARGET, account=account, product="mariadb")


def test_a_mariadb_personal_account_is_created_with_the_entrys_plugin(
    write_config: WriteConfig, personal: Any
) -> None:
    """UC-4 §5.2 on MariaDB: deliver, create, grant, record, in that order,
    and the create is given the entry's `mariadb.plugin`."""
    assert "type: mariadb" in MARIADB
    assert "plugin: ed25519" in MARIADB

    result = apply(write_config, "--account", MY_ACCOUNT, config=MARIADB)

    assert result.exit_code == ExitCode.SUCCESS, result.output
    (row,) = rows(result)
    assert (row["state"], row["changed"], row["delivered"]) == ("CREATED", True, "vault_wrapped")
    assert personal["events"][:3] == ["deliver", "create", "grant"]
    assert [one.plugin for one in personal["session"].created_desired] == ["ed25519"]
    assert personal["journal"].read(maria_record_at()) is not None


def test_a_mariadb_role_rule_grants_to_an_existing_member(
    write_config: WriteConfig, personal: Any
) -> None:
    """A `role:` rule, its role named alone, admits an existing account that
    holds it, and `user apply` grants it the rule's roles. Nothing is drawn or
    delivered, so the rule needs no plugin."""
    member = "dev_gamma@%"
    personal["session"].accounts[member.upper()] = converged(roles=())
    personal["session"].roles_of[member.upper()] = ("acme_hand_role",)

    result = apply(write_config, "--account", member, config=MARIADB)

    assert result.exit_code == ExitCode.SUCCESS, result.output
    (row,) = rows(result)
    assert (row["state"], row["changed"]) == ("IN_SYNC", True)
    assert personal["events"][0] == "grant"
    assert personal["backend"].delivered == []


@pytest.mark.parametrize(
    ("config", "role", "refusal"),
    [
        (
            MYSQL,
            "acme_hand_role@%",
            MandatoryRoleError("acme_hand_role@%", through="acme_hand_role@%", target="dev"),
        ),
        (
            MARIADB,
            "acme_hand_role",
            PublicRoleError("acme_hand_role", through="acme_hand_role", target="dev"),
        ),
    ],
    ids=["mysql", "mariadb"],
)
def test_a_role_rule_every_account_holds_refuses_the_run(
    write_config: WriteConfig, personal: Any, config: str, role: str, refusal: DriverError
) -> None:
    """A `role:` entry whose role every account holds would admit every
    account on the server: a mandatory role on MySQL, one PUBLIC reaches on
    MariaDB. `user apply` refuses it at plan time, exit 9, as UC-2's verbs do,
    and changes nothing (#1816)."""
    member = "dev_gamma@%"
    personal["session"].accounts[member.upper()] = converged(roles=())
    personal["session"].resolve_error = refusal

    result = apply(write_config, "--account", member, config=config)

    assert result.exception is refusal, result.output
    assert refusal.exit_code == ExitCode.CONFIG_INVALID
    assert json.loads(result.output)["exit_code"] == ExitCode.CONFIG_INVALID
    assert "every account" in message(result)
    assert personal["session"].resolved == [role]
    assert personal["events"] == []
    assert personal["session"].applied == []
    assert personal["backend"].delivered == []


def test_a_mariadb_create_another_actor_beat_hands_nothing_over(
    write_config: WriteConfig, personal: Any
) -> None:
    """`1396` is MariaDB's answer to a `CREATE USER` whose account exists
    (#1786, UA4): with a read that finds the account, another actor created it
    after the read under the lock (UC-4 §6)."""
    beaten = DriverError("1396 (HY000): Operation CREATE USER failed for 'dev_alpha'@'%'")
    beaten.code = "1396"
    beaten.password_sent = True
    personal["session"].create_error = beaten
    personal["session"].commits_then_raises = True

    result = apply(write_config, "--account", MY_ACCOUNT, config=MARIADB)

    (row,) = rows(result)
    assert row["state"] == "ERROR"
    assert "delivered" not in row
    assert "1396" in row["error"]["message"]
    assert "does not hold its password" in row["error"]["hint"]
    assert TOKEN not in result.output
    assert personal["journal"].read(maria_record_at()) is None


def test_a_mariadb_store_that_keeps_the_database_name_gets_the_folded_host(
    write_config: WriteConfig, personal: Any
) -> None:
    """`vault_path` writes under the name the server stores: the user part as
    the config spells it, the host in lower case (#1786, UA5)."""
    personal["backend"].stored_name = True

    result = apply(
        write_config,
        "--account",
        "Dev_Alpha@MyHost.Example.COM",
        config=MARIADB.replace("'dev_alpha@%'", "'Dev_Alpha@MyHost.Example.COM'"),
    )

    assert result.exit_code == ExitCode.SUCCESS, result.output
    assert [account for account, _ in personal["backend"].delivered] == [
        "Dev_Alpha@myhost.example.com"
    ]


# ------------------------------------------------------ SQL Server, #1795 ---

#: The target is a SQL Server instance, under the same name, so the fixtures
#: serve it. Both entries list the database their roles are granted in, and
#: the named entry declares expiration on (UC-4 §7.5).
MSSQL = (
    JOURNALLED.replace(
        "    type: oracle\n    environment: dev\n    dsn: db-alpha.example.com:1521/ALPHA\n",
        "    type: mssql\n    environment: dev\n    dsn: db-alpha.example.com:1433\n",
    )
    .replace(
        "  - accounts: [dev_alpha, dev_beta]\n    roles: [acme_read_role]\n",
        "  - accounts: [dev_alpha, dev_beta]\n    roles: [acme_read_role]\n"
        "    mssql: { databases: [acme], check_expiration: true }\n",
    )
    .replace(
        "  - role: acme_hand_role\n    roles: [acme_read_role]\n",
        "  - role: acme_hand_role\n    roles: [acme_read_role]\n    mssql: { databases: [acme] }\n",
    )
)


def ms_record_at(account: str = ACCOUNT) -> str:
    records = ResetRecords(vault="vault-dev", prefix=PREFIX)
    return record_path(records, target=TARGET, account=account, product="mssql")


def _ms_login(*, roles: tuple[RoleGrantState, ...], policy: bool, expiration: bool) -> Any:
    """A login with a user in `acme`, and the flags given."""
    return converged(
        roles=roles,
        default_tablespace=None,
        temporary_tablespace=None,
        quotas=(),
        maintained_roles=frozenset(),
        profile=None,
        default_role_step=False,
        spelling_exact=False,
        users=frozenset({"ACME"}),
        check_policy=policy,
        check_expiration=expiration,
        must_change=False,
    )


def test_a_sql_server_personal_login_is_created_with_its_databases_and_flags(
    write_config: WriteConfig, personal: Any
) -> None:
    """UC-4 §5.2 on SQL Server: deliver, create, grant, record. The create
    gets the entry's databases and flags, and its role is keyed by database."""
    assert "type: mssql" in MSSQL

    result = apply(write_config, "--account", ACCOUNT, config=MSSQL)

    assert result.exit_code == ExitCode.SUCCESS, result.output
    (row,) = rows(result)
    assert (row["state"], row["changed"], row["delivered"]) == ("CREATED", True, "vault_wrapped")
    assert personal["events"][:2] == ["deliver", "create"]
    (created,) = personal["session"].created_desired
    assert created.databases == ("acme",)
    assert (created.check_policy, created.check_expiration) == (True, True)
    assert created.roles == frozenset({"acme.acme_read_role"})
    assert personal["journal"].read(ms_record_at()) is not None
    # The plan's read and the read under the lock each name the databases,
    # which SQL Server's session requires.
    assert personal["session"].observed_databases == [("acme",), ("acme",)]


def test_a_named_sql_server_login_gets_the_entrys_flags(
    write_config: WriteConfig, personal: Any
) -> None:
    """An entry that names its accounts declares the flags, and every run
    compares an existing login's with them (UC-4 §7.5)."""
    personal["session"].accounts[ACCOUNT.upper()] = _ms_login(
        roles=(RoleGrantState("acme.ACME_READ_ROLE", True),), policy=True, expiration=False
    )

    result = apply(write_config, "--account", ACCOUNT, config=MSSQL)

    assert result.exit_code == ExitCode.SUCCESS, result.output
    (row,) = rows(result)
    assert (row["state"], row["changed"]) == ("IN_SYNC", True)
    assert personal["events"] == ["attribute"]
    assert personal["backend"].delivered == []


def _reset_left_the_policy_off(personal: Any, **record: Any) -> None:
    """The login as an unseen reset left it, policy off, and UC-2's record of
    it, as that reset wrote it (``02-mssql-privileges.md`` §6.3)."""
    personal["session"].accounts[ACCOUNT.upper()] = _ms_login(
        roles=(RoleGrantState("acme.ACME_READ_ROLE", True),), policy=False, expiration=False
    )
    personal["journal"].write(ms_record_at(), {"account": ACCOUNT, **record}, cas=None)


def test_a_login_whose_flags_a_reset_recorded_is_held(
    write_config: WriteConfig, personal: Any
) -> None:
    """UC-2's next reset sets the recorded flags back itself, so `user apply`
    sets none under it, and reports POLICY_FLAGS_HELD (UC-4 §7.5)."""
    _reset_left_the_policy_off(
        personal,
        target=TARGET,
        policy_flags=PolicyFlags(check_policy=True, check_expiration=False).to_record(),
    )

    for args in (("--dry-run",), ()):
        result = apply(write_config, "--account", ACCOUNT, *args, config=MSSQL)

        assert result.exit_code == ExitCode.SUCCESS, result.output
        (row,) = rows(result)
        assert row["provision_findings"] == [
            {"code": "POLICY_FLAGS_HELD", "subject": "policy_flags"}
        ]
        assert row["changed"] is False
    assert personal["events"] == []
    # Read, never written.
    assert personal["journal"].read(ms_record_at()).data["policy_flags"] == {
        "check_policy": True,
        "check_expiration": False,
    }


def test_recorded_flags_on_a_login_whose_policy_reads_on_hold_nothing(
    write_config: WriteConfig, personal: Any
) -> None:
    """A reset that recorded the flags and stopped before its change left the
    policy on, and the next reset reads the login rather than the record, so
    the run compares the flags as usual."""
    _reset_left_the_policy_off(
        personal,
        target=TARGET,
        policy_flags=PolicyFlags(check_policy=True, check_expiration=False).to_record(),
    )
    personal["session"].accounts[ACCOUNT.upper()] = _ms_login(
        roles=(RoleGrantState("acme.ACME_READ_ROLE", True),), policy=True, expiration=False
    )

    result = apply(write_config, "--account", ACCOUNT, config=MSSQL)

    assert result.exit_code == ExitCode.SUCCESS, result.output
    (row,) = rows(result)
    assert "provision_findings" not in row
    assert personal["events"] == ["attribute"]


def test_a_reset_record_with_no_flags_holds_nothing(
    write_config: WriteConfig, personal: Any
) -> None:
    """A reset that set the flags back keeps none in its record, so the run
    compares them as usual."""
    _reset_left_the_policy_off(personal, target=TARGET)

    result = apply(write_config, "--account", ACCOUNT, config=MSSQL)

    assert result.exit_code == ExitCode.SUCCESS, result.output
    (row,) = rows(result)
    assert "provision_findings" not in row
    assert personal["events"] == ["attribute"]


def test_a_reset_record_of_the_wrong_shape_refuses_the_run(
    write_config: WriteConfig, personal: Any
) -> None:
    """It may be the only copy of the login's flags, so nothing is guessed:
    the run is refused, exit 1, and nothing changes."""
    _reset_left_the_policy_off(personal, target=TARGET, policy_flags={"check_policy": "yes"})

    result = apply(write_config, "--account", ACCOUNT, config=MSSQL)

    assert json.loads(result.stdout)["exit_code"] == ExitCode.FAILURE, result.output
    assert "policy flags" in message(result)
    assert personal["events"] == []


def test_a_role_rule_grants_its_roles_and_leaves_the_flags_alone(
    write_config: WriteConfig, personal: Any
) -> None:
    """A `role:` entry gets roles only: the login it admits keeps its flags,
    which differ from the server's defaults here (UC-4 §7.5, #1795)."""
    member = "dev_gamma"
    personal["session"].accounts[member.upper()] = _ms_login(roles=(), policy=True, expiration=True)
    personal["session"].roles_of[member.upper()] = ("acme_hand_role",)

    result = apply(write_config, "--account", member, config=MSSQL)

    assert result.exit_code == ExitCode.SUCCESS, result.output
    (row,) = rows(result)
    assert (row["state"], row["changed"]) == ("IN_SYNC", True)
    assert personal["events"] == ["grant"]
    assert personal["backend"].delivered == []
    # No entry names the login, so the first read asks only whether it
    # exists; the plan reads it again in the databases the entry lists.
    assert personal["session"].observed_databases == [(), ("acme",)]
    assert personal["session"].resolved == ["acme_hand_role"]


def test_a_run_as_login_that_cannot_read_the_server_roles_is_refused(
    write_config: WriteConfig, personal: Any
) -> None:
    """Every login would read as holding no server role, so no `role:` rule
    would admit one: the plan refuses the target, exit 5, and names the grant
    the run-as login needs (invariant 4)."""
    personal["session"].resolve_error = UnsupportedCapabilityError(
        "role_lookup", target=TARGET, hint="the tool login cannot see every server role"
    )

    result = apply(write_config, "--account", "dev_gamma", config=MSSQL)

    refused = json.loads(result.stdout)
    assert refused["exit_code"] == ExitCode.UNSUPPORTED_CAPABILITY, result.output
    assert "GRANT VIEW ANY DEFINITION to the run-as login" in refused["error"]["hint"]
    assert personal["events"] == []


def test_a_sql_server_create_another_actor_beat_hands_nothing_over(
    write_config: WriteConfig, personal: Any
) -> None:
    """`15025` is SQL Server's answer to a `CREATE LOGIN` whose name a
    principal has (#1791): with a read that finds the login, another actor
    created it after the read under the lock (UC-4 §6)."""
    beaten = DriverError("15025: The server principal 'dev_alpha' already exists.", code="15025")
    beaten.password_sent = True
    personal["session"].create_error = beaten
    personal["session"].commits_then_raises = True

    result = apply(write_config, "--account", ACCOUNT, config=MSSQL)

    (row,) = rows(result)
    assert row["state"] == "ERROR"
    assert "delivered" not in row
    assert "15025" in row["error"]["message"]
    assert "does not hold its password" in row["error"]["hint"]
    assert TOKEN not in result.output
    assert personal["journal"].read(ms_record_at()) is None
    assert len(personal["session"].observed_databases) == personal["session"].observes


def test_a_killed_session_leaves_a_sql_server_create_unknown(
    write_config: WriteConfig, personal: Any
) -> None:
    """A `KILL` answers `596`, after which the session reads nothing: the
    login may exist, so the delivered password is handed over."""
    killed = DriverError(
        "596: Cannot continue the execution because the session is in the kill state.",
        code="596",
    )
    killed.password_sent = True
    personal["session"].create_error = killed

    result = apply(write_config, "--account", ACCOUNT, config=MSSQL)

    (row,) = rows(result)
    assert row["state"] == "ERROR"
    assert row["delivered"] == "vault_wrapped"
    # The plan's read and the read under the lock; none after the create.
    assert personal["session"].observes == 2
