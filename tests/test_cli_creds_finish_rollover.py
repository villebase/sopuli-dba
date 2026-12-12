"""``sopuli creds finish-rollover`` end to end, without a database.

Same arrangement as ``tests/test_cli_creds_apply.py``: in-process through
``CliRunner``, the vault a :class:`~sopuli.store.MemoryStore` and the driver a
fake session.

The property carrying this file is that **the statement is issued only where it
was decided to be safe**, and it is asserted on what the fake session recorded
rather than on what the run printed -- a command can report `PENDING_APPLY` and
still have closed the window.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner, Result
from jsonschema import Draft202012Validator

from sopuli import check
from sopuli import finish_rollover as windows
from sopuli.admin import Resolved
from sopuli.cli import cli
from sopuli.config.model import Vault
from sopuli.config.targets import EXTERNAL
from sopuli.driver.protocol import (
    EXPIRE_PASSWORD,
    FAIL,
    PASS,
    PASSWORD_ROLLOVER,
    PASSWORD_VALUE,
    SKIPPED,
    UNAVAILABLE,
    VERIFY_LOGIN,
    ChangeResult,
    Credential,
    Scope,
    UserState,
    VerifyResult,
)
from sopuli.exit_codes import ExitCode
from sopuli.output.document import SCHEMA_VERSION
from sopuli.secrets import Secret
from sopuli.store import MemoryStore, SecretStore

RUN_SCHEMA = (
    Path(__file__).resolve().parents[1]
    / "docs"
    / "schemas"
    / f"sopuli-run-{SCHEMA_VERSION}.schema.json"
)

CONFIG = """\
version: 1
vaults:
  vault-prod:
    type: hashicorp
    addr: https://vault-prod.example.com:8200
targets:
  - name: appdb-alpha
    type: oracle
    dsn: db-prod.example.com:1521/alpha.pdb.example.com
    environment: prod
    labels: { env: prod, tenant: alpha }
    vault: vault-prod
  - name: appdb-beta
    type: oracle
    dsn: db-prod.example.com:1521/beta.pdb.example.com
    environment: prod
    labels: { env: prod, tenant: beta }
    vault: vault-prod
applications:
  - name: acme
    accounts: [acme_web_user]
    secret_template: "apps/acme/{target}#DB_CREDENTIALS/{account}"
"""

LIVE = "Correct-Horse-Battery-9"
STAGED = "Vertical-Anchor-Marble-4"


@pytest.fixture
def runner() -> CliRunner:
    return CliRunner()


@pytest.fixture
def validator() -> Draft202012Validator:
    return Draft202012Validator(json.loads(RUN_SCHEMA.read_text(encoding="utf-8")))


class FakeSession:
    """One target's answers, and a record of what it was asked to do.

    ``closed`` is the assertion that matters: every test about an account this
    verb leaves alone checks that no statement reached the database, because a
    row saying `PENDING_APPLY` beside a window that was closed anyway is exactly
    the bug worth catching.
    """

    def __init__(
        self,
        users: Mapping[str, UserState | None],
        answers: Mapping[str, VerifyResult],
        *,
        capabilities: frozenset[str],
        already_closed: bool = False,
    ) -> None:
        self.users = dict(users)
        self.answers = dict(answers)
        self.capabilities = capabilities
        self.already_closed = already_closed
        self.attempts: list[str] = []
        self.budgets: list[int] = []
        self.closed: list[str] = []
        #: The ``current`` each `finish_rollover` was given, revealed (#1271).
        self.kept: list[str | None] = []

    def scope(self) -> Scope:
        return Scope(type="pdb", container="ALPHA", read_write=True, capabilities=self.capabilities)

    def describe_user(self, account: str) -> UserState | None:
        found = self.users.get(account.upper())
        if found is None:
            return None
        return replace(found, rollover_active=found.rollover_active and not self.already_closed)

    def verify_password(
        self,
        account: str,
        secret: Secret,
        *,
        method: str = VERIFY_LOGIN,
        lockout_margin: int = 2,
        attempts: int = 1,
        for_check: bool = False,
    ) -> VerifyResult:
        self.attempts.append(account.upper())
        self.budgets.append(attempts)
        return self.answers.get(account.upper(), VerifyResult(VERIFY_LOGIN, PASS, latency_ms=8))

    def finish_rollover(self, account: str, *, current: Secret | None = None) -> ChangeResult:
        self.kept.append(None if current is None else current.reveal())
        if self.already_closed:
            return ChangeResult(changed=False, detail="no rollover window is open")
        self.closed.append(account.upper())
        return ChangeResult(changed=True, detail="rollover window ended")

    def close(self) -> None:
        return None


def in_rollover(name: str = "ACME_WEB_USER", **fields: Any) -> UserState:
    ends_at = datetime.now(UTC) + timedelta(minutes=41)
    return UserState(
        **{
            "name": name,
            "status": "OPEN & IN ROLLOVER",
            "profile": "APP_PROFILE",
            "rollover_active": True,
            "rollover_enabled": True,
            "rollover_time": "1",
            "rollover_ends_at": ends_at,
            **fields,
        }
    )


def quiet(name: str = "ACME_WEB_USER") -> UserState:
    """An account with no window open, which is the ordinary night."""
    return UserState(name=name, status="OPEN", profile="DEFAULT", rollover_active=False)


Harness = Callable[..., dict[str, Any]]


@pytest.fixture
def estate(monkeypatch: pytest.MonkeyPatch) -> Harness:
    def install(
        *,
        documents: Mapping[str, dict[str, Any]] | None = None,
        users: Mapping[str, UserState | None] | None = None,
        answers: Mapping[str, VerifyResult] | None = None,
        capabilities: frozenset[str] = frozenset({EXPIRE_PASSWORD, PASSWORD_VALUE}),
        connect_error: Exception | None = None,
        already_closed: bool = False,
    ) -> dict[str, Any]:
        store = MemoryStore()
        for path, body in (documents or _promoted()).items():
            store.write(path, body, cas=0)

        sessions: list[FakeSession] = []

        def fake_connect(
            vault: Vault, *, env: Mapping[str, str], token_file: Path | None = None
        ) -> SecretStore:
            return store

        class FakeDriver:
            def __init__(self, context: Any) -> None:
                pass

            def connect(self, target: Any, credential: Any) -> FakeSession:
                if connect_error is not None:
                    raise connect_error
                session = FakeSession(
                    users if users is not None else {"ACME_WEB_USER": in_rollover()},
                    answers or {},
                    capabilities=capabilities,
                    already_closed=already_closed,
                )
                sessions.append(session)
                return session

        monkeypatch.setattr("sopuli.cli.connect", fake_connect)
        monkeypatch.setattr("sopuli.cli.driver_for", lambda target, context: FakeDriver(context))
        monkeypatch.setattr("sopuli.cli.admin_resolve", lambda target, **_: _credential())
        return {"store": store, "sessions": sessions}

    return install


def _promoted() -> dict[str, dict[str, Any]]:
    """A finished rotation: `current` holds the new password, nothing staged."""
    return {
        f"apps/acme/{target}": {"DB_CREDENTIALS": {"acme_web_user": LIVE}}
        for target in ("appdb-alpha", "appdb-beta")
    }


def _unfinished() -> dict[str, dict[str, Any]]:
    """A rotation halfway: `pending` staged, `current` still the old password."""
    return {
        f"apps/acme/{target}": {
            "DB_CREDENTIALS": {"acme_web_user": LIVE},
            "pending": {"acme_web_user": STAGED},
        }
        for target in ("appdb-alpha", "appdb-beta")
    }


def _credential() -> Any:
    """The admin credential the CLI would have resolved.

    A real :class:`~sopuli.admin.Resolved` rather than a stub with one attribute.
    The command reads its *provenance* as well as its value -- it reports
    where an admin credential came from -- and a stub stops being enough the
    moment anything but `.credential` is read. `external` because these estates
    declare no `admin:` block at all, and it is the one source that carries
    neither a username nor a secret.
    """
    return Resolved(
        credential=Credential(external=True),
        method=EXTERNAL,
        source="an external password store",
    )


def run(runner: CliRunner, config: Path, *args: str) -> Result:
    return runner.invoke(cli, ["creds", "finish-rollover", "--config", str(config), *args])


def document(result: Result) -> dict[str, Any]:
    return dict(json.loads(result.output))


# ------------------------------------------------------------ the happy path ---


@pytest.mark.parametrize("dry_run", [True, False])
def test_a_window_that_cannot_be_read_is_discarded_without_a_login(
    runner: CliRunner, write_config: Callable[[str], Path], estate: Harness, dry_run: bool
) -> None:
    """#1224, MySQL: the window is `unknown`, an unavailable login does not
    stop the close (Q3), and the row says `current` was not verified. A
    preview says what it would send and sends nothing."""
    harness = estate(
        users={"ACME_WEB_USER": UserState(name="ACME_WEB_USER", status="OPEN")},
        answers={"ACME_WEB_USER": VerifyResult(VERIFY_LOGIN, UNAVAILABLE, detail="no login")},
        capabilities=frozenset({PASSWORD_ROLLOVER}),
    )
    flags = ["--dry-run"] if dry_run else ["--confirm"]
    result = run(runner, write_config(CONFIG), "--select", "tenant=alpha", *flags)

    assert result.exit_code == ExitCode.SUCCESS, result.output
    assert "unknown" in result.output
    if dry_run:
        assert "would end any old password kept beside `current`" in result.output
        assert harness["sessions"][0].closed == []
    else:
        assert "was not verified by login" in result.output
        assert harness["sessions"][0].closed == ["ACME_WEB_USER"]


@pytest.mark.parametrize("dry_run", [True, False])
def test_a_target_that_refuses_the_value_is_refused_before_the_question(
    runner: CliRunner,
    write_config: Callable[[str], Path],
    estate: Harness,
    monkeypatch: pytest.MonkeyPatch,
    dry_run: bool,
) -> None:
    """#1310: a target whose product reports `password_value`, and whose scope
    lacks it, is refused at plan time, exit 5, and no window is closed, where
    the close sends a password value. The fake is Oracle-shaped, so Oracle is
    made such a product here."""
    monkeypatch.setattr("sopuli.cli.PASSWORD_VALUE_TYPES", frozenset({"oracle"}))
    monkeypatch.setattr("sopuli.cli.CLOSE_SETS_PASSWORD_TYPES", frozenset({"oracle"}))
    harness = estate(capabilities=frozenset({PASSWORD_ROLLOVER}))
    flags = ["--dry-run"] if dry_run else ["--confirm"]
    result = run(runner, write_config(CONFIG), "--select", "tenant=alpha", *flags)

    assert getattr(result.exception, "exit_code", None) == ExitCode.UNSUPPORTED_CAPABILITY
    assert all(session.closed == [] for session in harness["sessions"])


def test_a_close_that_sends_no_value_is_not_refused_for_one(
    runner: CliRunner,
    write_config: Callable[[str], Path],
    estate: Harness,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """#1861: MySQL reports `password_value`, but its close sends `DISCARD OLD
    PASSWORD` and no value, so a target without it still closes its window.
    The fake is Oracle-shaped, so Oracle is made such a product here."""
    monkeypatch.setattr("sopuli.cli.PASSWORD_VALUE_TYPES", frozenset({"oracle"}))
    harness = estate(capabilities=frozenset({EXPIRE_PASSWORD}))
    result = run(runner, write_config(CONFIG), "--select", "tenant=alpha")

    assert result.exit_code == ExitCode.SUCCESS, result.output
    assert harness["sessions"][0].closed == ["ACME_WEB_USER"]


@pytest.mark.parametrize("dry_run", [True, False], ids=["dry-run", "run"])
@pytest.mark.parametrize(
    ("selector", "state", "code"),
    [
        (("--account", "acme_web_user"), "ERROR", ExitCode.FAILURE),
        (("--select", "tenant=alpha"), "SKIPPED", ExitCode.PARTIAL),
    ],
    ids=["named", "selected"],
)
def test_a_close_that_sets_a_password_runs_the_account_checks(
    runner: CliRunner,
    write_config: Callable[[str], Path],
    estate: Harness,
    monkeypatch: pytest.MonkeyPatch,
    selector: tuple[str, str],
    state: str,
    code: ExitCode,
    dry_run: bool,
) -> None:
    """#1344: where the close sends a password, as on MariaDB, an account §4
    refuses keeps its window, with no login and nothing sent: `ERROR` where
    `--account` named it, `SKIPPED` otherwise, as in `creds apply`. The
    `SKIPPED` row exits 4, not 0, because the old password still works
    (#1352). The fake is Oracle-shaped, so Oracle is made such a product here."""
    monkeypatch.setattr("sopuli.cli.CLOSE_SETS_PASSWORD_TYPES", frozenset({"oracle"}))
    harness = estate(
        users={"ACME_WEB_USER": in_rollover(global_privileges=frozenset({"SUPER ON *.*"}))}
    )
    flags = ["--dry-run"] if dry_run else ["--confirm"]
    result = run(runner, write_config(CONFIG), *selector, "--output", "json", *flags)

    assert result.exit_code == code, result.output
    rows = document(result)["results"]
    assert {row["state"] for row in rows} == {state}
    assert all("SUPER ON *.*" in row["actions"][0]["detail"] for row in rows)
    assert all(row["actions"][0]["applied"] is False for row in rows)
    assert all(row["changed"] is False for row in rows)
    # Said whatever the exit code, so a run that exits 1 or 3 for another
    # reason still names the window that will not end (#1352).
    left_open = [
        (one["account"], one["target"])
        for one in document(result)["diagnostics"]
        if one["code"] == "SOPULI-W043"
    ]
    assert left_open == [("acme_web_user", row["target"]) for row in rows]
    for session in harness["sessions"]:
        assert session.attempts == []
        assert session.closed == []


TWO_ACCOUNTS = CONFIG.replace(
    "accounts: [acme_web_user]", "accounts: [acme_web_user, acme_batch_user]"
)


def test_a_refused_close_beside_a_made_one_exits_4(
    runner: CliRunner,
    write_config: Callable[[str], Path],
    estate: Harness,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """#1352: one window closed and one turned away is partial: some of what
    the run was asked to do happened, and the old password of the other still
    works."""
    monkeypatch.setattr("sopuli.cli.CLOSE_SETS_PASSWORD_TYPES", frozenset({"oracle"}))
    documents = {
        "apps/acme/appdb-alpha": {
            "DB_CREDENTIALS": {"acme_web_user": LIVE, "acme_batch_user": LIVE}
        }
    }
    harness = estate(
        documents=documents,
        users={
            "ACME_WEB_USER": in_rollover(),
            "ACME_BATCH_USER": in_rollover(
                "ACME_BATCH_USER", global_privileges=frozenset({"SUPER ON *.*"})
            ),
        },
    )
    result = run(
        runner,
        write_config(TWO_ACCOUNTS),
        "--select",
        "tenant=alpha",
        "--output",
        "json",
        "--confirm",
    )

    assert result.exit_code == ExitCode.PARTIAL, result.output
    states = {row["account"]: row["state"] for row in document(result)["results"]}
    assert states == {"acme_web_user": "IN_SYNC", "acme_batch_user": "SKIPPED"}

    # The text says why the run exited 4, under the table.
    monkeypatch.setattr("sopuli.cli.CLOSE_SETS_PASSWORD_TYPES", frozenset({"oracle"}))
    text = run(runner, write_config(TWO_ACCOUNTS), "--select", "tenant=alpha", "--confirm")
    assert text.exit_code == ExitCode.PARTIAL, text.output
    assert "1 note:" in text.output
    assert "the rollover window stays open for acme_batch_user on appdb-alpha" in text.output
    # One close per run. The plan's own sessions, which read the scope
    # (#1310), close nothing.
    assert [session.closed for session in harness["sessions"] if session.closed] == [
        ["ACME_WEB_USER"],
        ["ACME_WEB_USER"],
    ]


def test_a_check_a_flag_waives_does_not_keep_a_window_open(
    runner: CliRunner,
    write_config: Callable[[str], Path],
    estate: Harness,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """#1344: the close runs only the checks no flag waives. A MariaDB window
    never elapses, so a check `creds rotate --force` waived when it opened,
    here an administrative role, must not keep it open for good."""
    monkeypatch.setattr("sopuli.cli.CLOSE_SETS_PASSWORD_TYPES", frozenset({"oracle"}))
    harness = estate(users={"ACME_WEB_USER": in_rollover(admin_roles=frozenset({"DBA"}))})
    result = run(runner, write_config(CONFIG), "--account", "acme_web_user", "--confirm")

    assert result.exit_code == ExitCode.SUCCESS, result.output
    # The plan's own sessions, which read the scope (#1310), close nothing.
    assert [session.closed for session in harness["sessions"] if session.closed] == [
        ["ACME_WEB_USER"],
        ["ACME_WEB_USER"],
    ]


def test_a_close_that_sets_no_password_runs_no_account_checks(
    runner: CliRunner,
    write_config: Callable[[str], Path],
    estate: Harness,
) -> None:
    """Oracle's close expires the rollover period and sets no password, so the
    account checks are not run again, as before #1344."""
    harness = estate(
        users={"ACME_WEB_USER": in_rollover(global_privileges=frozenset({"SUPER ON *.*"}))}
    )
    result = run(runner, write_config(CONFIG), "--select", "tenant=alpha", "--confirm")

    assert result.exit_code == ExitCode.SUCCESS, result.output
    assert harness["sessions"][0].closed == ["ACME_WEB_USER"]


@pytest.mark.parametrize(("dry_run", "active"), [(True, None), (False, False)])
def test_the_json_says_active_only_where_it_is_known(
    runner: CliRunner,
    write_config: Callable[[str], Path],
    estate: Harness,
    validator: Draft202012Validator,
    dry_run: bool,
    active: bool | None,
) -> None:
    """#1254, MySQL: a preview leaves `rollover.active` out, because the window
    cannot be read. A close discarded any retained password, so it is `false`."""
    estate(
        users={"ACME_WEB_USER": UserState(name="ACME_WEB_USER", status="OPEN")},
        capabilities=frozenset({PASSWORD_ROLLOVER}),
    )
    flags = ["--dry-run"] if dry_run else ["--confirm"]
    found = document(
        run(runner, write_config(CONFIG), "--select", "tenant=alpha", "--output", "json", *flags)
    )

    assert not list(validator.iter_errors(found))
    assert found["results"][0]["rollover"].get("active") is active


def test_an_open_window_is_closed(
    runner: CliRunner, write_config: Callable[[str], Path], estate: Harness
) -> None:
    harness = estate()
    result = run(runner, write_config(CONFIG), "--select", "tenant=alpha")

    assert result.exit_code == ExitCode.SUCCESS
    assert harness["sessions"][0].closed == ["ACME_WEB_USER"]
    # The vault's `current`, for a driver that ends a window only by being
    # sent the value to keep (MariaDB, #1271).
    assert harness["sessions"][0].kept == [LIVE]
    assert "rollover window closed" in result.output


def test_the_row_says_how_early_it_was_closed(
    runner: CliRunner, write_config: Callable[[str], Path], estate: Harness
) -> None:
    """Four minutes is a tidy-up and fifty-five is a decision about somebody's
    grace period."""
    estate()
    result = run(runner, write_config(CONFIG), "--select", "tenant=alpha")

    assert "early" in result.output


def test_one_login_is_spent_per_account(
    runner: CliRunner, write_config: Callable[[str], Path], estate: Harness
) -> None:
    """UC-1 §7 mitigation 1, and the budget declared to the guard before it is
    spent."""
    harness = estate()
    run(runner, write_config(CONFIG), "--select", "tenant=alpha")

    assert harness["sessions"][0].attempts == ["ACME_WEB_USER"]
    assert harness["sessions"][0].budgets == [1]


def test_a_naive_window_end_is_read_as_utc_in_the_document(
    runner: CliRunner,
    write_config: Callable[[str], Path],
    estate: Harness,
    validator: Draft202012Validator,
) -> None:
    """Oracle's `DATE` is naive, and `to_rfc3339` converts a naive value from the
    *machine's* local time -- so on a laptop three hours off UTC the rendered
    deadline would sit three hours away from the countdown computed off the same
    field. One run, two answers."""
    naive = (datetime.now(UTC) + timedelta(minutes=41)).replace(tzinfo=None)
    # Drifted, so the window is left open and its deadline is still reported --
    # a window this run closed has no deadline left to render.
    estate(
        users={"ACME_WEB_USER": in_rollover(rollover_ends_at=naive)},
        answers={"ACME_WEB_USER": VerifyResult(VERIFY_LOGIN, FAIL, detail="ORA-01017")},
    )
    result = run(runner, write_config(CONFIG), "--select", "tenant=alpha", "--output", "json")

    body = document(result)
    assert not list(validator.iter_errors(body))
    ends_at = body["results"][0]["rollover"]["ends_at"]
    assert ends_at == naive.isoformat() + "Z"


def test_the_document_validates_and_reports_the_window(
    runner: CliRunner,
    write_config: Callable[[str], Path],
    estate: Harness,
    validator: Draft202012Validator,
) -> None:
    estate()
    result = run(runner, write_config(CONFIG), "--select", "tenant=alpha", "--output", "json")

    body = document(result)
    assert not list(validator.iter_errors(body))
    entry = body["results"][0]
    assert [action["kind"] for action in entry["actions"]] == ["rollover_finish"]
    assert entry["changed"] is True
    # The estate this run *leaves behind*, so the window it just closed is gone.
    assert entry["rollover"] == {"active": False, "profile_rollover_time": "1"}


# ---------------------------------------------------- what is left untouched ---


def test_nothing_open_is_no_change_and_no_statement(
    runner: CliRunner, write_config: Callable[[str], Path], estate: Harness
) -> None:
    """Invariant 9, and the ordinary night. Oracle accepts the statement silently
    with no window open, so a run that issued it would report a change every
    time."""
    harness = estate(users={"ACME_WEB_USER": quiet()})
    result = run(runner, write_config(CONFIG), "--select", "tenant=alpha", "--output", "json")

    assert harness["sessions"][0].closed == []
    assert harness["sessions"][0].attempts == []
    assert document(result)["results"][0]["changed"] is False
    assert result.exit_code == ExitCode.SUCCESS


def test_debug_says_why_an_account_with_nothing_open_was_left_alone(
    runner: CliRunner, write_config: Callable[[str], Path], estate: Harness
) -> None:
    """#788."""
    estate(users={"ACME_WEB_USER": quiet()})
    result = run(runner, write_config(CONFIG), "--select", "tenant=alpha", "--debug")

    assert result.exit_code == ExitCode.SUCCESS, result.output
    assert "plan: acme_web_user on appdb-alpha left alone: IN_SYNC, " in result.stderr
    assert "plan: target appdb-beta left out by --select" in result.stderr
    assert LIVE not in result.stderr
    assert STAGED not in result.stderr


def test_a_staged_pending_leaves_the_window_open_and_spends_nothing(
    runner: CliRunner, write_config: Callable[[str], Path], estate: Harness
) -> None:
    """Decision #263: the rotation is unfinished, so `current` is the old
    password -- and under an open window the old password passes, which is why
    this is a vault-side rule and not a login."""
    harness = estate(documents=_unfinished())
    result = run(runner, write_config(CONFIG), "--select", "tenant=alpha")

    assert harness["sessions"][0].closed == []
    assert harness["sessions"][0].attempts == []
    assert windows.PENDING_APPLY in result.output
    assert "creds apply" in result.output


def test_a_drifted_account_keeps_its_window_and_exits_three(
    runner: CliRunner, write_config: Callable[[str], Path], estate: Harness
) -> None:
    """Closing would leave nothing that authenticates: neither the password
    applications fetch nor the one about to stop working. Exit 3 is `check`'s
    code and the one a monitoring system already alerts on."""
    harness = estate(
        answers={"ACME_WEB_USER": VerifyResult(VERIFY_LOGIN, FAIL, detail="ORA-01017")}
    )
    result = run(runner, write_config(CONFIG), "--select", "tenant=alpha")

    assert harness["sessions"][0].closed == []
    assert result.exit_code == ExitCode.DRIFT
    assert check.DRIFT in result.output


def test_a_declined_login_keeps_the_window(
    runner: CliRunner, write_config: Callable[[str], Path], estate: Harness
) -> None:
    harness = estate(
        answers={"ACME_WEB_USER": VerifyResult(VERIFY_LOGIN, SKIPPED, detail="within 2")}
    )
    result = run(runner, write_config(CONFIG), "--select", "tenant=alpha")

    assert harness["sessions"][0].closed == []
    assert check.UNVERIFIABLE in result.output


def test_a_locked_account_keeps_its_window(
    runner: CliRunner, write_config: Callable[[str], Path], estate: Harness
) -> None:
    harness = estate(
        users={"ACME_WEB_USER": in_rollover(status="LOCKED & IN ROLLOVER", locked=True)}
    )
    result = run(runner, write_config(CONFIG), "--select", "tenant=alpha")

    assert harness["sessions"][0].closed == []
    assert check.LOCKED in result.output


def test_a_database_that_cannot_close_early_is_skipped(
    runner: CliRunner, write_config: Callable[[str], Path], estate: Harness
) -> None:
    """Not an error: the window elapses on its own, which is what would have
    happened anyway. So exit 0, unlike a close the account checks turned away
    (#1352)."""
    harness = estate(capabilities=frozenset())
    result = run(runner, write_config(CONFIG), "--select", "tenant=alpha")

    assert harness["sessions"][0].closed == []
    assert result.exit_code == ExitCode.SUCCESS
    assert windows.SKIPPED in result.output


def test_a_missing_account_is_reported(
    runner: CliRunner, write_config: Callable[[str], Path], estate: Harness
) -> None:
    estate(users={})
    result = run(runner, write_config(CONFIG), "--select", "tenant=alpha")

    assert check.ACCOUNT_MISSING in result.output


def test_a_window_that_closed_underneath_the_run_is_not_a_change(
    runner: CliRunner, write_config: Callable[[str], Path], estate: Harness
) -> None:
    """It elapsed, or another run got there first. What this run wanted is true
    and it is not what made it true."""
    estate(already_closed=True)
    result = run(runner, write_config(CONFIG), "--select", "tenant=alpha", "--output", "json")

    assert document(result)["results"][0]["changed"] is False
    assert result.exit_code == ExitCode.SUCCESS


# -------------------------------------------------------------- the preview ---


def test_dry_run_closes_nothing_and_spends_no_login(
    runner: CliRunner, write_config: Callable[[str], Path], estate: Harness
) -> None:
    """Invariant 8. A login is a real cost, and a run that changes nothing should
    not pay it -- what a preview is for is which windows are open and how much is
    left on them."""
    harness = estate()
    result = run(runner, write_config(CONFIG), "--dry-run")

    assert all(session.closed == [] for session in harness["sessions"])
    assert all(session.attempts == [] for session in harness["sessions"])
    assert "no window was closed" in result.output
    assert result.exit_code == ExitCode.SUCCESS


def test_the_preview_shows_its_rows_and_what_would_be_closed(
    runner: CliRunner, write_config: Callable[[str], Path], estate: Harness
) -> None:
    """ "Nothing closed" is true of a preview and is the opposite of what somebody
    ran one to find out."""
    estate()
    result = run(runner, write_config(CONFIG), "--dry-run")

    assert "would end this window" in result.output
    assert "2 would be closed" in result.output
    assert "no window was closed (--dry-run)" in result.output


def test_a_preview_that_cannot_reach_a_target_says_so(
    runner: CliRunner, write_config: Callable[[str], Path], estate: Harness
) -> None:
    """A preview still reaches every database, so an unreachable one is a real
    finding and it sets the exit code. Printing only the plan and the window
    table would leave a non-zero exit nobody could explain."""
    estate(connect_error=RuntimeError("ORA-12541: no listener"))
    result = run(runner, write_config(CONFIG), "--dry-run")

    assert result.exit_code == ExitCode.FAILURE
    assert "ORA-12541" in result.output


def test_a_preview_reports_what_it_would_leave_open(
    runner: CliRunner, write_config: Callable[[str], Path], estate: Harness
) -> None:
    """The half a preview is for, beside the half it would close."""
    estate(documents=_unfinished())
    result = run(runner, write_config(CONFIG), "--dry-run")

    assert windows.PENDING_APPLY in result.output
    assert "nothing would be closed" in result.output


def test_the_preview_shows_what_is_open_and_for_how_long(
    runner: CliRunner, write_config: Callable[[str], Path], estate: Harness
) -> None:
    """Who am I about to cut off, and how early."""
    estate()
    result = run(runner, write_config(CONFIG), "--dry-run")

    assert "WINDOW" in result.output
    assert "open," in result.output


# --------------------------------------------------------------- the failures ---


def test_an_unreachable_target_is_a_finding_and_not_a_crash(
    runner: CliRunner, write_config: Callable[[str], Path], estate: Harness
) -> None:
    """And the harmless direction: a window nobody closed elapses on its own."""
    estate(connect_error=RuntimeError("ORA-12541: no listener"))
    result = run(runner, write_config(CONFIG))

    assert result.exit_code == ExitCode.FAILURE
    assert "ORA-12541" in result.output


def test_readonly_refuses_before_anything_connects(
    runner: CliRunner, write_config: Callable[[str], Path], estate: Harness
) -> None:
    harness = estate()
    result = run(runner, write_config(CONFIG), "--readonly")

    assert harness["sessions"] == []
    assert result.exit_code != ExitCode.SUCCESS


def test_no_lock_is_taken(
    runner: CliRunner, write_config: Callable[[str], Path], estate: Harness
) -> None:
    """Nothing in any store changes, so there is nothing for the advisory lock to
    protect -- and a nightly job that took one would block the rotation it exists
    to finish."""
    estate()
    result = run(runner, write_config(CONFIG), "--output", "json")

    assert "lock" not in document(result)
