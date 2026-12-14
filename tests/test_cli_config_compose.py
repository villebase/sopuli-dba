"""``sopuli config compose`` -- the verb around the question flow.

Tier 0: ``CliRunner`` in-process, a file in ``tmp_path``, no connection. The
flow's own cases are ``tests/test_compose_flow.py``'s; these hold what the verb
adds: where the file goes, that it is private and loads, and what is refused
before the first question.
"""

from __future__ import annotations

import errno
import subprocess
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from sopuli.cli import cli
from sopuli.config.loading import load_config
from sopuli.exit_codes import ExitCode

#: A PostgreSQL target, no applications, no `sql run`, and no doctor.
TARGETS_ONLY = "\n".join(
    [
        "postgresql",  # product
        "dev-alpha",  # target name
        "dev",  # environment
        "db.example.com:5432",  # dsn
        "env",  # admin password source
        "sopuli_svc",  # admin user
        "",  # admin password variable: the default
        "",  # TLS: the default, verify
        "n",  # another target?
        "n",  # application passwords?
        "n",  # sql run?
    ]
)


@pytest.fixture
def runner() -> CliRunner:
    return CliRunner()


@pytest.fixture(autouse=True)
def terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sopuli.cli.is_a_terminal", lambda stream: True)
    # No config of the machine's own may reach the run.
    monkeypatch.delenv("SOPULI_CONFIG", raising=False)


def test_writes_an_owner_only_config_that_loads(tmp_path: Path, runner: CliRunner) -> None:
    path = tmp_path / "sopuli.yaml"

    result = runner.invoke(cli, ["config", "compose", str(path)], input=TARGETS_ONLY + "\nn\n")

    assert result.exit_code == 0, result.output
    config = load_config(path)  # checks the permissions as every run does
    assert [target.name for target in config.targets] == ["dev-alpha"]
    assert f"sopuli --config {path} doctor" in result.output
    assert "set SOPULI_DB_ADMIN_PASSWORD to the password of dev-alpha's admin login" in (
        result.output
    )


def test_existing_path_is_refused_before_any_question(tmp_path: Path, runner: CliRunner) -> None:
    path = tmp_path / "sopuli.yaml"
    path.write_text("keep me")

    result = runner.invoke(cli, ["config", "compose", str(path)], input=TARGETS_ONLY)

    assert result.exit_code == ExitCode.USAGE
    assert "Database product" not in result.output
    assert path.read_text() == "keep me"


def test_missing_parent_is_refused(tmp_path: Path, runner: CliRunner) -> None:
    # Review Focus 4.
    path = tmp_path / "no-such-folder" / "sopuli.yaml"

    result = runner.invoke(cli, ["config", "compose", str(path)], input=TARGETS_ONLY)

    assert result.exit_code == ExitCode.USAGE
    assert "Database product" not in result.output


def test_relative_path_is_resolved(
    tmp_path: Path, runner: CliRunner, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Review Focus 4.
    monkeypatch.chdir(tmp_path)

    result = runner.invoke(cli, ["config", "compose", "sopuli.yaml"], input=TARGETS_ONLY + "\nn\n")

    assert result.exit_code == 0, result.output
    assert (tmp_path / "sopuli.yaml").is_file()
    assert str(tmp_path / "sopuli.yaml") in result.output


def test_dry_run_prints_and_writes_nothing(tmp_path: Path, runner: CliRunner) -> None:
    path = tmp_path / "sopuli.yaml"

    result = runner.invoke(
        cli, ["config", "compose", "--dry-run", str(path)], input=TARGETS_ONLY + "\n"
    )

    assert result.exit_code == 0, result.output
    assert not path.exists()
    assert 'dsn: "db.example.com:5432"' in result.output
    assert "Run doctor" not in result.output


def test_output_json_is_refused(tmp_path: Path, runner: CliRunner) -> None:
    # Not a run, so there is no document to emit: asking for one is refused,
    # never answered with text.
    result = runner.invoke(
        cli, ["--output", "json", "config", "compose", str(tmp_path / "s.yaml")], input=TARGETS_ONLY
    )

    assert result.exit_code == ExitCode.USAGE
    assert "--output" in result.output
    assert "Database product" not in result.output


def test_config_before_the_verb_is_refused(tmp_path: Path, runner: CliRunner) -> None:
    other = tmp_path / "other.yaml"
    other.write_text("version: 1\n")

    result = runner.invoke(
        cli, ["--config", str(other), "config", "compose", str(tmp_path / "s.yaml")]
    )

    assert result.exit_code == ExitCode.USAGE
    assert "--config" in result.output


def test_not_a_terminal_is_refused(
    tmp_path: Path, runner: CliRunner, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sopuli.cli.is_a_terminal", lambda stream: False)

    result = runner.invoke(cli, ["config", "compose", str(tmp_path / "s.yaml")], input=TARGETS_ONLY)

    assert result.exit_code == ExitCode.USAGE
    assert "Database product" not in result.output


def test_input_ending_early_writes_nothing(tmp_path: Path, runner: CliRunner) -> None:
    path = tmp_path / "sopuli.yaml"

    result = runner.invoke(cli, ["config", "compose", str(path)], input="postgresql\ndev-alpha\n")

    assert result.exit_code == ExitCode.ABORTED
    assert not path.exists()


def test_doctor_offer_declined_exits_0(tmp_path: Path, runner: CliRunner) -> None:
    path = tmp_path / "sopuli.yaml"

    result = runner.invoke(cli, ["config", "compose", str(path)], input=TARGETS_ONLY + "\nn\n")

    assert result.exit_code == 0
    assert "Run doctor with the new file now?" in result.output


# --- #1869: the gaps the final review left ---------------------------------


def test_doctor_offer_accepted_runs_doctor_on_the_file(
    tmp_path: Path, runner: CliRunner, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "sopuli.yaml"
    ran: list[list[str]] = []

    def fake_run(argv: list[str], check: bool) -> subprocess.CompletedProcess[bytes]:
        ran.append(argv)
        return subprocess.CompletedProcess(argv, 3)

    monkeypatch.setattr("sopuli.cli.subprocess.run", fake_run)

    result = runner.invoke(cli, ["config", "compose", str(path)], input=TARGETS_ONLY + "\ny\n")

    assert ran == [[sys.executable, "-m", "sopuli", "--config", str(path), "doctor"]]
    assert result.exit_code == 3  # doctor's own exit code
    assert path.is_file()


class _FailingHandle:
    def __enter__(self) -> _FailingHandle:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def write(self, data: bytes) -> int:
        raise OSError(errno.ENOSPC, "No space left on device")


def test_a_failed_write_leaves_no_file(
    tmp_path: Path, runner: CliRunner, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "sopuli.yaml"

    def create(target: Path) -> _FailingHandle:
        target.write_bytes(b"")  # created, as create_owner_only would
        return _FailingHandle()

    monkeypatch.setattr("sopuli.cli.create_owner_only", create)

    result = runner.invoke(cli, ["config", "compose", str(path)], input=TARGETS_ONLY + "\nn\n")

    assert result.exit_code != 0
    assert not path.exists()


def test_a_path_made_during_the_questions_is_a_usage_error(
    tmp_path: Path, runner: CliRunner, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "sopuli.yaml"

    def create(target: Path) -> _FailingHandle:
        raise FileExistsError(errno.EEXIST, "exists", str(target))

    monkeypatch.setattr("sopuli.cli.create_owner_only", create)

    result = runner.invoke(cli, ["config", "compose", str(path)], input=TARGETS_ONLY + "\nn\n")

    assert result.exit_code == ExitCode.USAGE
    assert "never overwrites" in result.output


def test_dry_run_over_an_existing_path_previews(tmp_path: Path, runner: CliRunner) -> None:
    # A preview writes nothing, so whether PATH exists does not matter.
    path = tmp_path / "sopuli.yaml"
    path.write_text("keep me")

    result = runner.invoke(
        cli, ["config", "compose", "--dry-run", str(path)], input=TARGETS_ONLY + "\n"
    )

    assert result.exit_code == 0, result.output
    assert 'dsn: "db.example.com:5432"' in result.output
    assert path.read_text() == "keep me"
