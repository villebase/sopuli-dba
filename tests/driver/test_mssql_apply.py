"""`user apply`'s steps on SQL Server, with pyodbc replaced. Tier 0 where
pyodbc is installed: nothing here opens a socket (#1793)."""

from __future__ import annotations

import logging
from typing import Any

import pytest

from sopuli.config.model import ExpandedTarget, Target
from sopuli.driver.protocol import DriverError, Scope
from sopuli.provision import POLICY_FLAGS, Action, ActionKind, Desired

pyodbc = pytest.importorskip("pyodbc")
session = pytest.importorskip("sopuli.driver.mssql.session")
provisioning = pytest.importorskip("sopuli.driver.mssql.provisioning")

TARGET = ExpandedTarget(target=Target(name="mssql-dev", type="mssql", dsn="127.0.0.1:1433"))
SCOPE = Scope(type="server", open_mode="READ WRITE", read_write=True)
GRANT = Action(ActionKind.GRANT, "acme.ACME_APP_ROLE", None)
ADD = "ALTER ROLE [acme_app_role] ADD MEMBER [acme_app]"
DESIRED = Desired(
    roles=frozenset(),
    exact=False,
    profile=None,
    default_tablespace=None,
    temporary_tablespace=None,
    quotas=(),
    databases=("acme",),
)


def _error(number: int) -> Exception:
    error: Exception = pyodbc.ProgrammingError(
        "42000",
        f"[42000] [Microsoft][ODBC Driver 18 for SQL Server][SQL Server]Refused. ({number}) "
        "(SQLExecDirectW)",
    )
    return error


class FakeCursor:
    """Answers ``SELECT DB_NAME()`` with ``master``, and raises the error
    scripted for a statement."""

    def __init__(self, sent: list[str], errors: dict[str, Exception]) -> None:
        self.sent = sent
        self.errors = errors

    def execute(self, statement: str, *parameters: Any) -> None:
        self.sent.append(statement)
        if statement in self.errors:
            raise self.errors[statement]

    def fetchone(self) -> tuple[str]:
        return ("master",)

    def close(self) -> None:
        pass


class FakeConnection:
    def __init__(self, errors: dict[str, Exception]) -> None:
        self.sent: list[str] = []
        self.errors = errors

    def cursor(self) -> FakeCursor:
        return FakeCursor(self.sent, self.errors)


def _opened(monkeypatch: pytest.MonkeyPatch, **errors: Exception) -> Any:
    """A session whose step is ``ADD`` in ``acme``, with ``errors`` keyed
    ``use_back`` (the return to ``master``) and ``statement``."""
    keyed = {
        "USE [master]": errors.get("use_back"),
        ADD: errors.get("statement"),
    }
    one = session.MssqlSession(
        connection=FakeConnection({k: v for k, v in keyed.items() if v is not None}),
        target=TARGET,
    )
    one.scope = lambda: SCOPE
    monkeypatch.setattr(
        provisioning,
        "step",
        lambda cursor, account, action, desired: provisioning.Step("acme", ADD),
    )
    return one


def test_a_step_reaches_its_database_and_returns(monkeypatch: pytest.MonkeyPatch) -> None:
    one = _opened(monkeypatch)
    assert one.apply_action("acme_app", GRANT, DESIRED)
    assert one.connection.sent == ["SELECT DB_NAME()", "USE [acme]", ADD, "USE [master]"]


def test_a_failed_return_after_the_change_still_reports_it(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Each statement commits as it runs, so the change is made."""
    one = _opened(monkeypatch, use_back=_error(911))
    with caplog.at_level(logging.WARNING):
        assert one.apply_action("acme_app", GRANT, DESIRED)
    assert "the return to master failed" in caplog.text


def test_a_refused_step_carries_user_applys_hint(monkeypatch: pytest.MonkeyPatch) -> None:
    one = _opened(monkeypatch, statement=_error(15151))
    with pytest.raises(DriverError) as raised:
        one.apply_action("acme_app", GRANT, DESIRED)
    assert raised.value.code == "15151"
    assert "db_owner" in (raised.value.hint or "")
    assert one.connection.sent[-1] == "USE [master]"


def test_a_step_that_changed_since_the_plan_says_to_run_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    one = _opened(monkeypatch)

    def gone(cursor: Any, account: str, action: Action, desired: Desired) -> None:
        raise provisioning.ChangedSinceReadError("database acme: is OFFLINE, not ONLINE")

    monkeypatch.setattr(provisioning, "step", gone)
    with pytest.raises(DriverError, match="is OFFLINE") as raised:
        one.apply_action("acme_app", GRANT, DESIRED)
    assert "run `user apply` again" in (raised.value.hint or "")
    assert one.connection.sent == []


def test_a_refusal_a_run_again_would_meet_keeps_its_own_hint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    one = _opened(monkeypatch)

    def kept(cursor: Any, account: str, action: Action, desired: Desired) -> None:
        raise provisioning.ChangedSinceReadError(
            "login acme_app: MUST_CHANGE is pending", hint=provisioning.MUST_CHANGE_KEPT
        )

    monkeypatch.setattr(provisioning, "step", kept)
    with pytest.raises(DriverError) as raised:
        one.apply_action("acme_app", GRANT, DESIRED)
    assert raised.value.hint == provisioning.MUST_CHANGE_KEPT


def test_a_step_on_the_login_sends_its_statement_alone(monkeypatch: pytest.MonkeyPatch) -> None:
    """The ``policy_flags`` step changes the login, not a database, so no
    ``USE`` goes; the step is read with the declared flags (#1794)."""
    alter = "ALTER LOGIN [acme_app] WITH CHECK_POLICY = ON, CHECK_EXPIRATION = OFF"
    one = _opened(monkeypatch)
    seen: list[Desired] = []

    def flags(cursor: Any, account: str, action: Action, desired: Desired) -> Any:
        seen.append(desired)
        return provisioning.Step(None, alter)

    monkeypatch.setattr(provisioning, "step", flags)
    action = Action(ActionKind.ATTRIBUTE, POLICY_FLAGS, "on, off")
    assert one.apply_action("acme_app", action, DESIRED)
    assert one.connection.sent == [alter]
    assert seen == [DESIRED]
