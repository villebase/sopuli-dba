"""The PostgreSQL session as UC-4's Provisioner (#1762). Tier 0, on a scripted
connection, with psycopg installed.

The reads are in ``test_postgres_provision.py``. This holds what the session
adds: the refusals before a create is sent, ``password_sent`` once it is, and
the membership read again after a revoke.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

import pytest

from sopuli.config.model import ExpandedTarget, Target
from sopuli.driver.protocol import (
    ACCOUNT_CREATION,
    CLUSTER,
    ROLE_LOOKUP,
    DriverError,
    Encryption,
    Provisioner,
    Scope,
    Timeouts,
    UnsupportedCapabilityError,
)
from sopuli.provision import Action, ActionKind, Desired
from sopuli.secrets import Secret

session_module = pytest.importorskip("sopuli.driver.postgres.session")
provisioning = pytest.importorskip("sopuli.driver.postgres.provisioning")
roles_module = pytest.importorskip("sopuli.driver.postgres.roles")

DESIRED = Desired(
    roles=frozenset({"ACME_APP_ROLE"}),
    exact=True,
    profile=None,
    default_tablespace=None,
    temporary_tablespace=None,
    quotas=(),
)
VERIFIER = "SCRAM-SHA-256$4096:c2FsdA==$a:b"


class _PgConn:
    def encrypt_password(self, passwd: bytes, user: bytes, algorithm: bytes | None = None) -> bytes:
        return VERIFIER.encode("ascii")


class _Connection:
    """Answers reads from ``answers``, a callable over the statement and its
    parameters, and records every statement that is not a read."""

    def __init__(self, answers: Callable[[Any, Any], list[tuple[Any, ...]]]) -> None:
        self.answers = answers
        self.sent: list[str] = []
        self.pgconn = _PgConn()
        self.handlers: list[Callable[[Any], None]] = []
        self.fail: Exception | None = None
        self.notices: list[Any] = []

    @contextmanager
    def cursor(self) -> Iterator[Any]:
        yield _Cursor(self)

    def add_notice_handler(self, handler: Callable[[Any], None]) -> None:
        self.handlers.append(handler)

    def remove_notice_handler(self, handler: Callable[[Any], None]) -> None:
        self.handlers.remove(handler)

    def close(self) -> None:
        pass


class _Cursor:
    def __init__(self, connection: _Connection) -> None:
        self.connection = connection
        self.rows: list[tuple[Any, ...]] = []

    def execute(self, query: Any, params: Any = None, /) -> None:
        if isinstance(query, str):
            self.rows = self.connection.answers(query, params)
            return
        self.connection.sent.append(str(query.as_string(None)))
        if self.connection.fail is not None:
            raise self.connection.fail
        for notice in self.connection.notices:
            for handler in list(self.connection.handlers):
                handler(notice)

    def fetchone(self) -> Any:
        return self.rows[0] if self.rows else None

    def fetchall(self) -> Any:
        return self.rows


def _session(
    answers: Callable[[Any, Any], list[tuple[Any, ...]]],
    *,
    createrole: bool = True,
    version: str = "16.15",
) -> Any:
    target = ExpandedTarget(
        target=Target(name="pg-dev", type="postgresql", dsn="pg-dev.example.com:5432")
    )
    session = session_module.PostgresSession(
        connection=_Connection(answers), target=target, correlation_id="run", timeouts=Timeouts()
    )
    session._scope = Scope(
        type=CLUSTER,
        db_version=version,
        db_release=version,
        open_mode="READ WRITE",
        read_write=True,
        capabilities=frozenset({ROLE_LOOKUP, *((ACCOUNT_CREATION,) if createrole else ())}),
        encryption=Encryption(method="tls", protocol="tcp"),
    )
    return session


def _nothing(query: Any, params: Any) -> list[tuple[Any, ...]]:
    raise AssertionError(f"unexpected read: {query}")


def test_the_session_is_a_provisioner() -> None:
    assert isinstance(_session(_nothing), Provisioner)


def test_a_create_is_lower_cased_and_sends_only_the_verifier() -> None:
    session = _session(_nothing)

    session.create_account("ACME_App_User", Secret("Correct-horse-1"), DESIRED)

    assert session.connection.sent == [f"CREATE ROLE \"acme_app_user\" LOGIN PASSWORD '{VERIFIER}'"]


def test_a_create_without_createrole_is_refused_before_anything_is_sent() -> None:
    session = _session(_nothing, createrole=False)

    with pytest.raises(UnsupportedCapabilityError):
        session.create_account("acme_app_user", Secret("Correct-horse-1"), DESIRED)

    assert session.connection.sent == []


def test_a_create_that_fails_has_password_sent_set() -> None:
    """What crossed is a verifier, which still allows an offline guess."""
    session = _session(_nothing)
    import psycopg

    session.connection.fail = psycopg.errors.DuplicateObject('role "acme_app_user" already exists')

    with pytest.raises(DriverError) as failed:
        session.create_account("acme_app_user", Secret("Correct-horse-1"), DESIRED)

    assert failed.value.password_sent is True
    assert failed.value.code == "42710"
    assert failed.value.exit_code == 9


def _reads(
    *, held_after: bool, options: bool = True
) -> Callable[[Any, Any], list[tuple[Any, ...]]]:
    """The account, the declared role, and a membership that is held before
    a revoke and, with ``held_after``, after it too."""
    calls = {"holds": 0}

    def answer(query: Any, params: Any) -> list[tuple[Any, ...]]:
        if query == roles_module.ROLE_NAME_QUERY:
            return (
                [("acme_app_user",)] if params[0].upper() == "ACME_APP_USER" else [("acme_role",)]
            )
        if query == provisioning.INHERIT_OPTION_ROW:
            return [(options,)]
        if query == provisioning.HOLDS_QUERY:
            calls["holds"] += 1
            return [(calls["holds"] == 1 or held_after,)]
        raise AssertionError(f"unexpected read: {query}")

    return answer


def test_a_grant_names_the_role_as_pg_roles_spells_it() -> None:
    session = _session(_reads(held_after=False))

    assert session.apply_action(
        "ACME_APP_USER", Action(ActionKind.GRANT, "ACME_ROLE", None), DESIRED
    )
    assert session.connection.sent == ['GRANT "acme_role" TO "acme_app_user" WITH INHERIT TRUE']


def test_a_grant_before_16_has_no_inherit_option() -> None:
    session = _session(_reads(held_after=False, options=False), version="15.20")

    session.apply_action("acme_app_user", Action(ActionKind.GRANT, "ACME_ROLE", None), DESIRED)

    assert session.connection.sent == ['GRANT "acme_role" TO "acme_app_user"']


def test_a_revoke_that_removed_the_membership_is_done() -> None:
    session = _session(_reads(held_after=False))

    assert session.apply_action(
        "acme_app_user", Action(ActionKind.REVOKE, "Acme_Role", None), DESIRED
    )
    assert session.connection.sent == ['REVOKE "Acme_Role" FROM "acme_app_user"']
    assert session.connection.handlers == []


class _Notice:
    sqlstate = "01000"
    message_primary = (
        'role "acme_app_user" has not been granted membership in role "Acme_Role" '
        'by role "acme_runas"'
    )


def test_a_revoke_the_server_accepted_and_did_not_do_raises_with_its_warning() -> None:
    """From 16 a REVOKE of another role's grant is accepted with WARNING
    01000 and removes nothing (#1760)."""
    session = _session(_reads(held_after=True))
    session.connection.notices = [_Notice()]

    with pytest.raises(DriverError) as failed:
        session.apply_action("acme_app_user", Action(ActionKind.REVOKE, "Acme_Role", None), DESIRED)

    assert failed.value.code == "01000"
    assert _Notice.message_primary in failed.value.message
    assert "still there" in failed.value.message
    assert session.connection.handlers == []


def test_a_revoke_of_a_membership_already_gone_sends_nothing() -> None:
    def answer(query: Any, params: Any) -> list[tuple[Any, ...]]:
        if query == roles_module.ROLE_NAME_QUERY:
            return [("acme_app_user",)]
        if query == provisioning.HOLDS_QUERY:
            return [(False,)]
        raise AssertionError(f"unexpected read: {query}")

    session = _session(answer)

    assert not session.apply_action(
        "acme_app_user", Action(ActionKind.REVOKE, "Acme_Role", None), DESIRED
    )
    assert session.connection.sent == []


@pytest.mark.parametrize("kind", [ActionKind.CREATE, ActionKind.DEFAULT_ROLE, ActionKind.ATTRIBUTE])
def test_a_step_a_cluster_has_no_statement_for_is_a_fault(kind: ActionKind) -> None:
    with pytest.raises(ValueError, match="no PostgreSQL statement"):
        _session(_nothing).apply_action("acme_app_user", Action(kind, "roles", None), DESIRED)


def test_an_account_dropped_after_the_plan_is_named() -> None:
    session = _session(lambda query, params: [])

    with pytest.raises(DriverError, match='account "acme_app_user" does not exist'):
        session.apply_action("acme_app_user", Action(ActionKind.GRANT, "ACME_ROLE", None), DESIRED)
