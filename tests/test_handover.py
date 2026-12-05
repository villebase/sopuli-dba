"""The deliver-then-change step (UC-2 §6.4), on its own."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from sopuli.config import PasswordPolicy
from sopuli.delivery import Receipt
from sopuli.driver.protocol import AccountChange
from sopuli.handover import Handed, deliver_then
from sopuli.secrets import Secret

POLICY = PasswordPolicy(length=12, charset="alnum", first_char="alpha", require=(("digit", 1),))
TARGET = SimpleNamespace(name="t1")


class _Backend:
    stored_name = False

    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.delivered: list[Secret] = []

    def preflight(self, *, account: str, target: str) -> None:
        return None

    def deliver(self, secret: Secret, *, account: str, target: str) -> Receipt:
        if self.fail:
            raise RuntimeError("store refused")
        self.delivered.append(secret)
        return Receipt(method="fake", accessor="acc")


def _run(backend: _Backend, ddl: object) -> Handed:
    return deliver_then(
        POLICY,
        limit=None,
        target=TARGET,  # type: ignore[arg-type]
        account="acme_alice",
        backend=backend,
        ddl=ddl,  # type: ignore[arg-type]
    )


def test_delivery_failure_skips_ddl() -> None:
    called: list[Secret] = []

    def ddl(secret: Secret) -> tuple[AccountChange, ...]:
        called.append(secret)
        return ()

    with pytest.raises(RuntimeError, match="store refused"):
        _run(_Backend(fail=True), ddl)
    assert called == []


def test_ddl_failure_keeps_receipt() -> None:
    backend = _Backend()

    def ddl(secret: Secret) -> tuple[AccountChange, ...]:
        raise ValueError("server refused")

    kept: list[Receipt | None] = []
    with pytest.raises(ValueError, match="server refused"):
        deliver_then(
            POLICY,
            limit=None,
            target=TARGET,  # type: ignore[arg-type]
            account="acme_alice",
            backend=backend,
            ddl=ddl,
            on_delivered=kept.append,
        )
    assert len(kept) == 1
    assert kept[0] is not None
    assert kept[0].accessor == "acc"
    assert len(backend.delivered) == 1


def test_on_delivered_runs_before_ddl() -> None:
    order: list[str] = []

    def ddl(secret: Secret) -> tuple[AccountChange, ...]:
        order.append("ddl")
        return ()

    deliver_then(
        POLICY,
        limit=None,
        target=TARGET,  # type: ignore[arg-type]
        account="acme_alice",
        backend=_Backend(),
        ddl=ddl,
        on_delivered=lambda receipt: order.append("on_delivered"),
    )
    assert order == ["on_delivered", "ddl"]


def test_no_backend_runs_ddl_and_has_no_receipt() -> None:
    called: list[Secret] = []
    told: list[Receipt | None] = []

    def ddl(secret: Secret) -> tuple[AccountChange, ...]:
        called.append(secret)
        return ()

    handed = deliver_then(
        POLICY,
        limit=None,
        target=TARGET,  # type: ignore[arg-type]
        account="acme_alice",
        backend=None,
        ddl=ddl,
        on_delivered=told.append,
    )
    assert len(called) == 1
    assert told == [None]
    assert handed.receipt is None


def test_success_hands_the_same_secret_to_both() -> None:
    backend = _Backend()
    seen: list[Secret] = []

    def ddl(secret: Secret) -> tuple[AccountChange, ...]:
        seen.append(secret)
        return ()

    handed = _run(backend, ddl)
    assert len(seen) == 1
    assert seen[0] is backend.delivered[0]
    assert handed.changes == ()
    assert handed.receipt is not None
