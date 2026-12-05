"""Draw a password, hand it over, then change the account (UC-2 §6.4).

The order is the point of this module. On an unseen path the irreversible step
is the database change, because it ends the old password, so the hand-over
comes first. A delivery that fails raises before ``ddl`` runs: the store holds
a value that authenticates nothing and the old password still works. A change
that fails after a delivery raises with the receipt attached, so the caller can
report that the store holds a value that logs in nowhere
(:func:`receipt_of`).

Nothing here reads a secret's value. The password is drawn, passed to the
backend and passed to ``ddl``, and each of those is a permitted site of its own.
"""

from __future__ import annotations

import contextlib
from collections.abc import Callable
from dataclasses import dataclass

from sopuli.config import ExpandedTarget, PasswordPolicy
from sopuli.delivery import DeliveryBackend, Receipt
from sopuli.driver.protocol import AccountChange
from sopuli.passwords import ByteLimit, generate
from sopuli.secrets import Secret

#: The attribute a failure from ``ddl`` carries the receipt in.
_RECEIPT_ATTRIBUTE = "handover_receipt"


@dataclass(frozen=True)
class Handed:
    """What one hand-over produced: the receipt, and what the change did.

    ``receipt`` is ``None`` where no backend was given, which is the seen path:
    its password goes to the screen, and that is not a delivery.
    """

    receipt: Receipt | None
    changes: tuple[AccountChange, ...]


def receipt_of(error: BaseException) -> Receipt | None:
    """The receipt a failed hand-over left behind, or ``None``.

    ``None`` for a failure before the delivery completed, and for a run with no
    backend.
    """
    found = getattr(error, _RECEIPT_ATTRIBUTE, None)
    return found if isinstance(found, Receipt) else None


def deliver_then(
    policy: PasswordPolicy,
    *,
    limit: ByteLimit | None,
    target: ExpandedTarget,
    account: str,
    backend: DeliveryBackend | None,
    ddl: Callable[[Secret], tuple[AccountChange, ...]],
    on_delivered: Callable[[Receipt | None], None] | None = None,
) -> Handed:
    """Draw a password, deliver it, then call ``ddl`` with it.

    ``account`` is the name the backend is told, so the caller has already
    chosen between the name as typed and the name the database stores.
    ``on_delivered`` is called with the receipt after the delivery and before
    ``ddl``, for a ``ddl`` that needs the receipt's token.
    """
    secret = generate(policy, limit=limit, target=target.name)
    receipt = (
        None if backend is None else backend.deliver(secret, account=account, target=target.name)
    )
    if on_delivered is not None:
        on_delivered(receipt)
    try:
        changes = ddl(secret)
    except Exception as error:
        # An exception type with no instance dict cannot carry it.
        with contextlib.suppress(AttributeError):
            setattr(error, _RECEIPT_ATTRIBUTE, receipt)
        raise
    return Handed(receipt=receipt, changes=changes)
