"""The values MariaDB stores for a password, computed on the client. Tier 0.

Invariant 15 on MariaDB (#1267, decided on #1220): MariaDB keeps the password
of ``IDENTIFIED BY '…'`` and ``USING PASSWORD('…')`` in clear in its logs and in
``performance_schema``, also when the statement fails
(``sql/mariadb/01_password_text_probe.py``). So the driver computes the value
the server stores and sends ``IDENTIFIED VIA <plugin> USING '<value>'``, which
lands everywhere with the value and no password
(``docs/design/02-mariadb-privileges.md`` §6). The value is never the password,
but it is returned as a :class:`~sopuli.secrets.Secret`: it allows an offline
guess, and a ``mysql_native_password`` value with one captured login handshake
is enough to log in (#1267, decision 4).

Two plugins take a value this module computes. Each is over the password's
UTF-8 bytes, which is what the server hashes for ``PASSWORD('…')`` on a
``utf8mb4`` connection:

- ``mysql_native_password``: ``*`` and the upper-case hex of
  SHA1(SHA1(password)). MySQL's driver does not use it; MariaDB loads this
  plugin by default.
- ``ed25519``: the Ed25519 public key of RFC 8032, derived from SHA-512 of the
  password, in base 64 without the trailing ``=``. The password is not a
  32-byte seed: it is hashed whatever its length, so a library call that takes
  only a seed does not compute it. PyNaCl does the curve arithmetic, as it does
  for PyMySQL's own ``ed25519`` login.

Both agree with the server's own ``PASSWORD()`` value, and an account with only
``CREATE USER`` sets each (``02_client_hash_probe.py``, CH1 and CH2).

**At most 1024 bytes** (:mod:`~sopuli.driver.mariadb.limits`). The server
never sees the password, only the value, so it has nothing to limit: a password
of 1 byte to 1 MiB is set and logs in with PyMySQL, on each plugin and on every
release measured (``09_password_length_probe.py``, PW1). The limit is for the
application's client.
"""

from __future__ import annotations

import base64
import hashlib
import re

# PyNaCl comes with the `mariadb` extra, for PyMySQL's own ed25519 login and for
# this value (#1267, decision 5). Imported at the top, not when a value is
# computed: an install without it then fails as the driver's modules load, which
# `registry.resolve` turns into `DriverNotInstalledError`, because the driver's
# `provides` lists `nacl`. A later import would fail in the middle of a run.
from nacl.bindings import crypto_scalarmult_ed25519_base_noclamp

from sopuli.driver.mariadb.limits import LIMIT
from sopuli.driver.mysql_family.accounts import Principal

# Re-exported: the driver's callers and tests catch it from here.
from sopuli.driver.mysql_family.password import (
    PasswordNotAdmissibleError as PasswordNotAdmissibleError,
)
from sopuli.driver.mysql_family.password import refuse_longer, refuse_unusable
from sopuli.secrets import Secret

#: The plugins this module computes a value for, by the server's name.
NATIVE = "mysql_native_password"
ED25519 = "ed25519"


def admit(secret: Secret) -> None:
    """Refuse a password the target cannot take, before anything is computed.

    What :func:`~sopuli.driver.mysql_family.password.refuse_unusable` refuses,
    and more than :data:`~sopuli.driver.mariadb.limits.MAX_PASSWORD_BYTES`.
    """
    text = secret.reveal()
    refuse_unusable(text)
    refuse_longer(
        text,
        LIMIT,
        product="a MariaDB target",
        hint=(
            "an application's client may not log in with a longer one; lower the "
            "policy's `length`, or use a charset of one-byte characters"
        ),
    )


def _utf8(secret: Secret) -> bytes:
    return secret.reveal().encode("utf-8")


def native_value(secret: Secret) -> Secret:
    """The value ``mysql_native_password`` stores for ``secret``."""
    inner = hashlib.sha1(_utf8(secret)).digest()
    return Secret("*" + hashlib.sha1(inner).hexdigest().upper())


def ed25519_value(secret: Secret) -> Secret:
    """The value ``ed25519`` stores for ``secret``: RFC 8032's public key.

    The scalar is the first half of SHA-512 of the password, clamped as RFC 8032
    §5.1.5 says: the low three bits and the top bit cleared, and bit 254 set.
    """
    scalar = bytearray(hashlib.sha512(_utf8(secret)).digest()[:32])
    scalar[0] &= 248
    scalar[31] &= 127
    scalar[31] |= 64
    public = crypto_scalarmult_ed25519_base_noclamp(bytes(scalar))
    return Secret(base64.b64encode(public).decode("ascii").rstrip("="))


#: Each plugin's value, by the server's name for the plugin.
VALUES = {NATIVE: native_value, ED25519: ed25519_value}

#: The shape of each plugin's value. A value is checked against it before it
#: goes between quotes, so nothing but these characters is ever sent there.
SHAPES = {
    NATIVE: re.compile(r"\*[0-9A-F]{40}"),
    ED25519: re.compile(r"[A-Za-z0-9+/]{43}"),
}


def _value(plugin: str, secret: Secret) -> str:
    """``secret``'s value for ``plugin``, checked against its shape before it
    goes between quotes."""
    value = VALUES[plugin](secret).reveal()
    if not SHAPES[plugin].fullmatch(value):
        raise ValueError(f"the {plugin} value has the wrong shape")
    return value


def alter_user(user: str, host: str, plugin: str, secret: Secret, *, expire: bool = False) -> str:
    """The statement that sets ``secret``, by its value for ``plugin``:
    ``ALTER USER … IDENTIFIED VIA <plugin> USING '<value>'`` (§6). The plugin
    is the account's own, so the tool never changes it. With ``expire`` it
    ends ``PASSWORD EXPIRE``, so the password is set and expired by one
    statement, and a failure leaves neither."""
    statement = (
        f"ALTER USER {Principal(user, host).sql()} IDENTIFIED VIA {plugin} "
        f"USING '{_value(plugin, secret)}'"
    )
    return f"{statement} PASSWORD EXPIRE" if expire else statement


def create_user(user: str, host: str, plugin: str, secret: Secret) -> str:
    """The statement `user apply` creates an account with: ``CREATE USER …
    IDENTIFIED VIA <plugin> USING '<value>'``, and no other attribute (UC-4
    §7.4). The plugin is the entry's ``mariadb.plugin``, one of
    :data:`VALUES`; the value is checked against its shape, as
    :func:`alter_user`'s is, so nothing but a value goes between the quotes
    (invariant 15). The server keeps the statement as sent, with the value
    and never the password (``19_user_apply_probe.py``, UA1)."""
    if plugin not in VALUES:
        raise ValueError(f"no account is created with the plugin {plugin!r}")
    return (
        f"CREATE USER {Principal(user, host).sql()} IDENTIFIED VIA {plugin} "
        f"USING '{_value(plugin, secret)}'"
    )


def alter_user_rollover(user: str, host: str, plugin: str, new: Secret, old: Secret) -> str:
    """The statement that opens a rollover: ``ALTER USER … IDENTIFIED VIA
    <plugin> USING '<new>' OR <plugin> USING '<old>'`` (#1271). Both passwords
    log in until the new value is sent alone (``03_dual_password_probe.py``,
    DP2; ``11_rollover_expiry_probe.py``, RE4).

    **The new value comes first.** PyMySQL uses only the first method of an
    ``ed25519`` ``OR``, so the new password is the one it logs in with, and
    the tool's login after the change can confirm it (RE5). Both methods use
    the account's own plugin."""
    return (
        f"ALTER USER {Principal(user, host).sql()} IDENTIFIED VIA {plugin} "
        f"USING '{_value(plugin, new)}' OR {plugin} USING '{_value(plugin, old)}'"
    )


_QUOTED = re.compile(r"USING\s+'[^']*'", re.IGNORECASE)
#: Each of :data:`SHAPES`, standing alone: not a part of a longer run of the
#: same characters. Built from them, so a value the statement may carry is a
#: value the scrub finds.
_VALUE = re.compile(
    "|".join(
        rf"(?<![A-Za-z0-9+/])(?:{shape.pattern})(?![A-Za-z0-9+/=])" for shape in SHAPES.values()
    )
)


def scrub(message: str) -> str:
    """The server's message about :func:`alter_user`'s statement, with the
    value written as ``***``. The server may quote part of the statement, and
    the value is worth an offline guess (§6)."""
    return _VALUE.sub("***", _QUOTED.sub("USING '***'", message))
