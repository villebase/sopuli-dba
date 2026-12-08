"""How a PyMySQL exception from a MariaDB server is classified. Tier 0.

The shared rules (:mod:`sopuli.driver.mysql_family.errors`): the numbers both
products send, measured on both, and PyMySQL's own. Then the numbers MariaDB
alone sends, each joining with the verb that meets it: ``4151`` for a locked
account and ``4150`` for a blocked one, which a login meets (#1270).
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from sopuli.driver.mysql_family import errors as family
from sopuli.driver.mysql_family.errors import AUTHENTICATION, Diagnosis, Rule
from sopuli.exit_codes import ExitCode

#: ``ER_ACCOUNT_HAS_BEEN_LOCKED``: ``ACCOUNT LOCK``, answered only to the right
#: password: "Access denied, this account is locked" (11.8.9; LK1).
ACCOUNT_LOCKED = 4151
#: ``ER_USER_IS_BLOCKED``: ``max_password_errors`` failed logins, answered to
#: any password: "User is blocked because of too many credential errors;
#: unblock with 'ALTER USER / FLUSH PRIVILEGES'" (11.8.9; LK4).
ACCOUNT_BLOCKED = 4150

#: ``ER_PLUGIN_IS_NOT_LOADED``: a create naming ``ed25519`` before the plugin
#: is installed, "Plugin 'ed25519' is not loaded" (``19_user_apply_probe.py``,
#: UA4).
PLUGIN_NOT_LOADED = 1524
#: ``ER_ACCESS_DENIED_NO_PASSWORD_ERROR``: a grant or a revoke of a role the
#: session does not administer, "Access denied for user ..." (UA3). Its
#: SQLSTATE is 28000, the class of a failed login, but it answers a statement
#: on an open session, so it is mapped by its number, as a missing right, not
#: as an authentication failure.
ROLE_ACCESS_DENIED = 1698
#: ``ER_INVALID_ROLE``: a grant of a role that does not exist, "Invalid role
#: specification", and a ``SET DEFAULT ROLE`` naming a role the account does
#: not hold (UA4).
INVALID_ROLE = 1959
#: ``ER_CANNOT_REVOKE_ROLE``: a revoke of a role the account does not hold
#: (UA4). MySQL answers the same revoke with success.
CANNOT_REVOKE_ROLE = 1962

#: The numbers MariaDB alone sends.
MARIADB_RULES = {
    PLUGIN_NOT_LOADED: Rule(
        "database",
        hint="the server does not have the authentication plugin loaded; INSTALL SONAME loads it",
    ),
    ROLE_ACCESS_DENIED: Rule(
        "authorization",
        hint="the session lacks the right to the role: it needs it WITH ADMIN OPTION",
    ),
    INVALID_ROLE: Rule(
        "database",
        hint="the role does not exist, or the account does not hold it",
    ),
    CANNOT_REVOKE_ROLE: Rule(
        "database",
        hint="the account does not hold the role the statement revokes",
    ),
    ACCOUNT_LOCKED: Rule(
        AUTHENTICATION,
        exit_code=ExitCode.AUTH_FAILURE,
        hint="the account is locked (ACCOUNT LOCK); ACCOUNT UNLOCK ends it",
    ),
    ACCOUNT_BLOCKED: Rule(
        AUTHENTICATION,
        exit_code=ExitCode.AUTH_FAILURE,
        hint=(
            "too many failed logins blocked the account (max_password_errors), and the "
            "server refuses the right password too until ACCOUNT UNLOCK or FLUSH "
            "PRIVILEGES ends it. Nothing the tool account reads shows the block"
        ),
    ),
}

#: Every number the MariaDB driver names: the shared ones and its own.
RULES = {**family.RULES, **MARIADB_RULES}

#: :data:`RULES` while a session is being opened, where ``1698`` is a failed
#: login: the rule of ``1045``, ``ACCESS_DENIED``.
CONNECT_RULES = {**RULES, ROLE_ACCESS_DENIED: family.RULES[family.ACCESS_DENIED]}

CERTIFICATE_HINT = (
    "the server certificate did not pass the check `mariadb.ssl_mode` asks for: set "
    "`mariadb.ssl_ca` to the CA file that issued it, and connect by the name it carries"
)


def from_error(
    exc: Any, *, connecting: bool = False, scrub: Callable[[str], str] = family.unchanged
) -> Diagnosis:
    """Classify a PyMySQL exception from a MariaDB server under :data:`RULES`,
    with :data:`CERTIFICATE_HINT`.

    ``1698`` means two things. On an open session it is a role the session
    lacks the right to (UA3), as :data:`RULES` has it. While connecting it is
    a failed login, such as a ``unix_socket`` account reached by another OS
    user, so it is classified as ``1045`` is."""
    rules = CONNECT_RULES if connecting else RULES
    return family.from_error(
        exc, rules=rules, certificate_hint=CERTIFICATE_HINT, connecting=connecting, scrub=scrub
    )
