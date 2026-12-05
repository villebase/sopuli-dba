"""Every place the tool turns a `Secret` back into plaintext, pinned.

`CLAUDE.md` invariant 2 permits the vault write, the driver call, `policy sample
--reveal`, UC-2's seen reset, and the wrapping token an unseen delivery hands
back. Each is argued for in the module that holds it, and each must stay where
it is. The seen path's first guard is *one reveal site*.

A guard that is only a sentence in a docstring decays silently. This file checks
the set of sites instead, as `tests/settings/test_settings_are_wired.py` does for
settings.

**A tripwire, not a proof.** What it checks is where `.reveal()` is *called*, by
parsing the tree rather than grepping, so a call inside a comment or a docstring
does not count and a call spelled `getattr(secret, "reveal")()` would not be
caught. Every real call is an ordinary attribute call; catching the clever form
needs dataflow analysis.

Adding a site means adding it here **and** to invariant 2, in the same change.
That is the point: the edit is small, and it is impossible to make by accident.

**Two classes of site.** Invariant 2 enumerates the paths a *password* may
take, and those are the entries that carry a number. The others -- the vault
login, the token on the wire, and a webhook URL -- are credentials the tool
*presents to a service it is calling*, which is a separate and already-accepted
class: a credential that never reached the wire would authenticate nothing.
Adding one of those is not a new exception to invariant 2, and saying so here is
what keeps somebody from either renumbering the invariant or sneaking a password
path in under this heading.
"""

from __future__ import annotations

import ast
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src" / "sopuli"

#: The permitted sites, by module path and by why invariant 2 allows each.
#:
#: Keyed by path rather than counted, because a count would stay green while a
#: reveal moved from the driver call into, say, a log formatter -- and the
#: location is most of the argument for each site.
PERMITTED = {
    "driver/oracle/client.py": "the driver call -- invariant 2's second exception",
    "driver/postgres/connection.py": "the driver call, for PostgreSQL",
    "driver/mysql_family/connection.py": "the driver call, for a PyMySQL connection",
    "driver/mssql/connection.py": "the driver call, for an ODBC connection to SQL Server",
    "driver/postgres/password.py": (
        "the driver call, for PostgreSQL: the password goes to libpq on this machine, "
        "which computes the SCRAM verifier the statement carries (invariant 15). The "
        "password itself is not sent"
    ),
    "driver/mysql/password.py": (
        "the driver call, for MySQL: the password is hashed on this machine into the "
        "caching_sha2_password value the statement carries (invariant 15). The "
        "password itself is not sent"
    ),
    "driver/mariadb/password.py": (
        "the driver call, for MariaDB: the password is hashed on this machine into the "
        "mysql_native_password or ed25519 value the statement carries (invariant 15). "
        "The password itself is not sent"
    ),
    "driver/mssql/password.py": (
        "the driver call, for SQL Server: the password is hashed on this machine into the "
        "value `ALTER LOGIN … HASHED` carries (#1551), and UC-2's seen reset sends it in "
        "clear with `MUST_CHANGE`, which has no value form: invariant 15's SQL Server "
        "exception (#1554)"
    ),
    "output/policy_view.py": "`policy sample --reveal` -- the third; a sample is not a credential",
    "output/reset_view.py": (
        "UC-2's seen reset -- the fourth, under five structural guards (decision #439)"
    ),
    "output/delivery_view.py": (
        "the retrieval credential an unseen delivery returns -- a wrapping token, or a "
        "one-time link or its key (decision #445). Not a password, but UC-2 6.1's rule "
        "covers it because it is about reach rather than value (UC-2 §6.6)"
    ),
    "delivery/vault_wrapped.py": (
        "the vault write -- invariant 2's first exception, reached as a wrap rather "
        "than a KV put (UC-2 §6.6)"
    ),
    "delivery/vault_path.py": (
        "the vault write -- invariant 2's first exception, as a KV v2 put to a path "
        "only the person's own identity reads (UC-2 §6.6, decision #447)"
    ),
    "delivery/yopass.py": (
        "the encryption before a Yopass create -- the method's store write, as the vault "
        "write is invariant 2's first exception, and only ciphertext leaves the process; "
        "and the link it returns, which holds the key and is the fifth exception's "
        "retrieval credential (UC-2 §6.6, decision #445)"
    ),
    "delivery/onepassword.py": (
        "the password, passed to 1Password's SDK, which writes it into the item it shares "
        "-- the method's store write, as the vault write is invariant 2's first exception "
        "(#446); and the service account token, presented to the SDK to log in, for "
        "`_auth.py`'s reason: a credential the tool presents to a service it is calling"
    ),
    "kubernetes_secret.py": (
        "the promoted password, passed to `kubectl replace` on stdin inside the Secret "
        "it writes -- the Secret's store write, as the vault write is invariant 2's first "
        "exception (C19, #1704)"
    ),
    "passwords.py": "generation's own validation, which never leaves the process",
    "driver/oracle/verifier.py": (
        "`check --method hash`'s comparison (UC-1 §7) -- `passwords.py`'s reason: the "
        "password is hashed in the process and compared there, and neither it nor the "
        "derived digest is sent anywhere. Invariant 14 is why it is here and not in SQL"
    ),
    "store/credentials.py": "the vault write -- invariant 2's first exception",
    "store/hashicorp/_auth.py": "the vault login, which is the write's other half",
    "os_keyring.py": (
        "`keyring set` (decision #1417): the tool's own credential, such as a vault "
        "token, which the operator typed or piped in, passed to the OS keyring that "
        "the tool reads it back from -- the vault login's class, not a numbered "
        "exception, as no managed password takes this path; and the comparison with "
        "the entry's old value, made in the process for `passwords.py`'s reason"
    ),
    "store/hashicorp/_transport.py": "the token on the wire, for the same reason",
    "store/file/_crypto.py": (
        "the file store's age identity, given to pyrage in the process to decrypt the "
        "store -- `_auth.py`'s reason: material the tool opens its own store with. It "
        "is never written or sent. The passwords it encrypts arrive revealed by "
        "`store/credentials.py`, the vault write, and only ciphertext leaves (#1415)"
    ),
    "notify/webhook.py": (
        "a webhook URL on the wire -- `_transport.py`'s reason, not a sixth "
        "numbered exception: invariant 2 enumerates the paths a *password* may take, "
        "and material the tool presents to a service it is calling has always been a "
        "separate already-accepted class. A chat URL is a credential (C9), so it is a "
        "`Secret`, and it is revealed where every credential is -- at the wire -- "
        "and once before, to check its scheme and host, which lets neither out"
    ),
    "driver/oracle/statements.py": "building the DDL, which is the driver call's text",
    "driver/oracle/trace.py": (
        "issuing that DDL -- the one cursor.execute it reaches, beside the debug line "
        "that logs its redacted form"
    ),
}


def _reveal_sites() -> dict[str, list[int]]:
    """Every ``.reveal()`` call in ``src/``, by module path.

    Parsed rather than grepped: `secrets.py` documents the method with a doctest
    and half the codebase mentions it in prose, so a text search reports a dozen
    files that call nothing.
    """
    found: dict[str, list[int]] = {}
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "reveal"
            ):
                found.setdefault(path.relative_to(SRC).as_posix(), []).append(node.lineno)
    return found


def test_every_reveal_site_is_one_invariant_2_permits() -> None:
    """The sweep itself. A new site fails here until somebody argues for it."""
    unexpected = {
        where: lines for where, lines in _reveal_sites().items() if where not in PERMITTED
    }

    assert not unexpected, (
        f"plaintext is revealed somewhere invariant 2 does not permit: {unexpected}. "
        f"Either move it behind one of the permitted sites, or -- if it is genuinely a "
        f"new exception -- say so in `CLAUDE.md` invariant 2 and add it to PERMITTED "
        f"here. A new exception is a decision, not an implementation detail."
    )


def test_the_permitted_list_has_not_gone_stale() -> None:
    """The other direction, and the one that lasts.

    A path listed here that no longer reveals anything is a permission nobody
    needs, and leaving it would make the next reveal added to that module invisible
    to the test above. Same argument as `inert_reason`'s second test one layer over.
    """
    sites = _reveal_sites()
    stale = sorted(where for where in PERMITTED if where not in sites)

    assert not stale, (
        f"listed as permitted and revealing nothing: {stale}. Delete the entry -- a "
        f"stale permission is what lets the next one in without being noticed."
    )


def test_the_seen_path_reveals_in_exactly_one_place() -> None:
    """The seen path's first guard, asserted rather than described.

    The whole of UC-2's fourth exception is that there is *one* site, in the seen
    path's own view module, reachable only where the delivery method is `manual`.
    Two calls in that file would be two things to keep reachable-only, which is
    the shape the guard exists to prevent.
    """
    assert len(_reveal_sites()["output/reset_view.py"]) == 1


def test_the_sweep_finds_a_call_it_should() -> None:
    """A detector that answered "nothing anywhere" would make both tests above
    vacuous for ever. The driver call is the one site that cannot go away: every
    connection this tool opens goes through it."""
    assert _reveal_sites().get("driver/oracle/client.py")
