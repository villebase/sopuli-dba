"""The transport and the error mapping, without a Vault (ADR-005).

Tier 0: every case here is a decision the adapter makes *before* or *after* the
network, so none of it needs a container. What it covers is the half that is
hardest to see in a live test — a client built with the wrong verification
setting still works against a store whose certificate is fine, and a status
misclassified as a lost race looks like an ordinary retry until the day it is a
wall.
"""

from __future__ import annotations

import socket
import ssl
from pathlib import Path
from typing import Any

import pytest

# Tier 0 by tier -- no container, no network -- but not by *install shape*: the
# subject is the client `sopuli[hashicorp]` installs, so there is nothing to
# assert without it. A skip rather than a collection error, so the rest of the
# suite still runs on a base+dev install (`04-testing.md` §3).
httpx = pytest.importorskip("httpx", reason="the hashicorp extra is not installed")

from sopuli.config.model import Vault, VaultTls  # noqa: E402
from sopuli.secrets import Secret  # noqa: E402
from sopuli.store.hashicorp._errors import (  # noqa: E402
    StoreAuthError,
    StoreUnavailableError,
    messages,
    raise_for,
)
from sopuli.store.hashicorp._transport import (  # noqa: E402
    DEFAULT_TIMEOUT_S,
    Transport,
    build_ssl_context,
    build_transport,
)
from sopuli.store.protocol import CasConflictError, StoreError  # noqa: E402

PATH = "apps/acme/lock"


def vault(**overrides: object) -> Vault:
    fields: dict[str, object] = {
        "name": "vault-prod",
        "type": "hashicorp",
        "addr": "https://vault.example.com",
    }
    fields.update(overrides)
    return Vault(**fields)  # type: ignore[arg-type]


# ------------------------------------------------------------ error mapping ---
#
# The three 400s Vault answers, all mentioning the check-and-set parameter, and
# only one of them a lost race. Measured against hashicorp/vault:2.0.4.


def test_a_lost_race_is_a_conflict() -> None:
    body = {"errors": ["check-and-set parameter did not match the current version"]}

    with pytest.raises(CasConflictError) as caught:
        raise_for(400, body, path=PATH)

    assert PATH in str(caught.value)
    # The server's own words survive the mapping (CLAUDE.md, Style).
    assert "did not match the current version" in str(caught.value)


def test_a_missing_cas_where_one_is_required_is_not_a_conflict() -> None:
    """The trap ADR-005 names: this message opens with the same words as the
    conflict's, and the lock paths set `cas_required: true`, so it is
    reachable by design. Reported as a race, a run would announce that somebody
    beat it to the path when nobody was there."""
    body = {"errors": ["check-and-set parameter required for this call"]}

    with pytest.raises(StoreError) as caught:
        raise_for(400, body, path=PATH)

    assert not isinstance(caught.value, CasConflictError)


def test_a_malformed_cas_is_not_a_conflict() -> None:
    body = {"errors": ["error parsing check-and-set parameter"]}

    with pytest.raises(StoreError) as caught:
        raise_for(400, body, path=PATH)

    assert not isinstance(caught.value, CasConflictError)


def test_an_unrecognised_400_fails_closed() -> None:
    """The rule that decides the whole module. Misclassifying a real conflict
    costs one retry; misclassifying a hard error as a lost race retries into a
    wall."""
    with pytest.raises(StoreError) as caught:
        raise_for(400, {"errors": ["something nobody has seen before"]}, path=PATH)

    assert not isinstance(caught.value, CasConflictError)


@pytest.mark.parametrize("status", [401, 403])
def test_a_refused_token_is_an_authorization_failure(status: int) -> None:
    """`authorization`, not `vault`: what an operator does next is look at a
    policy or a token, not at the store."""
    with pytest.raises(StoreAuthError) as caught:
        raise_for(status, {"errors": ["permission denied"]}, path=PATH)

    assert caught.value.category == "authorization"


#: What Vault 2.0.4 answered in the tier-1 stack, for an invalid token and for a
#: policy that denies the path or the PATCH verb. Each one is a 403.
VAULT_REFUSALS = [
    {"errors": ["2 errors occurred:\n\t* permission denied\n\t* invalid token\n\n"]},
    {"errors": ["1 error occurred:\n\t* permission denied\n\n"]},
    {"errors": ["permission denied"]},
]


@pytest.mark.parametrize("body", VAULT_REFUSALS)
def test_a_refusal_from_vault_keeps_the_token_message(body: dict[str, Any]) -> None:
    with pytest.raises(StoreAuthError) as caught:
        raise_for(403, body, path=PATH)

    assert "the store refused this token" in str(caught.value)
    assert "not in Vault's format" not in str(caught.value)


@pytest.mark.parametrize(
    ("status", "body"),
    [
        # What a WAF that blocks PATCH answered (#904).
        (401, {"code": "401", "message": "Unauthorized"}),
        (403, {"message": "Forbidden"}),
        # The transport hands over `None` for a body that is empty or not JSON.
        (401, None),
        (403, "<html>Forbidden</html>"),
    ],
)
def test_a_refusal_that_did_not_come_from_vault_says_so(status: int, body: Any) -> None:
    """#905: the token message would send the reader to a policy that is fine."""
    with pytest.raises(StoreAuthError) as caught:
        raise_for(status, body, path=PATH)

    rendered = str(caught.value)
    assert f"refused with {status}, and the answer was not in Vault's format" in rendered
    assert "the store refused this token" not in rendered
    # The shared mapper serves every verb and KV v1, so it names no PATCH remedy,
    # and it keeps the token advice, because the body's shape is only evidence.
    hint = str(caught.value.hint)
    assert "merge_patch" not in hint
    assert "proxy or WAF" in hint
    assert "has not expired" in hint
    assert caught.value.category == "authorization"


def test_a_body_that_did_not_come_from_vault_is_not_quoted() -> None:
    """A proxy may echo the request, and the body of a write holds passwords."""
    with pytest.raises(StoreAuthError) as caught:
        raise_for(401, {"message": "echo: acme-password-1"}, path=PATH)

    assert "acme-password-1" not in str(caught.value)
    assert "acme-password-1" not in str(caught.value.hint)


@pytest.mark.parametrize("status", [429, 472, 473, 503])
def test_sealed_and_standby_are_told_apart_from_ordinary_failure(status: int) -> None:
    """Worth retrying, and worth naming: "the vault is sealed" is something an
    operator can act on in a way that "500" is not."""
    with pytest.raises(StoreUnavailableError):
        raise_for(status, {"errors": []}, path=PATH)


def test_a_body_that_is_not_vaults_own_still_produces_an_error() -> None:
    """A proxy in front of the store answers HTML, and the status is still the
    fact worth reporting."""
    with pytest.raises(StoreError) as caught:
        raise_for(502, "<html>Bad Gateway</html>", path=PATH)

    assert "502" in str(caught.value)


def test_messages_reads_vaults_error_list_and_nothing_else() -> None:
    assert messages({"errors": ["a", "b"]}) == ["a", "b"]
    assert messages({"errors": []}) == []
    assert messages({"data": {}}) == []
    assert messages(None) == []


@pytest.mark.parametrize(
    ("entry", "line"),
    [
        (VAULT_REFUSALS[0]["errors"][0], "permission denied; invalid token"),
        (VAULT_REFUSALS[1]["errors"][0], "permission denied"),
        ("permission denied", "permission denied"),
        ("permission denied\n", "permission denied"),
        # A nested multi-error, in the format Go's `multierror` gives it.
        (
            "2 errors occurred:\n\t* 2 errors occurred:\n\t* a\n\t* b\n\n\n\t* c\n\n",
            "a; b; c",
        ),
        # A reason of two lines is one reason, and a tab may follow the `*`.
        ("2 errors occurred:\n\t*\ta\n\tdetail\n\t* b\n\n", "a detail; b"),
        # Nothing but a header: the header is better than an empty reason.
        ("0 errors occurred:\n\n", "0 errors occurred:"),
    ],
)
def test_messages_makes_a_multi_error_entry_one_line(entry: str, line: str) -> None:
    """#934: a run document keeps the first line of a message, and Vault's multi-error
    entry would keep only `2 errors occurred:` and lose the reasons."""
    assert messages({"errors": [entry]}) == [line]


def test_messages_leaves_any_other_multi_line_entry_multi_line() -> None:
    """Only the multi-error format is joined. Any other entry keeps its lines, so
    the first-line trim in the CLI still applies to it."""
    assert messages({"errors": ["first\nsecond\n"]}) == ["first\nsecond"]


def test_a_refused_token_keeps_vaults_reasons_on_the_first_line() -> None:
    with pytest.raises(StoreAuthError) as caught:
        raise_for(403, VAULT_REFUSALS[0], path=PATH)

    first_line = str(caught.value).splitlines()[0]
    assert first_line.endswith(": permission denied; invalid token")


# ---------------------------------------------------------------- transport ---


def test_the_token_travels_as_a_header_and_never_in_the_url() -> None:
    transport = build_transport(vault(), token=Secret("s.aaaa"))

    assert transport._client.headers["X-Vault-Token"] == "s.aaaa"  # noqa: SLF001


def test_a_namespace_is_sent_only_when_configured() -> None:
    """Absent means the header is not sent, which is a different request from
    sending it empty: an empty namespace addresses the root one."""
    without = build_transport(vault(), token=Secret("t"))
    with_one = build_transport(vault(namespace="acme/platform"), token=Secret("t"))

    assert "X-Vault-Namespace" not in without._client.headers  # noqa: SLF001
    assert with_one._client.headers["X-Vault-Namespace"] == "acme/platform"  # noqa: SLF001


def test_a_store_without_a_timeout_still_gets_one() -> None:
    """`httpx` has no default and the advisory lock is held while a request is
    outstanding, so "unset" cannot mean "wait forever"."""
    transport = build_transport(vault(), token=Secret("t"))

    assert transport._client.timeout.read == DEFAULT_TIMEOUT_S  # noqa: SLF001


def test_a_configured_timeout_wins() -> None:
    transport = build_transport(vault(timeout_s=3), token=Secret("t"))

    assert transport._client.timeout.read == 3  # noqa: SLF001


def test_a_store_with_no_address_is_refused_before_any_request() -> None:
    with pytest.raises(StoreError) as caught:
        build_transport(vault(addr=None), token=Secret("t"))

    assert "addr" in str(caught.value)


def test_a_token_httpx_cannot_send_is_refused_without_quoting_it() -> None:
    """httpx encodes a header as ASCII, and its error quotes the character it
    could not encode, which is part of the token (#785)."""
    with pytest.raises(StoreError) as caught:
        build_transport(vault(), token=Secret("hvs.EXAMPLEéTOKEN"))

    assert caught.value.message == (
        "vault 'vault-prod': the client could not be built: UnicodeEncodeError"
    )


def test_a_body_httpx_cannot_encode_is_reported_by_its_error_type() -> None:
    """A body holds a secret on a write and on a login, and an encoding error
    quotes a character of it and its position (#785)."""
    transport = Transport(
        httpx.Client(
            base_url="https://vault.example.com",
            transport=httpx.MockTransport(lambda _: httpx.Response(204)),
        )
    )

    with pytest.raises(StoreError) as caught:
        transport.request("POST", "kv/data/acme", json={"password": "EXAMPLE\udce9SECRET"})

    assert caught.value.message == "the request to the store failed: UnicodeEncodeError"
    assert "EXAMPLE" not in str(caught.value)


@pytest.mark.parametrize(
    ("path", "sent"),
    [
        ("kv/data/resets/t/c##jdoe", b"/v1/kv/data/resets/t/c%23%23jdoe"),
        ("kv/metadata/resets/t/", b"/v1/kv/metadata/resets/t/"),
        ("kv/data/a?b/50%", b"/v1/kv/data/a%3Fb/50%25"),
    ],
    ids=["common-user", "list-keeps-trailing-slash", "query-and-percent"],
)
def test_each_path_segment_is_sent_as_a_name(path: str, sent: bytes) -> None:
    """A `#` would otherwise start a URL fragment, and every `C##` account's
    reset record would be one document (#884)."""
    seen: list[bytes] = []

    def answer(request: Any) -> Any:
        seen.append(request.url.raw_path)
        return httpx.Response(204)

    transport = Transport(
        httpx.Client(base_url="https://vault.example.com", transport=httpx.MockTransport(answer))
    )

    transport.request("GET", path)

    assert seen == [sent]


def test_a_kv2_walk_reads_each_common_users_record_by_its_own_name() -> None:
    """The keys a listing returns go back out encoded, so two `C##` records are two
    documents (#884)."""
    from sopuli.store.hashicorp.kv2 import Kv2Store

    listings = {
        b"/v1/kv/metadata/resets/": ["t/"],
        b"/v1/kv/metadata/resets/t/": ["c##alice", "c##bob"],
    }
    seen: list[tuple[str, bytes]] = []

    def answer(request: Any) -> Any:
        seen.append((request.method, request.url.raw_path))
        if request.url.params.get("list") == "true":
            path = request.url.raw_path.split(b"?")[0]
            return httpx.Response(200, json={"data": {"keys": listings[path]}})
        return httpx.Response(
            200, json={"data": {"data": {}, "metadata": {"version": 1, "deletion_time": ""}}}
        )

    store = Kv2Store(
        transport=Transport(
            httpx.Client(
                base_url="https://vault.example.com", transport=httpx.MockTransport(answer)
            )
        ),
        mount="kv",
    )

    for path in store.list("resets/"):
        store.read(path)

    assert seen[-2:] == [
        ("GET", b"/v1/kv/data/resets/t/c%23%23alice"),
        ("GET", b"/v1/kv/data/resets/t/c%23%23bob"),
    ]


@pytest.mark.parametrize(
    ("kv_version", "listed"),
    [(1, b"/v1/kv/locks/"), (2, b"/v1/kv/metadata/locks/")],
)
def test_a_listing_is_a_get_so_a_proxy_that_blocks_list_lets_it_through(
    kv_version: int, listed: bytes
) -> None:
    """Some proxies in front of Vault refuse the LIST method and answer 401
    themselves. Vault takes `GET ?list=true` as the same request (#1882)."""
    from sopuli.store.hashicorp.kv1 import Kv1Store
    from sopuli.store.hashicorp.kv2 import Kv2Store

    seen: list[tuple[str, bytes]] = []

    def answer(request: Any) -> Any:
        seen.append((request.method, request.url.raw_path))
        if request.method == "LIST":
            return httpx.Response(401, json={"code": "401", "message": "Unauthorized"})
        return httpx.Response(200, json={"data": {"keys": ["alpha"]}})

    transport = Transport(
        httpx.Client(base_url="https://vault.example.com", transport=httpx.MockTransport(answer))
    )
    store = (Kv1Store if kv_version == 1 else Kv2Store)(transport=transport, mount="kv")

    assert store.list("locks/") == ("locks/alpha",)
    assert seen == [("GET", listed + b"?list=true")]


def test_the_debug_line_of_a_listing_shows_its_query() -> None:
    """Without `?list=true` a listing reads as a read of the same path, and the
    line cannot be pasted into curl. It is the one query the line shows."""
    import logging

    from sopuli.store.hashicorp._transport import LIST_QUERY, LOG

    lines: list[str] = []

    class Keep(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            lines.append(record.getMessage())

    transport = Transport(
        httpx.Client(
            base_url="https://vault.example.com",
            transport=httpx.MockTransport(lambda request: httpx.Response(404)),
        )
    )
    handler = Keep()
    LOG.addHandler(handler)
    level = LOG.level
    LOG.setLevel(logging.DEBUG)
    try:
        transport.request("GET", "kv/metadata/locks/", params=LIST_QUERY)
        transport.request("GET", "kv/data/acme", params={"version": "3"})
    finally:
        LOG.removeHandler(handler)
        LOG.setLevel(level)

    assert lines[0].startswith("GET /v1/kv/metadata/locks/?list=true: 404 in ")
    assert lines[1].startswith("GET /v1/kv/data/acme: 404 in ")


def test_redirects_are_not_followed() -> None:
    """Vault redirects to the active node, and following it silently would send
    this token somewhere the config never named."""
    transport = build_transport(vault(), token=Secret("t"))

    assert transport._client.follow_redirects is False  # noqa: SLF001


# --------------------------------------------------------------- TLS context ---


def test_no_tls_block_verifies_with_the_default_trust_store() -> None:
    """`True` rather than a hand-built context: an empty one would trust nothing
    and fail against every public CA."""
    assert build_ssl_context(None) is True


def test_verify_false_is_the_whole_of_verify_false() -> None:
    assert build_ssl_context(VaultTls(verify=False)) is False


def test_an_unwritten_verify_still_verifies() -> None:
    """`verify` stays None when unwritten so the ratchet can tell "nobody said"
    from "somebody agreed"; the effective reading is unchanged."""
    assert build_ssl_context(VaultTls(server_name="vault.example.com")) is True


def test_a_ca_file_produces_a_context_that_loaded_it(tmp_path: Path) -> None:
    """The reason ADR-005 wanted a client taking a real SSLContext: a boolean
    could express `verify: false` and nothing else.

    A real bundle, copied rather than pointed at, so the assertion is about this
    file and not about whatever the machine's default trust store happens to be
    -- which on Windows is often no file at all.
    """
    import certifi

    bundle = tmp_path / "acme-ca.pem"
    bundle.write_bytes(Path(certifi.where()).read_bytes())

    context = build_ssl_context(VaultTls(ca_file=str(bundle)))

    assert isinstance(context, ssl.SSLContext)
    assert context.verify_mode is ssl.CERT_REQUIRED
    assert context.get_ca_certs(), "the bundle should have been loaded, not merely accepted"


def test_a_ca_file_that_does_not_exist_is_a_store_error(tmp_path: Path) -> None:
    """A `StoreError` with a hint, not a traceback.

    Better found here than at the first handshake -- a store that silently fell
    back to the system trust store would verify against a CA the config never
    named, which is the opposite of what writing `ca_file` asks for. But this
    path is *valid config*, so reaching the store is the first
    moment anybody can find out, and a stack trace is not how to say that a
    filename is wrong.
    """
    missing = tmp_path / "not-there.pem"

    with pytest.raises(StoreError) as caught:
        build_ssl_context(VaultTls(ca_file=str(missing)))

    assert "ca_file" in str(caught.value)
    assert str(missing) in str(caught.value)


def test_a_ca_file_that_is_not_a_certificate_is_a_store_error(tmp_path: Path) -> None:
    """The other way it goes wrong, and the one a file-exists check would miss:
    the path resolves and holds something that is not a PEM."""
    junk = tmp_path / "acme-ca.pem"
    junk.write_text("this is not a certificate", encoding="utf-8")

    with pytest.raises(StoreError) as caught:
        build_ssl_context(VaultTls(ca_file=str(junk)))

    assert "ca_file" in str(caught.value)


def test_a_client_certificate_that_does_not_exist_is_a_store_error(tmp_path: Path) -> None:
    """Named separately from the CA material, because the fix is a different
    file: the hint says which of the two keys it was reading."""
    import certifi

    bundle = tmp_path / "acme-ca.pem"
    bundle.write_bytes(Path(certifi.where()).read_bytes())

    with pytest.raises(StoreError) as caught:
        build_ssl_context(VaultTls(ca_file=str(bundle), client_cert=str(tmp_path / "no-cert.pem")))

    assert "client_cert" in str(caught.value)
    assert "ca_file" not in str(caught.value)


def test_a_token_with_a_line_break_is_refused_without_quoting_it() -> None:
    """h11 refuses the header before anything is sent, and its message quotes
    the whole value, which is the token (#785). It checks the header after it
    connects, so a socket listens here and is never answered."""
    with socket.create_server(("127.0.0.1", 0)) as listener:
        port = listener.getsockname()[1]
        transport = build_transport(
            vault(addr=f"http://127.0.0.1:{port}"), token=Secret("hvs.EXAMPLETOKEN\r")
        )

        with pytest.raises(StoreError) as caught:
            transport.request("GET", "sys/health")

    assert caught.value.message == (
        "the request to the store could not be sent: LocalProtocolError"
    )
    assert "EXAMPLETOKEN" not in str(caught.value)


def test_a_fault_in_the_tool_is_not_reported_as_the_store() -> None:
    """A value JSON cannot encode is a bug, not a store that is down."""
    transport = Transport(
        httpx.Client(
            base_url="https://vault.example.com",
            transport=httpx.MockTransport(lambda _: httpx.Response(204)),
        )
    )

    with pytest.raises(TypeError):
        transport.request("POST", "kv/data/acme", json={"value": object()})


# ------------------------------------------------- plain HTTP, refused ---


@pytest.mark.parametrize(
    "addr", ["http://127.0.0.1:8200", "http://[::1]:8200", "http://localhost:8200"]
)
def test_a_loopback_address_opens(addr: str) -> None:
    build_transport(vault(addr=addr), token=Secret("t")).close()


@pytest.mark.parametrize(
    "addr", ["http://vault.example.com:8200", "http://localhost.example.com:8200"]
)
def test_a_vault_built_in_code_is_refused_at_open(addr: str) -> None:
    """The loader refuses this on the merged address. This is the last point
    before the token goes anywhere, for a `Vault` that did not come through it."""
    with pytest.raises(StoreError) as caught:
        build_transport(vault(addr=addr), token=Secret("t"))

    assert caught.value.message == (
        "vault 'vault-prod': its address must use https://, and this one uses http"
    )
    assert caught.value.hint is not None
    assert "127.0.0.1, ::1 or localhost" in caught.value.hint
