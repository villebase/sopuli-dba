"""Setting one key of an existing Kubernetes Secret to a promoted password (C19).

For a site without External Secrets Operator, an application's ``kubernetes:``
block may name a Secret and one key of its ``data``. After ``creds apply`` or
``creds rotate`` promotes a document, the tool sets that key to ``current``:

1. ``kubectl get secret <name> -o json``. An absent Secret is refused.
2. ``data.<key>`` is changed in memory.
3. ``kubectl replace -f -``, with the object on **stdin**. The object carries
   its ``resourceVersion``, so the API refuses the write if the Secret changed
   in between: compare-and-set. ``replace`` fails on an absent Secret rather
   than creating one.

This is a site in invariant 2's list: the password leaves the process to
``kubectl``, as the Secret's store write. It never goes on the command line,
into a file, or into a message.

The write is convergent. A key that already holds the password is not written,
so a later ``creds apply`` repairs a write that failed, and reports
``changed: false`` once the key is right. The tool never creates a Secret or a
key, and it changes a key only where the key holds the password alone: the
value it replaces must be empty or a password the vault knows for the account
(``current`` or ``previous``). Any other value, such as a connection string, is
refused and left as it was.

``kubectl`` runs as the refresh runs it (:mod:`sopuli.kubernetes_refresh`):
from an absolute ``PATH`` entry, with the operator's kubeconfig, no shell, a
time limit, and an environment without the tool's own settings. Output goes to
pipes, not temporary files, because the Secret's whole ``data`` is in it.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import subprocess
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from sopuli.config.errors import ConfigError
from sopuli.config.model import KubernetesSecretRef
from sopuli.exit_codes import ExitCode
from sopuli.kubernetes_refresh import (
    TIMEOUT_SECONDS,
    find_kubectl,
    kubectl_environment,
    last_error_line,
)
from sopuli.secrets import Secret

#: What a redacted value reads as in kubectl's own error output.
_REDACTED = "***"


@dataclass(frozen=True)
class Wanted:
    """What one key should hold, and what it may hold before the write.

    ``value`` is the document's ``current`` once the run is over. ``known`` are
    the other passwords the vault holds for the account, such as ``previous``:
    a key that holds one of them, or nothing, holds the password alone, and is
    written. A key that holds anything else is refused.
    """

    value: Secret
    known: tuple[Secret, ...] = ()


@dataclass(frozen=True)
class SecretWrite:
    """What happened to one key.

    ``error`` is ``None`` on success. ``changed`` says whether the key was
    written. ``attempted`` says whether kubectl was run at all: not where
    kubectl was not found, could not start, or an earlier call on the same
    context timed out, and not where the caller held the write back.
    """

    ref: KubernetesSecretRef
    changed: bool = False
    error: str | None = None
    attempted: bool = True

    @property
    def ok(self) -> bool:
        return self.error is None


@dataclass(frozen=True)
class Completed:
    """One kubectl call's exit status and output."""

    returncode: int
    stdout: bytes = b""
    stderr: str = ""


#: Runs one kubectl call: the argument list, and the bytes for its stdin or
#: ``None``. Raises :class:`subprocess.TimeoutExpired` past the limit.
Runner = Callable[[list[str], "bytes | None"], Completed]


class KubectlNotFoundError(ConfigError):
    """The run would write a Secret's key, and `kubectl` is not on PATH (#1711).

    Exit 5, at plan time, before any database or vault change. Found only after
    the promotion, the write would fail and leave the application on the old
    password (C19), so the run is refused, as invariant 4 refuses a missing
    capability.
    """

    exit_code = ExitCode.UNSUPPORTED_CAPABILITY
    category = "capability"

    def __init__(self, writes: Sequence[str]) -> None:
        super().__init__(
            f"kubectl was not found on PATH, and this run would set {', '.join(writes)}",
            hint=(
                "install kubectl, or put the directory that holds it on PATH; "
                "`--dry-run` shows the plan without it"
            ),
        )


class _RefusedError(Exception):
    """One key cannot be written, for the reason in the message."""


class _ReplaceTimeoutError(subprocess.TimeoutExpired):
    """``kubectl replace`` ran out of time, after the server may have taken it."""


def describe(ref: KubernetesSecretRef) -> str:
    """How messages and results name the key."""
    return f"key {ref.key!r} of Secret {ref.namespace}/{ref.name} on context {ref.context}"


def get_command(kubectl: str, ref: KubernetesSecretRef) -> list[str]:
    """``--context=`` and ``--namespace=`` are written with ``=`` so a value can
    never be read as another option."""
    return [
        kubectl,
        f"--context={ref.context}",
        f"--namespace={ref.namespace}",
        "get",
        "secret",
        ref.name,
        "--output=json",
    ]


def replace_command(kubectl: str, ref: KubernetesSecretRef) -> list[str]:
    """The object comes on stdin. ``--namespace=`` must match the object's own,
    or kubectl refuses, which keeps the write in the namespace that was read."""
    return [
        kubectl,
        f"--context={ref.context}",
        f"--namespace={ref.namespace}",
        "replace",
        "--filename=-",
    ]


def write_all(
    wanted: Mapping[KubernetesSecretRef, Wanted],
    *,
    runner: Runner | None = None,
    find: Callable[[], str | None] = find_kubectl,
) -> list[SecretWrite]:
    """Set each key to its value, in a stable order.

    After a call times out, the others on the same context are not tried: the
    cluster did not answer, and each would wait out the same limit.
    """
    refs = sorted(wanted, key=lambda ref: (ref.context, ref.namespace, ref.name, ref.key))
    if not refs:
        return []
    kubectl = find()
    if kubectl is None:
        return [
            SecretWrite(ref, error="kubectl was not found on PATH", attempted=False) for ref in refs
        ]
    run = runner if runner is not None else _run
    results: list[SecretWrite] = []
    timed_out: set[str] = set()
    for ref in refs:
        if ref.context in timed_out:
            results.append(
                SecretWrite(
                    ref,
                    error=(
                        "not tried: an earlier call on this context did not finish in "
                        f"{TIMEOUT_SECONDS} seconds"
                    ),
                    attempted=False,
                )
            )
            continue
        try:
            result = _write_one(run, kubectl, ref, wanted[ref])
        except subprocess.TimeoutExpired as expired:
            timed_out.add(ref.context)
            error = f"kubectl did not finish in {TIMEOUT_SECONDS} seconds"
            if isinstance(expired, _ReplaceTimeoutError):
                # The server may have taken the write before kubectl was
                # stopped. The next `creds apply` reads the key and says.
                error = (
                    f"kubectl replace did not finish in {TIMEOUT_SECONDS} seconds, so the "
                    "key may or may not have been written"
                )
            result = SecretWrite(ref, error=error)
        except OSError as error:
            result = SecretWrite(
                ref,
                error=f"kubectl could not be started: {error.strerror or error}",
                attempted=False,
            )
        results.append(result)
    return results


def _write_one(run: Runner, kubectl: str, ref: KubernetesSecretRef, want: Wanted) -> SecretWrite:
    # The one place passwords are unwrapped. The new one goes into the object
    # kubectl reads on stdin, and every one the run knows for the account is
    # what kubectl's error output is cleaned of.
    plain = want.value.reveal()
    encoded = base64.b64encode(plain.encode("utf-8")).decode("ascii")
    secrets = _forms(want.value, *want.known)

    got = run(get_command(kubectl, ref), None)
    if got.returncode != 0:
        return SecretWrite(
            ref, error=f"kubectl get exited {got.returncode}: {_clean(got.stderr, secrets)}"
        )
    try:
        document = _object(got.stdout)
        held = _held(document, ref)
        if held is not None and held == want.value:
            return SecretWrite(ref)
        _check_replaceable(document, held, want)
    except _RefusedError as refused:
        return SecretWrite(ref, error=str(refused))
    secrets = (*secrets, *_data_values(document))
    if held:
        secrets = (*secrets, *_forms(held))

    document["data"][ref.key] = encoded
    try:
        put = run(replace_command(kubectl, ref), json.dumps(document).encode("utf-8"))
    except OSError as error:
        # After the get ran, so kubectl was run for this key.
        return SecretWrite(ref, error=f"kubectl could not be started: {error.strerror or error}")
    except subprocess.TimeoutExpired as expired:
        raise _ReplaceTimeoutError(expired.cmd, expired.timeout) from None
    if put.returncode != 0:
        return SecretWrite(
            ref, error=f"kubectl replace exited {put.returncode}: {_clean(put.stderr, secrets)}"
        )
    return SecretWrite(ref, changed=True)


def _forms(*values: Secret) -> tuple[str, ...]:
    """Each value as text, as JSON escapes it, and as base64: the forms
    kubectl's output, or a webhook's message, could quote it in."""
    forms: list[str] = []
    for value in values:
        text = value.reveal()
        if text:
            forms.extend(
                (
                    text,
                    json.dumps(text)[1:-1],
                    base64.b64encode(text.encode("utf-8")).decode("ascii"),
                )
            )
    return tuple(forms)


def _data_values(document: dict[str, Any]) -> tuple[str, ...]:
    """The Secret's ``data`` values as kubectl printed them, base64. They are
    other credentials, and a webhook's message could quote them too."""
    data = document.get("data")
    if not isinstance(data, dict):
        return ()
    return tuple(value for value in data.values() if isinstance(value, str) and value)


def _object(stdout: bytes) -> dict[str, Any]:
    """The Secret as kubectl printed it. Its content is never quoted in a
    message: the other keys of ``data`` are someone else's secrets."""
    try:
        document = json.loads(stdout.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise _RefusedError("kubectl get did not print a JSON object") from None
    if not isinstance(document, dict) or document.get("kind") != "Secret":
        raise _RefusedError("kubectl get did not print a Secret")
    return document


def _held(document: dict[str, Any], ref: KubernetesSecretRef) -> Secret | None:
    """What the key holds, or ``None`` where it holds bytes that are not UTF-8."""
    data = document.get("data")
    if not isinstance(data, dict) or ref.key not in data:
        raise _RefusedError(
            f"the Secret has no key {ref.key!r}, and the tool never adds one: "
            "add it to the Secret, or name the key that holds the password"
        )
    raw = data[ref.key]
    if not isinstance(raw, str):
        # Not a value Kubernetes stores, so not one to read as empty.
        return None
    try:
        decoded = base64.b64decode(raw, validate=True)
        return Secret(decoded.decode("utf-8"))
    except (binascii.Error, UnicodeDecodeError):
        return None


def _check_replaceable(document: dict[str, Any], held: Secret | None, want: Wanted) -> None:
    """The key may be written: the Secret can change, and the key holds the
    password alone, or nothing."""
    if document.get("immutable") is True:
        raise _RefusedError("the Secret is immutable, so its data cannot change")
    if held is not None and (not held or held in want.known):
        return
    raise _RefusedError(
        "the key holds a value that is not a password the vault knows for this "
        "account, such as a connection string, so it was left as it was. The tool "
        "writes only a key that holds the password alone: set it to the current "
        "password by hand once"
    )


def _clean(stderr: str, secrets: Sequence[str]) -> str:
    """kubectl's last line of error output, with any copy of a password taken
    out. kubectl does not echo the object it sends, but a message from an
    admission webhook may quote anything.

    Cleaned before the line is cut to length, so a password that crosses the
    cut cannot leave its first characters behind. Longest first, so a password
    that holds another is taken out whole.
    """
    for secret in sorted(set(secrets), key=len, reverse=True):
        if secret:
            stderr = stderr.replace(secret, _REDACTED)
    return last_error_line(stderr)


def _run(argv: list[str], stdin: bytes | None) -> Completed:
    """One kubectl call: no shell, bounded in time, output to pipes.

    Each pipe is read by a thread of its own, so a full pipe never blocks
    kubectl. After the time limit kubectl is killed and the threads are left
    to finish: an exec credential plugin that kubectl started can keep a pipe
    open after kubectl is gone, and waiting for the pipe would wait for it.
    """
    process = subprocess.Popen(  # noqa: S603 - a fixed argument list, no shell
        argv,
        stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=kubectl_environment(os.environ),
    )
    out: list[bytes] = []
    err: list[bytes] = []
    readers = [
        threading.Thread(target=_drain, args=(process.stdout, out), daemon=True),
        threading.Thread(target=_drain, args=(process.stderr, err), daemon=True),
    ]
    if stdin is not None:
        readers.append(threading.Thread(target=_feed, args=(process.stdin, stdin), daemon=True))
    deadline = time.monotonic() + TIMEOUT_SECONDS
    for reader in readers:
        reader.start()
    try:
        returncode = process.wait(timeout=TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        raise
    # One limit for the whole call, not one per thread. A pipe a credential
    # plugin still holds then costs what is left of it, and its output may be
    # cut short, which the caller reads as output that is not a Secret.
    for reader in readers:
        reader.join(timeout=max(0.0, deadline - time.monotonic()))
    if any(reader.is_alive() for reader in readers):
        # Output not read in time is not whole, and reading it as whole would
        # report the wrong cause.
        raise subprocess.TimeoutExpired(argv, TIMEOUT_SECONDS)
    return Completed(
        returncode,
        b"".join(out),
        b"".join(err).decode("utf-8", errors="replace"),
    )


def _drain(pipe: Any, into: list[bytes]) -> None:
    with pipe:
        while chunk := pipe.read(65536):
            into.append(chunk)


def _feed(pipe: Any, data: bytes) -> None:
    try:
        with pipe:
            pipe.write(data)
    except (BrokenPipeError, OSError):
        # kubectl exited without reading it all; its exit status says why.
        pass
