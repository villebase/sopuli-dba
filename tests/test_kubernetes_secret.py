"""Setting one key of an existing Kubernetes Secret to a promoted password (C19).

Tier 0: kubectl is replaced by a fake cluster that holds one Secret, so these
check the commands the tool builds, what it sends on stdin, and how it reads
each answer. The real run is in docs/scenarios/kubernetes-eso.md.
"""

from __future__ import annotations

import base64
import json
import subprocess
from typing import Any

import pytest

from sopuli.config.model import KubernetesSecretRef
from sopuli.kubernetes_refresh import TIMEOUT_SECONDS
from sopuli.kubernetes_secret import Completed, Wanted, write_all
from sopuli.secrets import Secret

PROD = KubernetesSecretRef("prod-cluster", "acme", "acme-db", "DB_PASSWORD")
PROD_API = KubernetesSecretRef("prod-cluster", "acme", "acme-db", "API_PASSWORD")
TEST = KubernetesSecretRef("test-cluster", "acme", "acme-db", "DB_PASSWORD")

NEW = Secret("n3w-Pa55word")
OLD = Secret("0ld-Pa55word")


def b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def secret_object(**data: str) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": "acme-db", "namespace": "acme", "resourceVersion": "41"},
        "type": "Opaque",
        "data": {key: b64(value) for key, value in data.items()},
    }


class Cluster:
    """Answers ``get`` with ``held`` and records what ``replace`` was sent."""

    def __init__(
        self,
        held: dict[str, Any] | None,
        *,
        get_code: int = 0,
        replace_code: int = 0,
        stderr: str = "",
        raises: Exception | None = None,
    ) -> None:
        self.held = held
        self.get_code = get_code
        self.replace_code = replace_code
        self.stderr = stderr
        self.raises = raises
        self.calls: list[list[str]] = []
        self.sent: list[dict[str, Any]] = []

    def __call__(self, argv: list[str], stdin: bytes | None) -> Completed:
        self.calls.append(argv)
        if self.raises is not None:
            raise self.raises
        if "get" in argv:
            assert stdin is None
            if self.get_code:
                return Completed(self.get_code, b"", self.stderr)
            return Completed(0, json.dumps(self.held).encode("utf-8"))
        assert stdin is not None
        self.sent.append(json.loads(stdin))
        return Completed(self.replace_code, b"", self.stderr if self.replace_code else "")


def found() -> str:
    return "/usr/local/bin/kubectl"


def write(cluster: Cluster, **wanted: Wanted) -> Any:
    refs = {"prod": PROD, "prod_api": PROD_API, "test": TEST}
    chosen = {refs[name]: want for name, want in wanted.items()}
    return write_all(chosen, runner=cluster, find=found)


def test_a_key_holding_the_previous_password_is_written_on_stdin() -> None:
    cluster = Cluster(secret_object(DB_PASSWORD=OLD.reveal(), OTHER="kept"))

    (result,) = write(cluster, prod=Wanted(NEW, known=(OLD,)))

    assert result.ok
    assert result.changed
    assert cluster.calls == [
        [
            "/usr/local/bin/kubectl",
            "--context=prod-cluster",
            "--namespace=acme",
            "get",
            "secret",
            "acme-db",
            "--output=json",
        ],
        [
            "/usr/local/bin/kubectl",
            "--context=prod-cluster",
            "--namespace=acme",
            "replace",
            "--filename=-",
        ],
    ]
    (sent,) = cluster.sent
    assert sent["data"] == {"DB_PASSWORD": b64(NEW.reveal()), "OTHER": b64("kept")}
    assert sent["metadata"]["resourceVersion"] == "41"


def test_the_password_is_never_on_a_command_line() -> None:
    cluster = Cluster(secret_object(DB_PASSWORD=""))

    write(cluster, prod=Wanted(NEW))

    for argv in cluster.calls:
        assert not any(NEW.reveal() in arg or b64(NEW.reveal()) in arg for arg in argv)


def test_a_key_that_already_holds_the_password_is_not_written() -> None:
    cluster = Cluster(secret_object(DB_PASSWORD=NEW.reveal()))

    (result,) = write(cluster, prod=Wanted(NEW, known=(OLD,)))

    assert result.ok
    assert not result.changed
    assert cluster.sent == []


def test_an_empty_key_is_written() -> None:
    cluster = Cluster(secret_object(DB_PASSWORD=""))

    (result,) = write(cluster, prod=Wanted(NEW))

    assert result.changed


def test_a_key_holding_something_else_is_refused_and_left_alone() -> None:
    """Such as a connection string: the tool writes only a key that holds the
    password alone."""
    held = f"user=acme_web_user password={OLD.reveal()} host=db.example.com"
    cluster = Cluster(secret_object(DB_PASSWORD=held))

    (result,) = write(cluster, prod=Wanted(NEW, known=(OLD,)))

    assert not result.ok
    assert not result.changed
    assert "not a password the vault knows" in (result.error or "")
    assert OLD.reveal() not in (result.error or "")
    assert cluster.sent == []


def test_a_key_that_is_not_utf8_is_refused() -> None:
    document = secret_object()
    document["data"]["DB_PASSWORD"] = base64.b64encode(b"\xff\xfe").decode("ascii")
    cluster = Cluster(document)

    (result,) = write(cluster, prod=Wanted(NEW))

    assert not result.ok
    assert cluster.sent == []


def test_an_absent_key_is_refused_and_not_added() -> None:
    cluster = Cluster(secret_object(OTHER="kept"))

    (result,) = write(cluster, prod=Wanted(NEW))

    assert "has no key 'DB_PASSWORD'" in (result.error or "")
    assert cluster.sent == []


def test_a_secret_without_data_is_refused() -> None:
    document = secret_object()
    del document["data"]
    cluster = Cluster(document)

    (result,) = write(cluster, prod=Wanted(NEW))

    assert "has no key" in (result.error or "")


def test_an_immutable_secret_is_refused() -> None:
    document = secret_object(DB_PASSWORD=OLD.reveal())
    document["immutable"] = True
    cluster = Cluster(document)

    (result,) = write(cluster, prod=Wanted(NEW, known=(OLD,)))

    assert "immutable" in (result.error or "")
    assert cluster.sent == []


def test_an_absent_secret_is_reported_with_kubectls_reason() -> None:
    cluster = Cluster(
        None, get_code=1, stderr='Error from server (NotFound): secrets "acme-db" not found\n'
    )

    (result,) = write(cluster, prod=Wanted(NEW))

    assert result.error == (
        'kubectl get exited 1: Error from server (NotFound): secrets "acme-db" not found'
    )
    assert result.attempted


def test_a_conflict_on_replace_is_a_failure() -> None:
    """The object carries its resourceVersion, so a Secret that changed in between
    is refused by the API."""
    cluster = Cluster(
        secret_object(DB_PASSWORD=OLD.reveal()),
        replace_code=1,
        stderr="Error from server (Conflict): the object has been modified\n",
    )

    (result,) = write(cluster, prod=Wanted(NEW, known=(OLD,)))

    assert not result.ok
    assert not result.changed
    assert result.error == (
        "kubectl replace exited 1: Error from server (Conflict): the object has been modified"
    )


def test_kubectls_error_is_cleaned_of_the_password() -> None:
    cluster = Cluster(
        secret_object(DB_PASSWORD=OLD.reveal()),
        replace_code=1,
        stderr=f"admission webhook denied: value {NEW.reveal()} / {b64(NEW.reveal())}\n",
    )

    (result,) = write(cluster, prod=Wanted(NEW, known=(OLD,)))

    assert NEW.reveal() not in (result.error or "")
    assert b64(NEW.reveal()) not in (result.error or "")
    assert "***" in (result.error or "")


def test_a_password_across_the_cut_leaves_nothing_behind() -> None:
    """The line is cleaned before it is cut to length, so a password that
    crosses the cut cannot leave its first characters."""
    # The line is cut at 299 characters, so seven of the password's would be
    # left before the cut.
    padding = "x" * 284
    cluster = Cluster(
        secret_object(DB_PASSWORD=OLD.reveal()),
        replace_code=1,
        stderr=f"denied: {padding}{NEW.reveal()} and more\n",
    )

    (result,) = write(cluster, prod=Wanted(NEW, known=(OLD,)))

    assert NEW.reveal()[:6] not in (result.error or "")
    assert "***" in (result.error or "")


def test_the_old_passwords_are_cleaned_too() -> None:
    """The value the key held, `current` or `previous`, still logs in during a
    rollover window."""
    cluster = Cluster(
        secret_object(DB_PASSWORD=OLD.reveal()),
        replace_code=1,
        stderr=f"denied: old {OLD.reveal()} / {b64(OLD.reveal())}\n",
    )

    (result,) = write(cluster, prod=Wanted(NEW, known=(OLD,)))

    assert OLD.reveal() not in (result.error or "")
    assert b64(OLD.reveal()) not in (result.error or "")


def test_json_escaped_passwords_and_other_keys_are_cleaned() -> None:
    """A webhook that quotes the object back may JSON-escape a password, and
    the Secret's other keys are credentials too."""
    quoted = Secret('qu"ote\\d-Pa55')
    cluster = Cluster(
        secret_object(DB_PASSWORD=OLD.reveal(), OTHER="kept-secret"),
        replace_code=1,
        stderr=f"denied: {json.dumps(quoted.reveal())} other {b64('kept-secret')}\n",
    )

    (result,) = write(cluster, prod=Wanted(quoted, known=(OLD,)))

    assert json.dumps(quoted.reveal())[1:-1] not in (result.error or "")
    assert b64("kept-secret") not in (result.error or "")


def test_a_key_whose_value_is_not_a_string_is_refused() -> None:
    document = secret_object()
    document["data"]["DB_PASSWORD"] = None
    cluster = Cluster(document)

    (result,) = write(cluster, prod=Wanted(NEW))

    assert "not a password the vault knows" in (result.error or "")
    assert cluster.sent == []


def test_a_replace_that_timed_out_may_have_been_written() -> None:
    class SlowReplace(Cluster):
        def __call__(self, argv: list[str], stdin: bytes | None) -> Completed:
            if "replace" in argv:
                raise subprocess.TimeoutExpired(argv, TIMEOUT_SECONDS)
            return super().__call__(argv, stdin)

    cluster = SlowReplace(secret_object(DB_PASSWORD=OLD.reveal()))

    (result,) = write(cluster, prod=Wanted(NEW, known=(OLD,)))

    assert result.error == (
        f"kubectl replace did not finish in {TIMEOUT_SECONDS} seconds, so the key may or "
        "may not have been written"
    )


def test_a_replace_that_cannot_start_was_still_attempted() -> None:
    """The get ran, so kubectl was run for the key."""

    class StartsOnce(Cluster):
        def __call__(self, argv: list[str], stdin: bytes | None) -> Completed:
            if "replace" in argv:
                raise PermissionError(13, "Permission denied")
            return super().__call__(argv, stdin)

    cluster = StartsOnce(secret_object(DB_PASSWORD=OLD.reveal()))

    (result,) = write(cluster, prod=Wanted(NEW, known=(OLD,)))

    assert result.attempted
    assert result.error == "kubectl could not be started: Permission denied"


def test_output_that_is_not_a_secret_is_refused() -> None:
    cluster = Cluster({"kind": "ConfigMap", "data": {}})

    (result,) = write(cluster, prod=Wanted(NEW))

    assert result.error == "kubectl get did not print a Secret"


def test_keys_are_written_in_a_stable_order() -> None:
    cluster = Cluster(secret_object(DB_PASSWORD="", API_PASSWORD=""))

    results = write(cluster, test=Wanted(NEW), prod=Wanted(NEW), prod_api=Wanted(NEW))

    assert [result.ref for result in results] == [PROD_API, PROD, TEST]


def test_without_kubectl_nothing_is_attempted() -> None:
    results = write_all({PROD: Wanted(NEW)}, runner=Cluster(None), find=lambda: None)

    assert [(r.attempted, r.error) for r in results] == [(False, "kubectl was not found on PATH")]


def test_after_a_timeout_the_rest_of_that_context_is_not_tried() -> None:
    cluster = Cluster(None, raises=subprocess.TimeoutExpired("kubectl", TIMEOUT_SECONDS))

    results = write(cluster, prod=Wanted(NEW), prod_api=Wanted(NEW), test=Wanted(NEW))

    assert [result.attempted for result in results] == [True, False, True]
    assert len(cluster.calls) == 2
    assert "did not finish" in (results[0].error or "")


def test_kubectl_that_cannot_start_is_not_attempted() -> None:
    cluster = Cluster(None, raises=PermissionError(13, "Permission denied"))

    (result,) = write(cluster, prod=Wanted(NEW))

    assert not result.attempted
    assert result.error == "kubectl could not be started: Permission denied"


@pytest.mark.parametrize("held", ["", "x"])
def test_nothing_is_written_when_nothing_is_wanted(held: str) -> None:
    assert write_all({}, runner=Cluster(secret_object(DB_PASSWORD=held)), find=found) == []
