"""An application's ``kubernetes:`` block: what to tell Kubernetes after a promotion.

The block names one of two things (C18, C19):

- an ExternalSecret, which ``creds apply`` and ``creds rotate`` ask External
  Secrets Operator to read again at once, rather than at its next
  ``refreshInterval``;
- one key of an existing Secret, for a site without ESO, which the tool sets
  to the document's ``current`` itself.

This module reads the block and resolves it for one account in one target. It
does no I/O: running ``kubectl`` is the commands' business.

The block resolves the way a secret ref does. Its values may hold §7's tokens,
and ``overrides:`` patch it key by key, a later override winning. Once any key
is set, ``context`` and ``namespace`` must be, and either ``external_secret``
or both ``secret`` and ``key``, because a call sent to a guessed namespace or
context reaches the wrong object, or the wrong cluster.
"""

from __future__ import annotations

import re
from typing import Any

from sopuli.config.errors import ConfigError, KeyPath
from sopuli.config.fields import mapping, optional_string, reject_unknown_keys
from sopuli.config.model import (
    Application,
    ExternalSecretRef,
    KubernetesOptions,
    KubernetesSecretRef,
    Override,
)
from sopuli.config.templates import substitute

KUBERNETES_KEYS = ("context", "namespace", "external_secret", "secret", "key")

#: A namespace is a DNS-1123 label: Kubernetes refuses any other name.
_LABEL = re.compile(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?")
_LABEL_MAX = 63

#: An ExternalSecret's or a Secret's name is a DNS-1123 subdomain: labels
#: joined by `.`.
_SUBDOMAIN = re.compile(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*")
_SUBDOMAIN_MAX = 253

#: A key of a Secret's ``data``, as Kubernetes accepts it.
#: Not `.` or `..`, and not a key that starts with `..`: Kubernetes refuses
#: those too.
_DATA_KEY = re.compile(r"(?!\.\.?$)(?!\.\.)[-._a-zA-Z0-9]+")
_DATA_KEY_MAX = 253

_TOKEN_SOURCE = "a `kubernetes:` value resolves from §7's tokens, as a secret ref does"

_NAME_HINT = (
    "lowercase letters, digits and `-`{dot}, at most {limit} characters, starting and "
    "ending with a letter or digit. An account name with `_` cannot be used as it is"
)


def build_kubernetes(raw: Any, *, at: KeyPath) -> KubernetesOptions:
    """The block as written. Absent builds the empty block."""
    if raw is None:
        return KubernetesOptions()
    block = mapping(raw, at=at)
    reject_unknown_keys(block, allowed=KUBERNETES_KEYS, at=at)
    options = KubernetesOptions(
        context=optional_string(block, "context", at=at),
        namespace=optional_string(block, "namespace", at=at),
        external_secret=optional_string(block, "external_secret", at=at),
        secret=optional_string(block, "secret", at=at),
        key=optional_string(block, "key", at=at),
    )
    if options.is_empty:
        raise ConfigError(
            "a `kubernetes:` block must set at least one key",
            at=at,
            hint=(
                "set `context`, `namespace` and `external_secret`, or `context`, "
                "`namespace`, `secret` and `key`, or delete the block"
            ),
        )
    return options


def resolve_kubernetes(
    application: Application,
    patches: list[tuple[int, Override]],
    tokens: dict[str, str],
    *,
    target: str,
    has_secret: bool,
    at: KeyPath,
) -> ExternalSecretRef | KubernetesSecretRef | None:
    """What the block names for one account in one target, or ``None`` without one.

    ``patches`` are the overrides that match the target, in document order, as
    :func:`sopuli.config.bindings._patches_for` gives them. ``tokens`` is the
    account's §7 scope. ``has_secret`` says whether the binding has a secret
    ref: without one nothing is promoted, so there is nothing to tell
    Kubernetes.

    A refusal about the block as a whole points at the first block that applies
    to the target, the entry's or an override's, so it names a key that is in
    the file.
    """
    written, first = _merge(application, patches, at=at)
    if first is None:
        return None

    _require_one_form(application, written, target=target, at=first)
    if not has_secret:
        raise ConfigError(
            f"application {application.label!r} has a `kubernetes:` block for target "
            f"{target!r} and no secret ref",
            at=first,
            hint=(
                "the Kubernetes step follows a promotion in the vault, so it needs "
                "`secret` or `secret_template`"
            ),
        )

    values = {
        key: substitute(value, tokens, at=where, source=_TOKEN_SOURCE)
        for key, (value, where) in written.items()
    }
    _check_context(values["context"], at=written["context"][1])
    _check_name(
        values["namespace"],
        pattern=_LABEL,
        limit=_LABEL_MAX,
        kind="a namespace",
        hint=_NAME_HINT.format(dot="", limit=_LABEL_MAX),
        at=written["namespace"][1],
    )
    if "external_secret" in values:
        _check_name(
            values["external_secret"],
            pattern=_SUBDOMAIN,
            limit=_SUBDOMAIN_MAX,
            kind="an ExternalSecret name",
            hint=_NAME_HINT.format(dot=" and `.`", limit=_SUBDOMAIN_MAX),
            at=written["external_secret"][1],
        )
        return ExternalSecretRef(
            context=values["context"],
            namespace=values["namespace"],
            name=values["external_secret"],
        )
    _check_name(
        values["secret"],
        pattern=_SUBDOMAIN,
        limit=_SUBDOMAIN_MAX,
        kind="a Secret name",
        hint=_NAME_HINT.format(dot=" and `.`", limit=_SUBDOMAIN_MAX),
        at=written["secret"][1],
    )
    _check_name(
        values["key"],
        pattern=_DATA_KEY,
        limit=_DATA_KEY_MAX,
        kind="a Secret key",
        hint=(
            f"letters, digits, `-`, `_` and `.`, at most {_DATA_KEY_MAX} characters, "
            "and not `.`, `..` or a key that starts with `..`"
        ),
        at=written["key"][1],
    )
    return KubernetesSecretRef(
        context=values["context"],
        namespace=values["namespace"],
        name=values["secret"],
        key=values["key"],
    )


def _require_one_form(
    application: Application,
    written: dict[str, tuple[str, KeyPath]],
    *,
    target: str,
    at: KeyPath,
) -> None:
    """``context`` and ``namespace``, and then an ExternalSecret or a Secret's key.

    Not both: ESO owns the Secret an ExternalSecret writes, and puts its own
    value back at its next refresh, so a write by the tool beside it would be
    undone. The two forms are for two kinds of site.
    """
    where = f"in its `kubernetes:` block for target {target!r}"
    names_external = "external_secret" in written
    names_secret = "secret" in written or "key" in written
    if names_external and names_secret:
        raise ConfigError(
            f"application {application.label!r} names both an ExternalSecret and a Secret {where}",
            at=at,
            hint=(
                "ESO owns the Secret an ExternalSecret writes, and would put its own value "
                "back at its next refresh. Keep `external_secret` where ESO reads the vault, "
                "or `secret` and `key` where there is no ESO"
            ),
        )
    missing = [key for key in ("context", "namespace") if key not in written]
    if names_secret:
        missing.extend(key for key in ("secret", "key") if key not in written)
    elif not names_external:
        missing.append("external_secret")
    if not missing:
        return
    names = ", ".join(f"`{key}`" for key in missing)
    raise ConfigError(
        f"application {application.label!r} has no {names} {where}",
        at=at,
        hint=(
            "the block needs `context`, `namespace` and `external_secret`, or `context`, "
            "`namespace`, `secret` and `key`, on the entry or from an override that "
            "matches this target: the tool must reach the exact cluster, namespace and "
            "object"
        ),
    )


def _merge(
    application: Application, patches: list[tuple[int, Override]], *, at: KeyPath
) -> tuple[dict[str, tuple[str, KeyPath]], KeyPath | None]:
    """Each key's value and the place it was written, the last patch winning,
    and the first block that sets anything, or ``None`` where none does."""
    written: dict[str, tuple[str, KeyPath]] = {}
    first: KeyPath | None = None
    sources = [(application.kubernetes, at.key("kubernetes"))]
    sources.extend(
        (override.kubernetes, at.key("overrides").index(position).key("kubernetes"))
        for position, override in patches
    )
    for options, where in sources:
        if options.is_empty:
            continue
        if first is None:
            first = where
        for key in KUBERNETES_KEYS:
            value = getattr(options, key)
            if value is not None:
                written[key] = (value, where.key(key))
    return written, first


def _check_context(value: str, *, at: KeyPath) -> None:
    """A kubeconfig context may be almost any name, but not an empty or
    unprintable one, and not one that starts with `-` or ends in a space.

    ``kubectl`` gets it as ``--context=<value>``, one argument, so even a
    leading `-` could not be read as another option. It is refused anyway:
    no context is named that way on purpose, and a value such as
    ``--kubeconfig=/x`` is a mistake worth catching when the file is read.
    """
    if (
        not value
        or value != value.strip()
        or value.startswith("-")
        or any(not character.isprintable() for character in value)
    ):
        raise ConfigError(
            f"{value!r} is not a kubeconfig context name",
            at=at,
            hint="name the context as `kubectl config get-contexts` lists it",
        )


def _check_name(
    value: str,
    *,
    pattern: re.Pattern[str],
    limit: int,
    kind: str,
    hint: str,
    at: KeyPath,
) -> None:
    if len(value) > limit or pattern.fullmatch(value) is None:
        raise ConfigError(f"{value!r} is not {kind} Kubernetes accepts", at=at, hint=hint)
