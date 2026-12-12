"""``config compose``'s pure half: answers in, a commented config out (#1863).

``config compose`` asks a DBA about one product's targets and writes a first
config. This module does no I/O: it holds the answers, renders them as YAML
text with the comments a newcomer needs, and checks that text with the
loader's own validation. The questions are :mod:`sopuli.compose_flow`'s, and
the file is written by the CLI verb.

**Text snippets, not a YAML dump.** PyYAML drops comments, and the file is
meant to teach as it is read, as ``examples/`` does. Every value a person
typed is written as a double-quoted scalar by :func:`_quoted`, so no answer
can become YAML syntax. A value from a fixed list, such as an auth method or
an Oracle scope, is written bare.

**No secret is ever an answer.** A credential here is a *source* -- an
environment variable's name, a keyring entry, ``prompt`` or a wallet -- never
a value (invariant 1).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from sopuli.config.errors import ROOT
from sopuli.config.fields import reject_unknown_keys
from sopuli.config.loading import TOP_LEVEL_KEYS, build_config
from sopuli.config.model import Config
from sopuli.config.targets import EXTERNAL
from sopuli.config.yaml_loader import parse_yaml

__all__ = [
    "Answers",
    "Credential",
    "TargetAnswer",
    "render",
    "target_entry",
    "validate_text",
]

#: Where a reader finds the sections each comment names.
REFERENCE = "https://github.com/villebase/sopuli-dba/blob/main/docs/design/01-configuration.md"
EXAMPLES = "https://github.com/villebase/sopuli-dba/tree/main/examples"

RULE = "# " + "-" * 75


@dataclass(frozen=True)
class Credential:
    """Where a login's password comes from: an ``admin:`` or a ``run_as:``.

    ``method`` is a key of :data:`~sopuli.config.targets.ADMIN_METHODS` or
    :data:`~sopuli.config.targets.RUN_AS_METHODS`. ``username`` is ``None``
    only for ``external``, a wallet, which names its own user.
    """

    method: str
    username: str | None = None
    entry: str | None = None
    password_env: str | None = None


@dataclass(frozen=True)
class TargetAnswer:
    """One target, as the DBA described it."""

    name: str
    environment: str
    dsn: str
    admin: Credential
    oracle_scope: str | None = None
    oracle_container: str | None = None


@dataclass(frozen=True)
class Answers:
    """Everything compose asked. One product for every target."""

    product: str
    targets: tuple[TargetAnswer, ...]
    run_as: Credential | None = None


def validate_text(text: str) -> Config:
    """The loader's validation of ``text``, with no file involved.

    The same steps as a ``config validate`` of a file holding ``text``, less
    the file checks: parse, refuse unknown top-level keys, build. Raises
    :class:`~sopuli.config.errors.ConfigError`.
    """
    document = parse_yaml(text)
    reject_unknown_keys(document, allowed=TOP_LEVEL_KEYS, at=ROOT)
    return build_config(document)


def target_entry(answer: TargetAnswer, product: str) -> dict[str, Any]:
    """One target's mapping, as the loader reads it from ``targets:``.

    The flow checks a target with :func:`~sopuli.config.targets.read_target`
    as soon as it is described, so a bad DSN is re-asked at once.
    """
    entry: dict[str, Any] = {
        "name": answer.name,
        "type": product,
        "environment": answer.environment,
        "dsn": answer.dsn,
        "admin": _credential_mapping(answer.admin),
    }
    oracle = _oracle_mapping(answer)
    if oracle:
        entry["oracle"] = oracle
    return entry


def render(answers: Answers) -> str:
    """The whole config file for ``answers``, comments included."""
    sections = [
        _header(),
        "version: 1",
        _defaults(answers),
        _targets(answers),
        _not_set_up(),
    ]
    return "\n\n".join(section for section in sections if section) + "\n"


def _header() -> str:
    return "\n".join(
        [
            "# A first sopuli config, written by `sopuli config compose`.",
            "#",
            "# Check it before you use it:",
            "#     sopuli --config <this file> config validate",
            "# Then see whether every target can be reached:",
            "#     sopuli --config <this file> doctor",
            "#",
            "# Each section below names the section of the configuration reference",
            "# that explains it:",
            f"#     {REFERENCE}",
        ]
    )


def _defaults(answers: Answers) -> str:
    lines: list[str] = []
    if answers.run_as is not None:
        lines += [
            "  # The account `sopuli sql run` connects as. It runs a statement with",
            "  # this account's own privileges, never with the admin login's.",
            "  # Reference: section 3a, `run_as:`.",
            f"  run_as: {_credential_flow(answers.run_as)}",
        ]
    if not lines:
        return ""
    return "\n".join(
        [
            RULE,
            "# Settings the rest of the file inherits unless it says otherwise.",
            RULE,
            "defaults:",
            *lines,
        ]
    )


def _targets(answers: Answers) -> str:
    lines = [
        RULE,
        "# Which databases this file is allowed to touch. One entry per endpoint.",
        "# The tool will not connect to a database that is not listed here.",
        "#",
        "# `admin:` is how the tool logs in as an administrator. No password is",
        "# written in this file: `env` reads it from an environment variable",
        "# (SOPULI_DB_ADMIN_PASSWORD unless `password_env` names another),",
        "# `prompt` asks at each run, `keyring` reads the OS keyring, and",
        "# `external` uses an Oracle wallet.",
        "# Reference: section 3a, `targets:` and `admin:`.",
        RULE,
        "targets:",
    ]
    for target in answers.targets:
        lines += [
            f"  - name: {_quoted(target.name)}",
            f"    type: {answers.product}",
            f"    environment: {_quoted(target.environment)}",
            f"    dsn: {_quoted(target.dsn)}",
            f"    admin: {_credential_flow(target.admin)}",
        ]
        oracle = _oracle_flow(target)
        if oracle:
            lines += [
                "    # An assertion, not a setting: on connect the tool checks that it",
                "    # landed in this container, and refuses if it did not.",
                f"    oracle: {oracle}",
            ]
    return "\n".join(lines)


def _not_set_up() -> str:
    return "\n".join(
        [
            RULE,
            "# Not set up here. Add each when you need it; the examples show how:",
            f"#     {EXAMPLES}",
            "#",
            "#   - the passwords of people's own accounts: personal-accounts.yaml",
            "#   - creating accounts and granting their roles (`sopuli user apply`):",
            "#     the reference, section 3, `roles:` and the creation attributes",
            "#   - many similar targets written once, as a template: target-sets.yaml",
            "#   - safety settings, such as asking before a change to `prod`:",
            "#     safety-hardened.yaml",
            RULE,
        ]
    )


def _credential_mapping(credential: Credential) -> dict[str, Any]:
    auth: dict[str, Any] = {"method": credential.method}
    if credential.entry is not None:
        auth["entry"] = credential.entry
    if credential.password_env is not None:
        auth["password_env"] = credential.password_env
    mapping: dict[str, Any] = {}
    if credential.method != EXTERNAL and credential.username is not None:
        mapping["username"] = credential.username
    mapping["auth"] = auth
    return mapping


def _credential_flow(credential: Credential) -> str:
    """A credential in flow style, as ``examples/`` writes one."""
    auth = [f"method: {credential.method}"]
    if credential.entry is not None:
        auth.append(f"entry: {_quoted(credential.entry)}")
    if credential.password_env is not None:
        auth.append(f"password_env: {_quoted(credential.password_env)}")
    parts = []
    if credential.method != EXTERNAL and credential.username is not None:
        parts.append(f"username: {_quoted(credential.username)}")
    parts.append("auth: { " + ", ".join(auth) + " }")
    return "{ " + ", ".join(parts) + " }"


def _oracle_mapping(target: TargetAnswer) -> dict[str, str]:
    oracle: dict[str, str] = {}
    if target.oracle_scope is not None:
        oracle["scope"] = target.oracle_scope
    if target.oracle_container is not None:
        oracle["container"] = target.oracle_container
    return oracle


def _oracle_flow(target: TargetAnswer) -> str:
    parts = []
    if target.oracle_scope is not None:
        parts.append(f"scope: {target.oracle_scope}")
    if target.oracle_container is not None:
        parts.append(f"container: {_quoted(target.oracle_container)}")
    return "{ " + ", ".join(parts) + " }" if parts else ""


def _quoted(value: str) -> str:
    """``value`` as a YAML double-quoted scalar.

    A JSON string is a valid YAML double-quoted scalar, and JSON escapes every
    character that would end one, so a typed ``"``, ``#`` or ``:`` stays text.
    """
    return json.dumps(value, ensure_ascii=False)
