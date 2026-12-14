"""``config compose``'s pure half: answers in, a commented config out (#1863).

``config compose`` asks a DBA about one product's targets and writes a first
config. This module does no I/O: it holds the answers, renders them as YAML
text with the comments a newcomer needs, and checks that text with the
loader's own validation. Asking the questions and writing the file are the
CLI verb's.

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
from pathlib import PurePath, PurePosixPath, PureWindowsPath
from typing import Any

from sopuli.config.errors import ROOT
from sopuli.config.fields import reject_unknown_keys
from sopuli.config.loading import TOP_LEVEL_KEYS, build_config
from sopuli.config.model import Config
from sopuli.config.secret_refs import SecretRef
from sopuli.config.targets import (
    ADMIN_PASSWORD_ENV,
    EXTERNAL,
    MSSQL_UNENCRYPTED_ENCRYPT_MODE,
    MYSQL_UNENCRYPTED_SSL_MODE,
    UNENCRYPTED_SSLMODE,
)
from sopuli.config.yaml_loader import parse_yaml

__all__ = [
    "CA_FILE_KEYS",
    "TLS_NONE",
    "TLS_NO_VERIFY",
    "TLS_VERIFY",
    "Answers",
    "ApplicationAnswer",
    "Credential",
    "FileStore",
    "HashicorpStore",
    "OciStore",
    "Store",
    "TargetAnswer",
    "default_template",
    "key_folder",
    "next_steps",
    "preview",
    "render",
    "target_entry",
    "tls_settings",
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


#: How a target reaches its server (#1870). Oracle has no TLS keys of its own,
#: so an Oracle target is always :data:`TLS_VERIFY`, which writes nothing.
TLS_VERIFY = "verify"
#: Encrypt, but do not check the server's certificate.
TLS_NO_VERIFY = "encrypt-only"
#: No TLS at all.
TLS_NONE = "none"


@dataclass(frozen=True)
class TargetAnswer:
    """One target, as the DBA described it.

    ``tls`` is one of :data:`TLS_VERIFY`, :data:`TLS_NO_VERIFY` and
    :data:`TLS_NONE`. ``ca_file`` goes with :data:`TLS_VERIFY` only, and only
    on a product with a CA file key: SQL Server checks the operating system's
    trust store instead.
    """

    name: str
    environment: str
    dsn: str
    admin: Credential
    oracle_scope: str | None = None
    oracle_container: str | None = None
    tls: str = TLS_VERIFY
    ca_file: str | None = None


@dataclass(frozen=True)
class HashicorpStore:
    """A HashiCorp Vault, always KV version 2.

    KV version 1 has no compare-and-set, so a changing command would need
    ``locking: advisory-only``, and compose never writes a weakened safety
    setting for the DBA (the spec, §5.6). ``auth_method`` is one that needs no
    material written here: ``token`` or ``oidc``.
    """

    name: str
    addr: str
    mount: str
    auth_method: str


@dataclass(frozen=True)
class OciStore:
    """An OCI Vault. ``region`` ``None`` means the auth method's own."""

    name: str
    vault_id: str
    compartment_id: str
    key_id: str
    region: str | None
    auth_method: str


@dataclass(frozen=True)
class FileStore:
    """A local, age-encrypted file. ``addr`` and ``identity`` are absolute or
    start with ``~``. Compose names the identity; it never creates it."""

    name: str
    addr: str
    identity: str


Store = HashicorpStore | OciStore | FileStore


@dataclass(frozen=True)
class ApplicationAnswer:
    """One application: its accounts, and where their passwords live."""

    name: str
    accounts: tuple[str, ...]
    secret_template: str


@dataclass(frozen=True)
class Answers:
    """Everything compose asked. One product for every target."""

    product: str
    targets: tuple[TargetAnswer, ...]
    run_as: Credential | None = None
    store: Store | None = None
    applications: tuple[ApplicationAnswer, ...] = ()


#: The products whose account names carry a host, as ``user@host``.
MYSQL_FAMILY = ("mysql", "mariadb")

#: Each product's settings block, and the key that names a CA file. SQL
#: Server has none: ODBC Driver 18 checks the operating system's trust store.
TLS_BLOCKS = {"postgresql": "postgres", "mysql": "mysql", "mariadb": "mariadb", "mssql": "mssql"}
CA_FILE_KEYS = {"postgresql": "sslrootcert", "mysql": "ssl_ca", "mariadb": "ssl_ca"}

#: The settings each weaker answer writes. The encrypting one is the
#: product's own name for "encrypt, do not check": libpq's ``require``,
#: MySQL's ``REQUIRED``, and on SQL Server ``trust_server_certificate`` under
#: the default ``encrypt: mandatory``.
_WEAK_SETTINGS: dict[str, dict[str, dict[str, str | bool]]] = {
    "postgresql": {
        TLS_NO_VERIFY: {"sslmode": "require"},
        TLS_NONE: {"sslmode": UNENCRYPTED_SSLMODE},
    },
    "mysql": {
        TLS_NO_VERIFY: {"ssl_mode": "REQUIRED"},
        TLS_NONE: {"ssl_mode": MYSQL_UNENCRYPTED_SSL_MODE},
    },
    "mariadb": {
        TLS_NO_VERIFY: {"ssl_mode": "REQUIRED"},
        TLS_NONE: {"ssl_mode": MYSQL_UNENCRYPTED_SSL_MODE},
    },
    "mssql": {
        TLS_NO_VERIFY: {"trust_server_certificate": True},
        TLS_NONE: {"encrypt": MSSQL_UNENCRYPTED_ENCRYPT_MODE},
    },
}

#: The one policy compose writes. Valid on every product: ``alnum_safe`` holds
#: no ``"`` (invariant 11) and no ``'``, and ``first_char: alpha`` is what an
#: unquoted Oracle password needs.
POLICY_NAME = "standard"


def default_template(product: str, store: Store, application: str) -> str:
    """The secret template compose proposes for ``application``.

    One password per account and environment: no ``{target}``, so every
    target of one environment shares it, which is the usual pattern (the
    spec, §5.3). An application's accounts share one document, each under a
    pointer of its own, ``#passwords/{account}``: a bare ``#{account}`` would
    put every account's ``pending`` at the document root, which the loader
    refuses (01-configuration.md, the stage collision rule). On MySQL and
    MariaDB ``{host}`` keeps accounts of one user at different hosts apart.
    An OCI secret is one name with no ``/`` (01-configuration.md §7), so the
    parts of its name are joined with ``-`` there.
    """
    if isinstance(store, OciStore):
        if product in MYSQL_FAMILY:
            return f"{store.name}:{application}-{{env}}-{{host}}#passwords/{{user}}"
        return f"{store.name}:{application}-{{env}}-db#passwords/{{account}}"
    if product in MYSQL_FAMILY:
        return f"{store.name}:{application}/{{env}}/{{host}}#passwords/{{user}}"
    return f"{store.name}:{application}/{{env}}/db#passwords/{{account}}"


def preview(answers: Answers, application: str) -> tuple[str, ...]:
    """Where each of ``application``'s passwords would live, one line per
    target and account, then a line for each password targets share.

    The expansion is the config layer's own: the answers are rendered and
    validated, and the lines are read from the bindings that result, so the
    preview cannot disagree with what the tool will do. Raises
    :class:`~sopuli.config.errors.ConfigError` if the answers do not validate.
    """
    config = validate_text(render(answers))
    # The inline form has no name, so with one application every binding is it.
    named = len(answers.applications) > 1
    bindings = [
        binding for binding in config.bindings if not named or binding.application == application
    ]
    lines: list[str] = []
    sharing: dict[str, list[str]] = {}
    for binding in bindings:
        address = _address(binding.secret, binding.vault)
        lines.append(f"{binding.target}, {binding.account}: {address}")
        sharing.setdefault(address, []).append(binding.target)
    for targets in sharing.values():
        if len(targets) > 1:
            lines.append(f"{_listed(targets)} share this password")
    return tuple(lines)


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
    tls = tls_settings(answer, product)
    if tls:
        entry[TLS_BLOCKS[product]] = tls
    return entry


def tls_settings(answer: TargetAnswer, product: str) -> dict[str, str | bool]:
    """The keys ``answer``'s TLS answer writes in the product's block.

    Empty for the default, which verifies the server with the system's CAs:
    compose writes nothing it need not (#1870). Raises :class:`ValueError`
    for a CA file on a product with no CA file key, which the flow never
    offers.
    """
    if answer.tls != TLS_VERIFY:
        return dict(_WEAK_SETTINGS[product][answer.tls])
    if answer.ca_file is None:
        return {}
    if product not in CA_FILE_KEYS:
        raise ValueError(f"{product} has no CA file key")
    return {CA_FILE_KEYS[product]: answer.ca_file}


def next_steps(answers: Answers, path: PurePath) -> tuple[str, ...]:
    """What to do after the file is written: what each login needs before the
    first run, then the commands that check the file and reach the targets."""
    lines = [f"Wrote {path}.", ""]
    # One line per variable or keyring entry: logins that name the same one
    # share its password, so the line names them all.
    needs: dict[str, list[str]] = {}
    for who, credential in _credentials(answers):
        if credential.method == "env":
            variable = credential.password_env or ADMIN_PASSWORD_ENV
            needs.setdefault(f"  set {variable} to the password of", []).append(who)
        elif credential.method == "keyring":
            name = credential.entry or ""
            # The shell strips quotes, so a leading `-` would still be read as
            # an option: `--` ends the options instead.
            ends = "-- " if name.startswith("-") else ""
            entry = f"sopuli keyring set {ends}{_shell_word(name)}"
            needs.setdefault(f"  store with `{entry}` the password of", []).append(who)
    if needs:
        lines += [
            "Before the first run:",
            *(f"{need} {_listed(whom)}" for need, whom in needs.items()),
            "",
        ]
    lines += [
        "Check the file:",
        f"  sopuli --config {path} config validate",
        "See whether every target can be reached:",
        f"  sopuli --config {path} doctor",
    ]
    return tuple(lines)


def _credentials(answers: Answers) -> list[tuple[str, Credential]]:
    found = [(f"{target.name}'s admin login", target.admin) for target in answers.targets]
    if answers.run_as is not None:
        found.append(("the `sql run` login", answers.run_as))
    return found


def render(answers: Answers) -> str:
    """The whole config file for ``answers``, comments included."""
    sections = [
        _header(),
        "version: 1",
        _vaults(answers.store),
        _defaults(answers),
        _targets(answers),
        _policies(answers),
        _applications(answers),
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


def _vaults(store: Store | None) -> str:
    if store is None:
        return ""
    lines = [
        RULE,
        "# Where the passwords live. A vault is a server built to store secrets and",
        "# hand them out. No secret is ever written in this file.",
        "# Reference: section 3a, `vaults:`.",
        RULE,
        "vaults:",
        f"  {_quoted(store.name)}:",
    ]
    if isinstance(store, HashicorpStore):
        lines += [
            "    type: hashicorp",
            f"    addr: {_quoted(store.addr)}",
            "    # A HashiCorp Vault keeps secrets under a named mount. Version 2 of its",
            "    # key-value store keeps history, and lets the tool hold a lock.",
            f"    mount: {_quoted(store.mount)}",
            "    kv_version: 2",
            "    # `token` reads the token from VAULT_TOKEN or ~/.vault-token. `oidc`",
            "    # logs in through your browser. Other methods: the reference, `auth:`.",
            f"    auth: {{ method: {store.auth_method} }}",
        ]
    elif isinstance(store, OciStore):
        lines += [
            "    type: oci",
            "    # The vault, the compartment new secrets are created in, and the key",
            "    # that encrypts them. None of these is a secret.",
            f"    vault_id: {_quoted(store.vault_id)}",
            f"    compartment_id: {_quoted(store.compartment_id)}",
            f"    key_id: {_quoted(store.key_id)}",
        ]
        if store.region is not None:
            lines.append(f"    region: {_quoted(store.region)}")
        lines += [
            "    # `config_file` reads ~/.oci/config, as the OCI CLI does.",
            f"    auth: {{ method: {store.auth_method} }}",
        ]
    else:
        directory = key_folder(store.identity)
        lines += [
            "    # The passwords kept in one age-encrypted file on this machine. For",
            "    # trying the tool out: not for production, not for people's own",
            "    # passwords, and no application on another machine can read it.",
            '    # It needs the file extra:  pip install "sopuli-dba[file]"',
            "    type: file",
            f"    addr: {_quoted(store.addr)}",
            "    # The key that opens the store. Make it once, before the first run,",
            "    # and keep it readable only by you:",
            f"    #     mkdir {directory}",
            f"    #     age-keygen -o {store.identity}",
            f"    identity: {{ file: {_quoted(store.identity)} }}",
            "    # It must never hold a `prod` target's passwords.",
            "    non_production: true",
            "    # A file cannot hold a lock, so a changing command needs this to say",
            "    # that you know two runs at once are not prevented.",
            "    locking: advisory-only",
        ]
    return "\n".join(lines)


def _policies(answers: Answers) -> str:
    if not answers.applications:
        return ""
    return "\n".join(
        [
            RULE,
            "# What a generated password has to look like.",
            "# Reference: section 8, password charsets.",
            RULE,
            "policies:",
            f"  {POLICY_NAME}:",
            "    password:",
            "      length: 24",
            "      # Letters and digits plus a few punctuation characters that survive",
            "      # shells, connection strings and Oracle quoting.",
            "      charset: alnum_safe",
            "      first_char: alpha",
            "      require: { upper: 1, lower: 1, digit: 1, special: 1 }",
        ]
    )


def _applications(answers: Answers) -> str:
    if not answers.applications:
        return ""
    lines = [
        RULE,
        "# The accounts this file manages. This list is a whitelist: the tool never",
        "# touches an account that is not on it.",
        "#",
        "# `secret_template` says where each account's password lives: the store,",
        "# the path of a document in it, and after `#` the field in that document.",
        "# {env} and {account} are filled in per target and per account, so one line",
        "# covers every target. Without {target}, targets of one environment share",
        "# one password.",
        "# Reference: section 1 for applications, section 7 for the template.",
        RULE,
    ]
    if len(answers.applications) == 1:
        application = answers.applications[0]
        lines += [
            f"# The application {_quoted(application.name)}. With one application its keys sit",
            "# at the top level; a second one moves both into an `applications:` list.",
            "accounts:",
            *(f"  - {_quoted(account)}" for account in application.accounts),
            f"secret_template: {_quoted(application.secret_template)}",
        ]
        return "\n".join(lines)
    lines.append("applications:")
    for application in answers.applications:
        accounts = ", ".join(_quoted(account) for account in application.accounts)
        lines += [
            f"  - name: {_quoted(application.name)}",
            f"    accounts: [{accounts}]",
            f"    secret_template: {_quoted(application.secret_template)}",
        ]
    return "\n".join(lines)


def _defaults(answers: Answers) -> str:
    lines: list[str] = []
    if answers.store is not None and answers.applications:
        lines += [
            f"  vault: {_quoted(answers.store.name)}",
            f"  policy: {POLICY_NAME}",
        ]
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
        lines += _tls_lines(target, answers.product)
    return "\n".join(lines)


def _tls_lines(target: TargetAnswer, product: str) -> list[str]:
    """A target's TLS block, with a comment that says what a weak one gives up.

    A weak mode is written only because the DBA chose it for a target that is
    not `prod`. The comment says so in the file, where the next reader sees
    it, as the `file` store's ``locking: advisory-only`` does (#1870).
    """
    settings = tls_settings(target, product)
    if not settings:
        return []
    block = TLS_BLOCKS[product]
    values = ", ".join(f"{key}: {_setting_value(key, value)}" for key, value in settings.items())
    if target.tls == TLS_VERIFY:
        comment = [
            "    # The CA that issued the server's certificate. The certificate is",
            "    # still checked, against this file instead of the system's CAs.",
        ]
    elif target.tls == TLS_NO_VERIFY:
        comment = [
            "    # TLS that does not check the server's certificate: the connection is",
            "    # encrypted, but a machine between here and the server could pose as",
            "    # it.",
            *_IMPOSTOR_GETS_LOGIN.get(product, ()),
            "    # Each run warns SOPULI-W058. Not for a `prod` target: remove this",
            "    # line once the server's certificate can be checked.",
        ]
    else:
        comment = [
            "    # No TLS: the connection is not encrypted, so anything on the network",
            "    # path can read what the tool sends. A password change sends a hash of",
            "    # the password, and a hash can be guessed at offline.",
            *_IMPOSTOR_GETS_LOGIN.get(product, ()),
            *_NO_TLS_EXTRA.get(product, ()),
            "    # `safety: { require_encryption: true }` would refuse this target.",
            "    # Each run warns SOPULI-W058. Not for a `prod` target.",
        ]
    return [*comment, f"    {block}: {{ {values} }}"]


#: What a server nobody verified gets from the tool's login, under either
#: weak mode. MySQL's caching_sha2 full login sends the password, and the
#: client answers an auth switch to ``mysql_clear_password`` with it (#1407);
#: SQL Server's LOGIN7 packet holds it only obfuscated. PostgreSQL is absent:
#: the driver pins ``require_auth`` to SCRAM, which never sends it.
_LOGIN_LINES = (
    "    # A machine posing as the server can get the admin login's password",
    "    # from the tool's login.",
)
_IMPOSTOR_GETS_LOGIN: dict[str, tuple[str, ...]] = {
    "mysql": _LOGIN_LINES,
    "mariadb": _LOGIN_LINES,
    "mssql": _LOGIN_LINES,
}

#: What else crosses a connection with no TLS: SQL Server's seen reset sends
#: the password, which a value cannot carry (invariant 15, #1538).
_NO_TLS_EXTRA: dict[str, tuple[str, ...]] = {
    "mssql": ("    # A seen `account reset-password` sends the password itself.",),
}


def _setting_value(key: str, value: str | bool) -> str:
    """A TLS setting's value: the typed CA path quoted, a mode or a flag from
    :data:`_WEAK_SETTINGS` bare."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if key in CA_FILE_KEYS.values():
        return _quoted(value)
    return value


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


def key_folder(identity: str) -> str:
    """The folder to make for an age key file, as the DBA wrote the path.

    A Windows path (a drive, or a backslash) is split as Windows splits it,
    anything else as POSIX does, so `~/sopuli-file/identity.txt` keeps its `/`
    and `C:\\sopuli\\identity.txt` gives `C:\\sopuli`.
    """
    windows = PureWindowsPath(identity)
    if windows.drive or "\\" in identity:
        return str(windows.parent)
    return str(PurePosixPath(identity).parent)


def _address(secret: SecretRef | None, vault: str | None) -> str:
    """A binding's secret as one line, the whole ref with its store in front.

    The whole ref, pointer included: two accounts in one document differ only
    by their pointers, so an address without them would say they share a
    password. As ``sopuli.config.bindings`` writes it.
    """
    if secret is None:
        return "(no secret)"
    if secret.vault is not None or vault is None:
        return str(secret)
    return f"{vault}:{secret}"


def _shell_word(word: str) -> str:
    """``word`` as one argument a DBA can paste into bash or PowerShell.

    Bare when it holds only letters, digits and ``._:/@-`` and does not start
    with ``@``, which PowerShell reads as splatting; otherwise in single
    quotes, which both shells read literally. A ``'`` is doubled inside them,
    PowerShell's escape for it; bash would need ``'\\''``, so such a name is
    shown in PowerShell's form, the platform the tool is most used on.
    """
    if word and not word.startswith("@") and all(c.isalnum() or c in "._:/@-" for c in word):
        return word
    return "'" + word.replace("'", "''") + "'"


def _listed(names: list[str]) -> str:
    """``a and b``, or ``a, b and c``."""
    if len(names) == 1:
        return names[0]
    return ", ".join(names[:-1]) + " and " + names[-1]


def _quoted(value: str) -> str:
    """``value`` as a YAML double-quoted scalar.

    A JSON string is a valid YAML double-quoted scalar, and JSON escapes every
    character that would end one, so a typed ``"``, ``#`` or ``:`` stays text.
    """
    return json.dumps(value, ensure_ascii=False)
