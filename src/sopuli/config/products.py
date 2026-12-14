"""Which keys belong to which product, checked once the estate is expanded.

A key written for another product loads and then does nothing. An `oracle:`
block on a PostgreSQL target asserts a container the driver never checks, and
a `postgres:` block on an Oracle target names a database nothing connects
through. Each is refused here, naming the target and the key, for the reason
the config's key sets are closed at all.

After expansion, because a target set's `overrides:` may change a target's
`type` or add a block, so the pair only exists on the rendered target. The same
reason :mod:`sopuli.config.references` gives for the `auth: external` rules.

Two rules are about what an application binds rather than about a target. An
application's `oracle: container_clause`, and an account on a MySQL target that
does not name its host, are checked where the application binds to its targets
(:mod:`sopuli.config.bindings`), with :func:`refuse_a_container_clause` and
:func:`refuse_a_bare_mysql_account`. A personal account names its host too,
checked by :func:`check_personal_mysql_accounts`. A report rule's
``user@host`` names are checked by :func:`check_report_mysql_accounts`.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass

from sopuli.config.codes import HOSTLESS_REPORT_NAME
from sopuli.config.errors import ROOT, ConfigError, KeyPath
from sopuli.config.expansion import block_key_at, declared_at, run_as_at
from sopuli.config.model import (
    Application,
    Config,
    ConfigWarning,
    ExpandedTarget,
    MariadbOptions,
    MssqlOptions,
    OracleOptions,
    Override,
    Target,
    TargetMssql,
    TargetMysql,
    TargetOracle,
    TargetPostgres,
)
from sopuli.config.selection import select
from sopuli.config.targets import (
    EXTERNAL,
    MARIADB,
    MSSQL,
    MSSQL_MANDATORY,
    MSSQL_STRICT,
    MSSQL_UNENCRYPTED_ENCRYPT_MODE,
    MSSQL_VERIFYING_ENCRYPT_MODES,
    MYSQL,
    MYSQL_UNENCRYPTED_SSL_MODE,
    MYSQL_VERIFYING_SSL_MODES,
    ORACLE,
    POSTGRESQL,
    UNENCRYPTED_SSLMODE,
    USER_AT_HOST_TYPES,
    VERIFYING_SSLMODES,
)

#: One label of a host name (RFC 1123): letters, digits and inner hyphens.
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"

#: `host:port`, where the host is a name or an IPv4 address (dot-separated
#: labels, with an optional root dot) or a bracketed IPv6 address with an
#: optional zone id. The range of the port is checked after the match.
_HOST_AND_PORT = re.compile(
    rf"(?:\[[0-9A-Fa-f:.]+(?:%[A-Za-z0-9._-]+)?\]|{_LABEL}(?:\.{_LABEL})*\.?):([0-9]{{1,5}})"
)


@dataclass(frozen=True)
class _Tls:
    """A product's TLS keys, and the values that matter about them."""

    #: The key that holds the mode, and the key that holds the CA file. SQL
    #: Server has no CA file: its client checks the operating system's store.
    mode: str
    ca: str | None
    #: The modes that check the server's certificate.
    verifying: tuple[str, ...]
    #: The one mode certain to connect without encryption.
    unencrypted: str
    #: The default mode, which is the one a message recommends.
    default: str
    #: The other verifying mode, named beside the default in a refusal.
    alternative: str
    #: The block as the run reads it, with its defaults filled in.
    settings: Callable[[Target], TargetPostgres | TargetMysql | TargetMssql]
    #: A boolean key that, set to true, turns the check off under a verifying
    #: mode: SQL Server's ``trust_server_certificate``.
    trust: str | None = None
    #: What a message says the verifying mode needs, for a product with no CA
    #: file key.
    remedy: str | None = None


@dataclass(frozen=True)
class _Product:
    """What a message says about one product, written once."""

    name: str
    #: The article before the name, as in "an Oracle target".
    article: str
    #: Its own block of keys on a target.
    block: str
    #: What one target of it is.
    whole: str
    #: Who on it has a password, and what it belongs to. ``None`` for Oracle,
    #: where accounts live in a container.
    owner: str | None = None
    #: The `dsn:` hint, for a product whose dsn is host:port.
    dsn_hint: str | None = None
    tls: _Tls | None = None

    @property
    def a_name(self) -> str:
        return f"{self.article} {self.name}"


_PRODUCTS: dict[str, _Product] = {
    ORACLE: _Product(name="Oracle", article="an", block="oracle", whole="database"),
    POSTGRESQL: _Product(
        name="PostgreSQL",
        article="a",
        block="postgres",
        whole="cluster",
        owner="a PostgreSQL role belongs to the whole cluster",
        dsn_hint=(
            "write host:port, such as pg-dev.example.com:5432. The database goes in "
            "`postgres.database` and TLS in `postgres.sslmode`; the password is never "
            "written in this file (P2)"
        ),
        tls=_Tls(
            mode="sslmode",
            ca="sslrootcert",
            verifying=VERIFYING_SSLMODES,
            unencrypted=UNENCRYPTED_SSLMODE,
            default="verify-full",
            alternative="verify-ca",
            settings=lambda target: target.postgres_settings,
        ),
    ),
    MYSQL: _Product(
        name="MySQL",
        article="a",
        block="mysql",
        whole="server",
        owner="a MySQL account belongs to the whole server",
        dsn_hint=(
            "write host:port, such as mysql-dev.example.com:3306. TLS goes in "
            "`mysql.ssl_mode`; the password is never written in this file (P2)"
        ),
        tls=_Tls(
            mode="ssl_mode",
            ca="ssl_ca",
            verifying=MYSQL_VERIFYING_SSL_MODES,
            unencrypted=MYSQL_UNENCRYPTED_SSL_MODE,
            default="VERIFY_IDENTITY",
            alternative="VERIFY_CA",
            settings=lambda target: target.mysql_settings,
        ),
    ),
    MARIADB: _Product(
        name="MariaDB",
        article="a",
        block="mariadb",
        whole="server",
        owner="a MariaDB account belongs to the whole server",
        dsn_hint=(
            "write host:port, such as mariadb-dev.example.com:3306. TLS goes in "
            "`mariadb.ssl_mode`; the password is never written in this file (P2)"
        ),
        tls=_Tls(
            mode="ssl_mode",
            ca="ssl_ca",
            verifying=MYSQL_VERIFYING_SSL_MODES,
            unencrypted=MYSQL_UNENCRYPTED_SSL_MODE,
            default="VERIFY_IDENTITY",
            alternative="VERIFY_CA",
            settings=lambda target: target.mariadb_settings,
        ),
    ),
    MSSQL: _Product(
        name="SQL Server",
        article="a",
        block="mssql",
        whole="instance",
        owner="a SQL Server login belongs to the whole instance",
        dsn_hint=(
            "write host:port, such as mssql-dev.example.com:1433. TLS goes in "
            "`mssql.encrypt`; the password is never written in this file (P2)"
        ),
        tls=_Tls(
            mode="encrypt",
            ca=None,
            verifying=MSSQL_VERIFYING_ENCRYPT_MODES,
            unencrypted=MSSQL_UNENCRYPTED_ENCRYPT_MODE,
            default=MSSQL_MANDATORY,
            alternative=MSSQL_STRICT,
            settings=lambda target: target.mssql_settings,
            trust="trust_server_certificate",
            remedy=(
                "with the CA that issued the server's certificate in the operating "
                "system's trust store, which ODBC Driver 18 checks the server against"
            ),
        ),
    ),
}


def product_name(target_type: str) -> str:
    """The product a ``targets.*.type`` names, as a message writes it: ``MariaDB``."""
    return _PRODUCTS[target_type].name


@dataclass(frozen=True)
class TlsSetting:
    """A target's TLS mode as the run reads it, and what it means.

    The one place the warning (:mod:`sopuli.config.references`), the
    ``require_encryption`` refusal and this module read each product's TLS
    keys from, so a product is added in :data:`_PRODUCTS` and nowhere else.
    """

    #: Where the mode is written: the override's line where one wrote it.
    at: KeyPath
    #: The key, such as ``sslmode``, and its value. SQL Server's
    #: ``trust_server_certificate: true`` is reported as its own key and value,
    #: since it is what turns the check off.
    key: str
    mode: str
    #: What the default needs to verify, as a message says it: a CA file key,
    #: or the trust store.
    remedy: str
    #: The value to recommend for ``key``: the default.
    default: str
    #: Whether the mode checks the server's certificate.
    verifies: bool
    #: Whether the mode is certain to connect without encryption.
    never_encrypts: bool


def tls_setting(expanded: ExpandedTarget) -> TlsSetting | None:
    """The target's TLS mode, or ``None`` for a product that has no TLS keys
    of its own (Oracle, whose transport is NNE or TLS by the connect string)."""
    product = _PRODUCTS[expanded.target.type]
    tls = product.tls
    if tls is None:
        return None
    settings = tls.settings(expanded.target)
    mode = getattr(settings, tls.mode)
    remedy = (
        f"with `{tls.ca}` naming the CA that issued the server's certificate"
        if tls.ca is not None
        else (tls.remedy or "")
    )
    if tls.trust is not None and getattr(settings, tls.trust) and mode in tls.verifying:
        return TlsSetting(
            at=block_key_at(expanded, product.block, tls.trust),
            key=tls.trust,
            mode="true",
            remedy=remedy,
            default="false",
            verifies=False,
            never_encrypts=False,
        )
    return TlsSetting(
        at=block_key_at(expanded, product.block, tls.mode),
        key=tls.mode,
        mode=mode,
        remedy=remedy,
        default=tls.default,
        verifies=mode in tls.verifying,
        never_encrypts=mode == tls.unencrypted,
    )


def check_products(config: Config) -> None:
    """Refuse a key written for another product than the target's own."""
    for expanded in config.expanded_targets:
        _refuse_other_blocks(expanded)
        if expanded.target.type == ORACLE:
            _check_oracle_dsn(expanded)
        else:
            _check_host_and_port_product(expanded)
        if expanded.target.type == MSSQL:
            _check_mssql_keys(expanded)


def _written_blocks(target: Target) -> dict[str, bool]:
    """Which product blocks the target writes. `oracle:` always exists on the
    model, with defaults, so a block that differs from them is a written one."""
    return {
        ORACLE: target.oracle != TargetOracle(),
        POSTGRESQL: target.postgres is not None,
        MYSQL: target.mysql is not None,
        MARIADB: target.mariadb is not None,
        MSSQL: target.mssql is not None,
    }


def _refuse_other_blocks(expanded: ExpandedTarget) -> None:
    """A block of another product's keys on this target."""
    target = expanded.target
    own = _PRODUCTS[target.type]
    for kind, present in _written_blocks(target).items():
        if not present or kind == target.type:
            continue
        other = _PRODUCTS[kind]
        if kind == ORACLE:
            # Oracle's block asserts a container, which no other product has.
            way_out = (
                f"drop `oracle:`. A {own.name} target is the whole {own.whole}, so there is "
                "no container to assert"
            )
        else:
            way_out = (
                f"drop `{other.block}:`, or set `type: {kind}` if this is {other.a_name} "
                f"{other.whole}"
            )
        raise ConfigError(
            f"target {expanded.name!r} is {own.a_name} target, so its `{other.block}:` "
            f"block would do nothing",
            at=declared_at(expanded, other.block),
            hint=way_out + _one_set_per_product(expanded, other.block, own.name),
        )


def _one_set_per_product(expanded: ExpandedTarget, block: str, product: str) -> str:
    """The way out for a target set whose template writes the other product's
    block: an override can change `type` but cannot remove a block. A block the
    override wrote is dropped from the override, which needs no extra words."""
    if expanded.target_set is None or block in expanded.patched:
        return ""
    return (
        f". An override cannot remove a block its template writes, so put the "
        f"{product} targets in a target set of their own"
    )


def _check_host_and_port_product(expanded: ExpandedTarget) -> None:
    """PostgreSQL's and MySQL's rules: a CA file only under a mode that checks
    the server with it, no Oracle wallet, and a host:port dsn."""
    target = expanded.target
    product = _PRODUCTS[target.type]
    _refuse_an_unused_ca_file(expanded, product)
    auth = None if target.admin is None else target.admin.auth
    if auth is not None and auth.method == EXTERNAL:
        raise ConfigError(
            f"target {expanded.name!r} is {product.a_name} target, and external "
            f"authentication is an Oracle wallet",
            at=declared_at(expanded, "admin").key("auth"),
            hint="use `vault`, `prompt` or `env`",
        )
    run_as = None if expanded.run_as is None else expanded.run_as.auth
    if run_as is not None and run_as.method == EXTERNAL:
        raise ConfigError(
            f"target {expanded.name!r} is {product.a_name} target, and external "
            f"authentication is an Oracle wallet",
            at=run_as_at(expanded).key("auth"),
            hint="use `prompt`, `keyring` or `env`",
        )
    _check_dsn(expanded, product)


#: What each of SQL Server's keys needs of ``encrypt``, and why: a key that would
#: do nothing under the mode is refused, as a CA file the mode ignores is, so the
#: file does not claim a check the connection does not make
#: (``sql/mssql/10_client_tls_probe.py``).
_MSSQL_KEY_MODES: dict[str, tuple[tuple[str, ...], str]] = {
    "trust_server_certificate": (
        (MSSQL_MANDATORY,),
        "it does nothing under `strict` (TL7), and `optional` does not encrypt",
    ),
    "server_certificate": (
        (MSSQL_STRICT,),
        "ODBC Driver 18 connected with a pinned certificate only under `strict` (TL5)",
    ),
    # The name check was measured under `mandatory` only (TL4). Whether `strict`
    # checks the name, beside a pinned certificate or not, is not measured.
    "host_name_in_certificate": (
        (MSSQL_MANDATORY,),
        "the name check was measured there only (TL4), and `optional` does not encrypt",
    ),
}


def _check_mssql_keys(expanded: ExpandedTarget) -> None:
    """SQL Server's keys, each under a mode where it does something.

    Also refuses ``host_name_in_certificate`` beside ``trust_server_certificate:
    true``: the name is checked only where the certificate is.

    Where a target set's template wrote the key and an override changed
    ``encrypt``, the refusal names the override's line: an override cannot
    remove a key its template writes, as :func:`_refuse_an_unused_ca_file`
    says of a CA file.
    """
    settings = expanded.target.mssql_settings
    for key, (modes, why) in _MSSQL_KEY_MODES.items():
        value = getattr(settings, key)
        if value in (None, False) or settings.encrypt in modes:
            continue
        allowed = " or ".join(f"`{mode}`" for mode in modes)
        template_wrote_it = (
            "mssql.encrypt" in expanded.patched and f"mssql.{key}" not in expanded.patched
        )
        if template_wrote_it:
            at = block_key_at(expanded, "mssql", "encrypt")
            hint = (
                f"set `encrypt: {allowed}` in the override, or put this target in a target "
                f"set of its own: an override cannot remove `{key}`, which its template "
                f"writes. {why[0].upper()}{why[1:]}"
            )
        else:
            at = block_key_at(expanded, "mssql", key)
            hint = f"use it only with `encrypt: {allowed}`: {why}"
        raise ConfigError(
            f"target {expanded.name!r} sets `mssql.{key}` under `encrypt: "
            f"{settings.encrypt}`, where it does nothing",
            at=at,
            hint=hint,
        )
    if settings.trust_server_certificate and settings.host_name_in_certificate is not None:
        raise ConfigError(
            f"target {expanded.name!r} sets `mssql.host_name_in_certificate` and "
            "`trust_server_certificate: true`, which checks no name",
            at=block_key_at(expanded, "mssql", "host_name_in_certificate"),
            hint=(
                "drop `trust_server_certificate`, and put the CA that issued the server's "
                "certificate in the operating system's trust store"
            ),
        )


def _refuse_an_unused_ca_file(expanded: ExpandedTarget, product: _Product) -> None:
    """A CA file the mode ignores. libpq ignores it below `require`, and under
    `require` turns the mode into `verify-ca` without saying so; MySQL checks
    the server against it only under its two verifying modes."""
    tls = product.tls
    block = getattr(expanded.target, product.block)
    if tls is None or tls.ca is None or block is None or getattr(block, tls.ca) is None:
        return
    mode = getattr(block, tls.mode)
    if mode in tls.verifying:
        return
    # An override cannot clear a key its template wrote. Dropping the file is a
    # way out unless the template wrote it and an override changed the block.
    template_wrote_it = (
        product.block in expanded.patched and f"{product.block}.{tls.ca}" not in expanded.patched
    )
    raise ConfigError(
        f"target {expanded.name!r} names a CA file under `{tls.mode}: {mode}`, "
        f"which does not verify the server with it",
        # The line to change: the mode, where only the mode can change.
        at=block_key_at(expanded, product.block, tls.mode if template_wrote_it else tls.ca),
        hint=(
            f"use `{tls.mode}: {tls.default}` (the default) or `{tls.alternative}`"
            + ("" if template_wrote_it else f", or drop `{tls.ca}`")
        ),
    )


def oracle_dsn_holds_a_login(dsn: str) -> bool:
    """Whether an Oracle `dsn:` can carry a user and a password.

    python-oracledb reads `user/password@` and `user@` in front of every form:
    Easy Connect, `//host`, a connect descriptor and a TNS alias. None of the
    forms §3a allows needs an `@` of its own. Inside a connect descriptor an
    `@` is part of a value, such as a wallet path, because nothing can stand in
    front of the `(`. Outside one, the driver splits on the last `@`, and a
    password may hold a `?`, so `scott/pa?ss@host` and an Easy Connect Plus
    `wallet_location` path with an `@` cannot be told apart. Every such `@` is
    refused: a wallet path with an `@` goes in a descriptor or a TNS alias.
    """
    text = dsn.lstrip()
    if text.startswith("("):
        return False
    return "@" in text


def _check_oracle_dsn(expanded: ExpandedTarget) -> None:
    """An Oracle `dsn:` that holds a login is refused, as a connection URI is
    on the other products (#1865). The tool never logs in with that password,
    because it passes the user and the password apart from the dsn, so the
    password would only sit in the file in clear. No message repeats it."""
    if not oracle_dsn_holds_a_login(expanded.target.dsn):
        return
    raise ConfigError(
        f"target {expanded.name!r}: `dsn:` holds an `@`, so it can carry a user and a password",
        at=declared_at(expanded, "dsn"),
        hint=(
            "delete the `user/password@` part, and give the login in `admin:`. A wallet "
            "path with an `@` goes in a connect descriptor or a TNS alias"
        ),
    )


def _check_dsn(expanded: ExpandedTarget, product: _Product) -> None:
    """A PostgreSQL or MySQL `dsn:` is `host:port` and nothing more.

    A connection URI and a keyword string can both carry a password, which is
    what #891 refused in a vault address. No message here repeats the value, for
    the same reason.
    """
    hint = product.dsn_hint
    dsn = expanded.target.dsn
    at = declared_at(expanded, "dsn")
    if "://" in dsn:
        raise ConfigError(
            f"target {expanded.name!r}: `dsn:` is a connection URI, which can carry a password",
            at=at,
            hint=hint,
        )
    if "=" in dsn:
        raise ConfigError(
            f"target {expanded.name!r}: `dsn:` is a keyword connection string, which can "
            f"carry a password",
            at=at,
            hint=hint,
        )
    match = _HOST_AND_PORT.fullmatch(dsn)
    if match is None or not 1 <= int(match.group(1)) <= 65535:
        raise ConfigError(
            f"target {expanded.name!r} is {product.a_name} target, so its `dsn:` must be host:port",
            at=at,
            hint=hint,
        )


def refuse_a_container_clause(
    expanded: ExpandedTarget,
    application: Application,
    patches: Sequence[tuple[int, Override]],
    *,
    at: KeyPath,
) -> None:
    """An application's `oracle: container_clause` binds to Oracle targets only.

    ``patches`` are the application's overrides that apply to this target, with
    their positions, and ``at`` is where the application is written. The error
    names the first place that wrote the clause: the application's own block,
    else the first override.
    """
    product = _PRODUCTS[expanded.target.type]
    if product.owner is None:
        return
    if application.oracle.container_clause is not None:
        written = at.key("oracle")
    else:
        position = next(
            (index for index, patch in patches if patch.oracle.container_clause is not None),
            None,
        )
        if position is None:
            return
        written = at.key("overrides").index(position).key("oracle")
    raise ConfigError(
        f"{named(application)} sets `oracle: container_clause`, and binds to {product.name} target "
        f"{expanded.name!r}",
        at=written.key("container_clause"),
        hint=(
            f"{product.owner}, so there is no container. Move the Oracle targets to an "
            "application of their own, or narrow this one's `targets:`"
        ),
    )


def refuse_oracle_attributes(
    expanded: ExpandedTarget, options: OracleOptions, *, who: str, at: KeyPath
) -> None:
    """Oracle's creation attributes (UC-4 §3) bind to Oracle targets only.

    ``who`` starts the message ("the application 'acme'", "a personal account
    rule") and ``at`` is where the entry's ``oracle:`` block is written. Refused
    when the file loads, as an `oracle:` block on a target of another product
    is: a tablespace there would load and do nothing.
    """
    product = _PRODUCTS[expanded.target.type]
    key = options.first_creation_attribute()
    if product.owner is None or key is None:
        return
    raise ConfigError(
        f"{who} sets `oracle: {key}`, and binds to {product.name} target {expanded.name!r}",
        at=at.key(key),
        hint=(
            "tablespaces and quotas are Oracle's. Move the Oracle targets to an entry of "
            "their own, or narrow this one's `targets:`"
        ),
    )


def refuse_mariadb_options(
    expanded: ExpandedTarget, options: MariadbOptions, *, who: str, at: KeyPath
) -> None:
    """A `mariadb:` block binds to MariaDB targets only, as an `oracle:`
    block's creation attributes bind to Oracle's: elsewhere it would load and
    do nothing. ``at`` is where the entry's block is written."""
    if options.plugin is None or expanded.target.type == MARIADB:
        return
    product = _PRODUCTS[expanded.target.type]
    raise ConfigError(
        f"{who} sets `mariadb: plugin`, and binds to {product.name} target {expanded.name!r}",
        at=at.key("plugin"),
        hint=(
            "the plugin is MariaDB's. Move the MariaDB targets to an entry of their own, "
            "or narrow this one's `targets:`"
        ),
    )


def refuse_mssql_options(
    expanded: ExpandedTarget,
    options: MssqlOptions,
    *,
    roles: bool,
    who: str,
    at: KeyPath,
) -> None:
    """An `mssql:` block binds to SQL Server targets only, as a `mariadb:`
    block binds to MariaDB's. On a SQL Server target, an entry with
    ``roles`` must list ``mssql.databases``: a role is a database role, and
    without a database it would be granted nowhere (#1790, S-C). ``at`` is
    where the entry's block is written."""
    if expanded.target.type != MSSQL:
        if not options.is_set:
            return
        product = _PRODUCTS[expanded.target.type]
        raise ConfigError(
            f"{who} sets `mssql:`, and binds to {product.name} target {expanded.name!r}",
            at=at,
            hint=(
                "the block is SQL Server's. Move the SQL Server targets to an entry of their "
                "own, or narrow this one's `targets:`"
            ),
        )
    if roles and not options.databases:
        raise ConfigError(
            f"{who} sets `roles` on SQL Server target {expanded.name!r} and lists no "
            "`mssql: databases`, so no database would hold them",
            at=at.key("databases"),
            hint="list the databases where the login gets a user and its roles",
        )


#: Where an application entry's `roles` load: `user apply` is built for
#: application accounts there (UC-4 §1, #1748, #1763, #1776, #1788, #1794).
APPLICATION_ROLES = frozenset({ORACLE, POSTGRESQL, MYSQL, MARIADB, MSSQL})

#: Where a `personal_accounts:` rule's `roles` load (UC-4 §1, #1749, #1764,
#: #1777, #1789, #1795).
PERSONAL_ROLES = frozenset({ORACLE, POSTGRESQL, MYSQL, MARIADB, MSSQL})


def refuse_roles(
    expanded: ExpandedTarget,
    *,
    key: str | None,
    who: str,
    at: KeyPath,
    built: frozenset[str],
) -> None:
    """`roles` and `roles_exact` (UC-4 §3) load only on a product where `user
    apply` is built for that kind of entry, one of ``built``.

    ``key`` is the key the entry writes (``None`` where it writes none) and
    ``at`` is the path of that key. Each product has its own rule for a role
    name that differs only in case (UC-4 §7), so the keys stay refused on a
    product until its `user apply` is built. On MySQL a role is an account and
    names its host, which :mod:`sopuli.config.bindings` checks.
    """
    if key is None or expanded.target.type in built:
        return
    product = _PRODUCTS[expanded.target.type]
    listed = [_PRODUCTS[one].name for one in sorted(built)]
    names = listed[0] if len(listed) == 1 else f"{', '.join(listed[:-1])} and {listed[-1]}"
    raise ConfigError(
        f"{who} sets `{key}`, and binds to {product.name} target {expanded.name!r}",
        at=at,
        hint=(
            f"`user apply` is built for this entry on {names} only. Move those targets to "
            "an entry of their own, or narrow this one's `targets:`"
        ),
    )


def check_personal_oracle_attributes(config: Config) -> None:
    """A `personal_accounts:` rule's `oracle:` attributes reach Oracle only, its
    `mariadb:` block MariaDB only, its `mssql:` block SQL Server only, and its
    `roles` :data:`PERSONAL_ROLES` only.

    Personal accounts never become bindings, so :mod:`sopuli.config.bindings`
    does not see them. Run after references are resolved, so the rule's
    ``targets:`` names exist.
    """
    for index, rule in enumerate(config.personal_accounts):
        where = ROOT.key("personal_accounts").index(index)
        roles_key = "roles" if rule.roles else ("roles_exact" if rule.roles_exact else None)
        if not rule.is_user_apply_entry and roles_key is None:
            continue
        for expanded in select(config, rule.targets):
            if roles_key is not None:
                refuse_roles(
                    expanded,
                    key=roles_key,
                    who="a personal account rule",
                    at=where.key(roles_key),
                    built=PERSONAL_ROLES,
                )
            refuse_oracle_attributes(
                expanded,
                rule.oracle,
                who="a personal account rule",
                at=where.key("oracle"),
            )
            refuse_mariadb_options(
                expanded,
                rule.mariadb,
                who="a personal account rule",
                at=where.key("mariadb"),
            )
            refuse_mssql_options(
                expanded,
                rule.mssql,
                roles=bool(rule.roles),
                who="a personal account rule",
                at=where.key("mssql"),
            )


def named(application: Application) -> str:
    """An application entry, as the start of a message names it."""
    return "the application" if application.name is None else f"application {application.name!r}"


#: Where a MySQL account name puts its host: after the last `@`.
MYSQL_HOST_SEPARATOR = "@"

#: What a part of an account name may not start or end with: SQL's quotes, and
#: space. The config holds the names, not the statement that quotes them.
_NOT_AT_AN_END = ("'", '"', "`", " ", "\t")


def mysql_account(name: str) -> tuple[str, str] | None:
    """The user and the host of a MySQL account written as ``user@host``.

    Split at the last ``@``, because MySQL allows ``@`` in a user name and not
    in a host. ``None`` where either part is empty, which includes a name with
    no ``@`` at all.
    """
    user, separator, host = name.rpartition(MYSQL_HOST_SEPARATOR)
    if not separator or not user or not host:
        return None
    return user, host


def quoted_or_padded(split: tuple[str, str]) -> bool:
    """Whether a part of a split MySQL account name starts or ends with SQL's
    quotes or a space, as in ``'acme_app'@'%'``. It splits, but the quotes
    would become part of the name the driver looks for."""
    return any(part.startswith(_NOT_AT_AN_END) or part.endswith(_NOT_AT_AN_END) for part in split)


#: ASCII letters to lower case and nothing else: MySQL's ``Host`` column is
#: ``ascii_general_ci``, so only ASCII letters fold.
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def same_name(left: str, right: str) -> bool:
    """Two account names are one account, compared by ``upper()``: invariant
    5's rule, and how the Oracle and PostgreSQL drivers look a name up (#1208)."""
    return left.upper() == right.upper()


def fold_mysql_host(host: str) -> str:
    """A MySQL host pattern with its ASCII letters in lower case: equal for two
    patterns the server takes as one host (``05_identity_grants_probe.py``,
    ID3). The one copy of the rule: the driver's reads use it too."""
    return host.translate(_ASCII_LOWER)


def same_mysql_host(left: str, right: str) -> bool:
    """Two MySQL host patterns are one host (:func:`fold_mysql_host`)."""
    return fold_mysql_host(left) == fold_mysql_host(right)


def same_mysql_account(left: str, right: str) -> bool:
    """Two MySQL account names are one account: the user exactly, the host
    without ASCII case, as the server compares them (#1202, decision 3).

    ``JDOE@%`` and ``jdoe@%`` are two accounts here, which :func:`same_name`
    would take as one. A name that is not ``user@host`` is no MySQL account,
    so it matches nothing.
    """
    first, second = mysql_account(left), mysql_account(right)
    if first is None or second is None:
        return False
    return first[0] == second[0] and same_mysql_host(first[1], second[1])


def account_matcher(product: str) -> Callable[[str, str], bool]:
    """How a verb compares an account name with a declared one on a target of
    ``product``: :func:`same_mysql_account` on MySQL and MariaDB, :func:`same_name`
    elsewhere."""
    return same_mysql_account if product in USER_AT_HOST_TYPES else same_name


def same_mariadb_role(left: str, right: str) -> bool:
    """Two MariaDB role names are one role: compared exactly, as a user name
    is. A MariaDB role has no host, so a `role:` rule names it alone
    (``sql/mariadb/05_identity_grants_probe.py``, TG7)."""
    return left == right


def role_matcher(product: str) -> Callable[[str, str], bool]:
    """How a `role:` rule's role is compared with a role an account holds on a
    target of ``product``. On MySQL a role is an account, ``user@host``, so it
    compares as one (#1225). On MariaDB it is a bare name
    (:func:`same_mariadb_role`)."""
    return same_mariadb_role if product == MARIADB else account_matcher(product)


def account_key(product: str) -> Callable[[str], object]:
    """A key that is equal for two names :func:`account_matcher` takes as one
    account, so a caller can fold names in a dict rather than compare every
    pair. On MySQL and MariaDB a name that is not ``user@host`` keys as itself."""
    if product not in USER_AT_HOST_TYPES:
        return str.upper

    def mysql_key(name: str) -> object:
        split = mysql_account(name)
        return name if split is None else (split[0], fold_mysql_host(split[1]))

    return mysql_key


def ascii_lower(name: str) -> str:
    """``name`` with ``A`` to ``Z`` in lower case, and nothing else, as the
    server folds an unquoted identifier in a multibyte encoding such as UTF-8."""
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in name)


def postgres_role_key(name: str, roles: Collection[str]) -> str:
    """The PostgreSQL role ``name`` stands for, among the server's ``roles``.

    A role name is case-sensitive, and a declared name names the role spelled
    as the config spells it, or as an unquoted name folds (#1850). So a name
    keys as itself where the server has a role spelled so, and otherwise as
    :func:`ascii_lower` folds it. One key serves both sides: a server role
    keys as itself, and a declared name as the role the verbs would take, so
    a role spelled another way, such as a quoted ``"ACME_APP"`` for a declared
    ``acme_app``, keys apart from it (#1855)."""
    return name if name in roles else ascii_lower(name)


def mysql_host_token(host: str) -> str:
    """A MySQL host pattern as ``{host}`` writes it: ``%`` as ``any`` and ``_``
    as ``one``, so that no vault path holds a MySQL wildcard. ``10.%`` is
    ``10.any`` (decided on #1221)."""
    return host.replace("%", "any").replace("_", "one")


def refuse_a_bare_mysql_account(
    expanded: ExpandedTarget,
    account: str,
    *,
    declared_by: str,
    at: KeyPath,
    example: str = "acme_app",
) -> None:
    """A MySQL or MariaDB account names its host, as ``acme_app@10.%`` (#1202,
    decision 4).

    MySQL keeps ``acme_app@%`` and ``acme_app@localhost`` as two accounts with
    two passwords, and which one a login reaches depends on how the client
    connects; MariaDB does the same (#1220). Reading a bare name as one of them
    would rotate it and leave the other on the old password. ``declared_by`` is
    who declares the account, such as "application 'acme'", and ``at`` is where
    the name is written. A name on another product's target is not checked.
    ``example`` is the user name the hint shows.

    A part quoted as SQL quotes it, as in ``'acme_app'@'%'``, or with a space
    at an end, is refused too. It splits, but the quotes would become part of
    the name the driver looks for, and no account would match.
    """
    if expanded.target.type not in USER_AT_HOST_TYPES:
        return
    product = _PRODUCTS[expanded.target.type].name
    split = mysql_account(account)
    if split is None:
        raise ConfigError(
            f"{declared_by} declares {account!r} on {product} target {expanded.name!r}, "
            f"and a {product} account must name its host as user@host",
            at=at,
            hint=(
                f"write the host after the last `@`, as `{example}@10.%`, or `{example}@%` "
                f"for the account any host reaches: {product} keeps one account per host, "
                "each with its own password"
            ),
        )
    refuse_a_quoted_mysql_account(
        expanded, account, split, written_by=f"{declared_by} declares", at=at, example=example
    )


def refuse_a_quoted_mysql_account(
    expanded: ExpandedTarget,
    account: str,
    split: tuple[str, str],
    *,
    written_by: str,
    at: KeyPath,
    example: str = "acme_app",
) -> None:
    """A ``user@host`` name with a part in SQL's quotes, as in ``'acme_app'@'%'``,
    or with a space at an end, is refused. It splits, but the quotes would
    become part of the name, and no account would match. ``written_by`` begins
    the message, such as "a report rule names"."""
    if not quoted_or_padded(split):
        return
    product = _PRODUCTS[expanded.target.type].name
    raise ConfigError(
        f"{written_by} {account!r} on {product} target {expanded.name!r}, "
        "whose user or host starts or ends with a quote or a space",
        at=at,
        hint=(
            f"write the name without SQL's quotes, as `{example}@10.%`: the tool "
            "quotes each part itself"
        ),
    )


def typed_user(name: str, *, default: str) -> str:
    """The user part of a MySQL name as typed, without SQL's quotes, spaces or
    a stray ``@``, for a hint. ``default`` where nothing is left."""
    split = mysql_account(name)
    return (split[0] if split else name).strip("'\"` \t@") or default


def refuse_a_mariadb_role_with_a_host(
    expanded: ExpandedTarget,
    role: str,
    *,
    at: KeyPath,
    declared_by: str = "a personal account rule's `role:`",
    default: str = "dev_role",
) -> None:
    """Refuse a MariaDB role written with an ``@``, as a MySQL role is
    written, or between SQL's quotes or with a space at an end. A MariaDB role
    has no host (TG7), and the tool quotes the name itself, so either rule would
    match nothing. A role whose own name holds an ``@`` cannot be declared:
    it reads as a MySQL role, and refusing it is the safer direction.
    ``declared_by`` begins the message, and ``default`` is the name the hint
    shows where nothing is left of the role's."""
    name = typed_user(role, default=default)
    if "@" in role:
        problem = "with a host, and a MariaDB role has none"
    elif role != role.strip("'\"` \t"):
        problem = "with SQL's quotes or a space at an end"
    else:
        return
    raise ConfigError(
        f"{declared_by} declares {role!r} on MariaDB target {expanded.name!r} {problem}",
        at=at,
        hint=f"write the role alone, as `{name}`: CREATE ROLE {name} makes a role with no host",
    )


def check_personal_mysql_accounts(config: Config) -> None:
    """A `personal_accounts:` rule names its hosts on a MySQL or MariaDB target too.

    Personal accounts never become bindings, so :mod:`sopuli.config.bindings`
    does not see them. A ``role:`` names its host on MySQL only: a MySQL role is
    an account, and ``CREATE ROLE dev_role`` makes ``dev_role@%`` (decision 4 of
    #1225). A MariaDB role has no host: it is stored with an empty one, and
    ``mysql.roles_mapping`` names it without one
    (``sql/mariadb/05_identity_grants_probe.py``, TG7). Each of a rule's
    ``roles`` names its host on MySQL, for the same reason. A MariaDB ``role:``
    is the name alone, compared exactly (:func:`same_mariadb_role`), and one
    written with a host is refused: it would match no role, and the run would
    report only that there is no such role. A ``profile:`` names no account, and
    has nothing to check. Run after references are resolved, so the rule's
    ``targets:`` names exist.
    """
    for index, rule in enumerate(config.personal_accounts):
        at = ROOT.key("personal_accounts").index(index)
        for expanded in select(config, rule.targets):
            if rule.role is not None and expanded.target.type == MARIADB:
                refuse_a_mariadb_role_with_a_host(expanded, rule.role, at=at.key("role"))
            if rule.role is not None and expanded.target.type == MYSQL:
                refuse_a_bare_mysql_account(
                    expanded,
                    rule.role,
                    declared_by="a personal account rule's `role:`",
                    at=at.key("role"),
                    example=typed_user(rule.role, default="dev_role"),
                )
            # A MariaDB role has no host, so each of `roles` is the name alone
            # (UC-4 §7.4).
            for position, role in enumerate(rule.roles if expanded.target.type == MARIADB else ()):
                refuse_a_mariadb_role_with_a_host(
                    expanded,
                    role,
                    at=at.key("roles").index(position),
                    declared_by="a personal account rule's `roles`",
                    default="dev_read_role",
                )
            # A MySQL role is an account, so each of `roles` names its host
            # too (UC-4 §7.3).
            for position, role in enumerate(rule.roles if expanded.target.type == MYSQL else ()):
                refuse_a_bare_mysql_account(
                    expanded,
                    role,
                    declared_by="a personal account rule's `roles`",
                    at=at.key("roles").index(position),
                    example=typed_user(role, default="dev_read_role"),
                )
            for position, account in enumerate(rule.accounts):
                refuse_a_bare_mysql_account(
                    expanded,
                    account,
                    declared_by="a personal account rule",
                    at=at.key("accounts").index(position),
                )


def check_report_mysql_accounts(config: Config) -> tuple[ConfigWarning, ...]:
    """A `reports.accounts` rule's ``user@host`` name is one the report can match.

    A rule names a MySQL or MariaDB account as UC-1 does, ``user@host``
    (#1461), because one user name at two hosts is two accounts, each with its
    own lock and limits. A name without a host is not refused: it is a name for
    the rule's other targets, and on these it reaches no account, so a rule
    written for Oracle can cover every target (decided on #1461). Where the
    rule selects no other target, the name checks nothing, so it is warned
    about with ``SOPULI-W072`` (#1472). A ``user@host`` name is checked as an
    application's is: no part in SQL's quotes or with a space at an end. The
    wildcard ``*`` stands in the user part only. A host is the server's own
    pattern, such as ``10.%``, compared with the host each account was created
    with, so ``*`` there would match no account. Run after references are
    resolved, so the rule's ``targets:`` names exist.
    """
    warnings: list[ConfigWarning] = []
    for index, rule in enumerate(config.reports.accounts):
        at = ROOT.key("reports").key("accounts").index(index)
        selected = select(config, rule.targets)
        warnings.extend(_hostless_report_names(rule.accounts, selected, at=at))
        for expanded in selected:
            if expanded.target.type not in USER_AT_HOST_TYPES:
                continue
            product = _PRODUCTS[expanded.target.type].name
            for position, account in enumerate(rule.accounts):
                where = at.key("accounts").index(position)
                split = mysql_account(account)
                if split is None:
                    continue
                refuse_a_quoted_mysql_account(
                    expanded, account, split, written_by="a report rule names", at=where
                )
                if "*" in split[1]:
                    raise ConfigError(
                        f"a report rule names {account!r} on {product} target "
                        f"{expanded.name!r}, with `*` in the host",
                        at=where,
                        hint=(
                            f"`*` stands in the user part only; write the host as the "
                            f"account has it, such as `{typed_user(account, default='acme_app')}"
                            "@10.%`, and one name per host"
                        ),
                    )
    return tuple(warnings)


def _hostless_report_names(
    accounts: Sequence[str], selected: Sequence[ExpandedTarget], *, at: KeyPath
) -> tuple[ConfigWarning, ...]:
    """``SOPULI-W072`` for each name without a host, where every target the
    rule selects is MySQL or MariaDB (#1472).

    Such a name reaches no account on these targets (#1461), and the rule has
    no other target where it means something, so the name checks nothing. A
    warning and not a refusal: the file loaded before, and a rule that also
    selects an Oracle or PostgreSQL target uses the name there. A rule that
    selects no target has nothing to check, and is not warned about.
    """
    if not selected or any(each.target.type not in USER_AT_HOST_TYPES for each in selected):
        return ()
    products = sorted({_PRODUCTS[each.target.type].name for each in selected})
    where = " or ".join(products)
    warnings = []
    for position, account in enumerate(accounts):
        _, separator, host = account.rpartition(MYSQL_HOST_SEPARATOR)
        if separator and host:
            continue
        example = typed_user(account, default="acme_app")
        warnings.append(
            ConfigWarning(
                message=(
                    f"a report rule names {account!r} without a host, and every target "
                    f"it selects is {where}, where such a name reaches no account"
                ),
                at=str(at.key("accounts").index(position)),
                hint=(
                    f"the rule checks nothing for {account!r}; write the host the account "
                    f"has, as `{example}@10.%`, or `{example}@%` for any host, one name "
                    "per host"
                ),
                code=HOSTLESS_REPORT_NAME,
            )
        )
    return tuple(warnings)
