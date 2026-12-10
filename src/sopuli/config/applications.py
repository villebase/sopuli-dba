"""Building application entries, and the rules that make them safe.

§1 of the reference calls the account→secret mapping "the safety-critical part":
a wrong binding either writes the new password where the application does not
read it, or rotates the database while the application keeps reading a stale
path. Neither shows up as an error at the time. That is why this layer is
pedantic.

Two shapes, one object. The inline form -- ``accounts:`` and friends at the top
level -- is, in §1's words, "exactly sugar for a single unnamed application
entry", so both build the same :class:`~sopuli.config.model.Application` and
nothing downstream has to know which was written.

The rules enforced here are the ones that do not need the target set expanded.
Anything requiring rendered target names (duplicate names, unresolved
placeholders, an override naming a target that is not generated) belongs with
target expansion and is deliberately absent.
"""

from __future__ import annotations

import re
from typing import Any

from sopuli.config.errors import ROOT, ConfigError, KeyPath
from sopuli.config.fields import (
    label_selector,
    mapping,
    optional_bool,
    optional_string,
    reject_unknown_keys,
    sequence,
    string,
    string_list,
)
from sopuli.config.kubernetes import build_kubernetes
from sopuli.config.model import (
    Application,
    MariadbOptions,
    MssqlOptions,
    OracleOptions,
    Override,
    Quota,
    TargetSelector,
)
from sopuli.config.secret_refs import parse_secret_ref

#: What the inline form may carry at the top level -- the four keys §1's skeleton
#: lists, `secret` as the documented alternative to `secret_template` (§3), and
#: UC-4's `roles` and `roles_exact`.
#:
#: It is deliberately *not* the full set of application keys, and the reason is
#: a name collision rather than a decision: `targets:` at the top level is the
#: estate's explicit target list, so it cannot also mean an application's target
#: selector. `vault:`, `oracle:`, `mariadb:`, `mssql:`, `kubernetes:` and
#: `name:` are absent for the same
#: one-file-one-meaning reason. An inline application therefore applies to all
#: targets, which is the documented default anyway; needing any of those keys is
#: the point at which a file moves to the `applications:` form.
INLINE_KEYS = (
    "accounts",
    "secret",
    "secret_template",
    "policy",
    "overrides",
    "roles",
    "roles_exact",
)

APPLICATION_KEYS = (
    "name",
    "accounts",
    "targets",
    "vault",
    "secret",
    "secret_template",
    "policy",
    "oracle",
    "mariadb",
    "mssql",
    "kubernetes",
    "overrides",
    "roles",
    "roles_exact",
)

#: An application entry's `mariadb:` block (UC-4 §7.4).
MARIADB_KEYS = ("plugin",)

#: The plugins `user apply` creates a MariaDB account with: the ones the
#: driver computes a stored value for (UC-4 §7.4).
MARIADB_PLUGINS = ("mysql_native_password", "ed25519")

#: An application entry's `mssql:` block (UC-4 §7.5, #1790).
MSSQL_KEYS = ("databases", "check_policy", "check_expiration")

#: What an `overrides:` entry may patch. `accounts` is absent on purpose --
#: see `_build_override`. `roles_exact` is absent too: whether an entry revokes
#: is the entry's decision, and an override replaces the list only (UC-4 §3).
OVERRIDE_KEYS = (
    "where",
    "vault",
    "secret",
    "secret_template",
    "policy",
    "oracle",
    "kubernetes",
    "roles",
)

#: The creation attributes of UC-4 §3, which only an application entry and a
#: `personal_accounts:` rule take.
CREATION_KEYS = ("default_tablespace", "temporary_tablespace", "quota")

#: An application entry's `oracle:` block.
ORACLE_KEYS = ("container_clause", *CREATION_KEYS)

#: An override's `oracle:` block: how `ALTER USER` is written, nothing more.
OVERRIDE_ORACLE_KEYS = ("container_clause",)

#: A quota limit: `unlimited`, or a size with an optional unit (UC-4 §3).
#: ASCII only: under `(?i)` alone, the Kelvin sign and the dotless i would match.
QUOTA_LIMIT = re.compile(r"(?:unlimited|[0-9]+[KMGT]?)", re.ASCII | re.IGNORECASE)

#: The way out of both C4 refusals: an application entry has no per-account
#: exceptions, so an account with different settings gets an entry of its own.
SPLIT_HINT = (
    "an application entry has no per-account settings (C4): give this account an "
    "application entry of its own, with the settings it needs"
)

#: Keys `where:` may not carry, because they name accounts and `where:` matches
#: targets (C4).
ACCOUNT_KEYS = ("account", "accounts")

TARGET_SELECTOR_KEYS = ("group", "match")

#: `{account}`, `{account_lower}`, `{account_upper}`, `{user}` and `{host}` --
#: the tokens that can make a rendered ref differ between two accounts. §7 fixes
#: the token list (C3: no arbitrary expressions), so matching them literally is
#: enough. `{user}` or `{host}` alone can still render two accounts alike, such
#: as `acme_app@10.%` and `acme_app@%` under `{user}`, and the bindings refuse
#: that pair where it happens.
ACCOUNT_TOKEN = re.compile(r"\{(?:account(?:_lower|_upper)?|user|host)\}")


def build_applications(document: dict[str, Any]) -> tuple[Application, ...]:
    """Normalise either config shape into a tuple of application entries."""
    inline_keys_present = sorted(key for key in INLINE_KEYS if key in document)
    has_applications = "applications" in document

    if inline_keys_present and has_applications:
        # §1: "The two forms are mutually exclusive". Guessing which one was
        # meant would bind accounts to a secret layout nobody wrote down.
        #
        # Every inline key counts here, not just `accounts:`. A stray top-level
        # `secret_template:` left behind when a file was converted to the
        # `applications:` form would otherwise be silently ignored -- and a
        # secret ref that looks configured and is not is precisely the mistake
        # §1 calls the one with the worst consequences.
        named = ", ".join(f"`{key}:`" for key in inline_keys_present)
        raise ConfigError(
            f"a config file uses either the inline form or `applications:`, not both "
            f"(found {named} alongside `applications:`)",
            at=ROOT,
            hint=(
                "move the top-level keys into an `applications:` entry, or delete "
                "the `applications:` section"
            ),
        )

    if has_applications:
        return _build_named(document["applications"], at=ROOT.key("applications"))
    if inline_keys_present:
        return (_build_inline(document),)
    # Neither form: a config that declares no accounts. Legal -- a file may hold
    # only vaults and targets while an estate is being described - and the
    # commands that need a binding say so themselves.
    return ()


def _build_named(raw: Any, *, at: KeyPath) -> tuple[Application, ...]:
    entries = sequence(raw, at=at)
    if not entries:
        raise ConfigError("must declare at least one application", at=at)

    applications = []
    for index, entry in enumerate(entries):
        applications.append(_build_entry(entry, at=at.index(index), named=True))

    _reject_duplicate_names(applications, at=at)
    return tuple(applications)


def _build_inline(document: dict[str, Any]) -> Application:
    """The top-level form. Only the application keys are read from the root."""
    inline = {key: document[key] for key in INLINE_KEYS if key in document}
    return _build_entry(inline, at=ROOT, named=False)


def _build_entry(raw: Any, *, at: KeyPath, named: bool) -> Application:
    entry = mapping(raw, at=at)
    reject_unknown_keys(entry, allowed=APPLICATION_KEYS if named else INLINE_KEYS, at=at)

    name = optional_string(entry, "name", at=at)
    if named and name is None:
        raise ConfigError(
            "an application entry must have a name",
            at=at.key("name"),
            hint="the name is what `--application` selects on",
        )

    accounts = _build_accounts(entry, at=at)
    secret, secret_template = _build_secret(entry, at=at)

    application = Application(
        name=name,
        accounts=accounts,
        targets=build_target_selector(entry.get("targets"), at=at.key("targets")),
        vault=optional_string(entry, "vault", at=at),
        secret=secret,
        secret_template=secret_template,
        policy=optional_string(entry, "policy", at=at),
        oracle=build_oracle(entry.get("oracle"), at=at.key("oracle"), allowed=ORACLE_KEYS),
        mariadb=build_mariadb(entry.get("mariadb"), at=at.key("mariadb")),
        mssql=build_mssql(entry.get("mssql"), at=at.key("mssql")),
        kubernetes=build_kubernetes(entry.get("kubernetes"), at=at.key("kubernetes")),
        overrides=_build_overrides(entry.get("overrides"), at=at.key("overrides")),
        roles=build_roles(entry, at=at),
        roles_exact=build_roles_exact(entry, at=at),
    )

    _require_distinguishable_accounts(application, at=at)
    return application


def _build_accounts(entry: dict[str, Any], *, at: KeyPath) -> tuple[str, ...]:
    if "accounts" not in entry:
        raise ConfigError(
            "an application must declare the accounts it manages",
            at=at.key("accounts"),
            hint="invariant 5: the config is the whitelist, so nothing is managed by default",
        )

    accounts = tuple(
        _account(item, at=at.key("accounts").index(index))
        for index, item in enumerate(sequence(entry["accounts"], at=at.key("accounts")))
    )
    if not accounts:
        raise ConfigError("must declare at least one account", at=at.key("accounts"))

    # A duplicate would rotate one user twice in a run, which two password changes
    # in quick succession can turn into a lockout under PASSWORD_REUSE rules.
    # Compared with `upper()`, the driver's own lookup (#854): Oracle reads an
    # unquoted `acme_web_user` and `ACME_WEB_USER` as one user.
    seen: dict[str, int] = {}
    for index, account in enumerate(accounts):
        user = account.upper()
        if user in seen:
            raise ConfigError(
                f"duplicate account {account!r}",
                at=at.key("accounts").index(index),
                hint=f"already declared at index {seen[user]} as {accounts[seen[user]]!r}",
            )
        seen[user] = index
    return accounts


def _account(item: Any, *, at: KeyPath) -> str:
    """One `accounts:` item, which is a name.

    A mapping is someone writing a per-account setting (C4), so its refusal
    says what to write instead rather than only that the type is wrong.
    """
    if isinstance(item, dict):
        raise ConfigError("an account is a name, not a mapping", at=at, hint=SPLIT_HINT)
    return string(item, at=at)


def _build_secret(entry: dict[str, Any], *, at: KeyPath) -> tuple[str | None, str | None]:
    secret = optional_string(entry, "secret", at=at)
    secret_template = optional_string(entry, "secret_template", at=at)
    if secret is not None and secret_template is not None:
        raise ConfigError(
            "an application uses either `secret:` or `secret_template:`, not both",
            at=at,
            hint="`secret` is a literal ref; `secret_template` expands per account and label",
        )
    _check_ref_syntax(secret, secret_template, at=at)
    return secret, secret_template


def _check_ref_syntax(secret: str | None, template: str | None, *, at: KeyPath) -> None:
    """Both fields hold a §7 ref, so both are parsed while the file is being read.

    A template parses as the ref it will expand into -- the punctuation that
    gives a ref its shape is literal, and the ``{tokens}`` sit inside the parts
    (:mod:`sopuli.config.secret_refs`). So a malformed ref is caught here rather
    than at the first rotation, which is worth the parse: §1 calls this binding
    the safety-critical part, and the failure at the far end of it is a password
    written where the application does not read it.

    The parse result is discarded. Resolution needs an account and a target to
    expand the tokens against, and re-parsing there costs nothing next to
    keeping a half-resolved object on the model.
    """
    for key, value in (("secret", secret), ("secret_template", template)):
        if value is not None:
            parse_secret_ref(value, at=at.key(key))


def _require_distinguishable_accounts(application: Application, *, at: KeyPath) -> None:
    """More than one account must not resolve to one secret ref.

    This is §10's "cannot produce distinct refs" rule, read as being about
    *accounts*. §7 is explicit that one account sharing a password across eleven
    PDBs is "legal and often intended", so the rule cannot be about targets --
    but two *accounts* landing on the same ref is never intended: whichever is
    written second overwrites the first, and the application that reads the first
    is locked out at the next rotation.

    A literal ``secret:`` with several accounts is the same fault in a starker
    form -- it cannot vary at all -- so it gets the same error.
    """
    ref = application.secret_ref
    if ref is None or len(application.accounts) <= 1:
        return
    if ACCOUNT_TOKEN.search(ref):
        return

    field = "secret" if application.secret is not None else "secret_template"
    raise ConfigError(
        f"{len(application.accounts)} accounts would share one secret ref",
        at=at.key(field),
        hint=(
            "add {account} (or {account_lower} / {account_upper}, or {user} and {host} on "
            "MySQL) so each account gets its own ref; without it the second password "
            "written overwrites the first"
        ),
    )


def build_target_selector(raw: Any, *, at: KeyPath) -> TargetSelector:
    """`targets:` is a list of names, `{group: NAME}` or `{match: {...}}` (§3).

    Public because `personal_accounts:` takes the same key with the same three
    forms (H1). It is documented as an application-entry key and it is not
    one exclusively, so the builder is shared rather than written twice -- two
    copies of a selector are two things to keep in step with `groups:`.
    """
    if raw is None:
        return TargetSelector()
    if isinstance(raw, list):
        return TargetSelector(names=string_list(raw, at=at))

    selector = mapping(raw, at=at)
    reject_unknown_keys(selector, allowed=TARGET_SELECTOR_KEYS, at=at)
    if len(selector) != 1:
        raise ConfigError(
            "must name exactly one of `group:` or `match:`",
            at=at,
            hint="or give a list of target names",
        )
    if "group" in selector:
        return TargetSelector(group=string(selector["group"], at=at.key("group")))
    return TargetSelector(match=label_selector(selector["match"], at=at.key("match")))


def build_roles(entry: dict[str, Any], *, at: KeyPath) -> tuple[str, ...]:
    """`roles:` on an entry (UC-4 §3). Public: `personal_accounts:` takes it too.

    A role written twice is refused, compared by ``upper()`` as every name is.
    """
    if "roles" not in entry:
        return ()
    where = at.key("roles")
    roles = string_list(entry["roles"], at=where)
    seen: dict[str, int] = {}
    for index, role in enumerate(roles):
        first = seen.setdefault(role.upper(), index)
        if first != index:
            raise ConfigError(
                f"duplicate role {role!r}",
                at=where.index(index),
                hint=f"already declared at index {first} as {roles[first]!r}",
            )
    return roles


def build_roles_exact(entry: dict[str, Any], *, at: KeyPath) -> bool:
    """`roles_exact:`, which needs roles to be exact about (UC-4 §3)."""
    exact = optional_bool(entry, "roles_exact", at=at)
    if exact and not entry.get("roles"):
        raise ConfigError(
            "`roles_exact: true` needs `roles:`",
            at=at.key("roles_exact"),
            hint=(
                "with no roles listed it would revoke every role the account holds; "
                "list the roles to keep, or delete `roles_exact:`"
            ),
        )
    return bool(exact)


def build_oracle(raw: Any, *, at: KeyPath, allowed: tuple[str, ...]) -> OracleOptions:
    """An `oracle:` block that takes the keys in ``allowed`` and no others."""
    if raw is None:
        return OracleOptions()
    options = mapping(raw, at=at)
    reject_unknown_keys(options, allowed=allowed, at=at)
    return OracleOptions(
        container_clause=optional_string(options, "container_clause", at=at),
        default_tablespace=optional_string(options, "default_tablespace", at=at),
        temporary_tablespace=optional_string(options, "temporary_tablespace", at=at),
        quota=_build_quota(options.get("quota"), at=at.key("quota")),
    )


def build_mariadb(raw: Any, *, at: KeyPath) -> MariadbOptions:
    """A `mariadb:` block: ``plugin``, one of :data:`MARIADB_PLUGINS`."""
    if raw is None:
        return MariadbOptions()
    options = mapping(raw, at=at)
    reject_unknown_keys(options, allowed=MARIADB_KEYS, at=at)
    plugin = optional_string(options, "plugin", at=at)
    if plugin is not None and plugin not in MARIADB_PLUGINS:
        raise ConfigError(
            f"`mariadb: plugin` is {plugin!r}, a plugin user apply creates no account with",
            at=at.key("plugin"),
            hint=f"name one of {', '.join(MARIADB_PLUGINS)}, the plugins it computes a value for",
        )
    return MariadbOptions(plugin=plugin)


def build_mssql(raw: Any, *, at: KeyPath) -> MssqlOptions:
    """An `mssql:` block: ``databases``, and the policy flags the create
    sends.

    A database name with a ``.`` is refused: the planner keys a role
    ``<database>.<role>`` and splits the key at its first ``.``. A name the
    list holds twice, by ``upper()``, is refused, as the server compares
    database names. ``check_expiration`` on with ``check_policy`` off is
    refused: the server keeps expiration only with the policy on.
    """
    if raw is None:
        return MssqlOptions()
    options = mapping(raw, at=at)
    reject_unknown_keys(options, allowed=MSSQL_KEYS, at=at)
    databases: tuple[str, ...] = ()
    if "databases" in options:
        databases = string_list(options["databases"], at=at.key("databases"))
    seen: set[str] = set()
    for index, name in enumerate(databases):
        here = at.key("databases").index(index)
        if name != name.strip(" "):
            raise ConfigError(
                f"`mssql: databases` holds {name!r}, which starts or ends with a space",
                at=here,
                hint="write the database's name as the server shows it",
            )
        if "." in name:
            raise ConfigError(
                f"`mssql: databases` holds {name!r}, with a `.`, which user apply cannot "
                "address: a role is keyed `<database>.<role>`",
                at=here,
                hint="rename the database, or leave it out of the list",
            )
        if name.upper() in seen:
            raise ConfigError(
                f"`mssql: databases` holds {name!r} twice, by the server's comparison",
                at=here,
                hint="list each database once",
            )
        seen.add(name.upper())
    check_policy = optional_bool(options, "check_policy", at=at)
    check_expiration = optional_bool(options, "check_expiration", at=at)
    if check_expiration and check_policy is False:
        raise ConfigError(
            "`mssql: check_expiration` is on and `check_policy` is off, which SQL Server "
            "does not keep: expiration is checked only with the policy on",
            at=at.key("check_expiration"),
            hint="turn `check_policy` on, or `check_expiration` off",
        )
    return MssqlOptions(
        databases=databases, check_policy=check_policy, check_expiration=check_expiration
    )


def _build_quota(raw: Any, *, at: KeyPath) -> tuple[Quota, ...]:
    """`quota: { TABLESPACE: LIMIT }`, in document order."""
    if raw is None:
        return ()
    entries = mapping(raw, at=at)
    quotas: list[Quota] = []
    for key, limit in entries.items():
        # The name goes through `string`, so a null or empty one is refused.
        tablespace = string(key, at=at)
        where = at.key(tablespace)
        first = next((q for q in quotas if q.tablespace.upper() == tablespace.upper()), None)
        if first is not None:
            raise ConfigError(
                f"duplicate quota for tablespace {tablespace!r}",
                at=where,
                hint=f"already declared as {first.tablespace!r}; names compare by upper()",
            )
        text = string(limit, at=where)
        if QUOTA_LIMIT.fullmatch(text) is None:
            raise ConfigError(
                f"quota limit {text!r} is neither `unlimited` nor a size",
                at=where,
                hint="write `unlimited`, or digits with an optional K, M, G or T, such as `500M`",
            )
        quotas.append(Quota(tablespace=tablespace, limit=text))
    return tuple(quotas)


def _build_overrides(raw: Any, *, at: KeyPath) -> tuple[Override, ...]:
    if raw is None:
        return ()
    entries = sequence(raw, at=at)
    return tuple(_build_override(entry, at=at.index(index)) for index, entry in enumerate(entries))


def _build_override(raw: Any, *, at: KeyPath) -> Override:
    """One `{ where: {labels}, ...keys }` patch.

    ``accounts`` is not a patchable key, and that is a rule rather than an
    oversight. Invariant 5 says selectors filter the declared set and cannot
    extend it -- not even under ``--force``. An override that could add accounts
    would be a selector that extends the whitelist, reached by a label match
    somewhere in the middle of a long file. Whatever the tool manages has to be
    readable from ``accounts:`` alone.

    **``account`` and ``accounts`` are refused in ``where:``** (C4), whatever
    the targets' labels say. ``where:`` matches a whole target, so it cannot
    single out an account. Without a target that carries the label, the
    override matches nothing and silently does not apply. With one, it patches
    every account on that target, which is worse. A target label of that name
    therefore has to be renamed to be matched here.
    """
    patch = mapping(raw, at=at)
    reject_unknown_keys(patch, allowed=OVERRIDE_KEYS, at=at)

    if "where" not in patch:
        raise ConfigError(
            "an override must say which targets it applies to",
            at=at.key("where"),
            hint="`where: { env: dev }` -- an override matching everything is not an exception",
        )
    if isinstance(patch["where"], dict):
        for key in ACCOUNT_KEYS:
            if key in patch["where"]:
                raise ConfigError(
                    "`where:` matches targets by label, so it cannot single out an account",
                    at=at.key("where").key(key),
                    hint=(
                        f"{SPLIT_HINT}. If `{key}` is a label on your targets, rename the "
                        "label: here it would patch every account on them"
                    ),
                )

    if "roles" in patch and not build_roles(patch, at=at):
        # The entry's `roles_exact` would then revoke every role, which the
        # entry itself may not ask for (UC-4 §3).
        raise ConfigError(
            "an override may not empty `roles:`",
            at=at.key("roles"),
            hint=(
                "an override cannot remove every role, because the entry's `roles_exact` "
                "would then revoke them all. List the roles, or give the account an entry "
                "of its own"
            ),
        )

    secret = optional_string(patch, "secret", at=at)
    secret_template = optional_string(patch, "secret_template", at=at)
    if secret is not None and secret_template is not None:
        raise ConfigError(
            "an override sets either `secret:` or `secret_template:`, not both",
            at=at,
        )
    _check_ref_syntax(secret, secret_template, at=at)

    return Override(
        where=label_selector(patch["where"], at=at.key("where")),
        vault=optional_string(patch, "vault", at=at),
        secret=secret,
        secret_template=secret_template,
        policy=optional_string(patch, "policy", at=at),
        oracle=build_oracle(patch.get("oracle"), at=at.key("oracle"), allowed=OVERRIDE_ORACLE_KEYS),
        kubernetes=build_kubernetes(patch.get("kubernetes"), at=at.key("kubernetes")),
        roles=build_roles(patch, at=at) if "roles" in patch else None,
    )


def _reject_duplicate_names(applications: list[Application], *, at: KeyPath) -> None:
    seen: dict[str, int] = {}
    for index, application in enumerate(applications):
        name = application.name
        if name is None:
            continue
        if name in seen:
            raise ConfigError(
                f"duplicate application name {name!r}",
                at=at.index(index).key("name"),
                hint=f"already used at index {seen[name]}; `--application` needs it to be unique",
            )
        seen[name] = index


def account_owners(applications: tuple[Application, ...]) -> dict[str, str]:
    """Each application account's name, by ``upper()``, mapped to its entry's label.

    ``upper()`` because that is how a name is matched everywhere it is used
    (invariant 5). The sections that may not reuse an application account's
    name, `personal_accounts:` and a `reports:` rule's `oracle.profile`, ask this.
    """
    owners: dict[str, str] = {}
    for application in applications:
        for account in application.accounts:
            owners[account.upper()] = application.label
    return owners
