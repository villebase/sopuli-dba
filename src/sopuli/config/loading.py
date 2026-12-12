"""Getting a config file into memory as raw data, safely and in one place.

Which file, and whether there are several, is
:mod:`sopuli.config.discovery`. This is what happens to each one, in the order
the steps have to happen:

1. the file exists
2. nobody else can get at it, and the user sopuli runs as or the
   administrator owns it
   (P4 -- see :mod:`sopuli.config.permissions`)
3. it decodes as UTF-8
4. it parses as YAML, under the hardened loader
5. the root is a mapping
6. it declares a ``version`` this build understands

Every failure is a :class:`ConfigError` carrying a location, so the caller never
has to translate an ``OSError`` or a ``yaml.YAMLError`` into something a user can
act on.

The result is **raw data** -- nested dicts and lists. Turning it into typed
objects, and enforcing the §10 rules, is :func:`build_config`. Keeping the two
apart means the file layer can be tested with a two-line document, and the
schema layer can be tested without touching a filesystem at all
(``04-testing.md`` §4).

The permission check runs *before* the read, not after. Reading first would mean
the contents of a file we are about to refuse are already in the process, and
the ordering is the only thing that makes the refusal mean anything. The file is
opened first and checked through that descriptor, so the file checked is the
file read.
"""

from __future__ import annotations

import contextlib
import os
import stat
import sys
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any, BinaryIO

from sopuli.config.applications import build_applications
from sopuli.config.bindings import build_bindings, check_admin_refs, check_production_stores
from sopuli.config.codes import (
    DELIVERY_UNSERVICEABLE,
    NOTIFY_UNSERVICEABLE,
    RELAXATION_DEFEATED,
)
from sopuli.config.defaults import build_defaults, build_runtime
from sopuli.config.delivery import build_delivery, unserviceable
from sopuli.config.discovery import CONFIG_ENV
from sopuli.config.errors import ROOT, ConfigError
from sopuli.config.expansion import expand_targets
from sopuli.config.fields import describe, reject_unknown_keys
from sopuli.config.groups import build_groups
from sopuli.config.model import Config, ConfigWarning
from sopuli.config.notify import unserviceable as unserviceable_notify
from sopuli.config.permissions import check_permissions
from sopuli.config.personal_accounts import (
    build_personal_accounts,
    check_profile_predicates,
    reject_cross_declaration,
)
from sopuli.config.policies import build_policies
from sopuli.config.products import (
    check_personal_mysql_accounts,
    check_personal_oracle_attributes,
    check_products,
    check_report_mysql_accounts,
)
from sopuli.config.profiles import build_profiles, select_profile
from sopuli.config.references import check_references
from sopuli.config.reports import (
    build_reports,
    reject_rules_an_application_account_cannot_meet,
)
from sopuli.config.reset_records import build_reset_records
from sopuli.config.target_sets import build_target_sets
from sopuli.config.targets import build_targets
from sopuli.config.vault_env import NO_ENV
from sopuli.config.vault_layers import apply_vault_layers
from sopuli.config.vaults import build_vaults
from sopuli.config.yaml_loader import parse_yaml
from sopuli.settings import Contribution, Layer, Resolved, ratchet_note, resolve, setting

_VERSION = ROOT.key("version")

#: Config schema versions this build understands. The key is required: a file
#: with no version cannot be migrated later, because there is nothing to
#: distinguish "written before versioning" from "written for version 4".
SUPPORTED_VERSIONS = (1,)

#: Notepad writes a BOM and gives no way to turn it off, and Windows is a
#: supported tier. `utf-8-sig` accepts a file with or without one.
ENCODING = "utf-8-sig"

#: Every section name a config file may use at the top level. §10 makes an
#: unknown key an error rather than a warning, and P3 is explicit that "a typo in
#: a credential tool must never be silently ignored".
TOP_LEVEL_KEYS = (
    "version",
    "runtime",
    "defaults",
    "vaults",
    "targets",
    "target_sets",
    "groups",
    "policies",
    "profiles",
    # The application binding, in either shape (§1).
    "applications",
    "accounts",
    "secret",
    "secret_template",
    "policy",
    "overrides",
    "roles",
    "roles_exact",
    # UC-2's personal accounts, which are a declaration and not a binding (H1).
    # Beside the application keys rather than among them: nothing masters one, so
    # it shares no key with the form above.
    "personal_accounts",
    # UC-2's reset journal: where a reset is recorded, never what it set.
    "reset_records",
    # UC-2's delivery: how the new password reaches the person.
    "delivery",
    # UC-5's report rules: what a report checks, never what a command may change.
    "reports",
)


#: A config path that is there, but is a pipe, a socket or a device.
NOT_REGULAR = "config path is not a regular file"
NAME_THE_FILE = "name the config file itself"


def load_document(path: Path) -> dict[str, Any]:
    """Read, parse and sanity-check one config file. Returns raw data."""
    if not path.exists():
        raise ConfigError(
            "config file does not exist",
            source=path,
            hint="pass --config PATH, or set SOPULI_CONFIG",
        )
    if path.is_dir():
        # A directory passes `exists` and fails `is_file`. Reporting that as
        # "does not exist" sends someone looking for a typo in a path that is
        # spelled correctly -- `--config /etc/sopuli` rather than
        # `--config /etc/sopuli/sopuli.yaml` is an easy thing to type.
        raise ConfigError(
            "config path is not a file",
            source=path,
            hint="point --config at the file itself, not the directory holding it",
        )
    if not path.is_file():
        # A pipe, a socket or a device. Refused by path, before an open: opening
        # some devices acts on them, such as a tape that rewinds when closed.
        raise ConfigError(
            NOT_REGULAR,
            source=path,
            hint=NAME_THE_FILE,
        )

    document = _require_mapping(parse_yaml(_read(path), source=path), path)
    _require_supported_version(document, path)
    return document


def load_documents(paths: Sequence[Path]) -> dict[str, Any]:
    """Read every layer and merge them left to right (§9).

    Each file is checked on its own first -- permissions, encoding, parse,
    ``version:`` -- so those errors still name the file they came from. Only
    then are they merged, because a merged document has no filename.

    Every layer is a config file in its own right, including its ``version:``.
    A fragment with the key left off cannot be migrated later, which is the
    reason §9a requires it, and that reason does not weaken when the fragment is
    one of several.

    The ``SOPULI-W039`` warnings the merge raises are dropped here. A caller
    that builds a config from the result wants :func:`load_layers`, which keeps
    them.
    """
    return _read_layers(paths)[0]


def _read_layers(paths: Sequence[Path]) -> tuple[dict[str, Any], tuple[ConfigWarning, ...]]:
    """Every file, checked on its own, then merged with its file names."""
    return merge_layers(
        [load_document(path) for path in paths], names=[str(path) for path in paths]
    )


def merge_documents(documents: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Layer raw documents. :func:`merge_layers` without its warnings."""
    return merge_layers(documents)[0]


def merge_layers(
    documents: Sequence[dict[str, Any]], *, names: Sequence[str] | None = None
) -> tuple[dict[str, Any], tuple[ConfigWarning, ...]]:
    """Layer raw documents: deep merge for mappings, replace for everything else,
    and ratchet a safety setting that more than one file writes at one key.

    §9's rule, and the asymmetry in it is deliberate. A mapping is a set of
    named settings, so a later file adding one should not delete the rest. A
    list is a whole answer -- ``targets:``, ``accounts:`` -- and merging two
    would produce an estate that appears in no file, which is a bad way to
    discover what the tool is about to touch (invariant 5).

    A later file is a higher-precedence source, so it cannot relax a safety
    setting an earlier file wrote at the same key (invariant 10, #855). Only a
    key a mapping holds is ratcheted: a ``targets:`` list a later file writes
    still replaces the earlier one whole, safety blocks included. The warnings
    are ``SOPULI-W039``, one for each key where a later file's value lost. A
    union defeats nobody, so ``confirm_environments`` never warns.

    Two ways round the ratchet are refused rather than merged. A later file
    that replaces a mapping holding an earlier file's safety key, with ``null``
    or anything else that is not a mapping, would remove the setting. And a
    value of the wrong type in any of the files would leave nothing to compare.

    ``names`` labels each document in the warnings and refusals, in the same
    order. A caller with no files to name gets ``file 1``, ``file 2`` and so on.
    """
    if names is None:
        names = [f"file {number}" for number in range(1, len(documents) + 1)]
    merged: dict[str, Any] = {}
    written: dict[tuple[Any, ...], tuple[str, list[tuple[str, Any]]]] = {}
    for label, document in zip(names, documents, strict=True):
        merged = _merge(merged, document)
        _refuse_erased(merged, written, by=label)
        for path, name, value in _ratcheted_keys(document, ()):
            written.setdefault(path, (name, []))[1].append((label, value))

    warnings = []
    for path, (name, values) in written.items():
        if len(values) < 2:
            continue
        answer = _ratchet(path, name, values)
        _put(merged, path, list(answer.value) if isinstance(answer.value, tuple) else answer.value)
        note = ratchet_note(answer)
        if note is not None:
            # No `at`, as in `vault_layers`: the message names both ends already.
            warnings.append(
                ConfigWarning(
                    message=note,
                    at="",
                    hint=(
                        "invariant 10: a safety setting cannot be relaxed by a later --config file"
                    ),
                    code=RELAXATION_DEFEATED,
                )
            )
    return merged, tuple(warnings)


def _merge(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    """``overlay`` over ``base``, as a new document.

    A mapping the overlay brings in is copied, not shared, so that setting a
    ratcheted key in the result never writes into a document the caller holds.
    """
    merged = dict(base)
    for key, value in overlay.items():
        current = merged.get(key)
        if isinstance(value, dict):
            merged[key] = _merge(current if isinstance(current, dict) else {}, value)
        else:
            merged[key] = value
    return merged


def _refuse_erased(
    merged: dict[str, Any],
    written: Mapping[tuple[Any, ...], tuple[str, list[tuple[str, Any]]]],
    *,
    by: str,
) -> None:
    """Refuse a file that replaced a mapping holding an earlier file's safety key.

    ``target_sets.appdb.overrides: null`` in a later file would otherwise remove
    every ``readonly`` an earlier file wrote under it, with no ratchet and no
    warning, because only one file wrote the key itself.
    """
    for path, (_, values) in written.items():
        node: Any = merged
        for depth, key in enumerate(path[:-1]):
            node = node.get(key)
            if not isinstance(node, dict):
                raise ConfigError(
                    f"{by} replaces `{_dotted(path[: depth + 1])}` with {describe(node)}, "
                    f"and `{_dotted(path)}` under it was set in {values[0][0]}",
                    hint=(
                        "a later --config file cannot remove a safety setting an earlier "
                        "file wrote (invariant 10); write the block as a mapping, or "
                        "change the earlier file"
                    ),
                )


#: The safety settings a mapping can hold, by the keys that end their path. The
#: owner is the part of the path before those keys. See :func:`_setting_at`.
_SAFETY_KEYS = {
    ("safety", "readonly"): "safety.readonly",
    ("safety", "max_targets"): "safety.max_targets",
    ("safety", "confirm_environments"): "safety.confirm_environments",
    ("safety", "delivery", "allowed_methods"): "safety.delivery.allowed_methods",
    ("safety", "require_encryption"): "safety.require_encryption",
    ("locking", "break_expired"): "locking.break_expired",
    ("tls", "verify"): "vaults.*.tls.verify",
}


def _setting_at(path: tuple[Any, ...]) -> str | None:
    """The ratcheted setting a key path holds, or ``None``.

    The owner is the part of the path before the setting's own keys, and it must
    be a mapping the file declares the setting in:

    * ``locking``: ``defaults`` or a profile;
    * ``safety``: those, a group, a target set, or a target set's override;
    * ``tls.verify``: a vault entry under ``vaults``, ``defaults.vaults`` or a
      profile's ``vaults``.

    Matching the owner as well as the ending keeps a ``for_each`` value that
    happens to be named ``safety`` out of the ratchet. ``targets:`` is a list, so
    no path reaches a target's own block.
    """
    for ending, name in _SAFETY_KEYS.items():
        if path[-len(ending) :] != ending:
            continue
        owner = path[: -len(ending)]
        if ending[0] == "tls":
            owners = _VAULT_OWNERS
        elif ending[0] == "safety":
            owners = (*_OWNERS, *_SAFETY_OWNERS)
        else:
            owners = _OWNERS
        if any(_owned_by(owner, pattern) for pattern in owners):
            return name
    return None


def _owned_by(owner: tuple[Any, ...], pattern: tuple[str, ...]) -> bool:
    """Whether ``owner`` is ``pattern``, where ``*`` in the pattern is any name."""
    return len(owner) == len(pattern) and all(
        want in ("*", key) for key, want in zip(owner, pattern, strict=True)
    )


#: The owners of a ``locking`` or ``safety`` block. ``*`` is a name.
_OWNERS: tuple[tuple[str, ...], ...] = (("defaults",), ("profiles", "*"))

#: Owners only a ``safety`` block has.
_SAFETY_OWNERS: tuple[tuple[str, ...], ...] = (
    ("groups", "*"),
    ("target_sets", "*"),
    ("target_sets", "*", "overrides", "*"),
)

#: The owners of a vault entry's ``tls`` block.
_VAULT_OWNERS: tuple[tuple[str, ...], ...] = (
    ("vaults", "*"),
    ("defaults", "vaults", "*"),
    ("profiles", "*", "vaults", "*"),
)


def _ratcheted_keys(
    node: dict[Any, Any], at: tuple[Any, ...]
) -> Iterator[tuple[tuple[Any, ...], str, Any]]:
    """Every key in ``node`` that holds a ratcheted setting: its path, the
    setting's name and the value written.

    Walks mappings only. A list is replaced whole by a later file, so a setting
    inside one is never written at the same key by two files.

    **The path keeps the keys as the YAML gave them.** An unquoted ``2026`` is a
    number, and a path of strings would not find it again in the merged
    document; validation then says the key must be a string. A key that holds a
    setting is recorded whatever its value, a mapping included, so a value of
    the wrong type is refused with its file rather than walked into.
    """
    for key, value in node.items():
        path = (*at, key)
        name = _setting_at(path)
        if name is not None:
            yield path, name, value
        elif isinstance(value, dict):
            yield from _ratcheted_keys(value, path)


def _dotted(path: tuple[Any, ...]) -> str:
    return ".".join(str(key) for key in path)


#: What each ratcheted type is called in a refusal.
_KINDS = {bool: "true or false", int: "a number", tuple: "a list of strings"}


def _wrong(value: Any, wanted: type) -> str:
    """What is wrong with ``value``, in the words a refusal uses: for a list
    setting written as a list, the entry that is not a string."""
    kind = _KINDS[wanted]
    if wanted is tuple and isinstance(value, list):
        entry = next(item for item in value if not isinstance(item, str))
        return f"must be {kind}, and {entry!r} is {describe(entry)}"
    return f"must be {kind}, not {describe(value)}"


def _ratchet(path: tuple[Any, ...], name: str, values: list[tuple[str, Any]]) -> Resolved:
    """The safest of what the files wrote at ``path``, through the resolver.

    The resolver's shapes rather than a copy of them: minimum, union,
    intersection, and a boolean's declared safe value. Later files go first,
    because they are the higher-precedence source, so a tie reports the earliest
    file -- the one to edit.

    A value of the wrong type is refused here, naming its file. Validation sees
    only the merged value, so a wrong value in an earlier file would never be
    reported, and the ratchet would have nothing to compare it with. A value of
    the right type that validation refuses, such as ``max_targets: 0``, is left
    to it.
    """
    definition = setting(name)
    at = ROOT
    for key in path:
        at = at.key(str(key))
    layer = {"defaults": Layer.DEFAULTS, "profiles": Layer.PROFILE}.get(path[0], Layer.OBJECT)
    contributions = []
    for label, value in reversed(values):
        candidate = tuple(value) if isinstance(value, list) else value
        if not definition.accepts(candidate):
            raise ConfigError(f"{_wrong(value, definition.type)}, in {label}", at=at)
        contributions.append(Contribution(layer=layer, value=candidate, detail=label))
    try:
        answer = resolve(name, contributions)
    except ConfigError as error:
        # An empty intersection. The resolver names the setting, not the key, and
        # here the key is what tells defaults from a profile or a group.
        raise ConfigError(error.message, at=at, hint=error.hint) from error
    assert answer is not None
    # Only a later file can relax what an earlier one wrote. An earlier file that
    # a later one tightened asked for nothing, so the files before the one that
    # held are dropped, and its relaxations are the later files' alone.
    held = max(
        index for index, one in enumerate(answer.contributions) if one.detail == answer.detail
    )
    return replace(answer, setting=_dotted(path), contributions=answer.contributions[: held + 1])


def _put(document: dict[Any, Any], path: tuple[Any, ...], value: Any) -> None:
    """Set ``path`` in ``document``, which :func:`_refuse_erased` has checked
    still holds every mapping on the way."""
    node = document
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value


def load_config(
    path: Path,
    *,
    profile: str | None = None,
    env: Mapping[str, str] = NO_ENV,
    vault_addr: str | None = None,
) -> Config:
    """Read one config file and validate it into typed objects.

    The two steps stay separate because they fail for different reasons and are
    worth testing apart: :func:`load_document` is about the file, this is about
    what is written in it. Anything raised here already knows which key it is
    complaining about.

    ``profile`` is the name ``--profile`` or ``SOPULI_PROFILE`` supplied, or
    ``None``. See :func:`build_config`.
    """
    return _validate(
        load_document(path), source=path, profile=profile, env=env, vault_addr=vault_addr
    )


def load_config_from(
    paths: Sequence[Path],
    *,
    profile: str | None = None,
    env: Mapping[str, str] = NO_ENV,
    vault_addr: str | None = None,
) -> Config:
    """Read one or more layered config files and validate the result.

    What :func:`~sopuli.config.discovery.discover` returns goes straight in
    here. With several layers a validation error carries its key path but no
    filename: the offending value may have been written in one file and
    overridden in another, and naming either of them would be a guess. Errors
    about a *file* -- unreadable, unparseable, unversioned -- are raised before
    the merge and still say which one.
    """
    return load_layers(paths, profile=profile, env=env, vault_addr=vault_addr)[1]


def load_layers(
    paths: Sequence[Path],
    *,
    profile: str | None = None,
    env: Mapping[str, str] = NO_ENV,
    vault_addr: str | None = None,
) -> tuple[dict[str, Any], Config]:
    """The merged document *and* the config built from it.

    ``config show`` needs both: once several ``--config`` files have been
    merged, "the configuration as loaded" is the merged document rather than any
    file on disk, and it is the only form in which the effect of layering can be
    inspected. Everything else wants the :class:`Config`.

    One code path rather than two, so a caller that needs both cannot read the
    files twice -- which would be wasteful on a small file and wrong on a file
    that changed in between.
    """
    if not paths:
        raise ConfigError(
            "no config file to load",
            hint=f"pass --config PATH, or set {CONFIG_ENV}",
        )
    document, ratcheted = _read_layers(paths)
    # With one file a validation error can name it. With several it cannot: the
    # offending value may have been written in one and overridden in another.
    source = paths[0] if len(paths) == 1 else None
    config = _validate(document, source=source, profile=profile, env=env, vault_addr=vault_addr)
    return document, replace(config, warnings=(*ratcheted, *config.warnings))


def _validate(
    document: dict[str, Any],
    *,
    source: Path | None,
    profile: str | None,
    env: Mapping[str, str],
    vault_addr: str | None = None,
) -> Config:
    try:
        reject_unknown_keys(document, allowed=TOP_LEVEL_KEYS, at=ROOT)
        config = build_config(document, profile=profile, env=env, vault_addr=vault_addr)
    except ConfigError as error:
        # The builders work on raw data and have never seen a filename. Filling
        # it in here means every message says which file, without threading a
        # path through every function that reads a key.
        if source is not None:
            error.source = source
        raise
    return config


def build_config(
    document: dict[str, Any],
    *,
    profile: str | None = None,
    env: Mapping[str, str] = NO_ENV,
    vault_addr: str | None = None,
) -> Config:
    """Validate raw data into a :class:`Config`, with no filesystem involved.

    Sections are built estate-first so that the first error a half-finished file
    produces is about the estate it declares rather than about the application
    bound to it. Then, in order, because each step needs the one before it: the
    profile is selected, the vault layers are merged, the target sets are
    expanded, every name is resolved -- a set's ``vault: "{vault}"`` names nothing
    until it has been rendered -- and the application bindings are built over the
    estate that results.

    ``profile`` is the name the command line or the environment asked for, as a
    plain string: this layer does not know what a flag is. It arrives here rather
    than at the boundary because **layer 3 is applied while the file is being
    built** -- a profile's ``vaults:`` block patches a store declaration, and
    :mod:`sopuli.config.vault_layers` merges all three file layers in one pass
    (§5). ``None`` means neither said anything, which leaves
    ``defaults.profile`` to answer, and a name nothing declares is refused here
    the same way every other dangling name in the file is.

    ``env`` arrives for the same reason and one layer higher: §6's
    ``SOPULI_VAULT__VAULT_DEV__ADDR`` addresses a *store*, so it belongs to the
    same merge rather than to the invocation. Empty by default -- nothing
    in this package reads ambient state, and a caller that wants the process's
    own environment passes it (:func:`sopuli.invocation.load_config_layers`).
    """
    config = Config(
        version=document["version"],
        vaults=build_vaults(document),
        targets=build_targets(document),
        target_sets=build_target_sets(document),
        groups=build_groups(document),
        policies=build_policies(document),
        profiles=build_profiles(document),
        defaults=build_defaults(document),
        runtime=build_runtime(document),
        applications=build_applications(document),
        personal_accounts=build_personal_accounts(document),
        reset_records=build_reset_records(document),
        delivery=build_delivery(document),
        reports=build_reports(document),
    )
    # Before anything else looks at either section: a name in both makes the
    # whitelist ambiguous about which guarantee applies, and every later step --
    # expansion, references, bindings -- would be reasoning about an account
    # that means two things (H1).
    reject_cross_declaration(config.applications, config.personal_accounts)
    # An application account's expected profile is its policy's (UC-5 §4), and
    # an application logs in as its account (#1447).
    reject_rules_an_application_account_cannot_meet(config.applications, config.reports)
    # Exactly one profile is active (§5 rule 1), and it has to be settled before
    # the vault layers are merged: layer 3 *is* the active profile's `vaults:`
    # block, and a merge that ran first would have nothing to put there.
    config = replace(
        config,
        active_profile=select_profile(
            config.profiles, requested=profile, declared_default=config.defaults.profile
        ),
    )
    # The file's own precedence layers, merged before anything reads a store
    # (C13). Before `check_references`, because that is where §10's
    # unverified-transport warning asks a store whether it verifies its
    # certificate -- and the answer has to be the effective one, or a
    # `defaults:` block could turn verification off without warning.
    vaults, layered = apply_vault_layers(config, env=env, vault_addr=vault_addr)
    config = replace(config, vaults=vaults)
    config = replace(config, expanded_targets=expand_targets(config))
    # Before references: `auth: external` on a PostgreSQL target is refused for
    # being Oracle's, not for the TNS alias the wallet rule there would ask for.
    check_products(config)
    # References are resolved before bindings are built, not after: an
    # application naming a target that does not exist should say so, rather than
    # silently selecting nothing and producing no bindings at all.
    warnings = check_references(config)
    check_personal_mysql_accounts(config)
    check_personal_oracle_attributes(config)
    check_profile_predicates(config)
    report_warnings = check_report_mysql_accounts(config)
    config = replace(config, bindings=build_bindings(config))
    check_admin_refs(config)
    # §10 on the store each password actually goes to, which only the bindings
    # know: `check_references` sees a target's own `vault:` key alone (#1435).
    check_production_stores(config)
    return replace(
        config,
        warnings=(*layered, *warnings, *report_warnings, *_delivery_warnings(config)),
    )


def _delivery_warnings(config: Config) -> tuple[ConfigWarning, ...]:
    """Say that a configured delivery method cannot deliver yet.

    A load-time warning rather than a check inside one verb, so every command
    reports it the same way -- `config validate` in text, and `diagnostics[]` for
    the schedulers that never see the text. A file that parses clean must not read
    as a file that would hand somebody a password, and a file naming a method
    this build does not implement would not.

    Two codes, `SOPULI-W035` for the method and `SOPULI-W036` for the notify
    channel, because an estate can have one working and the other not.
    """
    found = []
    notice = unserviceable(config.delivery)
    if notice is not None:
        found.append(
            ConfigWarning(
                message=notice,
                at=str(ROOT.key("delivery").key("method")),
                hint=(
                    "the block is valid and this build cannot act on it; nothing is wrong "
                    "with the file"
                ),
                code=DELIVERY_UNSERVICEABLE,
            )
        )
    # The notify channel's own. A second warning rather than a widened
    # first: an estate can have a working delivery and an inert notification, and
    # one sentence covering both would have to say "something here does not work"
    # -- which is the message that sends somebody to read the whole block.
    channel = unserviceable_notify(config.delivery.notify if config.delivery else None)
    if channel is not None:
        found.append(
            ConfigWarning(
                message=channel,
                at=str(ROOT.key("delivery").key("notify").key("method")),
                hint=(
                    "the block is valid and this build cannot send through it. `account "
                    "reset-password` refuses rather than resetting without notifying -- "
                    "before the password changes -- so install the client or take "
                    "`delivery.notify` out of the file. `config validate` warns instead of "
                    "failing because it is the question *is this file usable here*, and the "
                    "answer is yes everywhere but this block"
                ),
                code=NOTIFY_UNSERVICEABLE,
            )
        )
    return tuple(found)


def _read(path: Path) -> str:
    """Check the file and read it, through one open descriptor.

    The checks test the descriptor, its ``fstat`` on POSIX and its security
    descriptor on Windows, so a file renamed over the path, or a junction
    re-pointed, after the open is not the one checked.
    """
    try:
        with _open(path) as handle:
            status = os.fstat(handle.fileno())
            _require_regular(path, status)
            check_permissions(path, owner=True, status=status, descriptor=handle.fileno())
            data = handle.read()
        return data.decode(ENCODING)
    except UnicodeDecodeError as error:
        raise ConfigError(
            f"config file is not valid UTF-8 (byte {error.start})",
            source=path,
            hint="save the file as UTF-8",
        ) from error
    except OSError as error:
        # A file this user cannot open may be one the checks would refuse, and
        # their refusal says what to fix. Nothing has been read, so checking by
        # path here costs nothing.
        with contextlib.suppress(OSError):
            check_permissions(path, owner=True)
        raise ConfigError(
            f"cannot read the config file: {error.strerror or error}",
            source=path,
        ) from error


def _open(path: Path) -> BinaryIO:
    """``path`` open for reading, without waiting on it.

    The callers have checked by path that it is a regular file, but another
    program can put a pipe or a device there before the open. Opened without
    ``O_NONBLOCK``, a pipe would wait for a writer and the run would hang with
    no message. ``O_NOCTTY`` keeps a terminal from becoming this process's.
    The descriptor is made blocking again before it is read.
    """
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_NOCTTY", 0)
        | getattr(os, "O_BINARY", 0)
    )
    descriptor = os.open(path, flags)
    try:
        if sys.platform != "win32":
            # Windows has no O_NONBLOCK to undo, and refuses the call.
            os.set_blocking(descriptor, True)
        return os.fdopen(descriptor, "rb")
    except BaseException:
        os.close(descriptor)
        raise


def _require_regular(path: Path, status: os.stat_result) -> None:
    """Refuse anything but a regular file, before a byte of it is read.

    A pipe would be read until its writer closes it, and a device, such as
    ``/dev/zero``, until memory runs out.
    """
    if not stat.S_ISREG(status.st_mode):
        raise ConfigError(NOT_REGULAR, source=path, hint=NAME_THE_FILE)


def _require_mapping(document: Any, path: Path) -> dict[str, Any]:
    if document is None:
        # An empty file, or one that is nothing but comments. Distinguished from
        # the wrong-type case because the fix is different: write some config.
        raise ConfigError(
            "config file is empty",
            source=path,
            hint=f"a config file needs at least `version: {SUPPORTED_VERSIONS[-1]}`",
        )
    if not isinstance(document, dict):
        raise ConfigError(
            f"config file must contain a mapping of keys, not {describe(document)}",
            source=path,
        )
    return document


def _require_supported_version(document: dict[str, Any], path: Path) -> None:
    if "version" not in document:
        raise ConfigError(
            "config file does not declare a version",
            source=path,
            at=_VERSION,
            hint=f"add `version: {SUPPORTED_VERSIONS[-1]}` at the top of the file",
        )

    version = document["version"]
    supported = ", ".join(str(candidate) for candidate in SUPPORTED_VERSIONS)

    # The type check comes first, and the bool half of it is not pedantry:
    # `bool` is a subclass of `int` and `True == 1`, so `version: true` would
    # satisfy `version in SUPPORTED_VERSIONS` and load as version 1.
    if isinstance(version, bool) or not isinstance(version, int):
        raise ConfigError(
            f"version must be a number, not {describe(version)}",
            source=path,
            at=_VERSION,
            hint=f"supported: {supported}",
        )
    if version in SUPPORTED_VERSIONS:
        return
    raise ConfigError(
        f"unsupported config version {version}",
        source=path,
        at=_VERSION,
        hint=f"this build understands: {supported}",
    )
