"""The `delivery:` block: how a personal account's new password reaches a person.

UC-2 §6 specifies it; this reads and validates it. The two live apart for
`01-configuration.md`'s standing reason — the use case decides, the reference
documents what is *built*, and this is the layer that makes the second true.

**One key selects, and the rest describe.** `method` names one of six values, and
the sub-block with the same name carries that method's own settings. Both halves
are checked here. This module refuses a method UC-2 §6.2 does not define and a
method whose sub-block is missing, which is the part that is common to all six.
Where the selected method is `manual`, `vault_wrapped`, `vault_path`,
`one_time_link` or `onepassword_share`, it also reads that method's keys.

**Why the sub-block must exist at all**, rather than defaulting: every method
needs something. A wrapping token needs a TTL, a link needs a server address and
a TTL, `manual` needs `force_expire: true` (decision #439). A block that could be
omitted would make "delivery is configured" mean "a word was typed", and the
failure would arrive when a password had already been drawn.

**Nothing here opens a socket or knows how to deliver anything.** ADR-006 keeps
vendor clients behind extras and the base install free of them, so a config layer
that imported a delivery backend to validate its settings would undo that for
every run of `config validate`.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from sopuli.config.auth import read_material
from sopuli.config.errors import ROOT, ConfigError, KeyPath
from sopuli.config.fields import (
    choice,
    mapping,
    optional_bool,
    optional_string,
    reject_unknown_keys,
    required_prefix,
    required_string,
    string,
)
from sopuli.config.model import (
    Delivery,
    LinkDelivery,
    ManualDelivery,
    OnePasswordDelivery,
    PathDelivery,
    WrappedDelivery,
)
from sopuli.config.notify import build_notify
from sopuli.config.plain_http import plain_http_scheme

#: The methods UC-2 §6.2 defines, in the order that section lists them. **The
#: whole set, not the subset that is built**: `smtp_encrypted` is here although
#: nothing serves it, because an enum that listed only what is built would be a
#: contract shaped by project bookkeeping.
#:
#: Five are *unseen* — the tool puts the value somewhere only the person can get
#: it. `manual` is the one *seen* method, and the only one that shows a working
#: password to somebody who is not its owner (`CLAUDE.md` invariant 2's fourth
#: exception, decision #439).
DELIVERY_METHODS = (
    "vault_wrapped",
    "vault_path",
    "one_time_link",
    "onepassword_share",
    "manual",
    "smtp_encrypted",
)

#: The default, and §6.2 says why it is this one rather than the strongest-sounding
#: one: it works against a stock Vault. Every other unseen method needs
#: infrastructure the tool does not create, and a default an estate could not use
#: would fall back to `manual` — the path that shows a DBA a live password.
DEFAULT_METHOD = "vault_wrapped"

#: The seen path. Named because two rules key on it and neither should re-spell it.
MANUAL = "manual"

#: The default *unseen* method.
WRAPPED = "vault_wrapped"

#: A KV path only the person's own identity can read (decision #447).
PATH = "vault_path"

#: A link a Yopass server opens once (decision #445).
LINK = "one_time_link"

#: A 1Password share link that opens once (#446).
ONEPASSWORD = "onepassword_share"

#: The methods this build can actually serve. Here rather than in
#: :mod:`sopuli.reset` because :func:`unserviceable` needs it too, and one list
#: is what keeps `config validate`'s warning and the verb's refusal from
#: disagreeing about which methods work.
IMPLEMENTED = (MANUAL, WRAPPED, PATH, LINK, ONEPASSWORD)

#: The keys `manual:` takes. One, and it is required -- see
#: :class:`~sopuli.config.model.ManualDelivery` for why it is not a default.
MANUAL_KEYS = ("force_expire",)

#: The keys `vault_wrapped:` takes. `ttl` is required; `vault` is
#: optional, and naming no store is how an estate takes §3's chain -- the
#: target's `vault:`, then `defaults.vault`. The same chain a secret ref walks,
#: for the same reason: an operator who has learned one store resolution should
#: not have to learn a second.
WRAPPED_KEYS = ("ttl", "vault")

#: The keys `vault_path:` takes. `ttl` and `prefix` are required; `vault` is
#: optional, with `vault_wrapped`'s chain.
PATH_KEYS = ("ttl", "prefix", "vault")

#: The keys `one_time_link:` takes. `base_url` and `ttl` are required;
#: `split_key` is optional and ``false`` by default, and `public_host` is
#: optional. There is no key for one-time: the tool always asks for it
#: (decision #445).
LINK_KEYS = ("base_url", "ttl", "split_key", "public_host")

#: `public_host`: a host name alone, labels of letters, digits and ``-``
#: joined by ``.``. No scheme, port, path, user or IP literal.
_HOST_NAME = re.compile(
    r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*"
)

#: The keys `onepassword_share:` takes, all required. There is no key for
#: view-once: the tool always asks for it (#446).
ONEPASSWORD_KEYS = ("onepassword_vault", "ttl", "token")

#: The expiries 1Password offers for a share, as this file writes them, and the
#: name 1Password gives each. Shortest first: an account's sharing policy sets a
#: maximum, and :mod:`sopuli.delivery.onepassword` compares by this order.
ONEPASSWORD_TTLS = {
    "1h": "OneHour",
    "24h": "OneDay",
    "168h": "SevenDays",
    "336h": "FourteenDays",
    "720h": "ThirtyDays",
}

#: Characters `vault_path.prefix` refuses beyond what any store path does. The
#: person's Vault policy repeats the prefix, and in a policy path `*` and `+`
#: are wildcards and `{{ }}` opens a template, so a prefix holding one would
#: grant read on more than the tool writes, or fail to parse.
POLICY_CHARACTERS = "*+{}"

#: A Vault duration: digits and one unit. Shape only -- see
#: :class:`~sopuli.config.model.WrappedDelivery` for why the grammar stays
#: Vault's. The same shape for a wrap TTL and for `vault_path`'s
#: ``delete_version_after``. Only ``s``, ``m`` and ``h``: a day is ``24h`` and a
#: week ``168h``, so one pattern covers both without the tool claiming a unit
#: nobody has measured Vault accepting in both places.
TTL_PATTERN = re.compile(r"^[1-9][0-9]*[smh]$")

#: The key `vault_wrapped:` refuses rather than accepts. Its own constant because
#: the refusal has to name it, and a literal in a message is a literal somebody
#: renames once.
NUM_USES = "num_uses"

#: Keys the block itself takes, beside one sub-block per method. `notify` nests
#: here rather than sitting beside `delivery:` (§6.3): it is a property of a
#: delivery rather than of a run, and an estate delivering two ways would need two
#: of them.
DELIVERY_KEYS = ("method", "notify", *DELIVERY_METHODS)


def build_delivery(document: dict[str, Any]) -> Delivery | None:
    """Normalise `delivery:`, or ``None`` where the section is absent.

    ``None`` rather than a :class:`Delivery` carrying :data:`DEFAULT_METHOD`, and
    the distinction matters for the same reason `reset_records:`' does: an
    estate that configured no delivery has not silently chosen one. A reset with
    nowhere to deliver is a refusal for the verb to make when it exists, and a
    default materialised here would make it impossible to tell that estate from
    one that asked for `vault_wrapped` by name.
    """
    if "delivery" not in document:
        return None

    at = ROOT.key("delivery")
    block = mapping(document["delivery"], at=at)

    # The method is resolved **before** unknown keys are rejected, and the order
    # is the message rather than a detail. A file saying `method: carrier_pigeon`
    # usually has a `carrier_pigeon:` block under it, which is an unknown *key* as
    # well as an unknown method -- and reporting the key would answer a question
    # the operator did not ask while burying the one they did.
    method = (
        choice(
            block["method"], allowed=DELIVERY_METHODS, at=at.key("method"), noun="delivery method"
        )
        if "method" in block
        else DEFAULT_METHOD
    )
    reject_unknown_keys(block, allowed=DELIVERY_KEYS, at=at)
    _require_sub_block(block, method, at=at)
    _check_shape(block, method, at=at)

    return Delivery(
        method=method,
        manual=_build_manual(block[MANUAL], at=at.key(MANUAL)) if method == MANUAL else None,
        vault_wrapped=(
            _build_wrapped(block[WRAPPED], at=at.key(WRAPPED)) if method == WRAPPED else None
        ),
        vault_path=_build_path(block[PATH], at=at.key(PATH)) if method == PATH else None,
        one_time_link=_build_link(block[LINK], at=at.key(LINK)) if method == LINK else None,
        onepassword_share=(
            _build_onepassword(block[ONEPASSWORD], at=at.key(ONEPASSWORD))
            if method == ONEPASSWORD
            else None
        ),
        # Read whichever method is selected, which is the opposite of the rule one
        # line up. A method's sub-block is left unjudged when it is not the
        # chosen one, because nothing consults it; a notification is a property of
        # the delivery as a whole, so an estate that wrote one meant it.
        notify=build_notify(block["notify"], at=at.key("notify")) if "notify" in block else None,
    )


def _build_manual(raw: Any, *, at: KeyPath) -> ManualDelivery:
    """`manual:`'s own settings.

    **Only where `manual` is the selected method.** The builder leaves an
    unselected method's sub-block unjudged on purpose, and reading this one
    whichever method was chosen would undo that: a `manual:` block kept beside
    `method: vault_wrapped`, so somebody can switch between them, would start
    failing for a key the run never consults.

    `force_expire` is **required and must be true**, which is the fifth of the
    five guards (decision #439) and the only one that lives in the config layer.
    The other four are properties of a run -- one reveal site, no JSON, a
    terminal, a prompt -- and this one is a property of the file, so it is
    refused here where the key is rather than at the moment a password has
    already been drawn.

    **`false` is refused rather than honoured.** The key exists so an estate says
    the exposure is bounded, out loud; a `false` would be an estate asking for an
    unbounded one, which UC-2 §1 does not offer. Refusing names the value it found,
    because an operator who wrote `false` meant something and deserves to be told
    what the tool does with it instead of having it flipped.
    """
    block = mapping(raw, at=at)
    reject_unknown_keys(block, allowed=MANUAL_KEYS, at=at)

    if "force_expire" not in block:
        raise ConfigError(
            "`manual` delivery needs `force_expire: true`",
            at=at.key("force_expire"),
            hint=(
                "`manual` prints a working password to your terminal, and expiry at first "
                "logon is what ends that exposure -- so it is written down rather than "
                "assumed (UC-2 6.5). Use an unseen method if you do not want the account "
                "expired"
            ),
        )
    force_expire = optional_bool(block, "force_expire", at=at)
    if force_expire is not True:
        raise ConfigError(
            "`manual` delivery requires `force_expire: true`, not false",
            at=at.key("force_expire"),
            hint=(
                "there is no unexpiring seen path: until the owner's first logon the "
                "password on your screen is a working credential, and expiry is the only "
                "thing that ends that. An unseen method delivers without expiring"
            ),
        )
    return ManualDelivery(force_expire=True)


def _build_wrapped(raw: Any, *, at: KeyPath) -> WrappedDelivery:
    """`vault_wrapped:`'s own settings.

    **Only where `vault_wrapped` is the selected method**, for `manual`'s reason:
    an unselected block is kept so somebody can switch between two configurations,
    and reading it either way would make a file start failing for a key the run
    never consults.

    `vault` is **optional**, and omitting it takes §3's chain: the target's
    `vault:`, then `defaults.vault`. Delivery deliberately does not inherit
    `reset_records.vault` -- UC-2 §3.5 keeps the journal and the delivery target
    apart as two objects with two lifetimes, and having one default to the other
    would make a reader who found them equal unable to tell whether an estate
    chose that.

    `ttl` is **required**, and the argument is the one `force_expire` makes one
    method over: a wrapping token's whole safety story is that it stops working,
    so for how long is not a number to inherit from a tool's default. A default
    here would be an unreviewed value standing between a password and whoever
    finds the token afterwards.

    **`num_uses` is refused rather than ignored.** A response-wrapping token is
    single-use by construction, so the key can only describe a guarantee Vault is
    already making -- and a file that sets it reads as an estate having chosen
    something. The refusal names the property instead, because an operator who
    wrote it was reaching for exactly the thing they already have.
    """
    block = mapping(raw, at=at)
    if NUM_USES in block:
        raise ConfigError(
            f"`vault_wrapped` takes no `{NUM_USES}`",
            at=at.key(NUM_USES),
            hint=(
                "a Vault response-wrapping token is single use by construction -- the "
                "unwrap is the last read, and that is what makes interception detectable "
                "(UC-2 6.6). There is no counter to set, so the key is refused rather "
                "than accepted and ignored"
            ),
        )
    reject_unknown_keys(block, allowed=WRAPPED_KEYS, at=at)

    ttl = _required_ttl(
        block,
        method=WRAPPED,
        at=at,
        why=(
            "the token stops working, and how soon is the whole of what this method "
            "promises -- so it is written down rather than defaulted. A Vault duration: "
            "`15m`, `900s`, `1h`"
        ),
    )
    vault = string(block["vault"], at=at.key("vault")) if "vault" in block else None
    return WrappedDelivery(ttl=ttl, vault=vault)


def _build_path(raw: Any, *, at: KeyPath) -> PathDelivery:
    """`vault_path:`'s own settings.

    **Only where `vault_path` is the selected method**, for `manual`'s reason.

    `ttl` is **required**: the value at the path is a working password until
    Vault deletes it, and this is when (decision #447). It becomes the path's
    ``delete_version_after``, so it is a Vault duration and gets the wrap TTL's
    shape check.

    `prefix` is **required** and normalised as `reset_records.prefix` is. The
    person's policy names the same prefix, so a default would be a path the
    file does not show. A traversal segment is refused with a located message:
    a ``..`` would put a live password outside the prefix the policy covers.
    """
    block = mapping(raw, at=at)
    reject_unknown_keys(block, allowed=PATH_KEYS, at=at)

    ttl = _required_ttl(
        block,
        method=PATH,
        at=at,
        why=(
            "the password stays at the path until Vault deletes it, and this is when. "
            "A Vault duration: `30m`, `8h`, `168h`"
        ),
    )
    prefix = required_prefix(
        block,
        at=at,
        missing="`vault_path` delivery needs a `prefix`",
        hint=(
            "the path in the KV v2 mount that the person's policy covers, such as "
            "`personal`. The value goes to `<prefix>/<account>/<target>`. The policy "
            "names the prefix too, so it may not hold `*`, `+`, `{` or `}`, which "
            "mean something else in a Vault policy path"
        ),
        traversal_hint=(
            "write the path the person's policy covers -- a relative segment resolves "
            "somewhere else on the way to the store"
        ),
        also=POLICY_CHARACTERS,
    )
    vault = string(block["vault"], at=at.key("vault")) if "vault" in block else None
    return PathDelivery(ttl=ttl, prefix=prefix, vault=vault)


def _build_link(raw: Any, *, at: KeyPath) -> LinkDelivery:
    """`one_time_link:`'s own settings.

    **Only where `one_time_link` is the selected method**, for `manual`'s reason.

    `base_url` is **required**, and refused unless it is ``https://`` or
    ``http://`` to a loopback host, by the rule a vault address follows
    (decision #856). The person's browser loads the page that reads the key
    from there, and a page served over plain HTTP can be changed on the way.
    It must name a host, and may not hold a user name or a password, which would
    travel in every link. One trailing ``/`` is dropped, so the link the tool
    builds has one ``/`` before ``#``.

    `ttl` is **required**, with the wrap TTL's shape. Which values the server
    accepts is its own setting, which :mod:`sopuli.delivery.yopass` checks
    against the server's `/config` at plan time.

    `split_key` is **optional** and ``false`` by default.

    `public_host` is **optional**: a host name alone, which the server's
    `PUBLIC_URL` may name besides `base_url`'s host (#1852).
    """
    block = mapping(raw, at=at)
    reject_unknown_keys(block, allowed=LINK_KEYS, at=at)

    base_url = required_string(
        block,
        "base_url",
        at=at,
        hint="the address of the Yopass server, such as `https://yopass.example.com`",
    ).strip()
    scheme = plain_http_scheme(base_url)
    if scheme is not None:
        raise ConfigError(
            f"`base_url` must use https://, and this one uses {scheme}",
            at=at.key("base_url"),
            hint=(
                "use https://. Plain http:// is allowed only to 127.0.0.1, ::1 or localhost: "
                "the person's browser loads the page that reads the key from this address, "
                "and a page sent in clear can be changed on the way"
            ),
        )
    if "?" in base_url or "#" in base_url:
        raise ConfigError(
            "`base_url` may not hold a `?` or a `#`",
            at=at.key("base_url"),
            hint=(
                "write the server's address only. The link is `<base_url>/#/s/<id>/<key>`, "
                "and a query or fragment in the address would come before the link's own"
            ),
        )
    parts = urlsplit(base_url)
    if not parts.hostname:
        raise ConfigError(
            "`base_url` names no host",
            at=at.key("base_url"),
            hint="write the server's address, such as `https://yopass.example.com`",
        )
    if "@" in parts.netloc:
        # Not echoed: what comes before the `@` may be a password.
        raise ConfigError(
            "`base_url` may not hold a user name or a password",
            at=at.key("base_url"),
            hint=(
                "write the server's address only. Everything before the `#` goes into every "
                "link the person receives, so a password here would reach each of them"
            ),
        )
    ttl = _required_ttl(
        block,
        method=LINK,
        at=at,
        why=(
            "the link stops working, and how soon is what this method promises -- so it is "
            "written down rather than defaulted. A server without custom expiry accepts "
            "`1h`, `24h` or `168h`"
        ),
    )
    split_key = optional_bool(block, "split_key", at=at)
    public_host = optional_string(block, "public_host", at=at)
    if public_host is not None:
        public_host = public_host.strip()
        if not _HOST_NAME.fullmatch(public_host):
            raise ConfigError(
                "`public_host` must be a host name alone",
                at=at.key("public_host"),
                hint=(
                    "write the host of the server's PUBLIC_URL, such as `yopass.example.com`, "
                    "with no scheme, port, path or user"
                ),
            )
    return LinkDelivery(
        base_url=base_url.removesuffix("/"),
        ttl=ttl,
        split_key=split_key is True,
        public_host=public_host,
    )


def _build_onepassword(raw: Any, *, at: KeyPath) -> OnePasswordDelivery:
    """`onepassword_share:`'s own settings.

    **Only where `onepassword_share` is the selected method**, for `manual`'s
    reason.

    `onepassword_vault` is **required**: the title of the 1Password vault the
    item is created in. A default would be a vault the file does not show.

    `ttl` is **required**, with the wrap TTL's shape, and must be one of
    :data:`ONEPASSWORD_TTLS`: 1Password offers no other expiry. Whether the
    account's sharing policy allows it is checked at plan time.

    `token` is **required**, and is named rather than written (C9). It is a
    service account token, and it reads and writes the vault.
    """
    block = mapping(raw, at=at)
    reject_unknown_keys(block, allowed=ONEPASSWORD_KEYS, at=at)

    onepassword_vault = required_string(
        block,
        "onepassword_vault",
        at=at,
        hint=(
            "the title of the 1Password vault the item is created in. The service account "
            "needs read, write and share items on it"
        ),
    )
    # Not stripped: it is compared exactly with 1Password's titles, and a title
    # may end in a space.
    allowed = ", ".join(f"`{ttl}`" for ttl in ONEPASSWORD_TTLS)
    ttl = _required_ttl(
        block,
        method=ONEPASSWORD,
        at=at,
        why=(
            "the link stops working, and how soon is what this method promises -- so it is "
            f"written down rather than defaulted. 1Password offers {allowed}"
        ),
    )
    if ttl not in ONEPASSWORD_TTLS:
        raise ConfigError(
            f"ttl {ttl!r} is not an expiry 1Password offers",
            at=at.key("ttl"),
            hint=f"use one of {allowed}: an hour, a day, or 7, 14 or 30 days",
        )
    if "token" not in block:
        raise ConfigError(
            "`onepassword_share` delivery needs a `token`",
            at=at.key("token"),
            hint=(
                "the service account token, named rather than written: "
                "`{ env: OP_SERVICE_ACCOUNT_TOKEN }` or `{ file: /path }` (C9)"
            ),
        )
    token = read_material(
        block["token"],
        at=at.key("token"),
        noun="a 1Password service account token",
        example="OP_SERVICE_ACCOUNT_TOKEN",
    )
    return OnePasswordDelivery(onepassword_vault=onepassword_vault, ttl=ttl, token=token)


def _required_ttl(block: dict[str, Any], *, method: str, at: KeyPath, why: str) -> str:
    """A method's required `ttl`, in :data:`TTL_PATTERN`'s shape.

    One check for every method that takes one, so they cannot drift. ``why``
    is the hint for a missing `ttl`: what the duration bounds differs by method.
    """
    if "ttl" not in block:
        raise ConfigError(f"`{method}` delivery needs a `ttl`", at=at.key("ttl"), hint=why)
    ttl = required_string(block, "ttl", at=at)
    if not TTL_PATTERN.match(ttl):
        raise ConfigError(
            f"ttl {ttl!r} is not a duration",
            at=at.key("ttl"),
            hint=(
                "digits and one unit -- `s`, `m` or `h`, as in `15m`; a day is `24h`. The "
                "value goes to the store or the server, and an unparseable one would "
                "otherwise fail there, after a password had already been drawn"
            ),
        )
    return ttl


def _require_sub_block(block: dict[str, Any], method: str, *, at: KeyPath) -> None:
    """The selected method must have brought its own settings.

    Refused rather than defaulted, and the message names the method as well as
    the key: an operator who wrote `method: one_time_link` and no `one_time_link:`
    block has typed half a configuration, and the half they typed is the half
    that reads as done.

    **A sub-block for a method that is not selected is left alone.** Writing
    `vault_wrapped:` settings beside `method: manual` is how somebody keeps a
    configuration they are switching between, and refusing it would make the file
    harder to edit without making any run safer -- nothing reads an unselected
    block. That is the opposite of §1's rule for the inline application keys,
    where a leftover `secret_template:` *is* refused, and the difference is real:
    there the stale key silently governs, and here it silently does nothing.
    """
    if method in block:
        return
    raise ConfigError(
        f"delivery method {method!r} is selected and has no `{method}:` block",
        at=at.key(method),
        hint=(
            "every method needs settings of its own -- a wrapping token needs a ttl, "
            "a link needs a server address; write the block, or select a different method"
        ),
    )


def _check_shape(block: dict[str, Any], method: str, *, at: KeyPath) -> None:
    """Every present method block, and `notify:`, checked for shape only.

    **Validated for shape only.** The check that a method brought settings is
    common to all six and belongs here, while which keys a method takes is the
    business of that method's builder. :class:`~sopuli.config.model.Delivery` says
    why nothing carries the content forward.

    **Every block that is written, not only the selected one.** The published
    schema types all six properties as objects, so ``vault_wrapped: 15m`` beside
    ``method: manual`` would be refused by the schema and accepted here -- which
    would invert the relationship §9b documents. That section's whole claim is that the
    schema is "the fast, local, incomplete check" and the tool is the complete
    one, so a file the tool accepts and the schema refuses is the one direction
    that must not happen.

    A sub-block for a method that is *not* selected is still left alone in the
    senses that matter: its presence is not refused, and its keys are not judged.
    What is checked is that it is an object at all, which is a claim about the
    file's grammar rather than about the method's settings -- and an operator who
    typed ``vault_wrapped: 15m`` meant ``ttl:`` and wants to be told.

    The consequence: a typo *inside* the sub-block of an unselected method is
    accepted, and so is one inside the selected method's block where this layer
    does not read that method's keys. Separately, a method whose keys are read
    may still not be built. That is why :func:`unserviceable` warns -- a file
    that validates clean must not be read as a file that would deliver.

    The rule that governs `notify:` is UC-2 §6.1's rather than this module's:
    the channel that notifies may be low-trust and the channel that carries the
    secret may not, so a template referencing a wrapping token or a one-time link
    is refused rather than rendered.
    :func:`sopuli.config.notify.build_notify` reads its keys and makes that check
    with the template grammar.
    """
    for name in DELIVERY_METHODS:
        if name in block:
            mapping(block[name], at=at.key(name))
    if "notify" in block:
        mapping(block["notify"], at=at.key("notify"))


def unserviceable(delivery: Delivery | None) -> str | None:
    """Why the configured method cannot deliver yet, or ``None`` when it could.

    :data:`IMPLEMENTED` lists the methods this build serves. The one that is
    not built is `smtp_encrypted`, which has no issue. A file naming
    `method: smtp_encrypted` parses and cannot hand anybody a password.

    A **warning rather than a refusal**, following E4/E5's shape for a configured
    backend this build cannot serve (ADR-006): the file is valid, the install is
    incomplete, and what that is worth depends on the question asked. `config
    validate` says so and exits 0; the verb that tries to deliver will fail.

    It exists because the alternative is worse than an unhelpful message. A
    `delivery:` block that validates silently reads as delivery being configured,
    and the operator would find out otherwise at the moment a password had already
    been drawn.
    """
    if delivery is None or delivery.method in IMPLEMENTED:
        return None
    return (
        f"`delivery.method: {delivery.method}` is configured and is not implemented in "
        f"this build, so nothing can hand a password over that way yet"
    )
