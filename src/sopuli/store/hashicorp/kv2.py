"""KV v2 -- P2's reference implementation of the store interface.

The methods of :mod:`sopuli.store.protocol` that read and write a path, and the
KV v2 request each one makes:

======================== =====================================================
``read(path, version)``  ``GET  /v1/<mount>/data/<path>[?version=N]``
``write(path, …)``       ``POST /v1/<mount>/data/<path>`` with ``options.cas``
``metadata(path)``       ``GET  /v1/<mount>/metadata/<path>``
``require_cas(path)``    ``POST /v1/<mount>/metadata/<path>`` with
                         ``cas_required: true``
``list(prefix)``         ``GET  /v1/<mount>/metadata/<prefix>?list=true``,
                         walked
``patch(path, …)``       ``PATCH /v1/<mount>/data/<path>``, merge-patch JSON
``supports()``           ``{cas, list, merge_patch, versioning}``, without
                         ``merge_patch`` when the entry says ``merge_patch: false``
======================== =====================================================

``health()`` asks ``sys/health``, which is not per mount.

These are the things the advisory lock depends on, and which are the reason this module
is worth reading rather than skimming. Each was checked against a real Vault.

**A 404 means "nothing to read" and nothing else.** A path that was never
written and a path whose latest version was *deleted* both answer 404 -- the
second with a body carrying the version it used to have. Both are ``None``
here, deliberately, because the difference is not knowable from a read in a way
a caller could act on: what distinguishes them is that a ``cas: 0`` write
succeeds against the first and can never succeed against the second. That is
why a lock is released by writing a ``released`` record instead of deleting
one -- a delete would leave a path no first acquisition could ever take again.

**The version comes back from the write.** Not from a read afterwards: that
would reopen the window the fence exists to close, since anything could write
between the two.

**A lost compare-and-set is a** :class:`~sopuli.store.protocol.CasConflictError`
**and nothing else** (:mod:`._errors`).

**Listing goes to the metadata endpoint, and that is not the same set of paths
the data endpoint holds**. Metadata outlives data in KV v2, so a
soft-deleted path is still listed and still reads as ``None``. The protocol says
so out loud rather than hiding it: for the case listing exists for -- a leftover
lock record -- "what is out there" is the question, and a caller that wants
contents reads and finds out.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sopuli.clock import from_rfc3339, utc_now
from sopuli.store.hashicorp._errors import from_vault, not_from_vault, raise_for
from sopuli.store.hashicorp._health import health as probe_health
from sopuli.store.hashicorp._listing import keys_of, walk
from sopuli.store.hashicorp._transport import LIST_QUERY, Response, Transport
from sopuli.store.protocol import (
    CAS,
    LIST,
    MERGE_PATCH,
    VERSIONING,
    MetadataNotPermittedError,
    PatchNotPermittedError,
    PathMetadata,
    Stored,
    StoreError,
    StoreHealth,
    VersionHistory,
    VersionInfo,
)

#: Vault's "no per-path limit" for ``max_versions``: the mount's own setting
#: applies. Reported as ``None`` rather than 0, because ``PathMetadata`` means
#: "how many versions this path keeps" and zero would read as "none at all".
UNLIMITED = 0


@dataclass(frozen=True)
class Kv2Store:
    """One KV v2 mount, reached through one :class:`Transport`."""

    transport: Transport
    mount: str
    #: The store entry's ``merge_patch:``. ``False`` drops :data:`MERGE_PATCH`
    #: from :meth:`supports`, so a write takes read-modify-write under CAS.
    merge_patch: bool = True

    def supports(self) -> frozenset[str]:
        """Compare-and-set, listing, versions, and server-side merge patch.

        ``merge_patch`` is a capability of the *mount* and not of the token: the
        endpoint exists on every KV v2 mount, while whether this token may call
        it is a policy question no capability set can answer. That is why
        :meth:`patch` raises :class:`PatchNotPermittedError` rather than this
        method reporting less -- a store that dropped the capability because one
        token was unprivileged would be reporting the wrong subject.

        The one case where it is reported less is ``merge_patch: false`` on the
        store entry. That is about the path to the mount: a proxy or WAF in front
        of Vault can answer PATCH itself with a 401 that never reached Vault
        (#904). :meth:`patch` says when a 401 is not in Vault's format, but a
        body's shape is a guess, so it does not fall back on it. The operator
        says it in the config instead.

        The rest of P2's table -- staging labels, soft delete -- still has no
        caller: ``staging_labels`` is emulated in the payload on this backend
        (Q7), so nothing negotiates it, and undelete has no command that asks.
        """
        base = frozenset({CAS, LIST, VERSIONING})
        return base | {MERGE_PATCH} if self.merge_patch else base

    def health(self) -> StoreHealth:
        """Whether the Vault behind this mount is well, and what its clock says.

        Delegates whole, because the question is about the **server**: a
        ``sys/health`` answer says nothing about which mount asked, and an estate
        pointing two ``vaults:`` entries at one Vault gets the same seal state
        from both because it is the same seal.
        """
        return probe_health(self.transport)

    def read(self, path: str, *, version: int | None = None) -> Stored | None:
        params = None if version is None else {"version": str(version)}
        response = self.transport.request("GET", f"{self.mount}/data/{path}", params=params)
        if response.status == 404:
            # Also the answer for a version that was pruned, destroyed or never
            # written -- which the protocol reads as "there is nothing to read"
            # rather than as an error, for the same reason an empty path does.
            return None
        _check(response, path=path)

        payload = _data(response)
        metadata = payload.get("metadata")
        if not isinstance(metadata, dict) or not isinstance(metadata.get("version"), int):
            # The version is the fencing token, so a response without one is not
            # something to paper over with a default -- a store that answered 200
            # to a read and could not say which version it read is a store this
            # tool cannot fence against.
            raise StoreError(
                f"the store answered a read of {path!r} without a version",
                hint="this is a KV v2 path, is it not? A v1 mount has no versions",
            )
        return Stored(data=payload.get("data"), version=metadata["version"])

    def write(self, path: str, data: Any, *, cas: int | None) -> int:
        body: dict[str, Any] = {"data": data}
        if cas is not None:
            body["options"] = {"cas": cas}
        response = self.transport.request("POST", f"{self.mount}/data/{path}", json=body)
        _check(response, path=path)

        version = _data(response).get("version")
        if not isinstance(version, int):
            raise StoreError(
                f"the store accepted a write to {path!r} without returning a version",
                hint="that version is this run's fence; there is nothing to hold without it",
            )
        return version

    def patch(self, path: str, changes: Any, *, cas: int | None) -> int:
        """``PATCH /v1/<mount>/data/<path>``, as ``application/merge-patch+json``.

        The content type is what selects the operation -- the URL is the same one
        :meth:`write` posts to -- so without the header this is a request Vault
        declines to interpret rather than a merge patch it applies wrongly.

        Two answers are handled here rather than by :func:`._errors.raise_for`,
        and both because the *verb* carries information the status does not:

        **403** may mean the policy grants ``update`` and not ``patch``, which is
        an ordinary policy and not a failure. :class:`PatchNotPermittedError`
        says so and the caller falls back. Vault answers 403 both for a token it
        will not accept and for one that may not do this, which is why the second
        reading is available at all. If the token was bad, the fallback's own
        read fails with the refusal it deserves. **401 is not included.** Vault
        2.0.4 answers 403 even for an invalid token, so a 401 did not come from
        its policy check. A proxy or WAF that blocks PATCH answers 401 itself
        (#904). When it is not in Vault's format, this says so, and its hint
        names ``merge_patch: false``, which only here is the remedy.

        **404** means there is nothing at the path to patch. Vault will not
        create a document by merge patch, which is right -- a patch describes a
        change to something -- so the first write to a path is a
        :meth:`write` and never this. The caller knows which it is doing from its
        ``cas``, so this raises rather than silently promoting itself to a write:
        a patch that turned into a create would be a patch that ignored the
        siblings it was written to protect, on the one path where there are none
        yet only because nobody has looked.
        """
        if not self.merge_patch:
            # The protocol's rule for a store without the capability, as
            # MemoryStore enforces it. Sending the PATCH would reach the proxy
            # that `merge_patch: false` exists to avoid.
            raise StoreError(
                f"this store cannot apply a merge patch, and a write to {path!r} asked it to",
                hint="its entry says `merge_patch: false`; ask `supports()` before patching",
            )
        body: dict[str, Any] = {"data": changes}
        if cas is not None:
            body["options"] = {"cas": cas}
        response = self.transport.request(
            "PATCH",
            f"{self.mount}/data/{path}",
            json=body,
            headers={"Content-Type": "application/merge-patch+json"},
        )
        if response.status == 403:
            raise PatchNotPermittedError(
                f"the store refused a merge patch at {path!r}",
                hint=(
                    "a Vault policy grants `patch` separately from `update` -- add it, or "
                    "let the run read the document and write it back under a `cas`"
                ),
            )
        if response.status == 401 and not from_vault(response.body):
            raise not_from_vault(
                401,
                path=path,
                hint=(
                    "a proxy or WAF in front of Vault may block the PATCH method; if so, "
                    "write `merge_patch: false` on the store"
                ),
            )
        if response.status == 404:
            raise StoreError(
                f"there is nothing at {path!r} to merge a patch into",
                hint="the first write to a path creates it; a merge patch changes one that exists",
            )
        _check(response, path=path)

        version = _data(response).get("version")
        if not isinstance(version, int):
            raise StoreError(
                f"the store accepted a merge patch at {path!r} without returning a version",
                hint="that version is this run's fence; there is nothing to hold without it",
            )
        return version

    def _metadata(self, path: str) -> dict[str, Any] | None:
        """``GET /v1/<mount>/metadata/<path>``, or ``None`` where there is none.

        A 404 is ordinary for a lock path before the first lock is taken, so not
        a failure -- pre-flight reads it to ask whether `cas_required` is set,
        and "the path has no metadata" is a perfectly good answer.
        """
        response = self.transport.request("GET", f"{self.mount}/metadata/{path}")
        if response.status == 404:
            return None
        _check(response, path=path)
        return _data(response)

    def metadata(self, path: str) -> PathMetadata | None:
        payload = self._metadata(path)
        if payload is None:
            return None
        maximum = payload.get("max_versions")
        return PathMetadata(
            cas_required=bool(payload.get("cas_required")),
            max_versions=None if maximum in (None, UNLIMITED) else int(maximum),
        )

    def versions(self, path: str) -> VersionHistory | None:
        """``GET /v1/<mount>/metadata/<path>``: the endpoint :meth:`metadata` reads.

        ``current_version`` and each entry of ``versions``, which holds only the
        versions not yet pruned by ``max_versions``. ``oldest_kept`` is the
        lowest of those, not the endpoint's ``oldest_version``: measured on
        Vault 2.0.4, ``oldest_version`` reads 0 until a version is pruned,
        though version 1 is still there. A destroyed version has
        ``destroyed: true``. A path with no metadata (404) is ``None``.

        **A version is deleted once its ``deletion_time`` has passed**, by this
        host's clock, as Vault itself reads it. ``delete_version_after``, which
        ``vault_path`` delivery sets, gives every live version a deletion time
        in the future. An answer this build cannot read, such as a version key
        that is not a number or a deletion time that is not RFC 3339, raises
        :class:`~sopuli.store.protocol.StoreError` rather than being guessed at.
        An unreadable ``created_time`` is only ``None``: it decides nothing.
        """
        payload = self._metadata(path)
        if payload is None:
            return None
        now = utc_now()
        listed = payload.get("versions") or {}
        if not isinstance(listed, dict):
            raise _unreadable(path, "versions is not an object")
        found = []
        for number, entry in listed.items():
            entry = entry if isinstance(entry, dict) else {}
            if not str(number).isdigit():
                raise _unreadable(path, f"version {number!r} is not a number")
            ends = entry.get("deletion_time")
            deletion = _timestamp(ends)
            if ends and deletion is None:
                raise _unreadable(path, f"version {number}'s deletion_time {ends!r} is not a time")
            found.append(
                VersionInfo(
                    version=int(number),
                    created_at=_timestamp(entry.get("created_time")),
                    deleted=deletion is not None and deletion <= now,
                    destroyed=bool(entry.get("destroyed")),
                )
            )
        found.sort(key=lambda info: info.version)
        current = payload.get("current_version") or 0
        if not isinstance(current, int):
            raise _unreadable(path, f"current_version {current!r} is not a number")
        return VersionHistory(
            current=current,
            oldest_kept=found[0].version if found else None,
            versions=tuple(found),
        )

    def require_cas(self, path: str) -> None:
        """``POST /v1/<mount>/metadata/<path>`` with ``cas_required: true``.

        The same endpoint :meth:`metadata` reads, written rather than read. Only
        ``cas_required`` is sent: a metadata write replaces the fields it names
        and leaves the rest, so naming ``max_versions`` here would push this
        store's opinion onto a housekeeping setting the lock deliberately does
        not enforce (:meth:`~sopuli.lock.manager.LockManager.preflight`).

        **403 is a policy, not a fault.** ``update`` on ``<mount>/metadata/<path>``
        is a separate capability from the ``create``/``update`` on
        ``<mount>/data/<path>`` that writing a record needs, so a policy written
        for secrets alone produces this on a token that then locks perfectly
        well. :class:`MetadataNotPermittedError` says so, and the lock degrades.
        **401 is not included**, as in :meth:`patch`: Vault answers 403 even for
        an invalid token, so a 401 came from something in front of it, and
        :func:`._errors.raise_for` reports it.
        """
        response = self.transport.request(
            "POST", f"{self.mount}/metadata/{path}", json={"cas_required": True}
        )
        if response.status == 403:
            raise MetadataNotPermittedError(
                f"the store refused to set `cas_required` on {path!r}",
                hint=(
                    "a Vault policy grants `update` on <mount>/metadata/<path> separately "
                    f"from the data path -- add it, or run `vault kv metadata put "
                    f"-cas-required=true {self.mount}/{path}` once"
                ),
            )
        _check(response, path=path)

    def list(self, prefix: str) -> tuple[str, ...]:
        """Every path under ``prefix``, walked out of KV's one-level listing.

        The recursion and the sorting are :mod:`._listing`'s; what is here is the
        endpoint and the shape of one level.
        """
        return walk(self._level, prefix)

    def _level(self, prefix: str) -> tuple[str, ...] | None:
        response = self.transport.request(
            "GET", f"{self.mount}/metadata/{prefix}", params=LIST_QUERY
        )
        if response.status == 404:
            # A prefix with nothing under it, which is the ordinary state of the
            # lock prefix in a store nobody has locked anything in. Not a
            # failure, for the same reason `metadata`'s 404 is not one.
            return None
        _check(response, path=prefix)
        return keys_of(response, prefix=prefix)


def _timestamp(value: Any) -> datetime | None:
    """An RFC 3339 time from Vault, or ``None`` for an empty or unreadable one.

    KV v2 sends ``""`` as the ``deletion_time`` of a version never deleted, and
    nanoseconds, which :meth:`datetime.fromisoformat` truncates to microseconds.
    """
    if not isinstance(value, str) or not value:
        return None
    try:
        return from_rfc3339(value)
    except ValueError:
        return None


def _unreadable(path: str, what: str) -> StoreError:
    """A metadata answer this build cannot read, said as such."""
    return StoreError(
        f"the store's version list for {path!r} cannot be read: {what}",
        hint="check what answers on the vault address; a proxy in front of Vault may "
        "rewrite the answer",
    )


def _check(response: Response, *, path: str) -> None:
    if not response.ok:
        raise_for(response.status, response.body, path=path)


def _data(response: Response) -> dict[str, Any]:
    """Vault wraps every answer in an envelope; this is the useful half."""
    if isinstance(response.body, dict):
        payload = response.body.get("data")
        if isinstance(payload, dict):
            return payload
    return {}
