"""P4: refuse to run on a config file other people can get at.

The config holds no secrets by construction (C5) -- so the reason for this check
is not confidentiality, it is **tampering**. The file says which accounts are
managed and where their passwords are mastered. Anyone who can write it can
repoint ``secret_template`` at a path they control, and the tool will faithfully
rotate a production password and write it there. Invariant 6 makes the vault the
master record; this file decides which vault entry that is.

That is why the POSIX check is on ``0o077`` -- any group or other access -- and
not only on the read bits that ``01-configuration.md`` §10 names. Refusing a
world-*readable* file while accepting a group-*writable* one would be guarding
the smaller problem.

**Two callers, one check.** ``--vault-token-file`` points at a bearer
token on disk, which is exactly the thing this guards against being readable by
somebody else, so it goes through here too -- with ``what`` naming which file the
message is about. It is deliberately *not* extended to every ``file:``
MaterialRef: ``01-configuration.md`` §3a records that asymmetry and why it has to
stay (a Kubernetes projected token arrives mode 0644, and refusing it would break
a method P2 lists).

The two platforms need genuinely different code, which is the whole reason this
is its own module:

* POSIX has a mode. The check is one bitmask.
* Windows does not. ``os.stat().st_mode`` reports ``0o666`` for essentially
  every file regardless of its real ACL, so reading it would produce a check
  that always passes and looks like it works. The DACL has to be walked
  instead, via pywin32 (ADR-004 records that dependency).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from sopuli.config.errors import ConfigError

if TYPE_CHECKING:
    # types-pywin32 is platform-independent, so this resolves when mypy runs on
    # Linux even though the module itself only exists on Windows. That is what
    # gets the Windows-only branch below type-checked on both CI platforms.
    # PySID lives in _win32typing, not in win32security, which only re-exports
    # the functions.
    from _win32typing import PySID

#: Any bit here means someone other than the owner has some access.
GROUP_AND_OTHER = 0o077

POSIX_HINT = "chmod 600 the file, or move it somewhere only you can reach"
WINDOWS_HINT = 'remove the extra grant, e.g. icacls "<file>" /inheritance:r /grant:r "%USERNAME%:R"'


def check_permissions(
    path: Path,
    *,
    what: str = "config file",
    owner: bool = False,
    status: os.stat_result | None = None,
    descriptor: int | None = None,
) -> None:
    """Raise :class:`ConfigError` unless only the owner can reach ``path``.

    "Owner" is joined by the platform's own administrative identities, which can
    read any file regardless of what the ACL says: refusing because
    ``Administrators`` has access would refuse every file on the system. On
    Windows it is also joined by ``OWNER RIGHTS`` and ``CREATOR OWNER``, which
    are not accounts at all -- they resolve to whoever owns the file.

    ``what`` opens every message this raises. It is a parameter rather than a
    fixed string because the second caller guards a token file rather than the
    config, and "config file is accessible to others" pointing at
    ``~/.vault-token`` would send somebody to edit the wrong file.

    ``owner=True`` also refuses a file that neither the user sopuli runs as nor
    the platform's administrator owns: on POSIX the effective user or root, on
    Windows the process token's user, ``Administrators`` or ``SYSTEM``. The
    access check cannot see that case: the owner of a ``0600`` file, or of a
    file whose DACL grants only its owner, can still rewrite it. ``sudo
    sopuli`` in a directory another user controls would read that user's
    ``./sopuli.yaml``. On Windows a standard user can create a folder under
    ``%PROGRAMDATA%``, which the config search reads, and owns what they put
    there (#1849). The config loader and the file store ask for it. A wallet is
    often owned by the ``oracle`` user, and a token file under ``sudo`` by the
    invoking user.

    ``status`` and ``descriptor`` come from a caller that has the file open and
    reads from that descriptor: ``status`` is its ``os.fstat`` result, which
    POSIX checks, and ``descriptor`` is the descriptor itself, whose security
    descriptor Windows reads. The checks then test the file that is read, not
    whatever the path names a moment later, such as after a junction is
    re-pointed. Without them the path is checked.
    """
    if sys.platform == "win32":
        _check_windows_acl(path, what, owner=owner, descriptor=descriptor)
        return
    if status is None:
        status = path.stat()
    if owner:
        _check_posix_owner(path, what, status)
    _check_posix_mode(path, what, status)


def _check_posix_owner(path: Path, what: str, status: os.stat_result) -> None:
    if sys.platform == "win32":  # pragma: no cover - the caller is POSIX only
        return
    euid = os.geteuid()
    if status.st_uid in (euid, 0):
        return
    raise ConfigError(
        f"{what} is owned by another user, {_user_name(status.st_uid)};"
        f" sopuli is running as {_user_name(euid)}",
        source=path,
        hint=(
            "run sopuli as the file's owner, or chown the file to the user that runs it; "
            "under sudo the user is root, so a file you own is refused there too"
        ),
    )


def _user_name(uid: int) -> str:
    """``name (uid N)``, or ``uid N`` for a uid with no passwd entry."""
    if sys.platform == "win32":  # pragma: no cover - the caller is POSIX only
        return f"uid {uid}"
    import pwd

    try:
        return f"{pwd.getpwuid(uid).pw_name} (uid {uid})"
    except KeyError:
        return f"uid {uid}"


def _check_posix_mode(path: Path, what: str, status: os.stat_result) -> None:
    mode = status.st_mode & 0o777
    offending = mode & GROUP_AND_OTHER
    if offending:
        raise ConfigError(
            f"{what} is accessible to others (mode {mode:04o})",
            source=path,
            hint=POSIX_HINT,
        )


def _check_windows_acl(
    path: Path, what: str, *, owner: bool = False, descriptor: int | None = None
) -> None:
    """Walk the DACL and refuse if anyone unexpected is granted access.

    "Access" means read *or* write, matching the POSIX side -- see
    :func:`_unsafe_access_mask` for exactly which rights count and why the
    composite ones are excluded.

    Three deliberate simplifications, all of which fail *safe* -- they can make
    this refuse a file that was actually fine, never accept one that was not:

    **DENY aces are ignored.** Windows evaluates deny before allow, so a deny
    can take back what an allow granted. Honouring that properly means
    reimplementing access-check ordering; ignoring it means the worst case is a
    false refusal with a message naming the trustee, which a user can act on.

    **An unreadable DACL refuses.** A filesystem without ACL support (a FAT
    volume, some network shares) cannot answer the question. "I could not check"
    is not the same as "it is fine", and a security check that assumes the best
    when it cannot see is not a check.

    **An object ace that allows access counts as an ordinary one.** It can name
    the object type it applies to, and that name is ignored here. Object aces
    belong to directory services, but nothing stops one being set on a file.

    Inherited aces are counted like any other. Access granted by inheritance is
    access.

    With ``descriptor``, the security descriptor is read from that open file
    rather than by path. A file opened for reading carries ``READ_CONTROL``,
    which is all the read needs.
    """
    import ntsecuritycon
    import pywintypes
    import win32security

    wanted = win32security.OWNER_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION
    try:
        if descriptor is None:
            security = win32security.GetNamedSecurityInfo(
                str(path), win32security.SE_FILE_OBJECT, wanted
            )
        else:
            security = win32security.GetSecurityInfo(
                _os_handle(descriptor), win32security.SE_FILE_OBJECT, wanted
            )
    except pywintypes.error as error:
        raise ConfigError(
            f"cannot read the security descriptor of the {what}: {error.strerror}",
            source=path,
            hint="check the file is on a filesystem that supports ACLs",
        ) from error

    owner_sid = security.GetSecurityDescriptorOwner()
    if owner:
        _check_windows_owner(path, what, owner_sid)
    dacl = security.GetSecurityDescriptorDacl()
    if dacl is None:
        # A NULL DACL is not "no permissions" -- it grants everyone full
        # control. The one case where the absence of a rule is the worst case.
        raise ConfigError(
            f"{what} has a NULL DACL, which grants everyone full control",
            source=path,
            hint=WINDOWS_HINT,
        )

    granting = (
        ntsecuritycon.ACCESS_ALLOWED_ACE_TYPE,
        ntsecuritycon.ACCESS_ALLOWED_OBJECT_ACE_TYPE,
    )
    allowed = _permitted_sids()
    if owner_sid is not None:
        allowed.append(owner_sid)

    for index in range(dacl.GetAceCount()):
        # An object ace has two GUIDs between the mask and the SID.
        (ace_type, _flags), mask, *_guids, sid = dacl.GetAce(index)
        if ace_type not in granting:
            continue
        if not mask & _UNSAFE_ACCESS:
            continue
        # PySID implements equality by comparing the SID itself, not identity.
        if any(sid == permitted for permitted in allowed):
            continue
        raise ConfigError(
            f"{what} is accessible to {_name_of(sid)}",
            source=path,
            hint=WINDOWS_HINT,
        )


def _os_handle(descriptor: int) -> int:
    """The Windows handle behind ``descriptor``.

    The platform check is here so that mypy on Linux, which has no
    ``msvcrt``, does not read the call below.
    """
    if sys.platform != "win32":  # pragma: no cover - the caller is Windows only
        raise ValueError("a Windows handle exists only on Windows")
    import msvcrt

    return msvcrt.get_osfhandle(descriptor)


#: Copying the file makes the copy the copier's own, needs no privilege, and
#: reads the same in cmd.exe and PowerShell.
OWNER_HINT = (
    "run sopuli as the file's owner, or copy the file, as the user that runs sopuli, "
    "to a place only that user can reach and use the copy"
)


def _check_windows_owner(path: Path, what: str, owner_sid: PySID | None) -> None:
    """Refuse a file that another user owns, as :func:`_check_posix_owner` does.

    A file with no owner in its security descriptor refuses too: the check
    cannot tell who may rewrite it, and an unreadable answer is not a safe one.
    """
    current = _current_user_sid(path, what)
    if owner_sid is None:
        raise ConfigError(f"{what} has no owner", source=path, hint=OWNER_HINT)
    if owner_admitted(owner_sid, current):
        return
    raise ConfigError(
        f"{what} is owned by another user, {_name_of(owner_sid)};"
        f" sopuli is running as {_name_of(current)}",
        source=path,
        hint=OWNER_HINT,
    )


def owner_admitted(owner_sid: PySID, current: PySID) -> bool:
    """Whether a file ``owner_sid`` owns may be read by a run as ``current``.

    The current user, ``Administrators`` and ``SYSTEM``: the Windows reading of
    POSIX's "the effective user or root". An elevated administrator's files are
    owned by ``Administrators`` rather than by the user, so that group has to be
    admitted, and it can rewrite any file anyway.
    """
    import win32security

    trusted = [
        current,
        win32security.CreateWellKnownSid(win32security.WinLocalSystemSid),
        win32security.CreateWellKnownSid(win32security.WinBuiltinAdministratorsSid),
    ]
    # PySID implements equality by comparing the SID itself, not identity.
    return any(owner_sid == sid for sid in trusted)


def _current_user_sid(path: Path, what: str) -> PySID:
    """The user in this process's token.

    An elevated run keeps the user's own SID here, so a config the user owns
    passes whether or not the run is elevated. ``path`` and ``what`` are for
    the message when the token cannot be read.
    """
    import pywintypes
    import win32api
    import win32security

    try:
        token = win32security.OpenProcessToken(
            win32api.GetCurrentProcess(), win32security.TOKEN_QUERY
        )
        try:
            sid: PySID = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
        finally:
            win32api.CloseHandle(token)
    except pywintypes.error as error:
        raise ConfigError(
            f"cannot tell who owns the {what}: this process's user is unreadable"
            f" ({error.strerror})",
            source=path,
            hint="run sopuli in an ordinary logon session",
        ) from error
    return sid


def _permitted_sids() -> list[PySID]:
    """The identities whose read access says nothing about third parties.

    Built from the well-known constants rather than written out as
    ``S-1-5-18`` / ``S-1-5-32-544``, so this stays correct on a localised
    Windows and cannot drift into a typo.

    * **SYSTEM** and **Administrators** can read any file on the machine
      whatever the ACL says. Refusing because they appear would refuse every
      file that exists.
    * **OWNER RIGHTS** (``S-1-3-4``) and **CREATOR OWNER** (``S-1-3-0``) are not
      accounts -- they resolve to whoever owns the file. Found the hard way: a
      file created normally under ``%TEMP%`` inherits an ``OWNER RIGHTS`` ace
      and no explicit ace for the user at all, so without these two this check
      refuses an ordinary file that nobody else can read.
    """
    import win32security

    return [
        win32security.CreateWellKnownSid(win32security.WinLocalSystemSid),
        win32security.CreateWellKnownSid(win32security.WinBuiltinAdministratorsSid),
        win32security.CreateWellKnownSid(win32security.WinCreatorOwnerRightsSid),
        win32security.CreateWellKnownSid(win32security.WinCreatorOwnerSid),
    ]


def _name_of(sid: PySID) -> str:
    """``DOMAIN\\name`` for a SID, falling back to its string form.

    The message has to say *who*, because "readable by others" leaves a user
    with nothing to remove. A SID that no longer resolves -- a deleted account,
    an unreachable domain -- still identifies the ace well enough to find it.
    """
    import win32security

    try:
        name, domain, _use = win32security.LookupAccountSid(None, sid)
    except Exception:  # noqa: BLE001 - an unresolvable SID is not an error here
        return str(win32security.ConvertSidToStringSid(sid))
    return f"{domain}\\{name}" if domain else name


def _unsafe_access_mask() -> int:
    """The rights that make a third party's ACE matter.

    Write is in here for the same reason the POSIX check is on ``0o077`` rather
    than on the read bits: the file carries a *tampering* risk, and someone who
    can rewrite ``secret_template`` does not need to be able to read it first.
    Leaving write out would have made this gate contradict its own rationale on
    one of the two platforms.

    ``WRITE_DAC`` and ``WRITE_OWNER`` count too. Whoever can change the ACL, or
    take ownership, can grant themselves everything else afterwards.

    The composite rights (``FILE_GENERIC_READ``, ``FILE_GENERIC_WRITE``,
    ``FILE_ALL_ACCESS``) are deliberately *not* listed, even though they are the
    ones an ACE usually carries. Each of them bundles ``READ_CONTROL`` and
    ``SYNCHRONIZE``, which nearly every ACE has, so including them would make
    this mask match essentially anything -- the check would still refuse the
    right files, but for the wrong reason and with no way to tell. Their
    meaningful bits are listed individually instead, so a real
    ``FILE_GENERIC_READ`` grant still matches through ``FILE_READ_DATA`` while a
    grant of nothing but ``READ_CONTROL`` does not.
    """
    import ntsecuritycon

    return (
        ntsecuritycon.FILE_READ_DATA
        | ntsecuritycon.FILE_READ_EA
        | ntsecuritycon.FILE_WRITE_DATA
        | ntsecuritycon.FILE_APPEND_DATA
        | ntsecuritycon.FILE_WRITE_EA
        | ntsecuritycon.DELETE
        | ntsecuritycon.WRITE_DAC
        | ntsecuritycon.WRITE_OWNER
        | ntsecuritycon.GENERIC_READ
        | ntsecuritycon.GENERIC_WRITE
        | ntsecuritycon.GENERIC_ALL
    )


_UNSAFE_ACCESS = _unsafe_access_mask() if sys.platform == "win32" else 0
