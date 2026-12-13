"""Create a new file that only its owner can reach.

The file store writes its file through this, and ``config compose`` writes a
new config through it. Both files are read back through
:func:`sopuli.config.permissions.check_permissions`, which refuses a file any
other local user can read, so the file has to be private from the moment it
exists, not narrowed after it is written.
"""

from __future__ import annotations

import contextlib
import errno
import os
import sys
from pathlib import Path
from typing import BinaryIO

__all__ = ["create_owner_only"]


def create_owner_only(path: Path) -> BinaryIO:
    """A new file at ``path``, open for writing, that only its owner can reach.

    Created exclusively, so the name cannot be a file put there first. A name
    that exists raises :class:`FileExistsError` on every platform.
    """
    if sys.platform == "win32":
        descriptor = _create_windows(path)
    else:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        # The umask narrows the mode open() is given; 0600 is set outright,
        # so a strict umask cannot make a file the tool cannot read back.
        try:
            os.fchmod(descriptor, 0o600)
        except BaseException:
            os.close(descriptor)
            with contextlib.suppress(OSError):
                os.unlink(path)
            raise
    try:
        return os.fdopen(descriptor, "wb")
    except BaseException:
        # The file is this run's, so it is removed with its descriptor.
        os.close(descriptor)
        with contextlib.suppress(OSError):
            os.unlink(path)
        raise


# Defined on Windows only, so mypy on Linux, which has no msvcrt, skips it.
if sys.platform == "win32":  # pragma: no cover - Windows only
    #: The Windows error ``CreateFile`` gives for ``CREATE_NEW`` on a name that
    #: exists. Python does not map it to ``EEXIST`` by itself.
    _ERROR_FILE_EXISTS = 80

    def _create_windows(path: Path) -> int:
        """Create ``path`` with a DACL that grants the current user alone, as
        its owner, inheriting nothing, and return a file descriptor open for
        writing.

        The security descriptor is given to ``CreateFile``, so the file has it
        from the moment it exists.
        """
        import msvcrt

        import ntsecuritycon
        import win32api
        import win32con
        import win32file
        import win32security

        token = win32security.OpenProcessToken(
            win32api.GetCurrentProcess(), win32security.TOKEN_QUERY
        )
        user = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
        dacl = win32security.ACL()
        dacl.AddAccessAllowedAce(win32security.ACL_REVISION, ntsecuritycon.FILE_ALL_ACCESS, user)
        descriptor = win32security.SECURITY_DESCRIPTOR()
        descriptor.SetSecurityDescriptorOwner(user, False)
        descriptor.SetSecurityDescriptorDacl(True, dacl, False)
        descriptor.SetSecurityDescriptorControl(
            win32security.SE_DACL_PROTECTED, win32security.SE_DACL_PROTECTED
        )
        attributes = win32security.SECURITY_ATTRIBUTES()
        attributes.SECURITY_DESCRIPTOR = descriptor
        try:
            handle = win32file.CreateFile(
                str(path),
                win32con.GENERIC_WRITE,
                0,
                attributes,
                win32con.CREATE_NEW,
                win32con.FILE_ATTRIBUTE_NORMAL,
                None,
            )
        except win32file.error as error:
            if error.winerror == _ERROR_FILE_EXISTS:
                raise FileExistsError(errno.EEXIST, error.strerror, str(path)) from None
            raise OSError(error.winerror, error.strerror, str(path)) from None
        try:
            file_descriptor = msvcrt.open_osfhandle(int(handle), os.O_WRONLY | os.O_BINARY)
        except BaseException:
            # The handle is still this function's: close it, and remove the
            # file it created, which its share mode keeps anyone else from
            # removing.
            handle.Close()
            with contextlib.suppress(OSError):
                os.unlink(path)
            raise
        # The descriptor owns the handle now, so the PyHANDLE must not close it.
        handle.Detach()
        return file_descriptor
