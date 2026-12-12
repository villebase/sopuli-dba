"""Make a real file look owned by another user to P4's Windows owner check.

Giving a file to another owner needs a privilege a test run does not hold, so
the process's user is replaced instead, as the POSIX tests replace
``os.geteuid``: the file and its owner are real, the user compared with them is
not. ``ANONYMOUS LOGON`` owns no file a test makes.

The file is first given to the user explicitly. An elevated run, such as
GitHub's Windows runner, makes new files owned by ``Administrators``, which
every user may rely on, so without this the refusal could not be reached there.
A user may always make themselves the owner of a file they have full control
of, so this needs no privilege.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest


def pretend_another_user_owns(path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Run the rest of the test as a user that does not own ``path``."""
    import win32security

    from sopuli.config import permissions

    result = subprocess.run(
        ["icacls", str(path), "/setowner", os.environ["USERNAME"]],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr

    anonymous = win32security.CreateWellKnownSid(win32security.WinAnonymousSid)
    owner = win32security.GetNamedSecurityInfo(
        str(path), win32security.SE_FILE_OBJECT, win32security.OWNER_SECURITY_INFORMATION
    ).GetSecurityDescriptorOwner()
    assert not permissions.owner_admitted(owner, anonymous), "the file is still admin-owned"
    monkeypatch.setattr(permissions, "_current_user_sid", lambda _path, _what: anonymous)
