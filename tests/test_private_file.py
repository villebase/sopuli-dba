"""``create_owner_only`` -- a new file that only its owner can reach.

Tier 0: a file in ``tmp_path``, checked by the loader's own permission check.
The file store writes its file through this function, and ``config compose``
writes a new config through it, so both must pass the check the loader makes
when it reads them back.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from sopuli.config.permissions import check_permissions
from sopuli.private_file import create_owner_only


def test_creates_a_file_the_loader_accepts(tmp_path: Path) -> None:
    path = tmp_path / "c.yaml"
    with create_owner_only(path) as handle:
        handle.write(b"version: 1\n")

    check_permissions(path, what="config file")
    assert path.read_bytes() == b"version: 1\n"


def test_refuses_an_existing_file(tmp_path: Path) -> None:
    path = tmp_path / "c.yaml"
    path.write_text("x")

    with pytest.raises(FileExistsError):
        create_owner_only(path)
    assert path.read_text() == "x"
