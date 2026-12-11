"""Every module can be the *first* one imported.

`python -c "import sopuli.lock"` must succeed. If `sopuli.lock.keys` imported
`SecretRef` from `sopuli.config.secret_refs`, while `sopuli.config.sharing`
imported `normalise_path` back out of `sopuli.lock.keys`, whichever package was
entered first would find the other half-built.

**Nothing else catches it, and no ordinary test could.** `sopuli.cli` imports
`sopuli.config` long before `sopuli.lock`, and so does `tests/conftest.py`, so
every run in this repository entered the cycle from the side that happens to
work. A cycle is only visible on the *first* import, which is why this file
spends a subprocess: within one interpreter the first import has already
happened by the time any assertion runs.

Who it costs is anyone outside the tool's own entry point -- a fixture, a script,
a REPL, a future consumer importing `sopuli.lock` as a library.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"

#: Cycles that are still here, and the issue that tracks each. **Empty**.
#:
#: Asserted **exactly** rather than as a floor, which is the half that matters:
#: fixing one fails this test until its entry is deleted, so the list cannot
#: quietly describe a repository that has moved on. The same discipline
#: `tests/settings/test_settings_are_wired.py` uses for `inert_reason`.
KNOWN_CYCLES: dict[str, str] = {}

#: The probe's modules are split into this many shards, one test each, so that
#: `pytest -n` runs them side by side (#1835). One probe took 28 s on Windows,
#: longer than the rest of a worker's share of tier 0.
SHARDS = 4

PROBE = """
import importlib, json, pathlib, sys

root = pathlib.Path(sys.argv[1]) / "sopuli"
names = []
for path in sorted(root.rglob("*.py")):
    parts = path.relative_to(root.parent).with_suffix("").parts
    if parts[-1] == "__init__":
        parts = parts[:-1]
    names.append(".".join(parts))
total = len(names)
names = names[int(sys.argv[2])::int(sys.argv[3])]

broken = {}
for name in names:
    # A clean slate, so each name is genuinely the *first* sopuli module
    # imported. Cheaper than a subprocess each and reproduces the same failure:
    # what a cycle breaks is the order modules initialise in, not the process.
    for loaded in [one for one in sys.modules if one == "sopuli" or one.startswith("sopuli.")]:
        del sys.modules[loaded]
    try:
        importlib.import_module(name)
    except Exception as error:
        broken[name] = f"{type(error).__name__}: {error}"

print(json.dumps({"total": total, "checked": names, "broken": broken}))
"""


def _first_import_report(shard: int) -> tuple[int, list[str], dict[str, str]]:
    """Import every module of one shard first, in a subprocess, and report the
    number of modules in all shards, the shard's modules, and what broke.

    A subprocess because the probe deletes `sopuli` out of `sys.modules` once
    per module, and doing that inside the test session would leave every module
    object in this suite stale -- fixtures holding classes that are no longer the
    classes anything else imports.
    """
    result = subprocess.run(
        [sys.executable, "-c", PROBE, str(SRC), str(shard), str(SHARDS)],
        capture_output=True,
        text=True,
        check=False,
        env=_probe_env(),
    )
    assert result.returncode == 0, f"the probe itself failed:\n{result.stderr}"
    report = json.loads(result.stdout)
    return int(report["total"]), list(report["checked"]), dict(report["broken"])


@pytest.mark.parametrize("shard", range(SHARDS))
def test_every_module_can_be_imported_first(shard: int) -> None:
    """The property `python -c "import sopuli.lock"` was failing."""
    total, checked, broken = _first_import_report(shard)

    assert total > 100, "the probe found almost nothing; check the path it walks"
    assert checked, f"shard {shard} of {SHARDS} checked no module"
    assert set(broken) == set(KNOWN_CYCLES) & set(checked), (
        f"import cycles changed.\nbroken now: {broken}\n"
        f"known: {sorted(KNOWN_CYCLES)}\n"
        f"If you fixed one, delete its entry. If you added one, the module cannot be "
        f"imported before the package it cycles with -- which nothing in this repository "
        f"will notice, because `sopuli.cli` imports `sopuli.config` first on every run"
    )


def test_every_known_cycle_names_a_module() -> None:
    """A shard checks only its own modules, so an entry for a module that was
    deleted or renamed is in no shard. This finds it."""
    modules = set()
    for path in (SRC / "sopuli").rglob("*.py"):
        parts = path.relative_to(SRC).with_suffix("").parts
        modules.add(".".join(parts[:-1] if parts[-1] == "__init__" else parts))

    assert set(KNOWN_CYCLES) <= modules, sorted(set(KNOWN_CYCLES) - modules)


def test_the_lock_package_imports_on_its_own() -> None:
    """`sopuli.lock` by name, because it is the import somebody will try again.

    Separate from the sweep above so the failure says *which* import broke rather
    than handing back a dict. It is what a fixture, a script or a REPL does.
    """
    result = subprocess.run(
        [sys.executable, "-c", "import sopuli.lock; print(sopuli.lock.LockKey.__name__)"],
        capture_output=True,
        text=True,
        check=False,
        env=_probe_env(),
    )

    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "LockKey"


def _probe_env() -> dict[str, str]:
    """The parent's environment, with ``PYTHONPATH`` pointed at this checkout.

    Explicit rather than inherited, for a reason particular to this file: the
    probe enumerates modules by walking ``src/sopuli`` and then imports them *by
    name*. Under the editable install this repository uses those are the same
    files, so today it would pass either way -- but under a plain
    ``pip install .`` the walk would describe the checkout while the imports
    resolved to site-packages, and a test whose whole subject is which module
    initialises first would be answering about a different copy without saying so.

    Written in this order because the opposite is a bug I had here: with
    ``{"PYTHONPATH": ..., **os.environ}`` a ``PYTHONPATH`` already set in the
    parent wins and the explicit value is silently discarded.
    """
    import os

    return {**os.environ, "PYTHONPATH": str(SRC)}
