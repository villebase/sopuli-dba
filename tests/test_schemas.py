"""The committed schemas and samples, checked as artefacts in their own right.

Invariant 12: "Samples must validate against ``docs/schemas/*.schema.json`` --
this runs in CI." ``tests/test_run_document.py`` covers one half of that, the
document a command actually emits. This file covers the other half, which
``docs/README.md`` asserts in prose:

* the run, config and event schemas the build emits are valid Draft 2020-12
  schemas -- the event one is also validated line by line against what
  ``--output jsonl`` writes, in ``tests/test_output_jsonl.py``
* every committed sample validates against the schema it claims to describe

A superseded schema is checked only for being JSON (#1835). It had the full
check while it was current, and invariant 12 makes any change to a schema a
new version, not an edit to a committed file, though no test enforces that.
The full check of every file was about 140 tests on every run.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from repo_files import requires_repo
from sopuli.config.schema import SCHEMA_VERSION as CONFIG_SCHEMA_VERSION
from sopuli.output.document import SCHEMA_VERSION
from sopuli.output.emit import EVENT_SCHEMA_VERSION

SCHEMA_DIR = Path(__file__).resolve().parents[1] / "docs" / "schemas"
SRC_DIR = Path(__file__).resolve().parents[1] / "src" / "sopuli"

#: Sample file -> the schema it must validate against. Samples are documentation
#: that can rot; the ones in the repo are cited from the design documents, so
#: they have to stay true as the schemas evolve.
SAMPLES = {
    "example-creds-check-drift.json": f"sopuli-run-{SCHEMA_VERSION}.schema.json",
    "example-creds-status-rollover.json": f"sopuli-run-{SCHEMA_VERSION}.schema.json",
}


def _load(name: str) -> Any:
    return json.loads((SCHEMA_DIR / name).read_text(encoding="utf-8"))


#: The schema file of each kind that the build emits.
CURRENT = (
    f"sopuli-run-{SCHEMA_VERSION}.schema.json",
    f"sopuli-config-{CONFIG_SCHEMA_VERSION}.schema.json",
    f"sopuli-event-{EVENT_SCHEMA_VERSION}.schema.json",
)


def test_every_schema_kind_has_a_current_file_here() -> None:
    """The kinds in `docs/schemas/` are the kinds in :data:`CURRENT`, so a new
    kind cannot be committed without its validity check."""
    requires_repo(SCHEMA_DIR)
    committed = {path.name.rpartition("-")[0] for path in SCHEMA_DIR.glob("*.schema.json")}

    assert committed == {name.rpartition("-")[0] for name in CURRENT}


def test_every_superseded_schema_is_still_json() -> None:
    """A superseded schema stays published for a build that emits its version,
    so it must still parse. Much cheaper than the full check."""
    requires_repo(SCHEMA_DIR)
    broken = []
    for path in sorted(SCHEMA_DIR.glob("*.schema.json")):
        try:
            json.loads(path.read_text(encoding="utf-8"))
        except ValueError as error:
            broken.append(f"{path.name}: {error}")

    assert broken == []


@pytest.mark.parametrize("name", CURRENT)
def test_schema_is_valid_draft_2020_12(name: str) -> None:
    """A schema with a typo in a keyword does not fail -- it silently allows.

    ``check_schema`` is what turns that into an error, so an unused schema like
    the event one cannot quietly stop meaning anything before the first consumer
    arrives.
    """
    requires_repo(SCHEMA_DIR / name)
    Draft202012Validator.check_schema(_load(name))


@pytest.mark.parametrize(("sample", "schema"), SAMPLES.items())
def test_sample_validates_against_its_schema(sample: str, schema: str) -> None:
    validator = Draft202012Validator(_load(schema))
    errors = [
        f"{list(error.path)}: {error.message}" for error in validator.iter_errors(_load(sample))
    ]
    assert errors == [], f"{sample} does not validate against {schema}"


def test_every_committed_sample_is_covered() -> None:
    """The mapping above has to keep up with the directory.

    A sample committed and not listed would be documentation nobody checks,
    which is the exact failure mode invariant 12 exists to prevent.
    """
    requires_repo(SCHEMA_DIR)
    samples = {
        path.name for path in SCHEMA_DIR.glob("*.json") if not path.name.endswith(".schema.json")
    }
    assert samples == set(SAMPLES), "add new samples to SAMPLES with the schema they describe"


@pytest.mark.parametrize(
    ("schema", "current"),
    [
        ("sopuli-run", SCHEMA_VERSION),
        ("sopuli-config", CONFIG_SCHEMA_VERSION),
        ("sopuli-event", EVENT_SCHEMA_VERSION),
    ],
)
def test_src_names_no_superseded_schema(schema: str, current: str) -> None:
    """A comment in ``src/`` that names a schema file names the current one.

    A schema gains a minor version with every new field (invariant 12), so a
    versioned file name in a docstring goes stale quickly. Write "the run
    schema" instead. This catches a versioned name that falls behind the
    version the build emits.
    """
    stale = [
        f"{path.relative_to(SRC_DIR.parent).as_posix()}:{number}: {schema}-{version}"
        for path in sorted(SRC_DIR.rglob("*.py"))
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        for version in re.findall(rf"{schema}-(\d+\.\d+)", line)
        if version != current
    ]
    assert stale == [], "name the schema without a version, or name the current one"
