# Working agreement — branching & releases

Status: binding, same as CLAUDE.md.

## Branching

- `main` is always green — tests pass, the tool works. Every commit on it
  came from a merged PR, even solo.
- One branch per issue: `issue-<n>-<slug>`, e.g. `issue-12-lcount-guard`.
- No long-lived integration branch. `dev`/`main` splits solve a staged-release
  problem this project doesn't have yet. Revisit only if we ever need to
  patch an old release line while `main` has moved on — that's a
  `release-x.y` branch cut from a tag, not a permanent branch.
- PR description includes `Closes #<n>`. The branch is deleted after merge —
  GitHub does this automatically (`delete_branch_on_merge` is enabled).
- **Squash merge only.** One PR becomes exactly one commit on `main`, so
  `main`'s history is one line per change and a revert is one commit. Work
  inside a branch can be as untidy as it needs to be. This has a consequence
  for commit format — see below.
- **Every PR gets a review before it merges**, from Copilot or from Claude
  Code, and every comment it leaves gets resolved: the code changes, or the
  change is declined with a reason, and either way the PR says which and why. This is a solo repository,
  so the review is the only second opinion a change gets — and an unanswered
  comment leaves no record of whether it was considered or missed. CLAUDE.md's
  *Working agreement* has the full rule; `/request-copilot-review` has the
  mechanics.

## Commits

Conventional Commits, since release-please reads them:
- `feat:` — new capability, minor bump
- `fix:` — bug fix, patch bump
- `feat!:` or a `BREAKING CHANGE:` footer — major bump (holds at 0.x until
  we decide otherwise — see below)
- `chore:`, `docs:`, `test:`, `refactor:` — no release impact

Because merges are squashed, **the PR title is the commit subject on `main`**
and the only thing release-please ever parses. A PR titled
`Fix the LCOUNT guard` lands as an unparseable commit and silently produces no
changelog entry and no version bump — release-please logs `commit could not be
parsed` and moves on. Nothing fails; the release is just quietly wrong. So the
PR title has to be a valid Conventional Commit even when the branch's own
commits are not.

## Continuous integration

`.github/workflows/ci.yml` runs tiers 0 and 1 (`design/04-testing.md` §4) on
every pull request. Tier 0 is `ruff check`, `ruff format --check`, `mypy`,
`pytest -n auto`, and a smoke check that the installed `sopuli` binary runs: no
containers, under a minute. Tier 1 is the `tier1` job, the container lane. The
jobs run in parallel, and `ci ok` waits for all of them, so a red tier 1 fails
the one required check (#1120).

- **Pull requests only, not the push to `main` as well.** A `pull_request` run
  checks out `refs/pull/N/merge` — the head *already merged into the base* — so it
  tests the tree the squash merge is about to produce, not the branch in
  isolation. A run on `main` afterwards would test an identical tree a second
  time.
- **A prose-only pull request runs no *heavy* lane**: no `tier1`, `lint`,
  `test`, `release build` or `install shape`. A `changes` job decides, and each
  of those jobs carries an `if:` on it, for the branch-protection reason below.
  It does still run the cheap `docs` job, which is the bullet after this one.
  **The prose list is measured, not "docs"**: the suite reads
  `docs/design/00-principles.md`, `docs/design/01-configuration.md`, every
  `docs/schemas/*.json`, every `examples/*.yaml` and
  `sql/oracle/00_install.sql`, so a blanket `docs/**` or an `examples/**` would
  switch off a test while leaving it green. `test/paths_ignore_probe.py` measures
  what the **skipped** lanes open. It deselects the modules the `docs` job runs,
  since those are covered.
- **A prose-only pull request still runs the `docs` job**, and that is what makes
  the skipping above safe (#458). Its tier-0 tests read the files the prose list
  ignores:

  - `tests/test_command_reference.py` checks that `docs/reference/` matches
    what `tests/command_reference.py` renders from the command tree. A pull
    request that changes a command, an option or a help text regenerates the
    reference with `python tests/command_reference.py`.
  - `tests/test_verification_register.py` scans every `docs/**/*.md`,
    `src/**/*.py` and `sql/**/*.sql`, plus `README.md` and `CLAUDE.md`, for
    `(unverified: <slug>)` markers.
  - `tests/test_doc_command_lines.py` parses every fenced `sopuli` command line
    against the real CLI.
  - `tests/test_doc_lists.py` compares each list marked
    `<!-- checked-list: … -->` with the CLI, the run schema or the palette. It
    also checks that the `schema_version` values in the samples of
    `docs/local-testing.md` have the build's major version. A minor
    version left behind there is for the drift audit to recapture.
  - `tests/test_doc_sections.py` checks that every `§` section reference, and
    every `Pn`, names a heading or decision that exists.
  - `tests/test_doc_symbols.py` checks that every backticked repository path
    exists, and that every `:func:`, `:class:` or `:data:` reference in a
    docstring names something that does.
  - `tests/test_readme_links.py` checks that the links in `README.md` are absolute
    URLs, so they work on PyPI.
  - `tests/test_decision_register.py` checks each document's decision table
    against the decision register in `docs/README.md`. Whether the register
    agrees with GitHub's issue states is checked weekly by the `pending-work`
    workflow.
  - `tests/test_decision_log.py` checks that every decided register row has a
    record in `docs/decisions/log.md` with the five fields, and that each
    record names the same issue as its register row. Whether every closed
    `decision` issue has a record is checked weekly by the `pending-work`
    workflow.
  - `tests/test_pending_work.py` rejects an issue named in the future tense
    without a `TODO(#N)` or `(open: #N)` marker. Whether a marked issue is still
    open needs the network, so the `pending-work` workflow checks that weekly
    instead of on each pull request.
  - `tests/test_measurements.py` checks that `docs/measurements.md` and the
    header of each SQL script and Python probe in `sql/oracle/`, `sql/postgres/`,
    `sql/mysql/`, `sql/mariadb/` and `sql/mssql/` name the same releases.
  - `tests/test_warning_codes.py` checks that every warning and error code in
    `src/` has a row in `03-json-output.md` §3, and that each series, warnings
    and errors, has no number used twice and no gap.

  Without the job, a mistyped slug or a
  documented flag the CLI does not have would merge green, because every other
  lane skips on a prose-only pull request.

  **The direction rests on a measurement, not an argument.** The job runs only the
  tier-0 modules that read ignored files, and they take seconds. Deleting their
  paths from the prose list instead — effectively all of `docs/**` — buys the
  same safety for roughly twenty billed `ci` minutes plus ten of tier 1 on every
  documentation pull request. The job runs only when the heavy lanes do not,
  since the `test` matrix already covers these modules on a code change.

  Two consequences worth knowing before touching any of this. The probe
  **deselects** those modules, because the question is what a *skipped lane*
  reads rather than what the suite reads, and `tests/test_workflow_prose_list.py`
  asserts the job and the probe name the same modules. And no container test
  reads an ignored path, which the same measurement established, so tier 1 can
  skip prose like the tier-0 lanes.
- **`ruff` runs once**, on Linux. It is deterministic — same answer on every OS
  and interpreter — so six identical failures would be noise, not coverage.
- **`mypy` runs on the whole matrix**, unlike `ruff`, because it is not
  OS-independent: it narrows `sys.platform` to the platform it runs on, so
  Windows-only branches are dead code to a Linux run and never get checked
  there.
- **The matrix is Python 3.11 to 3.15 on Linux, and 3.13 alone on Windows.**
  3.11 because `requires-python` allows it; Windows because the cp1252
  stream-encoding bug (#12) was invisible on Linux and P4 requires identical
  behaviour on both. macOS is out, per D5.

  One Windows cell keeps every axis that more Windows cells would add: the
  platform axis is per-platform by definition, mypy's narrowing is too — and is
  pinned to `python_version = "3.11"` in `pyproject.toml`, so it gives the same
  answer whichever interpreter starts it — and the interpreter axis is still run
  in full on Linux, with nothing in `src/` or `tests/` branching on
  `sys.version_info`. If a Windows-and-version-specific break ever appears,
  another Windows cell is one more `include` entry in the matrix.

### "main is always green": `ci ok` is the required check

A repository ruleset named `main` enforces the rule at the top of this document.
It applies to the default branch, has no bypass actors, and has these rules:

- **`ci ok` is a required status check.** A pull request cannot merge until it
  passes. **One name, and not `lint` or the `test` cells**: that job name is the
  contract. Renaming the job leaves the required `ci ok` check pending for
  ever, and no pull request can merge until the ruleset names the new job.
- a change reaches the branch only through a pull request, which needs no
  approving review. The rule allows every merge method; the repository's
  settings are what allow only a squash merge;
- the branch cannot be deleted;
- the branch cannot be force-pushed.

`ci.yml` skips its lanes on a prose-only
pull request — `changes` decides, and `lint`, `test`, `release build`,
`install shape` and `tier1` carry
`if: needs.changes.outputs.code == 'true'` — because a job skipped by an `if:`
reports `skipped`, which protection accepts, while a whole workflow skipped by
`paths-ignore` never creates its contexts at all and a required one stays pending
forever. That is why no workflow filters pull requests with `paths-ignore`, and
why tier 1 is a job in `ci.yml` rather than a workflow `ci ok` cannot see.

But **a skipped matrix job never expands.** Instead of seven contexts named
`test (ubuntu-latest, py3.11)` and so on, it publishes exactly one, named with
the literal expression in the job's `name:`. Requiring the cell names would
leave seven contexts that were never
created, which is the original trap one step along. `ci ok` has a fixed name,
runs on every pull request under `if: always()`, and fails if any lane reports
anything but `success` or `skipped`.

It closes the other edge too: because a skipped required check *passes*, a
`changes` job that failed would skip everything downstream and wave the pull
request through. `ci ok` needs `changes` like any other lane, so a failure there
is a failure here. The same holds for `tier1`: it is in `ci ok`'s `needs`, so a
red tier 1 is a red `ci ok`.

**`ci` does not run on a push to `main`.** Because a `pull_request`
run tests the merge result, the commit that lands on `main` has already been
tested, as long as the branch was current when it merged. Two pull requests open
at once is where that stops being true: the second one's last run predates the
first one landing. The ruleset does not require branches to be up to date
(`strict_required_status_checks_policy` is `false`), so a pull request whose
last run is older than `main` can merge. Merging one pull request at a time is
the working pattern, not an enforced rule. `workflow_dispatch` on `ci` checks
`main` by hand when that pattern was not followed. A dispatched run has no pull
request, so `changes` reports code and every lane runs, tier 1 included.

## Releases

- Versioning stays `0.x.y` until we explicitly decide to cut 1.0 — no
  automatic promotion out of 0.x.
- release-please runs on push to `main`, maintains a standing release PR
  with the accumulated changelog and version bump. Merging that PR is the
  explicit act that cuts the tag and GitHub Release.
- **An upgrade note goes with every change the beta promises one for**
  ([#1371](https://github.com/villebase/sopuli-dba/issues/1371)). The beta
  part is the one the README's *Status* names. A PR that changes, for that
  part, the config format, the vault records (UC-1 §3, *Records in the
  store*), an exit code or a JSON output schema adds a section under
  *Unreleased* in [`upgrading.md`](upgrading.md), in the same PR. A change that
  only adds something optional, such as a new JSON field or config key, needs
  none, as the README's *Status* says.

  The section's heading names the change and its issue. Its body says who is
  affected and what they do, in steps, with the commands to run. It is written
  for the operator who upgrades, not for a contributor. Vault data that a
  release from 0.86.0 on wrote is still read, or the note says how to move it:
  a note that only documents a loss is not enough. When the beta part changes
  nothing, leave *Unreleased* as it is.

  Before merging the release PR, the maintainer renames *Unreleased* to the
  new version and adds an empty *Unreleased* above it with "Nothing to do." in
  it. release-please's changelog lists the commits; it cannot hold the steps,
  which is why the notes are a file of their own.
- **The same merge publishes to PyPI** (#545). `release-please.yml` carries
  four more jobs, gated on the action's `release_created` output: `build`
  checks out the new tag, installs `build`, `hatchling` and `twine` from
  `.github/requirements/release.txt` with `--require-hashes`, runs
  `python -m build --no-isolation` and `twine check --strict`, and uploads
  `dist/`. `--no-isolation` makes the build use the pinned `hatchling`.
  `.github/requirements/release.in` says how to regenerate the pins, and the
  `release build` job in `ci.yml` runs the same steps on every pull request
  that changes code.
  `publish` downloads `dist/` and hands it to `pypa/gh-action-pypi-publish`
  through trusted publishing. There is no PyPI token anywhere: `publish` holds an
  OIDC token PyPI trusts for that one workflow, and `id-token: write` is the only
  permission it has. `sign` then signs the same `dist/` files with Sigstore and
  checks each `.sigstore.json` bundle, and `attach` attaches the files and the
  bundles to the GitHub release. That is what Scorecard's Signed-Releases check
  reads (#947). Each job holds one credential: `sign` runs the third-party
  signing action with only an OIDC token, and `attach` holds `contents: write`
  and runs only GitHub's own actions and `gh`. Attaching to a release
  release-please has published works while immutable releases are off for the
  repository. On a push that cuts no release, all four show as skipped.
- **If `sign` or `attach` fails after `publish` succeeded**, use *Re-run failed
  jobs* on that workflow run. A new run would not see a release created and
  would skip every job. Re-running works while the run's artifacts are kept,
  which is the repository's artifact retention period.
- **They are jobs in this workflow and not a separate one on
  `release: published`**, which would never run. release-please creates the
  Release with the workflow's `GITHUB_TOKEN`, and GitHub starts no workflow run
  for an event that token caused, so a separate workflow fails silently, with no
  run and no red X. A PAT or App token for release-please would make it fire,
  and was rejected: it is a long-lived credential, which is exactly what trusted
  publishing exists to avoid.
- **The `pypi` environment's approval is the stop point.** `publish` runs in a
  GitHub environment named `pypi` with required reviewers, so after the release
  PR merges, a release can still be stopped by not approving it. After approval,
  it is on PyPI, and PyPI never lets a version number be reused.
- **Every file on PyPI carries a PEP 740 attestation**, which the publish action
  generates by default from v1.11. It is a signed statement, logged in
  Sigstore's transparency log, that the file was built by this workflow in this
  repository at this commit. `build` and `publish` are separate jobs so that it
  vouches for exactly what `build` handed over.
- **Check a release once it is on PyPI.** Set `V` to the version being checked.
  The output shown is from 0.78.0. Install it the way the README says, with
  pipx, and check the version. `pipx run` installs into a temporary environment,
  so it does not touch an install you already have:

  ```bash
  V=0.78.0
  pipx run --spec "sopuli-dba[oracle,hashicorp]==$V" sopuli --version
  ```
  ```
  creating virtual environment...
  creating shared libraries...
  upgrading shared libraries...
  installing sopuli-dba from spec 'sopuli-dba[hashicorp,oracle]==0.78.0'...
  sopuli, version 0.78.0
  ```

  The lines before `installing` depend on what pipx already has. `creating
  shared libraries...` appears only on pipx's first run on a machine. Running
  the same command again prints only the version line, because pipx reuses the
  environment it made.

  Then ask PyPI's integrity API who published each of the two files. Each must
  name this repository, workflow and environment:

  ```bash
  for f in sopuli_dba-$V-py3-none-any.whl sopuli_dba-$V.tar.gz; do
    curl -s -H "Accept: application/vnd.pypi.integrity.v1+json" \
      "https://pypi.org/integrity/sopuli-dba/$V/$f/provenance" |
      python -c "import json, sys; print(sys.argv[1], [b['publisher'] for b in json.load(sys.stdin)['attestation_bundles']])" "$f"
  done
  ```
  ```
  sopuli_dba-0.78.0-py3-none-any.whl [{'environment': 'pypi', 'kind': 'GitHub', 'repository': 'villebase/sopuli-dba', 'workflow': 'release-please.yml'}]
  sopuli_dba-0.78.0.tar.gz [{'environment': 'pypi', 'kind': 'GitHub', 'repository': 'villebase/sopuli-dba', 'workflow': 'release-please.yml'}]
  ```

  Then verify each file's attestation against Sigstore with
  [`pypi-attestations`](https://pypi.org/project/pypi-attestations/), which
  downloads the file and its provenance from PyPI and checks both. Install it in
  a virtual environment of its own, so its dependencies stay out of the one
  that tests the release:

  ```bash
  python -m venv verify && . verify/bin/activate  # verify\Scripts\activate on Windows
  pip install pypi-attestations
  for f in sopuli_dba-$V-py3-none-any.whl sopuli_dba-$V.tar.gz; do
    pypi-attestations verify pypi --repository https://github.com/villebase/sopuli-dba "pypi:$f"
  done
  ```
  ```
  OK: sopuli_dba-0.78.0-py3-none-any.whl
  OK: sopuli_dba-0.78.0.tar.gz
  ```

  Then check the GitHub release. It must carry exactly four files: the wheel, the
  sdist, and a `.sigstore.json` bundle for each:

  ```bash
  gh release view "v$V" --repo villebase/sopuli-dba --json assets --jq '.assets[].name'
  ```
  ```
  sopuli_dba-0.78.0-py3-none-any.whl
  sopuli_dba-0.78.0-py3-none-any.whl.sigstore.json
  sopuli_dba-0.78.0.tar.gz
  sopuli_dba-0.78.0.tar.gz.sigstore.json
  ```

  Verify the bundles against this workflow's identity, with the `sigstore`
  package in the same virtual environment:

  ```bash
  gh release download "v$V" --repo villebase/sopuli-dba --dir "release-$V"
  pip install sigstore
  sigstore verify identity \
    --cert-identity "https://github.com/villebase/sopuli-dba/.github/workflows/release-please.yml@refs/heads/main" \
    --cert-oidc-issuer https://token.actions.githubusercontent.com \
    "release-$V/sopuli_dba-$V-py3-none-any.whl" "release-$V/sopuli_dba-$V.tar.gz"
  ```
  ```
  OK: release-0.78.0/sopuli_dba-0.78.0-py3-none-any.whl
  OK: release-0.78.0/sopuli_dba-0.78.0.tar.gz
  ```

  Each file must report `OK`. Releases before 0.78.0 have no assets to check.

  **Anything other than `OK` for either file, or a publisher other than this
  workflow and environment, is a security incident**, not a failed release: a
  file reached PyPI outside the trusted path. Yanking alone is not enough,
  because a yanked file still installs for anyone who pins it. Delete the file
  or the release on PyPI. Check the trusted publishers and the project's owners
  on PyPI, and the `pypi` environment's reviewers here. Then open a draft
  security advisory, as `SECURITY.md` describes for a reported vulnerability.
- Outside the repository, and set up once: the `pypi` environment with required
  reviewers, and a PyPI trusted publisher with owner `villebase`, repository
  `sopuli-dba`, workflow `release-please.yml` and environment `pypi`.
- Every action in every workflow is pinned to a commit SHA, with the tag in a
  comment beside it. Dependabot (`.github/dependabot.yml`) opens one pull
  request a week for the actions, and one for the release tools in
  `.github/requirements/release.txt`. Its commits carry no `Signed-off-by:`.
  The maintainer who merges one adds their own sign-off to the squash commit,
  certifying the change as they reviewed it.
- CodeQL (`codeql.yml`) analyses the Python source and the workflows on every
  pull request, every push to `main`, and weekly, so new queries reach unchanged
  code. `.github/codeql/codeql-config.yml` leaves out `tests/` and `test/`,
  which are not shipped, and says why. CodeQL's findings are code scanning
  alerts in the Security tab. A new alert of high severity or above turns the
  pull request's `CodeQL` check red. Neither `ci ok` nor the ruleset requires
  that check, so an alert is triaged in the Security tab and does not block a
  merge by itself.
- The tier-1 job downloads one named Instant Client release and checks it
  against the SHA-256 Oracle publishes. To move to a new release, take both
  URLs and both hashes from Oracle's download page; the `tier1` job in `ci.yml`
  names it.
- No manual tagging.

## Documentation drift audit

The tests in the `docs` CI job check references, lists, command lines and
markers. They cannot check a sentence such as "no setting can refuse a dry run"
against the code. The drift audit checks those sentences. Sonnet agents read
each area of the documents and the comments in `src/`, check each claim against
the code, and report the claims that are false. The project skill
`.claude/skills/doc-drift-audit/SKILL.md` runs it, and says how to verify and
record the findings.

**Run the audit after every 50 merged pull requests.** One run costs 2 to 3
million Sonnet tokens and 15 to 25 minutes, plus the time to verify and file the
findings. That is too much for every release, because minor releases ship
several times a week and patch releases ship for small fixes. A count of merged
pull requests follows the amount of change, which is what makes text go stale. A
release never triggers the audit by itself.

To see whether an audit is due, count the pull requests merged since the last
one. The last audit is the newest issue titled `docs: drift audit`, or #626 if
there is none:

```bash
gh pr list --state merged --search "merged:>2026-10-06" --limit 100 --json number --jq length
```

Replace the date with the date of the last audit. Each audit is recorded in its
own issue, with the numbers the skill lists, so that the next run can be
compared with it.
