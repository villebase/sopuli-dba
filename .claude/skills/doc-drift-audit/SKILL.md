---
name: doc-drift-audit
description: Audit the documentation and code comments for claims that no longer match the build. Runs the tier-0 doc checkers, then one read-only Sonnet sweep per document area, verifies a sample of the findings by hand, and records the result. Use when asked for a documentation drift audit, or when docs/workflow.md §Documentation drift audit says one is due.
user_invocable: true
---

# Documentation drift audit

The tier-0 tests in the `docs` CI job check references, lists, command lines and
markers. They cannot check a sentence such as "the tool does not retry" or "three
verbs take `--force`" against the code. This audit checks those sentences. A
Sonnet agent reads each document area and checks its claims against the code,
`sopuli --help`, the schemas and the issue states. The main model then verifies a
sample of the findings and records the result.

`docs/workflow.md` §*Documentation drift audit* says when to run it.

Run commands from the project root. Do not prefix them with `cd`.

## 1. Record the starting point

1. Note the time. The record needs the wall time.
2. Note the commit: `git rev-parse --short HEAD`. Audit a clean `main`.
3. Check that the build is installed in `.venv`, because the agents run the CLI
   from there: `.venv/Scripts/sopuli.exe --help` on Windows,
   `.venv/bin/sopuli --help` elsewhere. If it fails, create the environment and
   install into it with its own interpreter: `python -m venv .venv`, then
   `.venv/Scripts/python -m pip install -e ".[dev]"` on Windows or
   `.venv/bin/python -m pip install -e ".[dev]"` elsewhere.

The `pytest` commands below mean that environment's `pytest`. Activate `.venv`
first, or call `.venv/Scripts/python -m pytest` (Windows) or
`.venv/bin/python -m pytest`.

## 2. Run the checkers first

```bash
pytest tests/test_verification_register.py tests/test_decision_register.py tests/test_decision_log.py tests/test_doc_command_lines.py tests/test_doc_lists.py tests/test_doc_sections.py tests/test_doc_symbols.py tests/test_measurements.py tests/test_pending_work.py tests/test_readme_links.py
```

This is the `docs` job in `.github/workflows/ci.yml`. If the list there has
changed, use that list. A failure here is a finding in its own right. Fix it or
file it before the sweep, because the sweep does not repeat these checks.

Then run the checks that ask GitHub for issue states. The weekly `pending-work`
workflow runs them too. Without `SOPULI_CHECK_ISSUES` they skip. In bash:

```bash
SOPULI_CHECK_ISSUES=1 pytest tests/test_pending_work.py tests/test_decision_register.py tests/test_decision_log.py -k "closed_issue or issue_has_a_row or matches_its_issue or closed_decision_issue"
```

In PowerShell, set the variable first:

```powershell
$env:SOPULI_CHECK_ISSUES = "1"
pytest tests/test_pending_work.py tests/test_decision_register.py tests/test_decision_log.py -k "closed_issue or issue_has_a_row or matches_its_issue or closed_decision_issue"
```

## 3. Sweep each area

Start one agent per area in the table below, all in one message so that they run
in parallel. Use `subagent_type: "Explore"` and `model: "sonnet"`. Explore has no
write tools, so a sweep cannot change the tree.

The prompt for each agent is the text of `sweep-prompt.md` in this directory,
with `{AREA}` and `{FILES}` filled in from the table. Read the file and paste it;
the agent cannot read this skill.

| Area | Files |
|---|---|
| config-1 | `docs/design/01-configuration.md`, from the start to the line before `` ## 4. Target templating (`target_sets`) `` |
| config-2 | `docs/design/01-configuration.md`, from `` ## 4. Target templating (`target_sets`) `` to the end, and `examples/*.yaml` |
| output-1 | `docs/design/03-json-output.md`, from the start to the line before `` ### `orphans`, emitted by `vault orphans` `` in §2 |
| output-2 | `docs/design/03-json-output.md`, from `` ### `orphans`, emitted by `vault orphans` `` to the end |
| uc1 | `docs/use-cases/uc-01-app-credential-sync.md` |
| scenarios | `docs/scenarios/*.md` |
| uc2 | `docs/use-cases/uc-02-personal-account-passwords.md` |
| uc3 | `docs/use-cases/uc-03-run-statement.md` |
| uc4 | `docs/use-cases/uc-04-user-provisioning.md` |
| uc5 | `docs/use-cases/uc-05-fleet-reports.md` |
| oracle | `docs/design/02-oracle-privileges.md` |
| measurements | `docs/measurements.md` |
| products-1 | `docs/design/00-principles.md`, `docs/design/02-postgres-privileges.md`, `docs/design/02-mysql-privileges.md` |
| products-2 | `docs/design/02-mariadb-privileges.md`, `docs/design/02-mssql-privileges.md` |
| process | `docs/design/04-testing.md`, `docs/workflow.md`, `docs/maintainer-environments.md`, `test/README.md`, `CONTRIBUTING.md`, `CLAUDE.md`, `.github/copilot-instructions.md` |
| front | `README.md`, `SECURITY.md`, `docs/getting-started.md`, `docs/security-model.md`, `docs/tested-releases.md`, `docs/upgrading.md` |
| local-testing | `docs/local-testing.md` |
| register | `docs/README.md` |
| log-1 | `docs/decisions/log.md`, from the start to the line before `## #892` |
| log-2 | `docs/decisions/log.md`, from `## #892` to the line before `## #1267` |
| log-3 | `docs/decisions/log.md`, from `## #1267` to the line before `## #1500` |
| log-4 | `docs/decisions/log.md`, from `## #1500` to the end |
| adrs | `docs/decisions/adr-*.md` |
| code | module docstrings, docstrings and comments in `src/sopuli/**/*.py` |

Three files are split, because a sweep of a whole one goes shallow. One sweep of
all of `03-json-output.md` checked only about 2 claims per 1,000 words (#1086).
`01-configuration.md` is over 30,000 words (#1359), and `log.md` over 50,000
(#1523). Split each at the heading the table names, so that every audit
compares the same parts. Find the heading's line number before you start, and
tell each agent its range of lines and that another agent covers the rest.
`log.md` grows at its end, so its last part grows. When that part passes 30,000
words, pick a later `## #N` heading, end the part's row at the line before it,
add a row from it to the end, and add the new part to the decision-record note
below.

An area of several files is split by file instead. The products area passed
38,000 words and became `products-1` and `products-2` (#1834). Each agent gets
its files whole, with no line ranges.

Some areas need a note after the file list in the prompt:

- **measurements**: "Check `docs/measurements.md` against the headers of the scripts in
  `sql/oracle/`, `sql/postgres/`, `sql/mysql/`, `sql/mariadb/` and `sql/mssql/` (a Python
  probe's docstring is its header). Dated results are allowed in
  `docs/measurements.md`; do not report them as narration."
- **oracle**, **products-1** and **products-2**: "Dated measurement results quoted from `docs/measurements.md` are
  allowed; do not report them as narration, but check that they agree with
  `docs/measurements.md`."
- **process**: "The sources of truth also include `.github/workflows/*.yml`, the
  compose files in `test/`, `pyproject.toml` and `tests/`."
- **local-testing**: "This page shows the current build, so a sample the build
  no longer prints, or a `schema_version` older than the newest schema of its
  own kind in `docs/schemas/` (run, event or config), is `FALSE`."
- **register**, **log-1**, **log-2**, **log-3**, **log-4** and **adrs**: "Decision records and ADRs record why a decision was made, so
  describing the rejected options is not narration. An ADR's *Context*
  section describes the situation when the decision was made; do not report
  it. Report claims about the current build that are false, and status claims
  (open, decided, built, not built) that disagree with the code or the issue
  state."
- **code**: "A claim is what a comment or docstring says about the code: what a
  function does, who calls it, what it never does, how many of something there
  are. Check each against the code it describes, including callers in other
  modules. Start with the modules that changed since the last audit
  (`git diff --name-only <its commit>..HEAD -- src/sopuli` lists them), then
  cover the rest of the package as far as you can." Fill in the commit from the
  previous record. While an issue for narration in comments is open, also say: "Report
  at most 10 `NARRATION` rows, and spend the effort on kinds 1 to 5."

When a new document appears, add it to the area it fits. Keep each area under
about 30,000 words, because a larger area gets a shallower sweep.

## 4. Verify the findings

An agent can be wrong. It may misread the code, or miss the branch that makes a
claim true. Before anything is filed:

1. Read every `FALSE` finding. Drop one whose evidence does not support it.
2. Re-check at least ten `FALSE` findings yourself, from the code, and spread
   them over the areas. If there are twenty or fewer, re-check them all. Count
   the ones that do not hold. These are the false positives.
3. If more than one in five of the re-checked findings does not hold, re-check
   that area's findings in full before filing them.
4. Look at the `UNSURE` findings. Settle each one, or leave it out of the record.
5. Read the `NARRATION` rows, and drop any that `sweep-prompt.md`'s *What not
   to report* allows. Before the prompt listed them, about 26 of 30 rows were
   of those kinds (#1359).
6. A sample in `docs/getting-started.md` or a scenario, on a page that says
   which capture its samples come from, may be old without being false. Note it
   in the record for a recapture, and do not file it as false.
   `docs/local-testing.md` is not such a page: it shows the current build, so a
   sample there that the build no longer prints is `FALSE`.
7. Compare each area's `CHECKED` count with its size. In the trial, the process
   sweep checked about 8 claims per 1,000 words and the uc2 sweep about 3. An
   area far below 8 had a shallow sweep. Say so in the record, or run that area again.

## 5. File and record

1. File the confirmed findings as issues, one issue per area or per document.
   Each issue names the audit commit and gives every finding as `file:line`,
   the claim, and the evidence. That way the issue does not depend on this
   session. Label each issue `documentation`.
2. File the `NARRATION` findings together in one issue. They break the writing
   rules in `CONTRIBUTING.md`, but they are not false.
3. Open an issue titled `docs: drift audit <date>`, with the record as its body,
   and close it when its findings are filed. The record gives:
   - the commit, the date and the wall time;
   - the number of claims checked, from the agents' `CHECKED` lines;
   - the number of `FALSE`, `NARRATION` and `UNSURE` findings, per area;
   - the number re-checked and the number of false positives;
   - the tokens: the sum of `subagent_tokens` from each agent's completion
     notice;
   - the issues filed.

Compare the numbers with the previous record. The past runs are the issues
titled `docs: drift audit`, and #626, which holds the trial. Where an area was
split since that record, add up the new parts before you compare them with
the old area.
