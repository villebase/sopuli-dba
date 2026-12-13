# sopuli-dba — JSON output contract

This document specifies what the tool writes for programs to read: the run
document (`--output json`), the event stream (`--output jsonl`), and the rules
for text output that keep it consistent with both.
`sopuli/output/` produces them, and CI validates the output against the
published schemas.

Schemas: [`../schemas/sopuli-run-1.118.schema.json`](../schemas/sopuli-run-1.118.schema.json),
[`../schemas/sopuli-event-1.25.schema.json`](../schemas/sopuli-event-1.25.schema.json)
Examples, each from a real run:
[`../schemas/example-creds-check-drift.json`](../schemas/example-creds-check-drift.json),
[`../schemas/example-creds-status-rollover.json`](../schemas/example-creds-status-rollover.json)

---

## 1. Why this is a contract and not just output

Every program that uses this tool reads JSON: the scheduler that alerts on
drift, the CI job that gates a release, a dashboard. Text output is for people
and may change freely. JSON output may not. It is a versioned interface
(invariant 12), and §8 says what may change in a minor version.

These are the three output modes:

| Mode | Shape | Use |
|---|---|---|
| `--output text` (default) | tables, colour when a TTY | people |
| `--output json` | one document on stdout when the run completes | scripts, `jq`, CI |
| `--output jsonl` | one event object per line, streamed as work happens | long runs, live dashboards, log shipping |

`jsonl` and `json` describe the same run. The last event, `run.finished`,
carries the same `summary` and `exit_code` as the `json` document, so a consumer
can use either without a second code path. **Only a verb that streams offers
`jsonl`**. These verbs stream:

- `creds check`
- `creds apply`
- `creds rotate`
- `creds generate`
- `account reset-password`

Every other verb refuses `jsonl` as a usage error. §5 says what is emitted and
why the others refuse.

### Encoding, on every mode

**All three standard streams are UTF-8.** The tool sets this at startup,
whatever the platform's locale and whatever `PYTHONIOENCODING` says.
`00-principles.md` P4 has the reason: redirected stdout on Windows is cp1252,
and there a status glyph crashes the command.

JSON output does not depend on this. `json.dumps` escapes non-ASCII by default,
so the document is ASCII on the wire. The rule is for `--output text`, and for
error and diagnostic messages that carry a server's own wording.

### Hints in text output

A result's `error.hint` says what to do next. In text output a verb's table
carries the error's message, if it shows the error at all, and a column cannot
hold a second sentence. So the emitter prints the hints under the verb's text,
in a block like the notes: each distinct hint once, after every code that raised
it and the targets it was raised on. Some tables show a state and not the error,
so the targets say which rows a hint is for. The emitter adds them, not each
verb, so no verb can leave them out. A declined `account reset-password` prints
its table before it stops, and adds the hints there too.

### Config warnings in text output

The configuration's warnings (`01-configuration.md` §10) are in `diagnostics[]`
on every verb that loads the file. In text output the emitter prints them under
the verb's text, before the hints, in the same kind of block. The config verbs
do not print a copy of their own. `config validate` also counts them in its
summary line, and prints the install warnings in the same block.

Two moments come before the verb's text, and the warnings go to stderr at
each, once per run. Before a confirmation prompt they follow the plan, so the
operator reads them before answering. The text on stdout still carries them,
as it still carries the plan. A run that stops on an error prints no text of
its own, so they go before the error line. The warning can be the reason for
the error: `SOPULI-W051` says the run went to a vault other than the one the
file names. A usage error (exit 2) does not print them, because it is about the
command line and not the file.

```
$ VAULT_ADDR=http://127.0.0.1:8399 sopuli --config sopuli.yaml lock status
1 warning:
  VAULT_ADDR sets the address of vault 'vault-dev' to http://127.0.0.1:8399, not http://127.0.0.1:8200, which vaults.vault-dev.addr declares
    hint: unset VAULT_ADDR if it is left over from other work; to choose the address for this tool on purpose, use SOPULI_VAULT_ADDR or --vault-addr
sopuli: could not reach the store: [WinError 10061] No connection could be made because the target machine actively refused it
  hint: check `addr`, and `tls.ca_file` if the certificate is your own CA
```

```
$ sopuli --config sys.yaml creds apply
...
ACCOUNT          TARGET    STATE  DETAIL
acme_app_user    free-pdb  ERROR  ORA-28009: connection as SYS should be as SYSDBA or SYSOPER
acme_batch_user  free-pdb  ERROR  ORA-28009: connection as SYS should be as SYSDBA or SYSOPER

nothing changed, 2 not confirmed

1 hint:
  ORA-28009 on free-pdb: SYS logs on only as SYSDBA or SYSOPER, and sopuli connects as an ordinary account. Point the target's admin at the service account that sql/oracle/00_install.sql creates. For a trial in a PDB, SYSTEM connects with no setup; it holds far more than the tool needs, so do not keep it
```

`sys.yaml` names `SYS` as the target's admin account.

### Colour

Colour is a property of a run. It is resolved once, and every call site asks
`Emitter.use_color()` for the answer. These rules apply in order, and the first
that matches decides:

| # | Rule | Result |
|---|---|---|
| 1 | `--output json` or `jsonl` | never coloured, whatever else says |
| 2 | `--color never` | off |
| 3 | `--color always` | on |
| 4 | `SOPULI_NO_COLOR` or `NO_COLOR` set and not empty | off |
| 5 | `TERM=dumb` | off |
| 6 | stdout is not a TTY | off |
| 7 | Windows console where VT mode cannot be enabled | off (P4's plain fallback) |
| 8 | otherwise | on |

These parts of the table are decisions:

- **An explicit flag beats the environment** (rules 2 and 3 come before 4). In
  P3 the command line outranks the environment. It is also why `--color always`
  exists: a CI job whose log viewer shows ANSI colour has no TTY, so
  autodetection would remove the colour that was wanted. This does not break
  invariant 10. That ratchet is for safety settings, and red text is not less
  safe.
- **`--output json` always wins** (rule 1 comes before 3). The document is a
  versioned contract (invariant 12), and a consumer must never have to remove
  escape sequences before parsing it.
- **"Set and not empty"** follows no-color.org, so `NO_COLOR=0` also turns
  colour off. The variable being present is the signal. Reading `0` as "colour,
  please" would break every program that follows the convention.

When colour is off, the serialiser removes escape sequences. Call sites do not
avoid them. This is the same shape as redaction, for the same reason: a
guarantee held in one place cannot be lost by a call site that forgot, and a
vendor message can arrive with escapes already in it.

**Control characters are shown, not sent** (#859). Text output carries strings
from outside the tool: ORA- messages, vault error bodies, lock holders. A
terminal acts on a control character in them. An OSC sequence sets the window
title, a lone `\r` lets the next text overwrite a row, and `\b` deletes what was
printed, and conceal (`ESC [ 8 m`) hides every row after it. So the serialiser
shows every C0 and C1 control character and DEL as visible text, such as `\x1b`
or `\r`. The only escape sequences it writes as escapes are the palette's own:
kept where colour is on, removed where it is off. Any other escape sequence is
shown either way, so turning colour off does not hide one that came from
outside. A server message that uses one of the palette's own sequences cannot
be told apart from the tool's, so it is treated as the tool's. Those sequences
only set a colour, bold or dim, so the most such a message can do is colour
itself. Line breaks and tabs are kept, and `\r\n` becomes a line break. The
Unicode line and paragraph separators, the bidirectional marks, overrides and
isolates, and the zero-width and invisible characters are shown as `\uXXXX`.
Backslashes are not doubled, because paths and DSNs carry them: the guarantee is
that no character acts on the terminal, and the JSON document has the exact
text. A table cell shows line breaks and
tabs too, because one would start a row the table never laid out. The run-level
error line, the plans and questions a command prints to stderr before a prompt,
and the `--debug` lines get the same treatment. JSON output is not changed: the
encoder escapes control characters itself, and the document carries the server's
text exactly.

### Progress

A spinner on **stderr** is the tool's only progress indicator. Two call sites
turn it on:

- `_read_documents` in `sopuli/cli.py`, while a verb reads a document from a
  vault. `creds apply`, `creds rotate`, `creds finish-rollover` and
  `creds status` all read through it.
- `waiting` in `sopuli/store/waiting.py`, while an OCI store waits for a secret
  to finish updating after a write, about 20 seconds. The store writes to no
  stream, so the CLI hands it the spinner for the length of a verb.

**Other reads of the vault do not animate.** `creds check` reads through
`_stored_credential`, and `creds generate` calls `store.read` directly where it
needs a document's current version for a compare-and-set. Turning the spinner
on at named call sites, not everywhere, keeps "which operations count as slow"
a decision that someone makes in a diff. Adding another call site is another
such decision.

`Emitter.spinner()` decides whether the spinner runs, as `Emitter.use_color()`
does for colour, so no call site works it out for itself:

| # | Rule | Result |
|---|---|---|
| 1 | `--output json` or `--output jsonl` | never, whatever else says |
| 2 | stderr is not a TTY | never |
| 3 | `--debug` | never |
| 4 | otherwise | animate |

These parts of the table are decisions:

- **No flag turns the spinner on.** `--color always` exists because a CI log
  viewer with no TTY can still show colour. Nothing shows a carriage-return
  animation usefully in a log file: a `--spinner` flag would only let somebody
  write about 12,000 characters of `|/-\` into 30 seconds of nightly log. So
  there is no flag, no `SOPULI_SPINNER`, no precedence rule, and nothing in the
  settings registry.
- **`--output json` and `--output jsonl` turn it off, although the spinner
  never writes to stdout.** Rule 1 is not the same as rule 2. stdout is the contract (invariant
  12), and a scheduler often captures `2>&1`, which would put spinner frames
  ahead of the document. So the animation is turned off at the source.
- **Colour settings do not apply to it, and neither does `NO_COLOR`.** The frames
  are four ASCII characters and a carriage return, with no escape sequence. A
  `NO_COLOR=1` run writes the same bytes as an ordinary one.
- **It must never run while anything else writes to stderr.** The plan preview
  and `click.confirm` both write to stderr on purpose (§6, and
  `00-principles.md` P3). A spinner frame written over a prompt leaves the
  operator looking at a spinner while the process waits for an answer to a
  question that is no longer on screen. So a spinner wraps one call, not a whole
  verb, and that call is one the store layer serves without printing anything.
  Rule 3 follows from this: debug lines go to stderr while the call runs.

### Debug output

`--debug` writes what happened inside a run to stderr. Each line starts with
`sopuli: debug:`, then the seconds since the run started and the part of the
tool that wrote it. This sample is from `sopuli config validate --debug
--profile scheduled --config sopuli.yaml`, where the profile sets `output: json`:

```
sopuli: debug:   0.079s run: sopuli 0.63.0, Python 3.13.12, Windows-11-10.0.26300-SP0
sopuli: debug:   0.079s run: command config.validate
sopuli: debug:   0.088s run: config sopuli.yaml
sopuli: debug:   0.088s run: setting output = 'json' from profiles.scheduled.output
sopuli: debug:   0.088s run: setting profile = 'scheduled' from --profile (verb)
```

When an exception ends the run, debug output also writes its traceback, indented
under the line that names it. The message on stderr has no traceback. Each
cause in the chain is shown by its type and its frames, never its message,
because a cause's message may hold a secret: an httpx error's message holds the
request URL, and a webhook URL can hold a token. An error that a verb reports
as a finding for one target does not end the run. Debug output writes its
traceback where the finding is made, under the area `finding`.

Each part of the tool writes these lines:

- **`run`**: the version of the tool and of Python, and the platform. The
  command, the config files, and each setting that does not have its built-in
  value, with where it came from. An exception that ends the run, as above.
- **`finding`**: an error that the tool reports and that does not end the
  run, as `finding from` and the error's type, with its traceback. Examples
  are a finding for one target, a warning before the run, a reset record that
  could not be written, and a step after a failed change that could not be
  done, such as a password policy not set back. For `doctor`, it is also a
  driver it cannot import, or whose report about the client fails.
- **`oracle`**: each connection, with the target and the user. Each statement
  the driver sends, on one line, with the time it took. The capabilities the
  probe found. Each verification login and its result. A statement that carries
  a password is written in its redacted form, `IDENTIFIED BY ***`. A bind is
  written by its name, never its value. A statement the server refuses is
  written with the code it answered, such as `answered ORA-00942`. That is not
  always a failure: a capability probe reads `ORA-00942` as an absent
  capability, and the scope line after the probes says what it concluded. The
  server's message reaches the operator in the error.
- **`postgres`**: each connection, with the target, the user and the time it
  took, or the code it failed with. The scope the session found. Each
  verification login and its result. Each `ALTER ROLE` the server accepted,
  with its verifier written as `<SCRAM-SHA-256 verifier>`. It does not write
  a refused `ALTER ROLE`, or the other statements it sends.
- **`mysql`** and **`mariadb`**: each connection, with the target, the user
  and the time it took, or the code it failed with. The server the session
  found, with its encryption. Each verification login and its result. Each
  change the server accepted, named by what it did, such as `password set` or
  `ACCOUNT LOCK`, with the account and the target. Never a statement: a
  statement carries the hash or the plugin's value.
- **`mssql`**: each connection, with the target, the user and the time it
  took, or the code it failed with. The instance the session found, with its
  version, open mode and encryption, and its host's platform. The guardrail
  catalog's read, `complete` or what it could not read. The password value's
  version and the check's answer, and a failure to end the check's
  transaction. For `doctor --check-privileges`, an `msdb` the tool login
  could not read; for `report privileges`, each database it could not enter.
  Each verification login and its result. Each change the server accepted,
  named by what it did, such as `set the password value` or `DISABLE`, with
  the login and the target. Never a statement: a statement carries the
  password value.
- **`plan`**: why a unit is in the run or not. Each declared target that a
  selector left out, and each account left out on a target that stays, with the
  flag that left it out, such as `--select`, `--account` or `--repair`. Each
  account that `--max-age-days` did not select, with the reason. Each unit a
  verb did not change, with its state and the reason. Such a unit is "left
  alone", for example because the database already accepts the vault's
  `current`, or because the guardrails skipped it. A unit in the `ERROR` state
  is "not acted on" instead, because the run reports it as a failure. One case
  is an account that `creds apply` was given by `--account` and the guardrails
  refused.
- **`vault`**: each request, with its method, path, status and time. Never a
  body, a header or the query string: a body can hold a password, and a header
  holds the token. A path names where a secret is kept, as the config does.
- **`yopass`**: each request to the Yopass server, with its method, path, and
  status or the error it failed with, and its time. Never a body: the body
  holds the encrypted password.
- **`onepassword`**: each call to 1Password's SDK, by what it does, with `ok`
  or the type of the error it raised, and its time. Never what it sends or
  gets back.
- **`webhook`**: the host only. The rest of a webhook URL can be its token.

These lines are selected from `sopuli creds rotate --confirm --debug` against
the tier-1 stack, part way through the first account. The run prints a line
for every query, and most are left out here:

```
sopuli: debug:   1.780s oracle: connect to free-pdb as SYSTEM in 0.057s
sopuli: debug:   1.782s oracle: call dbms_session.set_identifier in 0.002s
sopuli: debug:   1.790s oracle: select version, version_full from v$instance in 0.001s
sopuli: debug:   1.808s oracle: free-pdb is pdb, FREEPDB1, 23.26.3.0.0, READ WRITE; capabilities account_lock_state, expire_on_reset, expire_password, offline_verify, password_reuse_policy, password_rollover, profile_management, role_lookup
sopuli: debug:   2.882s oracle: login as ACME_APP_USER: fail in 1.046s
sopuli: debug:   2.886s vault: GET /v1/kv/data/locks/acme/dev/acme: 200 in 0.003s
sopuli: debug:   2.888s oracle: select username from dba_users where username = :name (binds :name) in 0.003s
sopuli: debug:   2.908s oracle: ALTER USER "ACME_APP_USER" IDENTIFIED BY *** in 0.017s
sopuli: debug:   2.985s oracle: login as ACME_APP_USER: pass in 0.052s
```

These lines are from a second `sopuli creds apply --confirm --debug`, after the
first one set both passwords:

```
sopuli: debug:   0.917s plan: acme_app_user on free-pdb left alone: IN_SYNC, the vault's password is already accepted; nothing to change
sopuli: debug:   1.029s plan: acme_batch_user on free-pdb left alone: ROLLOVER_ACTIVE, the vault's password is already accepted, and a rollover window is open: the previous password still works too
```

The Oracle client has tracing of its own, which the tool does not control and
which can record the password.
[`02-oracle-privileges.md`](02-oracle-privileges.md) §4 has the warning.

- **Debug output is not part of the contract.** Invariant 12 covers stdout. A
  debug line may change in any release, and a script must not parse one, so a
  new debug line is not a schema change.
- **It goes to stderr in every output mode.** Under `--output json`, stdout still
  carries one document. A consumer that captures `2>&1` and passes `--debug`
  gets debug lines ahead of the document, because it asked for both.
- **Redaction holds** (§4). The debug formatter is a serialiser like the JSON
  one, so a secret renders as `***`.
- **Only the tool's own records are printed.** The handler is on the `sopuli`
  logger, which does not propagate, and never on the root logger. A library's
  records are not printed: httpx logs each request URL at INFO, and a webhook
  URL can hold a token.
- **It is a flag and nothing else.** There is no environment variable and no
  config key, so a config cannot turn it on for runs nobody watches.
  [#629](../decisions/log.md#629) has the reasons.

### What colour is allowed to mean

These rules bind the text renderer that
[ADR-003](../decisions/adr-003-text-tables.md) chose.

**The colours map onto the JSON vocabulary**: `state`, `by_state`, `drift`,
`unverifiable`, `failed`, and the `state` enum in the run schema. The text view
and the JSON view must not be able to describe one run differently. A separate
set of visual categories would be a second vocabulary, and the two would drift
apart.

`sopuli/output/palette.py` holds the roles. The rule applies to every view,
including `config show`, which has no states: there it applies to the fields
its `config` section emits.

<!-- checked-list: state-roles -->
| Role | What it marks | The field behind it |
|---|---|---|
| `heading` | a section name, a column heading | structure, not data |
| `muted` | the `-` standing in for a value that is not there | any nullable field |
| `notable` | an overridden target, a `non_production` store, a warning | `overridden`, `non_production` |
| `production` | the `prod` environment wherever it appears | `environment` |
| `good` | a state a reader can stop reading at | `state` = `IN_SYNC` |
| `attention` | something true that a person has to act on, the run being fine | `state` ∈ `DRIFT`, `PENDING_APPLY`, `ROLLOVER_ACTIVE`, `VAULT_ONLY`, `RESET`, `COMMITTED`, `CREATED` |
| `bad` | the tool could not do the job, or the estate is not in a state it can | `state` ∈ `ERROR`, `ACCOUNT_MISSING`, `LOCKED`, `EXPIRED`, `REPORT_PROBLEM`, `PROFILE_MISSING`, `GUARD_FAILED` |
| `inconclusive` | no answer, and the absence is the finding | `state` ∈ `UNVERIFIABLE`, `SKIPPED`, `DECLARED`, `NOT_CHECKED`, `NO_RULE`, `UNDECLARED`, `REPORT_OK`, `READ`, `ROLLED_BACK`, `NOT_ATTEMPTED` |

The same roles also colour a second vocabulary, the health of a store or an
install. There is no separate palette for it:

| Value | Role | Why |
|---|---|---|
| `vaults[].status` = `ok` | `good` | |
| `= degraded` | `attention` | it **answered** and cannot serve; the reader goes to the vault |
| `= unreachable` | `bad` | nothing answered; the reader goes to the network |
| `install.backends[].status` / `install.drivers[].status` = `not_installed` | `attention` | there is a `pip` line under the table |
| `= not_implemented`, nothing configured | `muted` | a backend or driver the build has no module for; colouring it would make every `doctor` look broken |
| `= not_implemented`, something configured | `bad` | the run's actual failure, exit 9, and no install fixes it |
| `targets[].reachable` = `false` | `bad` | |

Each of these is a field the JSON already carries, so the two views still
cannot disagree.

**Two rules that can look inconsistent:**

- `IN_SYNC` is coloured and `reachable: true` is not. A result state is one of
  many, with no normal value, so cyan says "this row is done". Reachability has
  two values and one of them is almost always true. Colouring the common value
  would make the rare `no` look ordinary again. `config show` colours `prod`
  and no other environment for the same reason.
- `not_implemented` is the only status whose role depends on another column.
  Unconfigured, it means nothing to this run. Configured, it is why the run
  exited 9. Every backend and driver in this build has its module, so no row
  reports it today.

`wallet_view` and `constraints_view` stay plain on purpose. They show prose and
key-value blocks, not tables, so there is no column to scan, and colour would
only decorate a sentence. Both carry diagnostic codes for a program that needs
to branch. Their module docstrings say so.

**`role_for_state` in `sopuli/output/palette.py` is the one function that gives
a state its role.** Every view calls it. Views that each keep their own subset
of the enum drift apart: `check` colours `DRIFT` and `apply` does not, `apply`
colours `ERROR` and `check` does not. One state then gets different emphasis
depending on the verb, which is what the roles exist to prevent.

These properties of the palette are decisions, not taste:

- **Converged is cyan, not green.** A deuteranopic reader cannot tell green
  `IN_SYNC` from yellow `DRIFT`, and that is exactly the distinction this tool
  exists to report. So the usual traffic light is the wrong palette here. Red
  stays for `bad`, where it is close to universal. `tests/test_palette.py`
  asserts that the three roles that must never look alike are distinct.
- **Inconclusive is dim, not coloured.** A row that says nothing must not
  compete with a row that says something, and must not read as good or bad.
  This also makes the palette usable in `creds status`, whose ordinary row is
  `UNVERIFIABLE`: the whole column recedes.
- **The grouping is not the exit code's grouping.**
  `sopuli.check.is_inconclusive` counts `ACCOUNT_MISSING`, `LOCKED` and
  `EXPIRED` as inconclusive, correctly: none of them says anything about the
  password. For a colour that is the wrong question, because a locked account is
  news. So those three are `bad` in the palette and inconclusive in the summary.
  A reader can see a red `ACCOUNT_MISSING` row above a `1 unverifiable`
  counter. The two answer different questions; they do not contradict each
  other.

**Colour never carries meaning alone.** Drift has its own exit code (3) because
schedulers alert on it. A person needs that distinction without colour too,
from a word or a symbol, with colour only reinforcing it. So the `NO_COLOR` view
loses nothing. This is the accessibility floor.

Every role decorates a word that is already on the line, such as `prod`,
`override`, `non-production` or `-`. So the guarantee holds by construction.
`tests/test_cli_smoke.py` checks the strong form of it end to end: with the
escapes removed, `--color always` output equals `--color never` output byte for
byte.

**The tool's own text is ASCII.** `tests/test_cli_smoke.py` checks this across
the whole command tree. It keeps decoration deliberate: box drawing, status
glyphs and other non-ASCII presentation belong to the text renderer, where the
choice is made once and can be switched off. They do not belong in a message
because someone typed a nicer dash. Text from outside the tool, such as an
account name, an `ORA-` message or a vault path, passes through unchanged. The
UTF-8 streams make that safe.

---

## 2. The run document

This sketch shows the run document's shape:

<!-- checked-list: run-document -->
```
{
  schema_version, tool, command,
  invocation { correlation_id, started_at, finished_at, duration_ms, actor,
               dry_run, profile, config_files[], selection, options },
  config     { sources[], resolved, declared | targets[] + bindings[] },
  policy     { name, length, charset, first_char, require, limit, samples[] },
  plan       { units[], shared_secrets[], confirmation_required, blast_radius },
  lock       { mode, held[], found[], broken, denied },
  orphans    { listed[], prefix, listed_paths, found[] },
  results    [ { account, target, scope, secret, state, delivered, handover,
                 audited, audited_detail,
                 account_status, changed, actions[], verification, rollover,
                 password_age_days, started_at, duration_ms, error, warnings[],
                 overridden[], redraws, kind, findings[], failed_logins,
                 privileges, history, failed_logins_reason, missing_profile,
                 expected_by[], declared_by, reset_at, columns[], rows[],
                 row_count, truncated, outcome_unknown,
                 provision_findings[] } ],
  targets    [ { target, reachable, scope, asserted, duration_ms, privileges,
                 error, warnings[] } ],
  install    { backends[], drivers[] },
  wallet     { required_by[], tns_admin, directory, from_sqlnet, readable,
               files[], unreadable[], auto_login, insecure[] },
  keyring    { service, backend, problem, hint,
               entries[ { entry, required_by[], present, problem,
                          action, applied } ] },
  vaults     [ { vault, type, status, detail, version, authenticated, skew_ms,
                 error, … } ],
  constraints { source, max_password_bytes, character_set, strictest_target,
                targets[], accounts[] },
  statement  { text, kind, fingerprint },
  summary    { total, ok, changed, unchanged, drift, unverifiable, skipped,
               not_declared, failed, by_state },
  diagnostics[],
  error      { category, message, hint },
  exit_code
}
```

`tests/test_doc_lists.py` checks the top-level keys and the `results[]` keys of
this sketch against the schema. The other objects are abridged.

**No verb emits `results[].scope` today.** The schema has it, so a later verb
may fill it without a major version. `doctor` reports what a target's session
described in `targets[].scope`, and that is the only scope a run document
carries. Neither example therefore has `results[].scope`.

The two examples cover different parts of the document. Both have `plan`.
`creds check` shows drift and verification. `creds status` shows
`results[].rollover`, a per-row warning (`SOPULI-W013`, a password in its grace
period) and an entry in `diagnostics[]`.

**`creds status`'s `results[].rollover.supported`** says whether the target has
rollover at all (`password_rollover`). It is `false` on PostgreSQL, where the
ROLLOVER column prints `not supported`, and absent where the scope could not be
read. Without it, `active: false` with `profile_rollover_time: null` would mean
"this profile grants no window" and "this product has none" alike (#1072).

**`results[].rollover.active` is absent where the tool cannot read it**, from
run schema 1.75 (#1254). On MySQL a retained old password is in a column the
tool account never reads, so `creds status`, `creds apply`, `creds rotate` and
`creds finish-rollover` leave `active` out unless the run itself retained or
discarded the old password. Absent means unknown, not `false`: a consumer that
asks whether an old password may still work treats a missing `active` as
"maybe". `supported: true` beside it says the target has rollover. In `creds
status`, a row whose driver did not report the window and whose scope could not
be read has no `supported` and no `active`: nothing rules a window out.

**The two `summary` blocks count `ok` differently.** In `check`, `ok` counts
the rows it confirmed. `status` never logs in, so none of its states means
healthy, and `ok` counts the rows with nothing to report. In the `status`
example the row with an open rollover window is `ok`, and the row in its grace
period is counted in `unverifiable`, because a grace period is a finding.

The sections below explain the parts that encode a decision.

### `diagnostics`

`diagnostics[]` holds run-level findings: things the run reports and did not
refuse to run over. A config warning (`01-configuration.md` §10) is one, because
it belongs to no single target. Every command that loads a config emits its
warnings, including `config show` in both views and `config validate`. The
command handler adds them as soon as the file has loaded, not each verb, so a
run that fails after that carries them too. They come after the
notes on settings the ratchet refused, and before anything the verb adds. A warning
that reached only the text output would be invisible to the scheduler, which is
the reader that most needs it.

Each entry has a `level`: `info`, `warning` or `error`. §3 lists the codes. A
run with nothing to report omits the key; it does not emit an empty array.

### `config`, emitted by `config show`

`resolved` tells the two views of one file apart:

- **`resolved: false`** carries `declared`, the merged config document as
  loaded. The schema leaves it untyped on purpose. It is the user's YAML after
  `--config` layering, and reshaping it would answer a different question.
- **`resolved: true`** carries `targets[]` and `bindings[]`. `targets[]` is the
  expanded estate, with labels, provenance, and whether anything manages each
  target. `bindings[]` has one row per account per target, with its secret ref.

**`config.targets[].safety` is the block in force for that target.** It is the
result after a target set's template and its `overrides:` entry are ratcheted
together, not the flattened value the config model carries. The two differ where
an override asks for less than its template: there the flattened value is the
target layer's literal statement, and no run reads it. A document that said
`readonly: false` for a target the tool then refuses to change would be the
failure this property exists to remove. It does **not** fold in `defaults`, a
profile or a group. None of those is a property of a target, and folding them
would make one object's answer depend on four sources while hiding which.
`config.declared` carries every block as written, and the text view's `safety`
section lists each by the key that writes it.

`safety.delivery` is a sub-block, holding `allowed_methods`: the delivery
methods left after this target's own block and any template or `overrides:`
entry are intersected. The resolved view nests along every separator in a
setting's name, so a later sub-block needs no change to the view or the schema.
`allowed_methods` is never an empty array: two layers with no method in common
are refused at plan time (`01-configuration.md` §9), so the tool never produces
an empty list.

**`config.targets[].postgres` is how the run connects to a PostgreSQL target**:
`database`, `sslmode` and `sslrootcert`, with the defaults filled in where the
file wrote no key, and after any `overrides:` entry. A target that wrote no
block still connects with `verify-full`, and the document says so. It is null
on every other type. From run schema 1.61.

**`config.targets[].mysql` is how the run connects to a MySQL target**:
`ssl_mode` and `ssl_ca`, filled in and resolved the same way. A target that
wrote no block connects with `VERIFY_IDENTITY`. It is null on every other type.
From run schema 1.72.

**`config.targets[].mariadb` is how the run connects to a MariaDB target**: the
same keys as `mysql`, filled in and resolved the same way. It is null on every
other type. From run schema 1.77.

**`config.targets[].mssql` is how the run connects to a SQL Server target**:
`encrypt`, `trust_server_certificate`, `host_name_in_certificate` and
`server_certificate`, filled in and resolved the same way. A target that wrote
no block connects with `encrypt: mandatory`. It is null on every other type.
From run schema 1.105.

**`config.targets[].managed` says whether an application binds an account on
the target, and `config.targets[].personal_accounts` whether a
`personal_accounts:` entry selects it.** A target where both are false is one
nothing manages, and the text view lists it as "managed by nothing". A CDB root
that only personal accounts reach has `managed: false` and
`personal_accounts: true`. A `profile:` or `role:` entry with the default
`targets:` selects every target, so it marks every one, whether or not an
account there matches: which accounts match is a fact about a database, and
`config show` describes the file. `personal_accounts` is from run schema 1.78.

A binding's `secret` is the ref **as written**, a string that round-trips
(`01-configuration.md` §7), so it matches the config file by eye. The structured
form is `plan.units[].secret`, which does a different job: it addresses a
specific version at a specific moment, and this records what the file says.
Neither ever carries a value.

#### `config.vaults[]` — which store, at which address, from which layer

`config.vaults[]` answers "which vault will this run talk to, and which layer set
its address?" It is in both views, because neither view carries it otherwise:
`declared` has the address the file wrote, and `resolved` reports targets and
bindings, not stores. `doctor`'s `vaults[]` has no `addr` either.

This is one entry, from a run with `--vault-addr` set:

```json
"vaults": [
  {
    "name": "vault-dev",
    "type": "hashicorp",
    "settings": {
      "addr": {
        "value": "https://standby.example.com:8200",
        "source": "cli",
        "source_detail": "--vault-addr"
      },
      "kv_version": {
        "value": 2,
        "source": "object",
        "source_detail": "vaults.vault-dev.kv_version"
      },
      "mount": {
        "value": "kv",
        "source": "object",
        "source_detail": "vaults.vault-dev.mount"
      }
    }
  }
]
```

You cannot report where `addr` came from without reporting what it is, so each
entry carries the value with its provenance.

An OCI store has no `addr`. From run schema 1.65, its `settings` carry
`vault_id`, `compartment_id`, `key_id` and `region` instead, which only the declaration can set, so their
`source` is always `object`. The text view prints them whole under the table,
one to a line, because an OCID is longer than the `ADDRESS` column.

A `file` store's `settings` carry `addr`, its file. From run schema 1.91, they
also carry `identity`, `recipients` and `max_versions` where the store's entry
writes them (#1429). Only the declaration can set these, so their `source` is
always `object`. `identity` is an object, as the config file writes it, such as
`{"env": "SOPULI_FILE_IDENTITY"}`: it names where the identity comes from,
never its value. `recipients` is an array. An unwritten `max_versions` is
absent, as any key no layer wrote is, and the store keeps 10. The text view
prints these keys under the table as the OCI keys are: the identity as where it
comes from (`env SOPULI_FILE_IDENTITY`), each recipient on a line of its own,
and `max_versions` with `(default)` when the file does not set it (#1372).

A `settings` entry has the **same shape** as an `invocation.options` entry. The
schema has one `$defs/resolved_setting` that both use: it is one question about
one resolver, and a second shape for it would be two things a consumer must
learn for one fact. `source_detail` is a location, never a value, by that
definition's own contract.

**Store settings are not in `invocation.options`.** `RESOLVED_SETTINGS` excludes
a store's keys, because they describe a store and not a run, and
`sopuli/invocation.py`'s `_wired()` raises on a name that is not listed. That
guard is right. Sharing the shape is not sharing the section.

These properties of the object are decisions:

- **It is always emitted, `[]` included**, as `install` is. Every estate that
  does anything has stores, so an empty array is a real answer here.
- **Only `name` and `type` sit beside `settings`.** Both are the store's
  identity, and neither can be layered: a store that is HashiCorp from a laptop
  and OCI from CI is two stores ([C13](../decisions/log.md#c13)).
  `non_production` and `locking` are absent: both are guardrails set only by
  declaration, and `declared` carries them as written. The verbs that take a
  lock, and `lock status` and `lock break`, report the second as `lock.mode`.
  Adding either later is a minor change.
- **A key that no layer wrote is absent**, not `null`. A store with no namespace
  has no provenance for one, and a `null` would invite a consumer to branch on a
  field that is almost always empty.
- **`auth:` is not in `settings`.** A layer replaces it whole; it is not
  resolved key by key, so no layer won a key and there is no `resolved_setting`
  to emit. A file store's `identity` is in `settings` although it also names
  where a secret comes from: it is one key that only the declaration sets, and
  a MaterialRef holds a source and a location, never a value, so §4's redaction
  rule still holds by structure.

The JSON carries the provenance whether or not `--explain` was passed, unlike the
text table. There is nothing to filter: no `vaults.*` setting has a built-in
default, so every key reported is one that some layer wrote. That is the filter
`invocation.options` applies and `--explain` lifts.

### `policy`, emitted by `policy sample`

The section holds the policy as declared, and one entry per sample. Each entry
says how many characters the sample has, how many bytes in the encoding it was
measured against, how many of each character class, and whether it satisfies
the policy it was drawn from.

**A sample object has no value property**, just as `secret_ref` has none.
`policy sample --reveal` prints passwords to a terminal for a person to look at.
It is refused with `--output json`, because JSON is what gets captured and
shipped to log aggregation. The schema has nowhere to put a password, so the
refusal is a property of the format, not a promise.

`compliant` is always `true` for a generated sample. It is reported anyway,
because `false` would mean that the generator and the validator disagree. One
predicate serves both (`01-configuration.md` §8).

### `error`, when the run failed as a whole

The run-level `error` is not `results[].error`, which is one target failing in a
run that otherwise worked. The run-level one is present when there is no
per-target work to report: the configuration could not be read, or something
failed before the first target was touched. It is what makes exit 9 and exit 1
answerable from the document alone.

It has **no location field**. A config error's file and key path go inside
`message`. `hint` has its own field and is not repeated in `message`. The
category comes from the exception itself. The output boundary does not infer
one from a Python type, because that mapping is the first to go wrong when
someone adds a subclass.

**A driver error carries its own category.** A capability refusal has
`category: "capability"`, exit 5, and the capability's name in
`target_capability`. That is invariant 4's distinct exit code, and the field a
consumer branches on, so it does not have to parse the name out of the message.

**A PostgreSQL error's `code` is its SQLSTATE**, and `message` is the server's
message with that code in front, because a PostgreSQL message never contains
its own code. `28P01`, a wrong password, and `28000`, a login the server refused
for another reason, are `authentication`, exit 6. `3D000`, a database that does
not exist, is `config`, exit 9. Any other code in class `08`, or in `57P`, the
server ending the session, is `connectivity`, and any other code is `database`. libpq reports a failed connection with no
SQLSTATE, so the driver reads the server's English message for `28P01`, `28000`
and `3D000`. It reports any other failed connection as `08001`, and a failure
on an open session as `08006`. `docs/README.md`, `pg-connect-sqlstate`, has
what was measured.

**`retryable` reports that the same call may succeed later.** It is not an
instruction to retry, and sopuli itself never retries on it. The driver sets it
only for a vendor code it has a row for: `true` for a listener that is down
(`ORA-12541`) or a PDB that is closed (`ORA-01109`), and `false` for the other
rows, such as a refused login (`ORA-01017`). Otherwise the field is absent: for a
code the driver places only by its family, such as an unnamed Oracle Net code,
and for an error with no vendor code, such as a vault failure or a refusal the
tool made itself. Absent does not mean `false`. `false` would claim that
something looked at the error and decided. The field means the same in
`results[].error`, `targets[].error` and the run-level `error`. Run schema 1.35
is the first that emits it.

**`target_capability` holds a name, never a sentence.** Most names are about a
target. `creds check --method hash|both` adds names about an account:

- `verifier_12c`: the account has no 12C verifier;
- `verifier_12c_format`: a `T:` or `t:` token is in a format never measured;
- `verifier_charset`: the database character set cannot hold the vault value;
- `verifier_container`: the container read cannot be shown to hold the
  account's verifiers. Either the account is common and the target is not
  `CDB$ROOT`, or the tool could not tell: the container was not resolved and
  the name starts with `C##`, or whether the account is common could not be
  read.

`error.hint` names the account, because per-account detail goes there.
`encrypted_connection` is about a connection: `safety.require_encryption`
requires one and the target's is not encrypted, or its encryption could not be
read (#857). Its `error.hint` names the key that required it.
`offline_verify` is the probe's name for a `SYS.USER$` that this session cannot
read. On Autonomous Database its hint says that no account there can read it,
and does not advise a grant nobody there can make.

**A pre-flight refusal** has the `category` of the problem that stopped it:
`connectivity`, `authorization`, `config` or `database`. `config` is a profile
the policy assigns that the database does not have. `message` gives the number of
findings over the number of targets and names the first. Each finding is a
`diagnostics[]` entry with its `target`, and its `account` where the check is
about one. The findings have no diagnostic code: §3's rule is that a code exists
for what the exit code cannot tell you, and here `category` already carries the
branch. A `warning`-level finding is one the survey could not establish, such as
an unreadable privilege audit. It did not refuse, and it appears on runs that
went ahead.

**A rotation reports both phases in one `results[]`.** `creds rotate` runs the
steps of other verbs and reuses their entries; it does not add a third shape.
The staging write (UC-1 §8 step 4) produces `generate`'s entry, with its
`vault_write_pending` action. Steps 5 to 7 produce `apply`'s entry, with
`password_set`, the two `verify` actions and `vault_promote`. So an account that
the run rotated appears twice, once per phase, which matches the two writes it
made.

**A shared password has an entry per binding.** One account on several targets
with no target label in its ref holds one password (`01-configuration.md` §7).
`creds generate` and `creds rotate` draw it once and write it once, and
`results[]` still has one entry per target, as `apply` and `check` do. Every
entry names the same `secret` and `version`, and `summary.total` counts the
entries. The run sends one `password.generated` event for the password, not one
per target. The text output gives the password one row and counts it once.

`rotate` adds no fields. Its own diagnostic is `SOPULI-W012`, UC-1 §8 step 8,
and with `--finish-rollover` it can raise `SOPULI-W043` (below).
When `--max-age-days` narrows a run, `summary.total` shows it; there is no
member for it. An account the age filter left alone is one this run did not act
on. A fourth state for it would put "not attempted" in the same vocabulary as
"attempted and unverifiable".

**An account a guardrail refused is `SKIPPED`, with its reason.** `SKIPPED` is
the schema's word for something the tool declined to do, as against something it
tried and could not do; `creds finish-rollover` uses it the same way. It is not
a failure, and in every verb but one it does not make the run partial: the exit
code ignores it. `02-oracle-privileges.md` §4 has the reasoning: the run was
never going to act on that account, and a nightly rotation that exited 4
forever because one account holds `DBA` would be more disruptive than the
mistake the guardrail catches. The one verb is `creds finish-rollover` on
MariaDB, whose close sets a password and so runs the account checks. A close
they turn away leaves the old password working, and a MariaDB window never
elapses, so the run exits 4 and `SOPULI-W043` names the account
([#1352](../decisions/log.md#1352)). `creds rotate --finish-rollover` closes
the window the same way, and a close the checks turn away also makes it exit 4
with `SOPULI-W043`. Its row keeps the state of the change, not `SKIPPED`.

### `invocation.selection`

`invocation.selection` records what the run was narrowed to, as the selectors
were given, not as they resolved. The resolved answer is `config.targets[]` or
`results[]`. Having both is what makes a filtered run auditable.

The members are `applications`, `accounts`, `targets`, `groups` and `select`.
They come from `--application`, `--account`, `--target`, `--group` and
`--select k=v`. `vault orphans` adds `vaults`, from `--vault`, from run
schema 1.58 ([#1015](https://github.com/villebase/sopuli-dba/issues/1015)), and
`prefix`, from `--prefix`, from run schema 1.59
([#1016](https://github.com/villebase/sopuli-dba/issues/1016)). A selector that
was not given is omitted, not sent empty: an empty array would claim the run
applied a selector it was not given.

`selection` is absent when the whole estate was in scope. A consumer that reads
`total: 2` cannot otherwise tell a small estate from a filtered one, and "2
rotated" means very different things in each.

### `invocation.profile`

The active profile's name, or absent (`01-configuration.md` §5).

It is reported whether or not the profile changed anything. `options` is
different: it carries only what changed behaviour. When two runs over one config
behaved differently, the first question is which profile each ran under, and
that question has an answer even when no key differed.

It is absent, not `null`, when no profile is active. The schema allows either. A
key with no name in it reads as "a profile was considered and found", which is
not what happened.

The choice of profile is itself a resolved setting, `profile`, from
`--profile`, `SOPULI_PROFILE` or `defaults.profile`. So `options` says where the
name came from, and this field says what it resolved to. They differ in one
case: when nobody asked for a profile and the file names no default, `options`
has no `profile` row and this field is absent.

### `invocation.config_files`

The files this run read, in layering order (`01-configuration.md` §5).

`invocation.options` names a file only through the `source_detail` of a setting
that file changed. This field lists every file read, so a run whose config
supplied nothing worth reporting still names its files.
`tests/test_run_document.py` checks that the committed example carries no
`invocation` key that the producer cannot write.

**The order is part of the contract.** Later files are layered over earlier
ones, so sorting them would describe a precedence the run did not use.

**It holds paths, not content.** A consumer asks this field which estate the
document is about, which is what `creds apply --repair` reads it for. Two runs
over the same paths are the same estate for that question. A file edited between
them is a question of staleness, for whatever compares the documents.

**It is absent, not empty, when the run loaded no configuration layer**: the
file was missing, unreadable or rejected. Every command that writes a run
document loads a config before its body runs (`sopuli about` writes no
document). `keyring set` and `keyring delete` load one when the search finds
one, and then carry the field; when it finds none they run anyway, because a
new machine sets its credentials before it has a config (#1417). So for every
other command, absence means the run stopped while trying, and the
`error` on exit 9 names the path. An empty array would say that the run looked
and found nothing, which is a different statement.

### `invocation.correlation_id`

A UUID for each run. The tool also sets it as the Oracle **client identifier**
on every session (`DBMS_SESSION.SET_IDENTIFIER`), so it lands in
`UNIFIED_AUDIT_TRAIL.CLIENT_IDENTIFIER`. So one id joins the tool's JSON and
the database audit trail. With it, "something rotated at 03:00 and half of it
failed" has an answer.

**An application secret's versions do not carry the id.** Such a version is
tied to its run in these ways:

- the run document's `results[].secret.version`, beside
  `invocation.correlation_id`;
- under `--output jsonl`, the `vault.write` and `vault.promote` events, which
  carry the id and the version number;
- the `rotated_at` stamp a promotion writes, a time during the run;
- the lock record, which names the run's id. A released record keeps it until
  the next run takes the lock, and on KV v2 the lock path's older versions
  keep it after that.

[#1374](https://github.com/villebase/sopuli-dba/issues/1374) chose this over
writing the id into each version. A **personal account's reset record** does
carry the id (UC-2 §3.1), so a reset is joined to its run directly.

### `invocation.options`

Every effective option that changed behaviour, with the precedence layer it came
from:

```json
"db.query_timeout_s": { "value": 120, "source": "profile",
                        "source_detail": "profiles.ci.db.query_timeout_s" }
```

This is the machine-readable form of `config show --explain` (P3). When someone
asks why a scheduled run behaved differently from their interactive one, the
answer is in the output they already have. They do not need to run it again.

By default it carries only the settings that **changed behaviour**. A setting
answered by its built-in default changed nothing, and reporting
`output: text [builtin]` on every clean run would be noise in a document that
consumers compare. `--explain` lifts that filter, in this mode as in text mode:
it means "show everything you consulted". An entry has the same shape either
way, so the flag changes how many entries appear and nothing about what an
entry means.

**`source_detail` is a location, never a value.** It is the flag as typed (`-o`
is recorded as `-o`), the variable name, or the config key. It exists so that
somebody can find the setting in their own command line or CI job definition.
That is why the profile layer points at `profiles.ci.db.query_timeout_s`, not just
`"profile"`. No code path puts a value in this field, so it is inside §4's
redaction rule by construction.

This rule is about what may appear **in the document**. Invariant 1 is about
what may appear **in argv**, and the two are separate rules. A flag that took a
token as its value would satisfy this rule and still be forbidden. That is why
`--vault-token-file PATH` takes a path and `--vault-token` is refused (§3a of
`01-configuration.md`, [ADR-007](../decisions/adr-007-vault-token-flag.md)).
The vault token chain does not appear in `invocation.options` at all: it is its
own merge, resolved when a run reaches a store, and the settings registry does
not resolve it.

**For a ratcheted setting, `source` names the layer that decided the effective
value, not the highest layer present.** If `defaults.safety.readonly` is `true`
and a flag asked to relax it, the pair is `"source": "defaults"`,
`"source_detail": "defaults.safety.readonly"`: the layer that held, and the key
in it. Reporting `"cli"` because the command line is layer 1 would be exactly
backwards. The refused request still appears, in `diagnostics[]`, as a warning
that names both ends.

The two fields always agree, because `source_detail` is where the value named by
`source` was written. A `safety:` block under a target resolves as `"object"` /
`"targets.acme-alpha.safety.readonly"`, and the same block under a profile as
`"profile"` / `"profiles.ci.safety.readonly"`. The enum has no `config` value:
"somewhere in the file" is not a precedence layer, and several layers live in
the file.

A ratcheted setting can have **several** contributing sources while `source`
names the floor, not the top. A union of `confirm_environments` is the clearest
case. That is correct, and the text output says so. Do not report it as a bug.
If the whole contribution chain is ever wanted in JSON, it arrives as a new
optional field (a minor bump), never as a change to what `source` means.

The `source` enum has no `cli_group` / `cli_verb` split. A precedence layer
encodes authority: who expressed the more specific or more recent intent. A flag
before the subcommand and one after it come from the same person, in the same
command line, at the same moment. Splitting them would expose a detail of the
CLI parser in a field that scripts branch on. If the position is worth
recording, it goes in `source_detail`.

### `plan`, emitted on real runs too

`plan` is not only for dry runs. A real run emits the same structure it would
have emitted with `--dry-run`, so comparing "what we said we would do" with
`results` is mechanical. `plan.shared_secrets` exists to show the case where one
secret serves many targets (UC-1 §4): rotating one account changes three PDBs.
That is legal and often intended, but never invisible.

**`confirmation_required` says whether a real run of the plan needs an
explicit yes before it changes anything**: the answer to a prompt, or `--confirm`
given in advance. It is `true` in these cases:

- `safety.confirm_environments` lists an environment the run reaches, and the
  verb asks that setting. These verbs ask it: `creds apply`, `creds generate`,
  `creds finish-rollover`, `account suspend`, `account expire-password`,
  `account reset-password`, `sql run --write` and `user apply`.
- The verb is `creds rotate`, and it has a credential to rotate. It asks every
  time.
- The verb is `creds apply --source previous`, the rollback. It asks every time.

In every other case it is `false`. `creds check` and `creds status` change
nothing, so they always report `false`. A `creds` run whose selection binds no
secret has nothing to do and asks nothing, so it reports `false` too.

**A `--dry-run` reports the value of the real run**, and so does a run given
`--confirm`. Neither one prompts, but `plan` is the same on all three runs, and
the field describes the plan, not how the gate was answered. So a dry run tells
a scheduler whether the real run will need `--confirm`.

**The seen reset's prompt is not counted.** It asks whether to show the
password, after the password has changed, and `--confirm` cannot answer it
(UC-2 §6.5). On that path `--confirm` is refused altogether, so a `true` there
can be answered only at the prompt. Reasons:
[#663](../decisions/log.md#663).

**On `creds generate`, each unit says what the vault held when the plan read
it**. `pending` is `staged`, `absent` or `unknown`. A real run refuses
over `staged` without `--overwrite-pending`. Under `--promote`, `current` is
`seeded` where the document has no `current` for the account, `replaced` where
it has one. A real run refuses over `replaced` without `--overwrite-current`.
`unknown` means the plan could not tell: the document could not be read, the
run failed before the read, or, for `current`, the account's ref does not
resolve in the document. It is not `absent` or `seeded`, because that would tell
a consumer it needs no flag, and nobody knows that. So a `--dry-run` tells a
consumer which flags the real run needs, per account, as the text output's
tables tell a person. The fields are absent on other verbs, on a unit with no
secret ref, and, for `current`, on a run that does not promote. The read happens
before `plan.resolved` is sent, so the stream and the document carry the same
plan. After a `safety.confirm_environments` prompt the run reads again for its
refusals, and the plan keeps what it said before the question. Under the lock it
reads once more, and a `pending` that appeared after the plan is refused there
(UC-1 §4). Reasons: [#809](../decisions/log.md#809).

**A unit omits `secret` when nothing has named its store yet.** `secret_ref`
requires `vault` as a string, so there is no shape for half an address, and
`units[].secret` is optional so that a unit can say it has none.
`01-configuration.md` §3's chain for a binding's store leaves out a profile's `vault:` and `SOPULI_VAULT` on purpose: the active
profile is a property of a run, and bindings are built once, at load. So a valid
file can reach the plan with no store resolved. The plan does not refuse it
([C15](../decisions/log.md#c15)). The command that needs a store fails, once the
run's profile is known and the answer is exact (invariant 4).
`config show --resolved` shows `-` for the same binding.
`config/binding_stores.py` completes such a binding, called by the command that
needs a store, not at load.

**`results` is per credential; `targets` is per target.** `creds check` emits the
first and `doctor` the second: one reports on a password in a database, the other
on the database. Read `results[]` beside `plan.units[]`: they have the same
grain and the same order, so comparing what a run said it would do with what it
did is mechanical.

**`summary`'s optional counters appear only from the verbs that count them.**
`drift: 0` from `doctor` would say that `doctor` looked for drift and found none,
and it never looks. `by_state` likewise carries only the states a run produced.

**`plan` is absent on a command that plans nothing**: `config show`, `doctor`,
`lock status`. [J2](../decisions/log.md#j2) says every command that plans emits
`plan`, and a command with no units does not plan. `sopuli.plan` builds the
section and `sopuli/output/plan_view.py` reads it.

One secret per application is the documented default
([Q7](../decisions/log.md#q7)), so sharing has a second axis, and a
`shared_secrets` entry carries it: `accounts[]`, present when one document holds
more than one account's credential. Then rotating `acme_orders_user` rewrites
the document that `acme_batch_user` reads. The two axes are different questions:
`targets[]` answers "who receives this password", and `accounts[]` answers
"whose password is in this document". A consumer that knew only the first would
report a blast radius of one account for a write that touched six.

`accounts[]` is optional, and means "sharing the operator might not have
intended". A document with exactly one account omits it, because a list of one is
not a warning.

**An entry is one document, not one ref.** The accounts in a document differ only
by the pointer below the field. A write, a compare-and-set and the advisory lock
all act on the whole document, so there is one entry per lock, and its `secret`
is a `vault` and a `path` with no `field`. One entry per ref would emit six
near-identical entries for a six-account document, each repeating the same five
neighbours. The path is normalised by the same function that
`sopuli/lock/keys.py` uses, so "shares a document" and "shares a lock" cannot give
different answers.

**`accounts[]` comes from the config, never from the store.** The accounts in an
entry are the ones the file declares for that document: invariant 5's set, which
is also the set a write may touch. This has two intended consequences:

- The plan is offline and deterministic. A plan can be reviewed ahead of time
  only if it depends on the config and the selection alone. The section is also
  emitted on real runs, and a list read from a live document would make the
  plan-versus-`results` comparison depend on whether somebody edited the vault
  in between.
- It does not show an account that is in the document but not in the file. That
  is worth knowing, but it is drift, not plan, so `creds check` reports it.

**`config.shared_secrets` is the same shape, asked of the whole file.**
`config show --resolved` emits it from the config alone. That answers the
offline question: what does my file share, before I run anything?
`plan.shared_secrets` is the same detection narrowed to one run's work. They
coexist for the same reason as `config.bindings` and `plan.units[]`: one
describes the file, the other a run. Both are omitted when nothing is shared,
because an empty array reads like a finding that came back negative.

### `lock`, on runs that take one

`00-principles.md` P5's advisory lock is in the vault, keyed on the **secret
path** being changed ([Q2](../decisions/log.md#q2)). These verbs write the
section:

- `creds generate`, `creds apply`, `creds rotate`,
  `account reset-password` and `user apply` take locks and fill `held[]`.
  All five go through
  `_record_locks` in `sopuli/cli.py`, which runs after release, so `released`
  reports the store's record, not the moment;
- `lock status` fills `found[]`;
- `lock break` fills `broken[]`.

`denied` appears on any of them that is refused a live lock.
`sopuli/output/lock_view.py` builds the section, and `tests/test_lock_view.py`
validates every shape it can build against the schema. The section describes the
guarantee, not the mechanism. This is from `creds generate --output json` against
the tier-1 stack:

```json
"lock": {
  "mode": "cas",
  "held": [ { "vault": "vault-dev", "path": "acme/dev/acme",
              "fence": 1,
              "acquired_at": "2026-09-11T10:20:52.999171Z",
              "expires_at": "2026-09-11T10:35:52.999171Z",
              "released": true } ]
}
```

**`mode` is `cas` or `none`**, not `kv2` or `flock`. A consumer needs to know
whether the run was protected; it should not need to know what KV v1 is to find
out. A store configured with `locking: advisory-only` reports `none`: the record
was written without compare-and-set, which catches two operators minutes apart
and misses two CI jobs in the same second. Every such run also carries a
`diagnostics[]` warning, `SOPULI-W001` (§3), so the weakening is in each run's
audit trail, not only in a config file somebody would have to read.

**`fence` is the version that the acquiring write returned.** It is the reason
the lock is in the vault and not in the database. The risk to design against is
the stolen lock, not the stale one: a run stalls, its lock expires, a second run
takes over and rotates, and then the first run wakes up and applies
`ALTER USER` to its remaining targets from a plan that is no longer true.
`DBMS_LOCK` does not prevent that: the stalled session is still alive and still
holds it. Re-reading the fence before every change does prevent it. So releasing
the lock automatically when a session dies was not worth a wider grant set.

**`denied` appears on exit 7**, with the holder: host, pid, os_user, and the
holder's own `correlation_id`. Those fields answer the question everyone has at
that moment: is this a colleague in the middle of a rotation, or a process that
died? There is never more than one, because acquisition is all-or-nothing and
stops at the first refusal.

Its `reason` says **how** the run lost, and the two ways are different events:

- `held`: the run read a held, unexpired record. The holder and the timestamps
  describe that record, and the schema requires them.
- `race`: the compare-and-set write was refused, because another run acquired
  the lock between this run's read and its write. The winner's record was never
  read. So `holder` is optional, and `reason` says why it is absent. An all-null
  holder would look the same as a vault that answered badly.

A conflict on the *renewal* write is neither, and is not `denied` at all. This
run held the lock, so losing the compare-and-set is a takeover, reported like
every other takeover. Every field in `held[]` is required, because the section is
written when the run ends, and by then the tool knows everything about its own
locks.

**The section is absent on a run that neither takes a lock nor works on one**:
`check`, `status`, and every `--dry-run` except `lock break --dry-run`. Absent
means none was needed, not none was available. The `lock` verbs take no lock and
have the section, because locks are what they report on: `lock status` fills
`found[]`, and `lock break` fills `broken[]`. Under `--dry-run`, `broken[]` holds
the break it would make, with `applied: false`, and is empty when there is
nothing to break (below).

**`found[]` lists other runs' locks.** `sopuli lock status` takes no lock. It
reads the record at every secret path the config declares, and lists each
store's lock prefix, so a record at a path the config does *not* declare is
reported too:

```json
"lock": {
  "mode": "cas",
  "found": [ { "vault": "vault-prod", "path": "apps/acme/db",
               "held": true, "declared": true, "declared_by": "binding",
               "state": "held",
               "expired": false, "version": 41,
               "acquired_at": "…", "expires_at": "…",
               "holder": { "host": "ci-runner-3", "pid": 8821,
                           "os_user": "svc_sopuli", "correlation_id": "…",
                           "command": "creds rotate" } } ]
}
```

It is a separate array, not `held[]` reused, because **`held` is possessive**.
In `held[]`, `released: true` means "this run let go cleanly". In a survey the
same word would mean "this path is free". One field would mean two things
depending on `command`, which §8's rules exist to prevent, and a consumer that
counted held locks across runs would count surveys as acquisitions. The holder
uses the same definition as `denied.holder`, because exit 7 and `lock status`
answer the same question.

**`declared` says whether this configuration accounts for the record.** `false`
is a record the store holds and the file names nowhere: an application renamed
or removed, or another config's estate sharing the mount. An operator cannot see
it any other way, and it is the reason for listing. Invariant 5 still holds: the
config whitelists what the tool may *change*, and a survey changes nothing. It is
judged against the **unfiltered** estate, so `--select` never turns somebody's
own lock into a leftover. It is required on every entry: a consumer that had to
read absence as "mine" would be branching on a gap, and a gap is also what a
producer that forgot the field would emit.

**`declared_by` says how**: `binding`, `reset_records`, or `null` for a
leftover. From UC-2 on, "whose" has three answers. A reset lock is keyed on the
reset record's own path, which no binding produces. The file declares the
`reset_records:` prefix and cannot name the keys under it, because an account
admitted by a `profile:` or `role:` predicate has no name until a database is
asked, and `lock status` asks none. So the survey finds reset locks by listing
the prefix. Such an entry has `declared: true` and
`declared_by: "reset_records"`.

- **`declared` covers reset locks too, and stays a boolean.** It means "this
  configuration accounts for the path at all", which is what a consumer
  filtering its own locks out of a survey asks. Widening what a boolean covers
  is a minor bump. A three-valued string in its place would be a rename, which
  is major, and every consumer would pay for a question none of them asked.
- **`declared_by` is not an enum**, unlike `state`. A later use case may claim
  another prefix. UC-4 hands a new account over through the same delivery
  abstraction (UC-2 §6.7), and writes UC-2's own record under
  `reset_records:`, so it claims none. A consumer that switched on two values
  would break on a third, instead of treating it as "not mine".

A **fourth array was rejected.** `held` and `found` are separate because one
field would mean different things in each. Nothing like that happens here: every
field of a leftover means what it means for a declared record, and only ownership
differs. The text view does show the two separately, which is a rendering
choice, not a contract.

**A store with no `list` capability gets a warning, not a refusal**
(`SOPULI-W005`). A refusal would make `lock status` work on some backends and not
others, and would lose the report for every other store too. But it cannot be
silent: an empty `found[]` tells a consumer there are no leftovers, and that
conclusion must come from having looked.

**A listed path the tool cannot address is skipped with a warning**
(`SOPULI-W053`), one for each path. Such a path holds `?`, `%`, a backslash or a
control character, or a `.` or `..` segment, which the tool refuses in every
store path (#858). Only a record written by hand can have one, and the tool can
neither read nor break it, so it is not in `found[]`. The warning names the store
and the path, so an operator looking for a stuck lock learns that the record is
there. The text view prints it, and `SOPULI-W005`, under the tables.

`held` is the verdict and `state` is the evidence; they are not one field twice.
Anything that is not `released` is held, **including a state this build does not
know**. Treating an unknown state as free is the one guess that ends with two
runs rotating one credential. A consumer that saw only `held: true` could not
tell such a record from an ordinary one. `version` is the store's version and is
not called a fence: a fence is a claim, and a survey holds none.

**A declared path with no record is not an entry.** `found` is what was read,
which keeps every member of an entry required. `summary.total` is how many paths
were examined, and the difference between the two numbers is how many are free.
On `lock status` the array is emitted even when empty, because there an empty
array is the finding: a quiet estate must not look like a command that did not
look.

`mode` means the same in every array: the guarantee available in the stores the
section covers. On a run that took locks, it is what they were taken under. On a
survey, it is what a lock in those stores would be worth.

**`broken[]` lists locks this run ended.** `sopuli lock break` writes a
`released` record over a held one, comparing against the version it read:

```json
"lock": {
  "mode": "cas",
  "broken": [ { "vault": "vault-prod", "path": "apps/acme/db",
                "applied": true, "state": "held", "expired": true,
                "version": 41, "new_version": 42,
                "acquired_at": "…", "expires_at": "…",
                "holder": { "host": "ci-runner-3", "pid": 8821,
                            "os_user": "svc_sopuli", "correlation_id": "…",
                            "command": "creds rotate" } } ]
}
```

It is its own array for the reason `held` and `found` are separate: a broken lock
is neither a claim the run holds nor a record it only read. Its important fields
are ones the other arrays lack:

- **`version` is what the write compared against**, and **`new_version` is what
  it produced.** The second fences the previous holder, whose next check now
  fails. Neither is called a fence: `held[]`'s `fence` is a claim this run holds,
  and after a break nobody holds anything.
- `version` is never null here, unlike `found[].version`. A store that cannot
  fence is refused before the read, with exit 5, and so is a store declared
  `locking: advisory-only`, whatever it supports. A break with no fence is worse
  than a weaker guarantee. The released record keeps the holder's own
  `correlation_id`, so without a version to compare, the holder's next check
  would find a record that still says "mine", and it would carry on rotating
  without being told.
- **`applied` makes `--dry-run` and the real run one shape.** The plan is the
  entry, and whether it happened is a boolean in it, so a consumer compares like
  with like (invariant 8). It is `false` under `--dry-run`, where `new_version`
  is null because no version was produced.

**An empty `broken[]` is the finding**, as an empty `found[]` is in a survey.
There was no claim at the path, either no record or one already released, so
nothing was broken, `summary.changed` is 0 and the run exits 0. This is
invariant 9 for this verb, and it follows from the design: a second `lock break`
on a path finds the record the first one wrote.

**The holder is reported here and nowhere afterwards.** The write replaces the
holder's record with a released one that still carries their name, so a later
`lock status` cannot tell a break from a clean release. `locking.break_expired`
already accepts the same cost, because its takeover overwrites the record
entirely. The path is not the audit trail; the run document is. `SOPULI-W002`
says the same in words.

An unexpired lock is **not** in this array. It is `denied`, on exit 7, with the
holder named. It is the same object and the same wording as a rotation that lost
the same lock, because it answers the same question for the same person.

### `orphans`, emitted by `vault orphans`

`sopuli vault orphans` lists records that this tool wrote and that no binding
declares ([#999](../decisions/log.md#999)). They are left behind when an
application's secret path changes in the config. It reads every store `vaults:`
declares, and reports two kinds of record:

- `secret`: a document whose root holds `origin` or `rotated_at`, at a path no
  binding names. `creds generate` writes `origin`, and every promotion writes
  `rotated_at`, so a document without either is not this tool's and is not
  reported;
- `lock`: a lock record under `locks/` at a path no binding names, as
  `lock status` finds it.

Paths under the `reset_records:` prefix are not reported: they are this
estate's. **A path any binding names is declared in every store.** Two
`vaults:` entries can name one store in ways no comparison catches, such as
`127.0.0.1` and `localhost`, and a binding whose store comes from
`SOPULI_VAULT` or a profile may be written to any of them. The cost is one
case: an application moved to another store at the same path leaves a record
that is not reported. Entries with the same address, namespace, mount and KV
version are listed once, under the first name. The verb deletes nothing. This is from an OCI store, after the
application's secret moved from `acme-837cfe-old` to `acme-837cfe-new`. The
OCIDs and the config file's path are replaced with examples:

```json
"orphans": {
  "listed": [ "vault-oci" ],
  "prefix": null,
  "listed_paths": 2,
  "found": [ { "vault": "vault-oci", "path": "acme-837cfe-old",
               "name": "acme-837cfe-old", "kind": "secret",
               "version": 1, "lock": null,
               "delete_command": "oci vault secret schedule-secret-deletion --secret-id ocid1.vaultsecret.oc1..exampleuniqueid1 --config-file /home/op/.oci/config --profile DEFAULT --auth api_key --region eu-frankfurt-1" },
             { "vault": "vault-oci", "path": "locks/acme-837cfe-old",
               "name": "sopuli-locks.acme-837cfe-old", "kind": "lock",
               "version": 1,
               "lock": { "state": "released", "held": false, "expired": false },
               "delete_command": "oci vault secret schedule-secret-deletion --secret-id ocid1.vaultsecret.oc1..exampleuniqueid2 --config-file /home/op/.oci/config --profile DEFAULT --auth api_key --region eu-frankfurt-1" } ]
}
```

On HashiCorp Vault, `name` is the path, and `delete_command` is
`vault kv metadata delete -address=http://127.0.0.1:8200 -mount=kv locks/acme/acme/dev`
for a lock at `locks/acme/acme/dev` on the tier-1 stack.

- **`path` is the path as the store listed it**, the one a HashiCorp delete
  takes. A lock record's starts with `locks/`, unlike `lock.found[].path`,
  which names the secret path.
- **`name` is the record's name in the store**, the one an operator looks it
  up by, and the text output's `PATH` column shows it. On OCI it is the
  secret's name, so a lock record at `locks/<name>` is `sopuli-locks.<name>`.
  On HashiCorp Vault it is the path. From run schema 1.69 (#1186).
- **`version` is `null` on a store with no compare-and-set**, as in
  `lock.found[]`.
- **`delete_command` is `vault kv metadata delete`** on KV v2. A plain
  `vault kv delete` keeps the metadata, and on a lock path it keeps the version
  counter, so the first acquisition there could never succeed again. On KV v1
  it is `vault kv delete`. It names the store's address as this run resolved
  it, and its namespace where it has one, so it reaches the store this run read,
  whatever `VAULT_ADDR` the shell that runs it holds. The address holds no user
  name or password, so nothing in it is hidden: the loader refuses one in an
  address from any other source, and from `VAULT_ADDR` it drops the user name
  and password, or does not apply the variable at all (`SOPULI-W057`). It is
  quoted for a POSIX shell. It is `null` while a lock
  that has not expired is held at the secret path, for the lock and for its
  secret, because somebody may be rotating it. It is also `null` on a `file`
  store, because this build has no command for one.
- **On OCI, `delete_command` is the OCI CLI's
  `oci vault secret schedule-secret-deletion`** for the secret's OCID, which
  the listing gave, because the CLI deletes no secret by name. From run schema
  1.69 (#1186). It names the `--auth` method and the `--region` the run's
  clients used, and for a config-file or session-token method the
  `--config-file`, as an absolute path, and the `--profile`, defaults
  included. So the OCI CLI's own variables, such as `OCI_CLI_CONFIG_FILE`,
  and `oci_cli_rc` cannot send it elsewhere, and it reaches the store this run
  read. The store builds the command, because it knows how its clients were
  built. OCI deletes the secret 30 days later unless the command is given
  `--time-of-deletion`, and the name stays taken until then: OCI refuses a new
  secret of that name. For a secret's name, `creds generate` and `creds rotate`
  refuse at plan time. For a lock's name, `sopuli-locks.<name>`, these two and
  `creds apply` refuse at plan time too, because each takes the lock on every
  document it plans, and taking it creates the lock record (#1188).
- **`found` is emitted empty**, as `lock.found` is on `lock status`.
- **`listed` names the stores whose paths were read**, by the entry each was
  opened through, so an empty `found` says what it covers. A store that could
  not list is not in it. Under `--prefix`, a store whose lock listing alone was
  refused is in it, and `SOPULI-W056` names that listing. From run schema 1.58.
- **`prefix` is the secret path the survey was limited to**, normalised, or
  `null` for every path. From run schema 1.59.
- **`listed_paths` is how many paths those listings returned**, or `null` where
  a listing failed. With a `prefix`, 0 means nothing is stored under it, which a
  mistyped prefix also gives: not a clean survey of it. From run schema 1.59.
- **A record may be another config's**, from an estate that shares the mount.
  That is why the verb prints the command and does not run it.

Reading a document's shape reads its values. Only the root keys are looked at,
and nothing from the document is reported except its version. Each read of an
undeclared document is in the store's audit log, under this run's token. A
document the store would not let the run read is counted in `SOPULI-W056`, and
the survey goes on. A store that refuses the listing, or does not answer, is
named in `SOPULI-W056` too, and the rest of it is not read. A store
with no `list` capability is named in `SOPULI-W005`, and a path the tool
refuses is named in `SOPULI-W053`. The run exits 0 when it could look. When no
store surveyed has the `list` capability, it exits 5 with category
`capability`, because an empty report would read as a clean estate. When no
store was listed and at least one could list but failed, the run exits 1 with
category `vault` ([#1018](../decisions/log.md#1018)). The error names those
stores, `listed` and `found` are empty, and each store's `SOPULI-W056` gives
its reason. This holds with and without `--vault`. When at least one store was
listed, the run exits 0.

Every store in `vaults:` is opened, so one the run cannot log in to fails the
run, as on `lock status`: exit 9 when its login material is not set, and exit 6
when the store refuses it. A store with `method: token` is not contacted until
the listing, so one that does not answer is named in `SOPULI-W056`. Any other
method logs in when the store is opened, so a store that does not answer fails
the run.

`--vault NAME`, repeatable, surveys only the named entries
([#1015](https://github.com/villebase/sopuli-dba/issues/1015)). The others are
not opened, so a store the run cannot log in to can be left out on purpose. A
name `vaults:` does not declare is refused with exit 2, as an unknown `--target`
is. Naming either of two entries for one store selects that store, and it is
opened through the entry named first, with that entry's login. A path a binding
names is still declared in every store, a selected one included.
`invocation.selection.vaults` records the names as given, and `listed` the
entries that were read.

`--prefix PATH` surveys only the secret paths under PATH, and the lock records
under `locks/PATH`, in each store surveyed
([#1016](https://github.com/villebase/sopuli-dba/issues/1016)). The store lists
those two subtrees in place of the whole mount, so the documents outside them
are not listed or read, and do not appear in the store's audit log. A lock
listing the store refuses is named in `SOPULI-W056`, and the secrets already
listed are still surveyed. PATH is a folder: a document at exactly PATH is not
under it. It is checked as a lock key is: `.` and `..` segments, and the
characters a store path refuses, exit 2. So does a PATH under `locks/`, because
lock records are found through their secret path, and a PATH inside the
`reset_records:` prefix of a store surveyed, because every path there is left
out. The summary line says `under PATH/`, `orphans.prefix` holds the normalised
path, and `invocation.selection.prefix` the one given, so `no orphans` is not
read as a statement about the whole store. Where nothing at all is stored under
PATH, as a mistyped one gives, the line says `nothing is stored in ...` instead,
and `listed_paths` is 0.

### `targets`, emitted by `doctor`

One entry per target. It is not `results[]`, on purpose.

A `result` is per account and target. It requires an `account`, and a `state`
from a vocabulary that is entirely about credential sync: `IN_SYNC`, `DRIFT`,
`ACCOUNT_MISSING`. `doctor` manages no credential and touches no account, so
each of those words would mean something else. `IN_SYNC` on a healthy target
would claim a sync that never happened, and `SKIPPED` means "we chose not to
try".

`result` does not carry `doctor`'s per-target report with an optional `account`
and new states, because that is a major change: a consumer that reads
`result.account` unconditionally breaks. A new section is a minor one.

```json
"targets": [
  {
    "target": "orders-pdb",
    "reachable": true,
    "duration_ms": 84,
    "scope": {
      "type": "pdb",
      "container": "ORDERS",
      "db_version": "23.0.0.0.0",
      "db_release": "23.26.3.0.0",
      "open_mode": "READ WRITE",
      "read_write": true,
      "capabilities": ["account_lock_state", "expire_on_reset", "expire_password", "password_rollover"],
      "offline_verify_available": false,
      "encryption": { "method": "native", "algorithm": "AES256", "protocol": "tcp" },
      "labels": { "target_set": "appdb", "env": "qa" }
    },
    "asserted": { "scope": "pdb", "container": "ORDERS", "matches": true }
  },
  {
    "target": "billing-pdb",
    "reachable": false,
    "error": {
      "category": "connectivity",
      "code": "ORA-12541",
      "message": "TNS:no listener",
      "retryable": true
    }
  }
]
```

**Branch on `reachable`. Everything else is absent, not empty, on an
unreachable target.** A target that could not be reached has no scope, no
capabilities and no assertion result. An empty `capabilities` array would read as
a database that supports nothing, which is a different and much more alarming
claim than "nobody could reach it".

**A target that answered and was then refused has `reachable: true` and an
`error`.** Where the error is one that exits 9, such as `SOPULI-20007` or
`SOPULI-20008` (§3), `doctor` surveys every other target and then exits 9
(#1062). An `asserted` with `matches: false` does the same: `doctor` reports a
target that claims a scope or container it is not, rather than refusing it
before it is described. A mutating verb refuses either target at exit 9; a read
verb such as `creds check` reports it and exits 1. `doctor` is the check of the
setup, so it says *fix the configuration*. This takes precedence over exit 1 for
an unreachable target or store. Another error on a target that answered, such
as a dictionary view the account cannot read, is a finding about grants and
does not change the exit code.

**A server that refuses the login is the same case**, with `reachable: false`:
an error that exits 9 and carries the server's own code, such as ORA-28009 (SYS
as the admin) or PostgreSQL's 3D000 (no such database). An error at login with
no server code, such as an admin password that is not set or an Oracle `DPI-`
code from the client library, came before any server was asked, so the target
is unreachable and the run exits 1.

**`doctor`'s `summary` counts targets.** `failed` is the targets that were not
reached or were refused, and `ok` is the rest.

**`scope.encryption` says whether the connection is encrypted**, because the
tool sends a new password in `ALTER USER` over it. `method` is `tls`, `native`
(the product's own network encryption; for Oracle, NNE), `none` or `unknown`.
`unknown` means the driver could not tell, and it is not `none`: a consumer that
alerts on an unencrypted connection should treat it as a finding of its own.
`algorithm` is present only for `native`. `hint` is present for `none` and
`unknown`. It says what to do, or why the driver could not tell, in the
product's own words.
`02-oracle-privileges.md` §2 says how the Oracle driver reads the answer.

**`scope.db_release` is the full release**, from run schema 1.85, such as
`23.26.3.0.0`. On Oracle `db_version` is `V$INSTANCE.VERSION`, which from 18c
holds only the base release, `23.0.0.0.0`. `db_release` is `VERSION_FULL`. On
an Oracle release without that column, and on every other product, the two
are equal.
`02-oracle-privileges.md` §2 says how the Oracle driver reads them.

**A PostgreSQL target's `scope.type` is `cluster`**, from run schema 1.62.
`container` and `db_unique_name` are null. `open_mode` is `READ WRITE`,
`READ ONLY` where `default_transaction_read_only` is on, or `IN RECOVERY` on a
standby, and `read_write` is false for the last two. `capabilities` holds
`role_lookup`, and `account_creation` too where `current_user` has
`CREATEROLE`, as the tool account does. The
encryption comes from the session's own row in `pg_stat_ssl`: `tls` or `none`,
with `protocol` `tcp`. `error.code` is the SQLSTATE (§2, `error`).

**A MySQL target's `scope.type` is `server`**, from run schema 1.73.
`container` and `db_unique_name` are null. `open_mode` is `READ WRITE`, or
`READ ONLY` where the server's `read_only` or `super_read_only`, or the
session's `transaction_read_only`, is on, and `read_write` is false then.
`db_version` is `VERSION()` up to its first `-`. `capabilities` holds
`role_lookup`; `expire_password`, `expire_on_reset` and
`password_rollover` too where the server has
`caching_sha2_password_digest_rounds`; `password_value` where that
variable is a multiple of 1,000 and at most 100,000; `account_creation` and
`account_alteration` where the session holds `CREATE USER`, as the tool
account does; and `role_admin` where it holds `ROLE_ADMIN`. The
encryption comes from the session's own `Ssl_version` status: `tls`, `none`
where it is empty, or `unknown` where there is no such row, with `protocol`
`tcp`. A server whose version names MariaDB or TiDB is refused, a `config`
error, before anything else is read: MariaDB has a driver of its own, and
neither handles passwords as MySQL does.

**A MariaDB target's `scope.type` is `server` too.** `container` and
`db_unique_name` are null. `open_mode` is `READ WRITE`, or `READ ONLY` where
the server's `read_only` or the session's `tx_read_only` is on, and
`read_write` is false then. `db_version` is `VERSION()` up to its first `-`.
`capabilities` holds `role_lookup`, `expire_password`, `expire_on_reset` and
`password_rollover`, and `password_value` too where the tool read the server's password-check
plugins and found none that would refuse the value it sends
(`02-mariadb-privileges.md`). The encryption is read as on MySQL. A server
whose version does not name MariaDB is refused, a `config` error, before
anything else is read.

**A SQL Server target's `capabilities` is `["expire_on_reset"]`**, from run
schema 1.108, and empty before it. `MUST_CHANGE` comes only with a new
password, so a SQL Server login can be given a password that must be changed
at the next login, which UC-2's seen reset needs, and its current password
cannot be expired (#1554). The other products report `expire_on_reset`
wherever they report `expire_password`.

**`asserted` is absent when the target asserts nothing**, not present with
`matches: true`. `01-configuration.md` §3a says that an assertion nobody makes is
not a gap. An object claiming a match would report agreement with a claim that
was never made.

### `targets[].privileges`, emitted by `doctor --check-privileges`

What the service account holds, judged against the lists in
`02-oracle-privileges.md` §2 and §3. This is from a run against a PDB service
account on 26ai Free 23.26.2.0.0:

```json
"privileges": {
  "held": ["ALTER USER", "CREATE SESSION", "SELECT ON DBA_PROFILES",
           "SELECT ON DBA_ROLE_PRIVS", "SELECT ON DBA_USERS",
           "SELECT ON V_$DATABASE", "SELECT ON V_$INSTANCE"],
  "missing": [],
  "common": [],
  "roles": [],
  "unaudited": ["EXECUTE ON DBMS_LOCK"],
  "unreadable": []
}
```

**It is absent unless the flag asked for it, and complete whenever it is
present**, empty arrays included, so every property is required. That is
ADR-006's E6 applied to an audit: a section that appeared only when there was a
problem could not be quoted as evidence that there was none. "Not asked" and
"asked, and nothing found" are different facts, and a consumer that tested the
section for truthiness would merge them.

**The findings are not here.** `over_granted` is on `scope`. Two copies of one
finding are two things that can disagree. A consumer reads what was found from
`scope.over_granted`, and how far the audit reached from this section.

**`held`/`missing` and `over_granted` are separate questions**, not two ends of
one scale. The first is what the account needs and may lack; the second is what
it has and must not. An account can be in both states at once, which is what a
half-finished debugging session leaves. `missing` is written as the `GRANT` to
issue, because somebody has to go and issue it.

**`unaudited` and `unreadable` are the report's two ways of saying it did not
look**, and they are not interchangeable:

- **`unaudited`** is a row of `02-oracle-privileges.md` §3's list that this run
  did not check. It is never empty on Oracle: `EXECUTE ON DBMS_LOCK` is an
  object privilege, and no view the audit reads carries it. `SYSDBA` and
  `SYSOPER` are in it only where the optional `SELECT ON V$PWFILE_USERS` grant
  (§2 of that document) was not taken. Where it was, the audit checks them like
  anything else, and a held one appears in `scope.over_granted`.
- **`unreadable`** is a view that *raised*. That makes the audit partial and
  changes how `over_granted` should be read. A grant documented as optional
  never lands here: declining it is the documented install. A report that called
  every correct install partial would teach readers to skip the line that matters
  when a view really was refused.

On a PostgreSQL target both are empty, because the audit reads only catalogs
that every role can read (`02-postgres-privileges.md` §2.4). `held` and
`missing` name `CREATEROLE` and, where the server requires it, `ADMIN OPTION
ON <role>` for each role the config declares there. A declared role the cluster
does not have is in neither list, because no grant fixes it, and gets a caveat
line. A managed role whose privileges the tool
account can use is in `over_granted`, and a caveat line gives the statement
that removes it.

Both reach the text report and `targets[].warnings` as caveats, on every run, not
only on a bad one. Where a `GRANT` would shrink `unaudited`, a line names it.
Neither changes the exit code: `--check-privileges` warns and does not fail
([P5](../decisions/log.md#p5)), because failing would block somebody in the
middle of an incident over a condition they did not create.

### `install`, emitted by `doctor`

Which backends and drivers this build can serve, which the config asks for, and
where the two disagree. **It is on every run, not only on a mismatch.** That is
ADR-006's E6, and it sets the whole shape of the section:

> `doctor`'s question is "can I reach my vaults", and its output is audit
> evidence as often as it is a diagnostic; a section that appears only when
> something is wrong cannot be quoted as proof that nothing was.

From `doctor --output json` with `examples/single-application.yaml`, which
declares one Oracle target and one HashiCorp store, laid out one row to a line:

```json
"install": {
  "backends": [
    { "name": "file",      "status": "installed", "vaults": [] },
    { "name": "hashicorp", "status": "installed", "vaults": ["vault-dev"] },
    { "name": "oci",       "status": "installed", "vaults": [] }
  ],
  "drivers": [
    { "name": "mariadb",    "status": "installed", "targets": 0 },
    { "name": "mssql",      "status": "installed", "targets": 0 },
    { "name": "mysql",      "status": "installed", "targets": 0 },
    { "name": "oracle",     "status": "installed", "targets": 1 },
    { "name": "postgresql", "status": "installed", "targets": 0 }
  ]
}
```

**It is its own section, not part of `targets[]`.** Install shape is a property
of the machine, not of any target, so in `targets[]` it would repeat one fact
once per target.

**Every registry entry appears, configured or not.** So the section can report
the third case: installed and not configured. Nothing else in the tool looks at
it that way round, and the gap between what a machine can do and what it was
asked to do is worth seeing before somebody is troubleshooting inside it. An
unconfigured backend is a row with an empty `vaults`, never a missing row.

**`status` has three values, not two**, because the two failing ones have
different remedies, and only one is the reader's to apply:

- `not_installed`: the module is here and the client is not. `install_command`
  is the pip line to paste, and `pipx_install_command` is the line for an
  install that pipx made. The pip line would install a second copy there, and
  the copy that ran would still have no client. The pipx line runs pip inside
  the environment pipx made, `pipx runpip sopuli-dba install "sopuli-dba[<extra>]"`,
  so it adds only the extra's dependencies and keeps everything else. The tool
  does not try to tell which of the two made the install, so it gives both.
  Reasons: [#902](../decisions/log.md#902).
- `not_implemented`: this build has no module for it, and nothing the operator
  installs changes that. Such a row has no install line, however much its name
  suggests one exists.

These are the two conditions that `SOPULI-20001` and its sibling
`BackendNotImplementedError` already separate. Merging them would send somebody
to `pip` for something `pip` cannot supply.

**Backends name their `vaults:` entries; drivers count their targets.** A store
is written by hand, there are a few, and its name is the thing to go and look at.
Targets are generated by the dozen from one `target_sets:` entry, and
`targets[]` already lists every one, so naming them again would be a second copy
of a fact in the same document. `SOPULI-W006` is one warning per driver *type*
for the same reason.

**A configured component this machine cannot serve fails the run, with exit 9.**
`config validate` warns about the same fact and exits 0 (E4). The two commands
answer differently on purpose: one asks whether the file is valid, and it is; the
other asks whether this machine can reach what the file names. Exit 9 and not 1
is E5's number for the same condition when a command resolves a component, and
`doctor` reporting it under another number would give the tool two answers to
one question. `summary` still counts targets: an install-shape failure is not a
target that failed.

### `wallet`, emitted by `doctor`

Whether this machine has an Oracle wallet that the run can authenticate with. P4
names wallet readability beside client presence and `TNS_ADMIN`. `doctor`
reports whether `TNS_ADMIN` is set; this section reports whether there is a
wallet there that this process can read. On a machine where a service runs as
one user and a DBA tests as another, those are different facts.

```json
"wallet": {
  "required_by": ["cdb-root-dev"],
  "tns_admin": "/opt/oracle/network/admin",
  "directory": "/opt/oracle/wallet",
  "from_sqlnet": true,
  "readable": true,
  "files": ["cwallet.sso"],
  "unreadable": [],
  "auto_login": true,
  "insecure": []
}
```

**It is absent when nothing in the estate uses `auth: external`.** That is the
opposite of `install`'s rule, for the opposite reason. Install shape is always
true of the machine. A wallet matters only for a configuration option that most
files never use, and a missing-wallet warning in every document that never needed
one would be noise.

**`directory` is not always `tns_admin`, and `from_sqlnet` says when it is not.**
`WALLET_LOCATION` in `sqlnet.ora` moves the wallet, and the client follows it. A
check that did not follow it would report "no wallet" for a correctly configured
estate, and send somebody to fix a directory that was never wrong. A reader who
looks in the obvious directory and finds nothing must be able to see that the
tool looked elsewhere.

**Presence is not access, so `files` holds what could be opened.** A wallet owned
by the service's account exists for every account on the machine and opens for
exactly one. This section exists for that case, so the tool reads a byte; it
does not infer access from the file existing. A file that is there and
unreadable goes in `unreadable[]` and does not count towards `auto_login`. That
is a different finding from a missing wallet, with a different remedy: a missing
wallet means asking somebody for one, and an unreadable one is in the right place
and owned by the wrong account.

**`auto_login`, not just `files`.** `ewallet.p12` alone is a wallet, but it needs
a passphrase that this tool cannot supply. A directory holding only that file
cannot serve an unattended run, although a naive "is there a wallet here?" says
yes. That is why the field exists.

**Nothing here changes the exit code.** An unreadable wallet is not a separate
verdict. It shows in each target's reachability, which the connection attempt
settles a moment later. The section explains the failure that is about to happen;
it does not pre-empt it. `SOPULI-W007` carries the explanation into
`diagnostics[]`. A wallet that other people can read is `SOPULI-W008`, also a
warning, for the reason P5 gives for over-granted accounts: it is somebody else's
file, and refusing to run would block the person who ran the command over a
condition they did not create.

**The wallet is not opened.** Confirming that it holds a credential for the
alias means asking the Oracle client, and the connection already does that
better than any inspection: a target that connects has proved its wallet works.
What is left for this section is the diagnosis when it does not.

**The alias is not looked up.** `doctor` does not check that an `external`
target's alias resolves. An alias that does not resolve fails the connection
with `ORA-12154`, and its hint names the dsn and `TNS_ADMIN`. A parser of
`tnsnames.ora` cannot see an alias that comes from LDAP, or one in a file it
cannot read, so it would report a correct file as wrong. The reasons are in
[the decision log](../decisions/log.md#240).

**A mutual-TLS target is not in this section.** A target that logs in by
password over mutual TLS needs a wallet too, but `doctor` cannot tell that from
the config: the alias names the target, and `protocol=tcps` is inside
`tnsnames.ora`. So `required_by[]` never lists it, and `readable` says nothing
about the wallet it uses, which can be in another directory. Its connection
error reports a wallet problem instead. A wallet that is missing, misplaced or
unreadable fails with `ORA-28759`, and a damaged one with `ORA-28768`. Both have
`category: connectivity` and a hint that names where to look (UC-1 §6.4).

### `keyring`, emitted by `doctor`

The OS keyring the tool reads its own credentials from (#1417): the backend in
use, and each entry `doctor` reads, with the config keys that name it.

```json
"keyring": {
  "service": "sopuli",
  "backend": "keyring.backends.Windows.WinVaultKeyring",
  "problem": null,
  "hint": null,
  "entries": [
    {
      "entry": "vault-dev",
      "required_by": ["vaults.vault-dev.auth.token"],
      "present": true,
      "problem": null
    }
  ]
}
```

**It is absent when `doctor` uses no keyring entry**, for `wallet`'s reason: a
keyring source is an option most files never use.

**Only the entries `doctor` itself reads**: a vault's auth material, from the
merged `vaults:` that `defaults:` and the active profile produce, and the
`method: keyring` admin credential of each selected target. An unused profile's
entry is not read. A `keyring:` source in a delivery block is not listed:
`doctor` does not resolve delivery material. The vaults' entries come first, in
`vaults:` order, then the admin entries, in target order. A target set's entry
is listed once, at the set's line.

**Presence is read, not inferred.** The keyring library cannot ask whether an
entry exists without reading it, so `doctor` reads each one and keeps only
whether it held a value. The value is never in the document.

**`present` is null when the entry could not be read**: no OS keyring could be
used, and `problem` and `hint` at the top say why and what to do, or the read
failed, and the entry's own `problem` says why.

**Nothing here changes the exit code**, for `wallet`'s reason. Every entry
listed is one that a vault or a target in this run needs, so a missing one also
fails that vault or target, with that failure's message. This section shows
them in one place, before the connections.

**Each entry is read twice**: once here, and again by the vault or target that
needs it. On macOS that can mean a second Keychain prompt for an entry with
access control. The value is not kept between the two reads.

### `keyring`, emitted by `keyring set` and `keyring delete`

The same section, with the one entry the verb acts on, and two more fields:
`action` and `applied`.

```json
"entries": [
  {
    "entry": "vault-dev",
    "required_by": ["vaults.vault-dev.auth.token"],
    "present": true,
    "problem": null,
    "action": "replace",
    "applied": true
  }
]
```

**`action`** is `add`, `replace` or `unchanged` from `keyring set`, and
`delete` or `absent` from `keyring delete`. `unchanged` and `absent` change
nothing, so a second run reports one of them and `summary.changed` is 0
(invariant 9). **`applied`** is false on a dry run. **`present`** is whether
the entry held a value before the run. `required_by` lists what `doctor`
would list for the entry, and is empty when no config was loaded: the verbs
need none.

A `keyring set` whose entry holds a different value is refused with exit 8
unless `--replace` is given. On a dry run it is not refused: the action is
`replace`, and `SOPULI-W069` in `diagnostics` says that it needs `--replace`.
When a config is loaded and nothing in it names the entry, an `info`
diagnostic says so. The verbs write no events.

### `vaults`, emitted by `doctor`

Every store the configuration declares: whether it answered, whether this run's
credential was accepted, and how far its clock is from this machine's. P4 names
vault reachability and clock skew beside client presence and `TNS_ADMIN`.

```json
"vaults": [
  {
    "vault": "vault-prod",
    "type": "hashicorp",
    "status": "ok",
    "duration_ms": 41,
    "version": "2.0.4",
    "authenticated": true,
    "server_time": "2026-08-28T11:35:29Z",
    "skew_ms": -210,
    "skew_uncertain_by_ms": 1003,
    "skew_within_tolerance": true,
    "tolerance_ms": 60000
  },
  {
    "vault": "vault-dr",
    "type": "hashicorp",
    "status": "unreachable",
    "duration_ms": 2334,
    "detail": "the store did not answer within the timeout: timed out"
  }
]
```

**It is its own array, not part of `targets[]`.** A vault is neither a target
nor an account, so a widened `targets[]` would have a field that means nothing
for most of its rows. It is always present, `[]` included, as `install` is and
`wallet` is not: every estate that does anything has stores, so an empty array
is a real answer.

**The clock skew matters for locking.** `sopuli/lock/decide.py` compares a
lease's `expires_at` with *this* machine's clock, and allows `CLOCK_SKEW` for
the two to disagree. A host whose clock is minutes out takes over locks that are
still live, or refuses ones long dead, and the failure looks like a locking bug,
not a clock problem. `tolerance_ms` is that allowance, reported so that the
verdict can be checked.

**`status` has three values, not two.**

- `ok`: the store answered and can serve this run.
- `degraded`: it answered and cannot serve: sealed, standing by, not
  initialised, or refusing the credential it was opened with.
- `unreachable`: nothing recognisable answered.

`degraded` exists because the reader's next step differs: `degraded` sends
somebody to the vault, and `unreachable` sends them to the network. Going to the
wrong one costs an outage's worth of time.

**An answer the tool cannot read is `unreachable`, not `degraded`.** A proxy's
502 is not a Vault saying anything about itself, and treating it as evidence that
a store is there would make the survey worthless.
`sopuli/store/hashicorp/_errors.py` applies the same fail-closed rule to an
unrecognised 400.

**Only `unreachable` changes the exit code**, to 1, as an unreachable target
does. The vault is master and the direction is always vault → database
(invariant 6), so no `creds` verb can do anything with a store nobody can reach.
A degraded store and a skewed clock leave the run at 0 and appear in
`diagnostics[]` as `SOPULI-W010` and `SOPULI-W009`. That is P5's answer for
over-granted accounts applied to the same kind of question: `doctor` must not
refuse to survey an estate over a condition the person running it did not create.

**`summary` still counts targets.** A vault is not a target, and adding vaults to
`failed` to make the exit code look derivable would put a number in the document
that no `targets[]` entry explains. The exit code is not a function of the
summary, here or in `install`.

**Absent skew and zero skew are different answers.** A backend that exposes no
server time has `server_time`, `skew_ms` and the three fields beside it all
absent. Two clocks that agree have `skew_ms: 0`. Using this host's clock for a
store that cannot report one would produce a confident zero, which is the exact
confusion the measurement exists to avoid.

**The measurement says what it does not know.** The store answered at some point
during the round trip, so half the round trip, plus whatever the store rounds its
own answer to, is how much one request cannot pin down. That is
`skew_uncertain_by_ms`, and `skew_within_tolerance` is judged against the
*unexplained* part of the difference. So a slow link cannot create a skew
finding. That matters: an operator who once chases a clock that was fine stops
believing the next report. HashiCorp answers in whole seconds, so two
synchronised clocks report a small negative figure, not zero.

**`authenticated` absent means "not asked".** `sys/health` takes no token, so a
store whose credential expired last night answers it normally. The token is
looked up separately, and only where a sealed store would not refuse the lookup
and have the refusal blamed on the credential. Absent, `false` and `true` are
three findings, and none collapses into another.

**`detail` and `error` are not two spellings of one thing.** `detail` is always
the one-line answer to "why", whichever way the store failed. `error` appears
only where something **raised**: a backend with no module, a client that is not
installed, a refused login. Only those carry a category and a code worth
branching on. So read `status` to branch, `detail` for the reason, and `error`
when there is a classified cause.

**Nothing here writes.** P5 makes `doctor` change nothing. A reachability check
that proved itself by leaving a lease behind would change what it measures, and
on a lock mount a concurrent rotation would notice.

### `constraints`, emitted by `creds generate`

What the estate said a password may be, read before one was drawn (UC-1 §4 step
2). One entry for each target asked, and one for each account that answered. This
is from a tier-1 run:

```json
"constraints": {
  "source": "targets",
  "max_password_bytes": 128,
  "character_set": "AL32UTF8",
  "targets": [
    {
      "target": "appdb-alpha",
      "reachable": true,
      "max_password_bytes": 128,
      "measured_as": "utf-8",
      "character_set": "AL32UTF8"
    }
  ],
  "accounts": [
    {
      "target": "appdb-alpha",
      "account": "ACME_WEB_USER",
      "profile": "ACME_LOCAL_PROF",
      "verify_function": {
        "state": "named",
        "name": "ORA12C_STRONG_VERIFY_FUNCTION"
      },
      "password_reuse_max": "3",
      "password_reuse_time": "10",
      "password_versions": ["11G", "12C"]
    },
    {
      "target": "appdb-alpha",
      "account": "ACME_BATCH_USER",
      "profile": "ACME_COMMON_PROF",
      "verify_function": { "state": "unknown" },
      "password_reuse_max": "5",
      "password_reuse_time": "30",
      "password_versions": ["11G", "12C"]
    }
  ]
}
```

The second account's profile was created in the root with `CONTAINER=ALL`, so
its verify function reads as the literal `FROM ROOT` from inside the PDB.

**A section, not more warnings.** A diagnostic is for what the exit code
cannot say (§3), and everything else belongs in the section that names it. A run
that answered "what may a password be here?" with eleven warnings would have
nowhere to put the eleven answers. `SOPULI-W015` to `W017` are only what the
reading could not establish.

**Readings, never a verdict.** Nothing here predicts that a password will be
accepted. Only the byte count is binding. A verify function is arbitrary PL/SQL
that cannot be consulted (invariants 13 and 14), and a reuse history is hashed.
So `ORA-28003` and `ORA-28007` cannot be predicted before the statement is
issued, and the tool answers them by drawing again. The section says what the
run found out; `diagnostics[]` says what it could not check.

**A verify function has three states, not a nullable name.** `named`, `none` and
`unknown` are three answers. A missing name would merge the last two into the
one reading that misleads: "nothing will judge this password". §5's
`--preflight` rule applies: not knowing is not a finding. The run above shows
why: the account reported `unknown` was in fact guarded, and applying its staged
password was refused with `ORA-28003`.

**`unknown` is narrower than "a PDB".** On 26ai, a **common** profile read from
inside a PDB answers `FROM ROOT`. A local profile read in the same session
answers with its function's name. `DEFAULT`, which is common, answers `NULL`. So
the unreadable case is a user-created common profile seen from a PDB, and
treating every PDB as unknowable would refuse to report the ordinary case.

**`source` has three values.** `targets` means at least one database answered.
`products` means none did, and the product of at least one has a fixed limit,
which holds without a connection: PostgreSQL, MySQL, MariaDB and SQL Server
(#1338, run schema 1.80). `policy` means none did, no product has a fixed
limit, and the policy's declared length governed, which UC-1 §4 makes a legitimate fallback,
not a failure. `SOPULI-W067` names the targets whose product limit governed,
and `SOPULI-W015` the ones where the policy did. A run that asked nothing
(`--offline`) omits the section, because
"we could not find out" and "we did not look" are answers a report must never
merge. Absence is the fourth value. The run still holds the password to the
fixed limits there.

**A target that did not answer has its product's limit, where it has one**, in
`product_limit`, not in `max_password_bytes`, which is only ever a count a
target answered with. It counts toward the top-level `max_password_bytes` and
`strictest_target`, so those can name a target that did not answer. The text
line says `from appdb-pg's product` for one, and marks it in the list of
targets not read.

**It is present even when nothing answered**, as `install` is and `wallet` is
not. The section is evidence that the estate was consulted, and one that appeared
only when something was wrong could never be quoted as proof that nothing was.

**A target that did not answer carries its `error`**, as an unreachable target in
`targets[]` does: the category, the server's code and message, and the hint.
The fallback to the policy is the run's to take, but the reason is the
operator's to fix, and a wrong admin account and a listener that is down need
different fixes. The text output prints the message and the hint under the
`constraints:` line. Added in run schema 1.47.

**Every reading is kept.** A limit is a byte count *and* the character set it is
counted in, so 128 bytes of `WE8MSWIN1252` and 128 of `AL32UTF8` do not contain
each other: "stricter" is only a partial order. `max_password_bytes` at the top
is what a *generated* password was drawn against, which uses no character set.
`targets[]` carries every reading, because a *supplied* password must satisfy
each.

**`measured_as` is the codec, and `character_set` does not imply it.** An
unmapped character set falls back to `ascii` on purpose
(`driver/oracle/limits.py`). That refuses a non-ASCII password rather than
guessing its width, and a reader whose database refuses one should see the
reason here, not have to deduce it.

**The reuse resources are strings.** `UNLIMITED` is a word in a column a reader
expects numbers in, and the two resources interact: one of them `UNLIMITED`
beside a number is not the same regime as two numbers. They are reported, not
interpreted, because the run measured neither the interaction nor the hashed
history.

### `results[].changed` vs `results[].state`

These are separate on purpose:

- `state` is **what is true now** (`IN_SYNC`, `DRIFT`, `ROLLOVER_ACTIVE`, …);
- `changed` is **whether this run did anything**.

An idempotent re-run of `apply` reports `state: IN_SYNC, changed: false`. A
monitoring system watches `state`; a change-management system watches `changed`.
One field for both would break one of the two consumers.

`creds apply` shows the difference. It reaches `IN_SYNC` in two ways: by changing
the password, or by finding the database already had it. The second is
invariant 9 for this verb. `summary.ok` and `summary.changed` differ for the same
reason. `summary.unchanged` is the complement of `changed`, not of `ok`: it
answers "how much did this run leave alone?"

**`actions[]` carries the sequence, not just the outcome.** UC-1 §5 is a flow,
and an `apply` entry holds its steps in the order they ran. An entry that
declares `unlock` or a `profile` starts with `account_unlock` or
`attribute_set`, because an unlock is what makes the pre-flight login worth
attempting. Then come the pre-flight `verify`, the `password_set`, the `verify`
that confirmed it, and the `vault_promote`. Where nothing after the attributes
ran (a locked or missing account, an empty vault, an unreachable target), the
entry ends with `none` instead. `applied` on each says whether the step *ran*, never whether it
succeeded. A `verify` with `applied: false` is a login the lockout guard
declined, and a `password_set` with `applied: false` is a password that was
already right. With one action per result, "we did not need to change it" and
"we changed it and could not confirm it" would be the same row.

**`results[].rollover` is emitted for every account `apply` acted on**, not only
for accounts with an open window. `active: false` beside a
`profile_rollover_time` of `"1"` is a different fact from `active: false` beside
`null`. The first says a window opened and was closed in the run
(`--strategy direct`); the second says no window was possible. An apply row
has no `rollover_finish` action, even when the run closed the window, so this
field is where the regime each account ran under is recovered from, and
`--strategy` has no field of its own.

**A promotion is reported on every account in the document it promoted**, with
the version it produced, because they shared one compare-and-set. Where the
database was changed and the document was *not* promoted, the rows involved
carry `SOPULI-W049` that says so. Applications read `current`, and until the
promotion lands they read a password that part of the estate no longer has. That
is UC-1 §8's highest-severity row. It is a per-result warning, not a run-level
diagnostic, so it survives any filter a consumer applies to `results[]`. It goes
on a changed row that did not confirm, and on every confirmed row the promotion
was for (its stage was `pending`, or `previous` on a rollback) whose document
was held back without a write (#873). There are three causes, and the message
says which: the run was narrowed (`SOPULI-W027`), a guardrail skipped a target
the password is for (`SOPULI-W050`), or another row of the document did not
confirm. The summary counts those confirmed rows as `failed`, not `ok`, for the
reason it counts a failed write's rows that way below. `by_state` still counts
their state. A document that a lock takeover stopped the run before
(`SOPULI-W011`) is not reported this way: the run that took the lock may promote
it, so this run cannot say that `current` is stale.

**A promotion write that fails is reported on the rows, in the summary and as a
diagnostic.** Every target confirmed, so each row's `state` is still
`IN_SYNC` or `ROLLOVER_ACTIVE`: that is what is true of the database. Each row
the write was for also gets a `vault_promote` action with `applied: true`,
because the write ran, and the store's error as its `error`. It also gets a
warning that the promotion failed, even where this run did not change the
database. A sibling applied from `current` owed the write nothing, and gets none
of these. The summary counts the rows the write was for as `failed`, not `ok`.
`by_state` still counts their state. The run adds one `SOPULI-W033` per document,
naming the path, those accounts, the remedy and the store's message. Without
these, exit 4 would be the only sign that `current` was not promoted.

**The remedy is in `SOPULI-W033`, not on the row**, because it depends on the
run, which one row cannot see. It is the repair invocation the closing line
prints, narrowed and resolved the way the run was, so a rollback is repeated as a
rollback; a plain `creds apply` would undo it. After a compare-and-set conflict
it says to look at the document first. After a takeover (`SOPULI-W011`) it names
no re-run at all.

### `results[].overridden` and `results[].redraws`

**`overridden`** lists the account guardrails (`02-oracle-privileges.md` §4) that
`--force` waived on this row: the check that refused, and what it observed. It is
absent where nothing was waived, because the field records overrides, not
intent. Its `check` enum has no `declared`, `superuser`, `reserved` or
`global_privilege`: checks 1, 6, 8 and 9 are the refusals `--force` cannot
waive, so a document can never carry them
here, and an enum that admitted them would advertise an override the tool
refuses to make. `own_account`, check 7, is in it from run schema 1.62 (#1059).

**`redraws`** says how many *extra* passwords an account was given because the
server refused the value itself, with `ORA-28003` or `ORA-28007` (UC-1 §6.4). It
is emitted only when a redraw happened. It records redraws, not the budget for
them, and a `0` on every row of every ordinary run would hide the rows that have
one. Read it as "this row was applied more than once and reports the last
attempt", not as a failure: a redrawn account that ends `IN_SYNC` succeeded.

### `results[]` from the `account` verbs

The UC-2 verbs use the same `results[]` entry, with fields of their own.

**`account_status`** is the account's status as read *before* anything was
issued. It is emitted for a row the verb refused as well as one it changed,
because "I left it alone, and here is its state" is the whole answer for a
refused row. On Oracle it is the database's own `ACCOUNT_STATUS`. Compound
values are ordinary there: `EXPIRED & LOCKED` is real, and `LOCKED(TIMED)` is a
lock from failed logins, not a deliberate one. A substring test for `LOCKED`
cannot tell those apart, which is why the driver parses the value. PostgreSQL
has no status column, so the driver builds the word from `pg_roles`: `NOLOGIN`
where the role cannot log in, else `EXPIRED` where its `VALID UNTIL` has
passed, else `OPEN`.

**`state: LOCKED` from `account suspend` is not enough on its own.** A row can
read `LOCKED` with `changed: false` because the account was *already* locked, or
under `--dry-run` because it *would be*. The document's `dry_run` tells those
apart, and `account_status` says what state the database was actually in.

**`DECLARED`** is `account list`'s ordinary row: the declaration matched this
account, and the database has it. It is not `IN_SYNC`, because nothing was
compared: the verb never reads a password. An account the declaration names and
the database lacks is `ACCOUNT_MISSING`, which already meant exactly that.

**`declared_by`** says which `personal_accounts:` rule admitted the account:
`accounts '...'` for an entry that names it, or `profile '...'` / `role '...'`
for a predicate. `account list` exists for this field. Under a predicate the
answer is not in the configuration at all, because membership is a profile
assignment or a role grant ([H1](../decisions/log.md#h1)), so a record that says
an account is declared without saying by what cannot be checked later. It is
`null` where the declaration named an account the database does not have,
because there was nothing to resolve the rule against.

**`reset_at`** is when the reset journal says this account was last reset, from
the `reset_records:` store. It is absent where no journal is configured, and
`SOPULI-W023` says so. It is absent where the journal could not be opened or
read, and `SOPULI-W054` says so. **`reset_at` and `password_age_days` are two clocks, and
must not be merged** (UC-2 §3.2). The first is what this tool recorded; the
second is the database's own. On the unseen path, a database date *later* than
`reset_at` is a finding: somebody changed the password after the tool delivered
it, so the copy the person was told to fetch no longer works. A consumer that
averaged the two, or took whichever was present, would turn that finding into a
number.

**`RESET`** is what an `account reset-password` row reports: the thing that
happened to the account, as `LOCKED` is for `account suspend`. No existing word
fits. `IN_SYNC` claims a comparison this verb never makes, and the account's
own status differs by path (`EXPIRED` on the seen path, `OPEN` on the unseen
one), so neither describes the reset.

**`delivered`** is how the password was handed over: the delivery *method*,
never a value and never a destination. `manual` records the method and no
location, because the seen path's destination is a person, by a route the tool
did not carry. It is absent on a row that delivered nothing, which is every row
a run refused. `user apply` writes `delivered` and `handover` too, on a row
whose personal account it created (UC-4 §5.2).

**`handover`** describes a hand-over without being able to perform it: an
object with `accessor` and `expires_at`. It is a separate object because
`delivered` is a string that may never hold a destination, and because each
unseen method will have its own kind of handle for the same fact.

- **It holds the half that cannot fetch.** Vault returns two things beside a
  wrapped password: the token, which produces the password for whoever holds
  it, and the accessor, which names the wrap in the audit log and produces
  nothing. The token has no property here (§4).
- **It is present whenever a delivery put the password somewhere**, and absent
  otherwise. That is a fact about the path, not about how much the store said: a
  wrap that returned neither an accessor nor a usable TTL is still a hand-over,
  and the object is there with two nulls. On `manual` it is absent, because the
  destination is a person reading a screen.
- **`expires_at` comes from the store's clock, not this host's**: Vault's
  `creation_time` plus the TTL it actually applied, which a mount's `max_ttl` may
  have shortened below what the file asked for. It is reported and never
  enforced. The store already enforces the TTL, and a second clock would only
  disagree with it. On `vault_path` it is the `deletion_time` Vault gave the
  version it wrote, which a mount's own `delete_version_after` may shorten.
- **On `vault_path`, `path` and `version` say where the password went**, from
  run schema 1.63 and event schema 1.18: the KV v2 mount and path, and the
  version the write created. `accessor` is `null`, because there is no token to
  name. The person reads the path with their own Vault identity, so neither
  field retrieves anything, and together they find the person's read in Vault's
  audit device (UC-2 §6.6). Both are absent on every other method.
- **On `one_time_link`, `id` is the Yopass secret's id**, from run schema 1.64
  and event schema 1.19. `accessor` is `null`. The id cannot read the secret,
  because the key is not in it. Like an accessor it can destroy what it names:
  whoever holds it can fetch the ciphertext, which uses up the one view, or
  delete the secret, and the person's own fetch then fails. An unlicensed
  Yopass server keeps no record of the read, so the id is the hand-over's only
  record. Yopass returns no expiry, so `expires_at` is the `Date` header of the
  server's answer to the create, plus the `ttl`: the server's clock, as on the
  Vault methods. It is `null` when the answer has no `Date` header. `id` is
  absent on every method but these two (UC-2 §6.6, decided in #445).
- **On `onepassword_share`, `id` is the id of the 1Password item** the share
  was made from, from run schema 1.70 and event schema 1.21. `accessor` is
  `null`. The delivery deletes the item once the share exists, so the id opens
  nothing; it finds the item's events in 1Password's activity log. 1Password
  returns no expiry and no server time with the link, so `expires_at` is the
  tool's own clock, read just before the share is made, plus the `ttl`. The
  link stops working after the `ttl` from the share, so the reported time is
  never later than the real one (UC-2 §6.6, #446).

**`audited`** says whether the database audits the DBA's routes to acting as the
person (UC-2 §1): `true`, `false` or `"unknown"`. **`audited_detail`** says why:
the policies that record each action, the action nothing records, or what
stopped the tool from telling. `02-oracle-privileges.md` §5 says how the policies
are read. From a tier-1 run, with a `LOGON, ALTER USER` policy enabled:

```json
"audited": true,
"audited_detail": "LOGON by ACME_ROUTE_POL; ALTER USER by ACME_ROUTE_POL"
```

and with no policy enabled:

```json
"audited": false,
"audited_detail": "no enabled policy records LOGON or ALTER USER for ACME_DEV_ALICE"
```

- **`"unknown"` is a string, not `null`.** The decision (H10) names three
  values, and a `null` reads as a field nobody filled in. A reading the tool
  could not finish, such as a policy view the service account cannot read, is
  `"unknown"` and never `false`.
- **The tool records it and acts on nothing.** No warning and no refusal follow
  from any of the three values.
- **Both fields are present on an unseen reset, preview included**, on every row
  the guardrails let through. That includes an `ERROR` row from a later step,
  such as the reset's own rollover-window or byte-limit refusal. They are absent
  on the seen path, whose exposure does not depend on audit, and on a row that
  stopped before the check: an account that is missing, or one the guardrails
  refused.

**`account expire-password` rows** carry `password_expire`, the bare
`ALTER USER … PASSWORD EXPIRE`. That statement sets no password, so it cannot
report as `password_set`. The seen reset's `IDENTIFIED BY … PASSWORD EXPIRE`
does set one, and reports as `password_set`. A row carries two actions,
`rollover_finish` then `password_expire`, in the order the driver considers
them, and each is reported whether or not it was issued. On an account found at
`EXPIRED & IN ROLLOVER` only the first happens: the window is closed, the expiry
is not issued again, and the row reports `changed: true`. A row that never
reached the driver (refused, missing, unreachable or previewed) carries one
`password_expire` action with `applied: false`, as `account suspend`'s rows do.

### `statement` and `results[]` from `sql run`

From run schema 1.109. `sql run` (UC-3) emits a top-level `statement` and one
`results[]` entry per selected target: a read's in the config's order, a
write's sorted by target name, the order it ran them in.

**`statement`** holds the statement as sent: `text`, with CRLF turned into LF
and a trailing `;` or `/` line removed, and `kind`, `read` or `write`. A write
carries its plan `fingerprint` once every target is connected; a read has none,
and so does a write refused before it connected. The statement is not a
secret, so it is shown whole (UC-3 §6). It is present on a run the session
check refused (`SOPULI-20010`), so the record says what was not run. It is
absent where the statement itself was refused (`SOPULI-20009`).

**A result's `account`** is the account the run connected as: the `run_as:` or
`--as` user name as written, or `external`. It is `-` on a target of another
product, which is refused before an account is chosen. `changed` is `false` on
every read.

**`columns`, `rows`, `row_count` and `truncated`** are present on a target that
answered. `rows` holds one array per row, in the order of `columns`. A value is
converted as UC-3 §7 says: a whole number within plus or minus 2^53 is a
number, any other number is a string so nothing is rounded, a date is ISO 8601,
and bytes are hex. On PostgreSQL, `json`, `jsonb`, an array and a record are
JSON text, and a date that no ISO 8601 value holds, such as `infinity`, is the
server's text. `truncated` is `true` when the target had more rows than
`--max-result-rows`, or a value was cut at 4000 characters or bytes: an Oracle
LOB, or on PostgreSQL any value whose text is longer.
`row_count` is the rows shown, so on a read stopped at `--max-result-rows` it
is that number.

A target that could not be reached, or whose statement failed, is `ERROR` with
the server's code in `error.code`. One of another product is `SKIPPED` with
`SOPULI-20006`. From a run on two names for one PDB:

```json
"results": [
  {
    "account": "dba_alpha",
    "target": "free-pdb",
    "state": "READ",
    "changed": false,
    "columns": ["NAME", "VALUE"],
    "rows": [["open_cursors", "300"], ["processes", "200"]],
    "row_count": 2,
    "truncated": false
  },
  ...
],
"statement": {
  "text": "SELECT name, value FROM v$parameter WHERE name IN ('open_cursors', 'processes')\nORDER BY name",
  "kind": "read"
}
```

`V$PARAMETER.VALUE` is a string column, so `300` is a string.

**A write's results** have `columns` and `rows` empty, and `row_count` is the
rows the statement changed. `COMMITTED` is `changed: true`, every time (UC-3
§6). `ROLLED_BACK` is a dry run, or a write that changed 0 rows; it is
`changed: false`. `GUARD_FAILED` was rolled back because its count failed the
row guard, and `error.message` gives the count and the guard. A real write
where a target did not connect is refused before anything runs, with exit 8
and no `results[]`. Otherwise it stops at the first target that does not end
`COMMITTED` or `ROLLED_BACK`, and the targets after it are `NOT_ATTEMPTED`,
with `error.message` naming that target. A target of another product is
`SKIPPED` and has no `plan.units[]` entry. A dry run given `--plan` adds an
`info` diagnostic saying whether it matches. `summary.ok` counts `COMMITTED`
and `ROLLED_BACK`, and `summary.changed` counts `COMMITTED`. Each target has a
`plan.units[]` entry with the intent `sql_write`.

**`outcome_unknown`** is on every write result, and never on a read's. It is
`true` where the change may have taken effect: the commit was sent and then
failed, or Ctrl-C stopped a real write while the statement ran on that target.
The state is then `ERROR`, and `error.message` says the outcome is unknown.
After a failed commit the server's message follows, and the exit code counts
the target as possibly committed. After Ctrl-C the exit code is 8. From run
schema 1.111 it is `true` too on MySQL and MariaDB where a rollback could not
undo a change to a table without transactions (`1196`, UC-3 §4), a dry run's
result included: the rows changed although nothing was committed. The code is
`1196`, the run stops there, and the exit code counts the target as changed.
So does a MySQL or MariaDB write whose connection was lost while it ran, before
any commit: the server's `1196` cannot be read then, so a kept change is not
ruled out. `changed` stays `false` there, and `summary.changed` does not count
the target, because nothing was committed; `outcome_unknown` is the field that
says the rows may differ.
On every other write result `outcome_unknown` is `false`. That includes every
other dry run, which commits nothing. A consumer reads the field and need not
parse the message.

From run schema 1.114 `user apply` (UC-4) sets `outcome_unknown: true` on an
account whose `CREATE USER` was being issued when the run was interrupted: the
statement may have run, so the account may exist. It sets it too on a personal
account whose `CREATE USER` raised after it went out and whose account cannot
be read again, because the session is gone or the read fails, so it may have
committed (#1749). Where the read finds the account, the `create` action is
`applied: true` and the token is handed over; where it finds none, the
delivered value logs in nowhere. Neither is `outcome_unknown`. The `create` action has
`applied: false` and a detail that says it may have run, `changed` stays
`false`, and the state is `ERROR`. The run raises `SOPULI-W081` for it where a
`pending` is staged, and `SOPULI-W031` or `SOPULI-W032` for its connection, as
for a create that was issued. A create the server refused after the password
crossed raises `SOPULI-W031` or `SOPULI-W032` too. Every other `user apply` result
has no `outcome_unknown`.

From a real run on two names for one PDB, where the statement changed the row
on the first name, so the second found none:

```json
"plan": {
  "units": [
    { "account": "dba_alpha", "target": "free-pdb", "intent": ["sql_write"] },
    { "account": "dba_alpha", "target": "free-pdb-again", "intent": ["sql_write"] }
  ],
  "blast_radius": { "targets": 2, "accounts": 1, "environments": [] },
  "confirmation_required": false
},
"results": [
  {
    "account": "dba_alpha",
    "target": "free-pdb",
    "state": "COMMITTED",
    "changed": true,
    "outcome_unknown": false,
    "columns": [],
    "rows": [],
    "row_count": 1,
    "truncated": false
  },
  {
    "account": "dba_alpha",
    "target": "free-pdb-again",
    "state": "GUARD_FAILED",
    "changed": false,
    "outcome_unknown": false,
    "columns": [],
    "rows": [],
    "row_count": 0,
    "truncated": false,
    "error": {
      "category": "policy",
      "message": "the statement changed 0 rows, and the guard allows exactly 1 row; it was rolled back",
      "hint": "check the rows on this target, then dry-run again"
    }
  }
],
"statement": {
  "text": "UPDATE dba_alpha.acme_settings SET flag = 1 WHERE name = 'audit' AND flag = 0",
  "kind": "write",
  "fingerprint": "abed8d8b234d"
}
```

It exits 4.

---

## 3. Enumerations

Enums are part of the contract. Adding a value is a minor version bump; removing
or renaming one is major.

<!-- checked-list: enum state -->
**`state`** — `IN_SYNC`, `DRIFT`, `PENDING_APPLY`, `ROLLOVER_ACTIVE`,
`ACCOUNT_MISSING`, `LOCKED`, `EXPIRED`, `UNVERIFIABLE`, `SKIPPED`, `ERROR`,
`VAULT_ONLY`, `DECLARED`, `RESET`, `REPORT_OK`, `REPORT_PROBLEM`, `NOT_CHECKED`,
`NO_RULE`, `UNDECLARED`, `PROFILE_MISSING`, `READ`, `COMMITTED`, `ROLLED_BACK`,
`GUARD_FAILED`, `NOT_ATTEMPTED`, `CREATED`

**`user apply` has one state of its own** (UC-4), from run schema 1.114:
`CREATED`, an account the run created and then granted its declared roles. An
account that already existed and matches the config at the end is `IN_SYNC`,
and `changed` says whether the run issued a statement on it. A dry run reports
a missing account as `ACCOUNT_MISSING` and one it would change as `DRIFT`. An
account the guardrails turn away is `SKIPPED`, and one whose step failed is
`ERROR`, with the steps not done named in its `actions[]`. A personal account
named with `--account`, on a target where nothing declares it, is
`UNDECLARED` where it exists and no `profile:` or `role:` entry admits it, and
`ACCOUNT_MISSING` where it is missing and only such an entry could admit it,
on a real run too. Both rows are informational: they never change the exit
code (#1749). `summary.not_declared` counts them, and `total`, `ok`,
`changed` and `failed` leave them out; `by_state` counts every row. The
closing line of the text says "N not declared". A run that stops on a lock
another run took reports each account it did not reach as `NOT_ATTEMPTED`, so
`results[]` covers the plan's units.

**`sql run` has five states of its own** (UC-3), from run schema 1.109: a read
answered (`READ`); a write was committed (`COMMITTED`); a write was rolled
back, on a dry run or because it changed no row (`ROLLED_BACK`); a write was
rolled back because its row count failed the row guard (`GUARD_FAILED`); the
target was not tried (`NOT_ATTEMPTED`), because a real write stopped at an
earlier target, or because an earlier target refused the password typed for
the same user, which is then not tried again (UC-3 §2). A target that could
not be reached, or whose statement failed, is `ERROR`, and a target of a
product `sql run` does not run on is `SKIPPED`.

**`report accounts` has six states of its own** (UC-5 §3): every check had a
rule, ran and passed (`REPORT_OK`); a check found a problem
(`REPORT_PROBLEM`); a check could not run truthfully on this target
(`NOT_CHECKED`); nothing in the file states a login, a profile or a setting
that the target's product has, for the account (`NO_RULE`); the file does not
declare the account (`UNDECLARED`); a
profile the file expects is not on the target (`PROFILE_MISSING`). An
undeclared account is information and never changes the exit code. A missing
account is `ACCOUNT_MISSING`, as in the other verbs. `REPORT_OK` is not
`IN_SYNC`: it says the rules found nothing wrong, not that a credential is
healthy.

**A check's `outcome`** is `ok`, `problem`, `not_checked` or `no_rule`, and,
from run schema 1.93, `not_applicable`: the target's product has no concept of
the check, such as `password_lifetime` on PostgreSQL or an `oracle.profile` on
any product but Oracle (#1458). It is never a gap, so it never sets the exit
code and never makes an account `NOT_CHECKED`. An account whose every stated
check is `not_applicable`, with no `login:`, is `NO_RULE`, and its
`findings[]` still list each of those checks as `not_applicable`.

**A finding's `check`** is `password_lifetime`, `lock`, `profile`,
`failed_login_limit` or `present`, and, from run schema 1.94, `valid_until`: a
PostgreSQL role's `VALID UNTIL` against a rule's `postgresql.valid_until`
(#1459). A date in the past is a `valid_until` problem on a role that can log
in, whether or not a rule states the key. On a `NOLOGIN` role only the rule's
key judges the date (#1468). On every other product the check is
`not_applicable`.

`PROFILE_MISSING`, from run schema 1.86, is about a target, not an account, so
its `account` is `-`. A profile that a `reports.accounts` rule or an
application's policy expects on the target does not exist there. It is one
result for the target, however many accounts are expected on the profile, and
it is a problem: the run exits 3. `missing_profile` names the profile, and
`expected_by` says what expects it as config paths, `reports.accounts` or
`policies.<name>`. A `reports.oracle.profiles` entry alone never expects a profile to
exist ([#1390](../use-cases/uc-05-fleet-reports.md#4-the-accounts-report)).

**`VAULT_ONLY` is what `creds generate --promote` reports**: the vault holds this
password, and no database has been asked. No other value would be true of that
result:

- `IN_SYNC` claims a match that nobody checked.
- `DRIFT` claims a comparison that never happened, and exits 3, so a successful
  adoption would exit non-zero.
- `PENDING_APPLY` sends `check` and `apply` looking for a `pending` that is not
  there.
- `UNVERIFIABLE` means "tried and could not", and `check` relies on that meaning.
- `SKIPPED` would be false, and emitting no `results[]` at all would leave the
  verb that writes the field applications read with nothing machine-readable to
  say about what it changed.

So the enum has a value of its own for it. A consumer that switches over every
`state` value had to handle it once.

**It is not `PENDING_APPLY` with the stage swapped.** `PENDING_APPLY` says a
rotation is in progress and something waits to be applied. `VAULT_ONLY` says no
rotation is in progress. `creds apply` still follows a `VAULT_ONLY`: it finds the
databases behind the vault and converges them. But a consumer that counts
rotations in progress must not count these, and `check` correctly finds no
`pending` here.

<!-- checked-list: enum action_kind -->
**`action_kind`** — `none`, `generate`, `vault_write_pending`, `vault_promote`,
`vault_rollback`, `password_set`, `rollover_start`, `rollover_finish`,
`account_unlock`, `account_lock`, `password_expire`, `attribute_set`, `verify`,
`sql_write`, `external_secret_refresh`, `kubernetes_secret_write`, `create`,
`grant`, `revoke`, `default_role`, `attribute`, `create_user`

`create`, `grant`, `revoke`, `default_role` and `attribute` (from run schema
1.114), and `create_user` (from 1.117), are `user apply`'s steps (UC-4 §4), in
the order it runs them: `create_user` comes after `create` and before the
grants, one for each database in SQL Server's `mssql.databases` where the
login has no user, and its `detail` names the database. A unit's
`plan.units[].intent` lists the kinds of the steps planned for that account
once every account is read, and is `none` for an account that matches the
config or that the guardrails turn away. Each step is also in
`results[].actions[]`, one action per step, with a
`detail` that names the role or the attribute. There, `applied` is whether the
run issued the statement. A `default_role` step re-reads the account after the
grants and issues nothing where every declared role is already a default role,
and a `revoke` of a role the account no longer holds issues nothing, so each
can be `applied: false` on a real run. A dry run issues nothing. A result's
`provision_findings[]` lists what the run found and did not change, each with a
`code` and a `subject`: `EXTRA_ROLE`, a role the config does not list, kept
under add-only; `COMMON_ROLE_KEPT`, a common grant `roles_exact` cannot revoke
from a PDB session; `DIRECT_PRIVILEGE`, a system privilege granted directly;
and `TABLESPACE_NOT_MOVED`, a default tablespace left as it is because the
account owns segments. From run schema 1.115, on PostgreSQL: `GRANT_KEPT`, a
role another role granted, which `roles_exact` cannot revoke on 16 and later
(UC-4 §7.2); `NOT_INHERITED`, a declared role held through a membership that is
not inherited; and `NOINHERIT`, an account with that attribute, subject
`account`. From run schema 1.116, on MariaDB: `PLUGIN_NOT_CHANGED`, an
existing account whose plugin is not the entry's `mariadb.plugin`, subject the
account's plugin, which the run leaves as it is (UC-4 §7.4). From run schema
1.118, on SQL Server, each with the subject `policy_flags`:
`MUST_CHANGE_PENDING`, an existing login whose policy flags differ from the
declared ones while `MUST_CHANGE` is pending, so the server turns no flag off;
and `POLICY_FLAGS_HELD`, the same while the vault holds UC-1's record of the
login's flags for a password change in progress, or UC-2's reset record of a
personal login's flags, kept by an unseen reset (UC-4 §7.5). The run leaves
the flags as they are, and a later run sets them. `AMBIGUOUS_ROLE`, `AMBIGUOUS_PROFILE`, `NOT_INHERITED` and
`NOINHERIT` refuse the run at plan time, so they appear on a result only for a
personal account another run created after the plan, which is then `SKIPPED`
(#1749).

A personal account's `create` detail names the delivery method its first
password goes by, on a dry run too (UC-4 §5.2). A row whose personal account
the run created has `delivered` and `handover`, as `account reset-password`'s
row has them, whatever happened to its grants. So has a row whose create was
interrupted once its statement was out, or raised and could not be read again
(`outcome_unknown`), or raised and was then found to exist: the account may exist with that password, so the
token is handed over, and the error's hint names `account reset-password`. The retrieval credential is
printed after the table, or to stderr under a machine format, and is never in
the document (§4).

`sql_write` is the plan intent of `sql run --write` on each target (UC-3). It
appears only in `plan.units[].intent`.

`external_secret_refresh` (from run schema 1.110) is `creds apply`'s and
`creds rotate`'s request, after a promotion, that External Secrets Operator
refresh the ExternalSecret an application's `kubernetes:` block names (C18,
`01-configuration.md` §3). It is in the intent of each unit whose application
has a block, and the unit's `external_secret` names the ExternalSecret as
`context`, `namespace` and `name`. In `results[]` it follows `vault_promote` on
each row of a promoted document, a rollback's included. `applied` is whether
`kubectl` ran for it: false where `kubectl` was not found or could not start,
or an earlier call on the same context timed out. The detail says whether ESO
took the request. The tool annotates each ExternalSecret
once a run, after every promotion, so the rows of one ExternalSecret share one
action. A failure is `SOPULI-W078`, and the exit code does not change.

`kubernetes_secret_write` (from run schema 1.112) is `creds apply`'s and
`creds rotate`'s write of `current` into the key of an existing Kubernetes
Secret that an application's `kubernetes:` block names (C19,
`01-configuration.md` §3). It is in the intent of each unit whose application
names a key, and the unit's `kubernetes_secret` names it as `context`,
`namespace`, `name` and `key`. In `results[]` it follows `vault_promote`.
`creds apply` adds it to every row whose application names a key and whose
`current` the run knows, promoted or not, because a later run repairs a key an
earlier write missed; `creds rotate` adds it only to the rows of a promoted
document. A row with no password read, such as one whose document was not
found, gets none. `applied` is whether the key
was written: false where it already held `current`, so a second run reports
`changed: false`, and false where it was not written. A key that was written
makes the row `changed: true`. The tool writes each key once a run, after
every promotion, so the rows of one key share one action. A failure is
`SOPULI-W079`, and the run exits 4 where it would have exited 0.

The action list is a readable trace of the UC-1 §8 sequence. A completed rotation
of one account on one target reads:

```json
"actions": [
  { "kind": "generate",            "applied": true },
  { "kind": "vault_write_pending", "applied": true },
  { "kind": "password_set",        "applied": true },
  { "kind": "verify",              "applied": true },
  { "kind": "vault_promote",       "applied": true }
]
```

An interrupted rotation stops partway, and where it stopped says which recovery
in the UC-1 §8 table applies.

`attribute_set` is what UC-1 §5's other attributes report as, profile
assignment first. One kind covers several attributes on purpose: a new enum value
per attribute would mean a minor bump each time, on a field consumers branch on.
**The `detail` tells them apart**, for example `"profile ACME_LEGACY_PROF ->
ACME_APP_PROF"`, so every implementation writes one.

`account_unlock` is UC-1 §5's first opt-in attribute, and comes first in the
list because it happens first: an unlock is what makes the pre-flight login worth
trying. It is emitted whenever the policy declares the attribute, with
`applied: false` where the account was not locked. Otherwise a consumer would
have to read "not declared" from "not present", which is reading the policy out
of the results. `results[].changed` covers every change on the row, so an account
that was unlocked and needed no new password is `changed: true`, with a
`password_set` that did not apply.

**`error.category`** — `config`, `selection`, `connectivity`, `authentication`,
`authorization`, `capability`, `policy`, `vault`, `database`, `lock`, `internal`.
Categories are stable. `error.code` carries the vendor detail (`ORA-01017`), or a
tool code from the registry below (`SOPULI-20001`). Consumers branch on the
category and log the code.

**`install.*[].status`** — `installed`, `not_installed`, `not_implemented`. Three
values, not two, because the two failing values have different remedies: `pip`
fixes one, and nothing the operator installs fixes the other.

**`verification.method`** — `login`, `hash`, `both`, `none`.
`lockout_margin_hit` records the UC-1 §7 case where the tool *declined* to try a
login because the account was near its lockout threshold. That outcome is not a
failed verification, and must not be reported as drift.

**`verification.result`** — `pass`, `fail`, `skipped`, `unavailable`, and
`stored` from run schema 1.74. `stored` comes only after a change, from
`creds apply` and `creds rotate` on a MySQL account the tool cannot log in as
(#1223). The server's `password_last_changed` for the account is no earlier
than the server's clock as read just before the tool's statement. It is weaker
than `pass`: it shows a change at or after the statement, which is almost
always the tool's, and no client logged in with the password. The account's `state` is `IN_SYNC`, and its pending password can be
promoted. `method` is `none`, because no login and no hash comparison was made.

### Diagnostic codes

Every warning has a `diagnostic.code` from this registry (the rule is below the
table). The schema keeps the field optional, because an `info` diagnostic has no
code. A code is part of the contract, like an enum value: adding one is a minor bump,
and changing what one means is not allowed at all. The *message* around it is
not contract and may improve.

| Code | Meaning |
|---|---|
| `SOPULI-W001` | A store in this run is `locking: advisory-only`, so its lock record was written without compare-and-set. The run has no fence: two runs that start in the same second can both believe they hold the lock |
| `SOPULI-W002` | A lock was taken from its holder: automatically, because it was past its expiry and `locking.break_expired` allows that, or on purpose by `sopuli lock break`. The previous holder is fenced, so its next check fails, but it may have applied changes before then |
| `SOPULI-W003` | A `vaults:` entry names a backend this machine cannot serve. The config is valid and the install is incomplete (ADR-006, E4). What that means depends on the command: `config validate` warns and exits 0, `doctor` reports an `error` and exits 9 (E6), and any command that resolves the store to a client fails: with `SOPULI-20001` where the client is not installed, and with `SOPULI-20005` where this build has no module for the `type` |
| `SOPULI-W004` | A store in this run is `tls.verify: false`, so its certificate is not checked, and anything on the network path can read every secret that crosses it. The setting is under P3's safety ratchet, so no layer can weaken it further, but nothing in the run undoes it either (ADR-005) |
| `SOPULI-W005` | A store in this survey has no `list` capability, so `lock status` reported only the paths the configuration declares. A record at a path the file no longer names would not appear, in that store. Everything reported is accurate; the survey is narrower than it looks. `vault orphans` raises it too, from run schema 1.57 (#999): there no orphan in that store would appear |
| `SOPULI-W006` | A `targets:` entry names a driver this machine cannot serve. Each command weighs it as it weighs `SOPULI-W003`. They are two codes on purpose: one code for "some backend is missing" would not tell a store the tool cannot reach from a database it cannot reach, and those are different outages. Emitted once per driver *type*, not once per target, because an estate generates targets by the dozen from one `target_sets:` entry |
| `SOPULI-W007` | The estate uses `auth: external`, and this machine has no auto-login wallet that this process can read. The connection will fail as an Oracle *login* error, which is the most misleading way for a file-permission problem to appear, so this says why in advance. It is a warning, not a verdict: the target's own reachability decides the run |
| `SOPULI-W008` | A wallet file in this run's `TNS_ADMIN` can be read by somebody other than its owner (P4). An auto-login wallet is a credential: whoever can read it can authenticate as the account it holds. `doctor` warns and never fails, for the reason P5 gives for over-granted accounts |
| `SOPULI-W009` | This machine's clock is further from a configured store's clock than the advisory lock tolerates. A lease's expiry is compared with the local clock, so a run on this host will take over locks that are still live, or refuse ones long dead, and the failure looks like a locking bug, not a clock problem. `doctor` warns and never fails: the condition is real, this run did not create it, and refusing to survey the estate would block the person who ran it |
| `SOPULI-W010` | A configured store answered and cannot serve this run: sealed, standing by, not initialised, or refusing the credential it was opened with. A store that could not be *reached* is different: it fails the run and gets no code. Here something answered, so the reader goes to the vault, not to the network |
| `SOPULI-W011` | Another run took over this run's lock while it was running, found at a fence check. This run stopped before its next change and promoted nothing, so the vault still serves what it did before. But whatever it had already applied to a database stands. The code exists because the exit code cannot say this: a fenced-out run exits 4, like a run whose targets failed. The second is repaired by running `apply` again, and the first must not be. `SOPULI-W002` is the other side of the same event. They are two codes because "I broke somebody's lock" and "my lock was broken" are opposite things to be paged about |
| `SOPULI-W012` | A rotation promoted a secret document and then read a different password back out of it, or could not read it back (UC-1 §8 step 8). The message names the accounts, and the store's message for a document it could not read. Every database took the new password and the vault acknowledged the promotion, so nothing needs undoing, and `apply` converges what is left. But until the vault serves what it accepted, an application that fetches `current` may get the old password. It has its own code for `SOPULI-W011`'s reason: the run exits 4, as a run with half its targets failed does, and the two need opposite responses. Here the *databases* are converged and the vault is not confirmed, so the reader looks at the store. For a stale read, replication lag on a mount with read replicas is the usual cause. For a failed read, the store's message says why. An account a guardrail skipped is not compared, because its staged password stays in `pending`, so it does not raise this code, from run schema 1.56 and event schema 1.17 (#1000) |
| `SOPULI-W013` | An account's password is in its grace period: past `PASSWORD_LIFE_TIME`, inside the window `PASSWORD_GRACE_TIME` allows, and **still working** (UC-1 §6.4). It is on `results[].warnings[]` beside the state, not a state of its own, because `state` is one field and the account may be `IN_SYNC` or may have drifted. A value of its own would hide the answer the reader came for. It is read from `DBA_USERS.ACCOUNT_STATUS`, so it is reported even on a run with no login. It is not read from `ORA-28002`, which 26ai does not send |
| `SOPULI-W014` | A login **succeeded**, and the server attached a diagnostic to the connection without raising. A password in its grace period is the usual cause: the login works, and Oracle puts the notice on the connection. The verification passed. The message is carried verbatim with its vendor code. The code is *data* and is never matched against a list, because the same condition is `ORA-28098` or `ORA-28011` on one release, depending on the profile. It can appear beside `SOPULI-W013` for one account. Those are two sources, what `ACCOUNT_STATUS` says and what the server said on this login, and they are reported side by side, not deduplicated, because telling them apart would need the code list this refuses to keep |
| `SOPULI-W015` | `creds generate` could not read a target's password constraints, so the policy's declared length governed the draw (UC-1 §4 step 2). A target whose product has a fixed limit gets `SOPULI-W067` instead. It is a **warning**, not an error, because UC-1 §4 makes the fallback legitimate: operators do stage a password for an estate that is down. The run may not stay quiet about it, because a password drawn against a policy alone and one drawn against a database that answered are different claims, and nothing in the password tells them apart. One code covers both cases, no target answered and some did, because the remedy is the same and the message names the targets. `--offline` emits nothing: the operator has said they know, and a warning that fires because a flag was passed teaches readers to filter it |
| `SOPULI-W016` | An account's profile names a password verify function, or the run could not establish whether it names one: a common profile read from inside a PDB answers `FROM ROOT` (UC-1 §4 step 2). **Reported and never acted on.** The function is arbitrary PL/SQL that cannot be consulted before the statement is issued (invariants 13 and 14), so this does not predict that the password will be refused, and `creds apply` draws again if it is. It says that something other than the policy will judge this password. The not-knowing case shares the code because the consequence is the same, and the message says which case it is. It must never report the unreadable case as "no verify function", which reads as a guarantee. One per target and profile, because that is where the function lives: forty accounts on one profile are one fact |
| `SOPULI-W017` | An account's profile restricts password reuse, and the run was given a password instead of drawing one. **Only under `--from-stdin`**, so it is not part of `SOPULI-W016`. A fresh random password cannot collide with a hashed history, so a reuse warning on an ordinary draw would fire on every run and mean nothing. A supplied password is whatever an external system dictated, and that can be the one it had last year. The two resource values are carried and not interpreted: they interact, and the run measured neither the interaction nor the history |
| `SOPULI-W018` | One of `02-oracle-privileges.md` §4's account guardrails could not run against a target, because the run could not read the fact it checks. The run **went ahead** and applied the other checks. In this build it is always check 3, the password file: `V$PWFILE_USERS` is outside that document's default grant set on purpose, so the code appears on a correctly installed estate, and the optional grant removes it. Without the code, nothing in the exit code, the states or `results[].overridden` would say that one check contributed nothing. **Not a refusal**, because the estate that cannot answer is the correctly installed one, and refusing would change nothing anywhere. **One per target and check**, because a missing grant is a property of the database. **Printed as well as serialised**, because a warning nobody sees in the default output has not been reported. `creds apply` and `creds rotate` emit it, and `account suspend`, `account expire-password` and `account reset-password` from run schema 1.53 and event schema 1.14 (#971) |
| `SOPULI-W019` | A lock path is not guarded against a write without compare-and-set. The run's own lock was still taken with compare-and-set and its fence held, so the result is correct. What is missing is the store refusing such a write from **anybody else**, including an operator with a vault CLI or console. It has a code because the run exits 0 and the condition is a property of the path, still there on the next run. **One per path**, not per store, unlike `SOPULI-W001`: advisory locking is one fact however many locks it covers, and this names a path. **On HashiCorp**, the path was created without `cas_required`, because this run's store credential may not write path metadata; only the run that creates the path emits it, and every later run finds `cas_required` unset and is refused with exit 5. **On OCI**, no such setting exists, so every run that takes a lock emits it for each lock path: only IAM keeps other writers off, and the run says so each time rather than claim a guarantee it cannot check (#1152) |
| `SOPULI-W020` | The document given to `creds apply --repair` is old enough to mention. **A warning, never a gate.** A threshold that refused would be wrong for somebody, and the run it stopped would have been safe: the set can only narrow (invariant 5), and a pair already repaired costs one login and reports `changed: false`. So a stale document wastes work and does no harm. It **names the age**, not the threshold, because a reader decides from "eleven days" whether that is still the estate they are looking at. It has a code because the run exits 0 having done less than the operator may have expected, and nothing else in the document says the narrowing came from something written last week. **Printed as well as serialised**: the emitter writes the document or the text, never both, and the person who typed the flag is who this is for |
| `SOPULI-W021` | The database would not say when an account's password was last set, so `results[].password_age_days` is absent and `creds status` prints `-` under `DB_PW_CHANGED`. **The message says why**, because the three causes need different responses. The release has no `DBA_USERS.PASSWORD_CHANGE_DATE` (18c, 11.2) and the service account lacks `READ ON SYS.USER$` to read `PTIME` instead, which a grant fixes. Or a value could not be read, which is worth investigating. Or the product records no such date, which nothing fixes: PostgreSQL's message is "PostgreSQL does not record when a role's password was changed" (#1072). It exists because a consumer cannot see a dash: a documented field that vanishes for some targets, with nothing saying why, is a hole in the contract. **One per result, on `results[].warnings[]`**, beside the field it explains, unlike `SOPULI-W018`'s grouping per target: a consumer reading one result should not have to join it to a run-level array. The text output groups it per target. `creds check`, `creds status` and `account list` emit it. It is informational: nothing depends on the database's date ([Q9](../decisions/log.md#q9)) |
| `SOPULI-W022` | A target's admin credential, or the run-as credential `sql run` connects with (from run schema 1.109), was read from an environment variable. The message says which: `the admin credential` or `the run-as credential`. P2 lists `env` last in its bootstrap order and **supports** it, for an estate with no other way in, so this is a flag and never a refusal. `01-configuration.md` §3a says the source "stays flagged wherever it is reported". The run connects, succeeds and exits 0, and nothing else in the document says *how* the tool got the credential: without the code, a run that used a wallet and one that used a variable a CI job exported look the same. **The message names the variable**, from `Resolved.source`, because the reader next looks at where it is set. **One per target per run**, deduplicated on code and target: one run may resolve a target twice (`creds apply --strategy` pre-flights and then applies), and the configuration did not change in between. It is keyed on `admin.LOW_ASSURANCE`, not on the method name, so another low-assurance source would be flagged with no change at the reporting sites. **Every command that connects emits it**, because each one resolves its admin credential through `cli._admin_credential`, and `sql run` resolves its run-as credential through `cli._open_sql_session`, which deduplicates the same way. **Only `doctor` prints it.** P2 asks for the flag in output, so something must print it. But it is a property of the configuration, the same on every run until the file changes, and a line under every rotation would be a warning readers learn to filter. `doctor` is the command that reports on the setup, and `diagnostics[]` is where anything that alerts reads it |
| `SOPULI-W023` | `account list` had no reset journal to read, so its `RESET_AT` column is empty for every row and `results[].reset_at` is absent. The configuration declares no `reset_records:` block, which is **a documented mode, not a fault**: UC-2 §3.1 keeps the journal optional, because the seen (`manual`) path may have no store at all. It is `SOPULI-W021`'s rule applied to the other date column: a documented column that vanishes with nothing saying why is a hole in the contract. **One per run, not one per result.** That is the difference from `SOPULI-W021`: a missing journal is a property of the configuration and the same on every row, while whether the database reports a password change date can differ between two accounts on one target. A journal that has no record for this account yet is not a finding, and gets no code. The text output prints it as a note under the table when at least one target answered |
| `SOPULI-W024` | `account reset-password` wrote no record of a reset, because the configuration declares no `reset_records:` block. The run document and the database are the whole record of it, and **no advisory lock was taken on the account either**. Those two facts have one cause (UC-2 §3.3), and an operator told only the first would not learn that two concurrent resets are not serialised. **Raised at plan time**, before the password changes, so an operator who did not mean to run this way can still stop. A **documented mode, not a fault**, for `SOPULI-W023`'s reason. It is a separate code because that one explains an empty column in a listing, and this one says a change went unrecorded |
| `SOPULI-W025` | A reset succeeded, and its record could not be written. **A warning on a successful run**, never a rollback and never a non-zero exit: the password has already changed and the person still needs it, so failing would report a false negative about the part that mattered (UC-2 §3.4). It is separate from `SOPULI-W024` because the next step differs. An absent journal is a configuration somebody chose. Here a store answered: a revoked token, a policy that grants read and not write, or a mount that is not there. The store's own message comes **last** in the text, so its punctuation ends the sentence |
| `SOPULI-W026` | A password was delivered, and the notification saying so could not be sent. The account **and the target** are named, because a reset can notify once per target, and two failures would otherwise read the same. A warning on a successful run, for `SOPULI-W025`'s reason and more so: the notification carries nothing anybody needs (UC-2 §6.1 limits it to "a password is ready"), so all that is lost is that somebody must be told another way. The webhook URL is never in the message. It is itself a credential ([C9](../decisions/log.md#c9)), and `httpx` puts it in the text of its own errors, so the message carries the exception's class name instead |
| `SOPULI-W027` | A secret document was not promoted, because the run was narrowed past pairs the promotion needs (UC-1 §5's *promotion gate*): the same credential on a target outside the run, or another account in the document with its own `pending`. The databases in scope **were** changed, `pending` stays, and the run exits 4. It has its own code for `SOPULI-W011`'s reason. A run whose targets failed also exits 4, and the same narrowed run repairs it. This one is finished only by a **wider** run that covers the pairs the message names; repeating the narrow run withholds the promotion again. The text output's `repair with:` line keeps the run's selectors, so it does not name that run, and it is not printed when this, or this and `SOPULI-W050`, is all that held the run back (#1364). It is also raised under `--dry-run`, where it says what the run would withhold |
| `SOPULI-W028` | A rollback (`creds apply --source previous`) reached the statement on an account whose profile restricts password reuse, or, under `--preflight`, is planned against one. One entry per target and profile, naming `PASSWORD_REUSE_MAX` and `PASSWORD_REUSE_TIME` as the database spells them. `previous` is usually a password the account held one change ago, so `ORA-28007` is likely. Where one limit is `UNLIMITED` and the other a number, a password the account has held is never accepted again. Reported, not interpreted, as UC-1 §4 does with the same two values, and raised whichever way the statement went. Under `--preflight` the survey raises it before any statement, from the profile it already reads, which is the only way a `--dry-run` carries it. The run then does not repeat it for that target and profile. It is not raised in advance where the run would first move the account to another profile, because the new profile's limits are not read; the run's own reading covers that case. It has its own code, not a wider `SOPULI-W017`, because that code means a *supplied* password, and a consumer branching on it would be told something false. On such a profile the way back is a rollover window (UC-1 §6.3), not a rollback |
| `SOPULI-W029` | The server refused a password the run applied, with `ORA-28003` or `ORA-28007`, so the run drew another and staged it, to be applied again to every target of that account (UC-1 §6.4). One entry per draw, naming the account, the version staged and the server's message. It says a draw happened, not that the new password was accepted: the result rows say whether the re-apply succeeded, and `results[].redraws` counts the draws |
| `SOPULI-W030` | The server refused a password the run applied, and the run was not allowed to draw another (UC-1 §6.4). The reason is one of these: nothing shows this tool drew the password, the redraw limit was reached, the account has no policy to draw from, or the run is a rollback. The message names which. The target that refused keeps the password it had. Another target of the same account may already hold the refused value, and the result rows say which |
| `SOPULI-W031` | The run sent a new password over a connection that is not encrypted, so the password crossed the network in clear (`scope.encryption.method` is `none`). **A warning, never a refusal**: [decision #697](../decisions/log.md#697). **Only where a password was sent**: `creds apply` and `creds rotate` when they issue the change, and `account reset-password` when it resets. A target where every account was already in sync gets none, because a warning about a statement nobody sent is noise. A statement the server then refused still counts, because it carried the password. A refusal the tool makes before it sends the statement, such as a read-only target or a missing account, does not. **One per target**, because encryption is a property of the connection. Where a target's connections gave different answers, the worst one is kept: `none`, then `unknown`. The message carries the driver's hint, for Oracle to require NNE or TLS on the server. **Printed as well as serialised** |
| `SOPULI-W032` | As `SOPULI-W031`, but the driver could not tell whether the connection is encrypted (`scope.encryption.method` is `unknown`). It is a separate code for `SOPULI-W018`'s reason: a check that did not run is not a pass, and a consumer must tell "in clear" from "did not look" without reading the message. The message carries the reason. For Oracle it is usually that `V$SESSION_CONNECT_INFO` is not readable, and then it names the grant (`02-oracle-privileges.md` §2) |
| `SOPULI-W033` | Every target of a secret document confirmed a password, and the write that promotes it to `current` failed (UC-1 §8 row 7). The databases have that password and `current` may still hold the one before it, which is UC-1 §8's most severe case. Only a refused compare-and-set says it does: a write that failed any other way, such as a timeout, may have landed, and the message says the run cannot tell. One entry per document, at `error` level, naming its path, the accounts the write was for and the store's message, last. Each row the write was for also carries the failure; a sibling applied from `current` does not (§2, *`results[].changed` vs `results[].state`*). It has its own code for `SOPULI-W011`'s reason: the run exits 4 with every row confirmed, and nothing else says why. Where the store refused the compare-and-set, another writer changed the document after the run read it, and the stage the run applied may have changed with it. The message then says to find out who wrote, and what the stage now holds, first. The remedy is the run's own repair invocation (§2), with the run's selectors, also when another document's promotion was withheld (#1364): `creds apply` applies `pending` to every target and promotes it, and a failed rollback is repeated with `--source previous --confirm`. Where the run then lost its lock, the message names no re-run, because the run that holds the lock is the one to finish it. `rotate` does not retry the write |
| `SOPULI-W034` | **Retired.** Not emitted from 0.74.0, and no release emitted it: it was added after 0.73.0, and removed with a policy's `rotation:` and `verify:` blocks ([#787](../decisions/log.md#787)). It said that a policy's `rotation:` or `verify:` block set keys that no run read |
| `SOPULI-W035` | `delivery.method` names a method this build does not implement, so nothing can hand a password over that way. The file is valid: `config validate` warns and exits 0, and the verb that tries to deliver fails |
| `SOPULI-W036` | `delivery.notify.method` names a channel this build cannot send through: it has no code for it, or its client is not installed. The message says which. One code for both, as `SOPULI-W003` is one code for a store. `account reset-password` refuses before the password changes, rather than resetting without notifying. A separate code from `SOPULI-W035`, because an estate can have a working delivery method and a channel that cannot send |
| `SOPULI-W037` | A profile has the name of an environment that a target declares. `--profile <name>` selects no targets, because a profile changes how a run behaves, not what it acts on (`01-configuration.md` §5) |
| `SOPULI-W038` | A third-party store variable, such as `VAULT_ADDR`, is set and was not applied, because the run has no default store: no layer names one, or the one named is not declared; or because the default store is an `oci` or `file` store, which reads no HashiCorp setting (`01-configuration.md` §6). The message says which. A warning, not a refusal, because the variable may belong to something else on the machine |
| `SOPULI-W039` | A layer asked to relax a safety setting, and the ratchet held (invariant 10). The message names both ends: the layer that asked, and where the value that held is set. One code for every safety setting, `vaults.*.tls.verify` included. A later `--config` file is such a layer for a key an earlier file also wrote, with one entry per key, from run schema 1.51 and event schema 1.12 (`01-configuration.md` §9). Nothing failed, and the run uses the safer value |
| `SOPULI-W040` | `creds status --max-age-days`: the vault last rotated this credential longer ago than the threshold. One entry per result over it. The age is the vault's (Q9). `password_age_days` is the database's, so the two are never one field |
| `SOPULI-W041` | `account list` admitted an account the database reports as its own, so a mutating verb refuses it at plan time (guardrail 2). A `role:` predicate can reach one, because creating a role grants it to the creator: on the tier-1 stack that was `SYSTEM`. The text output prints it as a note under the table |
| `SOPULI-W042` | `account list` admitted an account that an application also declares, so the whitelist is ambiguous about which guarantee applies ([H1](../decisions/log.md#h1)). Only a predicate can reach this, because an enumerated name in both sections is refused when the file loads (`01-configuration.md` §10). A separate code from `SOPULI-W041`, because the fix is in the file, not in the database. The text output prints it as a note under the table |
| `SOPULI-W043` | `creds rotate --finish-rollover` left a rollover window open, because the vault may not serve the new password. Run `creds finish-rollover` once `current` holds it; where the promotion did not happen, `creds apply` promotes it first. It also names a window the close itself left open, saying why, such as §4's checks refusing the account or a `current` the database refused: run `creds finish-rollover` once that is resolved (from #1344). `creds finish-rollover` raises it too, on MariaDB, for each close §4's checks turned away (from #1352). A run with any `SOPULI-W043` entry, of any kind, exits 4 where it would otherwise exit 0 (from #1347 and #1352). **One entry per account and target**, each with `account` and `target`, so a consumer reads which windows are open without parsing the message. Each message names its own pair. The text output prints one note that names every pair the vault kept open, and one note for each window the close left open. Reasons: [#825](../decisions/log.md#825), [#1344](../decisions/log.md#1344), [#1347](../decisions/log.md#1347), [#1352](../decisions/log.md#1352) |
| `SOPULI-W044` | The pre-flight could not read the privilege audit for a target, so it established nothing about the target's grants, either way. A finding of the `privileges` check that does **not** block: an estate that will not grant the audit view could otherwise never run a pre-flight. Each pre-flight check that can warn has its own code. A blocking finding is an `error` diagnostic with no code, because `error.category` already tells it apart |
| `SOPULI-W045` | The pre-flight could not establish whether the profile an account would move to exists. A finding of the `profile` check that does not block, for `SOPULI-W044`'s reason. The driver asks the same question again before its own statement and refuses that account, so what is lost is the early warning |
| `SOPULI-W046` | `creds generate --overwrite-pending` replaced a `pending` password that was already staged, on a staging run or a `--promote`. Anything holding the old one is now stale. The message names the document version replaced. In `results[].warnings[]` |
| `SOPULI-W047` | `creds generate --promote --overwrite-current` replaced `current` (decision #257). The vault now advertises a password no database has been given, until `creds apply` converges them. A warning, not an error, because the flag is the operator asking for exactly this. In `results[].warnings[]` |
| `SOPULI-W048` | `creds generate --no-policy-check` accepted a password that violates the policy. One entry per rule violated, naming the rule and the counts, never the characters. In `results[].warnings[]` |
| `SOPULI-W049` | On one `creds apply` or `creds rotate` result: `current` may not hold the password this database has, so an application that fetches it may fail to log in. The database changed and did not confirm, and `creds apply` again once the target is well fixes it. Or the promotion write failed, and `SOPULI-W033` on the run says what to do. Or the row confirmed and its document was held back without a write (#873): by a narrowed run (`SOPULI-W027`), by a guardrail skip (`SOPULI-W050`), or because another row of the document did not confirm (`SOPULI-W066`). The message says which. It is not raised for a document a lock takeover stopped the run before (`SOPULI-W011`): the run that took the lock may promote it. In `results[].warnings[]`, so it survives a consumer that filters the results |
| `SOPULI-W050` | A secret document was not promoted, because a guardrail skipped one of its accounts on one target and the account confirmed on another, with a `pending` (or, on a rollback, a `previous`) to promote (#852). The guardrails read each database, so one account can hold `DBA` on one target only. The run asks every target before the first change and skips a refused credential everywhere (#872), so this is raised only when a guardrail's answer changed during the run, from run schema 1.52 and event schema 1.13. The skipped target still holds the old password, so promoting would break invariant 7. `pending` stays and the run exits 4. Raised only when every other target the run reached confirmed: a failure is reported as the reason first. A narrowed run raises it beside `SOPULI-W027` for the same document, because the wider run W027 asks for would skip the same pair again (#1364). Its message then says to run `creds apply` with the selection W027 asks for, not the same command again. It has its own code for `SOPULI-W011`'s reason: the same run again skips the same pair, so the text output prints no `repair with:` line when this is all that held the run back. The remedy is to clear what the guardrail reported on that target and run the same command again. The message names each skipped pair, and says that `--force` overrides the guardrail and waives the guardrails for every account the run selects. It spells out no command, because the right one depends on the verb, the run's options and which accounts a `--force` should reach |
| `SOPULI-W051` | `VAULT_ADDR` gives a store a different address from the `addr` the file declares for it, so the run authenticates to and writes to the variable's address (#865). P3 puts the variable above the file, and the warning does not change that (`01-configuration.md` §6). Raised on every command that loads the file. The message names both addresses and where each comes from. Neither holds a user name or password: see `SOPULI-W057`. Not raised when the two name the same server (scheme and host compared without case, a missing port taken as the scheme's default, a trailing `/` ignored), or when the file declares no `addr` for the store. `SOPULI_VAULT_ADDR` and `--vault-addr` are not warned about, because they were set for this tool |
| `SOPULI-W052` | `VAULT_NAMESPACE` gives a store a different namespace from the `namespace` the file declares for it, so the run logs in and writes in the variable's namespace (#892). A file that declares no `namespace` means the root namespace, so a namespace from the variable warns there too. P3 puts the variable above the file, and the warning does not change that (`01-configuration.md` §6). Raised on every command that loads the file. The message names both namespaces and where each comes from. Not raised when the two differ only in `/` at either end. A code of its own rather than `SOPULI-W051`, whose meaning is the address |
| `SOPULI-W053` | `lock status` listed a lock record at a path the tool refuses in every store path, one holding `?`, `%`, a backslash, a control character or a lone surrogate, or a `.` or `..` segment, so the record is not in `found[]` (#886). Only a record written by hand can have such a path (#858), and the tool can neither read nor break it. One entry for each path, naming the store and the path. Remove the record with the vault's own tools if nothing uses it. A code of its own rather than `SOPULI-W005`, because the store could list. `vault orphans` raises it too, from run schema 1.57 (#999), for a secret path like that: it could not read the record to tell whether this tool wrote it |
| `SOPULI-W054` | `account list` could not open or read the reset journal that `reset_records:` declares, so `RESET_AT` is empty and `results[].reset_at` is absent on the rows it could not answer for (#929). An empty `RESET_AT` there does not mean that nobody reset them. Raised for a refused or missing token, for a store that cannot be reached, for a record with no `reset_at` string, and for a name that is not one path segment, which has no record path. One entry for the run, naming the store, the number of rows (an account on one target each), and the first error with the store's hint, last. The store is opened at most once per run. After a failure other than a refusal, nothing more is read from it, because the next read would wait out the same timeout; a refusal is about one path, since a token's policy is per path. The text output prints it under the table. The listing still succeeds, for UC-2 §3.4's reason. A journal with no record for an account is not this code. A code of its own rather than `SOPULI-W023`, because a declared store failed |
| `SOPULI-W055` | A dry run found a credential, bound to more than one target, that a guardrail refuses on at least one of them. Raised by `creds apply --dry-run --preflight` (#988), and by `creds rotate --dry-run` from run schema 1.55 and event schema 1.16 (#997). The real run asks every target before the first change and changes that credential on none (UC-1 §5), so this says the run's `SKIPPED` rows before the run starts. **One per credential**, naming the document, the account refused on each refusing target, that target's reasons, and every target the credential is bound to. `target` is set when one target refuses, and `account` when the refusals name one account. Not raised when the survey itself refuses the run, because the real run would stop there. It is asked of the accounts the survey already read, so it opens no connection of its own, and an account the survey could not read is left out. Under `--force`, only a check no flag waives raises it, as in the run (#1111). Where `--account` named an account a refusing target refuses, the run's row there is `ERROR` and it exits 1, so the dry run exits 1 and counts it in `summary.failed` (#1116). `apply` raises it only under `--preflight`, because its plain dry run opens no connection. `rotate`'s dry run always surveys, and every credential due counts, because the rotation decides what to stage from the same reads and stages no `pending` for a credential it skips (#1009). A forecast, like `SOPULI-W028` under `--preflight`, not a check the survey could not make, so it is not one of the survey's findings. **Printed as well as serialised** |
| `SOPULI-W056` | `vault orphans` listed documents the store would not let it read, so it cannot say whether this tool wrote them (#999). On a shared mount that is usually another team's path. Raised too for a store that refused the listing or did not answer, sealed, timed out or not reachable, and then the rest of that store was not read. Under `--prefix`, raised too for a store that refused the listing of its lock records, from run schema 1.59 (#1016): its secrets were still surveyed. **One per store**, with the count, the first path and the store's message. The survey goes on: everything reported is accurate, and an orphan among these would not appear. From run schema 1.57 |
| `SOPULI-W057` | `VAULT_ADDR` holds an `@` (#891). Where its one `@` ends the host part of a URL with a host after it, the run dropped the user name and password and kept the rest of the address, and the message names that address. Otherwise the `@` may be part of a path, a query or another host, so the run did not apply the variable, and the message says so. Vault does not read credentials from its address. Raised on every command that loads the file, whether or not the variable's address wins, because the resolved setting keeps every layer's value. The message never repeats the credential. An address from the file, a profile, `SOPULI_VAULT_ADDR` or `--vault-addr` is refused for the same thing (`01-configuration.md` §3a). The variable only warns, because §6 does not fail a run over another tool's variable. From run schema 1.60 |
| `SOPULI-W058` | A PostgreSQL target's `sslmode` does not verify the server: `disable`, `allow`, `prefer` or `require` (#1058). Or a MySQL or MariaDB target's `ssl_mode` does not: `DISABLED`, `PREFERRED` or `REQUIRED` (#1221). Or a SQL Server target's: `encrypt: optional`, or `trust_server_certificate: true` (#1549). The connection may still be encrypted, but anything on the network path can present its own certificate and read the password a run sets. Over a plain MySQL connection it can send its own RSA key in place of the server's, and read the password the login sends with it (#1407). One entry per target, raised on every command that loads the file, with `at` naming the line to change: `sslmode`, `ssl_mode`, `encrypt` or `trust_server_certificate`. The database counterpart of `SOPULI-W004`, which is about a store. `safety.require_encryption` refuses `disable`, `DISABLED`, `optional` and an unencrypted connection, and does not ask for a verified server (`01-configuration.md` §3a) |
| `SOPULI-W059` | A secret is at its store's version limit (30 on OCI), so a write makes the store schedule the deletion of the secret's oldest DEPRECATED version, two days ahead, to make room (decision 7, #1159). From run schema 1.67. `creds generate`, `apply` and `rotate` raise it in the plan and under `--dry-run`, naming the versions the run's writes may delete, and every run raises it afterwards for each version a store did delete. CURRENT, PENDING and PREVIOUS are never deleted. A ref pinned to such a version with `@version=N` would stop resolving once it is deleted, so the store refuses that deletion (exit 9), and `creds generate` and `rotate` refuse the run at plan time. Under `apply`, which may write fewer documents than it plans, the plan's entry says the store will refuse that write, as it does for a secret with too few DEPRECATED versions. One entry per secret in the plan, and per deleted version after the run |
| `SOPULI-W060` | A dry run found an account that a guardrail refuses on its own target, from what the survey read (#1116). From run schema 1.68 and event schema 1.20. Raised by `creds apply --dry-run --preflight` and `creds rotate --dry-run`. The real run reviews each account before it changes it, and skips one a guardrail refuses, so this says the run's `SKIPPED` row before the run starts. Where `--account` named the account, the run stops on it with `ERROR`, and the dry run then exits 1 and counts it in `summary.failed`. **One per account and target**, naming each check that refuses it, with `account` and `target` set. A credential the guardrail pass decides for every target is `SOPULI-W055` instead. Under `--force`, only a check no flag waives raises it |
| `SOPULI-W061` | An `onepassword_share` delivery shared the 1Password item that holds the new password, and could not delete the item afterwards (#446). From run schema 1.70 and event schema 1.21. The link works and the password changed, so the run does not fail, as with `SOPULI-W026`. The item holds a working password until somebody deletes it, so the message says to delete it by hand, and names the item, the vault and 1Password's reason. **One per account and target**, with `account` and `target` set |
| `SOPULI-W062` | `account list` admitted an account that a guardrail refuses, so a mutating verb does not act on it (#1207). From run schema 1.71. The checks are those of `02-oracle-privileges.md` §4 except 2, which has `SOPULI-W041`. Check 1 appears only when no rule admits the account as the database describes it, which is when a verb also reviews it as undeclared. Check 5 can appear on an account the database cannot say it owns, so that row carries this code and not `SOPULI-W041`. Oracle's `SYSTEM` is owned and holds `DBA`, so it carries both. In practice it is a holder of an administrative role (check 4, such as a member of `DBA` that a `role:` predicate admits on Oracle), a superuser (check 6), or the tool's own account (check 7). The message names every check that refuses, in §4's order, and says whether `--force` overrides them. When one of them is a check no flag waives, it says that no verb will act on the account. **One per row**, in `results[].warnings[]` with `account` and `target` set. Without it, the listing shows a wider whitelist than the verbs act on. The text output prints it as a note under the table |
| `SOPULI-W063` | `account list` described accounts on a MySQL or MariaDB target, where a block after failed logins cannot be read (#1225, #1500). From run schema 1.76 on MySQL, and 1.102 on MariaDB. MySQL blocks an account after `FAILED_LOGIN_ATTEMPTS` failed logins, and a blocked login gets error 3955, but the block is not in `mysql.user` (`04_lock_expiry_probe.py`), so an account the listing shows as `OPEN` may be blocked until `PASSWORD_LOCK_TIME` ends or somebody runs `ALTER USER … ACCOUNT UNLOCK`. MariaDB blocks one after `max_password_errors` failed logins, with error 4150, and neither the `mysql.user` view nor the optional view `sopuli.account_state` holds the block (`04_lock_expiry_probe.py`, `16_definer_view_probe.py`), so an `OPEN` account may be blocked until somebody runs `ALTER USER … ACCOUNT UNLOCK`. **One per MySQL or MariaDB target** that lists an account that exists and is not locked, with `target` set. The text output prints it as a note under the table |
| `SOPULI-W064` | A rollover window that not every client can use (#1271). From run schema 1.77. On a MariaDB `ed25519` account, PyMySQL uses only the first method of the `OR`, which is the new password (`11_rollover_expiry_probe.py`, RE5), so a PyMySQL client still on the old password cannot log in during the window. Other clients, and PyMySQL on `mysql_native_password`, use both. **One per account and target**, with `target` and `account` set. In a run, one for each confirmed change that kept the old password, `creds apply` setting a held rollover's `pending` again included, and the row's detail ends with the same sentence. Under `creds rotate --dry-run`, one for each account the run would stage |
| `SOPULI-W065` | `account reset-password` will reset an account on a MariaDB target (#1317). From run schema 1.78. The new password is set as the only login method, so a second method joined by `OR`, such as a `unix_socket` login on the database host, stops working. The tool cannot see whether the account has one: it is only in `mysql.global_priv`, which the tool account does not read ([#1267](../decisions/log.md#1267), decision 3). **One per MariaDB target the reset reaches**, with `target` set, at plan time, before any confirmation question and the first change. It is printed with the plan, `--dry-run` included. A target whose rule turns out not to admit the account gets one too, because a role's members are read only during the run |
| `SOPULI-W066` | A secret document was not promoted because a row of it did not confirm, while other rows of it did (#1328). From run schema 1.79 and event schema 1.22. Invariant 7 holds the promotion until every declared target confirms. The confirmed rows carry `SOPULI-W049`, and look finished in the table; this names the document and each row that held it, with the account, the target and the state that row reported. The remedy is to fix what those rows report, then run `creds apply`: run before the fix, it holds the promotion again. It names `creds apply` after a `creds rotate` too, because a second rotate is refused while the document has a `pending` staged. Raised by `creds apply` and `creds rotate`, once per document, and printed under the text view's closing line. Not raised where no row of the document confirmed, because each row then says why |
| `SOPULI-W067` | `creds generate` could not read the password constraints of one or more targets whose product has a fixed limit, so that limit governed the draw there (#1338). From run schema 1.80 and event schema 1.23. PostgreSQL, MySQL, MariaDB and SQL Server have one, and it holds without a connection, so the draw was checked against it. This is apart from `SOPULI-W015`, which says the policy's declared length governed: a run where an Oracle target was not read either gets both. **One entry per run**, naming the targets. Not printed in the text view, whose `constraints:` line names the product limits. `--offline` emits nothing, as with W015 |
| `SOPULI-W068` | A target's session claimed less than it could, so the check that refuses two targets on one set of accounts (`SOPULI-20008`) may have let two through (#1363). From run schema 1.81 and event schema 1.24. On PostgreSQL, the admin role may not run `pg_control_system()`, so `system_identifier` was not read. On MariaDB, a Galera node was not `Synced`, such as `Donor/Desynced` while a backup runs, so only its server was claimed and not its cluster. The message says which. It is a **warning**, not a refusal: a desynced node is normal, and refusing would fail every scheduled run during a backup. **One entry per target**, from every command that connects, so a scheduled run that skipped the check says so. Printed in the text view, except by `doctor`, whose note on the target says the same |
| `SOPULI-W069` | A dry run of `keyring set` found a different value in the entry, so the same run without `--dry-run` is refused with exit 8 unless `--replace` is given (#1417). From run schema 1.89. Only on a dry run: the real run refuses instead of warning |
| `SOPULI-W070` | The run opened a `file` store, which is one age-encrypted file for local development and CI, and not for production (#1372, [#1415](../decisions/log.md#1415), decision 5). From run schema 1.90 and event schema 1.25. It has no compare-and-set, so its lock is advisory only (`locking: advisory-only`), and the file is the only copy of what it holds. **One entry per file store the run opens**, from every command that opens one, `doctor` included, so each run's record shows the store, as `SOPULI-W001` shows `locking: advisory-only`. Printed in the text view |
| `SOPULI-W071` | `doctor` found a temporary file that a write left in a `file` store's directory (#1430). From run schema 1.92. A write makes `.sopuli-<16 hex>.tmp` beside the store's file and then replaces the file with it. A run killed between the two, by SIGKILL or a power loss, leaves the temporary file behind, and so does a replace that fails when the file cannot then be removed, as when another program holds it open on Windows. Only a file older than ten minutes is listed, because a younger one may be another run's write in progress, and the store has no lock to tell the two apart ([#1415](../decisions/log.md#1415), decision 4). The age is the local clock less the time the file system gave the file, so on a network file system whose server clock runs behind this host's, a write in progress can look older than it is. The file is owner-only and encrypted to the store's keys, but it may hold a password version that `max_versions` has pruned from the store since. **One entry per file**, naming the store, the file and its age. Where one directory holds more than one file store, however their `addr` spells it, the file is reported once and the message names each of them, because its name does not say which store wrote it. The directory is read from the config, so a store `doctor` could not open, such as one whose identity is not set, is looked at too. Nothing removes the file: the message says to remove it when no run is writing the store. Only `doctor` looks. Printed in the text view |
| `SOPULI-W072` | A `reports.accounts` rule names an account without a host, and every target the rule selects is MySQL or MariaDB (#1472). From run schema 1.95. There an account is `user@host`, and a name without a host reaches no account ([#1461](../decisions/log.md#1461)), so the rule checks nothing for it and the account it meant shows as undeclared. **One entry per name**, from every run that reads the file, with `at` naming the name in the rule. A rule that also selects an Oracle or PostgreSQL target uses the name there, and gets no warning. A warning and not a refusal, so `config validate` exits 0 (`01-configuration.md` §8a) |
| `SOPULI-W073` | The optional view `sopuli.account_state` exists on a MariaDB or MySQL target and cannot be used (#1491, #1502). From run schema 1.99 on MariaDB, and 1.103 on MySQL. It has a column outside the six the install script makes, a column that holds something other than an integer, or its definer is gone (`1045`), cannot read what the view selects (`1356`), or the server refuses the read another way (the number alone, never the message), so the tool does not read it, and what it gives is *not checked* there, with the same words as the reason. On MariaDB that is the lock, the lifetime and the date of the last change, from `report accounts`, `report history` and `account list`, which then shows `OPEN` or `EXPIRED` without the lock, and `-` under `DB_PW_CHANGED`. On MySQL it is the failed-login limit, from `report accounts`, and, where `@@partial_revokes` is on, the global privileges, from `report privileges` (from run schema 1.104; the column or value check is then on `restrictions`, a JSON list per schema). **One per target and command**. Not for an absent view or one without the grant: the server answers those alike (`1142`), and the view is optional, so the reason alone says how to add it. Nor for a view dropped while the tool account's grant is left (`1146`), which is absent too. A warning and not a refusal: the reports still run (`02-mariadb-privileges.md` §2.4, `02-mysql-privileges.md` §2.4) |
| `SOPULI-W074` | The optional MariaDB view `sopuli.global_privileges` exists on a target and cannot be used (#1483). From run schema 1.100. It has a column outside the three the install script makes, its definer is gone (`1045`), it cannot be read (`1356`), the server refuses the read another way (the number alone), or the tool account's own row is missing, which is how a definer that reads less than `mysql.*` shows: the server then answers with the definer's row alone, and no error. The tool does not read it, and the global privileges are *not checked* there, with the same words as the reason. **One per target**, from `report privileges`. Not for an absent view, one without the grant (`1142`) or one dropped while the grant is left (`1146`): the reason alone says how to add it. A warning and not a refusal: the report still runs (`02-mariadb-privileges.md` §2.4) |
| `SOPULI-W075` | A `personal_accounts:` rule's `role:` was not resolved on a target, because the target lacks the capability the read needs (#1478). From run schema 1.101. On Oracle that is `role_lookup`, `SELECT ON SYS.DBA_ROLES`, which the install script grants and no pre-flight requires. The role's members then show as undeclared, and the warning names the role, the capability and the grant. **One per target and role**, from `report accounts` and `report privileges`, and only where the target was read in full and its report shows an undeclared account. Without the role's members the tool cannot tell which undeclared account the role would have admitted, so any counts. `--account` naming only declared accounts, or a target that could not be read, gets none. A warning and not a refusal: a report that lacks a capability still runs (#1376) |
| `SOPULI-W076` | A SQL Server target is a replica of an Availability Group, and the group has a replica that no target of the run reached (#1538, decision 4; #1550). From run schema 1.106. A login and its password are each replica's own, so a password set on one replica is not set on another, and each replica has to be a target of its own (`02-mssql-privileges.md` §4). The replicas' names come from `sys.availability_replicas`, which the tool login reads with `ALTER ANY LOGIN` alone, and are compared by `upper()` with each reached SQL Server target's `SERVERPROPERTY('ServerName')`. A declared target that was down, or that `--select` left out, has no name the run read, so it is named too: the message says the run did not reach the replica, and asks for every replica declared and reached. Where the target's own `ServerName` is not among its replicas, as for a server renamed after its group was made, or where the replicas cannot be read, nothing is compared, and a note on the target says so. **One per target**, naming each replica not reached, from `doctor` only. A warning and not a refusal: a group whose other replicas are managed some other way is a site's choice. Printed in the text view |
| `SOPULI-W077` | `creds apply` or `creds rotate` changed a SQL Server login that was locked out after failed logins (`LOCKED(TIMED)`), on a host that is not Linux, and the change ended the lockout (#1551). From run schema 1.107. The change sends the value with `CHECK_POLICY = OFF`, which unlocks the login and sets its `BadPasswordCount` to 0, and turning the policy on again keeps it unlocked (`02-mssql-privileges.md` §6.2, WP4). So the server no longer shows that somebody tried wrong passwords, and the warning says so. **One per account** whose change was sent, also where its confirmation failed after it; where the statement failed after it went out, the message says the change may have ended the lockout. `--dry-run` with the pre-flight, and `creds rotate --dry-run`, raise it for each locked-out login the run would change. A login a person disabled (`LOCKED`) is not changed, and gets none. Nor does one applied from `current`, which no change is sent for: it is reported `LOCKED`. Printed in the text view |
| `SOPULI-W078` | `creds apply` or `creds rotate` promoted a document, and could not ask External Secrets Operator to refresh the ExternalSecret that an application's `kubernetes:` block names for it (C18, #1706). From run schema 1.110. The message names the ExternalSecret, its namespace and context, and what failed: `kubectl` not on `PATH`, a non-zero exit with kubectl's last line of error output, or no answer in 30 seconds. After a timeout, the other ExternalSecrets on that context are not tried, and each gets the warning with `not tried`, so an unreachable cluster costs one timeout. `creds rotate` also raises it, without running `kubectl`, for an ExternalSecret that reads a document whose read-back disagreed or failed (UC-1 §8 step 8, `SOPULI-W012`): ESO would copy whatever the vault serves. Either way ESO reads the vault again at its next `refreshInterval`, as it would without the block, so it is a warning and **the exit code does not change**. kubectl gets the operator's environment without the tool's own variables: every `SOPULI_*` and `VAULT_TOKEN`. **One per ExternalSecret**, however many rows it covers. Printed in the text view |
| `SOPULI-W079` | `creds apply` or `creds rotate` did not set the key of a Kubernetes Secret that an application's `kubernetes:` block names to the document's `current` (C19, #1704). From run schema 1.112. The message names the key, the Secret, its namespace and context, the accounts whose password it holds, and why: `kubectl` not on `PATH` when the write runs, a non-zero exit from `kubectl get` or `kubectl replace` with kubectl's last line of error output (a `Conflict` where the Secret changed between the read and the write), no answer in 30 seconds, a Secret without the key, an immutable Secret, or a key that holds a value the vault does not know for the account, such as a connection string. It is also raised without running `kubectl` where the document's promotion write failed, and on `creds rotate` where its read-back disagreed or failed. Any copy of a password the run knows for the account, as text, JSON-escaped or base64, and any of the Secret's `data` values, is replaced by `***` in kubectl's output before it is cut to length. A `replace` that does not finish in 30 seconds says the key may or may not have been written, because the server can take it before kubectl is stopped. The databases and the vault are not rolled back, and an application may still hold the old password, so **the run exits 4** where it would have exited 0. `creds apply` writes the key once the cause is fixed, while the key still holds the vault's `current` or `previous`; a key two failed writes behind holds a value the vault no longer has, and is set by hand. **One per key**, however many rows it covers. Printed in the text view |
| `SOPULI-W080` | `creds apply` or `creds rotate` planned an ExternalSecret refresh (C18) or a Secret write (C19), and `kubectl` is not on `PATH` (#1711). From run schema 1.113. Raised while the plan is built, before any login or vault write. The message names every ExternalSecret ESO will not be asked to refresh and every key that will not be set. `creds apply` raises it for every selected ExternalSecret whatever the run then promotes, because which documents are promoted is known only under the lock; a scheduled `creds apply` that promotes nothing therefore raises it on each run until kubectl is installed. `creds rotate` counts only the accounts it will rotate, so one that `--max-age-days` leaves out is not named. A run that plans only refreshes goes on, and `SOPULI-W078` follows for each ExternalSecret after the promotion. A run that plans a Secret write is refused instead, with exit 5 and `error.category` `capability`, so this warning comes from its `--dry-run`. A warning: the exit code does not change. **One per run.** Printed in the text view |
| `SOPULI-W081` | `user apply` created an application account, may have created it before an interrupt (`outcome_unknown`), or under `--dry-run` would create it, with the vault's `current` while the application's document has a `pending` staged (UC-4 §5.1). `creds apply` sets `pending` on the new account and confirms it, so the promotion still waits for every declared target (invariant 7). From run schema 1.114. On the account's `results[].warnings[]`, and printed in the text view. The exit code does not change |

`sopuli/diagnostics.py` is the registry. `tests/test_lock_view.py` asserts that
nothing emits a code the registry does not describe.

**Every warning that reaches a run document has a code** ([J3](../decisions/log.md#j3)).
That covers `diagnostics[]`, `results[].warnings[]` and the config layer's
findings (`01-configuration.md` §10). A consumer branches on the code, because
the message is not contract. A warning with no code could only be matched on its
text. `tests/test_warning_codes.py` fails on a warning built without a code.
Diagnostics at `info` level are not warnings, and have no code.

**Codes are one flat series**, `SOPULI-W001` upwards, with no ranges by
category. The next code is the next free number. A number is never reused: when
a warning stops being emitted, its row stays in this table and its constant
stays in the registry. The code cell is unchanged, and the meaning starts with
**Retired.** and the release that stopped emitting it. `tests/test_warning_codes.py` records the
highest number given so far, so a pull request that adds a code raises it there,
and one that deletes the highest row fails.

**A number is fixed when it reaches `main`.** Two pull requests written at the
same time often take the same next number. `tests/test_warning_codes.py` fails
when two codes share a number, when the numbers have a gap, or when this table
and the registry disagree. Nothing enforces that a branch is current with `main`
when it merges (`docs/workflow.md`), so bring it up to date first. The second
of two such pull requests then fails, and takes the next free number. Both also
add a different row at the end of this table, so git usually reports a conflict
before any test runs.

**For `doctor`, a finding gets a diagnostic only for what the exit code cannot say.**
An unreachable store fails the run, so anything watching the exit code already
knows, and the `vaults[]` entry names the store and the reason, as an unreachable
target's `targets[]` entry does. A store that answered and cannot serve, or a
clock outside the lock's tolerance, leaves the run exiting 0 with something
still wrong, and a diagnostic is for that. This rule decides which `doctor`
findings exist. A finding that exists at warning level has a code, like any
other warning.

**`SOPULI-W002` has two emitters and one meaning.** It means "a lock was taken
from its holder". `lock break` adds a person deciding it, where
`locking.break_expired` is a config key deciding it. The table's wording covers
both, and the wording is not contract. A second code would tell a consumer that
alerts on "somebody's lock was taken" that there were now two things to watch.

### Error codes

`error.code` carries the vendor's code where there is one: `ORA-01017` comes from
the server, and the tool passes it through. Where the condition is the tool's
own, it may have a `SOPULI-` code from this table.

**An error gets a code where a consumer must tell it from the other errors in its
category.** Every error already has `error.category` and an exit code, and a
consumer branches on those first. Most `config` errors are fixed in the
configuration or in what it points at, such as a variable or a file. A missing
client for a configured backend, driver or channel is fixed by installing
something, so each has a code. A warning has no category, so every
warning has a code. An error needs one only to be told apart. An Instant Client
that cannot be used is fixed by installing it, or by pointing the tool at it.
A backend or driver this build has no module for is fixed by neither. Each of
these has a code too. ([J3](../decisions/log.md#j3))

**The numbers follow the warning codes' rule:** one flat series from
`SOPULI-20001`, never reused, and fixed when it reaches `main`.
`tests/test_warning_codes.py` checks this table as it checks the warnings', and
records its highest number too.

| Code | Category | Exit | Meaning |
|---|---|---|---|
| `SOPULI-20001` | `config` | 9 | A `vaults:` entry names a backend whose client is not installed. The message names the store, its `type`, and the extra that supplies it (ADR-006, `01-configuration.md` §3a) |
| `SOPULI-20002` | `config` | 9 | A `targets:` entry names a driver whose client is not installed. The same shape as `SOPULI-20001`, for the same reason (ADR-006 E1, E5): `python-oracledb` is `sopuli-dba[oracle]`, and a driver that is declared and absent is fixed on this machine by the person reading the message |
| `SOPULI-20003` | `config` | 9 | `delivery.notify.method` names a channel whose client is not installed. The same shape again (ADR-006 E5, E7): `webhook` posts with `httpx` from `sopuli-dba[notify]`. Only a run that has something to send reaches it. `config validate` reports the same condition as a warning at load, which is where an operator meets it first |
| `SOPULI-20004` | `config` | 9 | Oracle Instant Client cannot be used, and thick mode needs it (D3): it was not found (`DPI-1047`), it is older than the driver needs (`DPI-1050`), or its version is not supported (`DPI-1072`). The message keeps the driver's own diagnosis, and the hint says how to install the client on this platform. Installing a working client fixes it, or pointing `runtime.oracle.client_lib_dir` or `SOPULI_ORACLE_CLIENT_LIB_DIR` at one that is installed. A target whose credential resolved no username or password is also refused before connecting, and has no code, because the file or a variable fixes it |
| `SOPULI-20005` | `config` | 9 | A `vaults:` entry names a `type` that `01-configuration.md` §3a accepts and this build has no module for. Neither editing the file nor installing anything fixes it, so the message never carries an install line |
| `SOPULI-20006` | `config` | 9 | A `targets:` entry names a driver type this build has no module for, or one whose driver is not written for this command. The driver equivalent of `SOPULI-20005`, with its own code because a store and a database are different outages. A driver's registry entry lists the commands it is written for, and any other command but `doctor` refuses the target, before a credential is resolved or a connection opened. The message names the commands the driver can run. The Oracle entry has no command list, so it refuses no command. The PostgreSQL entry lists every command that connects. The MySQL, MariaDB and SQL Server entries list every command that connects but `user apply`, so `user apply` on those three is the one command the list refuses in this build. Every type the config accepts has a module. In a run over several targets it is that target's error, and the others carry on. `sql run` reports such a target as `SKIPPED`, and exits 5 when every target is one. `user apply` refuses the whole run instead, with category `capability` and exit 5, before anything connects (UC-4 §4) |
| `SOPULI-20007` | `config` | 9 | The account a session connects as holds administrative power the tool does not run with: the target's admin, or for `user apply` on PostgreSQL the run-as account, whose hint names `run_as:` and `--as` instead of `admin:` (#1770). On PostgreSQL: a superuser, or a member of a superuser role (`02-postgres-privileges.md` §1). On MySQL: an account that can use `SYSTEM_USER`, itself or through any role granted to it, active or not (`02-mysql-privileges.md` §1). The driver reads this in the first reads an admin session makes, so the target is refused before anything else is asked of it. A `user apply` session is refused at plan time, before any account is read. The fix is in the config, which names an account with only the grants of section 2 of the product's privileges document. It has a code because nothing in the server's answer tells it apart: the login succeeded. `doctor` reports it as the target's error and exits 9 (§2, `targets`) |
| `SOPULI-20008` | `config` | 9 | Two PostgreSQL targets of one run are one cluster: they share a `system_identifier` (`01-configuration.md` §*`postgres:` on a target*). Two MySQL targets of one run are one server: they share a `server_uuid` (from #1223). Two MariaDB targets of one run are one server: they share a `@@server_uid` (from #1286). Two MariaDB targets on nodes of one Galera cluster are one cluster: they share a `wsrep_cluster_state_uuid`, read on a node that is `Synced`, beside each node's own `@@server_uid` (from #1346). A Galera node in another state claims only its server, and `SOPULI-W068` says so. The second to connect is refused, naming both, and the first is unaffected. It has a code for `SOPULI-20007`'s reason: the logins succeeded, and only the tool sees the conflict. `doctor` reports it as that target's error and exits 9 (§2, `targets`). Where a PostgreSQL role may not run `pg_control_system()`, nothing is refused, and `SOPULI-W068` gives the reason. Any MySQL or MariaDB account reads its server's identifier, so there a failed read is the target's error |
| `SOPULI-20009` | `policy` | 8 | `sql run` refused the statement before it connected: its first keyword is not `SELECT`, `WITH`, `UPDATE`, `INSERT`, `MERGE` or `DELETE`; the statement is empty; a `/*` comment is not closed; the text does not start with an ASCII keyword (after whitespace and comments); a `;` is left in the text after the one terminator is removed; or a `/` is left alone on the last line (`uc-03-run-statement.md`). The statement is read by the rules of each product the run covers: on PostgreSQL, block comments nest, and dollar quotes and `E'...'` strings are literals; on MySQL and MariaDB, `#` and `-- ` start comments, `'...'` and `"..."` take backslash escapes, an executable comment (`/*!`, `/*M!`) is refused, and so is `INTO OUTFILE` or `INTO DUMPFILE`, and the statement is read each way a server's `sql_mode` can read a backslash (§3 there). Where one product's reading refuses it and another's does not, the message starts `read the <product> way,`, such as `read the PostgreSQL way,`. Where two readings give a different text or keyword, the message is `the statement reads differently on <products>`, or on MySQL and MariaDB `... with and without backslash escapes`. On MySQL and MariaDB, a write, dry or real, is refused with this code too where it names a table without transactions that the run-as account can see; the message names each target, table and engine, and nothing ran on any target (§4 there). On SQL Server, `[...]` is a name, block comments nest, a `GO` line is refused, and a `WITH` that leads to a write is a write; a read or a write is refused with this code too where the server's statement list (`SET SHOWPLAN_ALL ON`) holds anything but one statement of the run's kind, such as two statements with no `;` between them or a `SELECT … INTO`, and nothing ran on any target (§3 there). The message names the cause, and the keyword where there is one. A `;` inside a string literal is refused too, a known false refusal |
| `SOPULI-20010` | `policy` | 8 | `sql run` refused to connect as the account the tool uses for its own work. At plan time, the account `run_as:` or `--as` names equals the target's `admin.username` by `upper()` (or `SOPULI_DB_ADMIN_USER`), or both `admin:` and `run_as:` are `external` on one `dsn`. Then, once every selected target is connected and before any statement runs, a session whose `SESSION_USER` equals that name by `upper()`; that refuses the run on every target, and every session is closed. An `external` admin has no name to compare, so a `run_as:` that names a user is not checked against it (`uc-03-run-statement.md` §2) |
| `SOPULI-20011` | `policy` | 8 | A real `sql run --write` was given a `--plan` that is not the plan fingerprint it computed. The fingerprint covers the statement, the row guard, and each selected target's name, `dsn`, run-as user and database identity, read once every target is connected. The message shows both values, and the hint says to run `--dry-run` again. Every session is closed, and no statement runs anywhere (`uc-03-run-statement.md` §4) |

**The category of `SOPULI-20001` to `SOPULI-20008` is `config`, not `capability`**
(ADR-006, E5). `SOPULI-20009`, `SOPULI-20010` and `SOPULI-20011` are the `policy`
rows, with exit 8, because each refuses a request and no setting is wrong. `capability` names
what a *target* cannot do: a property of the database at the other end, which
nothing the operator does locally changes, and which `target_capability` reports
per target. A missing client is fixed on this machine, by the person reading the
message, with the command in the message. So it belongs with an unreadable config
file and an unresolvable name, and exit 9 already means "fix your configuration,
not your command line" (`00-principles.md` P5). No enum value is added, so a
consumer that already branches on `config` handles it without a change.

---

## 4. Redaction

One rule, enforced in one place: **redaction happens at the serialiser, not at
each call site.** Every secret value the process holds is wrapped in a type whose
serialisation is the literal string `"***"`, and whose `__str__` and `__repr__`
are the same. No call site can emit a secret by forgetting a helper. The type
has no length, and pickling it raises `TypeError`, so `len()` and a pickle do
not give out the value. It still compares and hashes by value, so code in the
process can test a guess against it; nothing outside the process can.

A password, or a credential that retrieves one, leaves the process only at the
sites `CLAUDE.md` invariant 2 lists:

1. the vault write;
2. the driver call;
3. `policy sample --reveal`;
4. `account reset-password` on the seen (`manual`) path;
5. the retrieval credential an unseen delivery returns: the wrapping token on
   `vault_wrapped`, and the one-time link, or its key, on `one_time_link`.

On `one_time_link` the password reaches `pysequoia` in the process, and only
ciphertext goes to the Yopass server. That encryption is the method's store
write, so it falls under site 1 (decided in #445).

The key of a Kubernetes Secret that an application's `kubernetes:` block names
gets the promoted password from `kubectl replace`, which reads the Secret on
stdin. That call is the Secret's store write, so it falls under site 1 too
(C19, #1704). The password is never on `kubectl`'s command line, and its
output goes to pipes, not files.

The tool also presents credentials to the services it calls: the vault login,
the vault token on the wire, and a webhook URL ([C9](../decisions/log.md#c9)).
Each is a `Secret`, revealed only where it is sent. That is a separate class, not
an exception to invariant 2: a credential that never reached the wire would
authenticate nothing.

`tests/test_reveal_sites.py` parses `src/` and fails on a `.reveal()` call in a
module that holds none of these sites, of either class. It also fails on a
second call in the seen path's view, `output/reset_view.py`. It is a tripwire,
not a proof: a second call in any other permitted module, or a call spelled
another way, passes it.

These consequences show in the schema:

- `secret_ref` objects address a secret (`vault`, `path`, `field`, `version`,
  `stage`) and have **no value property at all**. There is nowhere to put a
  password. `version` is an integer, and `stage` is the closed lower-case enum
  `current` / `pending` / `previous` ([C14](../decisions/log.md#c14),
  `01-configuration.md` §7). The config layer refuses anything else before a
  document is emitted. `vault` is required here, although a written ref may omit
  the prefix: this object is emitted after resolution, when the store is known,
  and a plan that named a secret without its store would make the reader work
  out precedence again. From run schema 1.66, the `secret` of a `creds
  generate` result, and of a result whose promotion was written, also carries
  `staging`: `native` where the secret keeps its stages as the store's own
  versions, `payload` where they are fields in the document (UC-1 §3). It is
  absent on every other result, including a `rotate` result whose promotion
  was held back after its pending was staged.
- A `sample` object has no value property either, for the same reason.
- `error.message` and `diagnostic.message` carry the server's own message, and a
  server message can hold the password. A password verify function is site-written
  PL/SQL that receives the password, and the `ORA-20000` text it raises comes back
  inside the `ORA-28003`. So the Oracle driver replaces the password with `***` in
  the message of any error from a statement that carried one. It replaces the
  exact value only: a function that quotes part of the value, or the value
  changed, is not caught ([#786](../decisions/log.md#786)). A per-target
  `error.message` keeps only the first line of the server's message, so the
  `ORA-20000` line reaches the output only under `--debug`, and when a driver
  error ends the run. The `ORA-28003` hint says so
  ([#792](../decisions/log.md#792)).
- `error.message`, a `diagnostic.message` and the `sopuli:` line on stderr also
  carry the message of an exception that a library raised, when the tool did
  not convert it. Code that passes a `Secret`, or bytes read as one, to a
  library converts every error that library raises into a tool error. The
  tool error names the library's error by its type and leaves out its message,
  because that message can quote the value. The webhook and the vault
  transport do this for httpx: for the URL, the token header and the request
  body. `--from-stdin` reads bytes and decodes them strictly, so a byte that is
  not UTF-8 is refused and not carried on. Any other library error keeps its
  message, because it is the only detail an unexpected failure has
  ([#785](../decisions/log.md#785)).
- `password.applied` events carry the vault version, never the value.
- `results[].handover` carries the wrapping token's *accessor*, never the token.

Sites 1 and 2 are where a password must go. Sites 3 to 5 are exceptions, and the
sections below say what keeps each one narrow.

### `policy sample --reveal`

`policy sample --reveal` prints generated passwords on purpose. It is allowed
because **a sample is not a credential**: nothing authenticates with it, it is
never stored, and it protects nothing. That property is what makes `pwgen` safe
and a vault write dangerous.

Structure, not care, stops it from becoming a leak:

| | |
|---|---|
| it is opt-in | the default output reports properties (length, bytes, class counts) and no value |
| it is text-only | `--reveal` with `--output json` is **refused**, not quietly downgraded |
| JSON cannot carry it | a `sample` object has no value property, so the section could not hold one even if asked |
| it is one call site | its one `reveal()` is in `sopuli/output/policy_view.py` |

The output says that the samples must not be used. The real hazard is not the
printing. It is somebody who likes sample 2 pasting it into an `ALTER USER` by
hand, and then a value from a scrollback is a live credential.

The release gate from UC-1 §11 tests the rest: run everything, search every
artefact for the generated password, and release only with zero hits.
`policy sample --reveal` is excluded by name, because its output is *supposed*
to contain a password, as the seen reset's is (below). In exchange the gate
asserts the narrower property above: no sample value in any JSON document,
`--reveal` or not. See `04-testing.md` §6.

### UC-2's seen reset

`account reset-password` on the `manual` delivery path prints a working password
once, under five structural guards.

**Nothing in this contract can carry the value.** `results[]` has no property a
password could occupy, and the verb refuses `--output json` and `--output jsonl`.
Those are one guard checked twice. The second check is the one that still holds
if somebody adds an output mode.

**Its justification is weaker than the sample's.** A sample is no credential at
all. This password *is* one, and somebody can log in with it. What allows it is
that the exposure is **deliberate, witnessed and time-limited**: the operator
chose the seen path and answered a prompt, and the password is expired when it is
set, so the owner's first logon must change it.

Because the justification is weaker, the structure is **stricter**: the sample's
four guards, plus a fifth with no counterpart there.

| | |
|---|---|
| it is opt-in | not the default; `delivery.method: manual` selects it, and an estate that asks for nothing gets the unseen path |
| it is text-only | refused with `--output json` **and** `--output jsonl` |
| JSON cannot carry it | no property of a `result` can hold a password, whatever `--output` says |
| it is one call site | one `reveal()`, in the seen path's own view, reachable only when the method is `manual` |
| **stdout must be a terminal** | the guard `--reveal` lacks, and the one the argument rests on. A value redirected to a file or captured in a CI log outlives the single logon it is good for: other people read a log later, and expiry does not remove it from the log |

Two more limits are not redaction rules, so `CLAUDE.md` invariant 2 and UC-2 §6
hold them. The run is confirmed every time, and `--confirm` does **not** answer
the prompt. The run is refused unless stdin is a terminal, so a pipe cannot
answer it either. The method requires `force_expire: true`.

**The release gate treats it like `policy sample --reveal`.** It is excluded by
name from the search, because its output is supposed to contain a password. In
exchange it must satisfy the narrower assertion: no password in any JSON
document, any jsonl event or any log sink, whatever the delivery method.

### The wrapping token from an unseen delivery

On the `vault_wrapped` path the password goes to Vault and to nobody else. What
comes back is a wrapping token: a single-use bearer credential that retrieves the
password once, and expires. It holds no password, but it retrieves one, so the
tool keeps it in a `Secret`. The tool has no other channel to hand it over on,
and UC-2 §6.1 bars it from the notify channel, so it is printed. UC-2 §6.6 has
the full argument.

| | |
|---|---|
| no document can carry it | the run document has no property for it. `results[].handover` carries the token's *accessor*, which names the hand-over and cannot perform it, and its expiry. The `password.delivered` event carries the same `handover` object, and event schema 1.7 closes that payload |
| it never goes to stdout under a machine format | under `--output json` or `jsonl` it is written to stderr, because stdout carries the document. `vault_wrapped` is not refused with `--output json`, unlike `manual`: the document is what makes a scheduled reset auditable |
| it is one call site | its one `reveal()` is in `sopuli/output/delivery_view.py`. `delivery/vault_wrapped.py` holds the vault write that creates it, which is site 1 |

**On the `one_time_link` path the same rules hold for the link** (decided in
#445). What comes back is a link that holds the key, or in split mode the key
alone. Either is a retrieval credential, kept in a `Secret` and printed by
`sopuli/output/delivery_view.py` under the rules above. In split mode the link
without the key is printed beside it in plain text: it holds the secret's id and
nothing that decrypts. `results[].handover` carries that id.

**On the `onepassword_share` path the same rules hold for the 1Password share
link** (#446). It holds its key in the fragment, opens once, and is a retrieval
credential, printed by the same module. `results[].handover` carries the id of
the item the share was made from.

**No terminal is required**, unlike the seen path. A handover script reads the
token from a pipe, and requiring a terminal would leave an estate no way to
deliver unattended except the path that shows a DBA a password. The cost is
stated: a redirect to a file outlives the token. The object is what makes the
trade different: a token that expires within minutes and works once, where a
second use is detectable, against a password that works until somebody's first
logon.

---

## 5. Streaming events

`--output jsonl` writes one event per line as the run happens. This is
`creds check` on a drifted account against the tier-1 stack, pasted from the run
and trimmed only where `…` says so:

```jsonl
{"schema_version":"1.3","event":"run.started","seq":0,"ts":"2026-09-25T17:48:29.670694Z","correlation_id":"9352c606-…","data":{"command":"creds.check","dry_run":false}}
{"schema_version":"1.3","event":"plan.resolved","seq":1,"ts":"2026-09-25T17:48:29.670851Z","correlation_id":"9352c606-…","data":{"units":[{"account":"acme_app_user","target":"free-pdb","intent":["verify"],…}],"blast_radius":{…}}}
{"schema_version":"1.3","event":"target.started","seq":2,"ts":"2026-09-25T17:48:30.167605Z","correlation_id":"9352c606-…","target":"free-pdb"}
{"schema_version":"1.3","event":"diagnostic","seq":3,"ts":"2026-09-25T17:48:31.447496Z","correlation_id":"9352c606-…","target":"free-pdb","level":"warning","message":"free-pdb: the admin credential came from the environment variable SOPULI_DB_ADMIN_PASSWORD, which P2 supports and flags as low assurance","data":{"code":"SOPULI-W022"}}
{"schema_version":"1.3","event":"target.finished","seq":4,"ts":"2026-09-25T17:48:31.447583Z","correlation_id":"9352c606-…","account":"acme_app_user","target":"free-pdb","data":{"account":"acme_app_user","target":"free-pdb","state":"DRIFT","changed":false,…,"duration_ms":1087}}
{"schema_version":"1.3","event":"run.finished","seq":5,"ts":"2026-09-25T17:48:31.448006Z","correlation_id":"9352c606-…","data":{"summary":{"total":1,"ok":0,"changed":0,"failed":0,"unchanged":1,"drift":1,"unverifiable":0,"by_state":{"DRIFT":1}},"exit_code":3}}
```

The samples in this section came from runs against earlier event schema
versions, as their `schema_version` shows. Later minor versions only add to
them.

`seq` increases within a run, so a consumer can detect truncation. That matters,
because the failure that counts is the process dying in the middle of a run. A
stream that ends without `run.finished` means the run did not complete, and the
last `seq` says where it stopped. **Every line is flushed as it is written.** A
line held in a pipe buffer until exit would make this `json` with worse syntax.

Payloads reuse shapes; they do not redefine them. `target.finished.data` is a
`result` object, the same entry `results[]` carries.
`run.finished.data` carries `summary` and `exit_code`, and `plan.resolved.data`
is a `plan`. The event schema requires those three shapes.

**The emitter writes two events itself**, so the next verb to stream cannot
forget them:

- **`run.started` always opens the stream**, ahead of whichever event comes
  first. A run that fails before any target, such as one whose config file is
  missing (exit 9), is `run.started` then `run.finished`. That is
  [J7](../decisions/log.md#j7) for jsonl: the run began, so it has a stream, and
  the stream ends.
- **`run.finished` is written by the same call that writes the `json` document**,
  on every way out of a run: success, a failure that escaped the verb, an abort.
  When the run failed as a whole, it carries `error` beside `summary` and
  `exit_code`, because the stream has nowhere else to say why.

**`diagnostic` events stream what `diagnostics[]` holds**, each one ahead of the
next event, with its code in `data.code`. Code that makes a diagnostic only
appends it to the document. Before each event, the emitter sends whatever is new.
So a diagnostic arrives with the *next* event, not the moment it is made. Above,
`SOPULI-W022` is made while the target is being connected to, and is sent just
before that target's `target.finished`.

`creds check` streams **per target**, not per account. The accounts on one
target share one connection and finish together, so their `target.finished`
events arrive together when that connection is done.

### `creds apply`

A staged password applied and promoted against the tier-1 stack, pasted from the
run and trimmed only where `…` says so:

```jsonl
{"schema_version":"1.17","event":"run.started","seq":0,"ts":"2026-10-27T07:22:13.884288Z","correlation_id":"3c0cfd73-…","data":{"command":"creds.apply","dry_run":false}}
{"schema_version":"1.17","event":"plan.resolved","seq":1,"ts":"2026-10-27T07:22:13.884441Z","correlation_id":"3c0cfd73-…","data":{"units":[{"account":"acme_app_user","target":"free-pdb","intent":["verify","password_set","vault_promote"],…}],"blast_radius":{…},"confirmation_required":false}}
{"schema_version":"1.17","event":"lock.acquired","seq":2,"ts":"2026-10-27T07:22:14.324458Z","correlation_id":"3c0cfd73-…","data":{"vault":"vault-dev","path":"acme/dev/acme","fence":3,"acquired_at":"2026-10-27T07:22:14.318838Z","expires_at":"2026-10-27T07:37:14.318838Z","released":false}}
{"schema_version":"1.17","event":"vault.read","seq":3,"ts":"2026-10-27T07:22:14.326820Z","correlation_id":"3c0cfd73-…","data":{"vault":"vault-dev","path":"acme/dev/acme","version":1}}
{"schema_version":"1.17","event":"target.started","seq":4,"ts":"2026-10-27T07:22:14.327012Z","correlation_id":"3c0cfd73-…","target":"free-pdb"}
{"schema_version":"1.17","event":"diagnostic","seq":5,"ts":"2026-10-27T07:22:15.792967Z","correlation_id":"3c0cfd73-…","target":"free-pdb","level":"warning","message":"free-pdb: the admin credential came from the environment variable SOPULI_DB_ADMIN_PASSWORD, which P2 supports and flags as low assurance","data":{"code":"SOPULI-W022"}}
{"schema_version":"1.17","event":"password.applied","seq":6,"ts":"2026-10-27T07:22:15.793090Z","correlation_id":"3c0cfd73-…","account":"acme_app_user","target":"free-pdb","data":{"version":1,"outcome":"IN_SYNC"}}
{"schema_version":"1.17","event":"verification.done","seq":7,"ts":"2026-10-27T07:22:15.793168Z","correlation_id":"3c0cfd73-…","account":"acme_app_user","target":"free-pdb","data":{"method":"login","result":"pass",…}}
{"schema_version":"1.17","event":"vault.promote","seq":8,"ts":"2026-10-27T07:22:15.803027Z","correlation_id":"3c0cfd73-…","data":{"vault":"vault-dev","path":"acme/dev/acme","promoted_to":2}}
{"schema_version":"1.17","event":"lock.released","seq":9,"ts":"2026-10-27T07:22:15.806921Z","correlation_id":"3c0cfd73-…","data":{"vault":"vault-dev","path":"acme/dev/acme","fence":3,"acquired_at":"2026-10-27T07:22:14.318838Z","expires_at":"2026-10-27T07:37:14.318838Z","released":true}}
{"schema_version":"1.17","event":"target.finished","seq":10,"ts":"2026-10-27T07:22:15.807068Z","correlation_id":"3c0cfd73-…","account":"acme_app_user","target":"free-pdb","data":{"account":"acme_app_user","target":"free-pdb","state":"IN_SYNC","changed":true,"secret":{"vault":"vault-dev","path":"acme/dev/acme","field":"DB_CREDENTIALS","pointer":"/acme_app_user","version":2,"stage":"current"},"actions":[…],"verification":{…},"rollover":{…},"duration_ms":1259}}
{"schema_version":"1.17","event":"diagnostic","seq":11,"ts":"2026-10-27T07:22:15.807407Z","correlation_id":"3c0cfd73-…","target":"free-pdb","level":"warning","message":"free-pdb: a password was sent over a connection that is not encrypted …","data":{"code":"SOPULI-W031"}}
{"schema_version":"1.17","event":"run.finished","seq":12,"ts":"2026-10-27T07:22:15.807505Z","correlation_id":"3c0cfd73-…","data":{"summary":{"total":1,"ok":1,"changed":1,"failed":0,"unchanged":0,"unverifiable":0,"by_state":{"IN_SYNC":1}},"exit_code":0}}
```

Read from top to bottom, this is UC-1 §3's order as it happened: the lock, the
document read under it (`version` 1, which is what was applied), the target, the
database changed and verified, *then* the promotion to version 2, then the
release. `SOPULI-W031` comes after the rows, because it is reported once per
target at the end of the run.

**`target.finished` arrives after the promotion, not as each target finishes.**
That is where `apply`'s stream differs from `check`'s. `target.finished.data`
*is* the `results[]` entry, and an apply row is not final until its document's
promotion is decided: `promoted_to` and the `vault_promote` action are written
on every account the promotion covered, and a redraw (UC-1 §6.4) can replace a
row after its target is done. Sending the row early would mean either a row that
differs from the document, or a second event that corrects the first. These
events carry the progress per target:

- **`password.applied`**, once per account and target whose `ALTER USER` was
  issued, with the document version the value was read at and the account's
  state, and nothing else. Event schema 1.4 closes the payload. This includes an
  account whose re-read or verification failed *after* the statement: its row is
  `ERROR` **and** `changed: true`, because the database was changed. A re-run
  that changes nothing sends no `password.applied` at all, only
  `verification.done`: invariant 9, visible in the stream.
- **`verification.done`**, with the result's own `verification` object.
- **`vault.read`**, once per document, with its version. `null` is a path with
  nothing at it. A run that asks a question reads each document once more
  before it asks, so a store that cannot be read refuses first. The read under
  the lock is the one the run acts on, and its `vault.read` comes after
  `lock.acquired` (#1257). **`vault.write`** and **`password.generated`** appear only on a
  redraw, naming the path and the stage, never the value.
- **`vault.promote`**, once per document **whose promotion was attempted**, with
  the version it produced, or `null` and an `error` when the vault refused the
  write. A document held back because a target did not confirm gets no event,
  and the absence is the point. `password.applied` lines with no `vault.promote`
  after them are the state invariant 7 describes: database changed, vault not
  promoted. A stream cut short by a crash between the two reads the same way.
  This verb's stream exists for that case.

**A dry run streams its reads and nothing else**: `run.started`,
`plan.resolved`, one `vault.read` per document, and `run.finished`. It takes no
lock and writes nothing. It connects to a target only for the pre-flight that
`--preflight` or `--strategy` asks for. A finding that would let the real run go
ahead is reported in `diagnostics`. A finding that would stop it, or a strategy
the estate cannot honour, refuses the dry run as it would refuse the real one,
with the same exit code.

**A lock somebody else holds** gives `lock.denied`, then `run.finished` with exit
7 and the error. This is from the same stack, with a held record planted as
`local-testing.md` §10 does:

```jsonl
{"schema_version":"1.17","event":"lock.denied","seq":2,"ts":"2026-10-27T07:26:57.689540Z","correlation_id":"3dbcb3ff-…","data":{"vault":"vault-dev","path":"acme/dev/acme","reason":"held","holder":{"host":"beta.example.com","pid":1234,"os_user":"someone-else","correlation_id":"11111111-2222-3333-4444-555555555555","command":"creds rotate"},"acquired_at":"2026-10-27T07:00:00Z","expires_at":"2026-10-27T23:59:00Z","expired":false}}
{"schema_version":"1.17","event":"run.finished","seq":3,"ts":"2026-10-27T07:26:57.689658Z","correlation_id":"3dbcb3ff-…","data":{"summary":{"total":0,"ok":0,"changed":0,"failed":0},"exit_code":7,"error":{"category":"lock","message":"vault-dev:acme/dev/acme is locked by someone-else@beta.example.com pid 1234 running creds rotate","hint":"wait for it to finish, or coordinate with whoever is running it"}}}
```

**The lock manager emits the lock events itself**, because only the manager sees
a partial acquisition. Two locks taken and given back before a third is denied
are in `lock.held[]` on exit 7. A stream that reported them from outside the
manager would put them after the denial that caused their release. **A release
that failed sends no `lock.released`**: the document says `released: false`, and
an event that said otherwise would contradict it.

### `creds rotate`

`rotate` streams `apply`'s events with a vault phase in front of them. Against
the tier-1 stack, with `--confirm`, trimmed only where `…` says so:

```jsonl
{"schema_version":"1.17","event":"run.started","seq":0,"ts":"2026-10-27T06:28:36.048063Z","correlation_id":"35e381d4-…","data":{"command":"creds.rotate","dry_run":false}}
{"schema_version":"1.17","event":"plan.resolved","seq":1,"ts":"2026-10-27T06:28:36.048195Z","correlation_id":"35e381d4-…","data":{"units":[{"account":"acme_app_user","target":"free-pdb","intent":["generate","vault_write_pending","verify","password_set","vault_promote"],…}],"blast_radius":{…},"confirmation_required":true}}
{"schema_version":"1.17","event":"lock.acquired","seq":2,"ts":"2026-10-27T06:28:36.534573Z","correlation_id":"35e381d4-…","data":{"vault":"vault-dev","path":"acme/dev/acme","fence":5,"acquired_at":"2026-10-27T06:28:36.528804Z","expires_at":"2026-10-27T06:43:36.528804Z","released":false}}
{"schema_version":"1.17","event":"vault.read","seq":3,"ts":"2026-10-27T06:28:36.537807Z","correlation_id":"35e381d4-…","data":{"vault":"vault-dev","path":"acme/dev/acme","version":1}}
{"schema_version":"1.17","event":"diagnostic","seq":4,"ts":"2026-10-27T06:28:36.917935Z","correlation_id":"35e381d4-…","target":"free-pdb","level":"warning","message":"free-pdb: the admin credential came from the environment variable SOPULI_DB_ADMIN_PASSWORD …","data":{"code":"SOPULI-W022"}}
{"schema_version":"1.17","event":"vault.read","seq":5,"ts":"2026-10-27T06:28:36.917998Z","correlation_id":"35e381d4-…","data":{"vault":"vault-dev","path":"acme/dev/acme","version":1}}
{"schema_version":"1.17","event":"password.generated","seq":6,"ts":"2026-10-27T06:28:36.918076Z","correlation_id":"35e381d4-…","account":"acme_app_user","data":{"vault":"vault-dev","path":"acme/dev/acme","stage":"pending"}}
{"schema_version":"1.17","event":"vault.write","seq":7,"ts":"2026-10-27T06:28:36.920654Z","correlation_id":"35e381d4-…","data":{"vault":"vault-dev","path":"acme/dev/acme","version":2,"stage":"pending"}}
{"schema_version":"1.17","event":"vault.read","seq":8,"ts":"2026-10-27T06:28:36.922665Z","correlation_id":"35e381d4-…","data":{"vault":"vault-dev","path":"acme/dev/acme","version":2}}
{"schema_version":"1.17","event":"target.started","seq":9,"ts":"2026-10-27T06:28:36.922830Z","correlation_id":"35e381d4-…","target":"free-pdb"}
{"schema_version":"1.17","event":"password.applied","seq":10,"ts":"2026-10-27T06:28:38.157611Z","correlation_id":"35e381d4-…","account":"acme_app_user","target":"free-pdb","data":{"version":2,"outcome":"IN_SYNC"}}
{"schema_version":"1.17","event":"verification.done","seq":11,"ts":"2026-10-27T06:28:38.157694Z","correlation_id":"35e381d4-…","account":"acme_app_user","target":"free-pdb","data":{"method":"login","result":"pass",…}}
{"schema_version":"1.17","event":"vault.promote","seq":12,"ts":"2026-10-27T06:28:38.165891Z","correlation_id":"35e381d4-…","data":{"vault":"vault-dev","path":"acme/dev/acme","promoted_to":3}}
{"schema_version":"1.17","event":"vault.read","seq":13,"ts":"2026-10-27T06:28:38.167730Z","correlation_id":"35e381d4-…","data":{"vault":"vault-dev","path":"acme/dev/acme","version":3}}
{"schema_version":"1.17","event":"lock.released","seq":14,"ts":"2026-10-27T06:28:38.170080Z","correlation_id":"35e381d4-…","data":{"vault":"vault-dev","path":"acme/dev/acme","fence":5,"acquired_at":"2026-10-27T06:28:36.528804Z","expires_at":"2026-10-27T06:43:36.528804Z","released":true}}
{"schema_version":"1.17","event":"target.finished","seq":15,"ts":"2026-10-27T06:28:38.170215Z","correlation_id":"35e381d4-…","account":"acme_app_user","target":"free-pdb","data":{"account":"acme_app_user","target":"free-pdb","state":"PENDING_APPLY","changed":true,"secret":{"vault":"vault-dev","path":"acme/dev/acme","stage":"pending","field":"DB_CREDENTIALS","pointer":"/acme_app_user","version":2},"actions":[{"kind":"vault_write_pending","applied":true,"detail":"staged v2"}]}}
{"schema_version":"1.17","event":"target.finished","seq":16,"ts":"2026-10-27T06:28:38.170307Z","correlation_id":"35e381d4-…","account":"acme_app_user","target":"free-pdb","data":{"account":"acme_app_user","target":"free-pdb","state":"IN_SYNC","changed":true,"secret":{"vault":"vault-dev","path":"acme/dev/acme","field":"DB_CREDENTIALS","pointer":"/acme_app_user","version":3,"stage":"current"},"actions":[…],"verification":{…},"rollover":{…},"duration_ms":1186}}
{"schema_version":"1.17","event":"diagnostic","seq":17,"ts":"2026-10-27T06:28:38.170614Z","correlation_id":"35e381d4-…","target":"free-pdb","level":"warning","message":"free-pdb: a password was sent over a connection that is not encrypted …","data":{"code":"SOPULI-W031"}}
{"schema_version":"1.17","event":"run.finished","seq":18,"ts":"2026-10-27T06:28:38.170653Z","correlation_id":"35e381d4-…","data":{"summary":{"total":1,"ok":1,"changed":1,"failed":0,"unchanged":0,"unverifiable":0,"by_state":{"IN_SYNC":1}},"exit_code":0}}
```

**The vault phase is per document, and comes first.** Staging is one
compare-and-set per secret path, however many targets share it. So its events, a
`vault.read`, a `password.generated` per account drawn, and a `vault.write`, name
a `path` and no `target`, and all of them come before the first
`target.started`. A diagnostic can come between them, such as `SOPULI-W022`
for an admin credential read from the environment, and it names its target. That
is UC-1 §8's own order: stage everything, *then* touch a
database. Interleaving the two phases per target would put a database event
between two vault writes that happened one after the other.

- **`vault.read` appears four times per document**, and each is a real read:
  under the lock at step 3, which `--max-age-days` is answered from; just before
  the staging write, whose version is the compare-and-set; at the start of the
  apply phase, which reads the value it applies, as `apply` does; and after the
  promotion, which is step 8's read-back. `rotate` has that last read and
  `apply` does not.
- **The version applied is the version staged**: `vault.write` says 2,
  `password.applied` says 2, and the promotion produced 3.
- **A staging write the vault refused is a `vault.write` with `version: null`
  and the store's `error`**, not a missing event. It is a finding for that
  document, and the run continues to its refusal. Nothing reaches a database
  after one, so there is no `target.started`, and the staging rows still arrive
  as `target.finished`.
- **The rows come last, in `results[]` order**: first the staging rows
  (`PENDING_APPLY`, one per account and target), then the applied ones. `apply`'s
  reason for waiting applies unchanged. Only the diagnostics about the whole
  run, such as `SOPULI-W031`, and `run.finished` come after them.
- **`--finish-rollover` has no event of its own.** Closing a window is reported
  on the row, and no event in the enum names it.

**`confirmation.required` is sent only when somebody is actually asked**, with
the prompt they were shown in `data.prompt`. So a stream that stops after it is a
run waiting for a person, which a consumer can tell from a hang. `--confirm`
answers in advance, so nothing waits and nothing is sent. A prompt answered with
end-of-file, from the same stack:

```jsonl
{"schema_version":"1.5","event":"confirmation.required","seq":2,"ts":"2026-09-26T14:10:18.252939Z","correlation_id":"b60184d7-9d90-4e8a-ad31-c3d496eefb67","data":{"prompt":"draw a new password for 1 account on 1 target in `dev` and promote it?"}}
```

`run.finished` follows, with exit 8.

### `creds generate`

`generate` adds one event that no other verb needs, for its `constraints`
section. From the tier-1 stack, trimmed only where `…` says so:

```jsonl
{"schema_version":"1.6","event":"run.started","seq":0,"ts":"2026-09-26T16:02:28.187333Z","correlation_id":"f3925d23-…","data":{"command":"creds.generate","dry_run":false}}
{"schema_version":"1.6","event":"plan.resolved","seq":1,"ts":"2026-09-26T16:02:28.187582Z","correlation_id":"f3925d23-…","data":{"units":[{"account":"acme_app_user","target":"free-pdb","intent":["generate","vault_write_pending"],…}],"blast_radius":{…}}}
{"schema_version":"1.6","event":"diagnostic","seq":2,"ts":"2026-09-26T16:02:28.966181Z","correlation_id":"f3925d23-…","target":"free-pdb","level":"warning","message":"free-pdb: the admin credential came from the environment variable …","data":{"code":"SOPULI-W022"}}
{"schema_version":"1.6","event":"constraints.resolved","seq":3,"ts":"2026-09-26T16:02:28.966448Z","correlation_id":"f3925d23-…","data":{"source":"targets","max_password_bytes":128,"character_set":"AL32UTF8","targets":[{"target":"free-pdb","reachable":true,"max_password_bytes":128,"measured_as":"utf-8","character_set":"AL32UTF8"}],"accounts":[{"target":"free-pdb","account":"ACME_APP_USER","profile":"DEFAULT","verify_function":{"state":"none"},"password_reuse_max":"UNLIMITED","password_reuse_time":"UNLIMITED","password_versions":["11G","12C"]}]}}
{"schema_version":"1.6","event":"lock.acquired","seq":4,"ts":"2026-09-26T16:02:29.520019Z","correlation_id":"f3925d23-…","data":{"vault":"vault-dev","path":"acme/dev/acme","fence":21,"acquired_at":"2026-09-26T16:02:29.507471Z","expires_at":"2026-09-26T16:17:29.507471Z","released":false}}
{"schema_version":"1.6","event":"vault.read","seq":5,"ts":"2026-09-26T16:02:29.526852Z","correlation_id":"f3925d23-…","data":{"vault":"vault-dev","path":"acme/dev/acme","version":8}}
{"schema_version":"1.6","event":"password.generated","seq":6,"ts":"2026-09-26T16:02:29.526997Z","correlation_id":"f3925d23-…","account":"acme_app_user","data":{"vault":"vault-dev","path":"acme/dev/acme","stage":"pending"}}
{"schema_version":"1.6","event":"vault.write","seq":7,"ts":"2026-09-26T16:02:29.530758Z","correlation_id":"f3925d23-…","data":{"vault":"vault-dev","path":"acme/dev/acme","version":9,"stage":"pending"}}
{"schema_version":"1.6","event":"lock.released","seq":8,"ts":"2026-09-26T16:02:29.535031Z","correlation_id":"f3925d23-…","data":{"vault":"vault-dev","path":"acme/dev/acme","fence":21,"acquired_at":"2026-09-26T16:02:29.507471Z","expires_at":"2026-09-26T16:17:29.507471Z","released":true}}
{"schema_version":"1.6","event":"target.finished","seq":9,"ts":"2026-09-26T16:02:29.535146Z","correlation_id":"f3925d23-…","account":"acme_app_user","target":"free-pdb","data":{"account":"acme_app_user","target":"free-pdb","state":"PENDING_APPLY","changed":true,"secret":{"vault":"vault-dev","path":"acme/dev/acme","stage":"pending","field":"acme_app_user","version":9},"actions":[{"kind":"vault_write_pending","applied":true,"detail":"staged v9"}]}}
{"schema_version":"1.6","event":"run.finished","seq":10,"ts":"2026-09-26T16:02:29.535349Z","correlation_id":"f3925d23-…","data":{"summary":{"total":1,"ok":1,"changed":1,"failed":0,"unchanged":0,"by_state":{"PENDING_APPLY":1}},"exit_code":0}}
```

**`constraints.resolved` is the whole section, sent once, as soon as it
exists**: the `constraints` object the run document carries, unchanged, sent
after every target has been read and before anything is drawn. That is how
`plan.resolved` works. It is not one event per target as each is read, because
the section's estate-wide fields, `strictest_target` and `character_set`,
belong to no single target, and a
stream per target would leave every consumer to work out "strictest" again,
which is logic this tool already owns. The notes the reading produced
(`SOPULI-W015` to `W017`) arrive just before it as `diagnostic` events. A
`--dry-run` streams it too, because the reading is most of what a preview of
`generate` is for: `run.started`, `plan.resolved`, `constraints.resolved`,
`run.finished`.

- **An account no run could apply is `SKIPPED`** (#1174): one that guardrail
  check 6, 8 or 9 refuses on its target, or a SQL Server login whose
  `MUST_CHANGE` is pending (#1594), and every binding that shares its
  password. Its `results[]` entry has `changed: false`, its
  `vault_write_pending` action has `applied: false` and the refusal as
  `detail`, and `summary.skipped` counts it. Nothing is written for it, so it
  has no `password.generated` and is in no `vault.write`.
- **The staging events are `rotate`'s**, from the same code: a `vault.read` per
  document, a `password.generated` per account drawn, and one `vault.write` per
  document, however many accounts share it.
- **A password from `--from-stdin` is not reported as generated.** The event
  reports where the password came from, and that value was supplied. Its row
  says so, and the `vault.write` still appears.
- **`--promote` is `vault.promote`, not `vault.write`.** A consumer watches that
  event to learn that `current` changed and applications will now fetch the new
  password, and that is what happened. Invariant 7's one exception shows in the
  stream as what it is, with the draws marked `"stage":"current"`:

  ```jsonl
  {"schema_version":"1.6","event":"vault.read","seq":5,"ts":"2026-09-26T16:02:31.805675Z","correlation_id":"074237b8-ab4f-4f4e-b784-9615a0fa5dbe","data":{"vault":"vault-dev","path":"acme/dev/acme","version":9}}
  {"schema_version":"1.6","event":"password.generated","seq":6,"ts":"2026-09-26T16:02:31.805763Z","correlation_id":"074237b8-ab4f-4f4e-b784-9615a0fa5dbe","account":"acme_app_user","data":{"vault":"vault-dev","path":"acme/dev/acme","stage":"current"}}
  {"schema_version":"1.6","event":"vault.promote","seq":7,"ts":"2026-09-26T16:02:31.808371Z","correlation_id":"074237b8-ab4f-4f4e-b784-9615a0fa5dbe","data":{"vault":"vault-dev","path":"acme/dev/acme","promoted_to":10}}
  ```

- **The environment gate (`safety.confirm_environments`) also sends
  `confirmation.required`**, which `generate` shares with `apply`: only when
  somebody is actually asked, with the question in `data.prompt`. It comes
  after `constraints.resolved`, because the question waits for the constraint
  reading (#1261).

### `account reset-password`

**The unseen paths stream, and so does the seen path's preview.** A seen
(`manual`) reset is refused under every machine format before a password is
drawn: invariant 2's second guard checks for any machine format, not only JSON.
Its `--dry-run` is allowed, as it is under `json`, because a preview prints a
plan and never a password. It streams `run.started`, `plan.resolved`,
`target.started`, `target.finished` and `run.finished`, and no `password.*`
event. So `password.displayed` has no emitter by construction: the one seen-path
run that can stream is the one that shows nothing. That is the design, not a
gap. A `vault_wrapped` reset against the tier-1 stack, trimmed only where `…`
says so:

```jsonl
{"schema_version":"1.17","event":"run.started","seq":0,"ts":"2026-10-27T07:22:16.306692Z","correlation_id":"39ccecf5-…","data":{"command":"account.reset-password","dry_run":false}}
{"schema_version":"1.17","event":"plan.resolved","seq":1,"ts":"2026-10-27T07:22:16.306826Z","correlation_id":"39ccecf5-…","data":{"units":[{"account":"acme_dev_alice","target":"free-pdb","intent":["password_set"]}],"blast_radius":{"targets":1,"accounts":1,"environments":["dev"]},"confirmation_required":false}}
{"schema_version":"1.17","event":"diagnostic","seq":2,"ts":"2026-10-27T07:22:16.724043Z","correlation_id":"39ccecf5-…","level":"warning","message":"no `reset_records:` block is declared, s…","data":{"code":"SOPULI-W024"}}
{"schema_version":"1.17","event":"target.started","seq":3,"ts":"2026-10-27T07:22:16.724278Z","correlation_id":"39ccecf5-…","target":"free-pdb"}
{"schema_version":"1.17","event":"diagnostic","seq":4,"ts":"2026-10-27T07:22:17.405948Z","correlation_id":"39ccecf5-…","target":"free-pdb","level":"warning","message":"free-pdb: the admin credential came from…","data":{"code":"SOPULI-W022"}}
{"schema_version":"1.17","event":"password.applied","seq":5,"ts":"2026-10-27T07:22:17.406018Z","correlation_id":"39ccecf5-…","account":"acme_dev_alice","target":"free-pdb","data":{"version":null,"outcome":"RESET"}}
{"schema_version":"1.17","event":"password.delivered","seq":6,"ts":"2026-10-27T07:22:17.406052Z","correlation_id":"39ccecf5-…","account":"acme_dev_alice","target":"free-pdb","data":{"method":"vault_wrapped","handover":{"accessor":"VjiIZS8IO9HwzZ47o2UknCkI","expires_at":"2026-10-27T07:37:17.377543Z"}}}
{"schema_version":"1.17","event":"target.finished","seq":7,"ts":"2026-10-27T07:22:17.406080Z","correlation_id":"39ccecf5-…","account":"acme_dev_alice","target":"free-pdb","data":{"account":"acme_dev_alice","target":"free-pdb","state":"RESET","changed":true,"actions":[…],"account_status":"OPEN","delivered":"vault_wrapped","handover":{"accessor":"VjiIZS8IO9HwzZ47o2UknCkI","expires_at":"2026-10-27T07:37:17.377543Z"},"audited":false,"audited_detail":"no enabled policy records LOGON or ALTER USER for ACME_DEV_ALICE","duration_ms":677}}
{"schema_version":"1.17","event":"diagnostic","seq":8,"ts":"2026-10-27T07:22:17.406378Z","correlation_id":"39ccecf5-…","target":"free-pdb","level":"warning","message":"free-pdb: a password was sent over a connection that is not encrypted …","data":{"code":"SOPULI-W031"}}
{"schema_version":"1.17","event":"run.finished","seq":9,"ts":"2026-10-27T07:22:17.406414Z","correlation_id":"39ccecf5-…","data":{"summary":{"total":1,"ok":1,"changed":1,"failed":0},"exit_code":0}}
```

**Per target, as each finishes**: `creds check`'s grain, not `apply`'s. An apply
row waits for a promotion decided after every target. A reset row is final when
its target is, because nothing decided later is written back onto it. So a stream
that stops on target three has already said what happened on one and two. The
encryption warnings, `SOPULI-W031` and `SOPULI-W032`, are the exception: they
are reported once per target after every target is done, so such a stream has
not sent them yet.

- **`password.applied`** where the password was set, with `"version": null`: a
  reset draws a password and keeps it in no document that a version could name.
- **`password.delivered`** where the row says the password was handed over. It
  carries the `method` and, on an unseen path, the row's `handover` object: the
  accessor, which names the hand-over and cannot perform it, and its expiry.
  **Never the wrapping token**, which goes to stderr under every machine format,
  and never the password (§4). Event schema 1.7 closes the payload, so no later
  field can carry either.
- **A partly applied reset** streams what it did: the password set and handed
  over, then a row that is `ERROR`, then exit 4. **An unlock that committed and a
  set that did not** streams neither event, because no working password was set
  or handed over.
- **No `password.generated`**: its payload names the vault path and stage the
  draw was staged to, and a reset's password is staged nowhere.
  `password.delivered` says where it went.

### Which verbs stream, and why the rest refuse

**Only a verb that has events to stream accepts `--output jsonl`.** Every other
verb refuses it with exit 2 and no events, and names where the value came from:
`--output`, `SOPULI_OUTPUT` or a profile's `output:`.

```
sopuli: --output (verb): `config show` does not stream, so it has no jsonl output
  hint: use --output json for the same run as one document; jsonl is offered by: account reset-password, creds apply, creds check, creds generate, creds rotate
```

The alternative was to accept `jsonl` everywhere and emit `run.started` and
`run.finished` around nothing. It is refused for §1's reason: `jsonl` and `json`
must describe the same run, and the event schema has no place for a `config` or
`targets` section. A stream that silently carried less than the document would
be the quiet downgrade §2 refuses everywhere else. `STREAMING_COMMANDS` in
`sopuli/invocation.py` is the list. Adding a verb to it means giving the verb
events, not only adding a line there.

**`lock break` refuses it on purpose.** Streaming is for runs whose progress or
stopping point matters. `lock break` is one action, and nothing unfolds: its
stream would be `run.started`, one event carrying the `broken[]` entry, and
`run.finished`. That is the run document with worse syntax, at the cost of a new
event name. `--output json` already gives a consumer all of it.

```
sopuli: --output (verb): `lock break` does not stream, so it has no jsonl output
  hint: use --output json for the same run as one document; jsonl is offered by: account reset-password, creds apply, creds check, creds generate, creds rotate
```

**A path that refuses the machine formats refuses `jsonl` too.** `account
reset-password`'s seen path and `policy sample --reveal` are refused under
`--output json`, and the refusal treats `jsonl` as a machine format. So the
guard still holds for `account reset-password`, which streams.
`policy sample` is not a streaming verb either.

The three `lock.*` events carry a payload. `lock.acquired` and `lock.released`
carry a `lock.held[]` entry as it is at that moment: `vault`, `path`, `fence`,
the two timestamps and `released`. `lock.denied` carries the run document's
`lock.denied` object, holder included. **None of them carries `account`.** The
lock is keyed on the path, and two accounts that share one document contend for
one lock. Naming either account would invite a consumer to group by account and
report that contention as two separate locks.

---

## 6. Exit codes and JSON together

`exit_code` in the document always equals the process exit code, so a consumer
that captured only stdout can still branch correctly.

### Which exits produce a document (J7)

One rule:

> **A run document describes a run, and a run begins when the invocation
> resolves. No valid invocation, no document.**

So **exit 2 is the only exit code that never produces a document. Empty stdout
with exit 2 means the invocation never parsed, and the message is on stderr.**
Every other code emits a document, exit 1 and internal errors included. They all
have a valid invocation to describe, and withholding the document exactly when
something went wrong would help nobody.

The line is there for a schema reason too. `command` is a closed enum of dotted
paths, and it is in `required`, as `invocation` is. `sopuli config bogus` has no
`command` value, so a document for it would either break this schema or need
`required` relaxed and an `"unknown"` member added. That would be permanent, for
every consumer, and all of them would have to handle a document that describes
nothing. `additionalProperties: false` and a closed `command` enum are worth
their strictness only because every document describes a real run.

**`sopuli about` is outside the rule, not an exception to it.** It exits 0 and
emits no document, because it is not a run. It takes no options of its own and
refuses the global ones written before it, except `--color`, which it honours.
The refusal names each option, except `--dry-run` and `--vault-token`, which
have refusals of their own (`about_refusals` in `src/sopuli/cli.py`).
It reads no configuration, resolves no settings, touches no estate and prints
compiled-in text, so there is no invocation to describe and nothing a consumer
could branch on. It is in the same position as `--version` and `--help`. It is a verb, not a
flag, because of D2's grammar: a bare top-level command fits it, and a root-level
`--about` would not.

**Asking `about` for JSON is a usage error, not a quiet text answer.**
`--output` belongs to the group's parser, so `sopuli --output json about` is
accepted there whatever the command does. A command that then printed text and
exited 0 would ignore the request silently, which §2 refuses everywhere else. So
`about` refuses `--config`, `--output`, `--profile`, `--vault-token-file`,
`--vault-addr` and `--debug` in that position by name, and exits 2 with no
document.

So **`about` is not in the `command` enum and must not be added to it.** An enum
value that nothing emits is a branch a consumer can write and never reach.
`tests/test_cli_precedence.py` checks both halves: `NOT_A_RUN` names the command,
and the test asserts that the list is absent from the enum and takes none of the
global options. Giving `about` `--output json` would change what the command is.
It would need the enum entry, a schema bump under §8, and a reason for the tool
to answer one question in two places.

**`sopuli config compose` is outside the rule for the same reason** (#1863). It
asks questions at a terminal and writes one new config file, so it has no
`--output json` form and emits no document. It reads no configuration and
resolves no settings. Like `about`, it refuses the global options written
before it by name, except `--color`, and it is in `NOT_A_RUN` and not in the
`command` enum. Its `--dry-run` is its own option, written after the verb: it
prints the file and writes nothing. `SOPULI_DRY_RUN` and a profile do not reach
it, because those guard changes to accounts and stores, and the command makes
neither.

`--output json` is itself an option that has to parse. `sopuli config show
--output jsom` is a usage error *in the request for JSON*, and the tool cannot
honour a request it could not read. A rule such as "emit a document if the parse
got far enough to see `--output`" would make the behaviour depend on where in
argv the parse failed, which cannot be stated as a contract.

**A bad config file is not a usage error.** Its invocation is valid: argv
resolved, the run began, and the file it was told to read turned out to be
unusable. It exits 9 (P5), carries `error.category: "config"`, and emits a
document. `config validate --output json` needs this: a validator that goes
silent exactly when it has something to say is not a validator.

> **Implementation note.** Do not raise a missing or invalid config file as a
> CLI-framework usage error, although `--config` is an option and its callback
> is the obvious place to load the file. The framework's usage path prints text
> and exits 2, which would put config errors on the no-document side.

**How it is enforced.** The document is opened the moment the invocation
resolves, not assembled when the run ends, and one exit handler around every verb
serialises it once (`sopuli/invocation.py`). That order is what makes the rule
hold. An exception three lines into a verb still has a document to attach the
error to, with `command`, the `invocation` and its resolved options, a zeroed
`summary`, and the error, all valid against the schema. The handler decides by
**exit code**, never by exception type, so a new error class cannot land on the
wrong side because somebody forgot to list it.

The run document *is* the `--output json` mode. Text output has no document to
withhold, and a failure there is the located message on stderr. A failed JSON run
uses both streams: the document on stdout for the scheduler, and the message on
stderr for whoever is watching the log.

**An abort is a run that happened and did not finish**, so it gets a document
too, with exit 8. A confirmation declined halfway through a rotation is exactly
when a consumer needs to know which targets were already touched. Ctrl-C
(`KeyboardInterrupt`) part way through a run is an abort too, for every verb: the
document carries whatever `results` the verb had recorded by then, and the exit
is 8, not click's 1 (#1676). A Ctrl-C before the run exists, while the command
line resolves, exits 8 with no document. A second Ctrl-C while the abort document
is being written is not handled: a person who presses it twice may get click's own
exit and a partial document. The document
has no `error`: the category enum has no value for "the operator said no", and
`internal` would misdescribe what happened. The exit code says it, and a
`diagnostics[]` entry says it in words. `error` is optional so that a document can
report an outcome that is not a failure.

The same rule holds for `jsonl`: a usage error produces no events, not a
truncated stream. That fits "a stream that ends without `run.finished` did not
complete".

So a consumer sees one of **three** shapes:

| What it sees | What it means |
|---|---|
| a document | the run happened; branch on `exit_code` |
| empty stdout, exit 2 | the invocation never parsed; the message is on stderr |
| empty stdout, any other exit | the process died before it could serialise |

Plan for the third. `jsonl` exists for runs long enough that dying halfway is
worth observing.

### The pairing that makes scheduling work

This script runs a scheduled check and alerts on each outcome:

```bash
sopuli creds check --application acme --profile scheduled --output json > result.json
case $? in
  0) ;;                                     # in sync, say nothing
  2) alert "sopuli: bad command line" ;;    # no document — result.json is empty
  3) alert "credential drift" < result.json ;;   # distinct: DRIFT, not a failure
  4) alert "partial rotation — needs apply --repair" < result.json ;;
  9) alert "sopuli: fix the config" < result.json ;;
  6|7) alert "sopuli could not run" < result.json ;;
  *) alert "sopuli failed" < result.json ;;
esac
```

Copy the `2)` arm. It is the only arm that must not read `result.json`.

Exit 3 is separate from exit 1 because "the passwords disagree" and "the tool is
broken" need different people paged. That is what makes a scheduled check useful.

---

## 7. Recipes

These `jq` commands answer common questions from a run document:

```bash
# which accounts drifted, and where
jq -r '.results[] | select(.state=="DRIFT") | "\(.account)@\(.target)"' result.json

# what a partial apply or rotate left unconfirmed: the set `--repair` reads
# (the same filter the flag applies; src/sopuli/repair.py keeps them in step).
# A rotate's staging rows carry `vault_write_pending` and are not a target's state.
# It is the filter only: the documents the flag refuses (UC-1 §5) print nothing here.
jq -r '.results[] | select(.state != "IN_SYNC" and .state != "ROLLOVER_ACTIVE")
       | select([.actions[]?.kind] | index("vault_write_pending") | not)
       | "\(.account)@\(.target)"' result.json

# and the flag itself, which needs the document in a file, not on a pipe
sopuli creds apply --config estate.yaml --output json > result.json
sopuli creds apply --config estate.yaml --repair result.json

# anything the tool actually changed, for the change record
jq '[.results[] | select(.changed)] | map({account,target,actions:[.actions[]|.kind]})' result.json

# targets missing zero-downtime rotation, i.e. what to fix next; a target
# doctor could not describe is listed too, because its capabilities are unknown
sopuli doctor --config estate.yaml --output json > doctor.json
jq -r '.targets[] | select((.scope.capabilities // []) | index("password_rollover") | not)
       | .target' doctor.json

# where did this setting come from
jq '.invocation.options' result.json

# drift grouped by any target label, without parsing target names:
# a result names its target, and the resolved config holds the target's labels
sopuli config show --config estate.yaml --resolved --output json > estate.json
jq -r --slurpfile e estate.json '($e[0].config.targets | map({(.name): .labels.tenant}) | add) as $t
       | .results[] | select(.state=="DRIFT") | $t[.target] // "(no tenant label)"' result.json | sort | uniq -c

# follow a scheduled check live, one line per target as it finishes
sopuli creds check --application acme --output jsonl \
  | jq -r 'select(.event=="target.finished") | "\(.seq) \(.target) \(.account) \(.data.state)"'

# join to the database audit trail
jq -r .invocation.correlation_id result.json
# → SELECT event_timestamp, dbusername, action_name, object_name, return_code
#     FROM unified_audit_trail WHERE client_identifier = '<that>'
#    ORDER BY event_timestamp;
```

---

## 8. Stability policy

`schema_version` is `MAJOR.MINOR`. The run schema and the event schema have
separate versions, and these rules apply to both.

**Minor** (consumers must tolerate): new optional properties, new enum values,
new event types, new diagnostic codes, a change in how many entries a diagnostic
code emits.

**Major** (announced, with an overlap release): removing or renaming a property,
removing an enum value, changing a type, changing the meaning of a field.

**Consumers must ignore unknown properties.** The run schema sets
`additionalProperties: false`, and the event schema sets
`unevaluatedProperties: false` on each event, so the tool's own tests catch a
property added by accident. An event's `data` is open, except for the closed
payloads below. That strictness guards the producer; it is not a requirement on
consumers. The tool is a consumer too: `creds apply --repair` reads an earlier
run document, and `src/sopuli/repair.py` never branches on `schema_version`. It
requires one optional property, `invocation.config_files`, because it refuses a
document that cannot show it came from the same configuration. Every other
optional property may be absent.

**A meaning is contract; wording is not.** What an enum value or a diagnostic
code means may not change, and changing it is not a bump: it is a false
statement. The message around a code may improve at any time. So any value a
consumer needs to read is a field of its own, never something to parse out of a
message.

These rules follow from the two lists:

- **A new required property can still be a minor bump**, when it arrives on
  entries an older consumer would not have received and every older field keeps
  its meaning. `lock.found[].declared` is the example. The rule is about what a
  consumer of the earlier version can still do: one that ignores the field sees
  more rows, and one that reads it can keep exactly the rows it saw before.
- **Widening a field's meaning, without contradicting it, is minor.**
  `lock.found[].declared` widened from "a binding names this path" to "this
  configuration accounts for this path". Turning the boolean into a three-valued
  string would have been a rename, which is major.
- **Leaving an optional property out where its value is not known is minor.**
  `true` and `false` keep their meanings, and every optional property may
  already be absent. `results[].rollover.active` is the example, from run
  schema 1.75 (#1254). Making it nullable would have changed its type, which is
  major.
- **How many entries a diagnostic code emits is contract.** A consumer may count
  a code's entries, so the count changes only with a bump of every schema that
  carries the code: the run schema for `diagnostics[]`, and the event schema
  for the `diagnostic` events that stream them (§6). The bump is minor, because
  every entry keeps the code's meaning and a consumer that tests whether the
  code is present sees the same answer. A consumer that took one entry's
  message for the whole answer was parsing a message, which the rule above
  rules out. `SOPULI-W043` is the example: one entry per account and target
  from run schema 1.50 and event schema 1.11. Its row in §3 gives the count.
  Reasons: [#979](../decisions/log.md#979).
- **A new section is better than a widened one** when the new data does not fit
  the old section's required fields. `doctor`'s `targets[]`, `install` and
  `vaults[]` are separate from `results[]` for that reason (§2).

**Every bump publishes a new schema file, and the old ones stay published.** A
build that emits `schema_version: "1.20"` must be able to fetch the schema it
validates against. Every event schema version is published. The run schema
follows the rule from 1.16. Earlier run schema bumps renamed the file instead,
so 1.0 to 1.9 and 1.15 are not published. A bump is made even when the file is identical apart from its
`$id`, as it is for a new diagnostic code or a changed count: `schema_version`
tells a consumer which builds can emit what.

**A shape may be published before the code that fills it.** A section or a
property in the schema that nothing emits yet constrains nothing, and it gives a
decision one written form in the file CI validates against. An enum value for a
verb whose existence is still open may also stay in the schema.
`RESERVED_COMMANDS` in `tests/test_cli_precedence.py` lists each such value.
The list is empty today.

**Removing an enum value that no released build has ever emitted is minor.** No
document has ever carried it, so removing it cannot break a reader. The test is
the *emitter*, not the schema, and `git log -S` over `src` and `tests` checks it.
The rule is narrow in three ways, and a removal that cites it must meet all
three:

- It does not cover a value that some released build *did* emit. Removing that
  changes what a document can say, and stays major, with the overlap release.
- It does not cover properties. A property is a promised shape, and a consumer
  may rightly write a reader for it before anything fills it. An enum value is a
  name.
- It does not cover a value for a verb not built *yet*. It covers a verb that was
  **declined**. `creds.promote` was removed under this rule, because UC-1 §4
  says there is no `creds promote` and there will not be one. `admin.install`
  was removed in 1.37, because [#655](../decisions/log.md#655) declined
  `admin install`. UC-4 does not install the service account either
  ([#1743](../decisions/log.md#1743)). A slot for something that might arrive is honest. A branch
  nothing can ever reach is not.

**Renaming a property that a released build emits is major**, with no
exception.

**Event payloads next to a credential are closed.** `password.applied`,
`password.generated` and `password.delivered` set `additionalProperties: false`
on their payloads. This is invariant 2 held by the schema, not by the emitter's
discipline: a field added later that could carry a password or a retrieval
credential fails CI on every line, instead of relying on a reviewer to notice.

**Adding an event name is minor**, and it is the one minor change that a
consumer switching over every event notices. Weigh it against the alternatives,
as `constraints.resolved` was (§5).

Every release validates its own sample outputs against the published schema in
CI. The schema is the test fixture, not documentation written afterwards.

---

## 9. Open questions

| # | Question | Leaning |
|---|---|---|
| J1 | ~~Should `--output json` stream nothing until completion, even for long runs?~~ | **decided** (#615): yes; `jsonl` covers the streaming case. Reasons: [J1](../decisions/log.md#j1) |
| J2 | ~~Include `plan` in every run, or only with `--dry-run`/`--verbose`?~~ | **decided: every command that plans** (#615). A command with no units, such as `doctor`, emits none (§2). Reasons: [J2](../decisions/log.md#j2) |
| J3 | ~~Which warnings get a machine-readable code (`SOPULI-W014`), and how are numbers allocated?~~ | **decided: every warning in a run document, in one flat series** (#641). A number is never reused, and is fixed when it reaches `main` (§3). Reasons: [J3](../decisions/log.md#j3) |
| J4 | ~~Emit a top-level `hostname`/`pid` for log correlation~~ | **decided: host only** (#615), as `invocation.actor.host`; no pid. Reasons: [J4](../decisions/log.md#j4) |
| J5 | OpenTelemetry span export alongside JSON | **deferred**: later; `correlation_id` is already the trace id in spirit |
| J6 | ~~Should the event stream be resumable after a crash?~~ | **decided** (#615): no; run it again. Reasons: [J6](../decisions/log.md#j6) |
| ~~J7~~ | ~~Does `--output json` emit a run document on a usage error?~~ | **decided: no** (#8). Exit 2 is the only code that never emits one; an invalid config file exits 9 (§6). Reasons: [J7](../decisions/log.md#j7) |
