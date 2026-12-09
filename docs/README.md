# sopuli-dba — design documentation

This index is for contributors. If you want to use the tool, start at
[getting-started.md](getting-started.md). The documents below are the
specification. [CONTRIBUTING.md](../CONTRIBUTING.md#how-this-project-is-built-and-what-that-means-for-you)
explains why they record rejected options and name the issue behind each
decision.

The application-credential commands (UC-1) on Oracle and PostgreSQL, with
HashiCorp Vault, are beta; the rest is experimental. The README's *Status*
says what beta promises. Each use-case document says which parts of it are
built. [measurements.md](measurements.md) says which script in `sql/oracle/` ran
on which Oracle release, and what it showed.

## For a reader outside the project

| Document | Contents |
|---|---|
| [getting-started.md](getting-started.md) | first run: install, a first config file, `config validate`, `doctor`, and one command under `--dry-run` |
| [upgrading.md](upgrading.md) | what to do when a release changes the config format, the vault records, an exit code or a JSON schema |
| [tested-releases.md](tested-releases.md) | which releases of each database the tool has run on, and which it has not |
| [security-model.md](security-model.md) | what the tool can and cannot do to a database, and what stops a mistake from being silent — plain English, for deciding whether to trust it |
| [scenarios/rotate-and-sync.md](scenarios/rotate-and-sync.md) | one password rotation end to end: stage, apply, check, roll back, and close the rollover window |
| [scenarios/kubernetes-eso.md](scenarios/kubernetes-eso.md) | the vault-write side of an External Secrets Operator setup, and the division of responsibility that makes it safe |
| [scenarios/personal-password-delivery.md](scenarios/personal-password-delivery.md) | one person's password reset end to end, each way to hand the new password over, and which one to choose |
| [scenarios/supabase.md](scenarios/supabase.md) | replacing a shared `postgres` password on Supabase with one vault-managed login role for each service |
| [scenarios/env-file-over-ssh.md](scenarios/env-file-over-ssh.md) | one small app on a VM with PostgreSQL: rotating through an SSH tunnel, and updating the app's `.env` over SSH |
| [../examples/](../examples/) | runnable config files with comments, starting with the smallest one that works |
| [reference/](reference/README.md) | every command: its usage, its help text and its options, generated from the command definitions |
| [../CONTRIBUTING.md](../CONTRIBUTING.md) | what a first-time contributor needs that `workflow.md` and `CLAUDE.md` do not say for that audience |
| [../SECURITY.md](../SECURITY.md) | reporting a vulnerability privately |

## Design

| Document | Contents |
|---|---|
| [design/00-principles.md](design/00-principles.md) | P1 multi-product DB support (Oracle first), P2 multi-vault support, P3 config file + precedence, P4 cross-platform, P5 cross-cutting behaviour and exit codes |
| [design/01-configuration.md](design/01-configuration.md) | YAML schema in two shapes (single application inline, `applications:` for several), the estate sections, target templating with labels, profiles (run context), environment variables, SecretRef syntax, password charsets, precedence |
| [design/02-oracle-privileges.md](design/02-oracle-privileges.md) | The grant model: direct `ALTER USER`, common vs per-PDB service accounts, client-side guardrails, auditing |
| [design/02-postgres-privileges.md](design/02-postgres-privileges.md) | The PostgreSQL grant model: `CREATEROLE` and no superuser, `ADMIN OPTION` per managed role, `pg_hba.conf`, what must not be granted, where password text surfaces |
| [design/02-mysql-privileges.md](design/02-mysql-privileges.md) | The MySQL grant model: `CREATE USER` and never `SYSTEM_USER`, the column grant on `mysql.user`, and how the tool reads its own grants and roles |
| [design/02-mariadb-privileges.md](design/02-mariadb-privileges.md) | The MariaDB grant model, the specification for the MariaDB driver: `CREATE USER` with nothing protecting root, the column grant on the `mysql.user` view, what is never read, guardrail 9's accepted gap, and the client-computed value |
| [design/02-mssql-privileges.md](design/02-mssql-privileges.md) | The SQL Server grant model, the specification for the SQL Server driver: `ALTER ANY LOGIN` and the logins the server protects from it, guardrail 9, the `HASHED` value and the order of a change, the seen reset's one plain statement, and checking by login |
| [design/03-json-output.md](design/03-json-output.md) | The `--output json` / `--output jsonl` contract, redaction, stability policy, `jq` recipes |
| [design/04-testing.md](design/04-testing.md) | What can and cannot be containerised, capability-driven matrix, tiering, fault injection, release gates |
| [use-cases/uc-01-app-credential-sync.md](use-cases/uc-01-app-credential-sync.md) | UC-1: application DB account credentials, vault as master — `generate` / `apply` / `check` / `rotate` |
| [use-cases/uc-02-personal-account-passwords.md](use-cases/uc-02-personal-account-passwords.md) | UC-2: a person's own database account — the `account` verbs, password reset, the reset record, and delivery methods |
| [use-cases/uc-04-user-provisioning.md](use-cases/uc-04-user-provisioning.md) | UC-4: user provisioning — `user apply` creates declared accounts and grants their roles. Specified on Oracle, PostgreSQL, MySQL, MariaDB and SQL Server; built on Oracle, PostgreSQL, MySQL and MariaDB for application and personal accounts, and on SQL Server for application accounts |
| [use-cases/uc-05-fleet-reports.md](use-cases/uc-05-fleet-reports.md) | UC-5: read-only reports across a fleet — accounts, privileges and rotation history. Built on Oracle, PostgreSQL, MySQL, MariaDB and SQL Server |
| [workflow.md](workflow.md) | Binding: branching (`issue-<n>-<slug>`, no long-lived integration branch), Conventional Commits, release-please and the 0.x policy |
| [measurements.md](measurements.md) | What ran on which Oracle release, when, and what it showed: the one place for release-by-release results |
| [local-testing.md](local-testing.md) | The usual commands, run by hand against the tier-1 stack: setup, the `creds` lifecycle, the `account` verbs, and a few refusals |
| [maintainer-environments.md](maintainer-environments.md) | Setting up other Oracle releases, OCI Base Database and Autonomous Database, wallets, and WSL |

## Decisions

| Document | Contents |
|---|---|
| [decisions/adr-001-privilege-model.md](decisions/adr-001-privilege-model.md) | Why direct `ALTER USER`, what was rejected, and the two triggers for revisiting |
| [decisions/adr-002-cli-framework.md](decisions/adr-002-cli-framework.md) | click as the CLI framework |
| [decisions/adr-003-text-tables.md](decisions/adr-003-text-tables.md) | No table library: columns formatted with click and the standard library, and why output must not depend on the terminal |
| [decisions/adr-004-yaml-parser.md](decisions/adr-004-yaml-parser.md) | PyYAML on a hardened `SafeLoader`, why not ruamel, and the pywin32 dependency for the P4 permission check |
| [decisions/adr-005-vault-client.md](decisions/adr-005-vault-client.md) | The HTTP API directly, over `httpx`, not `hvac`, and why OCI keeps its own SDK |
| [decisions/adr-006-optional-dependencies.md](decisions/adr-006-optional-dependencies.md) | Vendor clients are install extras: what base carries, why base opens no sockets, and what a configured-but-uninstalled backend does |
| [decisions/adr-007-vault-token-flag.md](decisions/adr-007-vault-token-flag.md) | `--vault-token-file` takes a path and `--vault-token` is refused; why a SecretRef cannot authenticate the store it lives in, and where the token chain merges |
| [decisions/adr-008-contribution-provenance.md](decisions/adr-008-contribution-provenance.md) | A DCO sign-off rather than a CLA, why review-time checking rather than CI, and what would change either |
| [decisions/log.md](decisions/log.md) | One short record for each smaller decision: the question, the answer, the reasons and the options rejected |

## Machine-readable artefacts

| File | Purpose |
|---|---|
| [schemas/sopuli-config-5.10.schema.json](schemas/sopuli-config-5.10.schema.json) | JSON Schema (2020-12) for the config file (P3). Generated from the config layer by `python -m sopuli.config.schema` — never edited by hand |
| [schemas/sopuli-run-1.117.schema.json](schemas/sopuli-run-1.117.schema.json) | JSON Schema (2020-12) for the `--output json` document — the current one; earlier minors stay published beside it, with the exceptions that `design/03-json-output.md` §8 names, because a build emitting `schema_version: "1.20"` has to be able to fetch what it validates against |
| [schemas/sopuli-event-1.25.schema.json](schemas/sopuli-event-1.25.schema.json) | JSON Schema for `--output jsonl` events |
| [schemas/example-creds-check-drift.json](schemas/example-creds-check-drift.json) | Worked example: a scheduled check finding drift in one of two PDBs |
| [schemas/example-creds-status-rollover.json](schemas/example-creds-status-rollover.json) | Worked example: `creds status` with a rollover window open, a password in its grace period, and a run-level warning |
| `../sql/oracle/00_install.sql` | Create and grant the service account — `NONCDB` / `COMMON` / `PDB` modes |
| `../sql/oracle/01_audit_policy.sql` | Unified audit policies and correlation queries |
| `../sql/oracle/02_password_leak_probe.sql` | Release gate 2: a canary probe for password text kept anywhere queryable. Findings in `design/02-oracle-privileges.md` §4; what is still open in `design/04-testing.md` §6 gate 2 |
| `../sql/oracle/04_password_leak_extensions.sql` | Gate 2's other three checks: self-rotation, `IDENTIFIED BY VALUES`, and a 10046-traced session. Run it after the probe and **before** the probe's section 8, which turns the audit policies off |
| `../sql/oracle/99_uninstall.sql` | Remove the account; keeps the audit policies by default |
| `../test/compose.yaml` | The test stack, by profile. `tier0`: Vault (KV v1 and v2), PostgreSQL, and Yopass with its memcached. `tier1`: adds Oracle Free, MySQL 8.4 and MariaDB 11.8. `tier2`: adds 21c, 18c and 11g XE. `nne`: an Oracle Free that requires NNE. `oracle19c`, `oracle19c-ru` and `oracle12c`: 19.3, 19.19 and 12.2 EE, maintainer-only. `emulators`: lowkey-vault. `postgres-matrix`: PostgreSQL 13 to 18, for the probes in `sql/postgres/`. `mysql-matrix`: MySQL 8.0, 8.4 and 9, for the probes in `sql/mysql/`. `mariadb-matrix`: MariaDB 10.11, 11.4, 11.8 and 12.3, for the probes in `sql/mariadb/`. `pgbouncer`: PgBouncer in front of PostgreSQL, for its measurements. `supabase`: Supabase's database, for guardrail check 8 |
| `../test/capabilities.py` | Sketch of capability probing and the pytest skip markers |
| `../test/k8s_eso_probe.py` | Applies [scenarios/kubernetes-eso.md](scenarios/kubernetes-eso.md)'s own manifests to a throwaway Kubernetes cluster, and checks that ESO reads what sopuli wrote. Needs a cluster, not compose |

[measurements.md](measurements.md) lists every script in `sql/oracle/` and the
releases it ran on.

All three schemas validate as Draft 2020-12, and the example validates against
the run schema. `tests/test_schemas.py` checks this on every push and pull
request (invariant 12).

To get completion and inline errors while you edit a config, put
`# yaml-language-server: $schema=./sopuli-config-5.10.schema.json` on the file's
first line. [design/01-configuration.md](design/01-configuration.md) §9b says
why the schema's `$id` is not a URL to paste there.

The config schema is generated, not written. `tests/config/test_schema.py` fails
if the committed file is not what the config layer produces, so a key cannot be
added to a section without the schema. Some rules are left to the validators
instead of the schema: the rules that cross keys, whose errors must name the
key. [design/01-configuration.md](design/01-configuration.md) §9b lists them.

## Conventions

- The binary is `sopuli` and the project is `sopuli-dba` (D1).
- The CLI grammar is noun-verb: `sopuli creds rotate`, `sopuli config validate`
  (D2).
- A question the decision register below calls `open` is a real choice, not a
  placeholder. Decide it before you write code that depends on it.
- **A claim this project has not measured carries a marker naming its register
  entry**: `(unverified: <slug>)`. §*Verify before implementing* below is the
  register.

  Put the marker at every place the claim is made, not only where the question
  was raised. A result that reaches one document and not the others is the
  failure the marker exists to catch (#408, #411). When an entry becomes
  `verified`, `tests/test_verification_register.py` fails and names each file
  that still carries its marker. Removing the markers is part of settling the
  question.

  **Never put a marker in user-visible text.** A click verb's docstring is its
  `--help` output, so a marker there reaches every operator who asks for help.
  Where the claim is in help text, put the marker in a comment beside it and
  name the sentence it belongs to. `sopuli/cli.py`'s `creds_check` is the
  example.
- **Work that waits on an open issue carries a marker naming the issue**:
  `(open: #N)` in Markdown, or `(open: #N, #M)` for several, and `TODO(#N)` in
  code. Write what is true now and put the marker beside it. Do not write "until
  #N lands" or "#N will": `tests/test_pending_work.py` rejects those phrases, and
  rejects a `TODO` that names no issue. The `pending-work` workflow runs weekly
  and fails when a marker names a closed issue. When that happens, say what the
  issue did and remove the marker. The rule above about user-visible text
  applies to these markers too.

## Decision register

This table is the one place that says whether a decision is open. Each row names
the document that raises the question. That document's own table keeps the
question and the answer. The reasons for a decided question are in its record in
[the decision log](decisions/log.md), or in its ADR.
`tests/test_decision_register.py` checks those tables against this one:

- a row whose question is struck through there (`~~…~~`) must be `decided`
  here, and the other way round;
- a `deferred` row must say there what it is deferred to;
- `00-principles.md` has a status column, and it must match;
- every ADR is `decided` and says `Status: **accepted**`.

The weekly `pending-work` workflow also compares the register with GitHub: an
`open` row's issue must be open, a `decided` row's issue must be closed, and every
open issue labelled `decision` must have a row. The label means exactly that.

The statuses are:

- `open`: not answered. Do not write code that depends on it. Ask first.
- `decided`: answered. The answer is the rule.
- `deferred`: answered as "not now". The document's row says what would reopen
  it.

Where: `00` to `04` are `design/00-principles.md` to `design/04-testing.md`;
`UC-1` and `UC-2` are the two use-case documents; `ADR` is the file in
`decisions/` with that number, and `ADR-006` rows are sections of
[ADR-006](decisions/adr-006-optional-dependencies.md).

| ID | Where | Question | Status | Answer | Issue |
|---|---|---|---|---|---|
| D1 | 00 | Binary name | decided | `sopuli`; the project is `sopuli-dba` | |
| D2 | 00 | CLI grammar | decided | noun-verb: `sopuli creds rotate` | |
| D3 | 00 | Implementation language | decided | Python, `python-oracledb` in thick mode | |
| D4 | 00 | Config format | decided | YAML; JSON is accepted because it is valid YAML | |
| D5 | 00 | macOS tier | decided | best effort, untested, no macOS CI | |
| D6 | 00 | Plugin model for drivers and stores | decided | in-tree, also with a second driver | #1030 |
| D7 | 00 | Minimum Oracle version | decided | 11.2 stays in scope | |
| D8 | 00 | CLI framework | decided | click | |
| D9 | 00 | Dependency layering | decided | vendor clients are install extras | #130 |
| D10 | 00 | Which confirmation triggers are built in | decided | none; `safety.confirm_environments` only | #294 |
| E1 | ADR-006 | Does the extras rule bind database drivers? | decided | yes; `python-oracledb` is `sopuli-dba[oracle]` | #130 |
| E2 | ADR-006 | Is the HashiCorp store base or an extra? | decided | an extra, `sopuli-dba[hashicorp]` | #130 |
| E3 | ADR-006 | Does `sopuli-dba[all]` exist? | decided | yes, for CI; not the recommended install | #130 |
| E4 | ADR-006 | Configured but uninstalled backend: fail or warn? | decided | warn | #130 |
| E5 | ADR-006 | Exit code and category for a missing backend | decided | `config`, exit 9, with an `error.code` | #130 |
| E6 | ADR-006 | Does `doctor` always list the install shape? | decided | always | #214 |
| E7 | ADR-006 | Where a notify channel's client goes | decided | a fourth extra category, `sopuli-dba[notify]` | #442 |
| C1 | 01 | Name of the binding section | decided | `applications`, with an inline form | |
| C2 | 01 | Selector syntax | decided | `--select k=v` over labels, and `match:` in groups | #615 |
| C3 | 01 | Arbitrary expressions in secret templates? | decided | no; a fixed token list plus labels | #615 |
| C4 | 01 | Per-account overrides in an application entry | decided | none; write a second application entry | #640 |
| C5 | 01 | Config encryption at rest | decided | out of scope; the config holds no secrets | #615 |
| C6 | 01 | Several vaults for one application (mirror writes) | deferred | to a later use case | |
| C7 | 01 | More than two `target_sets` nesting levels? | decided | no; write a second set | |
| C8 | 01 | Labels on explicit `targets:`? | decided | allowed | |
| C9 | 01 | How the file points at vault auth and the admin credential | decided | one grammar, two vocabularies | #27 |
| C10 | 01 | What profiles are for | decided | run context, not target selection | |
| C11 | 01 | Composable `--profile`? | decided | no; one active profile | #615 |
| C12 | 01 | A built-in `interactive` profile? | decided | no | #615 |
| C13 | 01 | `vault:` under `defaults:` and profiles: a name or a block? | decided | a name, everywhere | #31 |
| C14 | 01 | `@version=` and `@stage=` vocabularies | decided | the tool owns both | #40 |
| C15 | 01 | A binding with a secret and no store | decided | caught at plan time | #118 |
| C16 | 01 | What `--vault-token` takes | decided | refused; `--vault-token-file PATH` instead | #145 |
| C17 | 01 | P5's built-in confirmation against `01-configuration.md` §9's ratchet rule | decided | §9 governs; P5 is reworded | #294 |
| C18 | 01 | Should the tool tell Kubernetes about a new password? | decided | it asks ESO to refresh a named ExternalSecret | #1702 |
| C19 | 01 | Should the tool write one key of an existing Kubernetes Secret, where there is no ESO? | decided | yes, after a promotion, with `kubectl replace` on stdin | #1704 |
| P1 | 02 | Default service user: common `C##` or per-PDB local? | decided | common; per-PDB is documented | #615 |
| P2 | 02 | Grant `SELECT ON SYS.USER$` by default? | decided | no; an optional, probed grant | #86 |
| P3 | 02 | Does `--force` exist? | decided | yes; it overrides account checks 2–5 and 7 (7 from #1059) | #89 |
| P4 | 02 | One service account per database or per application? | decided | per database | #615 |
| P5 | 02 | Does `doctor` fail or warn on over-grants? | decided | warn | #213 |
| P6 | 02 | Keep 11.2 support? | decided | keep (D7) | #615 |
| P7 | 02 | Do schema privileges cover `ALTER USER`? | decided | no, `ORA-00990` | |
| P8 | 02 | 11.2 keeps the `ALTER USER` text in `V$SQLSTATS` | decided | document it | #387 |
| J1 | 03 | Does `--output json` print nothing until the end? | decided | yes; `jsonl` streams | #615 |
| J2 | 03 | `plan` in every run? | decided | in every command that plans | #615 |
| J3 | 03 | Machine-readable warning codes | decided | every warning in a run document has one; one flat series | #641 |
| J4 | 03 | Host and pid in the output | decided | `invocation.actor.host`; no pid | #615 |
| J5 | 03 | OpenTelemetry export | deferred | later; `correlation_id` serves until then | |
| J6 | 03 | Resumable event stream after a crash? | decided | no; run again | #615 |
| J7 | 03 | A run document on a usage error? | decided | no; exit 2 never emits one | #8 |
| T1 | 04 | Does an 11g XE image exist? | decided | yes | #1 |
| T2 | 04 | testcontainers or compose? | decided | compose | #174 |
| T3 | 04 | Is LocalStack Secrets Manager in the community tier? | decided | no; LocalStack is out, an AWS store gets moto | #642 |
| T4 | 04 | Does OCI Vault cost matter in a test loop? | decided | no; tier 3 only, for the tenancy, not the cost | #643 |
| T5 | 04 | Public CI provider | decided | GitHub Actions | |
| T6 | 04 | A real Data Guard standby for the read-only test? | deferred | until a driver bug needs it | |
| T7 | 04 | Snapshot and restore for Oracle resets | deferred | drop and recreate until tier 2 is too slow | |
| Q1 | UC-1 | `check`'s default method | decided | `login` | #86 |
| Q2 | UC-1 | Where the advisory lock lives | decided | in the vault, per secret path | #83 |
| Q3 | UC-1 | Generations of `previous` | decided | one | #84 |
| Q4 | UC-1 | Does the tool alter a profile? | decided | never | #88 |
| Q5 | UC-1 | Notification on drift | decided | out of scope; exit 3 and JSON | #615 |
| Q6 | UC-1 | Self-rotation mode | deferred | to UC-1b | |
| Q7 | UC-1 | One secret per account or per application | decided | per application, a field per account | #85 |
| Q8 | UC-1 | Does `apply` create a missing account? | decided | no; account creation is UC-4 | #615 |
| Q9 | UC-1 | Time source for password age | decided | the vault's `rotated_at` | #87 |
| H1 | UC-2 | Where a personal account is declared | decided | `personal_accounts:`, by name or predicate | #449 |
| H2 | UC-2 | What a reset records, and where | decided | the database, a metadata record, nothing for rollback | #450 |
| H3 | UC-2 | The noun and the verbs | decided | `account reset-password`, `account expire-password` | #451 |
| H4 | UC-2 | Verify, unlock, or end a rollover window? | decided | no verify; unlock timed locks; end the window | #455 |
| H5 | UC-2 | Is self-service part of UC-2? | decided | no | #452 |
| H6 | UC-2 | How an estate restricts delivery methods | decided | `allowed_methods`, by intersection | #453 |
| H7 | UC-2 | A reset never converges | decided | outside invariant 9 by scope | #454 |
| H8 | UC-2 | The stored copy on the unseen path | decided | split by method | #459 |
| H9 | UC-2 | What "unseen" guarantees on `vault_wrapped` | decided | attribution, not access | #496 |
| H10 | UC-2 | Does a reset check that the database audits it? | decided | it records `audited` as `true`, `false` or `unknown`; no warning, no refusal | #591 |
| ADR-001 | ADR | Oracle privilege model | decided | direct `ALTER USER`, no definer-rights package | |
| ADR-002 | ADR | CLI framework | decided | click | |
| ADR-003 | ADR | Text tables | decided | click only, formatted by hand | #15 |
| ADR-004 | ADR | YAML parser | decided | PyYAML, hardened | |
| ADR-005 | ADR | HashiCorp Vault client | decided | the HTTP API over `httpx` | #103 |
| ADR-006 | ADR | Optional dependencies | decided | vendor clients are extras; base opens no sockets | #130 |
| ADR-007 | ADR | The vault token flag | decided | `--vault-token-file PATH` | #145 |
| ADR-008 | ADR | Contribution provenance | decided | DCO sign-off, no CLA | #370 |

Closed decision issues with no ID are not listed here. Each has a record in the
[decision log](decisions/log.md), named by its issue number.

## Verify before implementing

This register lists the questions that need a real database, or a real service,
to answer. Each entry has a status and a slug. Other documents point back to an
entry with the slug, as §Conventions describes. `tests/test_verification_register.py`
reads this section, so the two code spans at the start of each entry are
structure, not decoration.

A `verified` entry was answered by a run, and gives the answer. An `unverified`
entry is not fully answered. It gives what is known and what is still open, and
where the answer is unknown, the code refuses rather than guesses.

There is no partial status. A question whose parts are answered separately is
split into entries that each settle whole.

The status is this register's, not GitHub's. The issue an entry names can be
closed while the measurement is still open: #87, #383 and #387 are. Release-by-release results are in
[measurements.md](measurements.md); an entry here does not list releases.

### Verifiers and grants

- `verified` `t-verifier` (#90) — **Can a client regenerate the `T:` (12C)
  verifier in `SYS.USER$.SPARE4`?**
  Yes. The verifier is `SHA-512(PBKDF2-HMAC-SHA512(pw_utf8, salt ‖
  "AUTH_PBKDF2_SPEEDY_KEY", 4096, 64) ‖ salt)`, where `pw_utf8` is the UTF-8 of
  the password as the database holds it, after conversion to its character set.
  A rollover window's two verifiers, `T:` for the old password and `t:` for the
  new one, are told apart the same way. `sql/oracle/05_verifier_layout_probe.sql`
  reads the layout and `06_verifier_reproduce.{sql,py}` reproduces it. The
  comparison uses `T:` only. An account with no `12C` verifier fails at plan
  time (invariant 4, #433); the gate is a per-account capability, never a
  version. `check --method hash|both` depends on this (#437); the default
  method, `login`, does not (#86). Not claimed on 12.1, which is unmeasured.
- `verified` `lcount-grant` (#124) — **Does `SELECT_CATALOG_ROLE`, through
  `SYS.KU$_USER_VIEW`, expose `LCOUNT` without `SPARE4`?**
  Yes, on the one release measured. To a session with the role enabled, the view
  shows every user's `LCOUNT` and `PTIME`, and `SPARE4` as one space.
  `EXP_FULL_DATABASE` does not unmask the verifiers; a direct `SELECT` grant on
  `SYS.USER$` beside the role does. With no role enabled the view shows no
  rows. `SYS.KU$_USER_BASE_VIEW` does not exist there.
  `sql/oracle/16_lcount_grant_probe.sql` measures it, and
  `02-oracle-privileges.md` §2 has the rest of the result. The tool does not
  use the role ([#124](decisions/log.md#124)), so nothing depends on this
  answer, on this release or any other.

### Connections and wallets

- `unverified` `adb-external-auth` (#471) — **Can `auth: external` work against
  an OCI Autonomous Database, after `mkstore -createCredential` adds a
  credential to the downloaded wallet?**
  Known: the wallet zip holds TLS certificates and no credential, so
  `auth: external` with an unchanged wallet has nothing to log in with. Open: the
  repair is untried. The `mkstore` line in `maintainer-environments.md` §6 is
  Oracle's documented syntax, not a command run here. The tool has run against
  an Autonomous Database with a password from the vault (#479), which is
  unaffected. Nothing in the default path depends on this.
- `verified` `nne-oci-default` (#575) — **Does OCI's Base Database Service
  require Native Network Encryption as provisioned?**
  Yes. The shipped `sqlnet.ora` sets
  `SQLNET.ENCRYPTION_SERVER=REQUIRED` and `SQLNET.CRYPTO_CHECKSUM_SERVER=REQUIRED`.
  A thin-mode connection is refused with `DPY-3001`, and a thick-mode one
  negotiates AES256 and SHA256 with no client configuration
  (`maintainer-environments.md` §5). Exadata Cloud is not part of this entry. Its
  requirement is cited from Oracle's documentation, no run of it is planned, and
  a sentence that names it says "documented, not measured" instead of carrying a
  marker. The local `nne` compose profile is an approximation and is
  unrun. This is one of D3's reasons for thick mode (`design/00-principles.md`,
  *Why thick mode*).
- `verified` `adb-thin-mode` (#575) — **Does Autonomous Database use TLS rather
  than Native Network Encryption, and accept a python-oracledb thin-mode
  connection?**
  Yes to both. Thin mode connects through the wallet over `tcps`, and no NNE is
  negotiated in either mode (`maintainer-environments.md` §6). Thin mode needs
  the wallet's download password, because it reads the encrypted `ewallet.pem`
  and not the auto-login `cwallet.sso`. No change to behaviour: the tool has one
  mode, thick.
- `verified` `session-encryption` (#697) — **Can a session tell whether its own
  connection is encrypted, and does that need a grant?**
  Yes, and no grant on any release measured: 23.26.2.0.0, 21.3.0.0.0,
  18.4.0.0.0, 19.3.0.0.0, 12.2.0.1.0 and 11.2.0.2.0. `NETWORK_PROTOCOL` is
  `tcps` on a TLS connection. With NNE, `V$SESSION_CONNECT_INFO` has a row that
  names the algorithm, and `PUBLIC` reads that view. TLS did not run on
  11.2.0.2.0. `sql/oracle/12_connection_encryption_probe.sql` measures it, and
  `design/02-oracle-privileges.md` §2 says how `doctor` reads it.

### Password text kept by Oracle

These entries share a setup. The probe is
`sql/oracle/02_password_leak_probe.sql` and its extensions are
`sql/oracle/04_password_leak_extensions.sql`. The findings are in
`design/02-oracle-privileges.md` §4 and `design/04-testing.md` §6 gate 2.

- `unverified` `ddl-text-versions` (#387) — **Does `ALTER USER` text leak the
  password into the shared pool on the releases not yet run?**
  On every release measured, `V$SQL` holds no cursor for the `ALTER USER`, and
  an anonymous PL/SQL block that carries the password as a literal leaks it.
  That is invariant 13. On 11.2.0.2.0, `V$SQLSTATS` also keeps the plain
  `ALTER USER` text. 12.2.0.1.0 and every later release measured keep nothing,
  so the change is somewhere after 11.2 and no later than 12.2. Open: 12.1 is
  unrun. Read the 11.2 result as "11.2 keeps it", never as "every older release
  keeps it".
- `verified` `report-reads` (#1377) — **What can UC-5's report commands read
  on Oracle, and with which grants?**
  On the one release measured: `00_install.sql`'s grants, local or
  `CONTAINER = ALL`, read `DBA_USERS`, `DBA_PROFILES`, `DBA_ROLE_PRIVS` and
  `DBA_ROLES`, and `DBA_SYS_PRIVS`, `DBA_TAB_PRIVS` and `DBA_COL_PRIVS` need
  `SELECT` on each. A recursive query from the account and from `PUBLIC`
  reaches the effective privileges through nested, non-default and `PUBLIC`
  roles, one row per path. A local profile's `DEFAULT` limit resolves through
  the PDB's `DEFAULT` profile, and a common profile's through the root's,
  which a PDB cannot read. In a PDB a locked common account reads `OPEN`, and
  its `PASSWORD_CHANGE_DATE` is NULL. `02-oracle-privileges.md` §2 has the
  details, and [measurements.md](measurements.md) the release. The reports
  read by capability, so a release without a column or a grant is found when
  it is read, not assumed from this one.
- `unverified` `ddl-text-awr` (#387) — **Does the kept text reach AWR?**
  On 19.32.0.0.0, with the Diagnostics Pack enabled, the wrapped literal (C3)
  reached `DBA_HIST_SQLTEXT` and stayed there. The `ALTER USER` that sopuli
  issues (C2) did not, because it has no cursor to capture. Open: 11.2, where
  `V$SQLSTATS` keeps the plain `ALTER USER`. Answering it needs an 11.2
  database with the Diagnostics Pack. The only 11.2 image in the test stack is
  11g XE, which sets `control_management_pack_access = NONE`, so it cannot
  answer it.
- `verified` `ddl-text-trace` (#407) — **Does a traced session capture the
  password?**
  No. At 10046 level 12 the cursor is written cut short, as
  `ALTER USER sopulitest IDE`, one character into `IDENTIFIED`. The wrapped
  form leaks in full, which is invariant 13 again. The same run answered three
  other surfaces. The OS audit trail masks the statement on 21c, and on 26ai no
  user DDL reaches it. Self-rotation and `IDENTIFIED BY VALUES` are masked.
- `unverified` `expire-ddl-text` (#438, #457) — **Is `ALTER USER … IDENTIFIED BY
  … PASSWORD EXPIRE` kept or masked the same way as the bare `IDENTIFIED BY`?**
  Not run. Gate 2's probe issues only the bare form, so every result in
  `design/02-oracle-privileges.md` §4 is a result for that statement. Oracle
  keys its masking to the statement type, which gives no reason to expect the
  suffix to change it, but that is not a measurement. UC-2's seen (`manual`)
  reset issues the suffixed form. Open: extend the probe to that form and run it
  on 26ai and 21c first. The unseen reset issues the bare form and is covered by
  `ddl-text-versions`.

### Password limits and dates

- `unverified` `password-byte-limit` (#383) — **What is the longest password on
  each release from 12.1 to 23ai?**
  30 bytes on every release measured before 23.26, and 128 bytes on
  23.26.2.0.0. 12.2 raised the identifier limit to 128 bytes, but the password
  limit did not move with it. The tool keys the limit to
  `LONG_PASSWORD_FLOOR = (23, 0)` in `src/sopuli/driver/oracle/limits.py`
  (#595). Below it, `creds generate` refuses at plan time, with exit 9, a policy
  whose password can be longer than 30 bytes. The floor reads `db_version`,
  `V$INSTANCE.VERSION`, which is the base release: every 23ai and 26ai reads
  `23.0.0.0.0`, so `23` is the only floor it can express. The full release is
  read too, as `db_release` (#1386), but the floor does not use it yet. Open:
  a 23ai release before 23.26 is unmeasured, and the floor treats it as 26ai. 12.1 is unmeasured, but the 30-byte limit applied to it is the
  safe direction. Whether the old limit is 30 bytes or 30 characters has only
  been run with ASCII, and every password that `01-configuration.md` §8 draws is
  ASCII.
- `unverified` `pw-changed-source` (#87, #386) — **Is `SYS.USER$.PTIME` the
  password change date on the releases not yet run?**
  `DBA_USERS.PASSWORD_CHANGE_DATE` exists from 19c and is absent on 18c, 12.2
  and 11.2. Where both exist, `PTIME` equals the column and moves with
  `ALTER USER … IDENTIFIED BY`; `CTIME` does not move. Where the column is
  absent, the tool falls back to `PTIME` behind the optional grant, and warns
  with `SOPULI-W021` when neither answers (#386). Open: 12.1 would take the
  fallback and is unmeasured. This is a display question only: Q9 decided that
  `--max-age-days` reads only the vault.

### Rollover windows

- `verified` `expire-rollover` (#438, #461) — **What does `ALTER USER …
  IDENTIFIED BY … PASSWORD EXPIRE` do to an account whose profile sets
  `PASSWORD_ROLLOVER_TIME`?**
  UC-2's seen (`manual`) reset is that statement. The unseen reset issues no
  expiry and is unaffected. The result depends on the account's status before
  the statement (`sql/oracle/07_lock_and_rollover_probe.sql` Q7 and
  `09_reset_from_expired_probe.sql`):

  - from `OPEN` or `EXPIRED(GRACE)`: the statement is accepted, the status
    becomes `EXPIRED & IN ROLLOVER`, and the expiry does not end the window. The
    old password answers `ORA-28001`, so it still authenticates;
  - from `EXPIRED` or `EXPIRED & IN ROLLOVER`: no window opens, and every
    earlier password answers `ORA-01017`;
  - from `EXPIRED & LOCKED(TIMED)`: a reset's `ACCOUNT UNLOCK` leaves
    `EXPIRED`, and the statement then behaves as it does from `EXPIRED`;
  - from `OPEN` or `EXPIRED(GRACE)`, followed by `EXPIRE PASSWORD ROLLOVER
    PERIOD`: the close ends the window, and the old password answers
    `ORA-01017`.

  So the exposure depends on whether the old password still authenticates, not
  on whether the status reads `EXPIRED`. UC-2 §4.3's seen reset closes the
  window after the set, so it leaves one live password from every start state
  measured (#541). Not measured on a 19c release that has rollover.
- `unverified` `stale-rollover` (#441) — **What does an open rollover window do
  when its profile's `PASSWORD_ROLLOVER_TIME` is set back to zero?**
  On 23.26.2.0.0, `ACCOUNT_STATUS` still reads `OPEN & IN ROLLOVER`, but the old
  password already answers `ORA-01017`. `EXPIRE PASSWORD ROLLOVER PERIOD` is
  accepted in that state and returns the account to `OPEN`. The driver closes
  the window on either signal, the profile's setting or an open window. That is
  correct whatever the answer on other releases, so nothing waits on this entry.
  Open: 19c and 21c.

### PostgreSQL

These entries are for the PostgreSQL driver. The probes are in
`sql/postgres/`, and the matrix of releases 13 to 18 is the `postgres-matrix`
profile of `test/compose.yaml`. A major release named here,
such as "from 16", means the one release of it that was measured.
[measurements.md](measurements.md) names each in full.

- `verified` `pg-password-text` (#1032) — **What does PostgreSQL keep of the
  text of `ALTER ROLE … PASSWORD`?**
  The whole text, in every place measured, with a SCRAM verifier or a plaintext
  password. With `log_statement = all` the server log keeps it, and
  `pg_stat_statements` keeps it whatever `log_statement` says. Under the default
  `log_statement = none`, the log still keeps the text of a statement that
  fails, because `log_min_error_statement` is `error`. `pg_stat_activity` shows
  an idle session's last statement, password included. So a password that
  reaches the server in the statement is kept in clear. A verifier computed on
  the client is kept too, and it still allows an offline guessing attack.
  `sql/postgres/01_password_text_probe.sql` measures it.
- `verified` `pg-system-identifier` (#1032) — **Can a role that is not a
  superuser read `system_identifier` from `pg_control_system()`?**
  Yes, with no grant and no `pg_monitor` membership. The function has the
  default ACL, `EXECUTE` for `PUBLIC`. A site that revoked it is not measured.
  `sql/postgres/02_system_identifier_probe.sql` measures it.
- `verified` `pg-createrole-password` (#1032) — **What does a `CREATEROLE` role
  need before it can change another role's password?**
  On 13 to 15, `CREATEROLE`, and the role must not be a superuser. From 16 it
  also needs `ADMIN OPTION` on the role. `GRANT … WITH ADMIN OPTION, INHERIT
  FALSE, SET FALSE` is enough. The catalog shows the answer without trying the
  change: `pg_roles.rolcreaterole`, the role's `rolsuper`, and
  `pg_auth_members.admin_option`, which `pg_has_role(…, 'USAGE WITH ADMIN
  OPTION')` agrees with. `CREATEROLE` with `ADMIN OPTION` is accepted on every
  release measured. From 16, a role that creates another gets `ADMIN OPTION` on
  it. A refusal is SQLSTATE `42501`. `ALTER ROLE … NOLOGIN` needs the same
  grants on every release measured (#1201).
  `sql/postgres/03_createrole_password_probe.sql` measures it.
- `verified` `pg-md5-line-scram` (#1032) — **Does a SCRAM verifier stored on a
  server with `password_encryption = md5` log in through a `pg_hba.conf` line
  that says `md5`?**
  Yes, and the login uses SCRAM. A client that speaks only md5 cannot log in as
  that role. `password_encryption` chooses only how the server hashes a
  plaintext password, and a verifier is stored as sent. 18 warns that md5
  passwords are deprecated. The `postgres:13` image ships with
  `password_encryption = md5` and an `md5` line.
  `sql/postgres/04_md5_line_scram_verifier_probe.py` measures it.
- `verified` `psycopg-libpq` (#1032) — **Which libpq do psycopg's binary wheels
  bundle on Windows and Linux, and does it accept
  `require_auth=scram-sha-256`?**
  It follows when the wheel was built. psycopg 3.3.6 bundles libpq 18 on
  Windows AMD64 and on Linux x86_64, glibc and musl. Earlier wheels bundle
  earlier libpq: 3.2.13 has 17, 3.1.20 and 3.1.12 have 16, 3.1.4 has 15 and
  3.0.18 has 14. From 3.1.12 every wheel measured accepts
  `require_auth=scram-sha-256`. 3.1.4 and 3.0.18 refuse it in the client, as
  an invalid connection option. Every wheel computes a SCRAM verifier with
  `PGconn.encrypt_password`. So `require_auth` depends on the libpq a wheel
  bundles, and `psycopg.pq.version()` reports the libpq a process loaded.
  `sql/postgres/05_psycopg_libpq_probe.py` measures it.
- `verified` `pg-connect-sqlstate` (#1040) — **Does a failed PostgreSQL login
  reach the client with its SQLSTATE?**
  No. With psycopg 3.3.6 and libpq 18.4 on Windows, against 13.23, 14.24,
  15.19, 16.15, 17.11 and 18.6, `sqlstate` is `None` for every failed login.
  The server's `FATAL:` text is the same on all six: `password authentication
  failed for user`, `role "…" is not permitted to log in` and
  `database "…" does not exist`. A role that does not exist reads as a wrong
  password, because the server does not say which. So
  `src/sopuli/driver/postgres/errors.py` reads that text for `28P01`, `28000`
  and `3D000`, and reports any other failed connection as `08001`. The text is
  English, the server's default `lc_messages`. Measured by hand, with no probe
  script. A missing `pg_hba.conf` line was not measured.
- `verified` `pg-saslprep` (#1057) — **Does a SCRAM verifier computed on the
  client log in with a non-ASCII password?**
  Yes, where every client runs SASLprep. A verifier from libpq 18.4 and the
  server's own hash of the plaintext give the same result on 13 to 18. Each
  password logs in with psycopg and with psql of the server's release, whose
  libpq is that release's too (the `-alpine` images), and so
  does the other spelling SASLprep makes the same: e with acute composed and
  decomposed, the fi ligature and f i, a no-break space and a space, a soft
  hyphen and nothing. A password with a character SASLprep prohibits, such as
  a private-use character or one newer than Unicode 3.2, is used as given and
  logs in. A client that skips SASLprep disagrees: a verifier computed over the
  bytes as given refuses both spellings of a password SASLprep changes, unless
  it was computed from the spelling SASLprep gives. So whether a non-ASCII
  password logs in depends on the application's client, which the tool cannot
  see. Only libpq clients were measured. The policy's named charsets are ASCII;
  `charset: custom` and `--from-stdin` can give a non-ASCII password.
  `sql/postgres/06_saslprep_probe.py` measures it.
- `verified` `pg-password-length` (#1057) — **What is the longest password
  that PostgreSQL accepts, set as a verifier?**
  The server sets none up to 1 MiB, and the client may. libpq 18.4 computes a
  133-byte verifier at every length from 12 bytes, and the password logs in
  with psycopg on 13 to 18. psql with libpq 14 to 18 logs in at every length
  it was run with, up to 8192 bytes. **libpq 13 cannot log in with a password
  longer than 1024 bytes**: it fails before it sends anything, with "out of
  memory", ASCII or not. So an application whose client has libpq 13 cannot
  use a longer password that the driver sets. No password one character short
  logged in, so no client cut one short. Only a plaintext password in
  `ALTER ROLE` has a server limit: 13 refuses one over 1024 bytes with
  SQLSTATE `54000`, and 14 to 18 accept 1 MiB. The login time grows with the
  length on every client, because libpq's PBKDF2 hashes the whole password in
  each of its 4096 iterations: 0.1 s or less up to 8192 bytes, under 1 s at
  65536 and about 10 s at 1 MiB, at each login. Clients other than libpq were
  not measured. `sql/postgres/07_password_length_probe.py` measures it.
- `verified` `pg-report-reads` (#1443) — **What can UC-5's report commands
  read on PostgreSQL, with the tool account's grants?**
  Every role in `pg_roles`, with `rolcanlogin` and `rolvaliduntil`, and every
  membership in `pg_auth_members` with its path; a recursive query agrees
  with `pg_has_role()` per role pair. `rolpassword` is the mask for every
  role, so whether a role has a password cannot be read, and `pg_authid` is
  refused. No catalog keeps a last password change, a last login or failed
  logins. The ACLs of thirteen catalogs read through `aclexplode()`, only in
  the database the session is connected to; another database's objects are
  not visible. A default ACL is NULL until `acldefault()` expands it, and
  `PUBLIC` is grantee 0, with no `pg_roles` row. Before 16 inheritance is the
  member's `INHERIT`, and from 16 the grant's `inherit_option`.
  `02-postgres-privileges.md` §2.5 has the details.
  `sql/postgres/10_report_read_probe.py` measures it.
- `verified` `pg-read-only-transaction` (#1691) — **Which statements does
  `BEGIN READ ONLY` refuse, for UC-3's reads?**
  Every write a statement makes in its own database, with SQLSTATE `25006`:
  DDL, `SELECT … INTO`, `INSERT`, `UPDATE`, `DELETE`, `MERGE` from 15,
  `nextval()`, `SELECT … FOR UPDATE` and `FOR SHARE`, a data-modifying CTE,
  and a function that writes. A `STABLE` function that writes is refused
  with `0A000` before that. A temporary table or sequence can still be
  written. `dblink_exec()` is not refused: it writes through its own
  connection, which commits, and the rollback does not undo it. It is the
  counterpart of Oracle's autonomous transaction (UC-3 §3). Once dblink is
  installed in the database, any role can call `dblink_exec()`, because
  `PUBLIC` has `EXECUTE` on it. A role that is not a superuser must give a
  password in the connection string.
  `sql/postgres/12_statement_run_probe.py` measures it.
- `verified` `psycopg-multiple-statements` (#1691) — **Does psycopg refuse a
  text that holds two statements?**
  Not by default. With psycopg 3.3.6, `execute(text)` and `execute(text, ())`
  run both statements of a text that holds two. `execute(text, prepare=True)`
  is refused by the server with `42601`, "cannot insert multiple commands into
  a prepared statement". The reason is the protocol, which the probe does not
  observe: psycopg's documentation, [*Multiple statements in the same
  query*](https://www.psycopg.org/psycopg3/docs/basic/from_pg2.html#multiple-statements-in-the-same-query),
  says a query with parameters is bound on the server and so holds one
  statement, and that a query with none has no such limit. A prepared
  statement is bound on the server too. `prepare=True` reads no `%` as a
  placeholder; an empty tuple does, and refuses `LIKE 'a%'` in the client.
  `sql/postgres/12_statement_run_probe.py` measures it.
- `verified` `pg-statement-timeout` (#1691) — **What does a timeout leave
  behind, and does it bound a `COMMIT`?**
  `statement_timeout` cancels a statement with `57014`, and `lock_timeout`
  cancels a wait on a row lock with `55P03`. The transaction is then failed,
  and after a `ROLLBACK` the session runs the next statement: the connection
  is not lost. No `statement_timeout`, local or the session's, bounds a
  `COMMIT`, even one that runs a deferred trigger that sleeps.
  `sql/postgres/12_statement_run_probe.py` measures it.
- `verified` `pg-write-rowcount` (#1691) — **What does psycopg's `rowcount`
  count after a write?**
  The rows a statement matched, not the rows it changed: an `UPDATE` that
  sets the values the rows hold counts each of them. `INSERT … ON CONFLICT DO
  NOTHING` counts only the rows it inserted, and `MERGE` each row it updated
  or inserted. `UPDATE … RETURNING` counts its rows and also returns them.
  `sql/postgres/12_statement_run_probe.py` measures it.
- `unverified` `psycopg-libpq-macos` (#1032) — **Which libpq does psycopg's
  binary wheel bundle on macOS?**
  Not run: there is no macOS host. Linux arm64 is not run either. The libpq 16
  floor ([#1076](decisions/log.md#1076)) depends on the answer: a wheel that
  bundles an older libpq would reach the refusal that #1076 accepts only
  because the measured installs cannot.

### MySQL

These entries are what the MySQL driver is built on (#1202). The probes are
in `sql/mysql/`, and the matrix of 8.0, 8.4 and 9 is the `mysql-matrix`
profile of `test/compose.yaml`.
[measurements.md](measurements.md) names each release in full.

- `verified` `mysql-password-text` (#1202) — **What does MySQL keep of the text
  of `ALTER USER … IDENTIFIED BY`?**
  Once the statement parses, the server replaces the password with `<secret>`
  in the general log, the slow log, and `performance_schema`'s statement
  history and digest sample, also for a statement that fails when it runs. The
  binary log keeps a statement that succeeded, rewritten with the stored
  `caching_sha2_password` hash. A statement that fails to parse stays in
  `performance_schema.events_statements_history` as sent, password included.
  A server started with `--log-raw` was not measured.
  `sql/mysql/01_password_text_probe.sql` measures it.
- `verified` `mysql-client-hash` (#1202) — **Can the tool compute a
  `caching_sha2_password` hash, and set it so that the password logs in?**
  Yes. The hash is SHA-crypt with SHA-256 and a 20-byte salt, stored as `$A$`,
  the rounds, the salt and the digest. A hash computed in Python agrees with the
  server's own. One with a salt the tool draws is set with `IDENTIFIED WITH
  caching_sha2_password AS 0x…` by an account that holds only `CREATE USER`, and
  the password logs in, at 5,000 or 10,000 rounds. The server refuses a value
  of the wrong form, `1827`, but cannot tell whether it matches a password.
  `mysql_native_password` works on 8.0.46 only: 8.4.13 ships it disabled and
  9.7.4 has none. `sql/mysql/02_client_hash_probe.py` measures it.
- `verified` `mysql-dual-password` (#1202) — **Does `RETAIN CURRENT PASSWORD`
  give UC-1 a rollover window, and can its state be read?**
  Yes, as long as the account's plugin stays the same: a `RETAIN` that changes
  it is refused, `3894`. The old and new passwords both log in, with
  `IDENTIFIED BY` or with a hash the client computed. A second `RETAIN`
  replaces the retained password, a change without `RETAIN` keeps it, and
  `DISCARD OLD PASSWORD` ends it, also when nothing is retained. The state is
  the key `additional_password` in `mysql.user`'s `User_attributes`, which an
  account with only `CREATE USER` cannot read, and `SHOW CREATE USER` does not
  show. `sql/mysql/03_dual_password_probe.py` measures it.
- `verified` `mysql-lock-expiry` (#1202) — **How do a lock, an expiry and a
  timed block read back, and what does each answer at login?**
  `ACCOUNT LOCK` reads back as `mysql.user.account_locked = 'Y'`, and the
  password then answers `3118`. `PASSWORD EXPIRE` reads back as
  `password_expired = 'Y'`; the account logs in, `SELECT 1` answers `1820`,
  and `ALTER USER USER()` sets its own password. Other statements were not
  tried. A block from `FAILED_LOGIN_ATTEMPTS`
  answers `3955`, also to the right password, and nothing in `mysql.user`
  shows it. Other places, such as `performance_schema`, were not measured.
  `ACCOUNT UNLOCK` ends a lock and a block. A new password does not end a
  block, and does end an expiry. A password kept with `RETAIN CURRENT
  PASSWORD` survives `PASSWORD EXPIRE`, with a change or alone, expired too,
  until `DISCARD OLD PASSWORD` (#1225). An account with only `CREATE USER` does all of these.
  `sql/mysql/04_lock_expiry_probe.py` measures it.
- `verified` `mysql-identity` (#1202) — **What is one MySQL account?**
  A user name and a host pattern. One name at several hosts is several
  accounts, each with its own password, and which one a login uses depends on
  how the client connects. A name with no host means `'%'`. User names are
  case-sensitive and host names are not, so `Acme_App` and `acme_app` are two
  accounts, which invariant 5's `upper()` comparison would take as one.
  `sql/mysql/05_identity_grants_probe.py` measures it.
- `verified` `mysql-tool-grants` (#1202) — **What is the least privilege that
  changes other accounts' passwords, and what keeps it off the administrative
  ones?**
  `CREATE USER` alone changes, locks, expires and drops other accounts.
  `SYSTEM_USER` keeps it off root and `mysql.sys`, which hold it, as long as
  the tool account does not: root's password, and a lock on either, are
  refused, `1227`. With `SYSTEM_USER` it changes root's password. The other
  `mysql.*` system accounts hold `SYSTEM_USER` too, and were not tried. An
  administrative account without `SYSTEM_USER` is not protected. With
  `CREATE USER` alone, reading `mysql.user` is refused, `1142`, and so is
  `SHOW CREATE USER`, `1044`. A column grant on `mysql.user` reads lock and
  expiry, away from the hashes; a retained password's state is only in
  `User_attributes`, beside its hash.
  `sql/mysql/05_identity_grants_probe.py` measures it.
- `verified` `mysql-rollover-state` (#1220) — **Is there a source for whether
  an account has a retained password, other than `User_attributes`?**
  None the server provides. `INFORMATION_SCHEMA.USER_ATTRIBUTES` holds only the
  `ATTRIBUTE` metadata, `SHOW CREATE USER` shows only the current hash, and
  `DISCARD OLD PASSWORD` answers the same with a retained password and without
  one. A view that root creates with `SQL SECURITY DEFINER`, exposing only
  `JSON_CONTAINS_PATH(User_attributes, 'one', '$.additional_password')`, gives
  the tool account the state without the hash. Such a view is an object owned
  by an administrator that the tool would install, the shape ADR-001 rejected,
  and decision 6 of #1202 rules it out. So `finish-rollover` always sends
  `DISCARD OLD PASSWORD`. `sql/mysql/06_rollover_privileges_probe.py`
  measures it.
- `verified` `mysql-admin-privileges` (#1220) — **Which grants let the tool
  account read another account's global privileges without reading anything
  sensitive?**
  `SELECT` on the `*_priv` columns of `mysql.user` for the static privileges,
  and `SELECT` on `mysql.global_grants`, whose columns are `USER`, `HOST`,
  `PRIV` and `WITH_GRANT_OPTION`, for the dynamic ones. The hash and
  `User_attributes` stay refused, `1143`. `SHOW GRANTS FOR` another account is
  refused, `1142`, with those grants. Administrative power has more sources,
  each readable with `SELECT` on its table and none holding a hash:
  - a role, whose privileges show on the role's own rows. Which roles an
    account has and uses by default is in `mysql.role_edges` and
    `mysql.default_roles`. A role in the setting `mandatory_roles` goes to
    every account and has no row in `role_edges`; the tool account can read
    the setting;
  - a proxy grant, such as `PROXY ON root`, in `mysql.proxies_priv`;
  - privileges on the `mysql` schema, such as `UPDATE` on `mysql.user`, in
    `mysql.db` and `mysql.tables_priv`.

  Nested roles and `activate_all_roles_on_login = ON` were not measured.
  `sql/mysql/06_rollover_privileges_probe.py` measures it.
- `verified` `mysql-report-reads` (#1448) — **What can UC-5's report commands
  read on MySQL, with the tool account's grants?**
  Each account, a user name at a host, with its `account_locked`,
  `password_expired`, `password_lifetime` and `password_last_changed`. A role
  reads as a locked account with an expired password. Every privilege level,
  and each account's roles with the path through nested ones; the fixture's
  six grants reached through roles are each in `SHOW GRANTS … USING`. Not `FAILED_LOGIN_ATTEMPTS` or `PASSWORD_LOCK_TIME`,
  which are only in `User_attributes` and `SHOW CREATE USER`, beside a hash;
  not a partial revoke, which reads as the global grant alone; not the default
  role without `SELECT` on `mysql.default_roles`. The count of failed logins
  is in no table on 8.0.46 and 8.4.13; 9.7.4 has
  `performance_schema.temporary_account_locks`, read with `SELECT` on it.
  `02-mysql-privileges.md` §2.4 has the details.
  `sql/mysql/10_report_read_probe.py` measures it.
- `verified` `mysql-read-only-transaction` (#1714) — **Which statements does
  `START TRANSACTION READ ONLY` refuse, for UC-3's reads?**
  Every write to a table, with `1792`: `INSERT`, `UPDATE` and `DELETE` on
  InnoDB and on MyISAM, `WITH … UPDATE` and `WITH … DELETE`, `SELECT … FOR
  UPDATE`, `CREATE TEMPORARY TABLE`, and a stored function that writes,
  `DEFINER` or `INVOKER`. Not DDL: `CREATE TABLE` and `TRUNCATE` commit the
  transaction and run, so the keyword check is the only guard against them.
  Not `FOR SHARE` or `LOCK IN SHARE MODE`, which hold the row until the
  rollback. Not `SELECT … INTO OUTFILE` or `INTO DUMPFILE`: the file is
  written and outlives the rollback. `SELECT … INTO @v` and `GET_LOCK()`
  outlive it too. A temporary table made before the transaction can be
  written. `sql/mysql/13_statement_run_probe.py` measures it.
- `verified` `pymysql-multiple-statements` (#1714) — **Does PyMySQL refuse a
  text that holds two statements?**
  Yes, while `CLIENT.MULTI_STATEMENTS` is not set, which PyMySQL 2.2.8 does
  not set by default: the server refuses the text with `1064`, on MySQL and
  MariaDB, and nothing runs. `execute(text)` with no parameters sends a `%`
  as written; `execute(text, ())` formats the text in the client and fails
  on it. `sql/mysql/13_statement_run_probe.py` measures it.
- `verified` `mysql-executable-comments` (#1714) — **Does MySQL run the text
  inside an executable comment?**
  Yes. `/*! … */` runs its content, and `/*!NNNNN … */` does when the server's
  version is at least `NNNNN`: `/*!80000 DELETE …` deletes on every
  release measured, and `/*!99999` does not. A comment can add to a
  statement: `SELECT 1 /*!, 2 */` returns two columns. `/*M! … */` is a plain
  comment on MySQL. `sql/mysql/13_statement_run_probe.py` measures it.
- `verified` `mysql-write-rowcount` (#1714) — **What does PyMySQL's
  `rowcount` count after a write, with and without `CLIENT.FOUND_ROWS`?**
  Without it, the rows a statement changed: an `UPDATE` to the values the
  rows hold counts 0. With it, the rows it matched. `ON DUPLICATE KEY
  UPDATE` counts 1 for a new row and 2 for a changed one, and an unchanged
  one 0, or 1 with `FOUND_ROWS`. `INSERT IGNORE` counts the rows inserted. A
  multi-table `UPDATE` counts the rows of every table it touches. MariaDB is
  the same, and its `RETURNING` counts the rows returned.
  `sql/mysql/13_statement_run_probe.py` measures it.
- `verified` `mysql-statement-timeout` (#1714) — **What does a timeout leave
  behind on MySQL, and does any bound a `COMMIT`?**
  `max_execution_time` interrupts a `SELECT` with `3024`, a locking `SELECT`
  that waits on a row lock included, and cuts `SLEEP()` short with no error.
  It does not bound an `UPDATE`, its wait on a row lock, or a `COMMIT`. `innodb_lock_wait_timeout` ends a wait on a row lock and
  `lock_wait_timeout` one on a table lock, both `1205`, and the transaction
  stays open with its earlier writes, so the runner must roll back. Only
  `lock_wait_timeout` bounds a `COMMIT`, waiting on a global read lock.
  PyMySQL's `read_timeout` raises `2013` and closes the connection, but the
  server finishes the statement first, holding its locks, and **a `COMMIT`
  the client lost to `read_timeout` still commits**.
  `sql/mysql/13_statement_run_probe.py` measures it.
- `verified` `mysql-nontransactional-explain` (#1714) — **Does `EXPLAIN` name
  every table a write touches, and can PyMySQL read the `1196` a rollback
  gives?**
  `EXPLAIN FORMAT=TRADITIONAL` names every table of a multi-table `UPDATE`,
  a `DELETE` with a join, an `INSERT … SELECT` and a subquery, and a view's
  base table. It does not name a table that a trigger or a stored function
  writes. A plain `EXPLAIN` names the same tables on 8.0.46 and 8.4.13; on
  9.7.4, where `explain_format` is `TREE`, it gives no `table` column. `information_schema.TABLES` gives the run-as
  account each table's engine. A `ROLLBACK` after a MyISAM write gives warning
  `1196`, which PyMySQL reads with `SHOW WARNINGS`, after a `ROLLBACK`
  statement or `connection.rollback()`. Where `enforce_gtid_consistency` is
  `ON`, as on 9.7.4 by default, a MyISAM write after an InnoDB one in a
  transaction is refused, `1785`. `sql/mysql/13_statement_run_probe.py`
  measures it.
- `verified` `mysql-account-as-role` (#1714) — **What does an account read
  about another account granted to it as a role?**
  With no other grant, it reads the grant in
  `information_schema.APPLICABLE_ROLES` and `SHOW GRANTS`, active or not,
  and through a role that holds it: `APPLICABLE_ROLES` gives each edge of
  the path. `CURRENT_ROLE()` gives only the active roles, `NONE` until `SET
  ROLE` or a default role, and `SHOW GRANTS` gives the role's privileges only
  while it is active. `mysql.role_edges` is refused, `1142`. A proxy grant is
  a `GRANT PROXY ON … TO …` line of `SHOW GRANTS`, and is not in
  `APPLICABLE_ROLES`. `sql/mysql/13_statement_run_probe.py` measures it.
- `verified` `pymysql-value-types` (#1714) — **What does PyMySQL return for
  each MySQL type?**
  `Decimal` for `DECIMAL`; `int` for the integers, `YEAR` and `BIGINT
  UNSIGNED`; `float`; `str` for `JSON`, `ENUM`, `SET`, the text types, and a
  zero date or datetime; `bytes` for `BIT`, the binary types and a geometry,
  which is the server's own form; `date`, `datetime` and `timedelta`, which
  holds a negative `TIME` and one over 24 hours. A `TEXT` of 5000 characters
  comes back whole. MariaDB's `UUID` and `INET6` are `str`.
  `sql/mysql/13_statement_run_probe.py` measures it.
- `verified` `mysql-run-as-identity` (#1714) — **What does an account with no
  grant read about itself, and what does a wrong password give?**
  `CURRENT_USER()`, `USER()`, `DATABASE()`, NULL with no database, and
  `@@global.server_uuid`, or `@@server_uid` on MariaDB. Its connection with a
  database it holds no grant on is refused, `1044`. A wrong password and an
  account that does not exist both give `1045`, which the driver makes
  `AuthenticationError`, on MySQL and MariaDB.
  `sql/mysql/13_statement_run_probe.py` measures it.

### MariaDB

These entries are what the MariaDB driver, and the code it shares with MySQL's
in `sopuli/driver/mysql_family/`, are built on (#1220). MariaDB has a driver of
its own (decision 2 of #1202; [#1267](decisions/log.md#1267)). The probes are
in `sql/mariadb/`, and the matrix of 10.11, 11.4, 11.8 and 12.3 is the
`mariadb-matrix` profile of `test/compose.yaml`.
[measurements.md](measurements.md) names each release in full.

- `verified` `mariadb-password-text` (#1220) — **What does MariaDB keep of the
  text of a password change?**
  The password, in clear. The general log, the slow log and
  `performance_schema`'s statement history keep `CREATE USER` and `ALTER USER
  … IDENTIFIED BY '…'`, `SET PASSWORD … = PASSWORD('…')` and `USING
  PASSWORD('…')` as sent, also when the statement fails. The binary log keeps
  only the statements that succeed: `SET PASSWORD` rewritten to the hash, and
  the others as sent, password included. Only a value the client computed,
  `IDENTIFIED VIA <plugin> USING '<value>'`, keeps the password out of every
  place. `sql/mariadb/01_password_text_probe.py` measures it.
- `verified` `mariadb-client-hash` (#1220) — **Can the tool compute the
  stored value, and set it so that the password logs in?**
  Yes, for `mysql_native_password`, `ed25519` and `parsec`. `ed25519` stores
  the Ed25519 public key whose seed is the password; `parsec` stores a salt
  and the public key whose seed is PBKDF2-HMAC-SHA512 of the password. Values
  computed in Python agree with the server's, an account with only `CREATE
  USER` sets them with `IDENTIFIED VIA … USING`, and the password logs in. A
  malformed value is refused with the plain `1396`. Only
  `mysql_native_password` is loaded by default: `ed25519` must be installed,
  and `parsec` too, on 11.8 and 12.3 only. `caching_sha2_password` does not
  exist. Whether PyMySQL logs in on each plugin is `mariadb-pymysql-login`.
  `sql/mariadb/02_client_hash_probe.py` measures it.
- `verified` `mariadb-dual-password` (#1220) — **Does MariaDB have a rollover
  window?**
  Not `RETAIN CURRENT PASSWORD`, which is a syntax error. `IDENTIFIED VIA
  <plugin> USING '<old>' OR <plugin> USING '<new>'` lets both passwords log
  in, also across two plugins, and the new value alone ends it. The tool can
  send it, because it can compute both values from the two passwords it
  holds. Whether a rollover is open is only in `mysql.global_priv`, beside the
  hashes, and in `SHOW CREATE USER`, which prints them. In `global_priv`,
  `auth_or` holds 2 values while it is open, and 1 after the new value alone
  ends it; an account that never had `OR` has no `auth_or`.
  `sql/mariadb/03_dual_password_probe.py` measures it.
- `verified` `mariadb-lock-expiry` (#1220) — **How do a lock, an expiry and a
  block read back?**
  A lock answers `4151` and is readable only in `mysql.global_priv` and `SHOW
  CREATE USER`: the `mysql.user` view has no `account_locked`. An expiry reads
  back as the view's `password_expired = 'Y'`, and `SELECT 1` then answers
  `1820`. A `max_password_errors` block answers `4150`, neither
  `mysql.global_priv` nor `SHOW CREATE USER` shows it, and `ACCOUNT UNLOCK`
  ends it. On 11.8 and 12.3, `information_schema.USERS` shows it
  (`mariadb-readable-state`). An account with only `CREATE USER` does all of
  these. `sql/mariadb/04_lock_expiry_probe.py` measures it.
- `verified` `mariadb-tool-grants` (#1220) — **What is one account, and what
  keeps `CREATE USER` off root?**
  An account is a user name and a host, as on MySQL: user names are
  case-sensitive, a host is stored in lower case, and a name with no host
  means `'%'`. **Nothing keeps `CREATE USER` off root**: MariaDB has no
  `SYSTEM_USER`, and an account with `CREATE USER` alone changes root's
  password and any administrative account's. Column grants on the `mysql.user`
  view read the `*_priv` columns and `password_expired` without the hash, but
  the privileges split from `SUPER` since 10.5, such as `BINLOG ADMIN`, have
  no column: they are in `mysql.global_priv`'s access bits, beside the hash,
  and `SHOW GRANTS` prints them with the hash. Roles are in
  `mysql.roles_mapping`. `sql/mariadb/05_identity_grants_probe.py` measures it.
- `verified` `mariadb-driver-shape` (#1220) — **Is MariaDB a variant of the
  MySQL driver, or a driver of its own, and what can the two share?**
  A driver of its own, as decided. The two differ where a driver's work is:
  the password plugins and their stored values, the rollover (`OR` against
  `RETAIN`), where lock and rollover state are kept (JSON in
  `mysql.global_priv` against columns of `mysql.user`), the error for a
  locked account (`4151` against `3118`), and what protects root (nothing
  against `SYSTEM_USER`). They can share a connection layer, PyMySQL over the
  same protocol; the account model, a user name and a host compared the same
  way; the tool account's `CREATE USER`; the statements `ACCOUNT LOCK`,
  `ACCOUNT UNLOCK` and `PASSWORD EXPIRE`; the error numbers both send, such as
  `1045`, `1396`, `1044`, `1142` and `1143`; and the `mysql_native_password`
  hash. Every result above is in `sql/mariadb/` and `sql/mysql/`.
- `verified` `mariadb-pymysql-login` (#1267) — **Does PyMySQL log in on each
  plugin?**
  On `mysql_native_password`, yes. On `ed25519`, only with PyNaCl installed;
  without it PyMySQL raises `RuntimeError`. The `mysql` extra installs
  `PyMySQL[rsa]`, which does not bring PyNaCl; PyMySQL's own `ed25519` extra
  does. On `parsec`, no: PyMySQL 1.2.3 has no client for it and refuses the
  login itself, `2059`, with TLS or without. The two plugins that log in do so
  over TLS too on 11.4, 11.8 and 12.3, which the image starts with TLS on.
  10.11 starts with it off, and PyMySQL, given a context, refuses with `2026`.
  `sql/mariadb/06_pymysql_login_probe.py` measures it.
- `verified` `mariadb-readable-state` (#1267) — **What does the tool account
  read of another account without the hash?**
  The plugin and `password_expired`, from a column grant on the `mysql.user`
  view, and nothing else. The view has no column for when a password changed,
  for a lifetime or for a lock. A password change, a rollover and a lock leave
  everything it reads as it was. 11.8 and 12.3 add `information_schema.USERS`,
  whose `PASSWORD_ERRORS` shows a `max_password_errors` block and whose
  `PASSWORD_EXPIRATION_TIME` moves with each change and each rollover when the
  account has a lifetime. It shows the tool account only its own row, unless
  it holds `SELECT` on `mysql.*`, which also reads the hashes in
  `mysql.global_priv`.
  `sql/mariadb/07_readable_state_probe.py` measures it.
- `verified` `mariadb-split-privileges` (#1267) — **Can the tool account read
  the privileges split from `SUPER` without the hash?**
  No. `SHOW PRIVILEGES` gives ten privileges the context `Server`. Only
  `BINLOG MONITOR`, which is `REPLICATION CLIENT` renamed, sets a column of
  the `mysql.user` view, `Repl_client_priv`, and the tool account reads it
  with a column grant. The other nine include every privilege split from
  `SUPER`, such as `SET USER`, `BINLOG ADMIN` and `CONNECTION ADMIN`. They show
  in `information_schema.USER_PRIVILEGES` and `SHOW GRANTS` only to an account
  with `SELECT` on `mysql.*`. That grant also reads the hashes in
  `mysql.global_priv`, and `SHOW GRANTS` prints the hash. A role has no row in
  `USER_PRIVILEGES` at all, also for root, whether or not its privilege has a
  column. An account that holds privileges through a role shows only its own
  there, `USAGE`. A view that a DBA creates reads them for accounts: a
  `SQL SECURITY DEFINER` view over `USER_PRIVILEGES`, whose locked definer
  holds `SELECT` on `mysql.*`, gives the tool account each account's
  privileges as `SHOW GRANTS` does, with no hash. `global_priv`'s access bits
  are not a reading: an upgrade keeps them, and each release reads them
  differently.
  `sql/mariadb/08_split_privileges_probe.py` and
  `17_global_privileges_view_probe.py` (#1483) measure it.
- `verified` `mariadb-report-reads` (#1448) — **What can UC-5's report
  commands read on MariaDB, with the tool account's grants?**
  Each account, a user name at a host, with its `password_expired`; a role is
  a row with an empty host and `is_role = 'Y'`. Every privilege level the
  view's columns and the five grant tables hold, `PUBLIC`'s included, and
  each account's roles with the path. Not the lock, the lifetime or the date
  of the last change, on any release: they are only in
  `mysql.global_priv` and `SHOW CREATE USER`, beside the value. A view a DBA
  creates with `SQL SECURITY DEFINER` over those keys reads them; `PASSWORD
  EXPIRE` sets the date to `0`. Not the default role without a column grant
  on `default_role`. There is no failed-login limit per account:
  `FAILED_LOGIN_ATTEMPTS` is a syntax error, and the server's
  `max_password_errors` blocked an account with `CONNECTION ADMIN` or `SUPER`
  as it blocked one with no global privilege. `02-mariadb-privileges.md` §2.4 has the details.
  `sql/mariadb/15_report_read_probe.py` measures it.
- `verified` `mariadb-read-only-transaction` (#1714) — **Which statements does
  `START TRANSACTION READ ONLY` refuse on MariaDB?**
  The same as on MySQL (`mysql-read-only-transaction`), and also a write to
  an Aria table, `NEXTVAL` of a sequence and `DELETE … RETURNING`, `1792`.
  `WITH … UPDATE` and `WITH … DELETE` are a syntax error, `1064`, on
  10.11.19, 11.4.13 and 11.8.9; 12.3.3 parses them and refuses them. `FOR SHARE` is a syntax error; `LOCK IN SHARE
  MODE` holds the row. `CREATE TABLE` and `TRUNCATE` commit and run, and a
  file, `@v` and `GET_LOCK()` outlive the rollback, as on MySQL.
  `sql/mariadb/18_statement_run_probe.py` measures it.
- `verified` `mariadb-executable-comments` (#1714) — **Does MariaDB run the
  text inside an executable comment?**
  Yes. `/*M! … */` and `/*M!NNNNNN … */` run their content. `/*! … */` runs
  only for a MySQL version below 5.7: `/*!50600 DELETE …` deletes, and
  `/*!50700` and `/*!80000` are comments.
  `sql/mariadb/18_statement_run_probe.py` measures it.
- `verified` `mariadb-statement-timeout` (#1714) — **What does a timeout leave
  behind on MariaDB, and does any bound a `COMMIT`?**
  `max_statement_time` interrupts every statement with `1969`: a `SELECT`,
  an `UPDATE`, the wait of either on a row lock, and a `COMMIT` that waits on a global
  read lock, which then does not commit. The lock timeouts give `1205`, as
  on MySQL. After each, the transaction stays open, `@@in_transaction` 1,
  with its earlier writes. `read_timeout` closes the connection as on MySQL,
  but a `COMMIT` the client lost to it did not commit.
  `sql/mariadb/18_statement_run_probe.py` measures it.
- `verified` `mariadb-nontransactional-explain` (#1714) — **Does `EXPLAIN`
  name every table a write touches on MariaDB?**
  Not for `INSERT … SELECT`: it names the table read and not the table
  written. The other writes are as on MySQL
  (`mysql-nontransactional-explain`): every table of a multi-table write and
  a subquery, a view's base table, and no table that a trigger or a function
  writes. A `ROLLBACK` after a MyISAM or an Aria write gives `1196`, read as
  on MySQL. `sql/mariadb/18_statement_run_probe.py` measures it.
- `verified` `mariadb-account-as-role` (#1714) — **Can MariaDB grant an
  account to another as a role?**
  No: `GRANT 'svc'@'%' TO 'dba'@'%'` is a syntax error, `1064`, because a
  MariaDB role is not an account. A proxy grant is a `GRANT PROXY ON … TO …`
  line of `SHOW GRANTS`, as on MySQL, and root at `%` may make one. An
  account's own `SHOW GRANTS` holds its stored hash.
  `sql/mariadb/18_statement_run_probe.py` measures it.

### SQL Server

These entries were measured to design the SQL Server driver, whose decisions
are in [#1538](decisions/log.md#1538).
The probes are in `sql/mssql/`, and the matrix of 2019, 2022 and 2025 is the
`mssql-matrix` profile of `test/compose.yaml`.
[measurements.md](measurements.md) names each release in full.

- `verified` `mssql-password-text` (#1538) — **What does SQL Server keep of the
  text of a password change?**
  It depends on how the statement is sent. **In clear**, in Extended Events
  and in the audit's `BATCH_COMPLETED_GROUP`, when the statement fails to
  parse, or when it is sent inside dynamic SQL, `EXEC (N'…')`, which parses.
  **Not the password**, when `CREATE LOGIN` or `ALTER LOGIN … WITH PASSWORD`
  is sent as a batch of its own and parses, also when it then fails to run.
  Extended Events then has no event with its text: only an error's message,
  which names the login and holds no password. The audit keeps the statement
  with the password as `******`, and so does the default trace for one that
  changes the policy. `BATCH_COMPLETED_GROUP` keeps the end of a `HASHED`
  value, and of a password that holds `'` (`mssql-hash-check-audit`). The plan cache, Query Store and the error log keep
  none of the statements, though each keeps a control statement the probe
  sends.
  `sql/mssql/01_password_text_probe.py` measures it.
- `verified` `mssql-client-hash` (#1538) — **Can the tool compute the stored
  value, and set it so that the password logs in?**
  Yes. A value is a 2-byte version, a 4-byte salt and a 64-byte digest of the
  UTF-16LE password and the salt: SHA-512 for `0x0200`, PBKDF2-HMAC-SHA512
  with 100,000 rounds for `0x0300`. The release decides which one a server
  stores, and whether it accepts `0x0300`;
  [measurements.md](measurements.md) names each. A login with only `ALTER ANY LOGIN`
  sets a value with `ALTER LOGIN … WITH PASSWORD = 0x… HASHED`, and the
  password logs in. The server checks only the value's length and version, so
  a wrong value is accepted, and the login's password is then lost. `HASHED`
  is refused on a login with `CHECK_POLICY = ON`; with `, CHECK_POLICY = OFF`
  in the same statement it is accepted, and the policy can be turned on again
  afterwards. The policy's checks are not applied to the password. `HASHED`
  cannot be sent with `MUST_CHANGE`. The tool login reads `NULL` for another
  login's hash. `sql/mssql/02_client_hash_probe.py` measures it.
- `verified` `mssql-hash-version` (#1538, #1550) — **How can the tool tell,
  before it changes a password, whether the server takes a `0x0300` value?**
  2019 refuses `0x0300`, `15021`; 2022 and 2025 take it, and every release
  measured takes `0x0200`. The tool reads `NULL` for every login's hash, so it
  cannot copy the version a server stores. Two capability checks work, as a
  login with only `ALTER ANY LOGIN`. `CREATE LOGIN` with a `0x0300` value
  inside a transaction that is rolled back answers `15021` or `ok`, and
  leaves no login; `15021` also answers a value of the wrong length, and
  2022 and 2025 answer `15025` first where the name is taken. And a refused
  `0x0300` change changes nothing, also with `, CHECK_POLICY = OFF` in it. A
  value sent to a login that does not exist is no check: it answers `15151`
  in either version. `SERVERPROPERTY('ProductMajorVersion')` reads 15, 16 or
  17, which is a release, not a capability. The driver uses the rolled-back
  `CREATE LOGIN` ([#1564](decisions/log.md#1564)).
  `sql/mssql/11_hash_version_probe.py` measures it.
- `verified` `mssql-hash-check-audit` (#1569, #1601) — **What do a server
  audit and Extended Events keep of the driver's hash-version check?**
  The driver sends, once per session, a `CREATE LOGIN` with a `0x0300` value
  inside a transaction that it rolls back
  ([#1564](decisions/log.md#1564)). It leaves no login, but an auditor sees
  it. The audit's `CR` record keeps the `CREATE LOGIN` with `succeeded` 1,
  also where 2019 refuses it, `15021`, and where 2022 and 2025 roll it
  back. It names the check's random login, `sopuli_hash_check_…`, and
  replaces the value with `******`. The default trace keeps an Audit
  Addlogin Event with no text, naming the login. Extended Events replaces
  the `CREATE LOGIN` with dashes. **`BATCH_COMPLETED_GROUP` replaces only as
  many characters as the value has bytes, so it keeps the last 70 of the
  value's 140 hex digits in clear**, for the check and for every `HASHED`
  change. It does the same to a password in clear: it keeps one character
  of the literal's end for each `'`, which the literal doubles. Every other
  record masks the value and the password whole.
  `sql/mssql/16_hash_check_audit_probe.py` measures it.
- `verified` `mssql-policy-off` (#1538, #1557) — **What does `CHECK_POLICY =
  OFF` clear, and does a failed login while it is off count toward a
  lockout?**
  On SQL Server 2022 on Windows, under a local policy: turning the policy off
  unlocks a locked login, sets `BadPasswordCount` to 0, sets `HistoryLength`
  to 0, and turns `CHECK_EXPIRATION` off. Turning the policy on again leaves
  `CHECK_EXPIRATION` off and the login unlocked. **While the policy is off,
  failed logins do not count:** seven wrong passwords, past a threshold of 5,
  leave the count at 0, and the login is not locked once the policy is on
  again. So, under a local policy, the login that decision 2 of
  [#1538](decisions/log.md#1538) makes while the policy is off cannot lock
  the login. Under a domain's policy, the case of most Windows hosts, it is
  not measured. `HistoryLength` reading 0 is the only sign measured that the
  history is cleared: a password that another login sets is accepted even
  from the history (`mssql-windows-policy`), so reusing one cannot show it.
  `sql/mssql/09_windows_policy_probe.py` measures it (WP4 to WP7).
- `verified` `mssql-lock-expiry` (#1538) — **What can a login with only
  `ALTER ANY LOGIN` do to another login's state, read back, and expect at
  its login, on the Linux images?**
  It disables and enables a login (`is_disabled`; a disabled login is
  refused, `18470`), and sets `MUST_CHANGE` (`IsMustChange` reads 1; the
  login is refused, `18488`). It reads `IsLocked`, `BadPasswordCount`,
  `IsMustChange`, `IsExpired` and `DaysUntilExpiration` through
  `LOGINPROPERTY`. **No login locks:** with `CHECK_POLICY = ON`, 30 wrong
  passwords leave `IsLocked` 0, and the right password logs in.
  `BadPasswordCount` reads 1 after the first wrong password and after every
  later one: it does not count past 1. Turning `CHECK_POLICY` off, a new
  password with `UNLOCK`, and a good login each set it back to 0. A new
  password in clear without `UNLOCK` does not, as a rotation would send it. A
  `HASHED` value can only be sent with the policy turned off, which sets it
  back to 0 in that statement. With `CHECK_EXPIRATION = ON` a new password
  has 90 days on the Linux images; on Windows the host's policy sets it
  (`mssql-windows-policy`).
  `sql/mssql/03_lock_expiry_probe.py` measures it.
- `verified` `mssql-windows-policy` (#1538, #1557) — **On SQL Server for
  Windows, when does a login lock, what does a locked login answer, and what
  sets a password's maximum age?**
  On SQL Server 2022 Express on Windows Server 2025, under a local policy of
  threshold 5, duration 1 minute and maximum age 42 days: each wrong password
  adds 1 to `BadPasswordCount`, and the fifth locks the login (`IsLocked` 1,
  `LockoutTime` set). **A locked login answers its right password `18456`**,
  as it answers a wrong one, so a refusal does not tell a lock from a wrong
  password; read `IsLocked` first. Once the duration has passed, the right
  password logs in. A new password with `UNLOCK`, or `CHECK_POLICY = OFF`,
  ends the lock; a new password alone does not. `MUST_CHANGE` and `UNLOCK`
  are accepted in one statement. **`LOGINPROPERTY` gives no lockout
  threshold**, so the tool cannot compute a lockout margin from the server.
  The policy's maximum age is the new password's `DaysUntilExpiration`. A
  password that another login sets with `ALTER LOGIN` is not refused by the
  history. A domain's policy, and other releases on Windows, are not
  measured. The tool login reads `sys.dm_os_host_info`, which names the
  host's platform. `sql/mssql/09_windows_policy_probe.py` measures it (WP0 to
  WP3, WP6, WP7).
- `unverified` `mssql-domain-policy` (#1551) — **Under a domain's account
  policy, do failed logins count while `CHECK_POLICY` is off, as they do not
  under a local one?**
  Probe 09 sets a local policy, because a hosted runner cannot become or join
  a domain controller. SQL Server keeps the lockout count itself and takes
  only the policy's values from Windows, so the answer is very likely the
  same, but that is not measured. Decision 5 of
  [#1551](decisions/log.md#1551) works on a domain-joined host as on a local
  policy. Measuring it needs a Windows Server joined to a domain, with probe
  09's WP5 run there.
- `verified` `mssql-tool-grants` (#1538) — **Which logins can a tool login
  with only `ALTER ANY LOGIN` change, and what does it read of their
  privileges?**
  The server refuses it, `15151`, for the members of `sysadmin`,
  `securityadmin` and a server role that holds `CONTROL SERVER`, and for
  logins granted `CONTROL SERVER`, `ALTER ANY LOGIN` or `IMPERSONATE ANY
  LOGIN`. It sets the password of every other login measured: the members of
  `serveradmin`, `setupadmin`, `processadmin`, `diskadmin`, `dbcreator` and
  `bulkadmin`; logins granted `ALTER ANY SERVER ROLE`, `ALTER ANY
  CONNECTION`, `ALTER SETTINGS`, `SHUTDOWN` or `VIEW SERVER STATE`; and a
  database's `db_owner`. **That reaches `CONTROL SERVER`:** the login with
  `ALTER ANY SERVER ROLE` adds itself to a server role that holds `CONTROL
  SERVER`. It is refused `sysadmin`. The tool may also change a setting of
  `sa` (its default database). It reads every login's rows in
  `sys.server_role_members` and `sys.server_permissions`, and
  `IS_SRVROLEMEMBER('sysadmin', …)` for each; a login with `VIEW ANY
  DEFINITION` alone, or `VIEW ANY SECURITY DEFINITION` alone where the
  release has it, reads the same. A login with no grant sees none of the
  others' rows, but `IS_SRVROLEMEMBER('sysadmin', …)` still answers for
  them. These are server-level reads, so a `db_owner` shows no more than a
  login with no grant: its power is in the database.
  `sql/mssql/04_grants_probe.py` measures it.
- `verified` `mssql-identity` (#1538) — **How are login names compared, what
  identifies a server, and how does a contained database user behave?**
  Under the default collation, `SQL_Latin1_General_CP1_CI_AS`, login names
  compare without case: a second login differing only in case is refused,
  `15025`, and `ALTER LOGIN` reaches a login by its name in upper case.
  `@@SERVERNAME`, `MachineName` and `ServerName` are the container's
  hostname. Nothing else measured tells two servers of one image apart:
  master's `service_broker_guid` is all zeros, and msdb's comes with the
  image, the same on a second container of each. A contained user is out of
  the tool login's reach: `ALTER ANY LOGIN` cannot open its database,
  `18456`. A contained user granted `ALTER ANY USER` sets another's password,
  and is refused for a `db_owner` member, `15151`. `HASHED` is a syntax error
  for a contained user, `102`. A contained user may share a login's name; in
  its database the user's password logs in and the login's is refused.
  `sql/mssql/05_identity_probe.py` measures it.
- `unverified` `mssql-contained-password-text` (#1538) — **What does SQL Server
  keep of the text of `ALTER USER … WITH PASSWORD` in a contained database?**
  A contained user has no `HASHED` form, so the password always reaches the
  server. A SQL Server driver refuses contained users
  ([#1538](decisions/log.md#1538)), and this measurement comes before any
  change to that.
  `sql/mssql/01_password_text_probe.py` measures `CREATE LOGIN` and `ALTER
  LOGIN` only.
- `verified` `mssql-client-library` (#1538) — **Which Python client library
  encrypts a SQL Server login and tells its refusals apart?**
  On Windows and on Linux alike, pyodbc 5.5.0 with Microsoft ODBC Driver 18,
  mssql-python 1.17.0 and pymssql 2.4.6 encrypt when asked. python-tds 1.17.1
  encrypts only with a CA file, and then refuses the server's own
  certificate. Only pyodbc gives the server's number for each of a wrong
  password, a disabled login and a must-change login, `18456`, `18470` and
  `18488`, in parentheses after the server's message, before
  `(SQLDriverConnect)`. python-tds gives `18456`
  and `18488`, and waits out its timeout for a disabled login. pymssql gives
  `18456` for all three, without the server's reason. mssql-python gives no
  number, but the server's message, reason included. Every library logs
  in with a password of `; { } =` and a space; the ODBC libraries take it in
  braces, a closing brace doubled. pymssql is LGPL. Strict encryption and
  certificate checks are `mssql-client-tls`.
  `sql/mssql/06_client_library_probe.py` measures it.
- `verified` `mssql-client-tls` (#1538, #1549) — **Does the chosen client
  connect with strict encryption (TDS 8), and verify the server's
  certificate?**
  Measured for pyodbc 5.5.0 with ODBC Driver 18, the client of decision 6 of
  [#1538](decisions/log.md#1538), from Windows and from Linux, against a
  server certificate issued by a CA the probe creates. **`Encrypt=yes`
  checks the chain** on both clients: with the CA in no trust store it is
  refused. On Linux it connects once the CA is in the system store, and it
  **checks the name**: it refuses an address the certificate does not hold,
  and connects there with `HostNameInCertificate`. **There is no CA-file
  setting:** `ServerCertificate` set to the CA's certificate never connects.
  **`Encrypt=strict` connects only on 17.0.5065.9.** On 15.0.4510.2 and
  16.0.4325.4 the server resets every strict connection, `10054`, on both
  clients. On 17.0.5065.9,
  `ServerCertificate` set to the server's own certificate connects with
  strict, on both clients; with `Encrypt=yes` it never does.
  `TrustServerCertificate` connects with `Encrypt=yes` and does nothing for
  strict. A CA in the Windows certificate store, and the name check on
  Windows, are not measured, because the probe does not change the store. The other libraries of
  `mssql-client-library` are not measured here.
  `sql/mssql/10_client_tls_probe.py` measures it.
- `verified` `mssql-report-reads` (#1538) — **Which grants does a read-only
  report login need on SQL Server, and what can it not read?**
  `VIEW ANY DEFINITION` alone reads every login in `sys.server_principals`
  and `sys.sql_logins`, with its policy flags, its `LOGINPROPERTY` dates
  (`PasswordLastSetTime` among them), and its rows in
  `sys.server_role_members` and `sys.server_permissions`. A database the
  login has no user in refuses it, `916`. `CONNECT ANY DATABASE` opened the
  probe's database, and with `VIEW ANY DEFINITION` read its users, role
  members and permissions; alone it saw no row. `password_hash` reads NULL
  to every reader. **No source measured gives a login's last good login:**
  no catalog view has a column for it, and at the images' auditing level, 2,
  the error log records failed logins only. A server audit's
  `SUCCESSFUL_LOGIN_GROUP` is not measured. `sp_readerrorlog` needs `VIEW SERVER STATE`, `VIEW ANY ERROR
  LOG` (2022 and later) or `securityadmin`; `xp_readerrorlog` is refused to
  all of them. The same on 2019, 2022 and 2025.
  `sql/mssql/07_report_reads_probe.py` measures it.
- `verified` `mssql-availability-groups` (#1538) — **Does a password change
  on an Availability Group's primary reach a secondary, and can the tool tell
  two targets are replicas of one group?**
  On 2019 and 2025, on a two-replica group with `CLUSTER_TYPE = NONE`: no.
  A login and its password are each replica's own: a password set on the
  primary is refused on the secondary, `18456`, where the old one still logs
  in, also for a login made on both with one SID. The group's database, and
  its users, reach the secondary, where a write is refused, `3906`, and
  `ALTER LOGIN` works. Each replica names the group and its own role in
  `sys.availability_groups` and `sys.dm_hadr_availability_replica_states`,
  lists both replicas, and gives the same `group_id`, so two targets can be
  told to be one group. **A contained group (2022 and later) is the
  exception:** on 2025, a login made in the group's master on the primary,
  and a password set there, reach the secondary's group master and log in
  there. On 2022 the group did not form (unverified: mssql-ag-2022).
  `sql/mssql/08_availability_group_probe.py` measures it.
- `unverified` `mssql-ag-2022` (#1538) — **Does an Availability Group form
  on SQL Server 2022 on Linux, and does it keep logins as 2019 and 2025 do?**
  With the 16.0.4325.4 image in Docker Desktop on WSL 2, the secondary's JOIN
  failed every time: `47106` "Download configuration timeout" and `41158`, or
  no answer in 300 seconds.
  The secondary's sqlservr used a full CPU from the moment the primary
  connected and stopped answering logins, with endpoint encryption on or
  off; the same setup formed a group on 2019 and 2025. Measuring it needs
  another host, such as a Linux VM, or another 2022 update.
- `verified` `mssql-showplan-statement-list` (#1729) — **Does `SET
  SHOWPLAN_ALL ON` list every statement of a batch, and run none of them, for
  UC-3's plan check (#1728, Q1)?**
  It lists them in **one row set for the whole batch, not one per
  statement**. Each statement has a row of its own whose `Type` is not
  `PLAN_ROW`, numbered by `StmtId`, with its own text in `StmtText`: `UPDATE
  … DELETE …` gives `UPDATE` and `DELETE`, and a second statement of `GRANT`,
  `SET` (`SET ON/OFF`), `EXEC` (`EXECUTE PROC`, then the procedure's own
  statements), `EXECUTE AS`, `PRINT` or `SELECT` has its own row. **A
  `DECLARE` with no value has no row**: `UPDATE … DECLARE @x int` gives one
  `UPDATE` row, whose `StmtText` holds the whole batch. A `DECLARE` with a
  value has one, `ASSIGN` or `SELECT`. `SELECT 1` is `SELECT WITHOUT QUERY`,
  `SELECT … INTO` is `SELECT INTO`, a `WITH` is the type of its main
  statement, and a `SELECT` from `OPENQUERY(lnk, 'UPDATE …')` is `SELECT`.
  **Nothing runs**, as a granted login or as `sysadmin`. A missing table or
  database is refused, `208`, with no rows.
  `sql/mssql/17_statement_run_probe.py` measures it.
- `verified` `mssql-showplan-permission` (#1729) — **Where does the plan
  check need `SHOWPLAN`?**
  In each database the statement names, and not in `master`, the session's
  database: a statement in `master` that names only `sopuli_probe`'s tables
  passes with `SHOWPLAN` in `sopuli_probe` alone. The first database without
  it is named in the refusal, `262`. `SELECT 1` needs none.
  `sql/mssql/17_statement_run_probe.py` measures it.
- `verified` `mssql-transaction-read-guard` (#1729) — **What does a
  rolled-back transaction with `XACT_ABORT ON` undo, for UC-3's reads
  (#1728, Q2)?**
  DDL and grants: `CREATE TABLE` and `ALTER TABLE`, by three-part name,
  `GRANT`, `CREATE LOGIN` and `ALTER LOGIN`, and a temporary table's rows.
  `ALTER DATABASE` and `CREATE DATABASE` are refused in a transaction,
  `226`, and `BACKUP` `3021`, which ends the transaction under `XACT_ABORT`.
  **Not undone**: a sequence value, an identity value, a table variable's
  row, and `sp_getapplock` with `@LockOwner = 'Session'`, which stays held
  after the rollback. `sql/mssql/17_statement_run_probe.py` measures it.
- `verified` `mssql-linked-server-transaction` (#1729) — **What does a
  linked server do inside a transaction, with no distributed transaction
  set up (#1728, Q5)?**
  Measured on a loopback linked server through MSOLEDBSQL. Outside a
  transaction a four-part `UPDATE` commits on the remote side; **inside one
  it is refused, `3910`**, and the transaction ends. That is the loopback's
  limit, which Microsoft documents: a loopback cannot take part in a
  distributed transaction. **A linked server to another host, with MSDTC,
  may promote the transaction and run the remote write**, which then
  commits or rolls back with ours, so UC-3 cannot rely on the refusal. `OPENQUERY` with a
  `SELECT` runs inside one. A pass-through `UPDATE` in `OPENQUERY` returns
  its rows, but leaves the remote row unchanged, inside a transaction or
  outside one. A linked server with a provider string refuses every login
  but a `sysadmin`, `7416`; on 2025 MSOLEDBSQL needs one for the server's
  own certificate. A linked server to another host, and MSDTC, are not
  measured. `sql/mssql/17_statement_run_probe.py` measures it.
- `verified` `pyodbc-batch` (#1729) — **What does pyodbc do with a text of
  two statements?**
  The server runs both. `rowcount` is the first statement's, and
  `nextset()` moves to the next. `GO` on a line of its own is a syntax
  error, `102`. A `?` in a literal is sent as written, and one outside a
  literal with no parameters is refused by the driver, `07002`.
  `sql/mssql/17_statement_run_probe.py` measures it.
- `verified` `mssql-tsql-lexing` (#1729) — **How does T-SQL read comments,
  literals and names, for the dialect?**
  Block comments nest. `--` starts a comment with no space after it
  (`SELECT 5--3` is 5). `''` is the only escape in `'…'`, and a backslash is
  a character. `N'…'` is a literal. `[a]]b]` is the name `a]b`. ODBC Driver
  18 sets `QUOTED_IDENTIFIER ON` for the session, also in a database whose
  default is off, so `"…"` is a name. `sql/mssql/17_statement_run_probe.py`
  measures it.
- `verified` `mssql-write-rowcount` (#1729) — **What does pyodbc's
  `rowcount` count after a write?**
  With `NOCOUNT` off, as the driver leaves it: the rows an `UPDATE`
  matched, also when it sets them to their own values, and the sum of a
  `MERGE`'s rows. **An `AFTER` trigger whose statements count rows comes
  first**: an `UPDATE` of 1 row whose trigger updates 5 gives 5, then 1
  after `nextset()`; with `NOCOUNT ON` in the trigger, 1 alone. An `INSTEAD
  OF` trigger on a view gives each of its statements' counts, then the
  view's. `@@ROWCOUNT` read afterwards is the statement's own.
  `sql/mssql/17_statement_run_probe.py` measures it.
- `verified` `mssql-statement-timeout` (#1729) — **What does a timeout
  leave behind on SQL Server?**
  `SET LOCK_TIMEOUT` ends a lock wait with `1222`, pyodbc's
  `connection.timeout` ends a statement with `HYT00`, and `cursor.cancel()`
  from another thread with `HY008`. After each the connection is usable.
  **Under `XACT_ABORT OFF` the transaction stays open, with its earlier
  writes and their locks; under `XACT_ABORT ON` it is rolled back.** A
  deadlock victim, `1205`, is rolled back. Whether any of them bounds a
  `COMMIT` is not measured. `sql/mssql/17_statement_run_probe.py` measures
  it.
- `verified` `pyodbc-large-result` (#1729) — **Does stopping early in a
  large result return at once?**
  Yes. After `fetchmany(100)` of a million rows, `close()`, with or without
  `cancel()`, returns at once, the session has no request left, and the
  next statement runs at once. `sql/mssql/17_statement_run_probe.py`
  measures it.
- `verified` `pyodbc-mssql-value-types` (#1729) — **What does pyodbc 5.5.0
  return for each SQL Server type?**
  Python's own types for the numbers, the dates and times, `bit`, the
  strings, `xml` and the binary types; `uniqueidentifier` as a `str`;
  `datetime2` and `time` cut to the microsecond. **It refuses
  `datetimeoffset`, `sql_variant`, `hierarchyid` and `geography`, `HY106`**;
  an output converter reads `datetimeoffset`.
  `sql/mssql/17_statement_run_probe.py` measures it.
- `verified` `mssql-run-as-identity` (#1729) — **What do the login and
  database functions read, for UC-3's session check?**
  `ORIGINAL_LOGIN()` and `SUSER_SNAME()` are the login's name, `USER_NAME()`
  its user in `master` (`guest` with none, `dbo` for a `sysadmin`), and
  `DB_NAME()` `master`. **Inside `EXECUTE AS LOGIN`, `ORIGINAL_LOGIN()` is
  the caller and `SUSER_SNAME()` the login impersonated.**
  `SERVERPROPERTY('ServerName')` and `@@SERVERNAME` are the host's name.
  `sql/mssql/17_statement_run_probe.py` measures it.
- `verified` `mssql-impersonate-read` (#1729) — **What would a read of
  `IMPERSONATE` on the service login show (#1728, Q4)?**
  `HAS_PERMS_BY_NAME(svc, 'LOGIN', 'IMPERSONATE')` is 1 for every
  `sysadmin` and for a login with the grant, and 0 for one without. A login
  without `VIEW SERVER STATE` sees its own grant in `sys.server_permissions`
  and `fn_my_permissions`. `sql/mssql/17_statement_run_probe.py` measures
  it.

### User provisioning (UC-4)

UC-4 §7 ([the document](use-cases/uc-04-user-provisioning.md)) specifies
each product's create statement and what the run-as account needs. These entries are what
that section does not know yet. Each product's build answers its own entries
before it relies on them.

- `verified` `uc4-oracle-create-text` (#1746) — **What does Oracle keep of
  `CREATE USER … IDENTIFIED BY`?**
  Nothing in the shared pool, as for `ALTER USER`. After a `CREATE USER` with
  its tablespaces, quota and profile, no row of `V$SQL`, `V$SQLAREA` or
  `V$SQLSTATS` names the account: the statement leaves no cursor.
  `tests/driver/test_oracle_provision_live.py` searches the three views after a
  create, binding the account's name only. Measured on the tier-1 release only;
  gate 2's probe still issues `ALTER USER` alone, so `ddl-text-versions` is
  about that statement.
- `verified` `uc4-pg-create-text` (#1760) — **Does `CREATE ROLE … LOGIN
  PASSWORD 'SCRAM-SHA-256$…'` leave only the verifier in the server log,
  `pg_stat_statements` and `pg_stat_activity`?**
  Yes. The three keep the create as they keep `ALTER ROLE … PASSWORD`
  (`pg-password-text`): the log with `log_statement = all`, and the text of a
  create that fails under the default `log_statement = none`;
  `pg_stat_statements` always; `pg_stat_activity` for an idle session. Each
  holds the verifier in full, and none holds the password. Measured on 13.23,
  14.25, 15.20, 16.16, 17.12 and 18.7.
  `sql/postgres/13_user_apply_probe.sql` measures it.
- `verified` `uc4-pg-run-as-grants` (#1760) — **What does a run-as role need
  to create a login role, grant it a role, and revoke a membership another
  role granted?**
  `CREATEROLE` creates a login role on every release measured, and a name
  another role has is refused with `42710`. On 13 to 15, `CREATEROLE` alone
  grants and revokes any role that is not a superuser, whoever granted the
  membership. From 16, a grant needs `ADMIN OPTION` on the role, `42501`
  otherwise. A revoke removes only a membership the run-as role granted
  itself. A `REVOKE` of one that another role granted is accepted with
  `WARNING 01000` and removes nothing. `REVOKE … GRANTED BY` that role is
  refused, `42501`, and accepted once the run-as role is a member of that role
  and so has its privileges. So the answer to a revoke is not its status: a
  run must read the membership again.
  Measured on 13.23, 14.25, 15.20, 16.16, 17.12 and 18.7.
  `sql/postgres/13_user_apply_probe.sql` measures it.
- `verified` `uc4-mysql-create-text` (#1774) — **What does MySQL keep of
  `CREATE USER … IDENTIFIED WITH caching_sha2_password AS 0x…`?**
  The hash, never the password. The general log keeps it in hex, as sent. The
  slow log, `events_statements_history_long`, the digest's sample and the
  binary log keep it as a string. A create that fails to parse, `1064`, is
  kept only in the statement history, as sent, with its hash in hex. An
  account with `CREATE USER` alone sends it, and the password logs in.
  Measured on 8.0.46, 8.4.13 and 9.7.4.
  `sql/mysql/14_user_apply_probe.py` measures it.
- `verified` `uc4-mysql-run-as-grants` (#1774) — **What does a run-as account
  need to create an account, grant it a role, and set its default roles?**
  `CREATE USER`, and `WITH ADMIN OPTION` on each role it grants or revokes,
  or `ROLE_ADMIN`. `CREATE USER` is enough for `SET DEFAULT ROLE` on another
  account: an account with only `WITH ADMIN OPTION` grants the role and is
  refused the default, `1227`. A grant or a revoke of a role the account does not
  administer is refused, `1227`, and so is a grant of a role that does not
  exist. `SET DEFAULT ROLE` naming a role the account does not hold is
  refused, `3530`. A grant of a role already held, and a revoke of one not
  held, succeed and change nothing, so a run reads the roles again.
  `CREATE USER` of a name that exists is refused, `1396`. One whose user part
  differs only in case succeeds, as a second account.
  Measured on 8.0.46, 8.4.13 and 9.7.4.
  `sql/mysql/14_user_apply_probe.py` measures it.
- `verified` `uc4-mariadb-create-text` (#1786) — **What does MariaDB keep of
  `CREATE USER … IDENTIFIED VIA <plugin> USING '<value>'`?**
  The value, never the password, for `mysql_native_password` and `ed25519`.
  The general log, the slow log and `events_statements_history_long` keep the
  create as sent, and the binary log keeps it once it runs. A create that
  fails to parse, `1064`, is kept as sent in all but the binary log. A
  run-as account whose only global privilege is `CREATE USER` sends it, and
  the password logs in.
  `ed25519` is not installed on the images, and a create with it then gives
  `1524`. Measured on 10.11.19, 11.4.13, 11.8.9 and 12.3.3.
  `sql/mariadb/19_user_apply_probe.py` measures it.
- `verified` `uc4-mariadb-default-role` (#1786) — **Can a MariaDB account have
  more than one default role?**
  No. `SET DEFAULT ROLE` naming two roles is a syntax error, `1064`, and
  naming a role the account does not hold gives `1959`. A revoke of the
  default role leaves it stored, and the account logs in with no role; once
  the role is granted again, it is active at logon again. Measured on 10.11.19, 11.4.13, 11.8.9 and 12.3.3.
  `sql/mariadb/19_user_apply_probe.py` measures it.
- `verified` `uc4-mariadb-run-as-grants` (#1786) — **What does a run-as account
  need to create an account, grant it a role, and set its default role?**
  `CREATE USER`, `ADMIN OPTION` on each role it grants or revokes, and
  `UPDATE` on the `mysql` schema for `SET DEFAULT ROLE … FOR` another
  account: without it the statement is refused, `1044`, and `UPDATE ON
  mysql.global_priv` is not enough. The maintainer chose to require it
  (#1786). A grant or a revoke of a role the account does not administer is
  refused, `1698`, SQLSTATE 28000. A grant of a role that does not exist
  gives `1959`, and a revoke of a role not held `1962`; a grant of a role
  already held succeeds. `CREATE USER` of a name that exists gives `1396`;
  one whose user part differs only in case succeeds, as a second account.
  Measured on 10.11.19, 11.4.13, 11.8.9 and 12.3.3.
  `sql/mariadb/19_user_apply_probe.py` measures it.
- `verified` `uc4-mssql-create-text` (#1791) — **What does SQL Server keep of
  `CREATE LOGIN … WITH PASSWORD = 0x… HASHED`?**
  The same as of `ALTER LOGIN … HASHED`: the value, never the password.
  Extended Events and the default trace keep the create with no text. The
  audit's `CR` record masks the value whole, and `BATCH_COMPLETED_GROUP`
  keeps its last 70 of 140 hex digits, also for a create that fails. A login
  with only `ALTER ANY LOGIN` sends it, and the password logs in. The create
  is taken with `CHECK_POLICY` on, by default or by name, and with it off;
  the refusal `33020` is `ALTER LOGIN`'s only. A login created with the
  policy off can have `CHECK_POLICY` and `CHECK_EXPIRATION` turned on by the
  same login, and the password still logs in. A login that exists is
  refused, `15025`.
  Measured on 15.0.4510.2, 16.0.4325.4 and 17.0.5065.9.
  `sql/mssql/18_user_apply_probe.py` measures it.
- `verified` `uc4-mssql-run-as-grants` (#1791) — **What does a run-as login
  need to create a login, a user in each database, and a role membership
  there?**
  `ALTER ANY LOGIN` for the login. In each database, a user, and `ALTER ANY
  USER` for `CREATE USER … FOR LOGIN`; without the user, `USE` is refused,
  `916`, and without the grant the create, `15247`. `db_accessadmin` alone
  creates the user and changes no role. A user-defined role, to add a member
  or drop one, needs `ALTER` on the role, `ALTER ANY ROLE` or
  `db_securityadmin`, which alone does not create the user. **A fixed role,
  such as `db_datareader`, needs membership of `db_owner`**: every other
  right measured is refused it. The session starts in the login's default
  database, `master` for the probe's, and reaches another with `USE` as a
  batch of its own; the next batches run there. A role membership the login
  may not change and a role that does not exist are both refused, `15151`. A user name that
  exists is refused, `15023`, and a second user for the same login, `15063`.
  Adding a member already in a role, and dropping one not in it, succeed and
  change nothing, so a run reads the roles again.
  Measured on 15.0.4510.2, 16.0.4325.4 and 17.0.5065.9.
  `sql/mssql/18_user_apply_probe.py` measures it.

### Vault

- `verified` `vault-cas-conflict` (#103, #104) — **What does a real Vault's
  compare-and-set conflict look like on the wire?**
  On `hashicorp/vault:2.0.4`, every lost compare-and-set is a 400 with the body
  `{"errors": ["check-and-set parameter did not match the current version"]}`,
  whatever caused it. A malformed `cas` is a different 400, `"error parsing
  check-and-set parameter"`. `CAS_MESSAGE_FRAGMENT` in
  `src/sopuli/store/hashicorp/_errors.py` matches the first string.
  `tests/store/test_hashicorp_cas_conflict.py` checks it against a running Vault
  and skips when there is none. The probe is `test/vault_cas_probe.py`.
- `verified` `vault-client` (#103) — **Which HashiCorp Vault client?**
  The HTTP API directly, over `httpx`, and not `hvac`. The reasons and the
  measurements are in [ADR-005](decisions/adr-005-vault-client.md). `httpx` is in
  the `sopuli-dba[hashicorp]` extra, not in base (ADR-006, E2). The probe is
  `test/vault_auth_probe.py`.
- `verified` `oci-vault-cost-limits` (#643, #1135) — **Do the OCI Vault tests
  in tier 3 still cost nothing?**
  Yes. The tenancy's cost analysis, read on 2026-10-30 for 1 to 30 October,
  holds the tier-3 runs of #1129 to #1164 on 28 and 29 October, among them one
  secret filled to its 30 versions. It lists every service the tenancy used,
  at a cost of zero where it is free, and it has no line for Vault, Key
  Management or Secrets, in cost or in usage.
  The vault is a default vault, its key is software-protected, and no secret
  is replicated. Oracle's pages on 2026-10-14 said the same: Secret Management
  free, a software-protected key free, and API calls to Key Management not
  billed (T4). The version limit is `oci-version-limit` below.
- `verified` `oci-name-rules` (#1129) — **What may an OCI secret name hold,
  how long can it be, and is it case-sensitive?**
  Letters, digits, `-`, `_` and `.`, in any position, leading, trailing or
  doubled. `/`, `@`, a space and `~` are refused with `400 InvalidParameter`.
  Up to 255 characters; at 256 OCI answers `400 InvalidParameter`. Names are
  case-sensitive: `acme-db` and `ACME-DB` can both exist in one vault. The
  probe is `test/oci_vault_probe.py`, M1 and M1b.
- `verified` `oci-pending-stage` (#1129) — **Can a reader see a PENDING
  version?**
  Only by asking for it. After an update with `stage = PENDING`, a read by name
  with no stage, or with `stage=CURRENT`, returns the old CURRENT version. Only
  `stage=PENDING` returns the new one. M2.
- `verified` `oci-etag-cas` (#1129) — **Does an ETag guard an OCI secret
  update?**
  Yes. An update whose `if_match` is a stale ETag is refused with
  `409 Conflict`, not 412. A content update, a PENDING update, a promotion and
  a metadata-only update each change the ETag. M3.
- `verified` `oci-updating-state` (#1129) — **Can a secret be updated again
  straight after an update?**
  No. It is `UPDATING` for a little over 20 seconds, and an update meanwhile
  is refused with `409 IncorrectState`. The probe measured 19.9 and 21.7
  seconds from a point after the update returned, so the window is longer than
  that. M4.
- `verified` `oci-promote-metadata` (#1129) — **Do a promotion and a metadata
  change happen in one call?**
  Yes. `current_version_number=N` with `metadata` in the same update makes N
  CURRENT, makes the old CURRENT PREVIOUS, and changes the metadata. The
  metadata sent replaces the whole map, so an update must send every key it
  keeps. Promoting the CURRENT version changes only the metadata. A version
  that does not exist
  is `404 NotAuthorizedOrNotFound`. OCI also promotes a DEPRECATED version
  without complaint. M5.
- `verified` `oci-pending-replace` (#1129) — **What happens to a PENDING
  version, and can it be removed?**
  A second PENDING makes the first DEPRECATED. A CURRENT update leaves a
  PENDING in place. Scheduling the deletion of a PENDING version is refused with
  `409 IncorrectState`. Of the calls tried, only a promotion or a newer PENDING
  takes the stage off a version, so a secret that has had a PENDING keeps one
  until it is promoted. M6.
- `verified` `oci-version-limit` (#1129) — **How many versions does a secret
  keep?**
  30. The create makes version 1. The content update that would make version
  31 is refused with `400 LimitExceeded`, and OCI removes no version by itself. A metadata-only update adds no version.
  Scheduling the deletion of a DEPRECATED version frees its place at once: the
  next content update succeeds. M7, M7b and M7c.
- `verified` `oci-create-pending` (#1151) — **Can a secret be created with its
  only version in PENDING?**
  No. `CreateSecret` with `stage = PENDING` is refused with
  `400 InvalidParameter: stage must be one of CURRENT.` A secret's first version
  is always CURRENT. M9.
- `verified` `oci-create-taken` (#1151) — **What does a create answer for a
  name that is already held?**
  `400 InvalidParameter: name already exists`, not a 409. The answer is the same
  when the name belongs to a secret scheduled for deletion, both while it is
  `SCHEDULING_DELETION` and once it is `PENDING_DELETION`, which followed
  within 20 seconds. M10.
- `verified` `oci-create-state` (#1151) — **Is a new secret ready at once?**
  No. A create answers `CREATING`, and an update in that state is refused with
  `409 IncorrectState`. It was `ACTIVE` 20.8 and 18.7 seconds after the create
  answered. Scheduling a version's deletion makes the secret `UPDATING`, and it
  was `ACTIVE` 19.7 and 21.8 seconds later. M11.
- `verified` `oci-metadata-booleans` (#1551, #1584) — **Does OCI read a `true` or
  `false` in a secret's metadata back as a boolean?**
  Yes. A `policy_flags` record with one `true` and one `false`, nested two
  levels down, reads back as JSON booleans through both `GetSecret` and a read
  by name. A later update that sends the map back as read, with one key more,
  keeps them booleans. So the SQL Server driver's `policy_flags` record, which
  is in the secret's metadata under native staging, reads back as it was
  written. M16.
- `verified` `oci-metadata-limits` (#1151) — **What may a secret's metadata
  hold?**
  About 5,100 characters for the whole map, counted in characters, not bytes.
  Under a 12-character key, one ASCII value of 5,101 characters is accepted
  and 5,159 is refused; two values of 2,629 characters each are refused
  together; 5,101 two-byte characters are accepted. The refusal is
  `400 InvalidParameter: metadata exceeds max allowed size`. A list, a nested
  object and an integer are accepted and read back as sent. A read by name
  carries the same metadata as `GetSecret`. M12.
- `verified` `oci-read-while-updating` (#1151) — **Does a read see a write
  straight away?**
  No. A read by name made while the secret is `UPDATING`, after an update that
  changed the content and the metadata, returns the old version and the old
  metadata. Once it is `ACTIVE`, the read returns both new. So a read's content
  and its write counter always belong together. M13.
- `verified` `oci-etag-settle` (#1133) — **Is the ETag read when a secret
  turns ACTIVE the one the next update must send?**
  Not always. The ETag moves once more 2.2 to 5.4 seconds after the secret is
  `ACTIVE`, with no field of the secret changing, and an update sent with the
  ETag read at the moment of `ACTIVE` is refused with `409 Conflict`. So a
  `409 Conflict` alone does not prove that somebody else wrote. M14.
- `verified` `oci-read-while-creating` (#1152) — **Can a new secret be read
  by name at once?**
  No. While it is `CREATING`, a read by name is refused with
  `404 NotAuthorizedOrNotFound`, though `ListSecrets` already lists it as
  `CREATING`. Once it is `ACTIVE`, the read returns version 1. M15.
- `unverified` `moto-secrets-manager` (#642) — **Does moto's server image cover
  every Secrets Manager call an AWS store makes?**
  Known: moto is open source, `motoserver/moto` needs no token, and it emulates
  Secrets Manager (T3). Open: whether it serves each call the store makes,
  checked against the image itself and not its documentation. The pull request
  that builds an AWS store answers it. No AWS store exists yet, so nothing
  depends on this.

### 1Password

No 1Password store exists. These answer #1193, whether one could. The probe is
`test/onepassword_store_probe.py`, run against `onepassword-sdk` 0.4.2.

- `verified` `onepassword-item-cas` (#1193) — **Does an item update refuse a
  write when the item has changed since it was read?**
  Yes. `Items.put` succeeds only when the item's `version` is the current one.
  A version behind, ahead or 0 is refused with `The submitted item is not up to
  date`, even when the stale write changes only a field the other write did not
  touch. Of two puts of one version sent at once, one succeeds and the other is
  refused with `data conflict occurred on the server`. Both are plain
  `Exception`, so the message is the only way to know a conflict. A put that
  changes nothing still makes a new version. S1.
- `verified` `onepassword-item-history` (#1193) — **Can the SDK read an
  earlier version of an item?**
  No. `Items.get` takes a vault and an item id only, and a secret reference
  refuses `?version=` and `?revision=` as unknown query keys. S2.
- `verified` `onepassword-stages` (#1193) — **Can `pending` and `current` be
  two fields of one item, promoted in one write?**
  Yes. One put changed both fields under one new version. Field ids with a
  space, `_`, `-`, `.` or a digit were accepted, and one with `/` was refused.
  The notes field holds JSON and reads back as written. S3.
- `verified` `onepassword-titles` (#1193) — **Is an item title a unique key?**
  No. A second item with an existing title is created without complaint, and a
  secret reference to that title then fails with `more than one item matched`.
  A reference matches a title without regard to case. It can name only a title
  of letters, digits, `_`, `.`, `-` and spaces: a title with `/`, `@` or `=`
  can be created, and cannot be named by a reference. S4.
- `verified` `onepassword-rate-limits` (#1193) — **What does a store call cost
  against a service account's limits?**
  A get or a secret reference read costs 1 read. A put costs 1 write and 2
  reads, so 3 against the daily limit. Listing a vault's items cost nothing.
  `op service-account ratelimit` reported 100 writes and 1,000 reads an hour
  for the token, and 1,000 requests a day for the account. 1Password publishes
  those for its 1Password and Families plans, with 5,000 a day for Teams, and
  1,000 writes, 10,000 reads and 50,000 a day for Business. S6.
- `verified` `onepassword-errors` (#1193) — **Can the SDK's errors be told
  apart?**
  Only by their messages. Every failure the probe met is a plain `Exception`.
  No run reached a rate limit, for which the SDK's source raises
  `RateLimitExceededException`. A missing item reads `item couldn't be found`,
  a deleted one `item is not in an active state`, and a get in a missing vault
  `vault couldn't be found`, though a list of the same vault reads `item
  couldn't be found`. A service account sees only the vaults it was granted,
  so a vault it may not read looks like one that does not exist. S7.

## Next use cases

UC-5 has a document and is built. UC-3 has a document and is built on
Oracle, PostgreSQL, MySQL, MariaDB and SQL Server. UC-4 has a document and is
built on Oracle, PostgreSQL, MySQL and MariaDB, for application and personal
accounts. UC-1b is not specified. Each has
a number so that work deferred from a
specified use case can name where it goes. A number does not change once it is
written down, because documents, issues and pull requests cite it. A new use case
takes the next free number.

### UC-3 — run a statement across many targets

Run one statement against a selected set of targets and report what each one
returned: "run this against all twenty-one PDBs and tell me what each one said".
[UC-3](use-cases/uc-03-run-statement.md) specifies it, on Oracle, PostgreSQL, MySQL,
MariaDB and SQL Server. **UC-3 is built on Oracle, reads (#1662) and writes (#1663), on
PostgreSQL (#1689), on MySQL and MariaDB (#1712), and on SQL Server (#1727).** It uses the
run document's per-target results and the
same selectors and safety ratchets. It takes no run lock, because it writes no
vault document.

A verb that runs any SQL needs whatever privilege that SQL needs, and ADR-001
rests on the service account holding `ALTER USER` and nothing else, or on PostgreSQL the
grants of [`02-postgres-privileges.md`](design/02-postgres-privileges.md) §2.1. So UC-3
connects as a run-as account, set in `run_as:`, and never as the service
account. The usual choice is the DBA's personal account, set under `defaults:`. A statement may change data, with
`--write`, a row guard and a plan fingerprint. `--dry-run` runs the statement on
every target and rolls back. Each target returns its own result.

### UC-4 — user provisioning

Create the declared accounts that are missing, grant them their declared
roles, and set the attributes an account gets at creation.
[UC-4](use-cases/uc-04-user-provisioning.md) specifies it as `user apply`, on
Oracle, PostgreSQL, MySQL, MariaDB and SQL Server. **UC-4 is built on Oracle,
for application accounts (#1748) and personal accounts (#1749), on
PostgreSQL, for application accounts (#1763) and personal accounts (#1764),
on MySQL, for application accounts (#1776) and personal accounts
(#1777), on MariaDB, for application accounts (#1788) and personal
accounts (#1789), and on SQL Server, for application accounts (#1794)**.
On SQL Server the comparison of an existing login's policy flags (#1794)
and personal accounts (#1795) are not built yet (open: #1742).

UC-4 answers what UC-1 left to it. `creds apply` still creates no account
(Q8); `user apply` does, as the run-as account, never as the service account.
The default and temporary tablespace (#303) are UC-4 attributes. UC-4 never
creates or alters a profile: it assigns the policy's `account.profile`, as
UC-1 does. It does not install the tool's service account: a DBA runs
`sql/oracle/00_install.sql` ([#655](decisions/log.md#655)). The reasons are in
[#1742](decisions/log.md#1742) and [#1743](decisions/log.md#1743).

### UC-5 — account, privilege and rotation reports across a fleet

Specified in [`use-cases/uc-05-fleet-reports.md`](use-cases/uc-05-fleet-reports.md),
and built on Oracle, PostgreSQL, MySQL, MariaDB and SQL Server:
`report accounts`, `report privileges` and `report history`. It reads every
declared target, changes nothing, and is the only place that lists the
accounts the config does not declare ([#1376](decisions/log.md#1376)). What each product can read is
measured (`pg-report-reads`, `mysql-report-reads`, `mariadb-report-reads`,
`mssql-report-reads`).

### UC-1b — self-rotation, where there is no admin credential

`ALTER USER … IDENTIFIED BY new REPLACE old`, connecting as the account being
rotated, for estates that will not create a service account holding
`ALTER USER`. It is a variant of UC-1, with the same vault, direction and
promotion order, so it keeps UC-1's number with a `b`.

*Deferred to it:* Q6 (UC-1 §12).
