# sopuli-dba — working agreement

A CLI for DBAs that manages database account credentials with a vault as the
master record. Oracle first, multi-product by design. The code is in
`src/sopuli/`. The use cases are specified in `docs/use-cases/`, among them
UC-1, application credentials, and UC-2, personal account passwords. Each
document says which parts of it are built.

This file is the working agreement for every assistant and contributor. It states
each rule briefly and links to the document that explains it. Read the linked
document before you change the behaviour it governs.

---

## Shell & file editing

- Never write or modify source files through bash heredocs, sed, or inline python -c scripts. Use the Edit/Write tools instead. Heredocs repeatedly mangled \n escapes, regex backreferences, pipes in Markdown tables and control bytes.
- Preserve existing line endings (LF). Never introduce CRLF changes that inflate diffs.
- Never pipe pytest through grep to judge pass/fail. The report hook suppresses the summary line and grep masks the exit code. Check the pytest exit code directly.

---

## Read before changing behaviour

`docs/design/00-principles.md` is **binding**. A use case may refine it; nothing
may contradict it. If a change seems to require contradicting it, stop and say
so. That is a design decision, not an implementation detail.

| Document | When it applies |
|---|---|
| `docs/design/00-principles.md` | always: driver interface, vault interface, config precedence, cross-platform rules, exit codes |
| `docs/design/01-configuration.md` | config, targets, applications, SecretRefs, password policy, delivery methods |
| `docs/design/02-oracle-privileges.md` | any SQL issued against Oracle |
| `docs/design/02-postgres-privileges.md` | any SQL issued against PostgreSQL, and the tool account's grants there |
| `docs/design/02-mysql-privileges.md` | any SQL issued against MySQL, and the tool account's grants there |
| `docs/design/02-mariadb-privileges.md` | any SQL issued against MariaDB, and the tool account's grants there |
| `docs/design/02-mssql-privileges.md` | any SQL issued against SQL Server, the tool login's grants there, and the `SHOWPLAN` a `sql run` login needs |
| `docs/design/03-json-output.md` | anything that produces output, and redaction |
| `docs/design/04-testing.md` | tests and the test stack |
| `docs/use-cases/uc-01-app-credential-sync.md` | application credentials: `creds generate`, `apply`, `check`, `rotate` |
| `docs/use-cases/uc-02-personal-account-passwords.md` | personal accounts: `account` verbs, password reset, delivery methods |
| `docs/use-cases/uc-03-run-statement.md` | `sql run`: one statement across many targets. UC-3 is built on Oracle (#1662, #1663), PostgreSQL (#1689), MySQL and MariaDB (#1712), and SQL Server (#1727) |
| `docs/use-cases/uc-04-user-provisioning.md` | `user apply`: creating declared accounts and granting their roles, as the run-as account. UC-4 is specified on Oracle, PostgreSQL, MySQL, MariaDB and SQL Server, and built on Oracle for application accounts (#1748) and personal accounts (#1749), on PostgreSQL for application accounts (#1763) and personal accounts (#1764), on MySQL for application accounts (#1776) and personal accounts (#1777), on MariaDB for application accounts (#1788) and personal accounts (#1789), and on SQL Server for application accounts (#1794) and personal accounts (#1795) |
| `docs/use-cases/uc-05-fleet-reports.md` | the `report` commands, the only commands that list the accounts the config does not declare on their own |
| `docs/measurements.md` | quoting or adding a result measured on an Oracle release |
| `docs/decisions/log.md` | why a decision was made, and what was rejected |
| `docs/decisions/adr-001-privilege-model.md` | before proposing a definer-rights package. It was considered and rejected |
| `docs/decisions/adr-005-vault-client.md` | before proposing `hvac` or another Vault client library. The HashiCorp backend uses the HTTP API over `httpx` |
| `docs/decisions/adr-006-optional-dependencies.md` | before adding a dependency, or assuming a vendor client is installed. Vendor clients are install extras, and the base package opens no sockets |
| `docs/decisions/adr-007-vault-token-flag.md` | before giving any flag a secret *value*. `--vault-token` was refused; the flag takes a path |
| `docs/README.md` | the decision register, the verify-before-implementing register, and the roadmap (UC-3 to UC-5 and UC-1b). Read it before deferring work to "another use case" |
| `docs/local-testing.md` | adding or changing a command an operator usually runs, or what it prints |
| `docs/maintainer-environments.md` | running against another Oracle release, OCI, a wallet, or WSL |
| `docs/workflow.md` | branching, commit format, and the release process |

---

## Invariants — do not violate these without an explicit decision

Each invariant exists because getting it wrong breaks something specific. The
reasons and the rejected options are in the linked documents. Changing an
invariant, or adding an exception to one, is a decision and not an implementation
detail.

1. **Secrets never appear in `argv`.** `ps` and the Windows process list show
   the command line. Passwords come from stdin, a file, or a vault ref, never a
   command-line option. ADR-007 applies this to the vault token.

2. **Redaction happens at the output serialiser, not at each call site.** Secret
   values are wrapped in a type whose `str`, `repr` and JSON serialisation are
   `"***"`. Do not "remember to mask" at a log statement. Plaintext leaves the
   process at these sites only:

   1. the vault write;
   2. the driver call;
   3. `policy sample --reveal`. A sample is not a credential: nothing
      authenticates with it and it is never stored;
   4. `account reset-password` on the seen (`manual`) path. This is a real
      credential, so it has five structural guards, stricter than the sample's.
      The exposure is deliberate, witnessed, and ends at the owner's first logon;
   5. the retrieval credential an unseen delivery returns: a wrapping token, or a
      one-time link or its key. It holds no password, but it retrieves one, so it
      is a `Secret`. The tool has no other channel to hand it over on.

   `one_time_link` passes the password to `pysequoia` in the process, and only
   ciphertext leaves. That call is its store write, as the vault write is (#445).
   `onepassword_share` passes the password to 1Password's SDK in the process,
   which writes it into an item. That call is its store write too (#446).
   An application's `kubernetes:` block with `secret` and `key` passes the
   promoted password to `kubectl replace` on stdin, inside the Secret it
   writes. That call is the Secret's store write too (C19, #1704).
   `keyring set` passes the tool's own credential, such as a vault token, which
   the operator typed or piped in, to the OS keyring the tool reads it back
   from. No managed password takes that path (#1417).
   Four sites present the tool's own credentials to a service it calls, and
   carry no managed password. The vault login sends its auth material, such
   as an AppRole secret ID, to the vault. The HashiCorp transport sends the
   vault token on the wire. The `file` store gives its age identity to `pyrage` in the
   process to open the store, and only ciphertext leaves (#1415). A webhook
   notification sends its URL, which is a credential (C9), on the wire.

   `tests/test_reveal_sites.py` parses `src/` and fails on a `.reveal()` call in
   a module that holds none of these sites, and on a second call in the seen
   path's view. It is a tripwire: it does not catch a second call in another
   permitted module, or a call spelled another way. The guards are in
   `docs/design/03-json-output.md` §4 (3 and 4), UC-2 §6.5 (4) and UC-2 §6.6
   (5). Loosening any guard is a decision.

3. **Never branch on a version number from config.** Query the database for its
   capabilities, cache them per session, and branch on the capability. See P1.

4. **A command that needs an unavailable capability fails at plan time.** It
   exits with a distinct exit code and a message that names the capability and
   the target. It never fails with a generic error during execution. One
   exception is accepted: on PostgreSQL, a libpq older than 16 is refused per
   account during the run, because no measured supported install has one
   ([#1076](docs/decisions/log.md#1076)). A second is accepted for UC-5's
   `report` commands: a check that a target lacks the capability for is
   reported as not checked on that target, and the command fails at plan time
   only when no target can run the check
   ([#1376](docs/decisions/log.md#1376)). A third is accepted on SQL Server:
   the password value's check runs once, in the session that changes the
   login, so a check whose answer is neither `ok` nor `15021` refuses that
   target during the run, after earlier targets may have changed
   ([#1551](docs/decisions/log.md#1551)).

5. **The config is the whitelist for changes.** The tool never changes an
   account the config does not declare. Selectors filter the declared set; they
   cannot extend it. `--force` overrides other guardrails, never this one.
   Reading is wider in one place: the `report` commands of UC-5 read and list
   every account on a declared target, declared or not, and change nothing.
   Another command reads an undeclared account only where a check on a
   declared one needs it, such as a MySQL user name at a second host, which
   its message then names. `sql run` (UC-3) reads whatever the connecting
   account may read, so a statement can list undeclared accounts. The tool
   lists nothing on its own, and the operator's statement and the account's
   own grants decide ([#1658](docs/decisions/log.md#1658)). DDL is refused,
   but a statement is bounded only by the run-as account's grants: an
   `UPDATE` of MySQL's `mysql.user`, or a read that calls a routine running
   DDL, changes an account. So the login any `sql run` connects as holds no
   right to change accounts, and none to run a routine that has one
   ([#1851](docs/decisions/log.md#1851)). A personal account may be declared
   by a predicate over a profile or role; a mutating verb then still requires
   the account named on the command line. `user apply` (UC-4) creates only an
   account that an entry names in `accounts:`, never one a predicate would
   admit ([#1742](docs/decisions/log.md#1742)). A name may not be declared
   twice. One database user on one target is bound to one place, in one spelling: two
   application entries that bind it to different places, or spell it two ways,
   are refused, with names compared by `upper()`. One exception is accepted, on
   MariaDB: once per staged `pending` and target, the login after a change may
   reach another account of the same user, one the config need not declare,
   which the server matches from the tool's host. It passes only when
   `CURRENT_USER()` is the declared account. If it fails, the failure counts
   toward `max_password_errors` on the account it reached. A mark in the vault,
   written before the login, keeps a scheduled `creds apply` from repeating
   it. Every other MariaDB login, `creds check`'s among them, is made only
   where no other account can answer. Reasons:
   [H1](docs/decisions/log.md#h1),
   [#874](docs/decisions/log.md#874),
   [#1270](docs/decisions/log.md#1270),
   [#1376](docs/decisions/log.md#1376).

6. **Vault is master; direction is vault → database, always.** The database is
   never the source of truth.

7. **Never promote in the vault before every target has confirmed.** The
   `pending` → `current` ordering in UC-1 §3 is the safety design. "Every target"
   means every target the config declares, not every target this run visited.
   UC-1 §5 has the promotion gate. `creds generate --promote` over an existing
   `current` is an exception, and it writes only with `--overwrite-current`. Seeding an absent `current` has no reader to protect,
   so it is not an exception. Reasons: [#257](docs/decisions/log.md#257),
   [#406](docs/decisions/log.md#406).

8. **Every mutating command supports `--dry-run` and prints a plan first.**

9. **Idempotency.** Running a convergent command twice reports `changed: false`
   the second time and emits no mutation audit record. A verb that draws a fresh
   random password has nothing to converge on, so it is outside this rule:
   `creds generate` and `account reset-password` report `changed: true` and say
   what they replaced. `sql run --write` is outside this rule too: it cannot
   see whether its statement already took effect, so it reports
   `changed: true` for every committed write that affects rows. A write that
   affects 0 rows is rolled back and reports `changed: false`
   ([#1658](docs/decisions/log.md#1658)). Any verb with an observable target
   state is convergent. Three exceptions. On MySQL and MariaDB, and on SQL
   Server on a host that is not Linux, `creds apply` does not log in before a
   change, so while a rotation's promotion is held it sets the staged `pending`
   again on each run, until the rotation completes. On MariaDB a target whose
   one reaching login did not pass holds it until a new `pending` is staged
   (#1316). On MySQL and MariaDB, `creds finish-rollover` cannot read whether
   an old password is kept, so it sends the close on every run and reports
   `changed: true`: MySQL sends `DISCARD OLD PASSWORD`, and MariaDB sends the
   current password's value alone. On MariaDB, `account suspend` cannot read the lock, so it sends `ACCOUNT LOCK`
   and reports `changed: true` on every run. Reasons:
   [H7](docs/decisions/log.md#h7), [#1223](docs/decisions/log.md#1223),
   [#1224](docs/decisions/log.md#1224), [#1267](docs/decisions/log.md#1267),
   [#1270](docs/decisions/log.md#1270), [#1271](docs/decisions/log.md#1271),
   [#1551](docs/decisions/log.md#1551).

10. **Safety settings only ratchet toward safe.** `readonly`, `--dry-run`,
    `max_targets`, `confirm_environments`, `safety.delivery.allowed_methods`
    and `require_encryption` cannot be relaxed by a higher-precedence source,
    and a later `--config` file is one. See P3. The merge shape is
    declared per setting. `allowed_methods` merges by intersection, so a new
    delivery method is unusable until a config names it. Reasons:
    [H6](docs/decisions/log.md#h6).

11. **Passwords containing `"` are rejected, not escaped.** Oracle quoted
    identifiers have no escape for it.

12. **JSON output is a versioned contract.** Adding a field is a minor bump;
    renaming or removing one is major. Samples must validate against
    `docs/schemas/*.schema.json`. CI checks this. See `03-json-output.md`.

13. **The password never appears as a literal inside a PL/SQL block sent to the
    server.** Issue `ALTER USER` directly, never inside `BEGIN`, `DECLARE` or
    `EXECUTE IMMEDIATE`. A wrapper looks more careful, but on every release
    measured Oracle keeps the text of a block that contains the DDL, password
    included, in `V$SQL`. The block is never less exposed than the direct
    statement. What each release retains is in
    `docs/design/02-oracle-privileges.md` §4. Tier 0 checks the generated
    statement text.

14. **The password is never bound into a SQL predicate.** `V$SQL_BIND_CAPTURE`
    keeps sampled bind values in clear. DDL cannot take binds, so rotation is not
    affected. The rule applies to `check --method hash`: never send a password or
    a verifier as a bind to compare it.

15. **On PostgreSQL, MySQL, MariaDB and SQL Server the password never reaches
    the server.** On
    PostgreSQL the driver computes a SCRAM-SHA-256 verifier on the client,
    through libpq, and sends `ALTER ROLE … PASSWORD 'SCRAM-SHA-256$…'`.
    PostgreSQL keeps the statement's text in its log, in `pg_stat_statements`
    and in `pg_stat_activity`, even for a statement that fails. On MySQL the
    driver computes the `caching_sha2_password` hash on the client and sends
    `ALTER USER … IDENTIFIED WITH caching_sha2_password AS 0x…`. MySQL keeps a
    statement that fails to parse in `performance_schema`'s history as sent,
    password included, and a hex literal always parses. On MariaDB the driver
    computes the value the account's plugin stores and sends `ALTER USER …
    IDENTIFIED VIA <plugin> USING '<value>'`. MariaDB keeps every other form
    in its logs and its statement history as sent, password included. On SQL
    Server the driver computes the `0x0200` or `0x0300` value on the client
    and sends `ALTER LOGIN … WITH PASSWORD = 0x… HASHED`. SQL Server keeps a
    statement that does not parse in Extended Events and an audit as sent,
    password included. One exception is accepted on SQL Server, for UC-2's
    seen reset (#1554): it sends a password with
    `MUST_CHANGE`, which a value cannot carry, as a batch of its own, never
    inside `EXEC`, in a statement that always parses, and the server masks
    it ([#1538](docs/decisions/log.md#1538),
    decision 2). The server masks it whole only for a password with no `'`:
    a server audit's `BATCH_COMPLETED_GROUP` keeps one character of the
    password's end for each `'`. So a SQL Server seen reset whose policy's
    alphabet holds `'` is refused at plan time
    ([#1601](docs/decisions/log.md#1601)). The same audit record keeps the last half of a `HASHED`
    value's hex digits, but not its salt. The
    verifier, hash or value still allows an offline guessing attack, so treat
    it as sensitive, but it is never the password.
    `docs/design/02-postgres-privileges.md` §6, `02-mysql-privileges.md` §6,
    `02-mariadb-privileges.md` §6 and `02-mssql-privileges.md` §6 have the
    measurements. A tier-1 test per product turns on the server's statement
    logging, changes a password, and finds it nowhere.

---

## Open questions: surface, do not resolve

The design documents contain open decisions, tagged `D`, `E`, `C`, `P`, `J`,
`T`, `Q` and `H`. The decision register in `docs/README.md` is the one place that
says whether each is open.

**If a task requires an open decision, stop and ask.** Do not pick a plausible
option and continue. Say which question blocks the task and what each option
costs.

Some questions need a real database rather than reasoning. They are in
`docs/README.md` §*Verify before implementing*, with their status. Where the
answer is unknown, the code refuses rather than guesses.

---

## Working agreement

**Issues.** Work comes from GitHub issues. One issue is about one reviewable PR.
If an issue needs more than about 400 changed lines, split it, and say so before
writing the larger version.

**Docs move with code.** A PR that changes behaviour updates the design document
in the same PR. The documents are the specification. If a document and the code
disagree, one of them has a bug: fix it, do not add a note.

**Write documentation and comments by the rules in `CONTRIBUTING.md`**,
§*Writing documentation and comments*. Read them before writing prose or
comments. When a fact changes, replace the old wording. Do not add a correction
beside it. A decision record is the exception: it keeps its text and gains a
later pointer (`CONTRIBUTING.md`, *A later pointer, in a decision record*).

**`docs/local-testing.md` follows the usual path.** It is a general guide for a
person testing by hand: the usual commands, for the current build, with no
history and no reasoning. A PR that adds a command, or changes what a usual
command does or prints, updates the guide. A new flag, message or refusal does
not need a section; its tests and the design document cover it. Paste every
sample from a real run.

**Measurements.** When you run a script in `sql/oracle/`, update its header (a
Python probe's docstring) and the matrix in `docs/measurements.md`;
`tests/test_measurements.py` checks that they agree. Name the full release, such
as 19.3.0.0.0 or 19.32.0.0.0, never "19c". Results differ between releases, and
between release updates of one release.

**Keep pure layers pure.** Config parsing and validation, target-set expansion,
precedence resolution, SecretRef parsing, password generation and redaction do no
I/O. This is an architecture requirement, and it is what makes them testable in
tier 0 (`docs/design/04-testing.md` §4).

**Tests.** Every behaviour change carries a test. Tests declare the capabilities
they need and skip with a reason when one is absent. They never branch on a
version. The public suite stays green using only freely pullable images (tier 0
and tier 1). Anything that needs more must skip, not fail. The Oracle 19.3 and
12.2 images need an Oracle account, so they are maintainer-only
(`docs/maintainer-environments.md` §2 and §3).

**Run it, do not only test it.** A change to what the tool reads from a target or
a store, writes to one, or reports about one is not done when its tests pass.
Start the tier-1 stack with `docker compose --profile tier1 up -d` from `test/`
and run the verb end to end. A test checks only what its author already
suspected. A real run catches faults like these:

- output that was described rather than produced. Paste every sample in a
  document, PR body or docstring from a real run;
- the shape of what the server actually sends, such as an error code that the
  documentation names and the server does not send;
- anything intermittent. One run is not a measurement.

**Commits.** Conventional Commit subject lines, imperative mood, referencing the
issue. Do not commit generated artefacts, `.env` files, Oracle binaries, or
anything from a real environment.

**Every commit is signed off** with `git commit -s`, which adds the
`Signed-off-by:` line that `CONTRIBUTING.md` requires (DCO). No CI check enforces
it, and fixing it later means rewriting a pushed branch.

**Every PR gets one review, and every comment gets an answer.** The review is
Copilot's. When the maintainer's Copilot budget for additional usage is spent,
it is a Claude Code review (`/code-review`) instead, because Copilot reviews
cost money past the included allowance. `/request-copilot-review` checks the
budget before it requests anything. **When Copilot does not take the request, it
is always a Claude Code review**, with no need to ask. Copilot has not taken it
when the request returns `201` but the PR timeline shows no `review_requested`
event, or when no review arrives within ten minutes. This happens when the
maintainer's Copilot subscription is stopped. Wait for the review, and resolve
each comment by one of these:

- **change the code**, or
- **decline the change**, because it is wrong or the existing form is right for a
  reason.

Either way, **reply on the PR saying which, and why**. A decline gives the reason
the reviewer would have needed in order not to raise the comment. "Working as
intended" is not a reason. Judge each comment on its merits. This codebase makes
choices that look like mistakes until you know the reason, such as invariants 13
and 14. Where a comment is right about the problem and wrong about the fix, say
both. If you accept a comment, push the fix and wait for CI to pass before you
report the PR as ready.

**A second review is the exception.** After you answer the first review, decide
whether to request another, and say on the PR which you chose. Request one only
when the fixes are large: more than about 100 changed lines, or new or rewritten
logic in `src/` beyond what the comments asked for. Otherwise skip it. Most
fixes are small and need no second review.

`/request-copilot-review` does the mechanics. Request the reviewer
`copilot-pull-request-reviewer[bot]` through the REST endpoint; GraphQL's
`requestReviews` cannot request a bot. Confirm the request with GraphQL, because
the REST `requested_reviewers` list omits bots.

---

## Git identity & commits

- Never hand-type an author or sign-off email. Use the configured `git config user.email` (the GitHub noreply address). Never use a personal gmail.
- Use the conventional commit prefixes feat:, fix:, docs:, test:, refactor:, chore: and ci:. Never use `!` (breaking) unless the user explicitly says so.
- Never use --no-verify.
- Do not start long-running test runs and then stash or switch branches in the same worktree.

---

## Style

Python 3.11+, `python-oracledb` in **thick mode** (D3). Thin mode has no Native
Network Encryption, connects only to 12.1 and later, and cannot do
`auth: external`. Instant Client is therefore a runtime prerequisite on every
platform. Autonomous Database uses TLS, not NNE, so it is not one of the reasons.
`docs/design/00-principles.md` §*Why thick mode* has the details and the
measurements.

- `ruff` for lint and format, `mypy` for types, `pytest` for tests.
- Type hints on anything public.
- Prefer boring, readable code over clever code. A DBA first and a Python
  developer second reviews this project, and credential handling is a bad place
  for cleverness.
- Errors carry the vendor code, a category, and a hint about what to do next.
  Never swallow an ORA- code: map it, and keep the server's own message.

---

## Provenance

This is an independent open-source project developed on personal time and
equipment. It is **not** derived from any employer codebase, and it must stay
that way.

- Do not copy code, configuration, schema, or identifiers from any other
  repository into this one.
- Examples and fixtures use the fictional vocabulary in
  `docs/design/01-configuration.md`: application `acme`, accounts `acme_*_user`,
  tenants `alpha` to `theta`, hosts under `example.com`, IPs from
  `192.0.2.0/24`. Never a real hostname, account name, tenant, service, or vault
  path.
- If asked to add an example drawn from a real system, anonymise it completely
  and say that you did.
