# sopuli-dba — Oracle privileges and grants

Depends on: `00-principles.md`, `../use-cases/uc-01-app-credential-sync.md`

This document says what the service account is granted, what it must not be
granted, and what the tool checks before it changes an account. The SQL is in
`sql/oracle/`. Which release each script ran on, and what it showed, is in
[`../measurements.md`](../measurements.md).

---

## 1. The model: direct `ALTER USER`

The tool connects as an account that holds the `ALTER USER` system privilege.
That is the whole privilege model. Installing it is a handful of grants.

### Why not something narrower

Oracle has nothing narrower. `ALTER USER` has no object scope: there is no
`GRANT ALTER USER ON ORDERS_APP`. An account that can change one user's password
can change every user's password in that container, `SYS` included.

The 23 codebase (23ai, renamed 26ai) adds schema privileges. They do not cover
`ALTER USER` either: §2.1 has the test.

The alternative is a definer-rights package. The package owns the privilege and
offers only whitelisted operations. It was rejected on cost:

- the package must be installed, versioned and upgraded in every PDB, because one
  common package in the root would itself need reach over the whole CDB;
- a server-side whitelist must be kept in step with the tool's own config;
- a tool and a package at different versions is a new kind of failure;
- all of this constrains an operator who already holds `SYSDBA`.

sopuli-dba helps a DBA do what they already do by hand, faster and more
reliably. A DBA who rotates a password with `sqlplus` has more power than the
tool is given. An in-database framework that hands them part of what they
already have adds work and no protection.

[`../decisions/adr-001-privilege-model.md`](../decisions/adr-001-privilege-model.md)
records the decision. §6 describes the one case where the package could be
worth its cost.

---

## 2. The grants

### 2.1 Schema privileges do not cover `ALTER USER` (P7)

`GRANT ALTER USER ON SCHEMA` is rejected with `ORA-00990: missing or invalid
privilege` on 26ai 23.26.2.0.0. So the direct grant in §1 is the model on every
release.

> **"23ai" and "26ai" are one product.** Oracle renamed Oracle Database 23ai to
> Oracle AI Database 26ai in October 2025, with no change to the architecture
> or the API. In `23.26.2.0.0` the **23** is the codebase and the **26** is the
> year of the release update. In this document "23ai+" means "codebase 23 and
> later". [`04-testing.md`](04-testing.md) §2 has the numbering.

The 23 codebase can grant a privilege on one schema:

```sql
GRANT SELECT ANY TABLE ON SCHEMA hr TO analyst;
```

This limits an `ANY` privilege to the objects of one schema, including objects
created later. A grant of that shape would let the tool hold a narrow privilege.
It does not extend to `ALTER USER`. These statements ran in one session, and
each comment shows the result:

```sql
-- CONTROL: a documented schema privilege, on the same database, same session
GRANT SELECT ANY TABLE ON SCHEMA orders_app TO sopuli_svc;
-- succeeded; appears in DBA_SCHEMA_PRIVS as SELECT ANY TABLE

GRANT ALTER USER ON SCHEMA orders_app TO sopuli_svc;
--                 *
-- ORA-00990: missing or invalid privilege

GRANT ALTER ANY USER ON SCHEMA orders_app TO sopuli_svc;   -- ORA-00990
GRANT ALTER USER ON SCHEMA orders_app TO sopuli_svc CONTAINER=CURRENT;  -- ORA-00990

SELECT privilege FROM dba_schema_privs WHERE grantee = 'SOPULI_SVC';
-- SELECT ANY TABLE   <- only the control; nothing from the ALTER USER attempts
```

**The control makes the result conclusive.** `ORA-00990` alone could mean that
schema privileges are missing, unlicensed or unsupported on this release. The
control grant succeeded in the same session, so the feature works, and the
refusal is specific to `ALTER USER`. `DBA_SCHEMA_PRIVS` shows that nothing from
the refused grants was partly applied.

Two reasons make the result general, not one observation:

1. Schema privileges cover objects inside a schema: tables, views, sequences,
   procedures. `ALTER USER` acts on an account, which is not an object in a
   schema. Oracle's documented examples are all of the first kind:
   `SELECT/INSERT/UPDATE/DELETE ANY TABLE`, `SELECT ANY SEQUENCE`,
   `EXECUTE ANY PROCEDURE`.
2. `ALTER USER` is not an `ANY` privilege, so it has no schema-scoped syntax.
   `ORA-00990` says exactly that.

Oracle lists the privileges that schema privileges exclude in *Configuring
Privilege and Role Authorization*.

**Consequences.** Nothing in §1 changes. Schema privileges offer no narrower
grant, so they are no reason to revisit the decision against a definer-rights
package. Its one remaining trigger is the unattended runner in §6
([ADR-001](../decisions/adr-001-privilege-model.md)). And no server-side
setting limits which accounts the service account can reach, so §4's client-side
guardrails do all of that work.

The probe stays as a regression check. A later release could add `ALTER USER`
to the schema privileges, and that would matter (`04-testing.md` §5).

### Non-CDB, or a single PDB with local users

This is the grant set for a local service account:

```sql
CREATE USER sopuli_svc IDENTIFIED BY "…" DEFAULT TABLESPACE users;

GRANT CREATE SESSION TO sopuli_svc;
GRANT ALTER USER     TO sopuli_svc;

-- dictionary reads
GRANT SELECT ON SYS.DBA_USERS      TO sopuli_svc;
GRANT SELECT ON SYS.DBA_PROFILES   TO sopuli_svc;
GRANT SELECT ON SYS.DBA_ROLE_PRIVS TO sopuli_svc;
GRANT SELECT ON SYS.DBA_ROLES      TO sopuli_svc;
GRANT SELECT ON SYS.V_$DATABASE    TO sopuli_svc;
GRANT SELECT ON SYS.V_$INSTANCE    TO sopuli_svc;
```

`SELECT_CATALOG_ROLE` covers all six dictionary reads in one grant (read from
`DBA_TAB_PRIVS` on 26ai 23.26.2.0.0). You may use it instead. It reaches the
`DBA_*` and `V$` views, but not base tables such as `SYS.USER$`. The explicit
list is the default because a privilege review can read it at a glance.

**Run these as `SYS`, not as `SYSTEM`.** On 26ai 23.26.2.0.0, every
`GRANT SELECT ON SYS.…` above fails with `ORA-01031: insufficient privileges`
when `SYSTEM` issues it, while `CREATE USER` and the two system privileges
succeed. The result is a service account that connects and can rotate, but
reads nothing. Its capability probes then report every capability absent, which
looks like a broken probe. Nothing in the statements says who must issue them.

Each dictionary read has a consumer, and a missing grant is never read as an
empty answer.

- **`V$INSTANCE`** gives the release twice, in one query.
  `scope.db_version` is `VERSION`. Since 18c that column holds only the base
  release: 19.3.0.0.0 reports `19.0.0.0.0`, and 23.26.3.0.0 reports
  `23.0.0.0.0`. `scope.db_release` is `VERSION_FULL`, the full release, such
  as `23.26.3.0.0`. Oracle's reference dates `VERSION_FULL` from 18c. A
  release without it answers `ORA-00904`, and the driver then reads `VERSION`
  alone, which before 18c is the full release, such as `12.2.0.1.0`, and gives
  it as both. The tool has not read a release before 18c this way yet. Only
  `ORA-00904` falls back. A refused `V$INSTANCE` leaves both empty and is not
  asked again. `doctor --output json` shows `db_release`, and the `report`
  head lines show it, or `db_version` where it is empty. Only the
  password-limit floor in `driver/oracle/limits.py` uses a release to decide
  anything. It reads `db_version` and compares the first two parts only.

- **`DBA_ROLE_PRIVS`** is what guardrail 4 reads (§4). Check 4 refuses an
  account that holds `DBA`, `PDB_DBA`, `CDB_DBA` or `AUDIT_ADMIN`, and this view
  is the only place to see another account's roles. An empty role set means "this
  account holds none of them", which passes the check. So a missing grant would
  turn the check into a silent pass. The driver refuses to describe an account
  whose roles it cannot read (`RolesUnreadableError`) and names this grant. A
  capability probe that cannot be answered follows the same rule: it raises, and
  does not report the capability absent. Only a refused grant (`ORA-00942`,
  `ORA-01031`, `ORA-41900`) is reported this way, with the server's code and
  message. Any other failure is reported as itself, because a grant does not fix
  a dropped connection.
- **`DBA_USERS`** follows the same rule. Here "no row" means the account does not
  exist, so an unreadable view would report `ACCOUNT_MISSING` for every account.
  Instead `creds status` reports `ERROR` with category `authorization`,
  `ORA-00942` and a hint that names this grant, and exits 1. `ORA-00904` is the
  one code that narrows the query instead, because a missing column is how the
  driver finds the shape of a release's `DBA_USERS`.
- **`DBA_ROLES`** is not read by UC-1. It is the only place that says whether a
  role exists, and UC-2 §2 depends on that. A `role:` predicate that names no
  role is a misspelling and is refused. A predicate that names a real role that
  nobody holds is a true empty answer.

  An install that lacks this grant still works for everything except role
  predicates. `role_lookup` is a probed capability (P1), so `account list`,
  `account suspend`, `account expire-password` and `account reset-password`
  refuse a role predicate at plan time, with exit 5, naming the capability, the
  target and this grant ([#1603](../decisions/log.md#1603)). It is not one of
  the required reads that `doctor --check-privileges` audits (§3). The
  pre-flight in `creds apply` and `creds rotate` blocks on a missing required
  read, and making this one required would stop older installs from rotating,
  for a grant that only UC-2's role predicates use. `doctor` shows it as the
  capability `role_lookup`, absent.

**A role-granted `ALTER USER` reads as absent.** The capability `common_users` is
probed through `USER_SYS_PRIVS`, which shows direct grants only. An account that
holds `ALTER USER` through a role, as `SYSTEM` does, reports the capability
absent and is refused at plan time. The grant above is direct, so a correctly
installed service account never hits this. The other views are worse:

- `DBA_SYS_PRIVS` is not readable with this grant set at all.
- `SESSION_PRIVS` sees role-derived privileges but has no `COMMON` column, so it
  would report a local `ALTER USER` as enough. An over-reported capability fails
  in the middle of a rotation instead of before it.

### CDB with common users — one grant covers every container

This is the grant set for a common service account, run in `CDB$ROOT`:

```sql
-- in CDB$ROOT
CREATE USER c##sopuli_svc IDENTIFIED BY "…" CONTAINER=ALL;

GRANT CREATE SESSION TO c##sopuli_svc CONTAINER=ALL;
GRANT ALTER USER     TO c##sopuli_svc CONTAINER=ALL;
GRANT SELECT ON SYS.DBA_USERS      TO c##sopuli_svc CONTAINER=ALL;
GRANT SELECT ON SYS.DBA_PROFILES   TO c##sopuli_svc CONTAINER=ALL;
GRANT SELECT ON SYS.DBA_ROLE_PRIVS TO c##sopuli_svc CONTAINER=ALL;
GRANT SELECT ON SYS.DBA_ROLES      TO c##sopuli_svc CONTAINER=ALL;
GRANT SELECT ON SYS.V_$DATABASE  TO c##sopuli_svc CONTAINER=ALL;
GRANT SELECT ON SYS.V_$INSTANCE  TO c##sopuli_svc CONTAINER=ALL;
GRANT SELECT ON SYS.V_$PDBS      TO c##sopuli_svc;   -- root only
```

One set of statements covers every PDB, and a new PDB inherits it. A package
would need an install in each PDB, repeated on every plug-in and clone.

The tool needs no `SET CONTAINER`. It opens one connection per target, to the
PDB's own service, and never switches container inside a session. So a target
that cannot be reached fails on its own, and the grant set stays small.
`00_install.sql` can still grant it (`grant_set_container`) for a site whose
other tools need it.

A `CONTAINER=ALL` clause on `ALTER USER` is legal only in a session in
`CDB$ROOT`. §4 *Statement construction* says when the tool adds it.

### Choosing common vs per-PDB local

The tool supports both. The choice is about how far one stolen credential
reaches, not about what the tool can do.

| | one common `C##SOPULI_SVC` | a local `SOPULI_SVC` per PDB |
|---|---|---|
| Install effort | one grant set | N grant sets |
| New PDB | inherits automatically | needs provisioning |
| Reach of one stolen credential | every PDB in the CDB | that one PDB |
| Credentials to store in the vault | one | N |
| Fits | one team owns the whole CDB | PDBs owned by different teams or tenants |

Use a common user when one DBA team owns the CDB, which is the usual case. Use
local users when different teams own the PDBs. The isolation is then worth the
extra provisioning, and the config already models each target on its own.
[P1](../decisions/log.md#p1) records the decision.

### Autonomous Database — PDB mode, as `ADMIN`, and no `SYS.USER$`

An Autonomous Database (ADB) is a PDB with a generated container name, a long
prefix and the database name, such as `G…_ACMEDB`. Its most privileged account
is `ADMIN`, which is not `SYSDBA`.

**`00_install.sql` runs unchanged on ADB in PDB mode, as `ADMIN`.** The mode
check accepts the generated name, every grant in the base set succeeds, and the
report's over-grant query is empty. `doctor --check-privileges` then reports
only the optional grants as missing. Use ADB's tablespace, `DATA`, as the third
argument. [`../measurements.md`](../measurements.md) has the run.

ADB takes some things away for good:

- **No `SYS.USER$`.** `ADMIN` gets `ORA-00942` on it, so `grant_user_dollar=Y`
  has nothing to grant. So ADB has no `check --method hash`, no `LCOUNT` guard,
  and `doctor` reports `offline_verify_available: false`. The driver detects ADB
  from `SYS_CONTEXT('USERENV','CLOUD_SERVICE')`, which needs no grant. On ADB it
  names the workload, such as `OLTP`. Elsewhere it is NULL, or `ORA-02003` on
  11.2, and the driver reads both as "not ADB". The driver's refusal says that
  no account on ADB can read `SYS.USER$`, and does not advise a grant. An
  explicit `check --method hash` or `both` is refused in those words, at plan
  time. `PASSWORD_CHANGE_DATE` exists on ADB, so the `PTIME` fallback is not
  needed.
- **`DEFAULT` is ADB's own profile**, and every created user gets it. It sets
  `PASSWORD_VERIFY_FUNCTION CLOUD_VERIFY_FUNCTION`, `PASSWORD_REUSE_MAX 4`,
  `PASSWORD_REUSE_TIME 1` and `PASSWORD_ROLLOVER_TIME 0`. The tool reports the
  verify function as `SOPULI-W016`. It refused a ten-character password with
  `ORA-28003` and accepted forty characters. So the 30-character limit in ADB's
  rules for `ADMIN`'s own password did not apply to a created user. The reuse
  limits make UC-1 §8's rollback fail with `ORA-28007`, which the rollback
  reports as `SOPULI-W028`. On ADB the way back is a rollover window, from a
  profile that `ADMIN` can create.
- **No retention result either way.** `02_password_leak_probe.sql` is gate 2's
  evidence (`04-testing.md` §6). It sweeps `V$SQLSTATS`, the OS audit files and
  the trace directory as `SYSDBA`. ADB has no `SYSDBA` and no OS access, so the
  sweep cannot run there. Its `SYSDBA` positions do not apply to ADB; they are
  not merely unrun. Do not carry 26ai Free's result over to ADB because both are
  26ai.
- **`db_release` has not been read on ADB yet.** `db_version` there is
  `23.0.0.0.0`, the base release, as on every 18c and later (§2, the
  dictionary reads).
- **Not tried:** whether `ADMIN` can grant `SELECT ON SYS.V_$PWFILE_USERS` (§4
  check 3), and whether `01_audit_policy.sql` runs on ADB, where unified auditing
  is on by default.

### `check`'s default method, and the optional `SYS.USER$` grant

`check` uses `--method login` by default, always. It never needs `SYS.USER$`.
The default path is a login attempt plus UC-1 §7's mitigations: never retry,
reset on success, and report `ACCOUNT_STATUS`. All of it runs on the base grant
set. [P2](../decisions/log.md#p2) records the decision.

The grant on `SYS.USER$` is optional. `sql/oracle/00_install.sql` makes it only
when `grant_user_dollar` is `Y`, and the default is `N`:

```sql
GRANT READ ON SYS.USER$ TO sopuli_svc;   -- or c##sopuli_svc CONTAINER=ALL
```

It is `READ`, not `SELECT` ([#1514](../decisions/log.md#1514)). The tool only
selects from `SYS.USER$`, and `READ` refuses `SELECT … FOR UPDATE`, which
through `SELECT` lets the tool account hold up an account's logins (below).
The script grants `READ` where `SYSTEM_PRIVILEGE_MAP` has `READ ANY TABLE`,
which came with the `READ` object privilege in 12.1.0.2, and `SELECT` on 11.2
and 12.1.0.1. Where it grants `READ`, it then revokes a `SELECT ON SYS.USER$`
the account holds in that container, so running the script again moves an
older install to `READ`. In `COMMON` mode it revokes a common grant with
`CONTAINER=ALL` and a grant local to the root without it. It leaves three
kinds of `SELECT` grant, names each, and does not fail: one another grantor
made, which only that grantor can revoke (`ORA-01927`); in `COMMON` mode, one
made locally inside a PDB, which it names by PDB; and in `PDB` mode, a common
one, which only the root can revoke. The tool probes the read, so either
grant gives the same capability.

When the grant is present, the tool probes it as a capability at plan time
(invariant 3) and uses it for these things:

- **The `LCOUNT` guard.** It refuses a login attempt within `--lockout-margin`
  of the account's `FAILED_LOGIN_ATTEMPTS` limit (UC-1 §7 mitigation 2). This is
  the one place where the grant changes behaviour. Without it, `--method login`
  still runs on UC-1 §7's other mitigations (1, 3 and 6), and `check` says
  plainly that the guard is absent.
- **`check --method hash`.** See below.
- **The password change date, where `DBA_USERS` has no column for it.**
  `DBA_USERS.PASSWORD_CHANGE_DATE` exists from 19c, and is absent on 18c, 12.2
  and 11.2. Where it is absent, `SELECT PTIME FROM SYS.USER$` gives the same
  value; it equals the column to the second on the releases that have both. The
  value is for display only: `creds status`'s `DB_PW_CHANGED` and the run
  document's `password_age_days`. The driver never reads `PTIME` where the column
  exists. Without the grant the date is absent, and `SOPULI-W021` says so.
- **The wording of a reset's refusal of a `LOCKED` account** (UC-2 §5,
  [#1454](../decisions/log.md#1454)). Under a `PASSWORD_LOCK_TIME` of
  `UNLIMITED` that the profile sets itself, an `LCOUNT` at the profile's own
  `FAILED_LOGIN_ATTEMPTS` makes the refusal say that failed logins may have set
  the lock. A common account, in any container, an account whose `COMMON`
  cannot be read (11.2 has no such column), a limit the profile takes from
  `DEFAULT`, or a read that fails gives the wording without the count. The
  reset refuses either way.

**Why the grant is optional.** It exposes every password verifier in the
database. An account that holds `ALTER USER` can already set any password, so
reading the verifiers adds little to what it can do in the database. But
verifiers can be attacked offline: a stolen copy is useful to an attacker who
never touches the database again. A site makes that trade, not the tool.
The grant also exposes the verifiers to every account with the `DBA` role,
through a view in the tool account's schema, `READ` as much as `SELECT`
(below, under `23_lcount_view_probe.sql`).

The tool offers no narrower grant. One was measured and not adopted; the
reasons are in [#124](../decisions/log.md#124). On the release measured, a
narrower source of `LCOUNT` exists. The Data Pump metadata view `SYS.KU$_USER_VIEW` is granted to `PUBLIC`.
To a session with `SELECT_CATALOG_ROLE` enabled, it shows every user's `LCOUNT`
and `PTIME`, and they equal the values in `SYS.USER$`. It masks the verifiers:
`SPARE4` is one space on every row, and `SPARE4_12` is NULL. `PASSWORD` is NULL
too, but it is NULL in `SYS.USER$` as well, since no account in the run had a
10G verifier, so the run does not show that the view masks it.
`sql/oracle/16_lcount_grant_probe.sql` measured it, and
[`../measurements.md`](../measurements.md) has the run. The run also showed:

- **The role must be enabled in the session.** With no role, or after
  `SET ROLE NONE`, the view returns no rows, not even the reader's own.
- **`EXP_FULL_DATABASE` does not unmask the verifiers** in a SQL session. The
  blog post that suggested the view says it does.
- **A grant on `SYS.USER$` does unmask them.** The view shows the verifiers to
  a session that holds the role and also a direct `SELECT` grant on
  `SYS.USER$`. So the role hides the verifiers only from an account that does
  not also hold that grant. The view's own check, which the audit trail
  records, also accepts `READ`, and a grant held through an enabled role. The
  run did not try either.
- **`SYS.KU$_USER_BASE_VIEW` does not exist** on that release.
- **A common account's failed logins in a PDB count in `CDB$ROOT`.** After four
  failed logins in the root and two in the PDB, `SYS.USER$` holds `LCOUNT` 6 in
  the root and 0 in the PDB. Read in the PDB, by either route, the common
  account's `LCOUNT` is 0, and its `PTIME` in the view is NULL. So the
  `LCOUNT` guard does not see a common account's failed logins on a PDB target.
  It reports itself as unavailable for such an account, and reads neither the
  count nor the limit ([#1122](../decisions/log.md#1122)).
  `sql/oracle/17_common_lcount_probe.sql` measured the rest on
  23.26.3.0.0, 21.3.0.0.0 and 18.4.0.0.0, with the same results on each:
  - The root's count is the only one. Failed logins in the root and in the PDB
    add to it, and a good login in the PDB resets it.
  - It locks the account in every container, on the limit of the profile the
    account has in the root. A profile given to the account in the PDB does
    not apply, with a lower limit or a higher one, though the PDB's
    `DBA_USERS.PROFILE` names it. So on a PDB target the guard reads the
    limit from a profile that may not apply, as well as a count of 0.
  - In the PDB, the locked account's `ACCOUNT_STATUS` is `OPEN`. So UC-1 §7
    mitigation 6 does not see the lock either. A login with the right or a
    wrong password gets `ORA-28000`, so the login still shows that the
    account is locked.
  - A session in the PDB does not read the root's count through `SYS.USER$`,
    `CONTAINERS(SYS.USER$)`, `CDB_USERS` or `DBA_USERS`: each shows only the
    PDB's row. A common account that holds `SET CONTAINER` and
    `SELECT ON SYS.USER$` with `CONTAINER = ALL` reads it after
    `ALTER SESSION SET CONTAINER = CDB$ROOT`. A database link, the `V$` views
    and `KU$_USER_VIEW` were not tried.
- **A common account's verifiers are held in `CDB$ROOT`, not in a PDB.**
  `sql/oracle/18_common_spare4_probe.sql` measured it on 23.26.3.0.0,
  21.3.0.0.0 and 18.4.0.0.0, twice on each, with the same results:
  - In the PDB, the account's `SPARE4` is `S:` and 60 blanks, then `T:` and
    160 blanks. It has the shape of a real value and no hex digit. The root's
    is a real `S:` and `T:`, and a local account in the PDB has real ones too.
  - `ALTER USER ... IDENTIFIED BY` in the root changes the root's `SPARE4` and
    leaves the PDB's as it was. The new password logs in to the PDB, and the
    old one gets `ORA-01017`. So the PDB's row is not what authenticates.
  - In the PDB, the same statement gets `ORA-65066`.

  So `--method hash` refuses a common account on a PDB target
  (`verifier_container`), naming the container
  ([#1126](../decisions/log.md#1126)).
- **A read through the view is not quieter in the audit trail.** Under a unified
  audit policy on `SELECT ON SYS.USER$`, one read of one row through the view
  leaves six `USER$` rows under the reader's name, with the reader's statement.
  With the role it leaves 74 more, for the recursive statement that checks the
  grant. A direct read leaves one row. The policy name is the same on both, so
  `SQL_TEXT` tells them apart: it is the statement on the view, or the
  recursive check.
- **`SELECT_CATALOG_ROLE` is broad.** It holds 5663 object grants on that
  release. It hides the verifiers, but it shows the account much of the data
  dictionary. `00_install.sql` grants explicit views instead of the role for
  that reason.

The view is not documented by Oracle, and other releases are not measured.

A third source was measured (#1511): a view that a DBA creates over
`SYS.USER$`'s `NAME` and `LCOUNT` alone, and grants to the tool account. The
tool does not read such a view.
`sql/oracle/23_lcount_view_probe.sql` measured it on 23.26.3.0.0:

- **The tool account reads the count and nothing else.** The view has one
  row per row of `DBA_USERS`, and its `LCOUNT` equals the one in `SYS.USER$`.
  A column the view does not have gets `ORA-00904`.
- **It needs `SYS`.** The view goes in `SYS`'s schema, or in a schema that
  `SYS` grants `SELECT` or `READ` on `SYS.USER$` `WITH GRANT OPTION`.
  Without the grant option, the view is created and granted, and the tool
  account's read gets `ORA-41900`. An account with the `DBA` role gets
  `ORA-41904` when it creates the view, and `ORA-01031` when it grants
  `SYS.USER$` to an owner: `SELECT` with or without the grant option, and
  `READ` with it. Whether an owner that holds the grant option can pass the
  grant on to another schema was not tried. ADB was not
  tried. Its `ADMIN` is not `SYS`, and gets `ORA-00942` on `SYS.USER$` (see
  above), so ADB is not expected to allow the view either.
- **What the tool account gets when the view is not usable.** A view that
  does not exist and a view it has no grant on both get `ORA-00942`. When the
  owner loses its grant on `SYS.USER$`, the read gets `ORA-04063`, and it
  works again when the grant comes back.
- **A `SELECT` grant lets its holder hold up logins.** Through `SELECT` on
  the view, or on `SYS.USER$` itself, `SELECT … FOR UPDATE` locks a row of
  `SYS.USER$`. Until the lock ends, a login to that account, with a right or
  a wrong password, and `ALTER USER` on it, wait. `READ` refuses `FOR UPDATE` with `ORA-41900` or `ORA-01031`,
  and still reads `LCOUNT`.
- **A grant on `SYS.USER$` outside `SYS` shows the verifiers to the `DBA`
  role.** The `DBA` role cannot read `SYS.USER$`. But an account with `CREATE
  ANY VIEW` and `SELECT ANY TABLE`, as the `DBA` role has, can create a view
  over `SPARE4` in any schema outside `SYS` that holds a grant on
  `SYS.USER$`, and read the verifiers through it. That includes the tool
  account's schema under `grant_user_dollar=Y`, and a view owner's schema,
  with `SELECT` or `READ`. In `SYS`'s schema it gets `ORA-01031`.
- **A read through the view leaves two audit rows** under a policy on both
  objects: one for the view and one for `SYS.USER$`.

#### Hash mode

`check --method hash` compares the vault's password with the account's stored
`T:` (12C, PBKDF2-SHA512) verifier. The tool regenerates the verifier
client-side. Reading the stored one needs `READ ON SYS.USER$`, because it is in
`SPARE4`. So hash mode needs the grant, although the derivation does not.

The layout, the derivation and the rules for a missing verifier are measured.
[`../measurements.md`](../measurements.md) lists the releases, and 12.1 is not
among them. `docs/README.md` §*Verify before implementing* has the entry
`t-verifier`.

**The layout.** `SPARE4` is `S:<60 hex>;T:<160 hex>` on every release measured
from 12.2 on, and `S:<60 hex>` alone on 11g. No release has an `H:` in `SPARE4`.
11g's 10G verifier is in `USER$.PASSWORD`.

- `T:` is a 64-byte digest followed by a 16-byte salt.
- `S:` is a 20-byte digest followed by a 10-byte salt.

The salt offsets are measured, not assumed: the `AUTH_VFR_DATA` that a traced
logon receives equals those trailing bytes. `SPARE4` does not store the
iteration count. The server sends `AUTH_PBKDF2_VGEN_COUNT` = 4096 at logon. On
19.32.0.0.0 the logon could not be read, because the DB system requires Native
Network Encryption (NNE) and the client trace shows no `AUTH_` key. There the
count is shown only by the reproduction succeeding with 4096.

Every `ALTER USER` draws a fresh salt, even one that sets the same password. So
a stored verifier can be compared only by regenerating it from its own salt.
`sql/oracle/05_verifier_layout_probe.sql` has the field table and the
normalisation notes.

**The derivation.** The stored `T:` digest regenerates byte for byte from the
password:

```
salt   = the last 16 bytes of the T: blob (its 32 trailing hex characters)
inter  = PBKDF2-HMAC-SHA512(password_utf8, salt || b"AUTH_PBKDF2_SPEEDY_KEY", 4096, 64)
digest = SHA-512(inter || salt)                # the 64-byte / 128-hex head of the blob
```

- The password is the raw UTF-8, with no case folding and no normalisation. A
  non-ASCII password reproduces unchanged.
- "The password" is the one the database holds, after conversion to its
  character set. On 12.2's WE8DEC image, `Ω` does not survive the conversion:
  the account's password became `…¿9`, and the verifier reproduced from the
  UTF-8 of that string. On AL32UTF8 the two strings are the same. The tool
  cannot reach this case, because `limits.py` measures a set with unmapped
  characters, such as WE8DEC, in ASCII. But hash mode must not assume that the
  vault's string is the one the database hashed.
- A 128-byte password reproduces on 26ai. Releases before the 23 codebase reject
  more than 30 bytes at the DDL (unverified: password-byte-limit).
- 4096 is the count the server sends at logon, not a value in `SPARE4`. A
  release that sends another count would not reproduce. That is why each
  release must be measured, not assumed.

`sql/oracle/06_verifier_reproduce.py` is the reference derivation, and
`06_verifier_reproduce.sql` is the probe.

**The rollover window holds two 12C verifiers.** During a gradual rollover,
`SPARE4` holds `T:` for the previous password and `t:` for the current one.
They share one salt, and a `V:` marker that is not a verifier sits beside them.
After the window, `T:` is the new password. Releases from 21c have the feature,
and 19c has it from 19.12; 18c, 19.3 and 12.2 do not. So `check` reports
`ROLLOVER_ACTIVE` when an account has two 12C verifiers. `--include-previous`
tells the current one from the previous one by which prefix the vault value
reproduces, never by drift.

**Accounts with several verifiers, and accounts with no `T:`.** The comparison
uses the 12C `T:` verifier and nothing else.

- An account can hold three verifiers (`PASSWORD_VERSIONS = 10G 11G 12C`). The
  10G verifier is then in `SYS.USER$.PASSWORD`, a different column, and `SPARE4`
  is the same `S:;T:` pair. `T:` is at the same offset and reproduces byte for
  byte. So older verifiers change nothing about reading or deriving `T:`.
- 10G and 11G are never a fallback. 10G is unsalted, case-insensitive DES, and
  11G (`S:`) is SHA-1. Comparing either would report a weaker check than
  `--method login` already gives.
- When an account has no `T:`, hash mode has nothing to compare. This is 11g,
  where `PASSWORD_VERSIONS` is `10G 11G` and `SPARE4` is `S:` alone, or any
  account whose `PASSWORD_VERSIONS` lacks `12C`. Hash mode then fails at plan
  time and names the capability and the target (invariant 4). It never fails
  with a generic error mid-run, and never falls back to a weaker verifier. For
  the same reason, `both` never falls back to `login` alone.
- **The gate is a capability, not a version** (invariant 3, P1): a readable `T:`
  verifier exists for this account. That is two conditions. The session-level
  grant (`OFFLINE_VERIFY`) makes `SPARE4` readable at all. The account's
  `PASSWORD_VERSIONS` says whether it has a `12C` verifier to read. The driver
  queries both and never infers them from the release: a server from 12.1 on can
  still hold an account with no `12C` verifier.
- The 23 codebase has dropped the 10G verifier. Even at
  `ALLOWED_LOGON_VERSION_SERVER = 8`, a new 26ai account is `11G 12C`. So 10G and
  12C occur together only on 12.1 to 19c. Nothing depends on this; it is written
  here so that nobody assumes 10G handling on the newest targets.
- On 19.3 and 12.2, a new account is `11G 12C` by default, with `S:` and `T:` in
  `SPARE4` and no 10G hash. With `ALLOWED_LOGON_VERSION_SERVER = 11` it is
  `10G 11G 12C`, and the 10G hash is in `SYS.USER$.PASSWORD`. So 10G and 12C
  occur together on 19c only where a site lowered the logon version.

To make a three-verifier account for a maintainer re-run, add
`SQLNET.ALLOWED_LOGON_VERSION_SERVER = 8` to the server's `sqlnet.ora`
(`$ORACLE_HOME/network/admin/sqlnet.ora`), then run `CREATE USER … IDENTIFIED BY
…`. `PASSWORD_VERSIONS` then reads `10G 11G 12C`. Restore the file afterwards.
It is not a public probe, because it changes the server's configuration.

- On 19.3 and 12.2 no restart was needed: a new `SYSDBA` session read the
  edited file.
- On 18c the recipe included a restart. Whether the restart was needed was not
  tested.
- On 26ai the recipe does not produce a 10G verifier.
- On 12.2's image, the server's `sqlnet.ora` is in `$ORACLE_HOME/admin/ORCLCDB`,
  its `TNS_ADMIN`.

**What the driver does.** `verify_password(method="hash")` reads `SPARE4`, binds
the account name and nothing else, and compares in
`src/sopuli/driver/oracle/verifier.py`. It refuses, and names the target, when:

- the session cannot read `SYS.USER$` (`offline_verify`);
- the row read cannot be shown to hold the account's verifiers: the account
  is common and the target is not `CDB$ROOT`, so the row holds a placeholder,
  or the container or the account's `COMMON` column could not be read
  (`verifier_container`, §2);
- the account has no `12C` verifier (`verifier_12c`);
- a `T:` or `t:` token is not the measured 160 hex characters
  (`verifier_12c_format`);
- the database character set cannot hold the vault value exactly
  (`verifier_charset`). The server then hashed a converted copy, as in the WE8DEC
  case above, and a mismatch would be false drift.

During a rollover window it reports which of the two verifiers the password
reproduced. `verify_password(method="both")` compares first, and logs in only
when the comparison passed, so a mismatch uses up no login attempts.
`require_verifier` makes every one of those refusals without comparing
anything, so a caller can refuse at plan time. On ADB the `offline_verify`
refusal says that no account there can read `SYS.USER$`, and does not advise a
grant.

`creds check --method hash|both` asks every target `require_verifier` before it
checks any account. So each refusal is exit 5 at plan time, naming the target,
with the capability in `error.target_capability` and the account in the hint.

If the derivation failed on a release not yet read, both non-login modes would
leave the CLI. `both` is a login plus this comparison, and a `both` that
quietly fell back to `login` would report a stronger check than it ran. The
default, `login` with the optional `LCOUNT` guard, does not depend on hash mode.

**Invariant 14** applies to any server-side form: the verifier is never bound
into a SQL predicate. The comparison here is entirely client-side.

### §4 check 3, and the optional `V$PWFILE_USERS` grant

Guardrail 3 refuses an account that is in the password file. Only
`V$PWFILE_USERS` shows that. The grant is optional, not part of the default
install: decided in #296.

```sql
GRANT SELECT ON SYS.V_$PWFILE_USERS TO sopuli_svc;   -- or c##sopuli_svc CONTAINER=ALL
```

Without the grant, a service account with the base grants gets
`ORA-00942: table or view "SYS"."V_$PWFILE_USERS" does not exist`. That code is
in `ABSENT_CODES`, so the driver answers `None` ("unknown"), never `False`. With
the grant, the driver can read the view from inside a PDB with no further
privilege.

The grant has two consumers:

- guardrail 3, which asks about a target account;
- §3's `SYSDBA` and `SYSOPER` rows in `doctor --check-privileges`, which ask
  about the session's own user.

Neither reads the other's answer.

**Why it stays optional.** Checks 2 and 4 also catch most of the accounts check
3 catches. Making every service account need this grant for the rest is a poor
trade. But the rest exists. An account granted `SYSDBA` inside a PDB appears in
`V$PWFILE_USERS` with its own `CON_ID`, visible from the PDB and from
`CDB$ROOT`. It can still read `ORACLE_MAINTAINED = 'N'` and hold no roles. Such a
site-created account passes checks 2, 4 and 5, and only check 3 refuses it.

**Without the grant, check 3 does not silently pass.** The run reports
`SOPULI-W018`, one warning per target, naming this grant, and carries on.
Refusing on an unread check would refuse every change on every estate installed
as documented. §4 has the reasoning. This is a `creds apply` against a PDB
service account with exactly the base grants:

```
ACCOUNT        TARGET       STATE    DETAIL
acme_web_user  appdb-alpha  IN_SYNC  the vault's password is already accepted; nothing to change

nothing changed

1 note:
  appdb-alpha: guardrail check `password_file` did not run: could not establish whether the account is in the password file -- GRANT SELECT ON SYS.V_$PWFILE_USERS to the service account to enable it (ACME_WEB_USER)
```

With the grant taken, the same run prints no note. With `SYSDBA` granted to
`ACME_WEB_USER` and the view readable, check 3 refuses the account:

```
ACCOUNT        TARGET       STATE    DETAIL
acme_web_user  appdb-alpha  SKIPPED  the account is in the password file
```

**An administrative account can still be on a rollover profile.** 21c makes the
opposite look true. With a profile that sets `PASSWORD_ROLLOVER_TIME`, and a user
on that profile:

| | 26ai 23.26.2.0.0 | 21c XE 21.3.0.0.0 |
|---|---|---|
| `GRANT SYSDBA` to a user on that profile | ok | `ORA-28227: Gradual password rollover is not supported for administrative users.` |
| `GRANT SYSOPER` likewise | ok | `ORA-28227` |
| `GRANT DBA` (the role) likewise | ok | ok |
| `GRANT SYSDBA` first, *then* `ALTER USER ... PROFILE` onto it | ok | **ok** |

The last row matters. 21c enforces the rule on the `GRANT` and not on the
`ALTER USER`, so two statements reach the state it refuses to create directly.
So "in the password file, therefore no rollover window" is not a safe inference
on any release, and the tool does not draw it. Guardrail 3 refuses such an
account outright, so the answer is the same either way. A test fixture must set
the profile limit itself:
`tests/driver/test_oracle_accounts.py::test_a_pdb_local_account_granted_sysdba_appears_in_the_password_file`
is one that does.

### Whether the connection is encrypted, and the optional `V$SESSION_CONNECT_INFO` grant

The tool sends a new password in `ALTER USER ... IDENTIFIED BY "..."`. On an
unencrypted connection the password crosses the network in clear, so `doctor`
reports whether each connection is encrypted, and by what. Two reads answer it,
and neither needs a grant on any release measured
(`sql/oracle/12_connection_encryption_probe.sql`, [measurements](../measurements.md)):

- `SYS_CONTEXT('USERENV', 'NETWORK_PROTOCOL')` is `tcps` on a TLS connection
  and `tcp` on a plain one, with or without NNE.
- `V$SESSION_CONNECT_INFO`, filtered on the session's own SID, has one
  `NETWORK_SERVICE_BANNER` row per network service. With NNE in use, one row
  names the algorithm: `AES256 Encryption service adapter for Linux`, or on
  11.2.0.2.0 `Oracle Advanced Security: AES256 encryption service adapter`. A
  row `Encryption service for Linux` is there on every connection, encrypted or
  not, so it says nothing. On every release measured except 26ai the view also
  shows other sessions, which is why the read filters on the SID.

`PUBLIC` holds `READ` on the view (`SELECT` on 11.2.0.2.0) on every release
measured. The grant matters only where a site has revoked that:

```sql
GRANT SELECT ON SYS.V_$SESSION_CONNECT_INFO TO sopuli_svc;   -- or c##sopuli_svc CONTAINER=ALL
```

`00_install.sql` takes it as parameter 7, `grant_connect_info`, off by default.
Without the view, a plain TCP connection's encryption is `unknown`, never
`none`: the driver reads `ORA-00942`, `ORA-41900` or `ORA-01031` as "could not
look", and `doctor` names this grant. Any other failure reading either value is
`unknown` too, with the server's code and message in the hint. That includes
`ORA-00904`, which no grant fixes. So is a session that finds no row of its own
in the view, since every connection measured has at least one. Only
`safety.require_encryption` branches on this answer: it refuses the target at
plan time with exit 5, or refuses the target's row during the run where the
plan could not reach it, and counts `unknown` as not encrypted. Without it the
answer never stops a run, unlike a failed capability probe. A connection over any transport other than TCP or
TCPS is also `unknown`, because none has been measured.

### Whether a reset is audited, and the optional grant on the audit policy views

An unseen reset records whether the database audits the DBA's routes to acting
as the person (UC-2 §1). To answer, the service account reads two views:
`AUDIT_UNIFIED_ENABLED_POLICIES` and `AUDIT_UNIFIED_POLICIES`. §5 says how it
reads them. In mixed audit mode it also reads `AUDIT_TRAIL` from `V$PARAMETER`.
The grants are optional, not part of the default install: decided in H10 (#591).

This grants `READ` on the two views, and `SELECT` on `V$PARAMETER`. Connect as
`SYS` to run it: `SYSTEM` gets `ORA-01031`.

```sql
GRANT READ ON SYS.AUDIT_UNIFIED_ENABLED_POLICIES TO sopuli_svc;   -- or c##sopuli_svc CONTAINER=ALL
GRANT READ ON SYS.AUDIT_UNIFIED_POLICIES TO sopuli_svc;           -- or c##sopuli_svc CONTAINER=ALL
GRANT SELECT ON SYS.V_$PARAMETER TO sopuli_svc;                   -- or c##sopuli_svc CONTAINER=ALL
```

A database in pure unified mode, such as 26ai, does not need the third grant,
because the check does not read `AUDIT_TRAIL` there. In mixed mode without it,
the service account gets `ORA-00942` on `V$PARAMETER`, on 21.3.0.0.0 and
18.4.0.0.0 (`15_mixed_mode_trail_probe.sql`). The reset then records `audited: unknown` where the policies
cover both actions, and the detail names the grant. The tool cannot rule out
`AUDIT_TRAIL = NONE`, under which those policies record nothing (§5).

For a common service account, run the grants as `SYS` in `CDB$ROOT` with
`CONTAINER=ALL`. The probe measured that a common account granted this way reads
both views in a PDB. For `V$PARAMETER`, `15_mixed_mode_trail_probe.sql`
measured it on 21.3.0.0.0 and 18.4.0.0.0: a common account holding only
`CREATE SESSION` gets `ORA-00942` in XEPDB1, and after the grant in `CDB$ROOT`
with `CONTAINER=ALL` it reads `AUDIT_TRAIL` there.

**Do not grant the `AUDIT_VIEWER` role instead.** It holds the same two grants,
and much more: on 26ai 23.26.2.0.0 it holds 34 object grants, including `READ` on
`UNIFIED_AUDIT_TRAIL`. A service account with the role can read every account's
audit records. Whoever steals its credential can then see what the audit trail
holds about the DBAs, which is the evidence UC-2 §1's guarantee rests on. §3
lists the role.

Without the grants, a service account with the base grants gets
`ORA-00942: table or view "SYS"."AUDIT_UNIFIED_ENABLED_POLICIES" does not
exist`, and the reset records `audited: unknown` with the grant named as the
reason. It never records `false` for policies it could not read. The audit mode
comes from `V$OPTION`, which `PUBLIC` can read. These results are from
`sql/oracle/13_audit_coverage_probe.sql` on 26ai 23.26.2.0.0
([measurements](../measurements.md)).

### What the report commands read, and the optional grants

UC-5's `report` commands read accounts, profiles and privileges
(`../use-cases/uc-05-fleet-reports.md` §8). `sql/oracle/19_report_read_probe.sql`
measured what they can read on 26ai Free 23.26.3.0.0
([measurements](../measurements.md), #1377):

- **The grants above already read four of the views.** An account holding
  them reads `DBA_USERS`, `DBA_PROFILES`, `DBA_ROLE_PRIVS` and `DBA_ROLES`.
  This holds for a local service account and for a common one whose grants
  are made `CONTAINER = ALL`, reading in a PDB.
- **The privilege views need a grant each.** `DBA_SYS_PRIVS`, `DBA_TAB_PRIVS`
  and `DBA_COL_PRIVS` give `ORA-00942: table or view does not exist` until
  `SELECT` on each is granted, and so does `DBA_SCHEMA_PRIVS` on 23ai (probe
  21, `sql/oracle/21_schema_privs_probe.py`, #1389). The grants are `SELECT`
  only. `00_install.sql` makes them as
  parameter 8, `grant_report_reads`, off by default, and grants
  `DBA_SCHEMA_PRIVS` only where `DBA_VIEWS` lists it. No other command reads
  these views, and `doctor` does not probe them.
- **A column grant is in `DBA_COL_PRIVS` only.** `UPDATE` on one column of a
  table has no row in `DBA_TAB_PRIVS`, so a report that reads only
  `DBA_TAB_PRIVS` misses it.
- **Effective privileges come from one recursive query, one row per path.** A
  recursive `WITH` over `DBA_ROLE_PRIVS`, started from the account and from
  `PUBLIC`, and joined to `DBA_TAB_PRIVS` and `DBA_SYS_PRIVS`, reaches every
  object and system privilege the account holds, with the path of roles and
  the first role's `DEFAULT_ROLE`. It returns a row for each path, not for
  each privilege: a privilege granted directly and through two roles came
  back three times. So a report collapses the rows per privilege and object,
  and keeps every path. A role granted to `PUBLIC`, and a system privilege
  held through it, are reached only by starting from `PUBLIC` too.
  `DBA_TAB_PRIVS.TYPE` tells a table from a procedure. For the 8 accounts of an
  almost empty PDB the query returned 144 rows for the accounts and 4874 for
  `PUBLIC`, in about 0.6 seconds, with `PUBLIC`'s rows counted once. A report
  that repeats them for each account multiplies them.
- **A local profile's `DEFAULT` limit resolves through the PDB's `DEFAULT`
  profile.** `DBA_PROFILES` shows `DEFAULT` for each limit a profile inherits.
  For a local profile, a join on `RESOURCE_NAME` to the `DEFAULT` profile
  gives the limit that applies: with the PDB's `DEFAULT` at 2 failed logins, a
  local account on a profile with `DEFAULT` locked at its third.
- **A common profile's `DEFAULT` limit follows the root's `DEFAULT` profile.**
  With the PDB's `DEFAULT` at 2, the same join in the PDB gives 2, yet a local
  account on a common profile with `DEFAULT`, and a common account on it,
  stayed open after three failed logins. With the root's `DEFAULT` at 2
  instead, both were locked at the third. This holds for a local account on
  the common profile too, so it is a property of the profile. A PDB target
  cannot read the root's `DEFAULT` profile.
- **A common account's limits come from its profile in the root.** #1122
  found this with probe 17: a profile given to a common account in the PDB
  does not apply, though the PDB's `DBA_USERS.PROFILE` names it. So a PDB
  target cannot read the limits that apply to a common account either.
- **A PDB does not show a common account's lock or its last password
  change.** Read in a PDB, a locked common account's `ACCOUNT_STATUS` is
  `OPEN`, as #1122 found, and its `DBA_USERS.PASSWORD_CHANGE_DATE` is NULL, as
  its `PTIME` is. Its profile name, and the common profile's own limits, are
  read there.
- **The columns the reports want exist** on that release:
  `PASSWORD_CHANGE_DATE`, `LAST_LOGIN`, `ORACLE_MAINTAINED`, `COMMON` and
  `INHERITED` in `DBA_USERS`, and `COMMON` and `INHERITED` in the profile and
  privilege views. `PASSWORD_CHANGE_DATE` is absent on 18.4.0.0.0,
  12.2.0.1.0 and 11.2.0.2.0 (above), and 11.2.0.2.0 has no
  `ORACLE_MAINTAINED` (§4, check 5). This probe ran on no other release.

**The account survey sends three statements.** UC-5's account report reads
every account on a target through `OracleSession.survey_with_profiles()`
(`src/sopuli/driver/oracle/accounts.py`, `survey_with_profiles`). No
statement names an account, so none binds anything, and none reads a password
or verifier column.

| Statement | Reads | Needs |
|---|---|---|
| every account: `USERNAME`, `ACCOUNT_STATUS`, `PROFILE`, `COMMON`, `ORACLE_MAINTAINED`, `AUTHENTICATION_TYPE` | `DBA_USERS` | the grants above |
| `PASSWORD_LIFE_TIME`, `FAILED_LOGIN_ATTEMPTS` and `PASSWORD_LOCK_TIME` for every profile, as shown, resolved through this container's `DEFAULT` profile, and the profile's `COMMON`. Every profile has these rows, so they also give the target's profile names, which `report accounts` compares with the profiles the config expects (`survey_with_profiles`, #1390) | `DBA_PROFILES` | the grants above |
| `NAME` and `LCOUNT` for every user | `SYS.USER$` | the optional grant; sent only with `offline_verify` |

Where a `personal_accounts:` rule on the target names a `role:`, the report
also makes `account list`'s two reads for it (#1469): whether the role exists,
in `DBA_ROLES`, and its members through any chain, in `DBA_ROLE_PRIVS`.
Without `role_lookup` the role is not resolved, and the report still runs.
Its members show as undeclared, and where the report shows an undeclared
account, `SOPULI-W075` names the role and the grant, once per target and role
(#1478). Without the role's members the tool cannot tell which undeclared
account the role would have admitted, so any undeclared account counts.

On a release that answers `ORA-00904` to `COMMON` or `ORACLE_MAINTAINED`, as
11.2.0.2.0 does, the first two statements are sent again with `NULL` in those
positions, and in place of `AUTHENTICATION_TYPE`: its value `NONE`, for an
account made `NO AUTHENTICATION`, exists from 18c. Then an account is
vendor-maintained when its name is on check 5's list (§4). In a non-CDB no
account is common. In any other container an account named with the `C##`
prefix is taken as common, as the lockout guard does, and every profile is
taken as common.

**A lock somebody set, or a lockout** (#1447). `sql/oracle/22_lock_kind_probe.sql`
measured, on 23.26.3.0.0, what each kind of lock reads ([the
matrix](../measurements.md)):

- a lockout after failed logins reads `LOCKED(TIMED)` and `SYS.USER$.ASTATUS`
  4 under a finite `PASSWORD_LOCK_TIME`;
- under `UNLIMITED` it reads `LOCKED` and `ASTATUS` 8, the same as after
  `ACCOUNT LOCK`. Only `LCOUNT` differs;
- a lock somebody set after failed logins below the limit keeps the count;
- a locked account does not count failed logins: a login to it gets
  `ORA-28000`, with any password, and `LCOUNT` stays as it was;
- raising `FAILED_LOGIN_ATTEMPTS` after a lockout leaves the account `LOCKED`,
  with its count now below the limit;
- an account made `NO AUTHENTICATION` reads `ACCOUNT_STATUS` `OPEN` and
  `AUTHENTICATION_TYPE` `NONE`, and a login with a password gets `ORA-01017`.

So under `UNLIMITED`, and where the profile's lock time cannot be read, the
survey takes a `LOCKED` account whose `LCOUNT` has reached the profile's
`FAILED_LOGIN_ATTEMPTS` as a lockout, and cannot say which it is where it has no
count. The count is compared with the limit the profile has now. A lockout
whose profile's limit was raised afterwards reads as a lock somebody set, and
a lock somebody set after failed logins reads as a lockout once the limit is
lowered to the count or below, or the account moves to such a profile.
`NO AUTHENTICATION` stops a login with a password, not a proxy login: a user
granted `CONNECT THROUGH` the account can still connect as it. The survey does
not read proxy grants.

The survey reports a value as unreadable, with a reason, where the findings
above say a container cannot read it. It never reports the value the container
shows instead. In any container but `CDB$ROOT` or a non-CDB:

- a common account's lock, both limits and failed-login count are unreadable;
- a limit that a common profile leaves at `DEFAULT` is unreadable, for local
  accounts too.

In an application container, where these values are kept was not measured, and
the reasons say so.

Without the optional grant every failed-login count is unreadable, and the
reason names the grant. A limit that is not a whole number, such as a
`PASSWORD_LIFE_TIME` of a fraction of a day, is unreadable too, and the reason
gives the value.

**The privilege survey sends one statement per view for each 250 grantees.**
UC-5's privilege report reads the surveyed accounts' grants through
`OracleSession.survey_privileges()` (`src/sopuli/driver/oracle/grants.py`).
A view once refused, or found missing, is not asked again.
`PUBLIC` is a grantee only when the caller asks, and then once. Each statement
is anchored on `grantee IN (:g0, :g1, …)`, binds the grantees' names and
nothing else, and gives each row its grantee. None reads a password or verifier
column.

Oracle refuses an `IN` list of more than 1,000 (`ORA-01795`). The survey
binds 250, because the first parse of a statement grows faster than its list:
with a cold shared pool, a large target is surveyed faster in chunks of 250
than of 1,000. Probe 20 (`sql/oracle/20_grant_chunk_probe.py`) timed one
grantee per statement and chunks of 100, 250 and 1,000, which all returned the
same rows. [`measurements.md`](../measurements.md) has the times.

| Statement | Reads | Needs |
|---|---|---|
| the roles granted directly, with `ADMIN_OPTION`, `DEFAULT_ROLE` and the role's `AUTHENTICATION_TYPE` | `DBA_ROLE_PRIVS`, and `DBA_ROLES` with `role_lookup` | the grants above |
| system privileges, direct and through every role, one row per path | `DBA_SYS_PRIVS` | `grant_report_reads` |
| object privileges, the same way, with `TYPE` and `GRANTABLE` | `DBA_TAB_PRIVS` | `grant_report_reads` |
| column privileges, the same way | `DBA_COL_PRIVS` | `grant_report_reads` |
| schema privileges (23ai), the same way, with `SCHEMA` and `ADMIN_OPTION` | `DBA_SCHEMA_PRIVS` | `grant_report_reads` |

Before these, the privilege report surveys the accounts as `report accounts`
does, with the two reads for a personal rule's `role:` (#1469), so each
account has the same kind in both reports.

The last four each start with the recursive `WITH` the probe measured. A
`CYCLE` clause stops it if a role is reached again, though Oracle refuses a
circular grant (`ORA-01934`). The role path is joined with `CHR(0)`, which no
identifier can contain. On a release that answers `ORA-00904` to
`DBA_TAB_PRIVS.TYPE`, the object type is `NULL`. On one that answers it to
`DBA_ROLES.AUTHENTICATION_TYPE`, `PASSWORD_REQUIRED` is read instead, with
`YES` and `NO` given as `PASSWORD` and `NONE`. Neither fallback has run on a
release that needs it.

A refused grant view makes its part unreadable, never empty, with the code the
server sent and the grant that fixes it. Measured on 23.26.3.0.0, a service
account without `grant_report_reads` gets `ORA-00942` from each view. The view
is not asked again for the next chunk of grantees, and a narrower query shape,
once accepted, is kept for the next chunk too. A refused `DBA_ROLE_PRIVS` raises,
as it does for every other command. `DBA_ROLES` is granted by the install but
required by no pre-flight. Without the `role_lookup` capability the roles are
read from `DBA_ROLE_PRIVS` alone, each role's authentication is `UNKNOWN`, and
the reason names the grant. `DBA_TAB_PRIVS` and `DBA_COL_PRIVS` hold one row
per grantor, so the survey merges rows that differ only in grantor. The merged
row is grantable when any of them is.

**Schema privileges are a part of their own** ([#1389](../decisions/log.md#1389)).
23ai keeps schema-level privileges such as `SELECT ANY TABLE ON SCHEMA` in
`DBA_SCHEMA_PRIVS` and in none of the other grant views. Probe 21
(`sql/oracle/21_schema_privs_probe.py`) measured on 23.26.3.0.0 that:

- the view has `GRANTEE`, `PRIVILEGE`, `SCHEMA`, `ADMIN_OPTION`, `COMMON` and
  `INHERITED`, one row per grantee, privilege and schema;
- a schema privilege held through a role is under the role, and the survey's
  recursive `WITH` reaches it;
- `PUBLIC` can hold one;
- `USER_SCHEMA_PRIVS` and `SESSION_SCHEMA_PRIVS` need no grant.

A release without schema privileges has no `DBA_SCHEMA_PRIVS`, and answers
`ORA-00942`, as a missing grant does. So after that code the survey asks
`USER_SCHEMA_PRIVS`, which needs no grant. Only `ORA-00942` from it too says
the release has no schema privileges: the part is empty, and nothing is
reported as not checked. If it answers, or refuses with a code that admits the
view exists, the grant is missing, and the reason names it. That branch has
not run on a release before 23ai. On 23ai, a site that revoked `PUBLIC`'s
read of `USER_SCHEMA_PRIVS` and did not grant `DBA_SCHEMA_PRIVS` would read as
having none.

**An install made before the grant** lacks `SELECT ON DBA_SCHEMA_PRIVS`, so on
23ai its privilege report shows `schemas: not checked` and exits 4. Running
`00_install.sql` again with `grant_report_reads=Y` grants it, and leaves the
account's password alone.

---

## 3. What must not be granted

| Not granted | Why |
|---|---|
| `SELECT ANY DICTIONARY` | includes `SYS.USER$` and everything else. If hash mode is wanted, grant `READ ON SYS.USER$` alone |
| `DBA`, `PDB_DBA`, `CDB_DBA` | the tool needs `ALTER USER`, not a role that carries a hundred other privileges |
| `SYSDBA` / `SYSOPER` | no operation of the tool needs them |
| `ALTER PROFILE` | no credential-sync verb edits a profile (UC-1 Q4). A profile is shared, so editing one reaches accounts nobody selected, and the config's account whitelist (invariant 5) cannot limit that. The tool reports the DDL that enables password rollover instead, and `doctor --check-privileges` reports this privilege if the service account holds it. UC-4 never creates or alters a profile either: `user apply` assigns one ([#1743](../decisions/log.md#1743)) |
| `CREATE USER` / `DROP USER` | creating and dropping accounts is outside UC-1. UC-4 creates accounts as the run-as account, never as the service account (§10) |
| `ALTER SYSTEM`, `GRANT ANY *`, `BECOME USER` | no operation needs them |
| `AUDIT_VIEWER`, `AUDIT_ADMIN` | both read every account's audit records, including what the trail holds about the DBAs. `AUDIT_ADMIN` can also disable the audit policies that a reset's `audited` value reports on. The check needs only `READ` on two policy views and, in mixed mode, `SELECT` on `V$PARAMETER` (§2) |
| `EXECUTE ON DBMS_LOCK` | `00-principles.md` P5's advisory lock is in the vault, not the database (UC-1 Q2). A session-scoped database lock does not solve the problem: a stalled run's session is still alive, so its lock blocks others while its plan goes stale. A fencing token, checked again before every change, does solve it, and it needs nothing from the database |

**The service account needs no grant to detect an application container.** `V$PDBS` is
granted in the root only and `CDB_PDBS` nowhere, so the three views that carry
`APPLICATION_ROOT` or `APPLICATION_PDB` all give `ORA-00942` to a PDB-mode
service account. `SYS_CONTEXT('USERENV','IS_APPLICATION_ROOT')` and
`'IS_APPLICATION_PDB'` answer the same question with no grant, as `CON_NAME`
does. `sql/oracle/03_app_container_probe.sql` measured this. A release before
12.2 lacks those attributes and raises `ORA-02003` instead of returning NULL.
The driver reads that as "not an application container", as it reads the same
code from `CON_NAME` on 11.2 as "not a CDB".

`sopuli doctor --check-privileges` reports what the service account holds, and
names anything on the list above. Over-granting is the common result of
debugging a permissions problem in a hurry. The tool notices it and says so.

**It warns and never fails** ([P5](../decisions/log.md#p5)). It reports; it does
not enforce. §4's guardrails are the enforcement, and they are a different thing.

**It reports both sides**, because they are two questions. §3's list is what the
account holds and should not. §2's list is what it needs and may lack. An
account can be in both states at once, which is what a half-finished debugging
session leaves. Reporting a missing grant at connect time means that a missing
`SELECT ON DBA_PROFILES` shows up as an install problem, not three commands later
as an unanswered limit lookup that names a view.

**A dictionary grant is checked by reading the view, not a grant table.** The
alternative was `USER_TAB_PRIVS` plus `ROLE_TAB_PRIVS`. Reading the view is
better for three reasons:

- a role-derived grant needs no special handling, because a view you can read
  is readable however the grant arrived;
- a grant row is not access: the view may have been dropped or renamed;
- the mechanism already exists and is measured. `ABSENT_CODES` treats
  `ORA-00942`, `ORA-00904`, `ORA-01031` and `ORA-41900` as "no". Each grant
  check is a `count(*)` that names no column, so `ORA-00904` cannot arise from
  one and be read as a missing grant.

The cost is one round trip per documented grant, which is why the audit runs
only with the flag.

**`V_$PDBS` is required in the root only**, where §2 grants it. Elsewhere it is
in neither the held list nor the missing list. "Not required here" and "required
and missing" are two different answers, and the report keeps them apart.

**The audit is self-inspection.** The obvious implementation reads
`DBA_SYS_PRIVS` for this grantee, and it does not work: an account with exactly
§2's grants gets `ORA-00942` from it, so a correctly installed tool would report
nothing at all. That answer looks like good news and means "I could not look".
So the audit asks views that need no grant:

| View | Answers | Grant needed |
|---|---|---|
| `SESSION_PRIVS` | every system privilege in force, **role-derived included** | none |
| `USER_SYS_PRIVS` | the same account's *direct* grants, with `COMMON`, the column `SESSION_PRIVS` lacks | none |
| `DBA_ROLE_PRIVS` | granted roles, traversed with `CONNECT BY NOCYCLE` | §2 grants it |

**Roles are read as granted, not as enabled.** So the audit does not use
`SESSION_ROLES`, although it needs no grant. It shows the roles enabled in this
session, and a non-default `DBA` grant is one `SET ROLE` away. The audit asks
what an account could become, so a privilege one statement away counts as held.

**Some rows cannot be audited.** The report names them on every run, not only
when something is wrong. A caveat that appears only when something is wrong
cannot be quoted as evidence that nothing was.

| Row | Why not | What it would take |
|---|---|---|
| `EXECUTE ON DBMS_LOCK` | an **object** privilege; the three views above carry system privileges and roles | `USER_TAB_PRIVS` and `ROLE_TAB_PRIVS`, and the second does not fit the nested-role traversal. That is a design question, not a query |
| `SYSDBA` / `SYSOPER` | `V$PWFILE_USERS` is not in §2's default grant set | the optional grant that §2 describes for check 3. With it, the audit reads these rows |

If `DBA_ROLE_PRIVS` is refused at runtime, every role on §3's list joins this
list.
The report never merges "I looked and found nothing" with "I could not look".

**With the optional grant, the password-file rows are read.** On 26ai
23.26.2.0.0, against a PDB-local service account with §2's grants plus that
one:

- **The two rows are answered separately**, because the view has a column for
  each. Granted and revoked one at a time, all four combinations read back
  correctly. One "in the password file" answer would report `SYSOPER` because of
  a `SYSDBA` row.
- **A held row is an `over_granted` finding like any other.** It is the only
  finding that is neither a system privilege nor a role, but §3's list is one
  list, and a reader must not need to know which view each row came from.
- **Taking the grant does not make `doctor` report an over-grant.**
  `over_granted` reads system privileges and roles, and this is an object
  privilege.

**An absent answer does not make the audit partial.** `unreadable` means the
report cannot be taken at face value. An estate that declined an optional grant
is installed as documented. So the two rows go to the unaudited list with a
remedy: the operator may enable the grant. The audit's own output names no
database, so the `GRANT` text comes from the driver, as guardrail 3's remedy
does.

`EXECUTE ON DBMS_LOCK` cannot be audited, and no grant changes that.

The three states look like this. Each is an excerpt from `doctor
--check-privileges` against a PDB service account on 26ai Free 23.26.3.0.0,
created by `sql/oracle/00_install.sql` in `PDB` mode. The tier-1 container
requires no encryption, so each also has the line that says so. The default
install:

```
TARGET    REACHABLE  SCOPE  CONTAINER  OPEN MODE   CAPABILITIES  ENCRYPTION
free-pdb  yes        pdb    FREEPDB1   READ WRITE  8             none
  free-pdb: the connection is not encrypted, so a password the tool sets crosses it in clear: require NNE or TLS on the server (SQLNET.ENCRYPTION_SERVER = REQUIRED in its sqlnet.ora, or a TCPS listener endpoint)
  free-pdb: not checked, and not visible from here: EXECUTE ON DBMS_LOCK, SYSDBA, SYSOPER
  free-pdb: SYSDBA and SYSOPER need SELECT on V$PWFILE_USERS, which 02-oracle-privileges.md §2 leaves optional: GRANT SELECT ON SYS.V_$PWFILE_USERS to the service account to audit them
```

The same account with the grant taken, holding neither privilege. One row is
left unchecked, and there is nothing to suggest about it:

```
TARGET    REACHABLE  SCOPE  CONTAINER  OPEN MODE   CAPABILITIES  ENCRYPTION
free-pdb  yes        pdb    FREEPDB1   READ WRITE  8             none
  free-pdb: the connection is not encrypted, so a password the tool sets crosses it in clear: require NNE or TLS on the server (SQLNET.ENCRYPTION_SERVER = REQUIRED in its sqlnet.ora, or a TCPS listener endpoint)
  free-pdb: not checked, and not visible from here: EXECUTE ON DBMS_LOCK
```

The same account granted `SYSDBA`. The finding is reported and, under P5, is
not fatal: the run exits 0.

```
TARGET    REACHABLE  SCOPE  CONTAINER  OPEN MODE   CAPABILITIES  ENCRYPTION
free-pdb  yes        pdb    FREEPDB1   READ WRITE  8             none
  free-pdb: the connection is not encrypted, so a password the tool sets crosses it in clear: require NNE or TLS on the server (SQLNET.ENCRYPTION_SERVER = REQUIRED in its sqlnet.ora, or a TCPS listener endpoint)
  free-pdb: not checked, and not visible from here: EXECUTE ON DBMS_LOCK
  free-pdb: over-granted, and the tool needs none of it: SYSDBA
```

---

## 4. Client-side guardrails

The account-safety checks are in the tool, not in the database. They are not a
security boundary: a stolen service credential bypasses them. They protect
against typos, and against a config change that reaches more accounts than
intended. An operator with `SYSDBA` never had more than that from them.

Before any `ALTER USER`, the tool refuses when the target account:

1. is not among the config's **declared accounts**. An account is declared by
   `accounts:` inline, by an `applications:` entry, or, for a personal account,
   by a name or a predicate in `personal_accounts:` (H1). The config is the
   whitelist. Note the predicate form: an implementation written from this item
   without it would refuse every personal account declared by predicate;
2. has `DBA_USERS.ORACLE_MAINTAINED = 'Y'`. This covers `SYS`, `SYSTEM`,
   `DBSNMP`, `GSMADMIN_INTERNAL` and the rest, with no hand-kept list to go
   stale;
3. appears in `V$PWFILE_USERS`. The grant is optional, so on most estates this
   check has no input, and the run says so instead of passing (§2);
4. holds `DBA`, `PDB_DBA`, `CDB_DBA` or `AUDIT_ADMIN`;
5. is on a literal deny list. This is for 11.2, where `ORACLE_MAINTAINED` does
   not exist;
6. is a superuser. Only the PostgreSQL driver reports one
   (`02-postgres-privileges.md` §5, which gives the PostgreSQL facts for every
   check); Oracle's nearest thing, `SYSDBA`, is check 3;
7. is the account the session is connected as: the tool's own. Changing it
   mid-run can lock the tool out of the targets it has not reached yet;
8. is reserved by the server, so that only a superuser may change it. Only the
   PostgreSQL driver reports one: a role in supautils' `reserved_roles`, as on
   Supabase;
9. holds or can activate a global privilege: a privilege beyond its own data.
   Only the MySQL, MariaDB and SQL Server drivers report one. On MySQL and
   MariaDB it is any privilege `ON *.*` except `USAGE`, any privilege on the
   `mysql` schema, or any `PROXY` grant, held directly or through a role
   (`02-mariadb-privileges.md` §5 has MariaDB's sources). On SQL Server it is
   membership of an administrative server role, or a grant that can change
   logins or such a role, held directly or through a server role
   (`02-mssql-privileges.md` §5 has the list, #1567). The refusal names the first five and counts the rest.
   On MySQL and SQL Server it applies only to a verb that sets a password: `account suspend`
   and `account expire-password` take power away, and may act on such an
   account. The account the session is connected as is exempt, because the
   tool already has its power; check 7 still refuses it unless `--force`
   waives that. On MariaDB it also refuses `creds finish-rollover`, whose close
   there sends the current password's value
   ([#1344](../decisions/log.md#1344)). And it refuses `account suspend` and
   `account expire-password`, even on the session's own account, because a
   `role:` rule there admits the account that created the role, often root
   ([#1272](../decisions/log.md#1272)). `02-mariadb-privileges.md` §5 has the
   rule in full.

`--force` overrides checks 2 to 5 and 7, for a DBA who deliberately manages an
unusual account, or rotates the tool's own password
([P3](../decisions/log.md#p3), [#1059](../decisions/log.md#1059)). The audit
event and the JSON output record the override. It never overrides check 1,
because acting on an account the config does not declare would make the tool's
own audit trail meaningless. It never overrides check 6 or check 8 either: only
a superuser can change a superuser's password or a reserved role's, and the
tool never connects as one ([#1111](../decisions/log.md#1111)). Nor does it
override check 9, for the opposite reason: the server would allow the change. A
MySQL tool account can set the password of any account that lacks
`SYSTEM_USER`, so whoever runs the tool could then log in with that account's
power ([#1222](../decisions/log.md#1222)).

`src/sopuli/driver/guardrails.py` implements the checks. It reviews; it does
not decide, as the error mapping does. `creds apply`, `creds rotate`, `account
reset-password`, `account expire-password` and `account suspend` call it to
refuse. `creds finish-rollover` calls it for the checks no flag waives, and
`creds generate` for the same checks on each account it skips (#1174).
`account list` calls it to say which accounts a verb would refuse.
It holds no Oracle names. The Oracle driver
(`src/sopuli/driver/oracle/accounts.py`) holds the role list for check 4 and the
deny list for check 5, and reports what they find on each account it describes.
These rules apply:

- **What a refusal does depends on how the account was selected.** The rule is
  the same for every mutating verb.
  - An account the operator **named**, as in `--account DBSNMP`, fails the run
    and is reported as `ERROR`. The operator asked for something the tool will
    not do. Skipping it quietly would report success for work nobody did.
  - An account that only **fell inside** a broad selection is `SKIPPED` with its
    reason, and the run does the rest of its work. Refusing 200 rotations
    because the 47th account is `ORACLE_MAINTAINED` would do more harm than the
    mistake the guardrail caught.

  The estate ends in the same state either way; only the exit code differs. The
  command layer knows how each account was selected, and the driver does not, so
  the command layer applies this rule.

  **Naming a target, group or application is not naming an account**, however
  few accounts it resolves to. Otherwise a safety rule would behave differently
  depending on how many accounts an estate has today. A named account refused by
  check 1 is not told to use `--force`, because no flag overrides check 1. It is
  told to declare the account.
- **The review runs before the first login, not just before the statement.** An
  account the tool will not touch must not use up a login attempt against its
  lockout counter. UC-1 §7 makes this argument for every login. It costs no extra
  round trip: `describe_user` has already read every fact the checks need.
- **Check 5 is used only where check 2 has no answer.** Where the database
  reports `ORACLE_MAINTAINED`, that answer wins, even when it says "no" about a
  name on the list. Sites do name an account `SCOTT`. If the tool's own list
  overruled the database's description of itself, it would be a second
  whitelist that nobody agreed to. The list is long rather than exact. A missing
  entry means one old release misses one check. An extra entry means an audited
  `--force`. The first cost is the larger one.
- **Check 1 compares names by `upper()`.** `01-configuration.md` writes
  `acme_web_user`, and Oracle stores `ACME_WEB_USER`, because it upper-cases an
  unquoted identifier. An exact comparison would refuse every correctly declared
  account. It is `upper()` and not `casefold()` because the drivers look names
  up by `upper()`, and the two differ outside ASCII: `acme_ıt` upper-cases to
  `ACME_IT`, and its casefold keeps the dotless i. For a personal account,
  "declared" means a rule admits it, and `sopuli.personal.admits` compares
  names and the `role:` and `profile:` predicates by `upper()` too. The
  remaining risk is an estate that holds both `ACME_WEB_USER` and a quoted
  `"acme_web_user"`. The tool does not handle that case.
- **Check 1 uses the unfiltered config.** A selector narrows what a run touches.
  It cannot remove an account from the declared set (invariant 5). So the
  whitelist is the file's declared set, not this run's part of it.

  For accounts declared by name, check 1 cannot fire from a mutating verb,
  because the run's accounts come from the same file. It runs anyway, because
  that is a property of today's call graph, not of the guardrail. For a personal
  account declared by a profile or a role predicate (H1), the declared set is a
  query result. Check 1 is then the only thing between a `GRANT` somebody made in
  the database and an account the tool will change. It is not dead code.
- **A refused account is `SKIPPED`, and the exit code does not count it.** It is
  neither a success nor a failure: it has left the run's scope, like an account
  the config never declared. If it counted as unconfirmed, the run would exit 4,
  which means "some of it worked, run `apply --repair`". But the repair would
  skip the same account again, every night. A run of nothing but skips exits 0,
  as an empty selection does.
- **An account skipped on every one of its targets is dropped from its
  document's promotion**, from the gate as well as from the write. Promoting it
  would move its `pending` to `current` while its database still holds the old
  password, which invariant 7 forbids. Letting it block the gate would mean one
  account that is always refused, such as one with a `DBA` grant nobody will
  remove, blocks promotion for every other account at that secret path. Dropping
  it avoids both: its `pending` stays staged, and the other accounts are
  promoted.
- **An account refused on one of its targets is skipped on all of them** (#872).
  The checks read each database, so one account can hold `DBA` on one target
  only. Its promotion is one password for all of its targets. So before a
  mutating run changes anything, it asks the checks on every target a
  credential with a `pending` to promote is bound to, and skips the credential
  on all of them if any refuses. It is then skipped everywhere, and the rule
  above applies.
- **An account skipped on some targets, and confirmed on others with a
  `pending` to promote, holds its document back** (#852). After the first read,
  this happens only when a check's answer changes during the run. The skipped
  target still holds the old password. The document is not promoted, so the run
  exits 4 with `SOPULI-W050`, which names the skipped pairs and the remedy. UC-1
  §5 has the rule.
- **The override is a structured field.** `--force` fills
  `results[].overridden` with the check and what it observed. A consumer can
  then branch on "this account was forced" instead of searching a sentence. The
  field is absent where nothing was overridden: it records overrides, not intent.

**Check 3 has three answers: refused, permitted, or could not establish.** The
third is a `Caveat`. It refuses nothing, `--force` does not affect it, and the
run reports it as `SOPULI-W018`, naming the optional grant that would settle it.
Without this third answer, "I could not look" would read as "I looked and found
nothing", which `privileges.py` already refuses to do for the same view.

- **It does not refuse.** The estate that cannot answer check 3 is the correctly
  installed one, so a refusal would mean the tool changes nothing anywhere.
  `--preflight` handles a privilege audit the service account cannot read the
  same way: a `warning` finding, and the run goes on.
- **It is one entry per target and check, not per account.** What could not be
  read is a grant on a database. An estate with forty accounts on one target
  would otherwise be told the same fact forty times. `creds generate` groups the
  constraints it cannot check in the same way, for the same reason.
- **It is printed, not only serialised.** The emitter prints the command's text,
  not the JSON document. A warning only in the JSON would not reach somebody who
  ran the command by hand.

An account the guardrails refused adds no caveat. The tool did not touch it, so
an unread check changed nothing about it.

**`sopuli lock break` uses the same flag.** It refuses a lock that has not
expired, and `--force` breaks it anyway. Both uses are an audited override of a
guardrail that is asked about one thing at one moment: this account now, or this
lock now. A safety setting is different: it is resolved from layers and only
ratchets toward safe. Both overrides are reported the same way. The lock
override is visible in the run document as `lock.broken[].expired: false`.

**`DBSNMP` is the case `--force` exists for.** Rotating its password is ordinary
DBA work, and it is `ORACLE_MAINTAINED = 'Y'`, so check 2 refuses it. Without an
override, the rotation still happens, but in SQL\*Plus, where nothing records
it. An audited override is the better outcome.

**It takes two deliberate acts.** `--force` alone does not rotate `DBSNMP`,
because check 1 still applies. The account must also be declared: in
`accounts:`, in an `applications:` entry, or, for a personal account, through
`personal_accounts:` (H1). That is invariant 5: the config is the whitelist, and
a flag cannot extend it. It keeps "an unusual account, managed deliberately"
apart from "a typo that was forced through".

**`--force` never overrides a safety setting.** `readonly`, `max_targets`,
`confirm_environments` and `dry_run` only ratchet toward safe, and no
higher-precedence source may relax them (invariant 10, `00-principles.md` P3).
`--force` is a higher-precedence source, so if it could relax one of them, the
ratchet would not hold. The code keeps the two apart by structure: **`--force` is
not a setting.** It is not in `src/sopuli/settings/registry.py`, so it has no
merge policy and no layer. It is an argument to §4's account checks, and to the
lock refusal, and to nothing else.

### Statement construction

DDL takes literals, so the password cannot be a bind variable. The tool builds
this statement:

```sql
ALTER USER "ORDERS_APP" IDENTIFIED BY "<generated>";
```

- **Passwords containing `"` are rejected, not escaped.** An Oracle quoted
  identifier has no escape for a double quote, so refusing is the only safe
  handling. The default character set, `alnum_safe`, excludes it.
- Control characters and `CHR(0)` are rejected. The byte length is checked
  against the target's limit, 30 or 128 bytes, in the database character set.
- The username in the statement is the spelling read back from `DBA_USERS` after
  validation, never the raw string from the config.
- `CONTAINER=ALL` is added only when the session is in `CDB$ROOT` and the account
  is a `C##` common user. Otherwise the tool refuses, instead of letting Oracle
  return a confusing error.
- **An application root is refused.** There, a statement with no container
  clause already applies to the whole application container. The tool's usual
  path reads "no `C##` prefix, so local, so no clause", and that would rotate
  the password across the application container. No property of the name tells
  the cases apart, because `C##` names cannot exist in an application container.
- **An application PDB takes the ordinary path.** A local account there is
  ordinary. Oracle itself refuses an application-common account (`ORA-65066`,
  mapped), so a guardrail is not needed and would also block the working case.
  `sql/oracle/03_app_container_probe.sql` measured both; UC-1 §6.2 has the rest.
- **`ALTER USER "ORDERS_APP" ACCOUNT UNLOCK` is built the same way** (UC-1 §5's
  first attribute): the same identifier rules and container clause, issued
  directly, never wrapped. It carries no secret. The habit keeps the next
  statement safe, and the next statement carries a password. It needs no grant
  beyond `ALTER USER`.
- **`ALTER USER "ORDERS_APP" PROFILE "ORDERS_PROF"` is built the same way** (UC-1
  §5's second attribute). The profile name follows the same identifier rules, and
  is the spelling read back from `DBA_PROFILES`, for the same reason as the
  username.
- **The tool never issues `ALTER PROFILE`.** The credential-sync verbs assign a
  profile and never edit one, because a profile is shared and editing it reaches
  accounts nobody selected (§3, UC-1 Q4). `alter_profile_ddl()` in
  `driver/oracle/rollover.py` builds the statement only as text in a message,
  for an operator to run. UC-4 does not author profiles either (§10).
- **The built statement redacts itself.** It carries a password, so it is as
  sensitive as one. Every string form of it is `ALTER USER "X" IDENTIFIED BY
  ***`, which is also what `--dry-run` prints. The plaintext is reachable only
  through a method named `reveal()`, like the one on `Secret`, so a search for
  one method name finds every place that can get plaintext.

The statement layer refuses a password on its own terms. That is a different act
from `passwords.check` finding a policy violation. UC-1 §4 lets an operator waive
the policy check with `--no-policy-check`. Nothing waives the statement layer's
refusal. A rule that can be turned off and a rule that cannot are two rules,
even where they reject the same character. Merging them would let
`--no-policy-check` turn off invariant 11. `creds generate` also refuses a
supplied password that the statement layer would refuse: `"`, a control
character, and, where the target answered its limit, a password too long for
it or one its character set cannot hold. It does so with or without the flag,
so that it does not stage a password every `creds apply` would refuse (#1327,
#1335). The statement layer still checks on its own.

### Where the password text can surface

`sql/oracle/02_password_leak_probe.sql` plants a distinct canary for each
execution path and searches 24 source and column pairs for it. For each column
it also reports whether the column holds any rows. A clean result on an empty
column is labelled inconclusive, not counted as a pass.

**Each result holds only for the releases it names.** None is a general
statement about Oracle. [`../measurements.md`](../measurements.md) lists every
run: the release, the positions, the date and the issue. The table below gives
the findings.

**11.2 differs on the most important row.** On 11.2.0.2.0, `V$SQLSTATS` keeps
the text of the plain `ALTER USER` that sopuli issues. Every later release
measured keeps nothing. So the change is after 11.2 and no later than 12.2.0.1.0
(unverified: ddl-text-versions). 12.1 has no image that can be pulled, and has
not been run. Read the 11.2 result as "11.2 keeps it", not as "every release
before 12.2 keeps it".

The tool's own statement shows the same 11.2 retention, not just the probe's.
The run below is a real
`creds apply` against 11g XE through the usual path: Instant Client,
`SOPULI_SVC` with exactly §2's grants, and a password that sopuli generated,
wrote to Vault and showed nobody. It is the search for that password, read
back from the vault, with the password masked by the search script, not by
Oracle:

```
V$SQLSTATS.sql_text           *** LEAK *** 1
V$SQL.sql_text                clean        0
V$SQLAREA.sql_text            clean        0
GV$SQL.sql_fulltext           clean        0
V$DB_OBJECT_CACHE.name        clean        0
DBA_AUDIT_TRAIL.sql_text      clean        0
--- V$SQLSTATS row, password masked by this script:
    ALTER USER "ACME_APP_USER" IDENTIFIED BY "<the password sopuli generated>"
```

**The tool does nothing about it, and the documents say so**
([P8](../decisions/log.md#p8)). Refusing to rotate on 11.2 would reverse
[`00-principles.md`](00-principles.md) D7. The decision rests on one fact: **the
kept text is a window, not a record.** On 11g XE 11.2.0.2.0:

| Question | Result |
|---|---|
| Can the service account read it? | **No.** `SOPULI_SVC` gets `ORA-00942` from `V$SQLSTATS` and `V$SQL` alike. A user who can read the dictionary can read it |
| Does `V$SQLSTATS` age the row out? | **Yes.** With `V$SQLSTATS` at its limit on this instance (about 5,590 rows), a planted canary survived 2,000 more distinct statements and was gone by 3,000. Planted into a nearly empty pool it survived longer, and 20,000 removed it |
| Does `ALTER SYSTEM FLUSH SHARED_POOL` clear it? | **Yes, at once.** The canary was present before and absent after, both times. This is the operator's remedy, not the tool's: `ALTER SYSTEM` is a privilege §3 refuses, and flushing a production shared pool affects performance, which nobody should get as a side effect of a rotation |
| Does it reach AWR? | **Not known** (unverified: ddl-text-awr). XE ships `control_management_pack_access = NONE`, so AWR snapshots on 11g XE capture nothing. Answering this needs an 11.2 Enterprise Edition with the Diagnostics Pack |

So on 11.2, a user who can read the dictionary can read the password while the
shared pool keeps the entry, and one statement removes it. That is less than "the
password is on disk" and more than nothing. So it is documented, not warned
about and not refused. `../security-model.md` §5 is what an operator is told.

The longest password a release accepts is the other per-release question
(unverified: password-byte-limit). The tool applies 128 bytes from the 23
codebase and 30 bytes below it, which agrees with every release measured.

This table gives the findings. "Every release measured" means the releases
[`../measurements.md`](../measurements.md) lists for the script that answers the
row.

| Surface | Finding | Action |
|---|---|---|
| `V$SQL`, `V$SQLAREA`, `V$SQLSTATS`, `GV$SQL`: the `CREATE/ALTER USER` statement itself | **No cursor for the DDL exists**, from 12.2.0.1.0 on: not masked, absent. This holds for DDL sent by a client and for DDL run with `EXECUTE IMMEDIATE`. `user apply`'s `CREATE USER`, with its tablespaces and quota in the same statement, leaves none either; that is measured on 23.26.3.0.0 only, and the probe has not run it on other releases. **11.2.0.2.0 differs**: `V$SQL` has no cursor, but `V$SQLSTATS` keeps its own copy of the text, and the copy outlives the cursor. 12.1 is not measured | 11.2: documented, not warned about and not refused (P8, above). Elsewhere: nothing to do. Re-run the probe on every release claimed as supported: this is retention behaviour, not a documented guarantee, and that is how 11.2 came to differ |
| **An anonymous PL/SQL block that carries the password as a literal** | **leaks in full** into `V$SQL`, `V$SQLAREA`, `V$SQLSTATS`, `GV$SQL` and `V$DB_OBJECT_CACHE`. Oracle's protection is keyed to the `CREATE/ALTER USER` statement. A block that contains one is an ordinary block, and Oracle keeps its text verbatim | **The tool never builds one.** It issues `ALTER USER` directly (invariant 13) |
| Unified audit `SQL_TEXT` | **masked to `IDENTIFIED BY *` when the record is written.** Masked in the base table `AUDSYS.AUD$UNIFIED` as well as in `UNIFIED_AUDIT_TRAIL` | Keep checking the base table, not only the view. Masking only in the view could be bypassed by anyone with `SELECT ANY DICTIONARY` |
| AWR: `DBA_HIST_SQLTEXT` | **The PL/SQL block reaches it** (unverified: ddl-text-awr). On 19.32.0.0.0 with the Diagnostics Pack, one root snapshot at flush level `ALL` captured the block verbatim into `DBA_HIST_SQLTEXT` and `AWR_ROOT_SQLTEXT`. The plain `ALTER USER` did not reach it, because it has no cursor. That DB system keeps AWR for 8 days, so the block's literal outlives a shared-pool flush and stays on disk for a week. On a busy system the block may not rank among a snapshot's top SQL; that makes capture less likely, not impossible. `sql/oracle/10_awr_snapshot_probe.sql` takes the snapshot | Invariant 13 again, on the longest-lived surface. Still open: whether 11.2's kept `ALTER USER` reaches AWR. No 11.2 with the pack is available |
| `V$SQL_BIND_CAPTURE`: bind values in SQL predicates | Oracle samples them at hard parse and keeps them in clear. This does not apply to rotation, because DDL cannot take binds. On 19.32.0.0.0, with `ORA12C_STRONG_VERIFY_FUNCTION` enabled, no bind capture held the password, although the verify function receives it on every `ALTER USER` | Constrains `check --method hash` if the comparison ever moves to the server: **never bind a password or a verifier into a predicate** (invariant 14) |
| SQL trace (10046) | **A traced session does not capture the password.** At level 12 the cursor is written cut short, as `ALTER USER sopulitest IDE`, one character into `IDENTIFIED`. The PL/SQL block is the exception and leaks in full | Nothing to do. Re-run `sql/oracle/04_password_leak_extensions.sql` on every release added to the matrix: this is retention behaviour, not a documented guarantee |
| OS audit files (`audit_file_dest`): the `SYSDBA` path | **Clean** in position 1 on every release measured before the 23 codebase, with `AUDIT_SYS_OPERATIONS = TRUE`. In position 2, where `svc_user` is `SYS`, the DDL is written masked, `ACTION :[37] 'ALTER USER sopulitest IDENTIFIED BY *'`, and the only verbatim canary is the PL/SQL block. Position 2 ran on 21c, 19.3, 19.32 and 12.2, not on 18c or 11.2. The search must match the numbered canaries: matching the shared prefix finds the probe's own SQL text and reports a false leak | Nothing to do on releases before the 23 codebase. On 26ai the surface is absent, not clean: see the next row |
| OS audit files on the 23 codebase | **The surface is gone, so a clean search there measures nothing.** On 26ai 23.26.2.0.0, `AUDIT_SYS_OPERATIONS = TRUE` is accepted and writes nothing useful: five files, each a session header and one `ACTION` line for the same internal call, and no `CREATE`, `ALTER` or `DROP USER` text. Traditional auditing is desupported from the 23 codebase, and this parameter belongs to it | Read it as an empty column, as the search labels one `INCONCLUSIVE`. There is nothing to protect here on the 23 codebase. That is a different claim from "we looked and found nothing" |
| **Self-rotation**: `IDENTIFIED BY … REPLACE …` | **Audited, with both passwords masked.** The trail records `ALTER USER sopulitest IDENTIFIED BY * REPLACE *`, attributed to the account itself, not to a service account. The unified policy `ACTIONS ALTER USER` records it, and so does traditional `AUDIT USER` where it exists. The `REPLACE` clause carries the account's current password, masked with the same `*`. Not measured: self-rotation under a password verify function, which receives both passwords | The concern was that this path uses no `ALTER USER` privilege, so privilege auditing could miss it. It does not: **"rotations are audited" holds for self-rotation too**, which UC-1b needs. The tool does not have this path |
| **`IDENTIFIED BY VALUES`**: the verifier | **Masked.** The trail records `ALTER USER sopulitest IDENTIFIED BY VALUES *`, and under a level-12 trace the DDL is cut short at the same character as the password form. No raw verifier appears in a trace file or an OS audit file. On 19.32.0.0.0 it is masked in the unified trail and absent from both `DBA_AUDIT_TRAIL` and `audit_file_dest`. That traditional half is absent, not clean, and the cause is not known | A restore-from-verifier path, if one is ever added, does not widen the audit exposure. The verifier can still be attacked offline wherever it can be read, which is ADR-001's question. The probe needs a grant on `SYS.USER$`; without it, this row is unanswered, not clean. A verifier written as a literal into a PL/SQL block leaks like any other literal (invariant 13) |
| Network | encrypted when NNE or TLS is in use | `doctor` reports whether each connection is encrypted, and by what (§2). `creds apply`, `creds rotate` and `account reset-password` warn when they send a password over a connection that is not encrypted, `SOPULI-W031`, or whose encryption is not known, `SOPULI-W032` (`03-json-output.md` §3). Require NNE or TLS on the server |
| Tool's own output and logs | redacted at the output serialiser. `--debug` logs each statement, and a statement that carries a password in its redacted form, `IDENTIFIED BY ***` | covered by the redaction release gate, UC-1 §11 |
| Client-side tracing: Oracle Net tracing (`TRACE_LEVEL_CLIENT` in `sqlnet.ora`) and ODPI-C's `DPI_DEBUG_LEVEL` | **can record the statement text or the network packets**, and with them the password in `ALTER USER … IDENTIFIED BY`. The Oracle client reads both settings itself, from `sqlnet.ora` and from the environment | The tool cannot turn them off. Do not enable either on a machine that rotates or resets passwords. If one was enabled, treat its trace files as holding passwords |

Run `sql/oracle/02_password_leak_probe.sql` in the three positions its header
describes: in a PDB with a service account that is not `SYSDBA`, in a PDB as
`SYSDBA`, and in `CDB$ROOT`. Only the service-account position proves anything
about the audit policy. `04-testing.md` §6 gate 2 says what the gate needs.

**Then run `sql/oracle/04_password_leak_extensions.sql`.** It covers three
surfaces the main probe does not: self-rotation, `IDENTIFIED BY VALUES`, and
trace and OS audit files. They are a separate script so that they run; a check
written only as a comment in a script does not run.

**Run the extensions with auditing enabled again.** The main probe's cleanup
drops `SOPULI_PROBE_POL` and issues `NOAUDIT USER`. Run straight afterwards, the
extensions record nothing, and their masking result proves nothing. On 26ai
nothing is enabled, and the trail is visibly empty. The XE images of 21.3.0.0.0
and 18.4.0.0.0 ship `AUDIT_TRAIL = NONE`, which stops unified records there
(§5), so as shipped their trail stays empty too. Once `AUDIT_TRAIL` is changed,
the Oracle-supplied `ORA_SECURECONFIG` policy, which the images enable and which
covers `ALTER USER`, makes the trail look populated anyway, by a policy you did
not mean to test.

---

## 5. Auditing

The tool installs no audit table in the database. The database-side trail is
unified auditing alone. It is the trail to trust, because it does not depend on
the tool behaving correctly.

This policy audits every account change:

```sql
CREATE AUDIT POLICY sopuli_pol
  ACTIONS ALTER USER, CREATE USER, DROP USER;
AUDIT POLICY sopuli_pol;
```

`ALTER USER` is the whole privilege model, so this policy is the compensating
control, not optional housekeeping. Enable it before the first rotation, not
after the first incident. `sql/oracle/01_audit_policy.sql` creates it.

**Correlation.** The tool calls `DBMS_SESSION.SET_IDENTIFIER(<correlation_id>)`
on every session it opens, so its UUID lands in
`UNIFIED_AUDIT_TRAIL.CLIENT_IDENTIFIER`. That joins the tool's JSON output and
the database trail. How a vault version is tied to its run is in
`03-json-output.md` §2, `invocation.correlation_id`. This query finds one run's
records:

```sql
SELECT event_timestamp, dbusername, action_name, object_name, return_code
  FROM unified_audit_trail
 WHERE client_identifier = '9f1c2e7a-4d3b-4a51-9d2c-0b7f8e6a1234'
 ORDER BY event_timestamp;
```

On 11.2, use `AUDIT ALTER USER` and `DBA_AUDIT_TRAIL` instead, where the
column is `CLIENT_ID`. On 26ai Free 23.26.3.0.0, `UNIFIED_AUDIT_TRAIL` has
`CLIENT_IDENTIFIER` and no `CLIENT_ID`, and `DBA_AUDIT_TRAIL` has `CLIENT_ID`.

- **The identifier is set on every session**, not only on sessions that change
  something. A session in the trail with no client identifier is one somebody must
  explain later, and setting it costs one round trip on a connection that is
  already open.
- **On a session that runs statements, it is set before anything else runs**,
  so no statement can be audited without it. Such a session that cannot be
  labelled is closed, not used, because using it would lose the join this
  section exists for.
- **A verification login runs no statement.** Whether the login succeeds is the
  answer. A successful one is labelled straight away. If labelling fails, the
  answer stands, because a refused `DBMS_SESSION` call must not turn into a
  reported drift. A failed login opens no session for the tool to label,
  so the tool cannot put the run's id on its audit record. Find a failed
  verification login by `DBUSERNAME` and the run's time window instead.
- **The call binds the id.** It does not build a string. This is the reverse of
  invariant 14. `V$SQL_BIND_CAPTURE` keeps bind values in clear, which is why a
  password must never be bound, and why a captured correlation id is useful. The
  dangerous habit is the other one: a `SET_IDENTIFIER` built by concatenation is
  the pattern that later writes a password into SQL text.

Tier 1 checks it from the database's side, by reading
`SYS_CONTEXT('USERENV','CLIENT_IDENTIFIER')`. That is the value
`UNIFIED_AUDIT_TRAIL.CLIENT_IDENTIFIER` comes from, so the test needs no audit policy on
the test container.

Also audit failed logons by the service account. That is what credential
probing looks like.

### What a reset's `audited` value reads

An unseen reset records `audited: true | false | unknown` (UC-2 §1). The value
says whether enabled unified audit policies record the two routes by which a DBA
can act as the person: an `ALTER USER`, and a logon as the person. The check
reads the policies once per target, before the password is drawn.
`sopuli/driver/oracle/audit.py` implements the rules below.

**A list of users applies to the account that issues the statement.**
`sql/oracle/13_audit_coverage_probe.sql` measured this on 26ai 23.26.2.0.0. One
`ACTIONS ALTER USER, LOGON` policy was enabled in four ways, and then a DBA
granted itself `CONNECT THROUGH`, logged on as the person, and revoked the grant:

| The policy is enabled | The DBA's `ALTER USER` | The proxy logon as the person |
|---|---|---|
| `BY` the person | not recorded | recorded |
| `BY` the DBA | recorded | not recorded |
| `EXCEPT` the person | recorded | not recorded |
| `EXCEPT` the DBA | not recorded | recorded |

So the two actions are checked against different accounts:

- **`LOGON`** must be covered for the person: by a policy enabled for every user,
  `BY` a list that names the person, or `EXCEPT` a list that does not name them.
- **`ALTER USER`** must be covered for every user: by a policy enabled with no
  `BY` and no `EXCEPT` list. The tool cannot know which DBA might use the route,
  so a list never proves it.

The check sorts each enabled policy, for each of the two actions, into one of
three groups: it **covers** the action, it **might cover** it, or it **does not
cover** it. Then:

- `true`: a policy covers `LOGON`, and a policy covers `ALTER USER`. One policy
  that covers an action settles it, whatever the other policies say.
- `false`: no policy covers or might cover one of the actions, and the database
  uses unified auditing only (see below). **This wins over a doubt about the
  other action**: the route through the uncovered action is certainly not
  recorded, so a doubt about the other route cannot make it `unknown`.
- `unknown`: every action that no policy covers has a policy that might cover
  it. The result names what covers each covered action, and why each uncovered
  one might be recorded.

A policy **covers** an action when all of these hold:

- `AUDIT_UNIFIED_POLICIES` has a row for the action. That is `AUDIT_OPTION` set
  to the action (`ALTER USER` or `LOGON`) with `AUDIT_OPTION_TYPE`
  `STANDARD ACTION`, or `ALL` with type `STANDARD ACTION`, or, for
  `ALTER USER` only, `ALTER USER` with type `SYSTEM PRIVILEGE`. The probe
  measured that `ACTIONS ALL` records both actions, and that
  `PRIVILEGES ALTER USER` records the DBA's `ALTER USER`, with any password
  masked;
- its `AUDIT_CONDITION` is `NONE`;
- it records successful statements. `AUDIT_UNIFIED_ENABLED_POLICIES` has
  `SUCCESS` and `FAILURE` columns. A policy with `SUCCESS = 'NO'` records only
  failures and does not count. One that records only successes counts, because
  the routes succeed;
- it is enabled for the right accounts, as the two rules above say. A policy
  enabled for a list of users has one row per user, and the check reads all of
  a policy's rows together. `EXCEPT ac_dba, ac_person` is one list, and it names
  the person.

`AUDIT_UNIFIED_ENABLED_POLICIES` has one row for each way a policy is enabled:

| Enabled as | `ENABLED_OPTION` | `ENTITY_NAME` |
|---|---|---|
| for every user | `BY USER` | `ALL USERS` |
| `BY` a user | `BY USER` | the user |
| `EXCEPT` a user | `EXCEPT USER` | the user |
| `BY USERS WITH GRANTED ROLES` | `BY GRANTED ROLE` | the role |

A policy **might cover** an action in these cases. The tool cannot decide them,
so it does not guess:

- **It has a row for the action, and a condition.** The tool does not evaluate
  the condition, so it cannot know whether the condition holds for the DBA's
  session.
- **It has a row for the action, and is enabled for a role.** The tool does not
  check which accounts hold the role.
- **It has a row for `ALTER USER`, and is enabled through a `BY` or `EXCEPT`
  list.** Some users are covered, and the tool cannot tell whether the DBA is
  one of them.
- **It is a common policy**, with `COMMON = 'YES'` in `AUDIT_UNIFIED_POLICIES`,
  and the action is `ALTER USER` or the person is a local account. From the PDB,
  a common policy enabled in `CDB$ROOT` looks like a policy enabled for every
  user. The probe measured that such a policy recorded nothing of the route by
  local accounts: no `ALTER USER` and no logon, in any container's trail (AC6,
  AC8). The DBA issues the `ALTER USER`, and the tool cannot know whether that
  DBA is common, so a common policy never covers `ALTER USER`.

  **For a common person, a common policy enabled `BY` the person counts for
  `LOGON`.** The check reads the person's `DBA_USERS.COMMON`. The person issues
  the logon, and in AC9 a common DBA's proxy logon as a common person, under a
  logon policy created `CONTAINER = ALL` and enabled `BY` that person, was
  recorded in the root and in the PDB. That is the only shape measured for a
  proxy logon. A common policy enabled for every user, `EXCEPT` a list or for a
  role still *might cover* a common person's `LOGON`. The other rules still
  apply: the policy must record successes and have no condition. The check
  reads `DBA_USERS.COMMON` only when a common policy is enabled. If that read
  fails, the common policy *might cover*, and the detail gives the server's
  code and message.
- **It has a row of a kind the probe has not measured.** A `SYSTEM PRIVILEGE`
  row records the statements that use the privilege. A logon uses
  `CREATE SESSION`, so `PRIVILEGES CREATE SESSION` might record `LOGON`. No
  other privilege is used by either route, so no other `SYSTEM PRIVILEGE` row
  counts. Any `ROLE PRIVILEGE` row might record either action: `ROLES DBA` may
  record an `ALTER USER` made through the role. So might a row of any type other
  than `STANDARD ACTION`, `SYSTEM PRIVILEGE`, `OBJECT ACTION` and `XS ACTION`.
  Nobody has measured these. For `LOGON`, such a row counts only where the
  policy is enabled for the person: a policy that records nothing the person
  issues cannot record their logon.
- **It is enabled in a way the probe has not seen.** That is an
  `ENABLED_OPTION` other than the three in the table above.

A policy **does not cover** an action in every other case. These are the
common ones:

- it has no row for the action of any kind above. Its rows are other standard
  actions, object actions, or `XS ACTION` rows. On 26ai an
  `ACTIONS ALTER USER` policy also has an `XS ACTION` row, `UPDATE USER`, which
  changes nothing. On 19.3.0.0.0 and 12.2.0.1.0 it has none;
- it records only failures (`SUCCESS = 'NO'`);
- for `LOGON`, it is enabled `BY` a list that does not name the person, or
  `EXCEPT` a list that names them. The table above measured both: neither
  records the person's logon.

`false` also needs the database to use unified auditing only: `V$OPTION` reports
`Unified Auditing` as `TRUE`. 26ai Free 23.26.2.0.0 does. In mixed mode (`FALSE`
on 12.1 and later), traditional auditing might record the action, so the value
is `unknown`.

`true` in mixed mode also needs `AUDIT_TRAIL` to be a setting under which
enabled policies were measured to record. The XE images of 21.3.0.0.0 and
18.4.0.0.0 run in mixed mode, enable `ORA_SECURECONFIG` from the start, and
ship `AUDIT_TRAIL = NONE`. On both
releases `NONE` stops unified records as well. A logon under an enabled
`ACTIONS LOGON` policy, and an `ALTER USER` under an enabled
`ACTIONS ALTER USER` policy, leave no row. Under `AUDIT_TRAIL = DB`,
`DB, EXTENDED`, `OS`, `XML` and `XML, EXTENDED` each leaves one in
`UNIFIED_AUDIT_TRAIL` (`15_mixed_mode_trail_probe.sql`). The policy view shows
the policies enabled under every setting. So in mixed mode the check reads
`AUDIT_TRAIL`, and under `NONE` the value is `unknown` where the policies cover
both actions, with a detail that names the parameter. It is not `false` either,
because only two releases are measured: decided in
[#1004](../decisions/log.md#1004). Only the five measured settings keep a
`true`. Under any other value the answer is `unknown`, and the detail names the
value: decided in [#1013](../decisions/log.md#1013). The check compares the
value in upper case, with `, ` between its parts. On 21.3.0.0.0 and
18.4.0.0.0, `ALTER SYSTEM … SCOPE = SPFILE` refuses `TRUE`, `OS, EXTENDED` and
`EXTENDED` with `ORA-00096` (`15_mixed_mode_trail_probe.sql`). For
`OS, EXTENDED` and `EXTENDED` the `ORA-00096` follows `ORA-32017`, and names
the six values it accepts: `NONE | OS | DB | DB,EXTENDED | XML | XML,EXTENDED`.
For `TRUE` the `ORA-00096` names five: `extended, xml, none, os, db`. Other spellings, such as
`FALSE` or `DB_EXTENDED`, were not tried. A value nobody has measured gets the
`unknown`, on a release that accepts one. Where `AUDIT_TRAIL` cannot be read,
the value is `unknown` too, because the tool cannot rule out `NONE`, and the
detail names §2's grant. In pure unified mode the parameter does not apply, and
it is not read.

12.2.0.1.0 runs in mixed mode with `AUDIT_TRAIL = DB`, as its image ships, and
its trail records the route as 26ai's does. Under each `BY` and `EXCEPT` list,
`ACTIONS ALL`, `PRIVILEGES ALTER USER`, a common policy, and each placement of
`01_audit_policy.sql`'s policies, the probe found the same `ALTER USER` and
logon rows (#1893). One row differs, and no rule reads it: the
`PROXY AUTHENTICATION` row under the DBA. 12.2 writes it where a policy covers
the DBA. 26ai writes it under an `EXCEPT` list or a common policy.

11.2 has no unified auditing, so the value is `unknown` there too; that is not
measured. [measurements](../measurements.md) lists the releases the probe has
run on.

The check reads `ENABLED_OPTION` and `ENTITY_NAME`. The probe found them, with
the same rows, on 23.26.2.0.0, 21.3.0.0.0, 19.3.0.0.0, 18.4.0.0.0 and
12.2.0.1.0. The views of 18.4.0.0.0 and 12.2.0.1.0 also have `USER_NAME` and
`ENABLED_OPT`. A release whose view lacks the columns read answers `ORA-00904`,
and the value is then `unknown` with a detail that says so. No measured release
lacks them.

**What `01_audit_policy.sql` creates.** The script creates different policies
in `CDB$ROOT` and in other containers, because a policy covers different
accounts in each. `13_audit_coverage_probe.sql` AC8 and AC9 measured this:

| Where it runs | Policies | What they record |
|---|---|---|
| a PDB, or a non-CDB | `sopuli_pol`, `sopuli_logon_pol`, and `sopuli_person_logon_pol` when it is given a list of personal accounts | in that container: every account's `ALTER USER`, common accounts too; the service account's failed logons; the listed accounts' successful logons |
| `CDB$ROOT` | `sopuli_cdb_pol`, `sopuli_cdb_logon_pol` and `sopuli_cdb_person_logon_pol`, each after the common prefix, created `CONTAINER = ALL` | the same, in every container, for common accounts only |

A policy created in `CDB$ROOT` without `CONTAINER = ALL` records nothing in a
PDB, not even the service account's `ALTER USER`. So the script never creates
one there, and it drops one that an older copy of the script created. A
`COMMON` install runs the script in the root, and also in each PDB that has
local DBAs or local personal accounts. Without the PDB run, a local DBA's
`ALTER USER` in that PDB is not recorded.

The root's names differ from a PDB's because a common policy and a PDB's own
policy may have one name (AC10). The check reads policies by name, so it would
merge the two.

A common policy's name must start with the database's `COMMON_USER_PREFIX`, as
a common user's does. Otherwise `CREATE AUDIT POLICY` fails with `ORA-65095`.
So the script reads the prefix and puts it before each root name: where the
prefix is `C##`, the policies are `c##sopuli_cdb_pol` and so on, and where it
is empty, they are `sopuli_cdb_pol` and so on (#1885). The rest of this section
gives the names without the prefix.

For a reset in a PDB, the value depends on which run's list names the person:

- `true` where the script ran in the PDB with the person in that run's list.
  `sopuli_pol` covers `ALTER USER` for every user, and
  `sopuli_person_logon_pol` covers the person's `LOGON`;
- `true` for a common person where the script ran in the PDB and the root's
  list names the person. `sopuli_pol` covers `ALTER USER`, and
  `sopuli_cdb_person_logon_pol` covers the common person's `LOGON`;
- `unknown` for a local person where no PDB run names the person and the root's
  list does, because a common policy records nothing of local accounts;
- `unknown` for a common person on the root's list where the script did not run
  in the PDB. `sopuli_cdb_person_logon_pol` covers the `LOGON`, and only the
  common `sopuli_cdb_pol` might record the `ALTER USER`;
- `false` where neither list names the person. No policy records the person's
  logon or might record it: `sopuli_logon_pol` and `sopuli_cdb_logon_pol`
  record only the service account's failed logons.

---

## 6. When the package would be worth reconsidering

Not now, and possibly never. The case is about the stored credential, not the
operator.

An interactive DBA already holds `SYSDBA`, so granting the tool `ALTER USER`
gives away nothing. An **unattended scheduled runner** is different. Its
credential sits in a CI system, a container or a systemd unit. It authenticates
by machine identity and is used with no person present. If it is stolen, the
whole database is compromised, and it is exposed in more places than a DBA's
own login.

UC-1 §S2 assumes exactly this: a nightly `check` and a weekly `rotate` from a
scheduler. So the tool uses direct grants for interactive use. Reconsider the
package only if unattended rotation in an untrusted environment becomes a real
deployment pattern, and only for that runner's credential. A middle option is a
read-only service account for scheduled `check`, and an `ALTER USER` account
used only by `apply` and `rotate`.

This is an option, not a plan. If it is taken up, write the package new, against
the design as it is then.

---

## 7. Files

| File | Purpose |
|---|---|
| `sql/oracle/00_install.sql` | creates the service account and grants it, in non-CDB, common-user and per-PDB modes. The optional grants are parameters |
| `sql/oracle/01_audit_policy.sql` | the unified audit policy (§5) and correlation queries |
| `sql/oracle/02_password_leak_probe.sql` | release gate 2: plants canary passwords and searches for them anywhere queryable (§4) |
| `sql/oracle/03_app_container_probe.sql` | tells an application root and an application PDB from an ordinary PDB, and what the common-user rules mean inside one (§3, §4) |
| `sql/oracle/04_password_leak_extensions.sql` | the probe's other surfaces: self-rotation, `IDENTIFIED BY VALUES`, SQL trace and OS audit files (§4) |
| `sql/oracle/05_verifier_layout_probe.sql` | reads the verifier layout in `SPARE4` and finds the salt from a traced logon. It derives nothing (§2) |
| `sql/oracle/06_verifier_reproduce.{sql,py}` | sets known passwords, then regenerates each stored `T:`/`t:` digest client-side and compares byte for byte, for static passwords and a rollover window (§2) |
| `sql/oracle/07_lock_and_rollover_probe.sql` | what `ACCOUNT UNLOCK` and `IDENTIFIED BY` do to `LCOUNT` and locks, and the UC-2 reset on a rollover profile |
| `sql/oracle/08_expire_password_probe.sql` | the bare `PASSWORD EXPIRE` that `account expire-password` issues, from each account status |
| `sql/oracle/09_reset_from_expired_probe.sql` | setting a password on an `EXPIRED` account whose profile has a rollover window |
| `sql/oracle/10_awr_snapshot_probe.sql` | takes an AWR snapshot after `02_password_leak_probe.sql` and searches it (§4) |
| `sql/oracle/11_proxy_connect_probe.sql` | whether `ALTER USER` alone can grant `CONNECT THROUGH` and connect as another account, and what that leaves in the audit trail |
| `sql/oracle/12_connection_encryption_probe.sql` | what a session can read about whether its own connection is encrypted, with and without a grant (§2) |
| `sql/oracle/13_audit_coverage_probe.sql` | what a service account can read about the enabled audit policies, and what each way of enabling a policy records of the proxy route (§2, §5) |
| `sql/oracle/14_session_loss_probe.py` | the code the client raises when a held session is lost to a closed PDB or a CDB shutdown, and when a logon meets a CDB that is starting (UC-1 §6.4) |
| `sql/oracle/15_mixed_mode_trail_probe.sql` | whether, in mixed mode, an enabled unified policy records a logon and an `ALTER USER` under each `AUDIT_TRAIL` setting (§5) |
| `sql/oracle/16_lcount_grant_probe.sql` | what `SYS.KU$_USER_VIEW` shows of `LCOUNT` and the verifiers under each role combination, in a PDB and in `CDB$ROOT`, and what a read leaves in the audit trail (§2) |
| `sql/oracle/17_common_lcount_probe.sql` | where a common account's failed-login count lives, which profile limit locks it, and what a session in a PDB can read of the count (§2) |
| `sql/oracle/18_common_spare4_probe.sql` | what `SPARE4` holds for a common account in a PDB and in `CDB$ROOT`, and whether a password change in the root reaches the PDB's row (§2) |
| `sql/oracle/19_report_read_probe.sql` | what UC-5's report commands can read, the grants the privilege views need (column grants among them), the effective-privilege query, and how a `DEFAULT` limit resolves for a local and a common profile (§2) |
| `sql/oracle/22_lock_kind_probe.sql` | what a lock somebody set, a lockout under a finite and an `UNLIMITED` `PASSWORD_LOCK_TIME`, and an account made `NO AUTHENTICATION` read in `DBA_USERS` and `SYS.USER$` (§2) |
| `sql/oracle/23_lcount_view_probe.sql` | who can own a view over `SYS.USER$`'s `NAME` and `LCOUNT`, what the tool account reads through it, what it gets when the view is absent or broken, and what a grant on `SYS.USER$` opens to row locks and to the `DBA` role (§2) |
| `sql/oracle/99_uninstall.sql` | removes the service account and, optionally, the audit policies |
| `docs/decisions/adr-001-privilege-model.md` | why this model, what was rejected, and when to reconsider |

`00_install.sql`, `01_audit_policy.sql` and `99_uninstall.sql` can be run again
safely, and report what they did. The probes are for throwaway databases only:
each header says what it creates and leaves behind.

---

## 8. Open questions

| # | Question | Leaning |
|---|---|---|
| ~~P1~~ | ~~Common `C##` service user or per-PDB local, as the documented default?~~ | **decided** (#615): common, with per-PDB documented for multi-tenant ownership. Reasons: [P1](../decisions/log.md#p1) |
| ~~P2~~ | ~~Grant `SELECT ON SYS.USER$` by default, to enable hash mode and the `LCOUNT` guard?~~ | **decided: no** (#86). An optional, capability-probed grant (§2); a narrower alternative was not adopted (#124). Reasons: [P2](../decisions/log.md#p2) |
| ~~P3~~ | ~~Should `--force` exist at all?~~ | **decided: yes — one flag** (#89). On an account it overrides checks 2 to 5 and 7 of §4; it never overrides check 1, check 6, check 8 or check 9. Its other use is `lock break --force` (§4). It is not a setting. Reasons: [P3](../decisions/log.md#p3) |
| ~~P4~~ | ~~One service account per database, or per application?~~ | **decided** (#615): per database; the config's declared accounts provide the finer scoping. Reasons: [P4](../decisions/log.md#p4) |
| ~~P5~~ | ~~Does `doctor` fail or warn on over-granted privileges?~~ | **decided: warn** (#213); `scope.over_granted` is populated and the exit code is unchanged. Reasons: [P5](../decisions/log.md#p5) |
| ~~P6~~ | ~~11.2 support — worth the `DBA_AUDIT_TRAIL` and `ORACLE_MAINTAINED` special cases?~~ | **decided** (#615): keep for now, drop if it starts costing real complexity. Reasons: [P6](../decisions/log.md#p6) |
| ~~P7~~ | ~~Do the 23-codebase schema privileges cover `ALTER USER`?~~ (§2.1) | **decided: no**, `ORA-00990` on 26ai 23.26.2.0.0; the direct grant in §1 is the model. Reasons: [P7](../decisions/log.md#p7) |
| ~~P8~~ | ~~On 11.2 the `ALTER USER` text survives in `V$SQLSTATS` (§4). Document it, warn at runtime, or refuse to rotate there?~~ | **decided: document it** (#387), in §4 and `../security-model.md` §5. Reasons: [P8](../decisions/log.md#p8) |

---

## 9. UC-3 adds no grant

UC-3 (`../use-cases/uc-03-run-statement.md`) runs a statement the operator
writes. That statement needs whatever privilege it needs, so UC-3 never runs it
as the service account. It connects as the run-as account, which the config
names in `run_as:`. The usual choice is the DBA's personal account.

- UC-3 adds no grant to the service account, and `00_install.sql` does not
  change.
- UC-3 never connects as the service account. The tool checks this twice: from
  the config at plan time, and from `SYS_CONTEXT('USERENV','SESSION_USER')`
  before any statement runs. The second check runs only where `admin:` names a
  user, because the tool never opens a connection with `admin:` to learn one.
- ADR-001 is unchanged. The service account still holds `ALTER USER` and
  nothing else, and §3 still lists what it must never hold.
- **The account `sql run` connects as holds no right to change a user.**
  `sql run` refuses DDL by the statement's first keyword, but a plain read,
  `SELECT f() FROM dual`, where `f` runs DDL in an autonomous transaction,
  gets past both the keyword check and `SET TRANSACTION READ ONLY`, as UC-3 says,
  and changes what `f`'s owner may change
  ([#1851](../decisions/log.md#1851)). So it holds no `ALTER USER`, `CREATE
  USER`, `DROP USER`, `GRANT ANY PRIVILEGE`, `GRANT ANY ROLE` or `EXECUTE
  ANY PROCEDURE`, no `DBA`, and no `EXECUTE` on a definer-rights procedure
  whose owner holds one of them. `user apply`'s run-as account holds some of
  these, so it is not the account for `sql run`.

---

## 10. What `user apply` needs (UC-4)

UC-4's `user apply` (`../use-cases/uc-04-user-provisioning.md`) creates the
declared accounts that are missing, and grants them their declared roles. It
connects as the run-as account, as UC-3 does (§9), and never as the service
account.

- **The service account gains nothing.** UC-4 adds no grant to it, and
  `00_install.sql` does not change. ADR-001 is unchanged.
- **UC-4 never creates or alters a profile.** It assigns the profile that the
  policy's `account.profile` names, at the create or with `ALTER USER …
  PROFILE`, as UC-1 does.

The run-as account needs these privileges. A DBA's personal account with the
`DBA` role holds all of them.

| Privilege | What it is for |
|---|---|
| `CREATE USER` | creating an account, with its default and temporary tablespace, its quota and its profile in the same statement |
| `ADMIN OPTION` on each role the run grants or revokes, or `GRANT ANY ROLE` | granting a declared role, and, with `roles_exact`, revoking a role granted by hand. A revoke needs the same right as a grant, so the plan checks it for each role it would revoke as well as each it would grant |
| `ALTER USER` | changing an existing account: its default roles, its tablespaces, its quota and its profile |
| `SELECT` on `DBA_ROLES`, `DBA_TABLESPACES` and `DBA_PROFILES` | checking at plan time that each declared role, tablespace and profile exists, which roles `ORACLE_MAINTAINED` marks, and each declared role's `AUTHENTICATION_TYPE`, since a role that a package, the operating system or a directory enables cannot be a default role |
| `SELECT` on `DBA_USERS`, `DBA_ROLE_PRIVS`, `DBA_SYS_PRIVS`, `DBA_TS_QUOTAS` and `DBA_SEGMENTS` | reading an account: whether it exists, its roles and which are default, its direct privileges, its tablespaces and quotas, and whether it owns segments |

The tool reads `CREATE USER`, `GRANT ANY ROLE` and `ALTER USER` from
`SESSION_PRIVS`, as the `account_creation`, `role_admin` and
`account_alteration` capabilities (`00-principles.md` P1), so a privilege held
through a role counts. Without `ALTER USER`, a run that would change an
existing account's default roles or attributes is refused at plan time. Without `GRANT ANY ROLE` it reads
`ADMIN OPTION` on each role from `USER_ROLE_PRIVS`, which counts a direct
grant only. Neither view needs a grant. Before any statement on an existing
account, the run reads it as the guardrails of §4 read an account, so the
run-as account needs the reads §2 gives the service account for them.

A run-as account that lacks one of these, for the account or role it needs it
for, refuses the run at plan time with exit 5, and the message names the
target and the privilege (invariant 4). Creating a common user, `C##…`, with
`CONTAINER=ALL` needs `CREATE USER` granted commonly, as §2 says of the
service account's `ALTER USER`.
