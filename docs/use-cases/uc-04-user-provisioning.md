# UC-4 — User provisioning

Depends on: `../design/00-principles.md`, `../design/01-configuration.md`,
`../design/02-oracle-privileges.md`, `../design/02-postgres-privileges.md`,
`../design/02-mysql-privileges.md`, `../design/02-mariadb-privileges.md`,
`../design/02-mssql-privileges.md`, `uc-01-app-credential-sync.md`,
`uc-02-personal-account-passwords.md`, `uc-03-run-statement.md`

This document specifies `sopuli user apply`. The command creates the declared
accounts that are missing on the selected targets, grants them their declared
roles, and sets the attributes an account gets when it is created. **UC-4 is
specified and built on Oracle, PostgreSQL, MySQL, MariaDB and SQL Server, for
application and personal accounts.** The umbrella issue is #1742.
The parts are these:

| Part | Issue |
|---|---|
| This document | #1743 |
| The config keys `roles`, `roles_exact` and the Oracle creation attributes | built, in config schema 5.7 (#1744) |
| The planner, which compares the config with an account and lists the changes | built (#1745) |
| The Oracle statements and reads | built (#1746) |
| The deliver-then-DDL step, shared with `account reset-password` | built (#1747) |
| `user apply` for application accounts on Oracle | built, in run schema 1.114 (#1748) |
| `user apply` for personal accounts on Oracle | built (#1749) |
| The planner for a product without default roles | built, in run schema 1.115 (#1761) |
| The PostgreSQL statements and reads | built (#1762) |
| `user apply` for application accounts on PostgreSQL | built (#1763) |
| `user apply` for personal accounts on PostgreSQL | built (#1764) |
| The MySQL statements and reads | built (#1775) |
| `user apply` for application accounts on MySQL | built (#1776) |
| `user apply` for personal accounts on MySQL | built (#1777) |
| MariaDB: what the server keeps of the create, and what the run-as account needs | measured (#1786) |
| The MariaDB statements and reads | built (#1787) |
| `user apply` for application accounts on MariaDB | built, in config schema 5.8 and run schema 1.116 (#1788) |
| `user apply` for personal accounts on MariaDB | built, in config schema 5.9 (#1789) |
| SQL Server: what the server keeps of the create, and what the run-as login needs | measured (#1791) |
| The planner for roles in several databases, and the `create user` step | built, in run schema 1.117 (#1792) |
| The SQL Server reads and plan-time checks | built (#1793) |
| The SQL Server statements | built (#1793) |
| `user apply` for application accounts on SQL Server | built, in config schema 5.10 (#1794) |
| The comparison of an existing SQL Server login's policy flags | built, in run schema 1.118 (#1794) |
| `user apply` for personal accounts on SQL Server | built, in config schema 5.11 (#1795) |
| UC-2's record of a SQL Server login's flags, held by `user apply` | built (#1795) |

A target of another product refuses the whole run, exit 5 (§4).

---

## 1. Summary

**Goal.** A DBA sets up two kinds of account by hand today:

- **Application accounts.** One application has accounts on several targets.
  Each account gets its privileges only through roles, and each role holds
  only what the application needs.
- **Personal accounts.** Accounts for developers and testers, with limited
  privileges, again only through roles.

UC-1 already declares the application accounts and rotates their passwords.
UC-2 already declares the personal accounts and resets their passwords. UC-4
makes the tool create a declared account that is missing, and keep the roles it
holds in line with the config.

`user apply` does four things on each selected target:

- it creates a declared account that does not exist;
- it grants each declared role that the account lacks, and makes sure the role
  is in effect at logon (§4);
- where the entry sets `roles_exact: true`, it revokes the roles the config does
  not list, except the product's built-in roles (§4);
- it sets the attributes the product gives an account at creation, such as the
  default tablespace on Oracle (§3).

**Not in scope:**

- **Roles.** The tool never creates, alters or drops a role, and never grants a
  privilege to one. Roles already exist: a DBA or the application's migrations
  make them. No object privilege appears in the config.
- **Removing accounts.** UC-4 never drops or locks an account. A person's
  account is locked with UC-2's `account suspend`, and dropped by hand. Locking
  an entry marked retired, and revoking its roles, is a possible later step.
  Dropping is not planned.
- **A dedicated provisioning account.** UC-4 connects as the run-as account
  only (§2). An account that can provision unattended is a possible later step.
  Nothing in this design has to change for it.
- **Profiles.** UC-4 assigns an existing profile. It never creates or alters
  one (§3).
- **The tool's own service account.** A DBA installs it with
  `sql/oracle/00_install.sql`, as before ([#655](../decisions/log.md#655)).
  UC-4 has no principal that would hold `SYSDBA`, so it has nothing to install
  it with.

**It fails even if it works when:**

- it changes an account the config does not declare (invariant 5);
- it writes a password to the vault, or reads one from the database
  (invariant 6);
- a run leaves an account created but missing a declared role, and the run's
  result does not say so;
- it grants a privilege to UC-1's service account, or connects as it
  (ADR-001).

The maintainer decided the verb, the roles, the connecting account and the
scope in #1742. The rest of the design was decided in #1743. The reasons and
the rejected options are in [#1742](../decisions/log.md#1742) and
[#1743](../decisions/log.md#1743).

---

## 2. Who the tool connects as

**The run-as account, never the service account.** `user apply` connects as
the account that `run_as:` or `--as` names, as `sql run` does. UC-3 §2 has the
rules for that account: the sources its password may come from, the prompt,
the refusal of a typed password that a target refused, and the two checks that
refuse UC-1's service account as the run-as account. They apply to `user apply`
unchanged. The usual run-as account is the DBA's personal account.

`user apply` never uses the `admin:` credential, and adds no grant to the
service account. Creating an account and granting a role need privileges that
ADR-001 keeps off the service account: on Oracle, `CREATE USER` and `ADMIN
OPTION` on each role. The run-as account usually holds them already. Each
product's section in §7 says what the run-as account needs.

The audit record names the DBA who ran the command, because the DBA's own
account made each change.

---

## 3. The config

The existing entries gain keys. There is no third kind of account.

The example below declares one application account and two personal accounts.
The Oracle keys are built (#1744), and so are MariaDB's `mariadb.plugin`
(§7.4) and SQL Server's `mssql:` block (§7.5). PostgreSQL has no keys of its
own (§7.2), nor does MySQL (§7.3). `roles` and `roles_exact` load on an
application entry or a `personal_accounts:` entry on all five products. On
MySQL a role is an account, so it names its host, as `acme_read_role@%`. A bare name is
refused when the file loads, exit 9, as a `role:` rule's is (#1225). An
override may not empty `roles`.

```yaml
applications:
  - name: acme
    targets: { group: app-pdbs }
    accounts: [acme_app_user]
    secret_template: "tenants/{tenant}#DB_CREDENTIALS/{account}"
    policy: app-standard            # its account.profile sets the profile
    roles: [acme_app_role]          # the roles each account must hold
    roles_exact: true               # optional; default false
    oracle:                         # Oracle creation attributes, optional
      default_tablespace: acme_data
      temporary_tablespace: temp
      quota: { acme_data: unlimited }

personal_accounts:
  - accounts: [dev_alpha, dev_beta] # only named accounts can be created
    targets: [appdb-dev-alpha]
    policy: personal-standard       # its account.profile sets the profile
    roles: [acme_read_role]
```

**The keys belong to an entry, not to an account.** An application entry has
no per-account exceptions (C4, `../design/01-configuration.md` §2). An account
that needs other roles or other attributes goes in an entry of its own. On an
application entry, an override may set `roles`, and its list replaces the
entry's list; it is not merged with it.

| Key | On | Meaning |
|---|---|---|
| `roles` | an application entry, an override, a `personal_accounts:` entry | the roles each account of the entry must hold, in effect at logon |
| `roles_exact` | the same entries, not an override | `true` revokes the roles the config does not list (§4). Default `false`. Refused without `roles` |
| `oracle.default_tablespace` | an application entry, a `personal_accounts:` entry | the account's default tablespace |
| `oracle.temporary_tablespace` | the same | the account's temporary tablespace |
| `oracle.quota` | the same | a quota on each named tablespace: `unlimited`, or a size such as `500M` |

The other products' keys are in their sections of §7. An `oracle:` key on an
entry that binds a target of another product is refused when the file loads,
as an `oracle:` block is today.

**The profile has one source: the bound policy's `account.profile`**
(`../design/01-configuration.md` §8, *`account:`*). UC-1's `creds apply`
already assigns that profile. UC-4 adds no profile key of its own, so the two
verbs can never undo each other's work.

**A predicate creates nothing.** A personal entry that declares its accounts by
`profile:` or `role:` matches only accounts that exist, so it can never admit a
missing one. `roles` on such an entry is allowed: `user apply` grants the roles
to the existing accounts it admits. A missing account that only a predicate
could admit is reported `ACCOUNT_MISSING`, and is not created.

**`roles_exact` keeps a `role:` predicate's own role.** On an entry declared
by `role:`, `roles_exact` would revoke the role that admits the account, and
the account would then leave the declared set. So the loader refuses, exit 9,
an entry with `roles_exact: true` whose `role:` is not in its `roles`. An
entry with `roles_exact: true` and no `roles` is refused first, as §3's key
table says.

**A `profile:` predicate keeps its own profile.** On an entry declared by
`profile:`, a policy whose `account.profile` names another profile would move
each admitted account off the profile that admits it, and so out of the
declared set. So the loader refuses, exit 9, an entry whose `profile:` differs
from its policy's `account.profile`, where the entry is a `user apply` entry.
A `user apply` entry is an entry that declares non-empty `roles`, any Oracle
creation attribute (`default_tablespace`, `temporary_tablespace`, `quota`),
`mariadb.plugin`, which only an entry that names its accounts may set, or any
key of the `mssql:` block (§7.5). An
entry with none of these is not one: `user apply` neither grants roles to its
accounts nor assigns them a profile, so the check leaves it alone and a UC-2
config that loads today keeps loading. The policy is the entry's `policy:`, or
`defaults.policy`. A policy with no `account.profile` does not conflict. The comparison is by `upper()`, as the
profile names are compared elsewhere.

The config schema gains these keys, including each product's block (§7), as
optional keys, a minor bump. Schema 5.7 has `roles`, `roles_exact` and Oracle's
three attributes. Schema 5.11 has the `mssql:` block on a personal entry.
`../design/01-configuration.md` §3 has the key reference.

---

## 4. `user apply`

**Selection.** `user apply` takes the selectors of `creds apply`: application,
target, group and account. A selection may hold application accounts and
personal accounts. A run whose selection includes a `personal_accounts:`
entry needs the account named with `--account`, as every `account` verb does
(UC-2 §2), whatever the targets hold. So the rule is checked from the command
line and the config alone, before anything connects. Without `--account`, or
with more than one, such a run is a usage error, exit 2. `--application`
selects application entries only, so it needs no `--account`.

The run reads the named account on each selected target where an entry with
`roles` or an Oracle attribute could declare it. Where an application binds
the name on a target, the application's entry decides there. Elsewhere, an
entry that names the account in `accounts:` declares it, and creates it where
it is missing. A `profile:` or `role:` entry declares an existing account it
admits. An account to create that such an entry would admit, once it holds the
declared roles and the policy's profile, is refused at plan time, exit 5,
naming both entries: the next run would find two entries with roles admitting
it. Where an application binds the name on a selected target, the run is the
application's: a `profile:` or `role:` entry adds no target to it. On a target where nothing declares the account, its row is
informational and never changes the exit code: an existing account no entry
admits is `UNDECLARED`, the state `report accounts` gives an account the file
does not declare, and a missing account only a predicate could admit is
`ACCOUNT_MISSING`. Nothing is changed on either. A name that no selected
target declares at all is refused, as an unknown `--account` is: a usage
error, exit 2. Where the config alone tells, because no application binds the
name, no entry names it and no `profile:` or `role:` entry reaches a selected
target, the refusal comes before anything connects. Where only a predicate
could admit it, it comes after the plan, once every target has been read and
none admitted it. A dry run that could not reach a target cannot tell, so it
does not refuse: it reports that target's account as `ERROR`. The maintainer
decided this in
[#1749](../decisions/log.md#1749).

**The plan.** For each account and target, the plan lists what the run will do,
in this order:

1. `create`, where the account does not exist;
2. on SQL Server, a `create user` for each database in `mssql.databases` where
   the login has no user yet, whether the login is new or already existed
   (§7.5);
3. a `grant` for each declared role the account lacks;
4. a `revoke` for each role the config does not list, only with `roles_exact`;
5. a `default role` change, where a declared role is granted but not in effect
   at logon. The step is checked after the grants, because the views cannot
   show whether an account's default is `ALL`. So an account whose default is
   `ALL` keeps `ALL`, and a dry run marks the step as depending on the grant.
   An account whose default is `ALL EXCEPT` a declared role gets a fixed list,
   so a role granted later is not a default role;
6. an `attribute` change for each attribute that differs on an existing
   account.

Or it lists nothing, where the account already matches the config. A new
account's attributes are part of its `create`, not separate changes.

**What counts as granted.** A role counts only when it is in effect at logon.
A role that is granted but not in effect gives the account nothing until a
session turns it on, so the account is not set up. On Oracle, a declared role
must be a default role. On MySQL and MariaDB it must be a default role too.
§7 gives each product's rule.

**Roles the config does not list.** By default `user apply` adds only. It
grants the missing declared roles, and keeps every other role the account
holds. The result lists each extra role it kept, as `report privileges`
already shows them. It does not list the built-in roles, which are
Oracle-maintained on Oracle. With `roles_exact: true` it revokes the extra
roles, with two limits:

- it never revokes a built-in role, such as Oracle's `CONNECT` or
  PostgreSQL's `pg_*` roles. §7 lists them for each product;
- it never revokes a privilege granted directly to the account, such as
  Oracle's `CREATE SESSION`. The result reports each one.

**An existing account.** `user apply` changes its roles and its attributes
only. It never changes its password, and it never unlocks it or ends an
expiry: that is UC-1's or UC-2's work. An attribute that would be a half-change
on an account with data is reported and not changed. §7.1 has Oracle's case.

**Plan-time refusals.** These refuse the whole run before anything changes on
any target (invariant 4). The message names the target and what is missing.
These exit 5, P5's code for a capability the target or driver does not
have:

- a declared role, profile or tablespace that the target does not have;
- a run-as account that lacks a privilege the run needs on that target, such
  as the right to create an account, or to grant or revoke one of the roles
  the run would grant or revoke;
- a declared role that guardrail check 4 refuses (below);
- an account that two entries with roles admit, and a `profile:` or `role:`
  entry with roles that the target cannot resolve, since it could admit any
  account there. An account the guardrails turn away refuses nothing, as
  nothing about it changes;
- a selected target of a product on which `user apply` is not built, with
  `SOPULI-20006`. Nothing runs on any target, so a run never leaves one product
  set up and another not.

§7 adds each product's own refusals, which exit 5 too. Two refusals take the
code an existing verb already uses for the same thing:

- an application account to create whose vault document has no `current`
  exits 1, P5's generic failure. `creds apply` reports a stage that holds
  nothing as a failed account, not as a missing capability (UC-1 §5), and a
  run where no account could be done exits 1;
- a personal account to create where `delivery.method` is not permitted by
  `safety.delivery.allowed_methods` exits 8, as `account reset-password`
  refuses it: the file is right, and a safety setting says no. A
  `delivery.method: manual` for a create exits 9, P5's "configuration invalid
  — missing, unreadable, or refused by validation" (UC-4 §5.2).

**`--dry-run`** connects, reads each account and plans. It changes nothing,
delivers nothing, takes no lock and writes no record. It refuses what the real
run would refuse.

**Safety settings.** `readonly` refuses the run. `max_targets` and
`confirm_environments` apply as they do to `creds apply`. `user apply` takes
`--confirm` and no `--force`. The checks of
`../design/02-oracle-privileges.md` §4 apply to an existing account before
any statement, and the run cannot waive them. An account they turn away is
`SKIPPED`, with the reason, and is not counted as set up. Elsewhere `--force` waives
checks 2 to 5 and 7 so that a DBA can rotate an unusual account's password. A
`--force` here would waive them so that a role could be granted to, or revoked
from, such an account, such as `SYS` or one that holds `DBA`. It is not
offered: a role change on such an account is rare enough for a DBA to make by
hand, and a waiver would let one wrong config line change it. The plan-time
refusals above are invariant 4's, and no flag waives them. Invariant 5's
whitelist is never waived either. The reasons are in
[#1743](../decisions/log.md#1743).

**A declared role that check 4 refuses.** `roles:` may name `DBA`, `PDB_DBA`,
`CDB_DBA`, `AUDIT_ADMIN` or a role of the same power on another product.
Granting one makes an account that check 4 of
`../design/02-oracle-privileges.md` §4 then refuses for every other verb,
`creds apply` and the `account` verbs among them. So `user apply` always
refuses such a role at plan time, exit 5, and grants nothing on any target.
Nothing waives the refusal: UC-4 never hands out an administrative role. The
maintainer decided this in [#1743](../decisions/log.md#1743). Check 4 also
refuses an account that holds such a role through another role, so a declared
role that holds one through other roles is refused too. On Oracle the plan reads
that with check 4's own traversal of `DBA_ROLE_PRIVS`, and where the read is
refused, it refuses the target rather than guess.

---

## 5. The first password

### 5.1 An application account

**The first password is the vault's `current`.** `user apply` reads it with
the same SecretRef that `creds apply` reads, and creates the account with it.
It never writes the vault. So there is no ordering problem between a vault
write and `CREATE USER`, which is the problem [#655](../decisions/log.md#655)
named for the service account.

**No `current`, no create.** Where the vault document has no `current` for the
account, the run is refused at plan time. The message names `creds generate
--promote`, which seeds an absent `current` (UC-1 §4). `user apply` never seeds
it itself: a password it drew and wrote would make it a second writer of the
vault.

**A create during a rotation.** Where the application has a staged `pending`,
`user apply` still creates the account, with `current`. Refusing it would
leave the two verbs waiting on each other: the promotion waits for every
declared target to confirm `pending` (UC-1 §5), and a missing account cannot
confirm. The result says that a `pending` is staged, and tells the operator to
run `creds apply`. That run sets `pending` on the new account and confirms it,
so the promotion gate works as before, and nothing is promoted before every
target has confirmed (invariant 7). An account that already exists gets its
roles and attributes only: `user apply` never changes a password.

`user apply` takes no lock on the vault document, because it writes none. If a
rotation stages a `pending` after the plan read the document, the new account
holds `current`, and the next `creds apply` sets `pending` on it in the same
way.

### 5.2 A personal account

**The first password is drawn from the entry's policy and delivered on UC-2's
unseen path.** The delivery method is the one UC-2 uses for a reset
(`../design/01-configuration.md` §1, *`delivery:`*), and its guards apply
unchanged (UC-2 §6.6). The policy's length limit is checked against the target
as for a reset (UC-2 §4.2).

**The seen (`manual`) path is not offered for a create.** A create with
`delivery.method: manual` is refused at plan time. So is a create where
`safety.delivery.allowed_methods` allows no unseen method. The seen path exists
for a person who is locked out and a site with no store. A new account has no
owner waiting at the DBA's desk, and printing its first password would give the
DBA a working password with no reason to.

**The password is not expired.** Only the owner holds it, as after an unseen
reset (UC-2 §4.1). This also avoids two products' limits: PostgreSQL has no
way to expire a password at the next login, and on SQL Server `MUST_CHANGE`
cannot go with a `HASHED` value (invariant 15).

**The order is deliver, then create** (UC-2 §6.4: the step that cannot be
undone goes last). Then the grants, then the record:

1. draw the password, and deliver it;
2. create the account with it;
3. grant the declared roles;
4. write UC-2 §3.1's metadata record.

The run takes UC-2 §3.3's lock for each account the plan will create, and only
for those. Only the plan knows which accounts are missing, so the run takes
the locks after the plan and before the first delivery, all of them before
anything changes. A reset of the same account then cannot run at the same
time. Once the lock is held, the run reads the account again before it
delivers: where another run created it after the plan, nothing is delivered
or created, and the account gets its roles and attributes as an existing
account does, after the plan-time checks of §4 on the steps planned then; where
they find something, it is `SKIPPED` with the reason. Where another run takes
the lock while this one runs, the run stops: each account it did not reach is
reported `NOT_ATTEMPTED`, and it exits 7, or 4 where something changed. An existing personal account takes no lock: nothing is drawn for it. The
record is the one a reset
writes, so a later reset sees the account's history. Where no `reset_records:`
block is configured, no record is written and no lock is taken, and the run
warns at plan time, as a reset does (UC-2 §3.4).

**An existing personal account** gets roles and attributes only. Nothing is
drawn, delivered or recorded, and its password is untouched.

---

## 6. Order and failure

Targets run one after another, sorted by name. On one target, the changes run
in the plan's order (§4): create, database users on SQL Server, grant, revoke,
default role, attributes. Each statement commits on its own. There is no
rollback across statements or across targets.

**A grant that fails after the create.** The account exists with fewer roles
than declared. The result names each role that was not granted, and the
account is not counted as set up. A second run grants the rest.

**A database user that fails after the login is created, on SQL Server.** The
login exists, and has no user in that database. The result names the
database, and the account is not counted as set up. A second run sees the
login, plans a `create user` for each database that still lacks one (§4), and
grants the roles there.

**A personal account.** The order of §5.2 decides what a failure leaves:

| Fails | What is left | The next run |
|---|---|---|
| the delivery | nothing. No account was created | draws and delivers a new password, and creates the account |
| the create, after the delivery, because another actor created the account after the read under the lock (ORA-01920 on Oracle, `42710` on PostgreSQL or `1396` on MySQL and MariaDB, and a read finds the account) | an account whose password this run did not set. Nothing is handed over or recorded, and the hint names `account reset-password` | grants the roles, and does not touch the password |
| the create, after the delivery, and a read of the account finds it missing | a store that holds a value that logs in nowhere. Nobody is locked out | draws and delivers a new password, and creates the account |
| the create, after the delivery, and a read of the account finds it | the account, with its owner holding its password: the create took effect. The token is handed over and the record written | grants the roles, and does not touch the password |
| the create, after the delivery, and the account cannot be read: the session is gone, the read fails, or the run was interrupted once the statement was out | an account that may exist with the delivered password. The token is handed over and the record written, the result is `outcome_unknown`, and its hint names `account reset-password` | creates the account if it is missing; if it exists, grants its roles and does not touch the password |
| a database user, after the create, on SQL Server | the login, with its owner holding its password, and no user in that database | creates the missing users and grants their roles, and does not touch the password |
| a grant, after the create | the account, with its owner holding its password, and fewer roles than declared | grants the rest, and does not touch the password |

**A second run converges** (invariant 9). Every part of the target state is
observable: whether the account exists, its roles, whether each is in effect,
and its attributes. A second run over the same config reports `changed: false`
and writes no mutation audit record. A personal account's password is drawn
only when the account is created, so a second run draws none.

**Exit codes.** A run where every account matches the config at the end exits
`0`. A run where some accounts are set up and some are not exits `4`, and the
result names what is left. A run where no account could be set up exits `1`.
A row for an account that nothing declares on its target, `UNDECLARED` or a
predicate's `ACCOUNT_MISSING` (§4), is informational and is not counted: the
summary counts it in `not_declared`, apart from `total` and `ok`. A
name that no selected target declares is refused with exit `2` (§4).
A plan-time refusal exits `5`, except the two that §4 gives the codes of
`creds apply` and `account reset-password`: `1` for a missing `current`, and
`8` or `9` for the delivery method. A run-as login that a target refuses
stops the run before any change, with exit `6`, P5's code for an
authentication failure, as in `sql run`. A selected target that cannot be
reached refuses a real run before any change, exit 8, as in `sql run --write`;
a dry run reports that target's accounts as `ERROR` and plans the others. An
attribute reported and not changed, because the account owns segments
([#303](../decisions/log.md#303), §7.1), is listed in the result and does not
count against the account being set up: moving segments is a DBA's work, and
a non-zero exit on every run would be noise. A personal account's create that
finds UC-2's lock held by another run exits `7`, P5's "lock held by another
process", after the plan and before anything changes (§5.2). An abort, a declined confirmation or Ctrl-C exits
`8`, as for every verb.

---

## 7. Each product

Each section says how an account is created and how the password stays off
the server, which attributes an entry may set, what makes a role in effect,
which roles `roles_exact` never revokes, and what the run-as account needs.

§7.1 to §7.5 are built, for application and personal accounts.
What a product's server does
that this project has not measured carries a marker naming its entry in
`../README.md` §*Verify before implementing*.

### 7.1 Oracle

**The create.** The tool issues `CREATE USER` directly, never inside a PL/SQL
block (invariant 13), with the attributes in the same statement:

```sql
CREATE USER "ACME_APP_USER" IDENTIFIED BY "<password>"
  DEFAULT TABLESPACE "ACME_DATA" TEMPORARY TABLESPACE "TEMP"
  QUOTA UNLIMITED ON "ACME_DATA" PROFILE "ACME_APP_PROF"
```

Users and roles share one namespace, so a role with the name of an account
to create would make the `CREATE USER` fail with ORA-01920. The plan looks the
name up in `DBA_ROLES` and refuses such an account at plan time, exit 5,
naming the role, for an application and a personal account alike.

The account's name is created in upper case, the spelling that an unquoted
`CREATE USER acme_app_user` gives, so every later verb finds it by `upper()`.
A role, tablespace or profile name from the config is upper-cased in the same
way, and the plan checks at plan time that the target has it in that spelling.
A role the account holds keeps the spelling the dictionary gave back, from the
read to the statement, so a role created quoted in lower case is revoked, or
kept in a `DEFAULT ROLE` list, by its own name. Roles are compared by
`upper()`, so an account that holds two roles whose names differ only in case,
such as `"hand_role"` and `HAND_ROLE`, is refused at plan time, exit 5: the
plan cannot tell which one the config means. So is an account that holds a
declared role only in another spelling: `acme_lower_role` in the config means
`ACME_LOWER_ROLE`, and a held `"acme_lower_role"` is another role. A held
profile whose name differs from the declared one only in case is refused in the
same way. A
password that contains `"` is
refused, never escaped (invariant 11), and generation never draws one. A
common user, `C##…`, gets `CONTAINER=ALL`, as UC-1's `ALTER USER` does. On
23.26.3.0.0 Oracle keeps no cursor for the `CREATE USER`, as for `ALTER USER`,
so `V$SQL`, `V$SQLAREA` and `V$SQLSTATS` hold no text of it
(`../design/02-oracle-privileges.md` §4). Every statement is printed redacted, as
`IDENTIFIED BY ***`.

**The attributes.** `oracle.default_tablespace`,
`oracle.temporary_tablespace` and `oracle.quota` (§3), and the profile from the
policy's `account.profile`. A temporary tablespace group is refused at plan
time, because the plan looks a tablespace up in `DBA_TABLESPACES` and a group
is not in it. On an existing account:

- the temporary tablespace and a quota are changed with `ALTER USER`. After
  `QUOTA 0`, `DBA_TS_QUOTAS` has no row for that tablespace, so the plan reads
  a missing row as a quota of 0 bytes;
- the profile is assigned with `ALTER USER … PROFILE`, as `creds apply` does;
- the default tablespace is changed only where the account owns no segments.
  `ALTER USER … DEFAULT TABLESPACE` moves no existing segment, so on an
  account with data it looks done and is half done
  ([#303](../decisions/log.md#303)). The result reports it instead, and a DBA
  moves the segments by hand.

**In effect at logon.** A declared role must be a default role. A new account
has `DEFAULT ROLE ALL`, Oracle's default, so each role granted to it is in
effect. On an existing account the tool reads `DBA_ROLE_PRIVS.DEFAULT_ROLE`.
Where a declared role is not a default role, the tool issues
`ALTER USER … DEFAULT ROLE`. It checks after the grants, so an account whose
default is `ALL` keeps `ALL`. An account whose default is `ALL EXCEPT` a
declared role gets a fixed list. The statement replaces the whole default set,
so it names the declared roles and every role the run keeps that is already
default: the built-in roles under `roles_exact`, and the built-in and extra
roles under add-only. So a kept role keeps its state. A role granted commonly
(`CONTAINER=ALL`) cannot be revoked from a PDB session, so `roles_exact` keeps
it, reports it, and counts it as kept. An account that has `CREATE SESSION`
only through `CONNECT` can still log in.

**A declared role that cannot be in effect at logon.** Oracle does not let a
role that is enabled by a package (`IDENTIFIED USING`), or by the operating
system or a directory (`IDENTIFIED EXTERNALLY` or `GLOBALLY`), be a default
role, and a global role cannot be granted to a local user. The tool reads
`DBA_ROLES.AUTHENTICATION_TYPE`, and refuses such a declared role at plan
time, exit 5, naming the role and its type. On a release whose `DBA_ROLES`
has no such column, the tool cannot tell, and refuses the declared roles at
plan time rather than guess.

**Never revoked by `roles_exact`.** The roles that
`DBA_ROLES.ORACLE_MAINTAINED` marks `Y`, such as `CONNECT` and `RESOURCE`.
Where the target's `DBA_ROLES` has no such column, the tool cannot tell a
built-in role from one granted by hand, so `user apply` is refused there at
plan time, with or without `roles_exact`. The account is read before the plan
knows which roles it would keep. Under add-only, the run would also report a
built-in role as an extra one granted by hand. A system privilege granted directly, such as `CREATE SESSION`, is
reported and never revoked. An account that has only its declared roles logs
in only if one of them holds `CREATE SESSION`.

**The run-as account** needs `CREATE USER`, `ADMIN OPTION` or `GRANT ANY
ROLE` for each role the run would grant or revoke, `ALTER USER` for an
existing account's default roles and attributes, read as the
`account_alteration` capability and checked at plan time, and reads of the
dictionary views. A revoke under
`roles_exact` needs the same right as a grant, so the plan checks it for each
role it would revoke, and refuses at plan time where it is missing. `../design/02-oracle-privileges.md` §10 lists them. A
DBA's personal account with the `DBA` role holds all of them.

### 7.2 PostgreSQL

**The create.** The driver computes the SCRAM-SHA-256 verifier on the client,
through libpq, and sends it, as for a password change
(`../design/02-postgres-privileges.md` §6, invariant 15):

```sql
CREATE ROLE "acme_app_user" LOGIN PASSWORD 'SCRAM-SHA-256$…'
```

PostgreSQL keeps a statement's text in its log, in `pg_stat_statements` and in
`pg_stat_activity`, so the password never reaches the server. The create's
text is kept in all three, as `ALTER ROLE`'s is, and it holds the verifier
only. The log keeps a create that fails, too, such as one whose name another
role has, which the server refuses with `42710` (`uc4-pg-create-text` in
`../README.md` §*Verify before implementing*).

The account's name is created in lower case, the spelling that an unquoted
`CREATE ROLE acme_app_user` gives, so every later verb finds it by `upper()`
and a DBA reaches it in `psql` without quotes. The maintainer decided this in
[#1759](../decisions/log.md#1759). A role name from the config is matched by
`upper()`, and each statement names the role in the spelling `pg_roles` gives
back. That spelling must be the config's, or the config's with `A` to `Z` in
lower case: a declared account or role that matches only another spelling,
such as `acme_role` and the quoted `"ACME_ROLE"`, is another role and is
refused at plan time ([#1850](../decisions/log.md#1850)). An account that holds two roles whose names differ only in case is
refused at plan time, exit 5, as on Oracle (§7.1). So is a declared role that
matches two roles on the cluster, such as `acme_role` and `"ACME_ROLE"`: the
message names both, as it does for an account's own name.

A role of the account's name that already exists is the account, whether it
can log in or not: a `NOLOGIN` role is an account that `account suspend`
locked, and `user apply` gives it its roles and leaves it locked (§4). A role
of that name that other roles are members of is a group role, not an
account. Each member would inherit what `user apply` grants it, and the
config declares none of them (invariant 5). So the plan refuses it at plan
time, exit 5, and names its members. A member counts only through a grant that
gives it the role's privileges, with `INHERIT` or `SET`. From 16 the role that
creates a role holds it with `ADMIN OPTION` alone, which gives it none of the
role's privileges, so that grant does not make the account a group role. The
tool account's grant on a role it manages is the same
(`../design/02-postgres-privileges.md` §2.2).

**The attributes.** None in this version. A role is created with `LOGIN` and
no other attribute: no `SUPERUSER`, `CREATEDB`, `CREATEROLE`, `REPLICATION` or
`BYPASSRLS`, and no `VALID UNTIL`. `CONNECTION LIMIT` and `VALID UNTIL` can be
added later as optional keys of a `postgres:` block. A cluster has no
profiles, so a policy with `account.profile` is refused by the absent
`profile_management` capability, exit 5, as `creds apply` refuses it.

**In effect at logon.** A member uses a role's privileges without `SET ROLE`
only through an inherited membership. From 16 the tool grants a declared role
`WITH INHERIT TRUE`. An existing membership in a declared role whose
`inherit_option` is false is not in effect, so the plan refuses that account
at plan time, exit 5, and names the membership. The tool does not grant it
again: someone chose the option, and the config does not say otherwise. On
13 to 15 a membership is inherited when the member role has
the `INHERIT` attribute, which a role has by default. On those releases an
existing account with `NOINHERIT` would never have a declared role in effect,
so the plan refuses that account at plan time and names `NOINHERIT`. The tool
does not change the attribute: the config does not declare it. The tool tells
the releases apart by `pg_auth_members`' columns, never by a version number
(`../design/02-postgres-privileges.md` §2.2).

**Never revoked by `roles_exact`.** The predefined `pg_*` roles. From 16, a
membership that another role granted, too: the run-as role cannot revoke it
(below), so `roles_exact` keeps it, reports it, and counts it as kept, as
Oracle's keeps a common grant ([#1759](../decisions/log.md#1759)). From 16 a
role can be granted to one account more than once, by different grantors.
Where any of those grants is another role's, the role is kept whole, and no
grant of it is revoked: revoking the run-as role's own grant would leave the
role held, and each run would revoke again.

**Direct privileges.** A cluster has no system privileges. The role
attributes `CREATEDB`, `CREATEROLE`, `REPLICATION` and `BYPASSRLS` take their
place, and none is ever changed. `CREATEROLE`, `REPLICATION` and `BYPASSRLS`
turn the account away before any plan: guardrail check 4 refuses an account
that has one (`../design/02-postgres-privileges.md` §5), so it is `SKIPPED`
with the reason (§4). `CREATEDB` is reported as a direct privilege. Object
grants are not read; `report privileges` lists them (UC-5). The maintainer
decided this in [#1759](../decisions/log.md#1759).

**The run-as role** must be a role with `CREATEROLE` that is not a
superuser, and must hold `ADMIN OPTION` on each role it grants or revokes. A
superuser run-as session is refused at plan time, as the tool refuses a
superuser everywhere else (`../design/02-postgres-privileges.md` §1). The
maintainer decided this in [#1743](../decisions/log.md#1743). That is all it
needs to create an account and grant it roles, on 13 to 18; a revoke is
below. On 13 to 15 the server asks for `CREATEROLE` alone, so
there only the tool checks `ADMIN OPTION`; from 16 the server checks it too,
and refuses a grant without it, `42501` (`uc4-pg-run-as-grants` in
`../README.md`).

From 16 the run-as role can revoke only a membership it granted itself. A
`REVOKE` of a membership another role granted is accepted with a warning and
removes nothing. `REVOKE … GRANTED BY` that role is refused, unless the
run-as role is a member of that role. On 13 to 15 it revokes any membership in
a role that is not a superuser. So `roles_exact` revokes only a membership
the run-as role granted, on 16 and later, and keeps the rest (above). A run
reads a membership again after it revokes it, and never trusts the
statement's status.

### 7.3 MySQL

**The create.** The driver computes the `caching_sha2_password` hash on the
client and sends it, as for a password change
(`../design/02-mysql-privileges.md` §6, invariant 15):

```sql
CREATE USER `acme_app`@`10.%` IDENTIFIED WITH caching_sha2_password AS 0x…
```

MySQL keeps a statement that fails to parse in `performance_schema`'s history
as sent, and a hex literal always parses. The server keeps this create as it
keeps the `ALTER USER`. The general log keeps the hash in hex. The slow log,
the statement history, the digest's sample and the binary log keep it as a
string. None of them keeps the password, on 8.0.46, 8.4.13 and 9.7.4
(`sql/mysql/14_user_apply_probe.py`, UA1).

**The attributes.** The name is `user@host`, as the config already declares
it: the host part is part of the name. The plugin is always
`caching_sha2_password`, the only plugin the tool changes
(`../design/02-mysql-privileges.md` §4). No other attribute in this version.
MySQL has no profiles, so a policy with `account.profile` is refused by the
absent `profile_management` capability, exit 5.

**Names and case.** MySQL compares a name's user part exactly, and its host
part without case. The tool matches as on PostgreSQL. The maintainer decided
this and the next three rules in [#1773](../decisions/log.md#1773). A
declared role is matched by `upper()`, and each statement names it in the
server's spelling. A declared role that matches two roles, such as
`acme_role@%` and `ACME_ROLE@%`, is refused at plan time, exit 5, and the
message names both. So is an account that holds two roles whose names differ
only in case, as on Oracle (§7.1) and PostgreSQL. The account is created as
the config writes it, not folded as on PostgreSQL. The server stores the host
part in lower case (measured on 8.4.13), so a personal account's `vault_path`
delivery writes under `user@host` with the user as written and the host in
lower case, the name a later reset reads (UC-2 §6.6). A
create of an account that exists is refused with `1396` (UA4), which §6 reads
as another actor's create where a read then finds the account. A create is refused at plan
time, exit 5, where the server has an account, at any host, whose user part
differs from the declared one only in case, and the message names that
account. So no second account a DBA reads as the same name is made. A
mandatory role cannot be declared: it is refused at plan time, exit 9, as for
a `role:` rule (#1225). Before it plans a target, the run asks each `role:`
entry it acts on there UC-2's question, as UC-2's verbs do, on every run: a
`role:` that names a mandatory role, or a role one holds, would admit every
account, and is refused, exit 9 (#1816).

**An account that other accounts hold.** A role is an account, so a declared
account may appear as a role in `mysql.role_edges`. Each account that holds it
would gain what `user apply` grants it, and the config declares none of them
(invariant 5). So the plan refuses it at plan time, exit 5, and names the
accounts that hold it.

**The same user at another host.** The server sends a client to the account
whose host matches it most closely. So creating `acme_app_user@10.%` where
`acme_app_user@%` exists moves the logins from `10.x` to the new account, and
those clients start to fail. A create is refused at plan time, exit 5, where
the user exists at a host that the config does not declare on that target,
and the message names that account. Where the config declares both, the run
creates, and the clients from `10.x` then need the new account's own
password: the config declares that they move.

**Direct privileges.** The global privileges granted to the account: the
static ones in `mysql.user` and the dynamic ones in `mysql.global_grants`.
They are reported, and never changed. Schema and table grants are not read:
UC-5's `report privileges` lists them. Guardrail check 9, which refuses an
account with a global privilege, runs on MySQL only for a verb that sets a
password (`02-mysql-privileges.md` §5). `user apply` sets none on an account
that exists, so it reports such a privilege and does not refuse the account.

**In effect at logon.** A granted role is not active at logon unless it is a
default role. `user apply` makes each declared role a default role with
`SET DEFAULT ROLE`. The statement replaces the whole default set, so it names
the declared roles and every role the run keeps that is already default, as
on Oracle. A role is an account, so it is named with its host:
`acme_read_role@%`. With the server variable `activate_all_roles_on_login`
on, every granted role is active at logon, default or not. The tool still
sets the default roles, so the account stays set up if the variable is
turned off.

**Never revoked by `roles_exact`.** The roles in `@@global.mandatory_roles`,
which the server gives every account. `mysql.role_edges` records no grantor,
so `roles_exact` revokes every other held role that the config does not list,
as §4 says for every product, and the run-as account needs the right to revoke
each one (below).

**The run-as account** needs `CREATE USER` to create an account, and the right
to grant or revoke each role the run would grant or revoke: `WITH ADMIN
OPTION` on the role, or `ROLE_ADMIN`. `CREATE USER`, which the run-as account
already holds, is enough for `SET DEFAULT ROLE` on another account, and an
account without it is refused. A run-as account that can use `SYSTEM_USER`,
itself or through a role, is refused before any account is read, exit 9, as
the tool refuses one everywhere else
(`../design/02-mysql-privileges.md` §2): it could change root's password. Without the right to a role, a grant or a
revoke of it is refused with `1227`. A grant of a role that does not exist
gets the same answer. A grant of a role already held, and a revoke of one not held, succeed and
change nothing (UA3, UA4). So the plan reads each declared role first, and
names one the server does not have at plan time, exit 5. The run plans as
the run-as account, which therefore needs the reads the tool account has, and
`SELECT` on `mysql.default_roles` (`../design/02-mysql-privileges.md` §9).

**Also refused at plan time**, exit 5: a declared role with a global
privilege, which guardrail check 9 refuses, since the account would gain it;
and a create whose user part is longer than 32 characters, the longest the
server keeps.

### 7.4 MariaDB

**The create.** The driver computes the value that the account's plugin
stores, and sends it, as for a password change
(`../design/02-mariadb-privileges.md` §6, invariant 15):

```sql
CREATE USER `acme_app`@`10.%` IDENTIFIED VIA ed25519 USING '<value>'
```

MariaDB keeps every other form of the password in its logs and its statement
history as sent, `CREATE USER … IDENTIFIED BY` among them. It keeps this
create as sent too, so the general log, the slow log, the statement history
and the binary log hold the value, and none holds the password, on 10.11.19,
11.4.13, 11.8.9 and 12.3.3 (`sql/mariadb/19_user_apply_probe.py`, UA1). The
`ed25519` plugin is not installed by default, and a create that names it
then fails, `1524` (UA4). So the plan reads `information_schema.plugins`, and
refuses a create whose plugin is not active at plan time, exit 5, naming the
plugin.

**The attributes.** The name is `user@host`, as on MySQL. A new account has no
plugin to read, so the entry names it in `mariadb.plugin`:
`mysql_native_password` or `ed25519`, the plugins the driver computes a value
for. The key has no default. An entry that would create a MariaDB account
without it is refused at plan time. On an existing account whose plugin
differs, the plugin is not changed: a new plugin needs a new password, and
`user apply` never sets one on an existing account (§4). The result lists it
as an attribute reported and not changed, as Oracle's default tablespace on
an account with segments (§6, §9): the finding `PLUGIN_NOT_CHANGED`, whose
subject is the account's plugin. It does not count against the account
being set up, and a second run reports `changed: false`. MariaDB has no profiles, so a policy with `account.profile` is
refused by the absent `profile_management` capability, exit 5.

**Roles.** A MariaDB role has no host, so `roles:` names a role alone, as a
`role:` rule does (#1272). A role name with `@` is refused when the file
loads, exit 9. A role that `PUBLIC` reaches cannot be declared: every account
already holds it, and it is refused, exit 9, as for a `role:` rule. Before it
plans a target, the run asks each `role:` entry it acts on there UC-2's
question, as UC-2's verbs do, on every run: a `role:` that names a role
`PUBLIC` reaches would admit every account, and is refused, exit 9 (#1816).

**Names and case.** MariaDB compares a user's and a role's name exactly, and
the host part without case. The tool matches as on MySQL (§7.3). The
maintainer decided this and the next three rules in
[#1785](../decisions/log.md#1785). A declared role is matched by `upper()`,
and each statement names it in the server's spelling. A declared role that
matches two roles is refused at plan time, exit 5, naming both. So is an
account that holds two roles whose names differ only in case: MariaDB
compares role names exactly, so both can be granted to one account. The
account is created as the config writes it. A create is refused at plan time, exit 5,
where the server has an account, at any host, whose user part differs from
the declared one only in case.

**The same user at another host.** As on MySQL, a create is refused at plan
time, exit 5, where the user exists at a host that the config does not
declare on that target, and the message names that account. Where the config
declares both, the run creates.

**Check 9.** On MariaDB check 9 refuses an administrator for verbs that set
no password too, such as `account suspend`
(`../design/02-mariadb-privileges.md` §5). `user apply` follows it: an
existing account that check 9 refuses is `SKIPPED`, with the finding, and
gets no role. As with the checks of §4, it is not counted as set up, and the
exit code follows §6. Unlike on MySQL, where `SYSTEM_USER` protects root,
nothing protects it here. A declared role that check 9 would count, such as
one that holds `SUPER`, is refused at plan time, exit 5, naming the privilege
and its object, as on MySQL: the account would gain the privilege, and check
9 would then refuse it for every other verb.

**Direct privileges.** The global privileges granted to the account, read as
check 9 reads them: the `*_priv` columns of the `mysql.user` view, and the
optional view `sopuli.global_privileges` where it is installed
(`../design/02-mariadb-privileges.md` §2.1). `mysql.global_priv` is not read,
since it holds every account's stored password value. The privileges are
reported, and never changed. Schema and table grants are not read: UC-5's
`report privileges` lists them.

**In effect at logon.** A granted role is not active at logon unless it is
the account's default role, set with `SET DEFAULT ROLE … FOR`. An account
has one default role, not a set: `SET DEFAULT ROLE` naming two roles does not
parse (UA3). So an entry that declares more than one role for a MariaDB
target is refused at plan time, exit 5. A DBA who
wants several roles in effect grants them to one role, and declares that role.
Setting the declared role replaces the account's default role. So under
add-only, where the account's default role is an extra role, the plan refuses
that account at plan time and names the role, instead of taking it out of
effect.

A revoke leaves a revoked default role stored, and the account then logs in
with no role (UA3). A grant of that role later makes it active again (UA4). So a
role counts as in effect only when the account holds it and it is the
default, and where `roles_exact` revokes the default role and no declared
role replaces it, the run also sends `SET DEFAULT ROLE NONE FOR` the account.

**Never revoked by `roles_exact`.** `PUBLIC`, which every account holds. A role
`PUBLIC` holds is in effect for every account, and is not revoked from one.

**The run-as account** needs `CREATE USER` to create an account, `ADMIN
OPTION` on each role the run would grant or revoke, and `UPDATE` on the
`mysql` schema for `SET DEFAULT ROLE … FOR` another account. Without that,
the statement is refused, `1044`, and `UPDATE ON mysql.global_priv` alone is
not enough (UA3, UA6). The maintainer chose to require it
([#1786](../decisions/log.md#1786)). The plan checks it, and where it plans a
default-role step and the run-as account lacks it, refuses the target at plan
time, exit 5, naming the grant. A grant or a revoke of a role the account
does not administer is refused, `1698`, with SQLSTATE 28000, the class of a
failed login, so the driver maps it by its number, not as an authentication
failure. A grant of a role that does not exist gives `1959`, and a revoke of
a role the account does not hold gives `1962`, unlike MySQL, where it
succeeds. So the plan reads the roles first, as on MySQL. The run plans as
the run-as account, which therefore needs the reads the tool account has, and
the column grant `SELECT (default_role)` on `mysql.user`, which is optional
for the tool account (`../design/02-mariadb-privileges.md` §2.1). The run
reads its own rights from its `SHOW GRANTS`, and keeps only each privilege
and where it applies, not the stored value that the lines carry. A create of an
account that exists gives `1396` (UA4), which §6 reads as another actor's
create where a read then finds the account. MariaDB has no `SYSTEM_USER`, so
nothing protects root from the run-as account
(`../design/02-mariadb-privileges.md` §1). That is the run-as account's own
power, not one the tool adds: `CREATE USER` alone already lets it change
root's password, so `UPDATE` on `mysql` adds little to it.

### 7.5 SQL Server

**The create.** The driver computes the `0x0200` or `0x0300` value on the
client, as for a password change, and creates the login with it. Then it
creates a database user for the login in each database the entry names
(`../design/02-mssql-privileges.md` §6.2, invariant 15):

```sql
CREATE LOGIN [acme_app] WITH PASSWORD = 0x… HASHED, CHECK_POLICY = ON, CHECK_EXPIRATION = OFF, DEFAULT_DATABASE = [acme]
CREATE USER [acme_app] FOR LOGIN [acme_app] WITH DEFAULT_SCHEMA = [dbo]
```

Each statement is a batch of its own, never inside `EXEC`. Each step in a
database reads the server again before it sends anything: a `create user`
where the login has a user by now, a `grant` of a role the user holds by
now, and a `revoke` of a role the user no longer holds, send nothing. A
refusal of the plan-time check that holds by now refuses the step, with a
message to run again: a database the run can no longer change, or that the
run-as login can no longer enter as a user or read, a `create user` in an
Availability Group, and a role guardrail check 4 refuses. After a
step's `USE`, a second `USE` returns the session to the database it started
in. The server takes a
`CREATE LOGIN` with a value the driver computed, of the version the session
reads (`18_user_apply_probe.py`, CT1). A `0x0300` value is refused on 2019,
`15021` (`11_hash_version_probe.py`, HV5). Unlike `ALTER LOGIN`, the
create takes the value with `CHECK_POLICY` on, by default or by name, and
the login then has the policy on and expiration off (CT0, #1791). The
server keeps the create as it keeps `ALTER LOGIN … HASHED`: the value, never
the password. A server audit's
`BATCH_COMPLETED_GROUP` keeps the last half of the value's hex digits, also
for a create that fails (`../design/02-mssql-privileges.md` §6.1, CT1 and
CT3). A login that exists is refused, `15025`. The same run-as login may
turn `CHECK_POLICY` and `CHECK_EXPIRATION` on after a create with the policy
off, and the password still logs in (CT4, CT5).

A login that already exists may lack a user in a database the entry names,
such as after a run where one `CREATE USER` failed. The plan then has a
`create user` step for each such database (§4), and runs it whether or not the
login was created in this run, so a second run converges.

**The attributes.** `mssql.databases`: the databases in which the login gets a
user. `roles` names database roles, and each is granted in each of these
databases, with `ALTER ROLE … ADD MEMBER`. Server roles are not in scope:
guardrail 9 refuses a login with administrative grants as a managed account
(`../design/02-mssql-privileges.md` §5). SQL Server has no profiles, so a
policy with `account.profile` is refused by the absent `profile_management`
capability, exit 5.

The maintainer decided this and the rules up to *In effect at logon* in
[#1790](../decisions/log.md#1790). `mssql.databases` is required where
`roles` is set, and refused on another product's target, when the file
loads, exit 9. Without it, a login gets no database user. A listed name
with a `.` is refused when the file loads, since a role is keyed
`<database>.<role>`, and so are a name that starts or ends with a space and
a name the list holds twice by `upper()`. A listed database that is not `ONLINE`, is read-only, is not `MULTI_USER`, or whose
replica is not the primary, readable or not, refuses the target at plan
time, exit 5.

**Names and case.** The server's collation decides how logins compare, and
each database's collation how its users and roles compare. The tool matches
as on PostgreSQL and MySQL (§7.2, §7.3). A declared role is matched by
`upper()`, and each statement names it in the server's spelling. A declared
role that matches two roles, possible only under a case-sensitive collation,
is refused at plan time, exit 5, and the message names both. So is a login
that holds two roles whose names differ only in case, in one database, as on
the other products. The login is created as the config writes it.

**The policy flags.** `CHECK_POLICY` and `CHECK_EXPIRATION` are a declared
attribute, `mssql.check_policy` and `mssql.check_expiration`, by default
policy on and expiration off, as `CREATE LOGIN` sets them. Expiration on
with the policy off is refused when the file loads, exit 9: the server
keeps expiration only with the policy on. The create sends the declared flags in its own statement, which the
server takes with a `HASHED` value (`18_user_apply_probe.py`, CT0), so a new
login never has the policy off. On a login that exists they are compared on
every run, as any attribute (§4), and a difference is the `attribute` step
`policy_flags`, one `ALTER LOGIN … WITH CHECK_POLICY = …, CHECK_EXPIRATION =
…` that sets both, with no `USE` (`19_login_flags_probe.py`, FL1 to FL4). It
needs `ALTER ANY LOGIN`; without it the target is refused at plan time, exit
5. That holds for a login whose entry sets neither flag: its flags are
compared with the defaults, so a login a DBA gave `CHECK_EXPIRATION = ON` by
hand is turned back to off unless the config declares it on. Where the config
declares `CHECK_EXPIRATION` on, the run turns it on for an existing login, and
the password's age then counts. On Windows the server takes the maximum
password age from the host's or the domain's policy, and a login whose
password is older than that is expired the moment the flag is on: the
server takes the `ALTER LOGIN` with no error, and the login is then refused,
`18487` (`20_password_age_probe.py`, PA3). No catalog view shows that age,
so the plan tries the step: `BEGIN TRANSACTION`, the `ALTER LOGIN`, a read
of `LOGINPROPERTY(…, 'IsExpired')`, and `ROLLBACK`. A login whose password
it would expire is refused at plan time, exit 5, with a hint to rotate the
password first ([#1814](../decisions/log.md#1814)). The step tries again
before it is sent. The trial is a write that is rolled back: a server audit
may record its `ALTER LOGIN`, also on `--dry-run`. On Linux no such expiry
was measured (`18_user_apply_probe.py`, CT5).

A personal entry that names its accounts in `accounts:` declares the flags as
an application entry does, and they are compared the same way. An entry
declared by `role:` gets roles only: the logins it admits keep the flags they
have, which a DBA may have set by hand, so adding `roles` to such an entry
changes no login's flags. `mssql.check_policy` or `mssql.check_expiration` on
it is refused when the file loads, exit 9, as `mariadb.plugin` is
([#1795](../decisions/log.md#1795)). Its `mssql.databases` loads, since its
`roles` need them; without `roles` they would only give each login it admits a
user, so they are refused when the file loads, exit 9. A `profile:` entry is refused on SQL Server, which has no
profiles, by the absent `profile_management` capability, exit 5.

The plan leaves a login's flags alone, and reports the finding
`POLICY_FLAGS_HELD`, while UC-1's `policy_flags` record is held for it in the
vault: a rotation turned the policy off on purpose, and will set the flags
back itself, to the flags it recorded; a `user apply` after it sets the
declared ones. The record is read during the plan, `--dry-run` included, and
only for a login whose flags differ, so a run that changes no flags reads the
vault only for an account to create. Each document is read once. So a run
that finds such a login needs a vault it can read, as one that creates an
account does: a store that cannot be read refuses the run. The hold comes
before the plan-time check, so a held login needs no `ALTER ANY LOGIN`. A
record of the wrong shape refuses the run, exit 1, as it refuses `creds
apply`.

A personal login's flags are held the same way while UC-2's reset record
keeps them (UC-2 §3.1, the record's `policy_flags`): an unseen reset turned
the policy off and could not set the flags back, and the next reset sets
them back from the record. As the reset does, the plan holds them only while
the login's `CHECK_POLICY` reads off: a record on a login whose policy reads
on is from a reset that stopped before its change, and the next reset reads
the login, not the record. The record is the one under `reset_records:` for
the login and the target. It is read as UC-1's is, during the plan and only
for a login whose flags differ, once for the run and never written; with no
`reset_records:` block there is none to hold.

A `creds apply` that starts after the plan found no record can meet the
step. Its change sends `CHECK_POLICY = OFF` in the same statement as the
value, so a policy the step turned on does not refuse it, and it then sets
the recorded flags back. That race is accepted: the next `user apply` sets
the declared flags. An unseen reset that starts after the plan meets the step
the same way, since it too sends its value with `CHECK_POLICY = OFF` in one
statement, and that race is accepted too. The plan leaves them alone, too, on a
login with `MUST_CHANGE` pending, as after UC-2's seen reset, where the server
refuses to turn a flag off, `15128` (FL5): it reports the finding
`MUST_CHANGE_PENDING` and does not refuse the run. A later run, once the owner
has changed the password, sets them. Neither finding changes the account's
state, as `TABLESPACE_NOT_MOVED` does not.

**A `role:` entry.** A personal entry's `role:` names a server role, as in
UC-2. To find the entry that admits a personal login, the plan reads the
server roles it holds. Before it plans a target, it asks the question of
each `role:` entry `user apply` acts on there, as UC-2's verbs do, on every
run: a `role:` naming `public`, which every login holds, is refused by its
name, exit 9, before any server role is read (#1818). The run-as login
needs `VIEW ANY DEFINITION` wherever such an entry reaches the target, since
without it every login reads as holding no user-defined server role; the plan then refuses the target, exit 5, as `role_lookup`
missing. The hint names the grant, or, where a DENY hides the roles, the
DENY to revoke (`../design/02-mssql-privileges.md` §9).

**An existing database user.** A user mapped to the login by SID counts as
the login's user, whatever its name. A user of the login's name with another
SID, orphaned or another login's, refuses that database at plan time, exit
5, and the message names it.

**Default database and schema.** The create sets `DEFAULT_DATABASE` to the
first database in `mssql.databases`, and each `create user` makes `dbo` the
user's default schema. Neither is compared afterwards. Without
`mssql.databases`, the create sends no `DEFAULT_DATABASE`, and the login's
default is the server's, `master`.

**Direct privileges.** The permissions granted to the user in each listed
database, except `CONNECT`. They are reported, and never changed.
Server-level permissions are guardrail 9's (`../design/02-mssql-privileges.md`
§5).

**Availability Groups.** Each replica gives a new login its own SID, so after
a failover a database user created on the primary maps to no login. A
`create user` in a database that is in an Availability Group is refused at
plan time, exit 5. A create that matches the SID on every replica is its own
issue.

**The roles guardrail check 4 refuses.** `db_owner`, `db_securityadmin`,
`db_accessadmin`, and any role that holds `CONTROL`, `ALTER ANY USER`,
`ALTER ANY ROLE`, `ALTER ANY APPLICATION ROLE` or `IMPERSONATE` in its
database, held directly or through another role. The check counts effective
permissions, implied ones included, so a role that holds `ALTER` or
`CONTROL` on the database is refused too. Each lets its holder manage other
users in the database.

**A fixed role.** Another fixed role, such as `db_datareader`, may be
declared. Only a member of `db_owner` can add to a fixed role or drop from
one (`18_user_apply_probe.py`, RA8). So where the run-as login is not a
member of `db_owner` in that database, the plan refuses the target, exit 5,
and the message names `db_owner`.

**In effect at logon.** A database role's membership is in effect as soon as
it is granted. There is no default-role step.

**Never revoked by `roles_exact`.** `public` and the fixed database roles, such
as `db_datareader` and `db_owner`. A fixed role that was granted by hand is
reported.

**The run-as login** needs `ALTER ANY LOGIN` to create the login, and to
change the policy flags of one that exists, which also reads whether
`MUST_CHANGE` is pending (`19_login_flags_probe.py`, FL5). In each
database it needs a user, `ALTER ANY USER` to create the account's user, and,
for each declared role, `ALTER` on the role or `ALTER ANY ROLE`, to add a
member or drop one. A fixed role, such as `db_datareader`, needs membership
of `db_owner` instead. To read the plan it needs `VIEW DEFINITION` in each
database, or a role there reads as missing, and, for a login that exists,
`ALTER ANY LOGIN` or `VIEW ANY DEFINITION`, or the login reads as missing.
The plan-time check names what is lacking, the first in each database,
exit 5. The
session starts in the run-as login's default
database, and reaches each database with `USE` as a batch of its own. The
server answers a role the login may not change and a role that does not
exist alike, `15151`, and takes the add of a member already in a role, so a
run reads the roles again (`../design/02-mssql-privileges.md` §9,
`18_user_apply_probe.py`, RA1 to RA8, #1791).

---

## 8. Invariants, read for UC-4

**Invariant 5: the config is the whitelist for changes.** `user apply` creates
only an account that an entry names in `accounts:`. A predicate admits no
account that does not exist yet (§3). It changes the roles and attributes of a
declared account only. A personal account is changed only when it is named
with `--account`.

**Invariant 6: vault → database.** For an application account the tool reads
`current` and never writes the vault (§5.1). For a personal account it writes
only what UC-2's unseen reset writes: the delivery method's store, the
metadata record and the lock (§5.2).

**Invariant 7: promotion order.** A create while a `pending` is staged uses
`current`, and the promotion still waits until `creds apply` has set and
confirmed `pending` on the new account too (§5.1). So nothing is promoted
before every declared target has confirmed.

**Invariants 3 and 4: capabilities, refused at plan time.** Every refusal in
§4 comes before anything changes on any target, and names the target and what
is missing. The tool reads what each target has. It never branches on a
version number.

**Invariant 8: `--dry-run` and a plan.** The plan comes first, and
`--dry-run` changes nothing (§4).

**Invariant 9: idempotency.** `user apply` is convergent. A second run reports
`changed: false` and writes no mutation audit record (§6).

**Invariant 2: redaction.** A personal account's first password leaves the
process only at the driver call and through the delivery method, as on UC-2's
unseen reset. The plan, the text output and the run document hold `***` in
its place. An application account's password comes from the vault and leaves
only at the driver call.

**Invariants 13 to 15.** The create follows the rules of a password change on
each product: on Oracle the DDL is issued directly, never in PL/SQL; on
PostgreSQL, MySQL, MariaDB and SQL Server the password never reaches the
server (§7).

**ADR-001.** The service account gains no grant, and `user apply` never
connects as it (§2).

**Audit.** The run document and the `jsonl` events are the record, as for
the other verbs. Each change is one mutation audit record, which names the
DBA's run-as account.

---

## 9. Output

- **Text:** the plan, then one row for each account and target, with what was
  created, granted, revoked and set, and the extra roles kept.
- **Role names:** a step names a declared role as the config spells it, such
  as `grant acme_read_role@%`. On Oracle it names it upper-cased, because an
  unquoted name means that role (§7.1). The statement still names the role in
  the server's spelling, and the roles are still compared by `upper()`. A
  declared role keeps the config's spelling in a step even where the account
  already holds it. A role the account holds that the config does not
  declare is named in the server's spelling (#1784).
- **JSON:** the run document, with a new `command` value, `user.apply`, and
  per-target results that say what was created, granted, revoked and set. Each
  result lists the extra roles kept under add-only, the direct privileges
  found, and an attribute that was reported and not changed. This is run
  schema 1.114, a minor bump, and a sample is checked against the schema
  (invariant 12). Run schema 1.115 adds the three finding codes of §7.2,
  PostgreSQL's `GRANT_KEPT`, `NOT_INHERITED` and `NOINHERIT`. Run schema 1.116
  adds MariaDB's `PLUGIN_NOT_CHANGED` (§7.4), 1.117 SQL Server's step,
  `create_user` (§4), and 1.118 SQL Server's `MUST_CHANGE_PENDING` and
  `POLICY_FLAGS_HELD` (§7.5).
  `03-json-output.md` §3 has the state `CREATED`, the six action kinds and
  `results[].provision_findings`.
- **A personal account's create** names the delivery method in
  `results[].delivered` and records the hand-over in `results[].handover`, as
  an unseen reset does (UC-2 §6.3). The text prints the retrieval credential
  after the table; under `--output json` it goes to stderr, never into the
  document. A dry run's `create` step names the method.

---

## 10. Decisions

| Question | Answer |
|---|---|
| One verb or several? | One convergent verb, `user apply` ([#1742](../decisions/log.md#1742)) |
| What of roles the config does not list? | Kept and reported by default; revoked with `roles_exact: true`, never a built-in role, never a direct privilege (§4, [#1742](../decisions/log.md#1742)) |
| Which account does the tool connect as? | The run-as account, never the service account (§2, [#1742](../decisions/log.md#1742)) |
| Does UC-4 drop or lock accounts? | No. Create only ([#1742](../decisions/log.md#1742)) |
| Does UC-4 create or alter profiles? | No. It assigns the policy's `account.profile` (§3, [#1743](../decisions/log.md#1743)) |
| Does UC-4 install the service account? | No. A DBA runs `sql/oracle/00_install.sql` ([#1743](../decisions/log.md#1743)) |
| Where does an application account's first password come from? | The vault's `current`. No `current` refuses a create. With a staged `pending` the create goes ahead with `current`, and the result says to run `creds apply` (§5.1, [#1743](../decisions/log.md#1743)) |
| How does a personal account get its first password? | On UC-2's unseen path: deliver, then create; not expired; the same record and lock. Never `manual` (§5.2, [#1743](../decisions/log.md#1743)) |
| When does a role count as granted? | When it is in effect at logon (§4, [#1743](../decisions/log.md#1743)) |
| What of a missing role, profile or tablespace? | The run is refused at plan time (§4, [#1743](../decisions/log.md#1743)) |
| What of a default tablespace change on an account with segments? | Reported, not made (§7.1, [#1743](../decisions/log.md#1743)) |
| Does `user apply` take `--force`? | No (§4, [#1743](../decisions/log.md#1743)) |
| May `roles:` name a role that guardrail check 4 refuses, such as `DBA`? | No. Always refused at plan time, and nothing waives it (§4, [#1743](../decisions/log.md#1743)) |
| Which role runs `user apply` on PostgreSQL? | A role with `CREATEROLE` that is not a superuser, with `ADMIN OPTION` on each role it grants or revokes (§7.2, [#1743](../decisions/log.md#1743)) |
| In which spelling does PostgreSQL get a new account? | Lower case, as an unquoted `CREATE ROLE` gives (§7.2, [#1759](../decisions/log.md#1759)) |
| What is a direct privilege on PostgreSQL? | The attributes `CREATEDB`, `CREATEROLE`, `REPLICATION` and `BYPASSRLS`, never changed. Check 4 turns away an account with any of the last three; `CREATEDB` is reported. Object grants are not read (§7.2, [#1759](../decisions/log.md#1759)) |
| What does `roles_exact` do with a membership another role granted, on PostgreSQL 16 and later? | Keeps it, reports it, and counts it as kept (§7.2, [#1759](../decisions/log.md#1759)) |
| What of an existing MariaDB account whose plugin differs from `mariadb.plugin`? | Reported, not changed (§7.4, [#1785](../decisions/log.md#1785)) |
| What of an existing MariaDB account that check 9 refuses? | `SKIPPED`, with the finding (§7.4, [#1785](../decisions/log.md#1785)) |
| What does the run-as account need on MariaDB to set a default role? | `UPDATE` on the `mysql` schema, checked at plan time (§7.4, [#1786](../decisions/log.md#1786)) |
