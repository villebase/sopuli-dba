# sopuli-dba — MySQL privileges and grants

Depends on: `00-principles.md`, `01-configuration.md`

This document says what the tool account is granted on a MySQL server, and what
it must not hold. The probes are in `sql/mysql/`. Which release each probe ran
on, and what it showed, is in [`../measurements.md`](../measurements.md).

A MySQL target is the whole server
([`01-configuration.md`](01-configuration.md) §*`mysql:` on a target*). An
account is a user name and a host pattern, such as `'acme_app'@'10.%'`. The
user name is case-sensitive and the host is not (`05_identity_grants_probe.py`,
ID1 to ID3).

---

## 1. The model: `CREATE USER`, never `SYSTEM_USER`

The tool connects as an account that holds the global privilege `CREATE USER`.
That privilege lets an account change another account's password, lock and
unlock it, expire its password, and drop it. It works on any account that does
not hold `SYSTEM_USER`, also one that holds every other privilege
(`05_identity_grants_probe.py`, TG3).

`SYSTEM_USER` protects an account from an account that does not hold it. An
account with `CREATE USER` alone is refused root's password, and `ACCOUNT LOCK`
on root and `mysql.sys`, with `1227` (TG1). On a new server, root and the
`mysql.*` system accounts hold `SYSTEM_USER` (TG2).

**The tool account never holds `SYSTEM_USER`.** With it, the tool account
changes root's password (TG6). No operation of the tool needs that. This is the
MySQL form of the PostgreSQL rule that the tool account is never a superuser
([`02-postgres-privileges.md`](02-postgres-privileges.md) §1).

So the tool refuses an account that can use `SYSTEM_USER`. Every session reads
the server's version first, and then the tool account's own grants (§2.2). It
refuses the target with `SOPULI-20007`
([`03-json-output.md`](03-json-output.md) §3) before it reads anything else.
The login itself succeeds, so the refusal is the tool's and not the server's.

"Can use" includes a role. The tool refuses an account that holds
`SYSTEM_USER` through a role granted to it, whether the role is active or not,
and through a role granted to that role. The account can `SET ROLE` to a role
that is not active, so the privilege is one statement away. PostgreSQL refuses
a member of a superuser role for the same reason. A `GRANT` line of
`SHOW GRANTS` that the tool cannot parse, and that names `SYSTEM_USER` or
`ALL PRIVILEGES`, is refused too: the tool cannot tell where it applies.

The refusal covers `SYSTEM_USER` that the account holds or can activate. It
does not cover a privilege that lets the account grant itself more, such as
`ROLE_ADMIN`, which grants any role, or `SET_USER_ID` and `SET_ANY_DEFINER`,
which create a routine that runs as root. The tool account must not hold
these either. `doctor --check-privileges` reports them as over-granted (§2.3).

A mandatory role, which the server gives every account, is read as any other
role is. The server refuses to make a role that holds `SYSTEM_USER` mandatory,
`3880`, and refuses to grant `SYSTEM_USER` to a mandatory role, `3897`. It
does accept `SYSTEM_USER` on a role already granted to a mandatory role, and
the tool account then reaches it (`07_own_grants_probe.py`, OG4 to OG6).

`SYSTEM_USER` protects only the accounts that hold it. An administrative
account without it is not protected, and the tool account can change its
password. Guardrail 9 refuses such an account as a managed account (§5).

---

## 2. The grants

### 2.1 The tool account

The account name includes the host the tool connects from. These statements
create the tool account for the tool host `192.0.2.10` and give it its grants.
Run them as an administrator.

```sql
CREATE USER 'sopuli_admin'@'192.0.2.10' IDENTIFIED BY RANDOM PASSWORD;
GRANT CREATE USER ON *.* TO 'sopuli_admin'@'192.0.2.10';
GRANT SELECT (User, Host, plugin, account_locked, password_expired,
              password_last_changed, password_lifetime,
              Select_priv, Insert_priv, Update_priv, Delete_priv, Create_priv,
              Drop_priv, Reload_priv, Shutdown_priv, Process_priv, File_priv,
              Grant_priv, References_priv, Index_priv, Alter_priv, Show_db_priv,
              Super_priv, Create_tmp_table_priv, Lock_tables_priv, Execute_priv,
              Repl_slave_priv, Repl_client_priv, Create_view_priv, Show_view_priv,
              Create_routine_priv, Alter_routine_priv, Create_user_priv, Event_priv,
              Trigger_priv, Create_tablespace_priv, Create_role_priv, Drop_role_priv)
  ON mysql.user TO 'sopuli_admin'@'192.0.2.10';
GRANT SELECT ON mysql.global_grants TO 'sopuli_admin'@'192.0.2.10';
GRANT SELECT ON mysql.db            TO 'sopuli_admin'@'192.0.2.10';
GRANT SELECT ON mysql.tables_priv   TO 'sopuli_admin'@'192.0.2.10';
GRANT SELECT ON mysql.columns_priv  TO 'sopuli_admin'@'192.0.2.10';
GRANT SELECT ON mysql.procs_priv    TO 'sopuli_admin'@'192.0.2.10';
GRANT SELECT ON mysql.proxies_priv  TO 'sopuli_admin'@'192.0.2.10';
GRANT SELECT ON mysql.role_edges    TO 'sopuli_admin'@'192.0.2.10';
```

`IDENTIFIED BY RANDOM PASSWORD` makes the server draw the password. The server
returns it once, in the statement's result, in the column `generated
password`. The statement text holds no password. The server writes a password
it parsed as `<secret>` in its logs, but a statement that fails to parse stays
in `performance_schema`'s statement history as it was sent, password included
(`01_password_text_probe.sql`). With `RANDOM PASSWORD`, a mistyped statement
holds no password either. Store the returned password where the target's
`admin.auth` reads it ([`01-configuration.md`](01-configuration.md)
§*`admin:`*).

The target's `admin.username` is the user name alone, `sopuli_admin`. The
server chooses the account by the host the tool connects from.

The column grant on `mysql.user` lets the tool read an account's plugin, lock
state and password expiry. It names columns, so the tool account cannot read
the stored hash, `authentication_string`, or `User_attributes`, which holds a
retained password's hash. The server refuses both with `1143`
(`05_identity_grants_probe.py`, TG5). Do not grant `SELECT` on the whole table
instead. §4 says what the tool reads with it.

The `*_priv` columns and the seven whole tables are what guardrail 9 reads
(§5): another account's global privileges, its grants on the `mysql` schema,
its proxies and its roles. None of them holds a hash. Probe 06
(`06_rollover_privileges_probe.py`) read the `*_priv` columns (PV1),
`global_grants` (PV2), `role_edges` (PV5), and `proxies_priv`, `db` and
`tables_priv` (PV7) with these grants. `columns_priv` and `procs_priv` hold
names and privilege sets only: their columns on 8.4.13 are `Host`, `Db`,
`User`, the table and column or routine name, `Grantor`, the privileges and
`Timestamp`.

The same two reads resolve a `role:` rule in `personal_accounts:` (UC-2 §2,
#1225). A role is a row in `mysql.user`, and `mysql.role_edges` says whom it
is granted to. `account list` follows `role_edges` down from the role to every
account below it, and a verb follows it up from an account to its roles. So
the session reports `role_lookup` and needs no other grant for it.

Three grants are optional. The tool works without them, and `doctor
--check-privileges` lists none as missing:

```sql
-- report accounts: the failed-login count; creds check: the lockout guard.
-- On 9.7.4 and later (#1461, #1515).
GRANT SELECT ON performance_schema.temporary_account_locks TO 'sopuli_admin'@'192.0.2.10';
-- report privileges: which roles are active at login (#1482).
GRANT SELECT ON mysql.default_roles TO 'sopuli_admin'@'192.0.2.10';
-- report accounts: the failed-login limit; report privileges: the partial
-- revokes (#1502). sql/mysql/account_state_view.sql creates the view and
-- makes this grant.
GRANT SELECT ON sopuli.account_state TO 'sopuli_admin'@'192.0.2.10';
```

None holds a hash. Without the first, or on a server that has no such table,
such as 8.0 and 8.4, the count is `unknown` (§2.4). Without the second,
`report privileges` says whether a role is active at login is *not checked*,
unless `activate_all_roles_on_login` is on, and exits 4. Without the third,
the failed-login limit is *not checked*, and so are the global privileges
where `partial_revokes` is on (§2.4). A column grant on the view must cover
every column the tool reads.

Give the account no other privilege, and no role.

### 2.2 What the tool reads about itself

The tool reads the tool account's own grants with two statements. Both need no
grant: any account can read its own grants.

1. The roles granted to the tool account itself, from
   `INFORMATION_SCHEMA.APPLICABLE_ROLES`, where the grantee is the account. The
   view lists every role the account has, default or not, and a mandatory role
   with the account as its grantee.
2. `SHOW GRANTS FOR CURRENT_USER() USING` each of those roles, or `SHOW GRANTS`
   where there are none.

Neither statement is enough alone (`07_own_grants_probe.py`, OG2 and OG3):

- `SHOW GRANTS` without `USING` expands only the active roles. A role that is
  granted and not active is listed by name, and its privileges are not.
- `SHOW GRANTS … USING` expands exactly the roles it names, and the roles
  granted to them. It drops an active role that it does not name. So the tool
  names every role from the first statement.
- `SHOW GRANTS FOR` a role is refused, `1142`: it needs `SELECT` on
  `mysql.user`.
- `INFORMATION_SCHEMA.USER_PRIVILEGES` lists only the grants made to the
  account itself, never a role's.

`SHOW GRANTS` prints one line per grant. The tool parses each line by its
shape. A line of another shape, such as the `REVOKE` lines that
`partial_revokes` prints, is kept as text. §1 says when such a line is
refused, and §2.3 how the audit reports it.

### 2.3 What `doctor --check-privileges` reads

`sopuli doctor --check-privileges` reports what the tool account holds. It
warns and never fails ([P5](../decisions/log.md#p5)). It reads the grants of
§2.2, with every role expanded, the account's name from `CURRENT_USER()`, and
every role the account reaches from `INFORMATION_SCHEMA.APPLICABLE_ROLES`. None
of these reads needs a grant.

| Reported as | What it is |
|---|---|
| held or missing | `CREATE USER` on `*.*` |
| held or missing | `SELECT` on each column of `mysql.user` in §2.1. Column names are compared without case, as MySQL compares them |
| held or missing | `SELECT` on each of the seven whole tables in §2.1. `ALL PRIVILEGES` on one of them holds it too |
| over-granted | every other privilege the account holds or can activate, on any object, each as `<privilege> ON <object>`. This includes `GRANT OPTION`, and `ADMIN OPTION` on a role |
| unaudited | a line of `SHOW GRANTS` that the tool cannot parse |
| unreadable | `mysql.user`, where the server refuses the read of §4 with `1142` or `1143`: the column grant of §2.1 is missing |
| a remedy line | each declared account that does not exist, that uses another plugin, or whose user name also exists at a host the config does not declare (§4) |

**Everything outside §2.1 is over-granted.** The audit does not keep a list of
dangerous privileges. MySQL adds dynamic privileges in new releases, and a list
would miss them. A privilege that comes through a role is reported as one
granted directly is, because the account can use it either way. The report
lists every role the account reaches, so a reader can see where an over-grant
comes from.

A broader grant that includes one of §2.1's counts as held, because the tool
can do what it needs, and as over-granted, because it can do more. `SELECT` on
`mysql.user` as a whole, on `mysql.*` or on `*.*` holds the column grant;
`SELECT` on `mysql.*` or `*.*` holds the seven tables too; and
`ALL PRIVILEGES ON *.*` holds every grant. Where `SHOW GRANTS` also prints a
line the tool cannot parse, such as a `partial_revokes` `REVOKE` that may take
`mysql` out of a broader grant, only the exact column grant counts as held.
A database pattern, such as `` `%`.* ``, never counts: the tool does not
match patterns. Database and table names are
compared exactly, as a Linux server compares them, so a grant on `MYSQL`.`USER`
is not the system table's. Where something is missing, the hint gives the
statements that grant it.

`USAGE` is not reported. It means no privilege, and every account has it.

### 2.4 What the reports can read

`report accounts` (#1461), `report history` (#1460) and `report privileges`
(#1482) run on MySQL. `report privileges` reads each level's table whole,
once (`sopuli/driver/mysql/privilege_survey.py`). This is what the tool account can
read for them with §2.1's grants, and what each further read would cost. It
was measured on 8.0.46, 8.4.13 and 9.7.4 (`10_report_read_probe.py`, #1448).

`report accounts` reads one row per `user@host` from `mysql.user`, and leaves
out each account that `mysql.role_edges` names as a granted role. Where a
`personal_accounts:` rule names a `role:`, it also reads that role's members,
as `account list` does (#1495). Its lock is
`account_locked`. Its lifetime is `password_lifetime`, or
`@@default_password_lifetime` where that is NULL. Its failed-login limit is
read from the optional view `sopuli.account_state` (below, #1502), and is
*not checked* without it. Its failed-login count is read from
`performance_schema.temporary_account_locks` under §2.1's optional grant. A
row there with `LOCKED` `YES` is a block after failed logins, and the account
reads as locked, but not by somebody.

- **An account is a user name at a host.** One name at three hosts is three
  rows of `mysql.user`, each with its own lock, expiry, lifetime and date of
  the last change. A role is a row too, and reads as locked and expired, as a
  locked account with an expired password does. A role that no account holds
  reads the same. Only `mysql.role_edges` tells them apart, and only for a
  role that is granted to someone.
- **Lock, expiry and lifetime.** `account_locked`, `password_expired` and
  `password_lifetime` read per account: `password_lifetime` is the days,
  `0` for `PASSWORD EXPIRE NEVER`, and NULL for the server's default.
  The tool account reads the default, `@@default_password_lifetime`.
- **The failed-login limit cannot be read with §2.1.** `FAILED_LOGIN_ATTEMPTS`
  and `PASSWORD_LOCK_TIME` are kept only in `User_attributes`, which also
  holds a retained password's hash, and in `SHOW CREATE USER`, which prints
  the hash. The tool account is refused both, `1143` and `1044`.
  `INFORMATION_SCHEMA.USER_ATTRIBUTES` shows `ATTRIBUTE` NULL for an account
  with a limit. A view that a DBA creates reads them (below).
- **The count of failed logins** is in no table on 8.0.46 and 8.4.13. A block
  answers `3955` to every password and changes nothing the tool account
  reads. 9.7.4 has `performance_schema.temporary_account_locks`, with the
  limit, the attempts left and whether the account is blocked, per account
  with a limit. The tool account reads it with `SELECT` on the table, which
  holds no hash; without it, `1142`. `ACCOUNT UNLOCK` resets the row.
- **The date of the last change** is `password_last_changed`. A change by
  hash, as the driver sends it, sets it, and so does a change with `RETAIN
  CURRENT PASSWORD`. `ACCOUNT LOCK` and `PASSWORD EXPIRE` do not.
- **Roles.** A recursive query over `role_edges` gives each account's roles,
  nested ones included, with the path and `WITH_ADMIN_OPTION`. The fixture's
  six grants, reached through two nested roles and read from the tables of
  §2.1, are each in root's `SHOW GRANTS … USING` the role, which shows no
  other privilege. Only those six were compared. Which role is a default role is in
  `mysql.default_roles`, which §2.1 does not grant, `1142`. Its four columns
  are names only. `@@mandatory_roles` and `@@activate_all_roles_on_login`
  read without a grant.
- **Which roles are active without `SET ROLE`** (`11_role_activation_probe.py`,
  #1482). At login, the default roles are active, and so is every role one of
  them holds. A role granted and not a default is not. With
  `activate_all_roles_on_login` on, every role the account holds is active.
  A role in `@@mandatory_roles` has no row in `role_edges` or
  `default_roles`. It is active once it is set as a default role, which the
  server accepts. Otherwise it is inactive on 8.0.46 and 8.4.13 and active
  on 9.7.4, and nothing the tool account reads tells the two apart. The
  shared survey (`sopuli/driver/mysql_family/privilege_survey.py`) builds
  one row per path from these rules, and says *not checked* for such a
  mandatory role.
- **Privilege levels.** Each level has its table, and §2.1 reads them all:
  static global privileges in the `*_priv` columns, dynamic ones in
  `global_grants`, schema grants in `db`, table grants in `tables_priv`,
  column grants in `columns_priv`, routine grants in `procs_priv` and proxy
  grants in `proxies_priv`. `information_schema`'s `*_PRIVILEGES` views show
  the tool account none of another account's grants, and `SHOW GRANTS FOR`
  another account is refused, `1142`.
- **A partial revoke cannot be read with §2.1.** With `partial_revokes` on,
  `SELECT ON *.*` and then a revoke on one schema reads as `Select_priv =
  'Y'`, with no row in `db`, and nothing else the tool account reads shows
  the revoke. It is `User_attributes`' `Restrictions`. `report privileges`
  reads it from the view below, `restrictions`, only where `partial_revokes`
  is on (#1502). A role's revokes are read too. A revoke takes away a static
  global privilege only on the paths that carry it: on 8.4.13 an account
  whose `SELECT ON *.*` was revoked on `acme_hr` was refused there, `1142`,
  and read it once its default role, holding `SELECT ON *.*` with no revoke,
  was active.
- **A view that a DBA creates reads the limit, the partial revokes and a
  retained password** (`12_definer_view_probe.py`, #1490, for #1457). It is
  `sopuli.account_state`, the name MariaDB's view has, and
  `sql/mysql/account_state_view.sql` creates it (#1502). It has `SQL SECURITY
  DEFINER`, runs as a locked account that holds only `SELECT` on
  `mysql.user`, and selects `User`, `Host`, three keys of `User_attributes`
  and one flag: `failed_login_attempts`, `password_lock_time_days`,
  `restrictions` and `retained_password`. `report accounts` reads `User`,
  `Host`, `failed_login_attempts` and `password_lock_time_days`
  (`sopuli/driver/mysql/account_state.py`), after it has checked the view's
  columns, every session. A limit counts only with a lock time: the server
  blocks after failed logins only when both are non-zero (measured on
  8.4.13, #1508). `report privileges` reads `User`, `Host` and
  `restrictions`, where `partial_revokes` is on. A view with a column outside
  the six, one whose columns a command reads the tool account cannot read,
  or one that cannot be read, is not read by that command, and `SOPULI-W073`
  names what is wrong. A principal with a static global privilege that the
  view does not list leaves the global level *not checked*, with the reason:
  no row is not the same as no revoke. No verb that changes an account reads
  it.
  With `SELECT` on it, the tool
  account reads:
  - the failed-login limit and lock days, `-1` for `UNBOUNDED`, and `NULL`
    where neither is set: setting both to 0 removes the keys;
  - the partial revokes, one entry per schema, such as `{"Database":
    "acme", "Privileges": ["SELECT"]}`, gone when the privilege is granted
    on that schema again;
  - whether a password is retained: `1` from `RETAIN CURRENT PASSWORD`,
    through `PASSWORD EXPIRE`, until `DISCARD OLD PASSWORD`. The hash itself
    is `additional_password`, which the view does not select.

  The view gives every row of `mysql.user` and no stored value: the probe
  looked for every fixture value, as hex and as the digest a client would
  print, in all the tool account read, refusals included, and found none.
  The tool account is refused `SHOW CREATE VIEW`, `1142`, and `EXPLAIN`,
  `1345`. It holds no privilege to create a view or a procedure over the
  view, or to update it. A tool account given `CREATE VIEW` on the schema
  could create a view over the view, but that view reads with the tool
  account's own grants: the same six columns, and a view over the hash is
  refused, `1143`. The view and what it gives survive the image's upgrade
  from 8.0.46 to 8.4.13 and 9.7.4, with `partial_revokes` kept on.
- **The view's shape and presence, as the tool account sees them.**
  `information_schema.COLUMNS` and `SHOW COLUMNS` list the view's columns
  before any row is read. Under a column grant they list only the columns
  granted. An absent view, an absent schema and a view without the grant
  all answer `1142`. A definer without `SELECT` on `mysql.user` answers
  `1356`. Root may drop the definer, and the view then answers `1045
  (28000)`, "Access denied", in a session that is already logged in. The
  definer can be a locked account that holds only `SELECT` on `mysql.user`.
  A DBA without `SET_USER_ID` or `SET_ANY_DEFINER` cannot name another
  definer, `1227`.
- **The view does not show a block after failed logins.** `User_attributes`
  keeps the limit and the lock time, and no key changes when an account is
  blocked or unlocked. The count is only in
  `performance_schema.temporary_account_locks`, on 9.7.4, which §2.1's
  optional grant already reads.
- **Cost.** With about 510 accounts and roles and 1000 tables, after one
  untimed run, the role query took 0.04 s or less, and the table grants
  every account reaches through its roles 0.06 s or less.

---

## 3. What must not be granted

Every privilege outside §2.1 is over-granted (§2.3). These matter most:

| Not granted | Why |
|---|---|
| `SYSTEM_USER` | it lets the tool account change root's password. The tool refuses to run with it (§1) |
| `ROLE_ADMIN` | it grants any role, also one that holds `SYSTEM_USER`, to any account, the tool account included |
| `SET_USER_ID`, `SET_ANY_DEFINER` | they create a stored routine or view that runs as another account, such as root |
| `GRANT OPTION`, and `ADMIN OPTION` on a role | they let the tool account pass its privileges or a role on to another account |
| `SUPER` | it bypasses `read_only` and other server-wide limits, and no operation of the tool needs it |
| `PROCESS` | it shows every session's current statement in `SHOW PROCESSLIST`, and no operation of the tool needs it |
| `SELECT` on `mysql.user` as a whole, or on its columns `authentication_string` or `User_attributes` | they read every stored hash, and every retained one |
| any privilege on `performance_schema` | its statement history keeps a statement that fails to parse as it was sent, password included (`01_password_text_probe.sql`) |
| `FILE` | it reads and writes files on the database server, as the server's operating system user |
| `PROXY` | it lets the tool account log in as another account |

---

## 4. Managed accounts

A managed account is one the config declares on a MySQL target, as
`user@host`: `acme_app@10.%`. A bare name is a config error (#1202, decision 4).
The tool splits the name at the last `@`, because a user name may hold `@` and
a host pattern may not.

The tool reads an account from the columns of `mysql.user` that §2.1 grants.
It sends the user name as a bind value and gets every account with that user
name, at any host. It reads all the declared user names in one statement. The
user name compares by case: the column's collation is binary, so `acme_app`
and `Acme_App` are two users. Trailing spaces do not count. The column is
`char(32)`, and 8.4.13 refused `CREATE USER 'acme_app '` beside `'acme_app'`
with `1396`, so the two are one account. The tool drops them too. The host
compares without case,
as the server compares it (`05_identity_grants_probe.py`, ID3): only ASCII
letters fold, as in the column's `ascii_general_ci` collation. The
account's name in a report is the server's spelling.

| Read from | Reported as |
|---|---|
| `account_locked` | locked. A person set it with `ACCOUNT LOCK`. The temporary lock after failed logins is not in `mysql.user` (`04_lock_expiry_probe.py`), so the tool does not know of it |
| `password_expired` | expired. Only `PASSWORD EXPIRE` sets it |
| `password_last_changed` | when the password changed. The session sets `time_zone` to UTC at login, so the server returns this `TIMESTAMP` in UTC |
| `password_lifetime` | when the password expires: that many days after it changed. Once that date has passed, the password is reported as expired too: the server refuses it, and does not set `password_expired`. `NULL` follows the server's `default_password_lifetime`, which any account can read. `0`, in either place, is no limit |
| `plugin` | the refusal below |

**The tool changes only `caching_sha2_password` accounts** (#1202, decision
5). An account on another plugin, such as `sha256_password`, is refused with a
config error, exit 9, when the tool reads it. Every command reads an account
before it changes it, so the refusal comes before anything is sent. The tool
does not move an account to another plugin.

**A user name at an undeclared host is reported.** One user name can exist at
several hosts, each with a password of its own (ID1). The tool changes the
password of the account the config declares, and the other one keeps logging
in with its own password. `doctor --check-privileges` names it (§2.3). It does
not name a locked one, which cannot log in. A role is a locked account with
an expired password, so a role with the same name is not named either.

Where the read of the declared accounts fails, `mysql.user` is unreadable, and
a line says why. The audit of the tool account's own grants is kept, so a
missing grant is still reported.

**The tool knows its own account.** When it reads an account, the tool reads
`CURRENT_USER()`, the account the server matched at login, and compares it as
above: the user exactly, the host without ASCII case. The match is the tool's
own account. Guardrail 7 refuses it unless `--force` waives that, and
guardrail 9 (§5) does not apply to it (#1225, [#1222](../decisions/log.md#1222)).

**A name typed on the command line is compared the same way.** An `account`
verb admits `jdoe@%` for a declared `jdoe@%`, and not `JDOE@%`, which is
another account. It refuses a name without a host at plan time, with exit 9,
because a `profile:` or `role:` rule admits names the file never held
([UC-2](../use-cases/uc-02-personal-account-passwords.md) §2, #1225).

---

## 5. Guardrail 9: a managed account with a global privilege

The tool refuses to manage an account that holds, or can activate, any of
these (decided in [#1222](../decisions/log.md#1222)):

- any privilege `ON *.*` but `USAGE`, static or dynamic;
- any privilege on the `mysql` schema, one of its tables, or one of their
  columns;
- any `PROXY` grant.

No flag waives it. The tool account's `CREATE USER` changes the password of
any account that does not hold `SYSTEM_USER`, an administrative one included
(§1). The tool would then know the password of an account that can change the
server. The rule covers every global privilege rather than a list of
administrative ones. MySQL adds dynamic privileges in new releases, and a list
would miss them. `SELECT ON *.*` also reads every stored hash. An application
account that was given a global privilege out of habit is refused until its
grant is narrowed to its own schema.

**Roles count whether they are active or not.** The account can `SET ROLE` to
any role granted to it, and to a role granted to that role. So the tool follows
`mysql.role_edges` to the end, and reads every role in `mandatory_roles`,
which has no row in `role_edges` (`06_rollover_privileges_probe.py`, PV6). A
default role is a granted role, so `mysql.default_roles` adds nothing. The
setting is split as `SHOW GRANTS` lines are, so a quoted role name may hold
`,` or `@`. A role reached twice, in two spellings of its host, is read once:
hosts compare without case.

| Where | What it shows |
|---|---|
| the `*_priv` columns of `mysql.user` | static privileges `ON *.*` |
| `mysql.global_grants` | dynamic privileges, which are all `ON *.*` |
| `mysql.db` | privileges on a schema. A pattern that matches `mysql`, such as `mysq%`, counts, unless `partial_revokes` is on: the server then reads `%` and `_` as themselves, so only a grant on `mysql` itself counts |
| `mysql.tables_priv`, `mysql.columns_priv` | privileges on a table or column of `mysql` |
| `mysql.procs_priv` | privileges on a stored routine in `mysql` |
| `mysql.proxies_priv` | `PROXY` grants |
| `mysql.role_edges`, `@@global.mandatory_roles` | the roles, read for each of the above |

The refusal names each privilege as `<privilege> ON <object>`, with
`through <role>` where a role gives it.

---

## 6. Where the password text can surface

**The password never reaches the server** (invariant 15). The driver
computes the account's `caching_sha2_password` hash on the client and sends:

```sql
ALTER USER `acme_app`@`10.%` IDENTIFIED WITH caching_sha2_password AS 0x2441243030...
ALTER USER `acme_app`@`10.%` DISCARD OLD PASSWORD
```

The second statement ends any password a person kept with `RETAIN CURRENT
PASSWORD`, which a change without it leaves working
(`03_dual_password_probe.py`, DP4). The tool cannot read whether one is kept,
so it sends it after every change but two, and the server accepts it with
nothing kept (DP1, DP7) ([#1223](../decisions/log.md#1223)).

The two exceptions are UC-1 §6.3's rollover ([#1224](../decisions/log.md#1224)).
`creds rotate --strategy rollover` ends the first statement with `RETAIN
CURRENT PASSWORD` and sends no `DISCARD`, so the old password keeps working
(DP6). `creds apply`, setting again a `pending` that rotation marked, sends
neither: a second `RETAIN` would replace the retained password with the
current one (DP3). `creds apply --strategy direct` sends `DISCARD` all the
same. No
grant beyond `CREATE USER` is needed for either (DP2).

`account reset-password` (UC-2 §4.1) sends `ACCOUNT UNLOCK` first, then the
first statement, with `PASSWORD EXPIRE` on the seen path, then `DISCARD OLD
PASSWORD`. `ACCOUNT UNLOCK` ends a block after failed logins, which nothing in
`mysql.user` shows. A kept password survives `PASSWORD EXPIRE`, expired too,
until the `DISCARD` (`04_lock_expiry_probe.py`, LE6 and LE7, on 8.0.46, 8.4.13
and 9.7.4). `CREATE USER` is enough for all three
([#1225](../decisions/log.md#1225)).

`account suspend` sends `ACCOUNT LOCK`, where `account_locked` is `N`.
`account expire-password` sends `DISCARD OLD PASSWORD`, then `PASSWORD
EXPIRE`, where `password_expired` is `N`: a kept password survives `PASSWORD
EXPIRE` alone (LE9). Neither statement carries a password, and `CREATE USER`
is enough for both.

The hash is SHA-crypt with SHA-256, a 20-byte salt the driver draws, and the
server's own rounds, from `caching_sha2_password_digest_rounds`, which any
account reads. It agrees with the hash the server computes for the same
password, salt and rounds, and a password set this way logs in
(`02_client_hash_probe.py`, CH1, CH2 and CH5). The stored hash writes the
rounds in thousands, so the tool does not set a password on a server whose
rounds are not a multiple of 1,000. Nor on one set above 100,000 rounds: the
server takes up to 4,095,000, and the client computes each hash, which took
0.25 s at 100,000 and 1.7 s at 1,000,000 on a laptop (#1852). The rounds are
read with the session's scope, which then lacks `password_value`. `creds
apply`, `creds rotate`, `account reset-password`, and `user apply` for an
account it would create, refuse such a target at plan time, exit 5, before
any target changes (#1861). The driver refuses again before it sends, and
names the value.

The account is named as `mysql.user` spells it, each part between backquotes:
`ALTER USER` takes no bind parameters. A backquoted name escapes only a doubled
backquote, so it names the same account under every `sql_mode`. A string
literal does not: `NO_BACKSLASH_ESCAPES` changes what a backslash in it means.
A tier-1 test sets the password of an account whose name holds a quote and a
backslash, under the default mode, `NO_BACKSLASH_ESCAPES` and `ANSI_QUOTES`.

**Why not `IDENTIFIED BY`.** The server writes a password it parsed as
`<secret>` in the general log, the slow log and `performance_schema`'s
statement history. A statement that fails to parse is kept in that history as
it was sent, password included (`01_password_text_probe.sql`). A hex literal
always parses, so that cannot happen with the hash.

**What the server keeps is the hash.** With the general log written to a table
and `events_statements_history_long` on, a tier-1 test has the driver set a
password on 8.4.13. The general log keeps the statement with the hex literal,
and the history keeps it with the hash as a string. Neither holds the
password, and the account then logs in with it. The hash still allows an
offline guessing attack, so treat it as sensitive. The policy's length is the
protection against that. Where the server's error message quotes the
statement, the driver writes any hex literal in it as `0x***`, and any other
run of 16 or more hex digits as `***`, before the message is kept.

**The server's password rules do not apply.** Neither an account's
`PASSWORD HISTORY` or `PASSWORD REUSE INTERVAL` nor the `validate_password`
component checks a password that arrives as a hash. The server accepts a new
hash of a password from the history, or a password that `validate_password`
would refuse, on 8.0.46, 8.4.13 and 9.7.4 (`08_password_rules_probe.py`).
Nothing on the server checks what the tool sets. The config's policy checks
what `creds generate` draws, unless `--no-policy-check` is given, and nothing
checks a value put in the vault some other way. A DBA who relies on
`validate_password` or a reuse rule for accounts the tool manages should know
that the tool goes around them. The server still adds each such password to
the history, so a person who later sets the same password with
`IDENTIFIED BY` is refused, `3638`.

**A password is at most 256 bytes of UTF-8.** The server stores the hash of a
longer one and then refuses it at login, `1045`, on 8.0.46, 8.4.13 and 9.7.4
(CH6). The driver refuses such a password before anything is sent, as it
refuses an empty one and one with control characters.

---

## 7. Checking a password by login

`creds check` verifies a password by logging in as the account, over the
target's own TLS settings, timeouts and `program_name`. Every login, the
tool account's own included, gives PyMySQL the password as UTF-8 bytes, the
bytes the tool's hash is computed over. Given a `str`, PyMySQL 1.2.3 would
encode it as latin-1, and a password that is not ASCII would then be refused,
`1045`, or fail inside PyMySQL (#1285).
MariaDB targets connect the same way. It cannot compare a
hash: the hash is in `authentication_string`, which the tool account does not
read, so the driver reports no `offline_verify`, and `--method hash` or
`both` is refused at plan time, exit 5.

**A login reaches the account the server matches from the client's host.**
The tool sends only the user name, and the server picks the account by host.
Measured on 8.4.13: with `acme_app@%` and `acme_app@10.%`, a login from the
tool's host reached `acme_app@%`, and `acme_app@10.%`'s own password was
refused with `1045`. A refusal names the client's host, not the account, so it
cannot be told apart from a wrong password. **The tool therefore logs in only
as a `user@%` account that is the user's only account** (decided on
[#1223](../decisions/log.md#1223)). An anonymous account at a named host,
such as `''@localhost`, also stops the login: the server matches the host
first, so it wins over `acme_app@%` for a client from that host. One at `%`
does not, because at one host a named user wins. Any other declared account is
`unavailable`, with no login, and the detail says why. After a login,
`CURRENT_USER()` confirms which account answered.

What the server answers at a login, measured on 8.4.13 with PyMySQL 1.2.3:

| Account | Right password | Wrong password |
|---|---|---|
| open | logs in | `1045` |
| expired | `1862` at connect | `1045` |
| locked | `3118` | `1045` |
| created `REQUIRE SSL`, over a plain connection | `1045` | `1045` |

The last row was measured on 8.4.13 with PyMySQL 1.2.3 and 1.2.4. A login,
`1862` or `3118` is `pass`: each of those three needs the right password. A
`1045` is `fail` where the target's `ssl_mode` requires TLS (`REQUIRED`,
`VERIFY_CA`, `VERIFY_IDENTITY`), and `unavailable` under `DISABLED` and
`PREFERRED`, as on MariaDB ([#1410](../decisions/log.md#1410)).
`finish-rollover` still keeps the window open after either. PyMySQL does not
say it can handle an expired password, so the server refuses it at connect
with `1862`; the mysql client's `1820` after login does not arise. A block
after failed logins, `3955`, answers the right password too, so it is
`unavailable`.

The tool does not log in as an account that does not exist, or that
`mysql.user` reports locked: each is `unavailable` with no login. So `3118`
arises only where the lock is set between the read and the login. A login
that reaches another account than the declared one, or whose
`CURRENT_USER()` read fails, is `unavailable`. A session that a mode
requiring TLS cannot confirm as TLS is refused, as the tool's own is
([`01-configuration.md`](01-configuration.md), `mysql:` on a target). Over a
plain connection the check sends the application's password encrypted with
the RSA key the server sends, which nothing verifies
([#1407](../decisions/log.md#1407)).

**The lockout guard** ([#1515](../decisions/log.md#1515)) reads the
account's row of `performance_schema.temporary_account_locks` just before the
login, under the optional grant in §2.1. It works as Oracle's (UC-1 §7
mitigation 2): no login where `--lockout-margin` would not be left, and the
result is `skipped`, which `check` shows as `UNVERIFIABLE`. A blocked account is
not logged in as. Measured on 9.7.4 (#1515):

- An account with `FAILED_LOGIN_ATTEMPTS` and a `PASSWORD_LOCK_TIME` has a row
  from its creation: the limit, the attempts left and whether it is blocked.
  A failed login takes one attempt. A good login, `ACCOUNT UNLOCK` or a new
  limit gives them all back.
- An account with a limit and no lock time has no row, and the server never
  blocks it (#1508). No row is nothing to guard.
- With a limit of 1, the first wrong password blocks the account, and the
  server answers that login `3955`, not `1045`.
- A blocked row has `LOCKED_UNTIL`, a date. Whether the row clears on its own
  once that date has passed, before the next login, was not measured. So a
  blocked row is not logged in as, and the detail names the date and says
  that `ACCOUNT UNLOCK` ends the block.

The guard runs on `creds check`'s login only. The login that `creds apply`,
`creds rotate` and `creds finish-rollover` make uses the password the run
just set or keeps, and is not guarded, unlike Oracle's. A guard there would
stop a low-limit account's change from being confirmed and promoted.

The optional view `sopuli.account_state` is not read: the table has the limit
too. Without the grant, or on 8.0 and 8.4, which have no such table, the
server answers `1142`, the login goes ahead, as on Oracle without the
`SYS.USER$` grant, and each result's detail says the guard is unavailable
and why. Where `performance_schema` is off, the table has no rows, so the
guard reads `@@performance_schema` first and says it is unavailable.

## 8. UC-3 adds no grant

UC-3 (`../use-cases/uc-03-run-statement.md`) runs a statement the operator
writes, as the run-as account the config names in `run_as:`, never as the tool
account.

- UC-3 adds no grant to the tool account, and §2.1 does not change.
- Before any statement runs, the tool reads `CURRENT_USER()` and refuses the
  run when its user name is the tool account's. It also reads
  `INFORMATION_SCHEMA.APPLICABLE_ROLES` and refuses a run-as account that holds
  the tool account as a role, directly or through other roles, active or not
  ([#1713](../decisions/log.md#1713), Q1).
- The run-as account needs nothing beyond what its statements need. Any
  account reads `CURRENT_USER()`, `@@global.server_uuid` and its own rows of
  `APPLICABLE_ROLES` (`13_statement_run_probe.py`, #1714). For a write it reads
  `INFORMATION_SCHEMA.TABLES` and `ENGINES`, which list the tables it has a
  privilege on, to refuse a write to one without transactions (UC-3 §4).
- **The account `sql run` connects as holds no write on the `mysql`
  schema.** `sql run` refuses DDL, but an `UPDATE` of `mysql.user` is an
  ordinary write, and it changes an account; so does a statement that calls
  a `SQL SECURITY DEFINER` routine whose definer may
  ([#1851](../decisions/log.md#1851)). So it holds no `INSERT`, `UPDATE` or
  `DELETE` on `mysql.*` or on `*.*`, no `CREATE USER` or `GRANT OPTION`, and
  no `EXECUTE` on a definer routine whose definer holds one of them.

## 9. UC-4 adds no grant to the tool account

The tool account's grants in §2.1 do not change. UC-4 creates an account and
grants it its declared roles as the run-as account, never as the tool account
(`../use-cases/uc-04-user-provisioning.md` §7.3).

- The run-as account needs `CREATE USER`, and `WITH ADMIN OPTION` on each role
  it grants or revokes, or `ROLE_ADMIN`. It must not be able to use
  `SYSTEM_USER`, as the tool account must not (§2): `user apply` refuses it,
  `SOPULI-20007`, exit 9, before any account is read. A grant or a revoke without that right
  is refused, `1227`. `CREATE USER` is enough for `SET DEFAULT ROLE` on another
  account: an account with only `WITH ADMIN OPTION` grants the role and is
  refused the default, `1227` (`14_user_apply_probe.py`, UA3, on 8.0.46, 8.4.13
  and 9.7.4).
- The create is `CREATE USER … IDENTIFIED WITH caching_sha2_password AS 0x…`,
  with the hash computed on the client, as for a change (§6). The server keeps
  it as it keeps the `ALTER USER`: the hash, never the password (UA1).
- The server answers a grant of a role that does not exist with `1227`, as it
  answers a role the account may not grant. A grant of a role already held,
  and a revoke of one not held, succeed and change nothing. So the answer to a
  statement does not say what changed: a run reads the roles again (UA3, UA4).
- The tool reads `CREATE USER` and `ROLE_ADMIN` from `SHOW GRANTS`, as the
  `account_creation`, `account_alteration` and `role_admin` capabilities
  (`00-principles.md` P1). Plain `SHOW GRANTS` expands only the active roles,
  so it counts what a statement of the session can use. Without `ROLE_ADMIN`
  it reads `WITH ADMIN OPTION` on each role from `mysql.role_edges`, which
  counts a direct grant only, as on Oracle. The server also lets `SUPER`
  grant any role. The tool does not count it, since it is deprecated:
  a run-as account that relies on it is refused at plan time.
- A revoke needs only the right to the role, also for a default role: the
  server drops the default with the grant. A grant needs `CREATE USER` as
  well, because the run then sets the default roles.
- The run plans as the run-as account, so the run-as account needs the reads
  §2.1 gives the tool account, and `SELECT` on `mysql.default_roles`: whether
  a role is default decides whether the run sets the default roles. These
  statements give them to a run-as account `acme_dba` at the tool host:

  ```sql
  GRANT SELECT (User, Host, plugin, account_locked, password_expired,
                password_last_changed, password_lifetime,
                Select_priv, Insert_priv, Update_priv, Delete_priv, Create_priv,
                Drop_priv, Reload_priv, Shutdown_priv, Process_priv, File_priv,
                Grant_priv, References_priv, Index_priv, Alter_priv, Show_db_priv,
                Super_priv, Create_tmp_table_priv, Lock_tables_priv, Execute_priv,
                Repl_slave_priv, Repl_client_priv, Create_view_priv, Show_view_priv,
                Create_routine_priv, Alter_routine_priv, Create_user_priv, Event_priv,
                Trigger_priv, Create_tablespace_priv, Create_role_priv, Drop_role_priv)
    ON mysql.user TO 'acme_dba'@'192.0.2.10';
  GRANT SELECT ON mysql.global_grants  TO 'acme_dba'@'192.0.2.10';
  GRANT SELECT ON mysql.db             TO 'acme_dba'@'192.0.2.10';
  GRANT SELECT ON mysql.tables_priv    TO 'acme_dba'@'192.0.2.10';
  GRANT SELECT ON mysql.columns_priv   TO 'acme_dba'@'192.0.2.10';
  GRANT SELECT ON mysql.procs_priv     TO 'acme_dba'@'192.0.2.10';
  GRANT SELECT ON mysql.proxies_priv   TO 'acme_dba'@'192.0.2.10';
  GRANT SELECT ON mysql.role_edges     TO 'acme_dba'@'192.0.2.10';
  GRANT SELECT ON mysql.default_roles  TO 'acme_dba'@'192.0.2.10';
  ```

  The grant tables beyond `mysql.user` are for guardrail 9's check of each
  declared role (§5). A read the server refuses, `1142` or `1143`, stops the
  run at plan time, and its hint points here.
