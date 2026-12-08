"""sopuli-dba : what `user apply` sends on SQL Server, what is kept of it, and the rights it needs

#1791, uc4-mssql-create-text and uc4-mssql-run-as-grants, for UC-4 on SQL
Server (#1790). `user apply` creates a SQL login with a value the client
computes, a database user for it in each database the config lists, and adds
that user to declared database roles, as a run-as login that is not sysadmin.
This measures:

  CT   the create, sent by a run-as login that holds only ALTER ANY LOGIN,
       through the driver's own session:
       CT0  `CREATE LOGIN [y] WITH PASSWORD = 0x... HASHED`, with no
            CHECK_POLICY, and again with `, CHECK_POLICY = ON`: the answer,
            the login's flags, and whether its password logs in. sa drops
            the login after each
       CT1  `CREATE LOGIN [x] WITH PASSWORD = 0x... HASHED, CHECK_POLICY = OFF`,
            a value for a password the probe draws, of the version the
            session reads
       CT2  the password logs in
       CT3  the same create again, for a login that exists
       CT4  `ALTER LOGIN [x] WITH CHECK_POLICY = ON, CHECK_EXPIRATION = OFF`
            right after the create, and the password logs in again
       CT5  `ALTER LOGIN [x] WITH CHECK_EXPIRATION = ON`, and the password
            logs in again
       CT6  a create with `, DEFAULT_DATABASE = [db1]` after the policy
       and a control, which holds no password: a query the run-as login
       sends with a marker in a comment, and xp_logevent with the marker,
       sent by sa. Each is read back from the places
       16_hash_check_audit_probe.py reads: an Extended Events session, a
       server audit with LOGIN_CHANGE_PASSWORD_GROUP,
       SERVER_PRINCIPAL_CHANGE_GROUP and BATCH_COMPLETED_GROUP, the default
       trace, the plan cache and the error log. A value is shown as `<value
       1>`, or by what of it is there, such as `<value 1: last 70 of 140>`
       after `******`. Any other run of 8 or more of a value's or the
       password's characters adds `[PART OF <what>]` to the row
  RA   a database user and a role membership in databases other than the
       one the session starts in: the run-as login's default database,
       master. Two databases, db1 and db2, each with a role
       sopuli_probe_role. For each case sa gives the run-as login a user in
       each database with the rights the case names, and a new session of
       the run-as login sends the case's batches, each a batch of its own.
       To measure a drop, sa first makes the new login's user a member of
       sopuli_probe_role and db_datareader, and the run-as login then drops
       it from each. After the case, sa reads which database roles the new
       login's user holds in db1, and drops that user in both databases:
       RA1  no user in db1
       RA2  a user with no grant
       RA3  ALTER ANY USER
       RA4  ALTER ANY USER and ALTER ON ROLE::sopuli_probe_role
       RA5  ALTER ANY USER and ALTER ANY ROLE
       RA6  member of db_accessadmin
       RA7  member of db_securityadmin; sa creates the new login's user if
            the case could not
       RA8  member of db_owner

A statement that is refused shows the server's number, which the ODBC
driver puts in parentheses after its message.

The probe checks each result against the one RESULTS below records. A
difference, or a step that fails, makes it exit 1.

It MEASURES and decides nothing.

STATUS: run on 15.0.4510.2, 16.0.4325.4 and 17.0.5065.9, the
mcr.microsoft.com/mssql/server 2019-latest, 2022-latest and 2025-latest images
of test/compose.yaml profile mssql-matrix, with Python 3.13.12, pyodbc 5.5.0
and ODBC Driver 18 on Windows 11 AMD64, on 2026-12-08 (#1791). In its
present form, with CT0, RA6 to RA8 and the drops, four times, the same result
every time: exit 1 the first two, before RESULTS held it, and exit 0 the
last two. An earlier form without them ran three times, with the same
results for the steps they share.

RESULTS -- the same on every release

  CT0  **a HASHED create is taken without CHECK_POLICY, and with
       `CHECK_POLICY = ON`.** Either way the login has CHECK_POLICY on and
       CHECK_EXPIRATION off, and its password logs in. The refusal of
       HASHED with the policy on, 33020, is ALTER LOGIN's only
  CT1  the run-as login, with only ALTER ANY LOGIN, creates the login with
       its value
  CT2  the password logs in
  CT3  a create of a login that exists is refused, 15025, "The server
       principal 'sopuli_probe_new' already exists."
  CT4  `CHECK_POLICY = ON, CHECK_EXPIRATION = OFF` right after the create is
       taken, from the same login; the flags read 1 and 0, and the password
       logs in
  CT5  `CHECK_EXPIRATION = ON` is taken; the flags read 1 and 1, and the
       password logs in
  CT6  a create with `DEFAULT_DATABASE` is taken from the same login, and
       the login's default database is db1
  xevents  each create as `--*CREATE LOGIN---` and `-- CREATE LOGIN`, with
       no name and no value; CT3's error_reported names the login. The
       policy statements, which hold no value, as sent. The control
  audit    **the create is kept as `ALTER LOGIN ... HASHED` is**:
       BATCH_COMPLETED_GROUP (BCM) keeps the last 70 of the value's 140 hex
       digits, also for CT3's create, which fails, with succeeded 0. CR
       masks the value whole; CT3 has a CR row too, succeeded 1, with no
       object. PWEX and PWPL record the policy statements. The control in
       BCM
  trace    each create as Audit Addlogin Event, success 1, with no text,
       naming the login; the policy statements as Audit Login Change
       Property Event
  plan cache and error log
       only the control
  No row holds the password, or 8 characters of a value outside the end
  BCM keeps.
  RA1  with no user in db1, `USE [db1]` is refused, 916, and the session
       stays in master
  RA2  a user with no grant reaches db1 with `USE`, and `CREATE USER [x]
       FOR LOGIN [x]` is refused, 15247
  RA3  **ALTER ANY USER creates the user.** A second create of that name is
       refused, 15023, and a user of another name for the same login,
       15063. `ALTER ROLE ... ADD MEMBER` is refused, **15151, for a role
       the login may not change and for a role that does not exist alike**,
       and so is a DROP MEMBER from either role.
       `USE` as a batch of its own moves the session, and the next batches
       run there; `USE [db2]; CREATE USER ...` in one batch creates the
       user in db2 and leaves the session there; `USE [master]` brings it
       back
  RA4  ALTER ON ROLE::sopuli_probe_role adds to and drops from that role.
       Adding a member already in it, and dropping one not in it, are
       taken and change nothing. db_datareader is refused, 15151, for an
       add and a drop
  RA5  ALTER ANY ROLE adds to and drops from the user-defined role;
       **db_datareader and db_owner are refused, 15151**, and so is a drop
       from db_datareader
  RA6  db_accessadmin alone creates the user, and changes no role: each
       add and drop is refused, 15151
  RA7  db_securityadmin alone cannot create the user, 15247. It adds to and
       drops from the user-defined role; db_datareader and db_owner are
       refused, 15151, for an add and a drop
  RA8  **only db_owner adds to and drops from a fixed role**, db_datareader

HOW TO RUN, against the matrix (test/README.md), from the repo root, with
the package's src on the path and pyodbc with ODBC Driver 18 installed:

    PYTHONPATH=src .venv/Scripts/python sql/mssql/18_user_apply_probe.py

It needs 02_client_hash_probe.py and 16_hash_check_audit_probe.py beside it.
It reaches each server on 127.0.0.1 at the port the matrix publishes,
SOPULI_TEST_MSSQL2019_PORT, SOPULI_TEST_MSSQL2022_PORT and
SOPULI_TEST_MSSQL2025_PORT, by default 14319, 14322 and 14325.

THROWAWAY SERVERS ONLY. It creates and drops the logins sopuli_probe_tool,
sopuli_probe_hash, sopuli_probe_new, sopuli_probe_new2 and
sopuli_probe_new3, the databases sopuli_probe_db1 and sopuli_probe_db2, with
the database users it makes in them, sopuli_probe_other among them, and
16_hash_check_audit_probe.py's
event session and server audit. It deletes the audit's files, which hold the
ends of the test values, also when a drop fails. The control's marker stays
in the error log until it is cycled.
"""

from __future__ import annotations

import importlib.util
import secrets
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pyodbc

from sopuli.driver.mssql import errors
from sopuli.driver.mssql.password import hex_literal, password_value
from sopuli.secrets import Secret

# 16's name starts with a digit, so it is loaded by its path. It loads 02,
# whose helpers this probe uses through it, so that both share one list of
# differences and one StepError.
_SPEC = importlib.util.spec_from_file_location(
    "mssql_hash_check_audit_probe", Path(__file__).with_name("16_hash_check_audit_probe.py")
)
assert _SPEC is not None
assert _SPEC.loader is not None
hc = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(hc)
ch = hc.ch

NEW = "sopuli_probe_new"
NEW2 = "sopuli_probe_new2"
NEW3 = "sopuli_probe_new3"
DB1 = "sopuli_probe_db1"
DB2 = "sopuli_probe_db2"
DATABASES = (DB1, DB2)
ROLE = "sopuli_probe_role"


def attempt(session: Any, sql: str) -> str:
    """`ok`, a query's first value, or the server's number for a refusal."""
    cursor = session.connection.cursor()
    try:
        cursor.execute(sql)
        if cursor.description is None:
            return "ok"
        row = cursor.fetchone()
        return "-" if row is None else str(row[0])
    except pyodbc.Error as exc:
        found = errors.server_error(errors.records(errors.raw_message(exc)))
        if found is None:
            raise ch.StepError(f"{sql[:60]}: not the server's answer: {exc}") from exc
        return str(found.number)


def password() -> str:
    """A password nobody holds, that the Linux images' policy takes."""
    return "Acme-" + secrets.token_hex(12) + "-Pw9"


def drop_databases() -> str:
    return ";\n".join(
        f"IF DB_ID('{db}') IS NOT NULL BEGIN "
        f"ALTER DATABASE [{db}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [{db}] END"
        for db in DATABASES
    )


def cleanup(service: str) -> None:
    ch.sa(
        service,
        drop_databases() + ";\n" + ";\n".join(ch.drop_login(name) for name in (NEW, NEW2, NEW3)),
    )


def flags(service: str, name: str = NEW) -> str:
    """The login's CHECK_POLICY and CHECK_EXPIRATION, and its default database,
    or `-` for no login."""
    out = ch.sa(
        service,
        "SELECT CAST(is_policy_checked AS varchar(1)) + ',' + "
        "CAST(is_expiration_checked AS varchar(1)) + ',' + default_database_name "
        f"FROM sys.sql_logins WHERE name = '{name}'",
    )
    return out or "-"


def created(service: str) -> dict[str, str | list[str]]:
    """CT0 to CT6, sent through the driver's session as the run-as login."""
    got: dict[str, str] = {}
    shown = hc.Shown()
    session = hc.connect(service)
    try:
        version = session.hash_version()
        hc.prepare(service)
        utc, local = ch.sa(
            service,
            "SELECT CONVERT(varchar(27), SYSUTCDATETIME(), 121) + '|' "
            "+ CONVERT(varchar(23), SYSDATETIME(), 121)",
        ).split("|")
        passwords = [password() for _ in range(5)]
        secret = passwords[0]
        for i, each in enumerate(passwords):
            shown.literals.append((f"password {i + 1}", each, "\x00", "\x00"))
        values = [hex_literal(password_value(Secret(each), version)) for each in passwords]
        for label, i, policy in (
            ("CT0 create without CHECK_POLICY", 3, ""),
            ("CT0 create with CHECK_POLICY = ON", 4, ", CHECK_POLICY = ON"),
        ):
            sent = f"CREATE LOGIN [{NEW3}] WITH PASSWORD = {values[i]} HASHED{policy}"
            shown.value(f"value {i + 1}", sent)
            got[label] = attempt(session, sent)
            got[f"{label}: flags"] = flags(service, NEW3)
            got[f"{label}: login"] = ch.login(service, passwords[i], NEW3)
            ch.sa(service, ch.drop_login(NEW3))
        create = f"CREATE LOGIN [{NEW}] WITH PASSWORD = {values[0]} HASHED, CHECK_POLICY = OFF"
        shown.value("value 1", create)
        got["CT1 create"] = attempt(session, create)
        got["CT2 login"] = ch.login(service, secret, NEW)
        again = f"CREATE LOGIN [{NEW}] WITH PASSWORD = {values[1]} HASHED, CHECK_POLICY = OFF"
        shown.value("value 2", again)
        got["CT3 create again"] = attempt(session, again)
        got["CT4 policy on"] = attempt(
            session, f"ALTER LOGIN [{NEW}] WITH CHECK_POLICY = ON, CHECK_EXPIRATION = OFF"
        )
        got["CT4 flags"] = flags(service)
        got["CT4 login"] = ch.login(service, secret, NEW)
        got["CT5 expiration on"] = attempt(
            session, f"ALTER LOGIN [{NEW}] WITH CHECK_EXPIRATION = ON"
        )
        got["CT5 flags"] = flags(service)
        got["CT5 login"] = ch.login(service, secret, NEW)
        ch.sa(service, f"CREATE DATABASE [{DB1}]")
        third = (
            f"CREATE LOGIN [{NEW2}] WITH PASSWORD = {values[2]} HASHED, CHECK_POLICY = OFF, "
            f"DEFAULT_DATABASE = [{DB1}]"
        )
        shown.value("value 3", third)
        got["CT6 create with default database"] = attempt(session, third)
        got["CT6 default database"] = ch.sa(
            service, f"SELECT default_database_name FROM sys.sql_logins WHERE name = '{NEW2}'"
        )
        attempt(
            session, f"SELECT /* {shown.marker} */ COUNT(*) FROM sys.objects WHERE object_id > 0"
        )
        ch.sa(service, f"EXEC xp_logevent 60000, N'{shown.marker}', informational")
    finally:
        session.close()
    readers: tuple[tuple[str, Callable[[], list[str]]], ...] = (
        ("xevents", lambda: hc.xevents(service, shown)),
        ("audit", lambda: hc.audit(service, utc, shown)),
        ("trace", lambda: hc.default_trace(service, local, shown)),
        ("plan cache", lambda: hc.plan_cache(service, shown)),
        ("error log", lambda: hc.error_log(service, local, shown)),
    )
    kept: dict[str, list[str]] = {}
    for place, read in readers:
        kept[place] = read()
    for label, result in got.items():
        print(f"{label}: {result}")
    for place, rows in kept.items():
        print(f"{place}:")
        for row in rows:
            print(f"    {row}")
    return {**got, **kept}


#: Each RA case: the run-as login's rights in each database, or None for no
#: user, and its batches, each sent as a batch of its own.
_CREATE_USER = f"CREATE USER [{NEW}] FOR LOGIN [{NEW}]"
_ADD = "ALTER ROLE [{}] ADD MEMBER [" + NEW + "]"
_DROP = "ALTER ROLE [{}] DROP MEMBER [" + NEW + "]"
#: A step whose text starts with `sa:` is sent by sa in db1, and its result
#: is not recorded: it sets up the next steps.
_SA = "sa:"
_SA_ADD_BOTH = _SA + _ADD.format(ROLE) + "; " + _ADD.format("db_datareader")
_SA_USER = _SA + f"IF USER_ID('{NEW}') IS NULL " + _CREATE_USER
#: sa makes the user a member of both roles, and the run-as login drops it.
_DROPS = (
    ("sa adds to the role and db_datareader", _SA_ADD_BOTH),
    ("drop from the role", _DROP.format(ROLE)),
    ("drop from db_datareader", _DROP.format("db_datareader")),
)
CASES: tuple[tuple[str, str | None, tuple[tuple[str, str], ...]], ...] = (
    ("RA1 no user", None, (("use db1", f"USE [{DB1}]"), ("database", "SELECT DB_NAME()"))),
    (
        "RA2 no grant",
        "",
        (
            ("use db1", f"USE [{DB1}]"),
            ("database", "SELECT DB_NAME()"),
            ("create user", _CREATE_USER),
        ),
    ),
    (
        "RA3 ALTER ANY USER",
        "GRANT ALTER ANY USER TO [{tool}]",
        (
            ("use db1", f"USE [{DB1}]"),
            ("create user", _CREATE_USER),
            ("create user again", _CREATE_USER),
            (
                "create a second user for the login",
                f"CREATE USER [sopuli_probe_other] FOR LOGIN [{NEW}]",
            ),
            ("add to the role", _ADD.format(ROLE)),
            ("add to a role that does not exist", _ADD.format("sopuli_probe_none")),
            ("sa adds to the role and db_datareader", _SA_ADD_BOTH),
            ("drop from the role", _DROP.format(ROLE)),
            ("drop from db_datareader", _DROP.format("db_datareader")),
            ("database", "SELECT DB_NAME()"),
            ("use db2 and create user, one batch", f"USE [{DB2}]; {_CREATE_USER}"),
            ("database after it", "SELECT DB_NAME()"),
            ("use master", "USE [master]"),
            ("database at the end", "SELECT DB_NAME()"),
        ),
    ),
    (
        "RA4 ALTER ANY USER, ALTER ON ROLE",
        "GRANT ALTER ANY USER TO [{tool}]; GRANT ALTER ON ROLE::[" + ROLE + "] TO [{tool}]",
        (
            ("use db1", f"USE [{DB1}]"),
            ("create user", _CREATE_USER),
            ("add to the role", _ADD.format(ROLE)),
            ("add to the role again", _ADD.format(ROLE)),
            ("drop from the role", _DROP.format(ROLE)),
            ("drop from the role again", _DROP.format(ROLE)),
            ("add to the role once more", _ADD.format(ROLE)),
            ("add to db_datareader", _ADD.format("db_datareader")),
            ("add to a role that does not exist", _ADD.format("sopuli_probe_none")),
            ("sa adds to the role and db_datareader", _SA_ADD_BOTH),
            ("drop from db_datareader", _DROP.format("db_datareader")),
        ),
    ),
    (
        "RA5 ALTER ANY USER, ALTER ANY ROLE",
        "GRANT ALTER ANY USER TO [{tool}]; GRANT ALTER ANY ROLE TO [{tool}]",
        (
            ("use db1", f"USE [{DB1}]"),
            ("create user", _CREATE_USER),
            ("add to the role", _ADD.format(ROLE)),
            ("add to db_datareader", _ADD.format("db_datareader")),
            ("add to db_owner", _ADD.format("db_owner")),
            *_DROPS,
        ),
    ),
    (
        "RA6 db_accessadmin",
        "ALTER ROLE [db_accessadmin] ADD MEMBER [{tool}]",
        (
            ("use db1", f"USE [{DB1}]"),
            ("create user", _CREATE_USER),
            ("add to the role", _ADD.format(ROLE)),
            ("add to db_datareader", _ADD.format("db_datareader")),
            *_DROPS,
        ),
    ),
    (
        "RA7 db_securityadmin",
        "ALTER ROLE [db_securityadmin] ADD MEMBER [{tool}]",
        (
            ("use db1", f"USE [{DB1}]"),
            ("create user", _CREATE_USER),
            ("sa creates the user if it is missing", _SA_USER),
            ("add to the role", _ADD.format(ROLE)),
            ("add to db_datareader", _ADD.format("db_datareader")),
            ("add to db_owner", _ADD.format("db_owner")),
            *_DROPS,
        ),
    ),
    (
        "RA8 db_owner",
        "ALTER ROLE [db_owner] ADD MEMBER [{tool}]",
        (
            ("use db1", f"USE [{DB1}]"),
            ("create user", _CREATE_USER),
            ("add to the role", _ADD.format(ROLE)),
            ("add to db_datareader", _ADD.format("db_datareader")),
            ("drop from the role", _DROP.format(ROLE)),
            ("drop from db_datareader", _DROP.format("db_datareader")),
        ),
    ),
)


def rights(service: str, grants: str | None) -> None:
    """In each database, drop the run-as login's user and the new login's,
    and give the run-as login a user with `grants`, unless it is None."""
    for db in DATABASES:
        script = (
            f"IF USER_ID('{NEW}') IS NOT NULL DROP USER [{NEW}];\n"
            "IF USER_ID('sopuli_probe_other') IS NOT NULL DROP USER [sopuli_probe_other];\n"
            f"IF USER_ID('{ch.TOOL}') IS NOT NULL DROP USER [{ch.TOOL}]"
        )
        if grants is not None:
            script += f";\nCREATE USER [{ch.TOOL}] FOR LOGIN [{ch.TOOL}]"
            if grants:
                script += ";\n" + grants.format(tool=ch.TOOL)
        ch.sa(service, script, database=db)


def held(service: str) -> str:
    """The database roles the new login's user holds in db1."""
    out = ch.sa(
        service,
        "SELECT ISNULL(STRING_AGG(r.name, ',') WITHIN GROUP (ORDER BY r.name), '-') "
        "FROM sys.database_role_members m "
        "JOIN sys.database_principals r ON r.principal_id = m.role_principal_id "
        "JOIN sys.database_principals u ON u.principal_id = m.member_principal_id "
        f"WHERE u.name = '{NEW}'",
        database=DB1,
    )
    return out or "-"


def granted(service: str) -> dict[str, str]:
    """RA1 to RA8."""
    ch.sa(service, f"CREATE DATABASE [{DB2}]")
    for db in DATABASES:
        ch.sa(service, f"CREATE ROLE [{ROLE}]", database=db)
    got: dict[str, str] = {}
    for case, grants, steps in CASES:
        rights(service, grants)
        session = hc.connect(service)
        try:
            for label, sql in steps:
                if sql.startswith(_SA):
                    ch.sa(service, sql.removeprefix(_SA), database=DB1)
                else:
                    got[f"{case}: {label}"] = attempt(session, sql)
        finally:
            session.close()
        got[f"{case}: roles held in db1"] = held(service)
        users = ch.sa(
            service,
            "SELECT CAST(COUNT(*) AS varchar(4)) FROM sys.database_principals "
            f"WHERE sid = SUSER_SID('{NEW}')",
            database=DB2,
        )
        got[f"{case}: users of the login in db2"] = users
    rights(service, None)
    for label, result in got.items():
        print(f"{label}: {result}")
    return got


def cases(service: str) -> None:
    major = ch.setup(service).split(".")[0]
    hc.cleanup(service)
    cleanup(service)
    got = created(service)
    hc.cleanup(service)
    got.update(granted(service))
    recorded = RECORDED.get(major, {})
    for label, result in got.items():
        ch.check(f"{service} {label}", result, recorded.get(label))
    for label in recorded.keys() - got.keys():
        ch.check(f"{service} {label}", None, recorded[label])


_POLICY = f"ALTER LOGIN [{NEW}] WITH CHECK_POLICY = ON, CHECK_EXPIRATION = OFF"
_EXPIRATION = f"ALTER LOGIN [{NEW}] WITH CHECK_EXPIRATION = ON"
_CONTROL = "SELECT /* <marker> */ COUNT(*) FROM sys.objects WHERE object_id > 0"
_HASHED = "HASHED, CHECK_POLICY = OFF"
_IN_DB1 = f", DEFAULT_DATABASE = [{DB1}]"
_BCM = "BCM succeeded={} object=master: "
_CR = "CR succeeded=1 object={}: CREATE LOGIN [{}] WITH PASSWORD = 0x****** " + _HASHED
_XE = [
    f"{event}: {text}"
    for event, text in (
        ("error_reported.message", f"The server principal '{NEW}' already exists."),
        ("sql_batch_completed.batch_text", "--*CREATE LOGIN---"),
        ("sql_batch_completed.batch_text", _EXPIRATION),
        ("sql_batch_completed.batch_text", _POLICY),
        ("sql_batch_completed.batch_text", _CONTROL),
        ("sql_batch_starting.batch_text", "--*CREATE LOGIN---"),
        ("sql_batch_starting.batch_text", _EXPIRATION),
        ("sql_batch_starting.batch_text", _POLICY),
        ("sql_batch_starting.batch_text", _CONTROL),
        ("sql_statement_completed.statement", "-- CREATE LOGIN"),
        ("sql_statement_completed.statement", _EXPIRATION),
        ("sql_statement_completed.statement", _POLICY),
        ("sql_statement_completed.statement", _CONTROL),
        ("sql_statement_starting.statement", "-- CREATE LOGIN"),
        ("sql_statement_starting.statement", _EXPIRATION),
        ("sql_statement_starting.statement", _POLICY),
        ("sql_statement_starting.statement", _CONTROL),
    )
]
_AUDIT = [
    _BCM.format(0) + f"CREATE LOGIN [{NEW}] WITH PASSWORD = "
    f"0x******<value 2: last 70 of 140> {_HASHED}",
    _BCM.format(1) + _EXPIRATION,
    _BCM.format(1) + _POLICY,
    _BCM.format(1) + f"CREATE LOGIN [{NEW2}] WITH PASSWORD = "
    f"0x******<value 3: last 70 of 140> {_HASHED}{_IN_DB1}",
    _BCM.format(1) + f"CREATE LOGIN [{NEW3}] WITH PASSWORD = "
    "0x******<value 4: last 70 of 140> HASHED",
    _BCM.format(1) + f"CREATE LOGIN [{NEW3}] WITH PASSWORD = "
    "0x******<value 5: last 70 of 140> HASHED, CHECK_POLICY = ON",
    _BCM.format(1) + f"CREATE LOGIN [{NEW}] WITH PASSWORD = "
    f"0x******<value 1: last 70 of 140> {_HASHED}",
    _BCM.format(1) + _CONTROL,
    _CR.format("-", NEW),
    _CR.format(NEW2, NEW2) + _IN_DB1,
    f"CR succeeded=1 object={NEW3}: CREATE LOGIN [{NEW3}] WITH PASSWORD = 0x****** HASHED",
    f"CR succeeded=1 object={NEW3}: CREATE LOGIN [{NEW3}] WITH PASSWORD = 0x****** HASHED, "
    "CHECK_POLICY = ON",
    _CR.format(NEW, NEW),
    f"PWEX succeeded=1 object={NEW}: {_EXPIRATION}",
    f"PWEX succeeded=1 object={NEW}: {_POLICY}",
    f"PWPL succeeded=1 object={NEW}: {_POLICY}",
]
_TRACE = [
    f"Audit Addlogin Event success=1: (no text) {NEW}",
    f"Audit Addlogin Event success=1: (no text) {NEW2}",
    f"Audit Addlogin Event success=1: (no text) {NEW3}",
    f"Audit Login Change Property Event success=1: {_EXPIRATION}",
    f"Audit Login Change Property Event success=1: {_POLICY}",
]
_RA1 = "RA1 no user"
_RA2 = "RA2 no grant"
_RA3 = "RA3 ALTER ANY USER"
_RA4 = "RA4 ALTER ANY USER, ALTER ON ROLE"
_RA5 = "RA5 ALTER ANY USER, ALTER ANY ROLE"
_RA6 = "RA6 db_accessadmin"
_RA7 = "RA7 db_securityadmin"
_RA8 = "RA8 db_owner"
_CT0 = ("CT0 create without CHECK_POLICY", "CT0 create with CHECK_POLICY = ON")
_SAME: dict[str, str | list[str]] = {
    **dict.fromkeys(_CT0, "ok"),
    **{f"{label}: flags": "1,0,master" for label in _CT0},
    **{f"{label}: login": "ok" for label in _CT0},
    "CT1 create": "ok",
    "CT2 login": "ok",
    "CT3 create again": "15025",
    "CT4 policy on": "ok",
    "CT4 flags": "1,0,master",
    "CT4 login": "ok",
    "CT5 expiration on": "ok",
    "CT5 flags": "1,1,master",
    "CT5 login": "ok",
    "CT6 create with default database": "ok",
    "CT6 default database": DB1,
    "xevents": _XE,
    "audit": _AUDIT,
    "trace": _TRACE,
    "plan cache": [_CONTROL],
    "error log": ["<marker>"],
    f"{_RA1}: use db1": "916",
    f"{_RA1}: database": "master",
    f"{_RA2}: use db1": "ok",
    f"{_RA2}: database": DB1,
    f"{_RA2}: create user": "15247",
    f"{_RA3}: use db1": "ok",
    f"{_RA3}: create user": "ok",
    f"{_RA3}: create user again": "15023",
    f"{_RA3}: create a second user for the login": "15063",
    f"{_RA3}: add to the role": "15151",
    f"{_RA3}: add to a role that does not exist": "15151",
    f"{_RA3}: drop from the role": "15151",
    f"{_RA3}: drop from db_datareader": "15151",
    f"{_RA3}: database": DB1,
    f"{_RA3}: use db2 and create user, one batch": "ok",
    f"{_RA3}: database after it": DB2,
    f"{_RA3}: use master": "ok",
    f"{_RA3}: database at the end": "master",
    f"{_RA4}: use db1": "ok",
    f"{_RA4}: create user": "ok",
    f"{_RA4}: add to the role": "ok",
    f"{_RA4}: add to the role again": "ok",
    f"{_RA4}: drop from the role": "ok",
    f"{_RA4}: drop from the role again": "ok",
    f"{_RA4}: add to the role once more": "ok",
    f"{_RA4}: add to db_datareader": "15151",
    f"{_RA4}: add to a role that does not exist": "15151",
    f"{_RA4}: drop from db_datareader": "15151",
    f"{_RA5}: use db1": "ok",
    f"{_RA5}: create user": "ok",
    f"{_RA5}: add to the role": "ok",
    f"{_RA5}: add to db_datareader": "15151",
    f"{_RA5}: add to db_owner": "15151",
    f"{_RA5}: drop from the role": "ok",
    f"{_RA5}: drop from db_datareader": "15151",
    f"{_RA6}: use db1": "ok",
    f"{_RA6}: create user": "ok",
    f"{_RA6}: add to the role": "15151",
    f"{_RA6}: add to db_datareader": "15151",
    f"{_RA6}: drop from the role": "15151",
    f"{_RA6}: drop from db_datareader": "15151",
    f"{_RA7}: use db1": "ok",
    f"{_RA7}: create user": "15247",
    f"{_RA7}: add to the role": "ok",
    f"{_RA7}: add to db_datareader": "15151",
    f"{_RA7}: add to db_owner": "15151",
    f"{_RA7}: drop from the role": "ok",
    f"{_RA7}: drop from db_datareader": "15151",
    f"{_RA8}: use db1": "ok",
    f"{_RA8}: create user": "ok",
    f"{_RA8}: add to the role": "ok",
    f"{_RA8}: add to db_datareader": "ok",
    f"{_RA8}: drop from the role": "ok",
    f"{_RA8}: drop from db_datareader": "ok",
    **{f"{case}: roles held in db1": "-" for case in (_RA1, _RA2, _RA8)},
    **{f"{case}: roles held in db1": f"db_datareader,{ROLE}" for case in (_RA3, _RA4, _RA6)},
    **{f"{case}: roles held in db1": "db_datareader" for case in (_RA5, _RA7)},
    **{
        f"{case}: users of the login in db2": "1" if case == _RA3 else "0"
        for case in (_RA1, _RA2, _RA3, _RA4, _RA5, _RA6, _RA7, _RA8)
    },
}
#: What each major release gives, by step: the same on every one.
RECORDED: dict[str, dict[str, str | list[str]]] = {"15": _SAME, "16": _SAME, "17": _SAME}


def probe(service: str) -> None:
    ch.cleaned(
        service, lambda: cases(service), lambda: hc.cleanup(service), lambda: cleanup(service)
    )


def main() -> int:
    return ch.run(probe)


if __name__ == "__main__":
    sys.exit(main())
