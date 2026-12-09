"""sopuli-dba : what user apply's statements need and leave behind, on MariaDB

#1786. UC-4 §7.4 has `user apply` create an account with
CREATE USER ... IDENTIFIED VIA <plugin> USING '<value>', grant it a role and
make that role its default, as a run-as account that holds CREATE USER and
each role WITH ADMIN OPTION. Three entries of docs/README.md §Verify before
implementing were open: uc4-mariadb-create-text, uc4-mariadb-default-role and
uc4-mariadb-run-as-grants. This measures them, and the codes the driver will
map. sql/mysql/14_user_apply_probe.py measured the same on MySQL.

The fixture, which root creates on each server:

  sopuli_probe_r1      a role, granted to the run-as account WITH ADMIN OPTION
  sopuli_probe_r2      a role the run-as account does not administer
  sopuli_probe_r3      a second role the run-as account administers
  sopuli_probe_runas   the run-as account, at '%': CREATE USER, and r1 and r3
                       WITH ADMIN OPTION
  sopuli_probe_runas2  a second run-as account, at '%': r1 WITH ADMIN OPTION,
                       and no CREATE USER
  sopuli_probe_app     the account the run-as account creates, at '%'
  sopuli_probe_ed      a second one, with ed25519

  UA1  the run-as account sends CREATE USER ... IDENTIFIED VIA
       mysql_native_password USING '<hash>', then the same with a syntax error
       after the value, then CREATE USER ... IDENTIFIED VIA ed25519 USING
       '<value>', with the general log and the slow log on (as tables,
       long_query_time 0), the binary log, and performance_schema's
       events_statements_history_long. For each place: which of the three it
       holds, and whether it holds any probe password
  UA2  each new account logs in with the password its value is of
  UA3  as the run-as account: GRANT r1, GRANT r2, SET DEFAULT ROLE r1 FOR the
       account, then GRANT r3 and SET DEFAULT ROLE r3, and the default role
       read back after each; a SET DEFAULT ROLE naming two roles; REVOKE r1
       while it is the default. Then, as runas2, GRANT r1 and SET DEFAULT ROLE
       r1 FOR the account
  UA4  the codes: CREATE USER for a name that exists; CREATE USER for a user
       part that differs only in case; GRANT of a role that does not exist;
       SET DEFAULT ROLE naming a role the account does not hold; REVOKE of a
       role it does not hold; GRANT of a role it already holds; CREATE USER
       VIA ed25519 before the plugin is installed. SET DEFAULT ROLE naming a
       role not held is sent as root, since the run-as account has no UPDATE
       on mysql. After root grants r1 again, the account's role at logon
  UA5  the case in which the server stores a host; CREATE ROLE with the name
       of a user that exists, and CREATE USER at host '' with a role's name
  UA6  root grants the run-as account UPDATE ON mysql.global_priv, then
       UPDATE ON mysql.*, and takes each back: with each, SET DEFAULT ROLE r1
       FOR the account, and the account's role at logon

It MEASURES and decides nothing. It prints each result and checks none:
compare a new run with RESULTS below by eye. It exits 1 only when a step
fails.

STATUS: run on 10.11.19, 11.4.13, 11.8.9 and 12.3.3, the mariadb:10.11,
mariadb:11.4, mariadb:11.8 and mariadb:12.3 images of test/compose.yaml
profile mariadb-matrix, on 2026-12-08 (#1786), with Python 3.13.12 on
Windows 11 AMD64. Twice, with the same result. The probe turns on
events_statements_current with events_statements_history_long: without it,
history_long records nothing.

RESULTS -- the same on every release

  UA1  the run-as account's creates succeed, with either plugin. Each place
       keeps the statement as sent, with its value, and none holds a
       password: the general log, the slow log and events_statements_history_long
       keep all three, the create that fails to parse, 1064 (42000), among
       them; the binary log keeps the two that ran
  UA2  each new account logs in with the password its value is of
  UA3  CREATE USER and ADMIN OPTION on r1 are enough to GRANT r1, and to
       REVOKE it. A GRANT of r2, which the account does not administer, is
       refused 1698 (28000), "Access denied for user". SET DEFAULT ROLE ...
       FOR another account is refused 1044 (42000), "Access denied ... to
       database 'mysql'", with CREATE USER or without it. SET DEFAULT ROLE
       naming two roles is a syntax error, 1064: an account has one default
       role. A REVOKE of the default role leaves it in default_role, and the
       account logs in with no role. roles_mapping records each grant with
       Admin_option N
  UA4  CREATE USER VIA ed25519 before the plugin is installed: 1524 (HY000),
       "Plugin 'ed25519' is not loaded"; no image has it installed. CREATE USER
       for a name that exists: 1396 (HY000), "Operation CREATE USER failed".
       CREATE USER for a user part that differs only in case succeeds: a
       second account. A GRANT of a role that does not exist: 1959 (OP000),
       "Invalid role specification". Root's SET DEFAULT ROLE naming a role
       not held: 1959 (OP000) too, "... has not been granted role ...". A
       REVOKE of a role not held: 1962 (HY000), "Cannot revoke role". Once
       root grants r1 again, the account logs in with r1 active: the default
       stored before the revoke applies again. A GRANT of a role already held
       succeeds
  UA5  the host is stored in lower case. CREATE ROLE with a user's name, and
       CREATE USER at host '' with a role's name, both succeed
  UA6  UPDATE ON mysql.global_priv is not enough, 1044. UPDATE ON mysql.* is:
       the default role is set, and the account logs in with it active

  So the run-as account needs CREATE USER, ADMIN OPTION on each role it
  grants or revokes, and UPDATE on the mysql schema to set a default role.
  An account has one default role. Unlike MySQL, a revoke of a role not held
  is an error, and a role the account cannot grant answers 1698 with SQLSTATE
  28000, the class of a failed login. A default role that is revoked stays
  stored, and becomes active again if the role is granted again.

HOW TO RUN, against the matrix (test/README.md), from the repo root:

    .venv/Scripts/python sql/mariadb/19_user_apply_probe.py

It needs 02_client_hash_probe.py beside it.

THROWAWAY SERVERS ONLY. It creates the accounts and roles above and drops
them at the end, and installs ed25519 and uninstalls it again. It turns on
the general log, the slow log and the statement history consumer, and sets
long_query_time to 0, and puts each back, also after a failed step. Before
it starts, it drops what an interrupted run left. It does not remove what
UA1 wrote: the rows that hold the test values stay in mysql.general_log,
mysql.slow_log, performance_schema and the binary log.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

# 02's name starts with a digit, so it is loaded by its path.
_SPEC = importlib.util.spec_from_file_location(
    "mariadb_client_hash_probe", Path(__file__).with_name("02_client_hash_probe.py")
)
assert _SPEC is not None
assert _SPEC.loader is not None
ch = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(ch)

R1, R2, R3 = "sopuli_probe_r1", "sopuli_probe_r2", "sopuli_probe_r3"
RUNAS = "sopuli_probe_runas"
RUNAS2 = "sopuli_probe_runas2"
APP = "sopuli_probe_app"
ED = "sopuli_probe_ed"
ACCOUNT = f"'{APP}'@'%'"
ED_ACCOUNT = f"'{ED}'@'%'"
CASED = "'SOPULI_PROBE_APP'@'%'"
HOSTED = "'sopuli_probe_app'@'MyHost.Example.COM'"
#: Test passwords, not credentials.
RUNAS_PASSWORD = "Acme-Runas-pw1"
APP_PASSWORD = "Acme-Create-pw1"
PARSE_PASSWORD = "Acme-Parse-pw1"
ED_PASSWORD = "Acme-Ed-pw1"
PASSWORDS = (RUNAS_PASSWORD, APP_PASSWORD, PARSE_PASSWORD, ED_PASSWORD)


def root(service: str, statement: str) -> str:
    return str(ch.root(service, statement))


def as_user(service: str, user: str, password: str, statement: str) -> str:
    """`ok`, or the refusal's code and message, for one statement."""
    ok, out = ch.mysql(service, user, password, statement)
    return "ok" if ok else str(out)


def runas(service: str, statement: str) -> str:
    return as_user(service, RUNAS, RUNAS_PASSWORD, statement)


def default_role(service: str, user: str = APP) -> str:
    out = root(service, f"SELECT default_role FROM mysql.user WHERE User = '{user}' AND Host = '%'")
    return f"[{out}]"


def clean(service: str) -> None:
    accounts = [ACCOUNT, ED_ACCOUNT, CASED, HOSTED, f"'{RUNAS}'@'%'", f"'{RUNAS2}'@'%'"]
    root(
        service,
        f"DROP USER IF EXISTS {', '.join(accounts)}, '{R1}'@'';"
        f" DROP ROLE IF EXISTS {R1}, {R2}, {R3}, {APP}",
    )
    ch.uninstall_plugins(service)


def setup(service: str) -> None:
    root(
        service,
        ";".join(
            [
                f"CREATE ROLE {R1}",
                f"CREATE ROLE {R2}",
                f"CREATE ROLE {R3}",
                f"CREATE USER '{RUNAS}'@'%' IDENTIFIED BY {ch.quote(RUNAS_PASSWORD)}",
                f"GRANT CREATE USER ON *.* TO '{RUNAS}'@'%'",
                f"GRANT {R1} TO '{RUNAS}'@'%' WITH ADMIN OPTION",
                f"GRANT {R3} TO '{RUNAS}'@'%' WITH ADMIN OPTION",
                f"CREATE USER '{RUNAS2}'@'%' IDENTIFIED BY {ch.quote(RUNAS_PASSWORD)}",
                f"GRANT {R1} TO '{RUNAS2}'@'%' WITH ADMIN OPTION",
            ]
        ),
    )


def held(text: str, values: dict[str, str]) -> str:
    """Which of ``values`` ``text`` holds, and whether it holds a password."""
    found = [name for name, value in values.items() if value in text]
    if any(password in text for password in PASSWORDS):
        found.append("A PASSWORD")
    return ", ".join(found) or "-"


def ua4_plugin(service: str) -> None:
    """Before ed25519 is installed: what a create that names it gets."""
    answer = runas(
        service,
        f"CREATE USER {ED_ACCOUNT} IDENTIFIED VIA ed25519 USING '{ch.ed25519_value(ED_PASSWORD)}'",
    )
    print(f"  UA4  CREATE USER VIA ed25519 before it is installed: {answer}")
    root(service, f"DROP USER IF EXISTS {ED_ACCOUNT}")


def ua1(service: str) -> None:
    values = {
        "native": ch.native_hash(APP_PASSWORD),
        "unparsed": ch.native_hash(PARSE_PASSWORD),
        "ed25519": ch.ed25519_value(ED_PASSWORD),
    }
    saved = root(
        service,
        "SELECT CONCAT_WS(' ', @@global.log_output, @@global.general_log,"
        " @@global.slow_query_log, @@global.long_query_time)",
    ).split()
    # history_long records only while events_statements_current is on too.
    current, consumer = root(
        service,
        "SELECT GROUP_CONCAT(enabled ORDER BY name) FROM performance_schema.setup_consumers"
        " WHERE name IN ('events_statements_current', 'events_statements_history_long')",
    ).split(",")
    log_file, position = root(service, "SHOW MASTER STATUS").split("\t")[:2]
    root(service, "TRUNCATE TABLE performance_schema.events_statements_history_long")
    started = root(service, "SELECT NOW(6)")
    try:
        root(
            service,
            "SET GLOBAL log_output = 'TABLE'; SET GLOBAL general_log = ON;"
            " SET GLOBAL slow_query_log = ON; SET GLOBAL long_query_time = 0;"
            " UPDATE performance_schema.setup_consumers SET enabled = 'YES'"
            " WHERE name IN ('events_statements_current', 'events_statements_history_long')",
        )
        answer = runas(
            service,
            f"CREATE USER {ACCOUNT} IDENTIFIED VIA mysql_native_password"
            f" USING '{values['native']}'",
        )
        print(f"  UA1  create, mysql_native_password: {answer}")
        answer = runas(
            service,
            f"CREATE USER {ACCOUNT} IDENTIFIED VIA mysql_native_password"
            f" USING '{values['unparsed']}' sopuli_bogus",
        )
        print(f"  UA1  create with a syntax error after the value: {ch.code(answer)}")
        answer = runas(
            service, f"CREATE USER {ED_ACCOUNT} IDENTIFIED VIA ed25519 USING '{values['ed25519']}'"
        )
        print(f"  UA1  create, ed25519: {answer}")
    finally:
        log_output, general, slow, long_query = saved
        root(
            service,
            f"SET GLOBAL general_log = {general}; SET GLOBAL slow_query_log = {slow};"
            f" SET GLOBAL log_output = '{log_output}'; SET GLOBAL long_query_time = {long_query};"
            f" UPDATE performance_schema.setup_consumers SET enabled = '{consumer}'"
            " WHERE name = 'events_statements_history_long';"
            f" UPDATE performance_schema.setup_consumers SET enabled = '{current}'"
            " WHERE name = 'events_statements_current'",
        )
    names = r"'%sopuli\_probe\_%'"
    places = {
        "general log": root(
            service,
            "SELECT IFNULL(GROUP_CONCAT(argument SEPARATOR ' | '), '') FROM mysql.general_log"
            f" WHERE event_time >= '{started}' AND argument LIKE {names}",
        ),
        "slow log": root(
            service,
            "SELECT IFNULL(GROUP_CONCAT(sql_text SEPARATOR ' | '), '') FROM mysql.slow_log"
            f" WHERE start_time >= '{started}' AND sql_text LIKE {names}",
        ),
        "history_long": root(
            service,
            "SELECT IFNULL(GROUP_CONCAT(CONCAT(IFNULL(mysql_errno, 0), ' ', sql_text)"
            " SEPARATOR ' | '), '') FROM performance_schema.events_statements_history_long"
            f" WHERE sql_text LIKE {names} AND sql_text NOT LIKE '%history_long%'",
        ),
        "binary log": root(service, f"SHOW BINLOG EVENTS IN '{log_file}' FROM {position}"),
    }
    for place, text in places.items():
        print(f"  UA1  {place}: {held(text, values)}")


def ua2(service: str) -> None:
    for user, password in ((APP, APP_PASSWORD), (ED, ED_PASSWORD)):
        ok, out = ch.mysql(service, user, password, "SELECT CURRENT_USER()")
        print(f"  UA2  {user} logs in: {out if ok else ch.code(out)}")


def ua3(service: str) -> None:
    print(f"  UA3  runas GRANT r1: {runas(service, f'GRANT {R1} TO {ACCOUNT}')}")
    print(f"  UA3  runas GRANT r2: {runas(service, f'GRANT {R2} TO {ACCOUNT}')}")
    answer = runas(service, f"SET DEFAULT ROLE {R1} FOR {ACCOUNT}")
    print(f"  UA3  runas SET DEFAULT ROLE r1: {answer}; default_role {default_role(service)}")
    print(f"  UA3  runas GRANT r3: {runas(service, f'GRANT {R3} TO {ACCOUNT}')}")
    answer = runas(service, f"SET DEFAULT ROLE {R1}, {R3} FOR {ACCOUNT}")
    print(f"  UA3  runas SET DEFAULT ROLE r1, r3: {ch.code(answer)}")
    answer = runas(service, f"SET DEFAULT ROLE {R3} FOR {ACCOUNT}")
    print(f"  UA3  runas SET DEFAULT ROLE r3: {answer}; default_role {default_role(service)}")
    root(service, f"SET DEFAULT ROLE {R1} FOR {ACCOUNT}")
    answer = runas(service, f"REVOKE {R1} FROM {ACCOUNT}")
    after = default_role(service)
    print(f"  UA3  runas REVOKE r1 while default: {answer}; default_role {after}")
    ok, out = ch.mysql(service, APP, APP_PASSWORD, "SELECT IFNULL(CURRENT_ROLE(), 'NULL')")
    print(f"  UA3  the account's role at logon after it: {out if ok else ch.code(out)}")
    grant = as_user(service, RUNAS2, RUNAS_PASSWORD, f"GRANT {R1} TO {ACCOUNT}")
    print(f"  UA3  runas2 (no CREATE USER) GRANT r1: {grant}")
    default = as_user(service, RUNAS2, RUNAS_PASSWORD, f"SET DEFAULT ROLE {R1} FOR {ACCOUNT}")
    print(f"  UA3  runas2 SET DEFAULT ROLE r1: {default}")
    mapping = root(
        service,
        "SELECT IFNULL(GROUP_CONCAT(CONCAT(Role, ' admin=', Admin_option)), '')"
        f" FROM mysql.roles_mapping WHERE User = '{APP}' AND Host = '%'",
    )
    print(f"  UA3  roles_mapping for the account: [{mapping}]")


def ua4(service: str) -> None:
    again = runas(
        service,
        f"CREATE USER {ACCOUNT} IDENTIFIED VIA mysql_native_password"
        f" USING '{ch.native_hash(APP_PASSWORD)}'",
    )
    print(f"  UA4  CREATE USER for a name that exists: {again}")
    cased = runas(
        service,
        f"CREATE USER {CASED} IDENTIFIED VIA mysql_native_password"
        f" USING '{ch.native_hash(APP_PASSWORD)}'",
    )
    print(f"  UA4  CREATE USER for a user part that differs only in case: {cased}")
    missing = runas(service, f"GRANT sopuli_probe_nope TO {ACCOUNT}")
    print(f"  UA4  GRANT of a role that does not exist: {missing}")
    roles = root(
        service,
        f"SELECT IFNULL(GROUP_CONCAT(Role), '') FROM mysql.roles_mapping WHERE User = '{APP}'",
    )
    if R1 in roles.split(","):
        root(service, f"REVOKE {R1} FROM {ACCOUNT}")
    # As root: the run-as account has no UPDATE on mysql here, and gets 1044.
    unheld = as_user(service, "root", ch.ROOT_PASSWORD, f"SET DEFAULT ROLE {R1} FOR {ACCOUNT}")
    print(f"  UA4  root SET DEFAULT ROLE naming a role not held: {unheld}")
    revoke = runas(service, f"REVOKE {R1} FROM {ACCOUNT}")
    print(f"  UA4  REVOKE of a role not held: {revoke}")
    root(service, f"GRANT {R1} TO {ACCOUNT}")
    # UA3's revoke left r1 stored as the default: is it active again?
    ok, at_logon = ch.mysql(service, APP, APP_PASSWORD, "SELECT IFNULL(CURRENT_ROLE(), 'NULL')")
    print(
        f"  UA4  r1 granted again: default_role {default_role(service)};"
        f" role at logon {at_logon if ok else ch.code(at_logon)}"
    )
    twice = runas(service, f"GRANT {R1} TO {ACCOUNT}")
    print(f"  UA4  GRANT of a role already held: {twice}")


def ua5(service: str) -> None:
    root(service, f"CREATE USER {HOSTED} IDENTIFIED BY {ch.quote(APP_PASSWORD)}")
    host = root(service, f"SELECT Host FROM mysql.user WHERE User = '{APP}' AND Host LIKE 'my%'")
    print(f"  UA5  the host as stored: {host}")
    ok, out = ch.mysql(service, "root", ch.ROOT_PASSWORD, f"CREATE ROLE {APP}")
    print(f"  UA5  CREATE ROLE with a user's name: {'ok' if ok else out}")
    ok, out = ch.mysql(service, "root", ch.ROOT_PASSWORD, f"CREATE USER '{R1}'@''")
    print(f"  UA5  CREATE USER at host '' with a role's name: {'ok' if ok else out}")


def ua6(service: str) -> None:
    """The least grant that lets the run-as account set another's default role."""
    # UA3's revoke left r1 as the stored default, and UA4 granted r1 again.
    root(service, f"SET DEFAULT ROLE NONE FOR {ACCOUNT}")
    for grant in ("UPDATE ON mysql.global_priv", "UPDATE ON mysql.*"):
        root(service, f"GRANT {grant} TO '{RUNAS}'@'%'")
        try:
            answer = runas(service, f"SET DEFAULT ROLE {R1} FOR {ACCOUNT}")
            ok, at_logon = ch.mysql(
                service, APP, APP_PASSWORD, "SELECT IFNULL(CURRENT_ROLE(), 'NULL')"
            )
            print(
                f"  UA6  with {grant}: SET DEFAULT ROLE r1: {answer};"
                f" default_role {default_role(service)};"
                f" role at logon {at_logon if ok else ch.code(at_logon)}"
            )
            root(service, f"SET DEFAULT ROLE NONE FOR {ACCOUNT}")
        finally:
            root(service, f"REVOKE {grant} FROM '{RUNAS}'@'%'")


def probe(service: str) -> None:
    release = root(service, "SELECT VERSION()")
    print(f"\n== {service}: {release}")
    clean(service)
    try:
        setup(service)
        ua4_plugin(service)
        ch.install_plugins(service)
        ua1(service)
        ua2(service)
        ua3(service)
        ua4(service)
        ua5(service)
        ua6(service)
    finally:
        clean(service)


def main() -> int:
    """Run the probe on each server. Exit 1 when a step fails on any."""
    failed = False
    for service in ch.base.SERVICES:
        try:
            probe(service)
        except (ch.StepError, ValueError) as exc:
            print(f"STEP FAILED: {service}: {type(exc).__name__}: {exc}")
            failed = True
    print("\nA STEP FAILED" if failed else "\nevery step ran; no result is checked")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
