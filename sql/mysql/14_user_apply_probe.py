"""sopuli-dba : what user apply's statements need and leave behind, on MySQL

#1774. UC-4 §7.3 has `user apply` create an account with
CREATE USER ... IDENTIFIED WITH caching_sha2_password AS 0x<hash>, grant it
roles and set its default roles, as a run-as account that holds CREATE USER
and each role WITH ADMIN OPTION. Two entries of docs/README.md §Verify before
implementing were open: uc4-mysql-create-text and uc4-mysql-run-as-grants.
This measures both, and the codes the driver will map.

The fixture, which root creates on each server, all at '%':

  sopuli_probe_r1      a role, granted to the run-as account WITH ADMIN OPTION
  sopuli_probe_r2      a role the run-as account does not administer
  sopuli_probe_runas   the run-as account: CREATE USER, and r1 WITH ADMIN OPTION
  sopuli_probe_runas2  a second run-as account: r1 WITH ADMIN OPTION, and no
                       CREATE USER
  sopuli_probe_app     the account the run-as account creates

  UA1  the run-as account sends CREATE USER ... IDENTIFIED WITH
       caching_sha2_password AS 0x<hash>, then the same with a syntax error
       after the hash, with the general log and the slow log on (as tables,
       long_query_time 0), the binary log, and performance_schema's
       events_statements_history_long and digest summary. For each place:
       whether it holds the hash in hex, the hash as a string, or neither
  UA2  the new account logs in with the password the hash is of
  UA3  as the run-as account: GRANT r1, GRANT r2, SET DEFAULT ROLE r1, REVOKE
       r1. Then GRANT r2 again with ROLE_ADMIN, which root grants and takes
       back, and REVOKE r2 without it. Then, as runas2, GRANT r1 and SET
       DEFAULT ROLE r1
  UA4  the codes: CREATE USER for a name that exists; CREATE USER for a user
       part that differs only in case; GRANT of a role that does not exist;
       GRANT of r1 at 'localhost', where it exists at '%' only; SET DEFAULT
       ROLE naming a role the account does not hold; REVOKE of a role it does
       not hold; GRANT of a role it already holds
  UA5  with sopuli_probe_app at '%' and at '127.0.0.1', each with its own
       password: which account a client from 127.0.0.1 reaches, and whether
       the other password logs in

It MEASURES and decides nothing. It prints each result and checks none:
compare a new run with RESULTS below by eye. It exits 1 only when a step
fails.

STATUS: run on 8.0.46, 8.4.13 and 9.7.4, the mysql:8.0, mysql:8.4 and
mysql:9 images of test/compose.yaml profile mysql-matrix, on 2026-12-08
(#1774), with Python 3.13.12 on Windows 11 AMD64. Twice, with the same
result. The probe raises group_concat_max_len, because GROUP_CONCAT cuts its
result at 1024 bytes by default, and a long history row would be cut.

RESULTS -- the same on every release

  UA1  the run-as account's create succeeds. No place holds a password: the
       statement carries only the hash. The general log keeps the hash in
       hex, as sent. The slow log, events_statements_history_long, the
       digest's sample and the binary log keep it as a string. The create
       that fails to parse, 1064 (42000), is kept only in
       events_statements_history_long, as sent, with its hash in hex
  UA2  the new account logs in with the password the hash is of
  UA3  CREATE USER and WITH ADMIN OPTION on r1 are enough to GRANT r1, to SET
       DEFAULT ROLE r1 TO the account, and to REVOKE r1. A GRANT or a REVOKE
       of r2, which the account does not administer, is refused, 1227
       (42000), "you need (at least one of) the WITH ADMIN, ROLE_ADMIN, SUPER
       privilege(s)". With ROLE_ADMIN, the GRANT of r2 succeeds. runas2,
       with r1 WITH ADMIN OPTION and no CREATE USER, grants r1, and is
       refused SET DEFAULT ROLE, 1227 (42000), "you need ... the CREATE USER
       privilege(s)". The REVOKE removes r1 from default_roles too.
       role_edges records each grant with WITH_ADMIN_OPTION N, and no grantor
  UA4  CREATE USER for a name that exists: 1396 (HY000), "Operation CREATE
       USER failed", and on 9.7.4 "(User account already exists)" after it.
       CREATE USER for a user part that differs only in case succeeds: a
       second account. A GRANT of a role that does not exist, or of r1 at
       'localhost' where it exists at '%' only, is refused 1227 (42000),
       the same answer as a role the account does not administer. SET
       DEFAULT ROLE naming a role the account does not hold: 3530 (HY000),
       "... is not granted to ...". A REVOKE of a role not held, and a GRANT
       of a role already held, succeed with no error
  UA5  from 127.0.0.1, the client reaches sopuli_probe_app@127.0.0.1, and the
       '%' account's password is refused, 1045 (28000)

  So the run-as account needs CREATE USER, for the create and for SET
  DEFAULT ROLE, and WITH ADMIN OPTION or ROLE_ADMIN on each role it grants or
  revokes. The server tells a missing role from a role the account cannot
  grant only by the run's own read: both are 1227. A revoke or a grant that
  changes nothing is not an error, so a run reads the roles again. The
  server makes a second account that differs only in case, and a create at a
  closer host takes over that host's logins.

HOW TO RUN, against the matrix (test/README.md), from the repo root:

    .venv/Scripts/python sql/mysql/14_user_apply_probe.py

It needs 02_client_hash_probe.py beside it.

THROWAWAY SERVERS ONLY. It creates the accounts and roles above and drops
them at the end. It turns on the general log, the slow log and the statement
history consumer, and sets long_query_time to 0, and puts each back, also
after a failed step. Before it starts, it drops what an interrupted run left.
It empties events_statements_history_long and the digest summary before UA1,
so a sample from an earlier run is not read. It does not remove what UA1
wrote: the rows that hold the test hashes stay in mysql.general_log,
mysql.slow_log and the binary log.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

# 02's name starts with a digit, so it is loaded by its path.
_SPEC = importlib.util.spec_from_file_location(
    "mysql_client_hash_probe", Path(__file__).with_name("02_client_hash_probe.py")
)
assert _SPEC is not None
assert _SPEC.loader is not None
ch = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(ch)

R1 = "'sopuli_probe_r1'@'%'"
R2 = "'sopuli_probe_r2'@'%'"
RUNAS = "sopuli_probe_runas"
RUNAS2 = "sopuli_probe_runas2"
APP = "sopuli_probe_app"
ACCOUNT = f"'{APP}'@'%'"
NEAR = f"'{APP}'@'127.0.0.1'"
CASED = "'SOPULI_PROBE_APP'@'%'"
#: Test passwords, not credentials.
RUNAS_PASSWORD = "Acme-Runas-pw1"
APP_PASSWORD = "Acme-Create-pw1"
PARSE_PASSWORD = "Acme-Parse-pw1"
NEAR_PASSWORD = "Acme-Near-pw1"
#: The rounds of every hash this probe sends: each release accepts 5000.
ROUNDS = 5000


def root(service: str, statement: str) -> str:
    return str(ch.root(service, statement))


def as_user(service: str, user: str, password: str, statement: str) -> str:
    """`ok`, or the refusal's code and message, for one statement."""
    ok, out = ch.mysql(service, user, password, statement)
    return "ok" if ok else str(out)


def runas(service: str, statement: str) -> str:
    return as_user(service, RUNAS, RUNAS_PASSWORD, statement)


def hashed(password: str) -> str:
    """A caching_sha2_password hash of ``password``, as text."""
    return bytes(ch.caching_sha2_hash(password, ch.draw_salt(), ROUNDS)).decode("ascii")


def clean(service: str) -> None:
    root(
        service,
        "DROP USER IF EXISTS "
        + ", ".join(
            [
                ACCOUNT,
                NEAR,
                CASED,
                f"'{RUNAS}'@'%'",
                f"'{RUNAS2}'@'%'",
            ]
        )
        + f"; DROP ROLE IF EXISTS {R1}, {R2}",
    )


def setup(service: str) -> None:
    root(
        service,
        ";".join(
            [
                f"CREATE ROLE {R1}, {R2}",
                f"CREATE USER '{RUNAS}'@'%' IDENTIFIED BY {ch.quote(RUNAS_PASSWORD)}",
                f"GRANT CREATE USER ON *.* TO '{RUNAS}'@'%'",
                f"GRANT {R1} TO '{RUNAS}'@'%' WITH ADMIN OPTION",
                f"CREATE USER '{RUNAS2}'@'%' IDENTIFIED BY {ch.quote(RUNAS_PASSWORD)}",
                f"GRANT {R1} TO '{RUNAS2}'@'%' WITH ADMIN OPTION",
            ]
        ),
    )


def binlog_position(service: str) -> tuple[str, str]:
    """Where the binary log is now, or empty strings where it is off."""
    out = root(
        service,
        "SELECT CONCAT(IFNULL(JSON_UNQUOTE(JSON_EXTRACT(LOCAL, '$.binary_log_file')), ''),"
        " ' ', IFNULL(JSON_EXTRACT(LOCAL, '$.binary_log_position'), ''))"
        " FROM performance_schema.log_status",
    )
    file, _, position = out.partition(" ")
    return file, position


def found_in(text: str, value: str) -> str:
    """`hex`, `string`, `both` or `-`: how ``text`` holds the hash ``value``."""
    upper = text.upper()
    has_hex = value.encode("ascii").hex().upper() in upper
    has_string = value[-43:].upper() in upper
    if has_hex and has_string:
        return "both"
    return "hex" if has_hex else "string" if has_string else "-"


#: GROUP_CONCAT cuts its result at 1024 bytes unless the session says more.
LONG = "SET SESSION group_concat_max_len = 1048576; "


def places(service: str, started: str, binlog: tuple[str, str]) -> dict[str, str]:
    """Each place's text since ``started``, run together."""
    general = root(
        service,
        LONG + "SELECT IFNULL(GROUP_CONCAT(CONVERT(argument USING utf8mb4) SEPARATOR ' | '), '')"
        f" FROM mysql.general_log WHERE event_time >= '{started}'"
        f" AND CONVERT(argument USING utf8mb4) LIKE '%{APP}%'",
    )
    slow = root(
        service,
        LONG + "SELECT IFNULL(GROUP_CONCAT(CONVERT(sql_text USING utf8mb4) SEPARATOR ' | '), '')"
        f" FROM mysql.slow_log WHERE start_time >= '{started}'"
        f" AND CONVERT(sql_text USING utf8mb4) LIKE '%{APP}%'",
    )
    history = root(
        service,
        LONG + "SELECT IFNULL(GROUP_CONCAT(CONCAT(IFNULL(MYSQL_ERRNO, 0), ' ', SQL_TEXT)"
        " SEPARATOR ' | '), '') FROM performance_schema.events_statements_history_long"
        f" WHERE SQL_TEXT LIKE '%{APP}%' AND SQL_TEXT NOT LIKE '%history_long%'",
    )
    digest = root(
        service,
        LONG + "SELECT IFNULL(GROUP_CONCAT(QUERY_SAMPLE_TEXT SEPARATOR ' | '), '')"
        " FROM performance_schema.events_statements_summary_by_digest"
        f" WHERE QUERY_SAMPLE_SEEN >= '{started}' AND QUERY_SAMPLE_TEXT LIKE '%{APP}%'"
        " AND QUERY_SAMPLE_TEXT NOT LIKE '%performance_schema%'",
    )
    file, position = binlog
    binary = (
        root(service, f"SHOW BINLOG EVENTS IN '{file}' FROM {position}")
        if file
        else "(the binary log is off)"
    )
    return {
        "general log": general,
        "slow log": slow,
        "history_long": history,
        "digest sample": digest,
        "binary log": binary,
    }


def ua1(service: str) -> None:
    created = hashed(APP_PASSWORD)
    unparsed = hashed(PARSE_PASSWORD)
    saved = root(
        service,
        "SELECT CONCAT_WS(' ', @@global.log_output, @@global.general_log,"
        " @@global.slow_query_log, @@global.long_query_time)",
    ).split()
    consumer = root(
        service,
        "SELECT ENABLED FROM performance_schema.setup_consumers"
        " WHERE NAME = 'events_statements_history_long'",
    )
    binlog = binlog_position(service)
    # A digest keeps the sample it first saw, and the history keeps earlier
    # runs' rows, so both start empty.
    root(
        service,
        "TRUNCATE TABLE performance_schema.events_statements_history_long;"
        " TRUNCATE TABLE performance_schema.events_statements_summary_by_digest",
    )
    started = root(service, "SELECT NOW(6)")
    try:
        root(
            service,
            "SET GLOBAL log_output = 'FILE,TABLE'; SET GLOBAL general_log = ON;"
            " SET GLOBAL slow_query_log = ON; SET GLOBAL long_query_time = 0;"
            " UPDATE performance_schema.setup_consumers SET ENABLED = 'YES'"
            " WHERE NAME = 'events_statements_history_long'",
        )
        hex_created = created.encode("ascii").hex()
        hex_unparsed = unparsed.encode("ascii").hex()
        answer = runas(
            service,
            f"CREATE USER {ACCOUNT} IDENTIFIED WITH caching_sha2_password AS 0x{hex_created}",
        )
        print(f"  UA1  create as the run-as account: {answer}")
        answer = runas(
            service,
            f"CREATE USER {ACCOUNT} IDENTIFIED WITH caching_sha2_password"
            f" AS 0x{hex_unparsed} sopuli_bogus",
        )
        print(f"  UA1  create with a syntax error after the hash: {ch.code(answer)}")
    finally:
        log_output, general, slow, long_query = saved
        root(
            service,
            f"SET GLOBAL general_log = {general}; SET GLOBAL slow_query_log = {slow};"
            f" SET GLOBAL log_output = '{log_output}'; SET GLOBAL long_query_time = {long_query};"
            f" UPDATE performance_schema.setup_consumers SET ENABLED = '{consumer}'"
            " WHERE NAME = 'events_statements_history_long'",
        )
    for place, text in places(service, started, binlog).items():
        print(
            f"  UA1  {place}: the create's hash {found_in(text, created)},"
            f" the unparsed create's hash {found_in(text, unparsed)}"
        )


def ua2(service: str) -> None:
    ok, out = ch.mysql(service, APP, APP_PASSWORD, "SELECT CURRENT_USER()")
    print(f"  UA2  the new account logs in: {out if ok else ch.code(out)}")


def ua3(service: str) -> None:
    print(f"  UA3  runas GRANT r1: {runas(service, f'GRANT {R1} TO {ACCOUNT}')}")
    print(f"  UA3  runas GRANT r2: {runas(service, f'GRANT {R2} TO {ACCOUNT}')}")
    default = runas(service, f"SET DEFAULT ROLE {R1} TO {ACCOUNT}")
    print(f"  UA3  runas SET DEFAULT ROLE r1: {default}")
    defaults = root(
        service,
        "SELECT IFNULL(GROUP_CONCAT(CONCAT(DEFAULT_ROLE_USER, '@', DEFAULT_ROLE_HOST)), '')"
        f" FROM mysql.default_roles WHERE USER = '{APP}'",
    )
    print(f"  UA3  default_roles after it: [{defaults}]")
    print(f"  UA3  runas REVOKE r1: {runas(service, f'REVOKE {R1} FROM {ACCOUNT}')}")
    defaults = root(
        service,
        "SELECT IFNULL(GROUP_CONCAT(CONCAT(DEFAULT_ROLE_USER, '@', DEFAULT_ROLE_HOST)), '')"
        f" FROM mysql.default_roles WHERE USER = '{APP}'",
    )
    print(f"  UA3  default_roles after the revoke: [{defaults}]")
    root(service, f"GRANT ROLE_ADMIN ON *.* TO '{RUNAS}'@'%'")
    try:
        answer = runas(service, f"GRANT {R2} TO {ACCOUNT}")
        print(f"  UA3  runas GRANT r2 with ROLE_ADMIN: {answer}")
    finally:
        root(service, f"REVOKE ROLE_ADMIN ON *.* FROM '{RUNAS}'@'%'")
    answer = runas(service, f"REVOKE {R2} FROM {ACCOUNT}")
    print(f"  UA3  runas REVOKE r2, which it does not administer: {answer}")
    grant = as_user(service, RUNAS2, RUNAS_PASSWORD, f"GRANT {R1} TO {ACCOUNT}")
    print(f"  UA3  runas2 (no CREATE USER) GRANT r1: {grant}")
    default = as_user(service, RUNAS2, RUNAS_PASSWORD, f"SET DEFAULT ROLE {R1} TO {ACCOUNT}")
    print(f"  UA3  runas2 SET DEFAULT ROLE r1: {default}")
    edges = root(
        service,
        "SELECT IFNULL(GROUP_CONCAT(CONCAT(FROM_USER, '@', FROM_HOST, ' admin=',"
        f" WITH_ADMIN_OPTION)), '') FROM mysql.role_edges WHERE TO_USER = '{APP}'",
    )
    print(f"  UA3  role_edges for the account: [{edges}]")


def ua4(service: str) -> None:
    again = runas(
        service,
        f"CREATE USER {ACCOUNT} IDENTIFIED WITH caching_sha2_password"
        f" AS 0x{hashed(APP_PASSWORD).encode('ascii').hex()}",
    )
    print(f"  UA4  CREATE USER for a name that exists: {again}")
    cased = runas(
        service,
        f"CREATE USER {CASED} IDENTIFIED WITH caching_sha2_password"
        f" AS 0x{hashed(APP_PASSWORD).encode('ascii').hex()}",
    )
    print(f"  UA4  CREATE USER for a user part that differs only in case: {cased}")
    missing = runas(service, f"GRANT 'sopuli_probe_nope'@'%' TO {ACCOUNT}")
    print(f"  UA4  GRANT of a role that does not exist: {missing}")
    local = runas(service, f"GRANT 'sopuli_probe_r1'@'localhost' TO {ACCOUNT}")
    print(f"  UA4  GRANT of r1 at 'localhost': {local}")
    root(service, f"REVOKE IF EXISTS {R1}, {R2} FROM {ACCOUNT}")
    unheld = runas(service, f"SET DEFAULT ROLE {R1} TO {ACCOUNT}")
    print(f"  UA4  SET DEFAULT ROLE naming a role not held: {unheld}")
    revoke = runas(service, f"REVOKE {R1} FROM {ACCOUNT}")
    print(f"  UA4  REVOKE of a role not held: {revoke}")
    root(service, f"GRANT {R1} TO {ACCOUNT}")
    twice = runas(service, f"GRANT {R1} TO {ACCOUNT}")
    print(f"  UA4  GRANT of a role already held: {twice}")


def ua5(service: str) -> None:
    root(service, f"CREATE USER {NEAR} IDENTIFIED BY {ch.quote(NEAR_PASSWORD)}")
    for label, password in (("'%''s", APP_PASSWORD), ("127.0.0.1's", NEAR_PASSWORD)):
        ok, out = ch.mysql(service, APP, password, "SELECT CURRENT_USER()")
        print(f"  UA5  {label} password from 127.0.0.1: {out if ok else ch.code(out)}")


def probe(service: str) -> None:
    release = root(service, "SELECT VERSION()")
    print(f"\n== {service}: {release}")
    clean(service)
    try:
        setup(service)
        ua1(service)
        ua2(service)
        ua3(service)
        ua4(service)
        ua5(service)
    finally:
        clean(service)


def main() -> int:
    """Run the probe on each server. Exit 1 when a step fails on any."""
    failed = False
    for service in ch.SERVICES:
        try:
            probe(service)
        except (ch.StepError, ValueError) as exc:
            print(f"STEP FAILED: {service}: {type(exc).__name__}: {exc}")
            failed = True
    print("\nA STEP FAILED" if failed else "\nevery step ran; no result is checked")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
