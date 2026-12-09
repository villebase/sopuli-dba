"""sopuli-dba : how `user apply` sets an existing login's policy flags

#1794, for UC-4 on SQL Server (#1790, S-B and Q2). `user apply` compares an
existing login's CHECK_POLICY and CHECK_EXPIRATION with the declared ones,
and sets both in one `ALTER LOGIN`, sent by a run-as login that is not
sysadmin. 18_user_apply_probe.py measured each flag set alone, right after a
create (CT4, CT5). This measures the one statement from each state, and a
login with MUST_CHANGE pending. Each statement is sent by the tool login,
which holds only ALTER ANY LOGIN, to sopuli_probe_hash, whose password sa
sets in clear before each case. Each flag pair is read as
`policy,expiration,must_change`, with `null` where the server answers NULL:

  FL1  `CHECK_POLICY = ON, CHECK_EXPIRATION = ON` from 0,0: the answer, the
       flags, and whether the password logs in
  FL2  `CHECK_POLICY = OFF, CHECK_EXPIRATION = OFF` from 1,1, as FL1
  FL3  `CHECK_POLICY = ON, CHECK_EXPIRATION = OFF` from 1,1, as FL1
  FL4  `CHECK_EXPIRATION = ON, CHECK_POLICY = ON` from 0,0: the flags named
       in the other order, which the driver does not send
  FL5  sa sets the password with `MUST_CHANGE`, both flags on. Then the
       flags as the tool reads them, and the answer to each of
       `CHECK_POLICY = ON, CHECK_EXPIRATION = OFF`, `CHECK_POLICY = OFF,
       CHECK_EXPIRATION = OFF` and `CHECK_POLICY = ON, CHECK_EXPIRATION =
       ON`, with the flags after each
  FL6  with MUST_CHANGE pending, the flags as read by a login that holds
       only VIEW ANY DEFINITION, and by one that holds neither right

A statement that is refused shows the server's number.

The probe checks each result against the one RESULTS below records. A
difference, or a step that fails, makes it exit 1.

It MEASURES and decides nothing.

STATUS: run on 15.0.4510.2, 16.0.4325.4 and 17.0.5065.9, the
mcr.microsoft.com/mssql/server 2019-latest, 2022-latest and 2025-latest images
of test/compose.yaml profile mssql-matrix, with Python 3.13.12 on Windows 11
AMD64, on 2026-12-09 (#1794). Three times, the same result every time: exit
1 the first, before RESULTS held it, and exit 0 the last two.

RESULTS -- the same on every release

  FL1  **both flags on in one statement is taken** from 0,0, from the tool
       login: the flags read 1,1,0, and the password logs in
  FL2  both off in one statement is taken from 1,1: 0,0,0, and the password
       logs in
  FL3  expiration off with the policy on is taken from 1,1: 1,0,0, and the
       password logs in
  FL4  the flags in the other order are taken as in FL1
  FL5  the tool reads MUST_CHANGE pending, 1,1,1. **Turning expiration off
       is refused, 15128, with the policy kept on as with both off**, and
       the flags stay 1,1,1. Both on, which changes nothing, is taken, and
       MUST_CHANGE stays pending
  FL6  a login with only VIEW ANY DEFINITION reads the row with MUST_CHANGE,
       1,1,1, not NULL; a login with neither right reads no row

HOW TO RUN, against the matrix (test/README.md), from the repo root:

    .venv/Scripts/python sql/mssql/19_login_flags_probe.py

It needs 02_client_hash_probe.py beside it. It reaches each server through
`docker exec`, in the containers of COMPOSE_PROJECT_NAME, by default
sopuli-test.

THROWAWAY SERVERS ONLY. It creates the logins sopuli_probe_tool and
sopuli_probe_hash (02's setup makes them), sopuli_probe_viewer and
sopuli_probe_blind, sets sopuli_probe_hash's password and flags, and drops
the logins at the end.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

# 02's name starts with a digit, so it is loaded by its path.
_SPEC = importlib.util.spec_from_file_location(
    "mssql_client_hash_probe", Path(__file__).with_name("02_client_hash_probe.py")
)
assert _SPEC is not None
assert _SPEC.loader is not None
ch = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(ch)

#: Test passwords, not credentials.
PASSWORD = "Acme-Flags-pw1"
VIEWER = "sopuli_probe_viewer"
BLIND = "sopuli_probe_blind"
VIEWER_PASSWORD = "Acme-Viewer-pw1"

#: The account's flags and MUST_CHANGE, as `policy,expiration,must_change`.
FLAGS = (
    "SELECT CAST(is_policy_checked AS varchar(1)) + ',' "
    "+ CAST(is_expiration_checked AS varchar(1)) + ',' "
    "+ ISNULL(CAST(CAST(LOGINPROPERTY(name, 'IsMustChange') AS int) AS varchar(4)), 'null') "
    f"FROM sys.sql_logins WHERE name = '{ch.ACCOUNT}'"
)

ON_ON = "CHECK_POLICY = ON, CHECK_EXPIRATION = ON"
OFF_OFF = "CHECK_POLICY = OFF, CHECK_EXPIRATION = OFF"
ON_OFF = "CHECK_POLICY = ON, CHECK_EXPIRATION = OFF"
REVERSED = "CHECK_EXPIRATION = ON, CHECK_POLICY = ON"

#: Each case's result: the answer, the flags after it, and the login. FL5's
#: and FL6's are their own shapes.
RECORDED: dict[str, object] = {
    "FL1": ("ok", "1,1,0", "ok"),
    "FL2": ("ok", "0,0,0", "ok"),
    "FL3": ("ok", "1,0,0", "ok"),
    "FL4": ("ok", "1,1,0", "ok"),
    "FL5": ("1,1,1", "15128", "1,1,1", "15128", "1,1,1", "ok", "1,1,1"),
    "FL6": ("1,1,1", "no row"),
}


def alter(options: str) -> str:
    return f"ALTER LOGIN [{ch.ACCOUNT}] WITH {options}"


def flags(service: str, user: str = ch.TOOL, password: str = ch.TOOL_PASSWORD) -> str:
    out, errors = ch.client(service, user, password, FLAGS)
    return ch.code(errors) if errors else (out or "no row")


def one(service: str, label: str, start: tuple[str, str], options: str) -> None:
    """Set the password and ``start``'s flags as sa, send ``options`` as the
    tool, and read the answer, the flags and the login."""
    ch.reset(service, PASSWORD, *start)
    answer = ch.as_tool(service, alter(options))
    result = (answer, flags(service), ch.login(service, PASSWORD))
    print(f"{label} {options} from {','.join(start)}: {result}")
    ch.check(label, result, RECORDED.get(label))


def must_change(service: str) -> None:
    ch.reset(service, PASSWORD, "ON", "ON")
    ch.sa(service, alter(f"PASSWORD = {ch.quote(PASSWORD)} MUST_CHANGE, {ON_ON}"))
    found: list[str] = [flags(service)]
    for options in (ON_OFF, OFF_OFF, ON_ON):
        found += [ch.as_tool(service, alter(options)), flags(service)]
    print(f"FL5 read, then {ON_OFF}, {OFF_OFF}, {ON_ON}: {tuple(found)}")
    ch.check("FL5", tuple(found), RECORDED.get("FL5"))
    seen = (flags(service, VIEWER, VIEWER_PASSWORD), flags(service, BLIND, VIEWER_PASSWORD))
    print(f"FL6 read by VIEW ANY DEFINITION, by neither: {seen}")
    ch.check("FL6", seen, RECORDED.get("FL6"))


def drop_readers(service: str) -> None:
    ch.sa(service, ch.drop_login(VIEWER) + ";\n" + ch.drop_login(BLIND))


def cases(service: str) -> None:
    ch.setup(service)
    drop_readers(service)
    ch.sa(
        service,
        f"CREATE LOGIN [{VIEWER}] WITH PASSWORD = {ch.quote(VIEWER_PASSWORD)}, "
        "CHECK_POLICY = OFF;\n"
        f"GRANT VIEW ANY DEFINITION TO [{VIEWER}];\n"
        f"CREATE LOGIN [{BLIND}] WITH PASSWORD = {ch.quote(VIEWER_PASSWORD)}, "
        "CHECK_POLICY = OFF",
    )
    one(service, "FL1", ("OFF", "OFF"), ON_ON)
    one(service, "FL2", ("ON", "ON"), OFF_OFF)
    one(service, "FL3", ("ON", "ON"), ON_OFF)
    one(service, "FL4", ("OFF", "OFF"), REVERSED)
    must_change(service)


def probe(service: str) -> None:
    ch.cleaned(service, lambda: cases(service), lambda: drop_readers(service))


def main() -> int:
    return ch.run(probe)


if __name__ == "__main__":
    sys.exit(main())
