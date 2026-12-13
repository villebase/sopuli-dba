"""sopuli-dba : what turning CHECK_EXPIRATION on does to an old password on Windows

#1814. `user apply` turns CHECK_EXPIRATION on for an existing login where the
config declares `mssql.check_expiration: true` (UC-4 §7.5). On Linux no
expiry followed (18_user_apply_probe.py, CT5): the images have no Windows
password-age policy. On Windows the server takes the maximum password age
from the host's or the domain's policy, so a login whose password is older
than that age may be expired the moment the flag is turned on. This measures
it, in two runs a day or more apart, for a login with CHECK_POLICY = ON:

  PA0  the conditions, printed and not compared: the release, the edition,
       the Windows version and the maximum password age `net accounts`
       reports
  PA1  (`--create`) the login is created with CHECK_POLICY = ON and
       CHECK_EXPIRATION = OFF, its password logs in, and LOGINPROPERTY's
       PasswordLastSetTime, DaysUntilExpiration and IsExpired are read
  PA2  (`--measure`, once the password is older than the maximum age) the
       same reads and a login, with CHECK_EXPIRATION still off
  PA3  ALTER LOGIN ... WITH CHECK_EXPIRATION = ON: the answer, the reads,
       and what the password's login answers
  PA4  ALTER LOGIN ... WITH CHECK_EXPIRATION = OFF again: the reads, and
       whether the password logs in once more
  PA5  (`--measure`, run after PA2 and before PA3) the trial `user apply`
       makes at plan time: in one session, BEGIN TRANSACTION, ALTER LOGIN
       ... WITH CHECK_EXPIRATION = ON, the reads inside the transaction,
       ROLLBACK, then the reads and a login after it. Added after the first
       `--measure` (#1814, decided 2026-12-12)

The administrator's steps run as sa, whose password is read from the file
SOPULI_SQLEXPRESS_SA_FILE names (default ~/.sopuli-sqlexpress-sa) and never
printed. The login's password is drawn by `--create` and kept, with the
time it was set, in the state file SOPULI_PROBE_STATE names (default
~/.sopuli-probe-1814.json), which `--measure` reads and `--drop` removes. A
refused login's or statement's number is the one the ODBC driver puts in
parentheses after the server's message.

It MEASURES and decides nothing. It does not change the Windows policy: the
person running it sets the maximum age before `--measure`, and sets it back
after.

STATUS: run 2026-12-10 (`--create`) and 2026-12-12 (`--measure`, `--drop`)
on 17.0.1165.4, Express Edition (64-bit), Windows 10.0, with the maximum
password age set to 1 day for `--measure` and 42 days before and after.
PA5, added after that run, ran 2026-12-12 (`--create`) and 2026-12-13
(`--measure`, `--drop`) on the same release and host, with the same
settings, the password about 28 hours old.

RESULTS -- 17.0.1165.4 Express on Windows, the password about 40 hours old:
  PA2  CHECK_EXPIRATION off: IsExpired 0, DaysUntilExpiration None; the
       password logs in
  PA3  ALTER LOGIN ... WITH CHECK_EXPIRATION = ON: ok, no error or warning.
       At once IsExpired 1, DaysUntilExpiration 0, and the password's login
       is refused with 18487 (the password has expired)
  PA4  CHECK_EXPIRATION = OFF again: ok. IsExpired 0, DaysUntilExpiration
       None, and the password logs in once more, with no password change
  PA5  inside the transaction: IsExpired 1, DaysUntilExpiration 0,
       is_expiration_checked 1. After ROLLBACK: IsExpired 0,
       DaysUntilExpiration None, is_expiration_checked 0, and the password
       logs in
  PasswordLastSetTime stays as `--create` set it throughout.

HOW TO RUN, on a Windows host with SQL Server Express and SQL Server
authentication on:

    python -I sql/mssql/20_password_age_probe.py --create
    (a day or more later, as an administrator:)
    net accounts /maxpwage:1
    python -I sql/mssql/20_password_age_probe.py --measure
    (as an administrator, back to what PA0 printed, such as:)
    net accounts /maxpwage:42
    python -I sql/mssql/20_password_age_probe.py --drop

SOPULI_MSSQL_SERVER names the server (default `.\\SQLEXPRESS`).

THROWAWAY LOGIN ONLY. It creates the login acme_probe_age and drops it with
`--drop`. The maximum age applies to every local Windows account whose
password expires, so set it back at once after `--measure`.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

SERVER = os.environ.get("SOPULI_MSSQL_SERVER", r".\SQLEXPRESS")
SA_FILE = Path(os.environ.get("SOPULI_SQLEXPRESS_SA_FILE", "~/.sopuli-sqlexpress-sa")).expanduser()
STATE = Path(os.environ.get("SOPULI_PROBE_STATE", "~/.sopuli-probe-1814.json")).expanduser()
DRIVER = "ODBC Driver 18 for SQL Server"
ACCOUNT = "acme_probe_age"

PROPERTIES = ("PasswordLastSetTime", "DaysUntilExpiration", "IsExpired")
_NUMBER = re.compile(r"\((\d{3,6})\)\s*\(SQL\w+\)")


def _connect(credentials: str) -> object:
    import pyodbc  # type: ignore[import-not-found]

    # A pooled connection keeps its session open after close(), and a login
    # with an open session cannot be dropped, 15434. Each step logs in anew.
    pyodbc.pooling = False
    return pyodbc.connect(
        f"Driver={{{DRIVER}}};Server={SERVER};Database=master;{credentials}Encrypt=no;",
        autocommit=True,
        timeout=30,
    )


def braced(value: str) -> str:
    """An ODBC connection-string value in braces, a closing brace doubled."""
    return "{" + value.replace("}", "}}") + "}"


def number(exc: BaseException) -> str:
    found = _NUMBER.findall(str(exc))
    return found[0] if found else f"none: {str(exc)[:160]}"


def run(user: str, password: str, sql: str) -> list[tuple[object, ...]]:
    conn = _connect(f"Uid={braced(user)};Pwd={braced(password)};")
    try:
        cursor = conn.cursor()  # type: ignore[attr-defined]
        cursor.execute(sql)
        return [tuple(row) for row in cursor.fetchall()] if cursor.description else []
    finally:
        conn.close()  # type: ignore[attr-defined]


def sa(sql: str) -> list[tuple[object, ...]]:
    return run("sa", SA_FILE.read_text(encoding="utf-8").strip(), sql)


def statement(sql: str) -> str:
    """An administrator's statement: `ok`, or `refused, <number>`."""
    try:
        sa(sql)
        return "ok"
    except Exception as exc:  # noqa: BLE001 - the result is the failure
        return f"refused, {number(exc)}"


def login(password: str) -> str:
    """Log in as the account: `logged in`, or the server's number."""
    try:
        run(ACCOUNT, password, "SELECT 1")
        return "logged in"
    except Exception as exc:  # noqa: BLE001 - the result is the failure
        return number(exc)


def _reads_query() -> str:
    # LOGINPROPERTY returns sql_variant, which pyodbc cannot fetch.
    columns = ", ".join(
        f"CONVERT(nvarchar(30), CAST(LOGINPROPERTY(N'{ACCOUNT}', '{name}') AS datetime), 126)"
        if name.endswith("Time")
        else f"CAST(LOGINPROPERTY(N'{ACCOUNT}', '{name}') AS nvarchar(64))"
        for name in PROPERTIES
    )
    return (
        f"SELECT {columns}, is_policy_checked, is_expiration_checked "
        f"FROM sys.sql_logins WHERE name = N'{ACCOUNT}'"
    )


def _shown(rows: list[tuple[object, ...]]) -> str:
    if not rows:
        return "no row"
    names = (*PROPERTIES, "is_policy_checked", "is_expiration_checked")
    return ", ".join(f"{name} {value}" for name, value in zip(names, rows[0], strict=True))


def reads() -> str:
    """The login's LOGINPROPERTY values and flags, as sa reads them."""
    return _shown(sa(_reads_query()))


def trial() -> str:
    """PA5: the flag turned on inside a transaction that is rolled back, as
    `user apply` tries it, and the reads inside the transaction."""
    conn = _connect(f"Uid=sa;Pwd={braced(SA_FILE.read_text(encoding='utf-8').strip())};")
    try:
        cursor = conn.cursor()  # type: ignore[attr-defined]
        cursor.execute("BEGIN TRANSACTION")
        try:
            cursor.execute(f"ALTER LOGIN [{ACCOUNT}] WITH CHECK_EXPIRATION = ON")
            cursor.execute(_reads_query())
            inside = _shown([tuple(row) for row in cursor.fetchall()])
        except Exception as exc:  # noqa: BLE001 - the result is the failure
            inside = f"refused, {number(exc)}"
        finally:
            cursor.execute("IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION")
        return inside
    finally:
        conn.close()  # type: ignore[attr-defined]


def conditions() -> None:
    (row,) = sa(
        "SELECT CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(32)), "
        "CAST(SERVERPROPERTY('Edition') AS nvarchar(64)), host_platform, host_release "
        "FROM sys.dm_os_host_info"
    )
    print(f"PA0  release {row[0]}, {row[1]}, {row[2]} {row[3]}")
    policy = subprocess.run(["net", "accounts"], capture_output=True, text=True, check=False)
    for line in policy.stdout.splitlines():
        if line.startswith("Maximum password age"):
            print(f"     {line.strip()}")
    print(f"     at {datetime.now(UTC).isoformat(timespec='seconds')}")


def create() -> None:
    if STATE.exists():
        sys.exit(f"{STATE} exists: run --measure or --drop first")
    # A test password for a throwaway login, kept for --measure's login.
    password = "Acme-Age-" + secrets.token_urlsafe(12) + "a1!"
    conditions()
    answer = statement(
        f"CREATE LOGIN [{ACCOUNT}] WITH PASSWORD = N'{password}', "
        "CHECK_POLICY = ON, CHECK_EXPIRATION = OFF"
    )
    print(f"PA1  create: {answer}")
    if answer != "ok":
        sys.exit(1)
    STATE.write_text(
        json.dumps({"password": password, "created": datetime.now(UTC).isoformat()}),
        encoding="utf-8",
    )
    if os.name != "nt":
        STATE.chmod(0o600)
    print(f"     {reads()}")
    print(f"     login: {login(password)}")


def measure() -> None:
    state = json.loads(STATE.read_text(encoding="utf-8"))
    password = state["password"]
    conditions()
    print(f"     created by --create at {state['created']}")
    print(f"PA2  {reads()}")
    print(f"     login: {login(password)}")
    print(f"PA5  inside the transaction: {trial()}")
    print(f"     after ROLLBACK: {reads()}")
    print(f"     login: {login(password)}")
    for step, flag in (("PA3", "ON"), ("PA4", "OFF")):
        answer = statement(f"ALTER LOGIN [{ACCOUNT}] WITH CHECK_EXPIRATION = {flag}")
        print(f"{step}  CHECK_EXPIRATION = {flag}: {answer}")
        print(f"     {reads()}")
        print(f"     login: {login(password)}")


def drop() -> None:
    answer = statement(f"IF SUSER_ID(N'{ACCOUNT}') IS NOT NULL DROP LOGIN [{ACCOUNT}]")
    print(f"drop: {answer}")
    STATE.unlink(missing_ok=True)


def main() -> None:
    steps = {"--create": create, "--measure": measure, "--drop": drop}
    if len(sys.argv) != 2 or sys.argv[1] not in steps:
        sys.exit("usage: 20_password_age_probe.py --create | --measure | --drop")
    steps[sys.argv[1]]()


if __name__ == "__main__":
    main()
