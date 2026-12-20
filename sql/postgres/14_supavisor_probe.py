"""sopuli-dba : a login, and a password change, through Supavisor

#1111. Hosted Supabase puts its pooler, Supavisor, in front of the database.
A client that has no IPv6 reaches the database only through it, as
<role>.<project-ref>. #1045 and #1111 decided that the tool does not support a
pooler, and named the measurements that would reopen that. This takes them,
through the session pooler:

  SV1  a login with a wrong password, for a role the server has: the SQLSTATE
       and the message
  SV2  a login that sends the query budget as the driver does, the startup
       parameter `options=-c statement_timeout=5000`: whether it gets in, and
       what `SHOW statement_timeout` then reads
  SV5  (run after SV2) `SET statement_timeout = 1000` after connecting, in
       autocommit: what `SHOW` reads, whether a `pg_sleep(2)` is cancelled,
       and what a later login of the same role reads
  SV3  a password change, as the tool makes it: `ALTER ROLE ... PASSWORD`
       with a SCRAM-SHA-256 verifier computed on the client. The role has
       logged in with its old password just before. Then one login with the
       OLD password, at once, and a login with the NEW password every
       --interval seconds until one is accepted, or --limit seconds pass. Then
       the OLD password once more. Repeated --trials times, --pause seconds
       apart
  SV4  the same change, and then only the OLD password, every --interval
       seconds until it is refused, or --limit seconds pass: how long a
       password the server no longer has still logs in. Repeated as SV3

Every refused login is a failed login, and Supabase bans an IP address after
repeated failed logins. A run may get the address banned from the project
until the ban is lifted in the dashboard.

It MEASURES and decides nothing. Passwords come from a file and from the
process, never from argv. The probe role, sopuli_probe_win, is created and
dropped; a run stopped before the cleanup leaves it, and the next run drops it.

STATUS: run on 2026-12-20 (#1111) against a hosted Supabase project on 17.6,
through Supavisor's session pooler, port 5432, with sslmode verify-full and
the project's CA, from Windows 11 AMD64 with psycopg 3.3.6 and libpq 18.4. SV1,
SV2 and SV3 ran twice, and SV4 once, each with 5 trials at --interval 10 and
--pause 60. SV5 ran three times. The runs agree, except as SV5 says.

RESULTS

  SV1  refused, with no SQLSTATE and the server's own text: 'FATAL: password
       authentication failed for user "sopuli_probe_win"'. The driver reads
       that text as 28P01 (src/sopuli/driver/postgres/errors.py)
  SV2  accepted, and the budget is dropped without a message: SHOW
       statement_timeout reads 2min, the server's default, not 5s
  SV5  SET after connecting holds: SHOW reads 1s, and pg_sleep(2) is
       cancelled, 57014. A later login of the role reads 2min. In the second
       and third runs, each with the role dropped and created again,
       pg_sleep(2) failed with 42704 'invalid role OID: 51602', the oid of the
       first run's role: Supavisor gave the new login a server connection it
       kept from the dropped role. SET and SHOW, which look up no role, ran.
       09_supabase_roles_probe.sql, which also drops and creates its tool
       account again, had that login refused on its second and third hosted
       runs, the third more than an hour after the first
  SV3  in all 10 trials the OLD password is accepted at once after the change,
       and the NEW one on its first attempt, 0.7 to 2.4 s after the change.
       Once the new one has logged in, the old one is refused
  SV4  the old password, with no login of the new one, logs in at once and
       again 11 s after the change, and is refused at 23 s in 4 trials and at
       13 s in one. So a password the server no longer has still logs in for
       11 to 23 s. About 15 refused logins over 25 minutes caused no
       network ban

HOW TO RUN, from a host that reaches the pooler, in the project's virtual
environment. The CA is the certificate the project's database settings offer
for download; the password file holds the postgres password:

    python sql/postgres/14_supavisor_probe.py --host <pooler host> \\
        --ref <project ref> --password-file <path> --ca <path>
"""

from __future__ import annotations

import argparse
import secrets
import time
from pathlib import Path

import psycopg
from psycopg import sql

ROLE = "sopuli_probe_win"


def first_line(error: Exception) -> str:
    return str(error).strip().splitlines()[0] if str(error).strip() else type(error).__name__


class Pooler:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args

    def connect(self, role: str, password: str, **extra: str) -> psycopg.Connection:
        return psycopg.connect(
            host=self.args.host,
            port=self.args.port,
            dbname="postgres",
            user=f"{role}.{self.args.ref}",
            password=password,
            sslmode="verify-full",
            sslrootcert=str(self.args.ca),
            connect_timeout=10,
            autocommit=True,
            **extra,
        )

    def login(self, role: str, password: str, **extra: str) -> str:
        """`ok`, or the refusal's SQLSTATE and first line."""
        try:
            with self.connect(role, password, **extra):
                return "ok"
        except psycopg.Error as error:
            return f"{error.sqlstate or 'no SQLSTATE'} {first_line(error)}"


def set_password(admin: psycopg.Connection, password: str) -> None:
    verifier = admin.pgconn.encrypt_password(password.encode(), ROLE.encode(), b"scram-sha-256")
    admin.execute(
        sql.SQL("ALTER ROLE {} PASSWORD {}").format(
            sql.Identifier(ROLE), sql.Literal(verifier.decode())
        )
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, default=5432)
    parser.add_argument("--ref", required=True)
    parser.add_argument("--password-file", type=Path, required=True)
    parser.add_argument("--ca", type=Path, required=True)
    parser.add_argument("--trials", type=int, default=5)
    parser.add_argument("--interval", type=float, default=10.0)
    parser.add_argument("--limit", type=float, default=300.0)
    parser.add_argument("--pause", type=float, default=60.0)
    args = parser.parse_args()

    pooler = Pooler(args)
    admin_password = args.password_file.read_text(encoding="utf-8").strip()
    with pooler.connect("postgres", admin_password) as admin:
        print("server_version", admin.execute("SHOW server_version").fetchone()[0])
        admin.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(ROLE)))
        admin.execute(sql.SQL("CREATE ROLE {} LOGIN").format(sql.Identifier(ROLE)))
        try:
            password = secrets.token_urlsafe(24)
            set_password(admin, password)
            # A fresh role, so the pooler has nothing of it cached yet.
            print(f"first login of the new role: {pooler.login(ROLE, password)}")

            print(f"SV1 wrong password: {pooler.login(ROLE, secrets.token_urlsafe(24))}")

            try:
                with pooler.connect(ROLE, password, options="-c statement_timeout=5000") as conn:
                    shown = conn.execute("SHOW statement_timeout").fetchone()[0]
                    print(f"SV2 options=-c statement_timeout=5000: ok, reads {shown}")
            except psycopg.Error as error:
                print(
                    "SV2 options=-c statement_timeout=5000: "
                    f"{error.sqlstate or 'no SQLSTATE'} {first_line(error)}"
                )

            with pooler.connect(ROLE, password) as conn:
                conn.execute("SET statement_timeout = 1000")
                shown = conn.execute("SHOW statement_timeout").fetchone()[0]
                try:
                    conn.execute("SELECT pg_sleep(2)")
                    slept = "completed"
                except psycopg.Error as error:
                    slept = f"{error.sqlstate or 'no SQLSTATE'} {first_line(error)}"
                print(f"SV5 SET statement_timeout = 1000: reads {shown}; pg_sleep(2): {slept}")
            with pooler.connect(ROLE, password) as conn:
                shown = conn.execute("SHOW statement_timeout").fetchone()[0]
                print(f"SV5 a later login of the same role reads {shown}")

            for trial in range(1, args.trials + 1):
                print(f"SV3 trial {trial}: login before the change: {pooler.login(ROLE, password)}")
                old, password = password, secrets.token_urlsafe(24)
                set_password(admin, password)
                changed = time.monotonic()
                print(f"  old password at once: {pooler.login(ROLE, old)}")
                while True:
                    outcome = pooler.login(ROLE, password)
                    elapsed = time.monotonic() - changed
                    print(f"  new password at {elapsed:5.1f} s: {outcome}")
                    if outcome == "ok" or elapsed >= args.limit:
                        break
                    time.sleep(args.interval)
                print(f"  old password after the new one: {pooler.login(ROLE, old)}")
                time.sleep(args.pause)

            for trial in range(1, args.trials + 1):
                print(f"SV4 trial {trial}: login before the change: {pooler.login(ROLE, password)}")
                old, password = password, secrets.token_urlsafe(24)
                set_password(admin, password)
                changed = time.monotonic()
                while True:
                    outcome = pooler.login(ROLE, old)
                    elapsed = time.monotonic() - changed
                    print(f"  old password at {elapsed:5.1f} s: {outcome}")
                    if outcome != "ok" or elapsed >= args.limit:
                        break
                    time.sleep(args.interval)
                if trial < args.trials:
                    time.sleep(args.pause)
        finally:
            admin.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(ROLE)))
            print("probe role dropped")


if __name__ == "__main__":
    main()
