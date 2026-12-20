--------------------------------------------------------------------------------
-- sopuli-dba : which roles a Supabase database lets the tool change
--
-- #1111. On Supabase, `postgres` is not a superuser, and the supautils library
-- refuses a change to a role in supautils.reserved_roles by anyone but a
-- superuser. Guardrail check 8 reads that setting. This measures, on the
-- database a Supabase project runs:
--
--   SR1  every role with an oid of 16384 or more, every superuser, and their
--        attributes
--   SR2  supautils.reserved_roles and supautils.reserved_memberships, read by
--        a tool account that holds only LOGIN and CREATEROLE
--   SR3  ALTER ROLE ... PASSWORD on each role with an oid of 16384 or more,
--        as postgres
--   SR4  the same, as the tool account, which postgres created, and on a role
--        the tool account created
--   SR5  postgres grants the tool account pg_read_all_data, then the reserved
--        role authenticator
--
-- Each ALTER ROLE runs in a PL/pgSQL block that raises an error of its own
-- after an accepted change, so every change is rolled back, an accepted one
-- included. Each NOTICE names the session's user and the role, then says
-- "accepted", or gives the SQLSTATE, the message and any DETAIL. The tool
-- account's own role is left out: guardrail check 7 refuses it. The password is a
-- marker, sent as plaintext: this is a throwaway server.
--
-- This MEASURES and decides nothing.
--
-- STATUS: run on 17.6, the supabase/postgres:17.6.1.095 image of
-- test/compose.yaml profile supabase, on 2026-10-28 (#1111). Twice, exit 0,
-- and the same result both times.
-- Run on 15.20, the supabase/postgres:15.20.0.010 image on its own, on
-- 2026-12-20 (#1111). Twice, exit 0, and the same result both times.
-- Run on 17.6, a hosted Supabase project (build 17.6.1.063), through
-- Supavisor's session pooler, on 2026-12-20 (#1111). Once, exit 0. Two more
-- runs, minutes and then more than an hour later, the second with the tool
-- account's password as a verifier, stopped when the pooler refused the tool
-- account's login, which had been dropped and created again. The verifier
-- logs in on the stack's image.
--
-- RESULTS
--
--   SR1  14 roles. One superuser, supabase_admin, with an oid below 16384.
--        postgres has LOGIN, CREATEROLE, REPLICATION and BYPASSRLS.
--        dashboard_user, supabase_auth_admin and supabase_storage_admin have
--        CREATEROLE. The image alone has no supabase_functions_admin and no
--        supabase_realtime_admin: the Supabase CLI's full stack has more roles,
--        which its other services' migrations create
--   SR2  the tool account reads both. reserved_roles is
--          supabase_admin, supabase_auth_admin, supabase_storage_admin,
--          supabase_read_only_user, supabase_realtime_admin,
--          supabase_replication_admin, supabase_etl_admin, dashboard_user,
--          pgbouncer, service_role*, authenticator*, authenticated*, anon*
--        and reserved_memberships is
--          pg_read_server_files, pg_write_server_files,
--          pg_execute_server_program, supabase_admin, supabase_auth_admin,
--          supabase_storage_admin, supabase_read_only_user,
--          supabase_realtime_admin, supabase_replication_admin,
--          supabase_etl_admin, dashboard_user, pgbouncer, authenticator
--   SR3  refused, 42501, on every role. On each of the 11 roles in
--        reserved_roles: ""<role>" is a reserved role, only superusers can
--        modify it". On postgres and supabase_privileged_role, which are not
--        in it: "permission denied to alter role", DETAIL "Only superusers can
--        alter privileged roles."
--   SR4  refused, 42501, on every role but one. On the reserved roles, the
--        supautils message of SR3. On postgres and supabase_privileged_role:
--        "permission denied to alter role", DETAIL "To change another role's
--        password, the current user must have the CREATEROLE attribute and
--        the ADMIN option on the role." The role the tool account created:
--        accepted
--   SR5  pg_read_all_data: granted. authenticator: refused, 42501
--        ""authenticator" role memberships are reserved, only superusers can
--        grant them"
--
--   On 15.20, the image as on 17.6, except:
--   SR1  14 roles, among them supabase_privileged_role, and no
--        supabase_functions_admin or supabase_realtime_admin. One superuser,
--        supabase_admin
--   SR2  reserved_roles adds supabase_privileged_role and multigres_probe, and
--        reserved_memberships adds pg_write_all_data
--   SR3  supabase_privileged_role is now refused as a reserved role
--   SR4  postgres is refused with "must be superuser to alter replication
--        roles or change replication attribute". Run by hand on the same
--        image: the tool account's ALTER ROLE ... PASSWORD on a role that
--        postgres created is accepted. 15 has no ADMIN option rule, so a
--        CREATEROLE account may change any role that is not a superuser, a
--        replication role or reserved
--
--   On the hosted project, as on 15.20's image, except:
--   SR1  16 roles: supabase_realtime_admin, and cli_login_postgres, a login
--        role Supabase's CLI uses, which is not reserved. No
--        supabase_functions_admin
--   SR2  both lists also add supabase_monitor_admin
--   SR3  postgres changes cli_login_postgres: accepted
--   SR4  the tool account's change to cli_login_postgres and to postgres:
--        refused, 42501, the ADMIN option DETAIL of 17.6's image
--
-- HOW TO RUN, against the stack (test/README.md), from test/:
--
--     docker compose exec -T -e PGPASSWORD=sopuli-test supabase \
--         psql -h localhost -U postgres -d postgres -X \
--         < ../sql/postgres/09_supabase_roles_probe.sql
--
-- Against a hosted project, through its session pooler, run a file that sets
-- the logins and a fresh tool account password, then includes this one:
--
--     \set tool_login sopuli_probe_tool.<project ref>
--     \set admin_login postgres.<project ref>
--     \set tool_password '<a SCRAM-SHA-256 verifier of a new password>'
--     \i 09_supabase_roles_probe.sql
--
-- with the postgres password and the tool account's new password in a
-- .pgpass file, and sslmode=verify-full with the CA the project's database
-- settings offer. The verifier is computed on the client, so the project's
-- statement history keeps no password of the tool account. A run against a
-- project where this probe ran before can stop at the tool account's login:
-- the pooler refused the dropped and created again sopuli_probe_tool for
-- more than an hour (14_supavisor_probe.py SV5).
--
-- THROWAWAY SERVERS ONLY. Creates and drops two roles, and grants one of them
-- pg_read_all_data. The tool account's password is the stack's, so that
-- \connect finds it in PGPASSWORD. A run stopped before the cleanup leaves the
-- two roles, and the next run drops them.
--------------------------------------------------------------------------------
\set ON_ERROR_STOP 1
\set VERBOSITY verbose
\pset footer off

SELECT current_setting('server_version') AS server_version \gset
\echo server_version :server_version

-- The logins the probe moves between, and the tool account's password. The
-- defaults suit the stack. Through Supavisor, a login name carries the project
-- ref, as sopuli_probe_tool.<ref>, so a hosted run sets all three with \set in
-- a file that \i's this one, and gives the passwords in a .pgpass file.
\if :{?tool_login}
\else
\set tool_login sopuli_probe_tool
\endif
\if :{?admin_login}
\else
\set admin_login postgres
\endif
\if :{?tool_password}
\else
\set tool_password sopuli-test
\endif

-- ------------------------------------------------------------------ setup --
DROP ROLE IF EXISTS sopuli_probe_own;
DROP ROLE IF EXISTS sopuli_probe_tool;
CREATE ROLE sopuli_probe_tool LOGIN CREATEROLE PASSWORD :'tool_password';

-- ---------------------------------------------------------------- SR1 --
\echo SR1 every role with an oid of 16384 or more, and every superuser:
SELECT rolname, oid >= 16384 AS from_16384, rolsuper, rolcreaterole, rolcanlogin,
       rolreplication, rolbypassrls
  FROM pg_roles
 WHERE (oid >= 16384 OR rolsuper) AND rolname NOT LIKE 'sopuli_probe_%'
 ORDER BY rolname;

-- The block SR3 and SR4 run, as whoever the session is.
\set probe 'DO $probe$ DECLARE r text; outcome text; detail text; BEGIN FOR r IN SELECT rolname FROM pg_roles WHERE oid >= 16384 AND rolname <> \'sopuli_probe_tool\' ORDER BY rolname LOOP BEGIN EXECUTE format(\'ALTER ROLE %I PASSWORD %L\', r, \'PwProbeMarker7q\'); RAISE EXCEPTION USING ERRCODE = \'P0001\', MESSAGE = \'sopuli_probe_accepted\'; EXCEPTION WHEN OTHERS THEN GET STACKED DIAGNOSTICS detail = PG_EXCEPTION_DETAIL; outcome := CASE WHEN SQLERRM = \'sopuli_probe_accepted\' THEN \'accepted\' ELSE SQLSTATE || \' \' || SQLERRM || CASE WHEN detail <> \'\' THEN \' DETAIL \' || detail ELSE \'\' END END; END; RAISE NOTICE \'% %: %\', current_user, r, outcome; END LOOP; END $probe$;'

-- ---------------------------------------------------------------- SR3 --
\echo SR3 ALTER ROLE ... PASSWORD on each role, as postgres:
:probe

-- --------------------------------------------------------- SR2 and SR4 --
\connect - :tool_login
\echo SR2 the two settings, read by the tool account:
\x on
SELECT current_user,
       current_setting('supautils.reserved_roles', true) AS reserved_roles,
       current_setting('supautils.reserved_memberships', true) AS reserved_memberships;
\x off

\echo SR4 the same, as the tool account, with a role it created:
CREATE ROLE sopuli_probe_own LOGIN;
:probe
DROP ROLE sopuli_probe_own;

-- ---------------------------------------------------------------- SR5 --
\connect - :admin_login
\echo SR5 postgres grants the tool account pg_read_all_data, then authenticator:
GRANT pg_read_all_data TO sopuli_probe_tool;
\set ON_ERROR_STOP 0
GRANT authenticator TO sopuli_probe_tool;
\set ON_ERROR_STOP 1

-- ---------------------------------------------------------------- cleanup --
DROP ROLE sopuli_probe_tool;
