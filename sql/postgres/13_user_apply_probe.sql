--------------------------------------------------------------------------------
-- sopuli-dba : what user apply's statements leave, and what its run-as role needs
--
-- #1760. UC-4 §7.2 creates a login role with a verifier computed on the
-- client, grants it roles and, under roles_exact, revokes the roles the
-- config does not list. It runs as a role with CREATEROLE that is not a
-- superuser. This measures two things the document marks unverified.
--
-- uc4-pg-create-text: where the text of the create lands.
--
--   CT1  CREATE ROLE ... LOGIN PASSWORD 'SCRAM-SHA-256$...', under
--        log_statement = all, read back from the log and pg_stat_statements
--   CT2  the same create failing, because the role exists, under the default
--        log_statement = none and log_min_error_statement = error
--   CT3  another session sends the create and goes idle. This session reads
--        pg_stat_activity.query
--
-- uc4-pg-run-as-grants: what the run-as role may do. It has CREATEROLE, and
-- ADMIN OPTION on sopuli_probe_app_role only. From 16 that grant is WITH
-- ADMIN OPTION, INHERIT FALSE, SET FALSE, as the tool account's grant is
-- (02-postgres-privileges.md §2.2). Each case runs after SET ROLE to it:
--
--   UA1  CREATE ROLE ... LOGIN PASSWORD with a verifier; then a create whose
--        name another role has (the SQLSTATE the run would see)
--   UA2  GRANT sopuli_probe_app_role to the new role. From 16, WITH INHERIT
--        TRUE. The membership row it leaves: inherit_option where the column
--        exists, and the grantor
--   UA3  GRANT a role it holds no membership in
--   UA4  GRANT a role it holds without ADMIN OPTION
--   UA5  REVOKE the membership of UA2, which it granted itself
--   UA6  REVOKE a membership the bootstrap superuser granted: plain, then
--        GRANTED BY the superuser, then GRANTED BY CURRENT_USER
--   UA7  REVOKE a membership a third role, with CREATEROLE and ADMIN OPTION,
--        granted: plain, then GRANTED BY that role
--   UA8  as UA7, with the run-as role a member of the third role, so that it
--        has that role's privileges: plain, then GRANTED BY that role
--
-- Each UA case prints the membership rows before and after, with their
-- grantor, so a REVOKE that is accepted and removes nothing shows.
--
-- psql runs with VERBOSITY verbose, so each error and warning shows its
-- SQLSTATE.
--
-- This MEASURES and decides nothing.
--
-- STATUS: run on 13.23, 14.25, 15.20, 16.16, 17.12 and 18.7, the postgres:13
-- to postgres:18 images of test/compose.yaml profile postgres-matrix, as
-- pulled on 2026-12-07, as the superuser postgres, on 2026-12-07 (#1760).
-- Twice on each release, exit 0, and the same result every time, apart from
-- the order in which psql interleaves its errors and its results. Run again
-- the same day with UA8 added, twice on each release, with CT1 to UA7 as
-- below.
--
-- RESULTS
--
--   CT1  the log keeps the create with the verifier in full, and so does
--        pg_stat_statements, on all six
--   CT2  42710 "role ... already exists". The log keeps the failed create in
--        a STATEMENT: line, verifier in full, under the default log_statement,
--        on all six
--   CT3  pg_stat_activity shows the idle session's create, verifier in full,
--        and pg_stat_statements keeps it, on all six
--
--   So a create's text is kept where an ALTER ROLE's is (01, PT1 to PT4), and
--   what it holds is the verifier. The password the verifier was computed
--   from is in no row: the server never received it.
--
--   UA1  accepted on all six. The new role has LOGIN and INHERIT, and no
--        other attribute. 13.23 to 15.20 add no membership for the creator.
--        16.16 to 18.7 add one with admin_option true, granted by the
--        bootstrap superuser postgres. A create whose name another role has:
--        42710 on all six
--   UA2  accepted on all six. The row's grantor is the run-as role. 16.16 to
--        18.7: inherit_option true. 13.23 to 15.20 have no inherit_option
--        column. The same grant again: a NOTICE, 00000, and no second row.
--        13.23 to 15.20 say "is already a member of role", 16.16 to 18.7
--        "has already been granted membership in role ... by role ..."
--   UA3  13.23, 14.25, 15.20: accepted, granted by the run-as role.
--        16.16, 17.12, 18.7: refused, 42501 "permission denied to grant role",
--        DETAIL "Only roles with the ADMIN option on role ... may grant this
--        role."
--   UA4  as UA3, on each release
--   UA5  accepted on all six, and the row is gone
--   UA6  13.23, 14.25, 15.20: the plain REVOKE removes the row. GRANTED BY
--        postgres and GRANTED BY CURRENT_USER are accepted afterwards, with
--        WARNING 01000 "is not a member of role".
--        16.16, 17.12, 18.7: the plain REVOKE is accepted, "REVOKE ROLE",
--        with WARNING 01000 "has not been granted membership in role ... by
--        role sopuli_probe_runas", and the row stays. GRANTED BY postgres is
--        refused, 42501 "permission denied to revoke privileges granted by
--        role "postgres"", DETAIL "Only roles with privileges of role
--        "postgres" may revoke privileges granted by this role." GRANTED BY
--        CURRENT_USER is accepted with the same WARNING, and the row stays
--   UA7  13.23, 14.25, 15.20: the plain REVOKE removes the row.
--        16.16, 17.12, 18.7: the plain REVOKE is accepted with WARNING 01000,
--        and the row stays. GRANTED BY the third role is refused, 42501, as
--        in UA6
--   UA8  13.23, 14.25, 15.20: the plain REVOKE removes the row.
--        16.16, 17.12, 18.7: the plain REVOKE is accepted with WARNING 01000,
--        and the row stays. GRANTED BY the third role, of which the run-as
--        role is now a member, is accepted and removes the row
--
--   So from 16 a run-as role with CREATEROLE and ADMIN OPTION can grant only
--   the roles it holds WITH ADMIN OPTION, and can revoke only the memberships
--   it granted itself, or, with GRANTED BY, those a role it has the
--   privileges of granted. A REVOKE of a membership another role granted
--   reports success, and only a WARNING says that nothing was removed. On 13 to 15
--   CREATEROLE grants and revokes any role that is not a superuser, whoever
--   granted it.
--
-- HOW TO RUN, against the matrix (test/README.md):
--
--     docker exec -i sopuli-test-postgres-16-1 psql -U postgres -d sopuli -X \
--         < sql/postgres/13_user_apply_probe.sql
--
-- In a second clone the container name starts with its COMPOSE_PROJECT_NAME.
--
-- It refuses to start on a server with no log file, one that runs without
-- the logging collector.
--
-- THROWAWAY SERVERS ONLY. Creates and drops nine roles. It creates the
-- pg_stat_statements and dblink extensions in the database it runs in, if they
-- are absent, and drops only the ones it created. It resets
-- pg_stat_statements. The verifiers it sends stay in the server log.
--------------------------------------------------------------------------------
\set ON_ERROR_STOP 1
\set VERBOSITY verbose
\pset footer off

SELECT current_setting('server_version') AS server_version,
       current_setting('server_version_num')::int >= 160000 AS pg16 \gset
\echo server_version :server_version
\echo pg16 :pg16
SELECT EXISTS (SELECT 1 FROM pg_attribute
                WHERE attrelid = 'pg_catalog.pg_auth_members'::regclass
                  AND attname = 'inherit_option') AS has_inherit_option \gset
\echo has_inherit_option :has_inherit_option

-- ------------------------------------------------------------------ setup --
DO $$
BEGIN
  IF pg_current_logfile() IS NULL THEN
    RAISE EXCEPTION 'no log file: run this on a postgres-matrix server';
  END IF;
END
$$;

SELECT NOT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_stat_statements') AS create_pgss,
       NOT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'dblink') AS create_dblink \gset
DROP ROLE IF EXISTS sopuli_probe_ct;
DROP ROLE IF EXISTS sopuli_probe_idle;
DROP ROLE IF EXISTS sopuli_probe_new;
DROP ROLE IF EXISTS sopuli_probe_held;
DROP ROLE IF EXISTS sopuli_probe_third;
DROP ROLE IF EXISTS sopuli_probe_runas;
DROP ROLE IF EXISTS sopuli_probe_app_role;
DROP ROLE IF EXISTS sopuli_probe_other_role;
DROP ROLE IF EXISTS sopuli_probe_seed;
CREATE EXTENSION IF NOT EXISTS pg_stat_statements;
CREATE EXTENSION IF NOT EXISTS dblink;

-- The verifier every create sends. The server computes it here, once, from a
-- password that no measured statement carries. log_statement is the default,
-- `none`, so this statement is not logged.
SET password_encryption = 'scram-sha-256';
CREATE ROLE sopuli_probe_seed PASSWORD 'PwSeedMarker7q';
SELECT rolpassword AS verifier FROM pg_authid WHERE rolname = 'sopuli_probe_seed' \gset

CREATE ROLE sopuli_probe_app_role;
CREATE ROLE sopuli_probe_other_role;
CREATE ROLE sopuli_probe_runas CREATEROLE;
CREATE ROLE sopuli_probe_third CREATEROLE;
\if :pg16
GRANT sopuli_probe_app_role TO sopuli_probe_runas WITH ADMIN OPTION, INHERIT FALSE, SET FALSE;
\else
GRANT sopuli_probe_app_role TO sopuli_probe_runas WITH ADMIN OPTION;
\endif
GRANT sopuli_probe_app_role TO sopuli_probe_third WITH ADMIN OPTION;

-- The memberships in the probe's roles, with their grantor and, from 16,
-- their inherit option.
\if :has_inherit_option
CREATE VIEW pg_temp.sopuli_probe_members AS
SELECT m.roleid::regrole AS role, m.member::regrole AS member,
       m.grantor::regrole AS grantor, m.admin_option, m.inherit_option
  FROM pg_auth_members m
 WHERE m.member::regrole::text IN ('sopuli_probe_new', 'sopuli_probe_held')
 ORDER BY 1, 2, 3;
\else
CREATE VIEW pg_temp.sopuli_probe_members AS
SELECT m.roleid::regrole AS role, m.member::regrole AS member,
       m.grantor::regrole AS grantor, m.admin_option, NULL::boolean AS inherit_option
  FROM pg_auth_members m
 WHERE m.member::regrole::text IN ('sopuli_probe_new', 'sopuli_probe_held')
 ORDER BY 1, 2, 3;
\endif

SELECT pg_current_logfile() AS log_file \gset
SELECT size AS log_start FROM pg_stat_file(:'log_file') \gset
SELECT 'done' AS reset FROM (SELECT pg_stat_statements_reset()) AS r;

-- -------------------------------------------------------------------- CT1 --
\echo CT1 CREATE ROLE ... LOGIN PASSWORD with a verifier, under log_statement = all:
SET log_statement = 'all';
SET ROLE sopuli_probe_runas;
CREATE ROLE sopuli_probe_ct LOGIN PASSWORD :'verifier';
RESET ROLE;
RESET log_statement;

-- -------------------------------------------------------------------- CT2 --
\echo CT2 the same create, failing because the role exists, under the default log_statement:
SET ROLE sopuli_probe_runas;
\set ON_ERROR_STOP 0
CREATE ROLE sopuli_probe_ct LOGIN PASSWORD :'verifier';
\set ON_ERROR_STOP 1
RESET ROLE;

-- -------------------------------------------------------------------- CT3 --
-- Another session creates a role and goes idle. The pattern is built with
-- `||`, so this session's own query does not match it.
\echo CT3 pg_stat_activity, another session idle after the create:
ALTER ROLE sopuli_probe_runas LOGIN PASSWORD 'PwRunAsMarker3h';
SELECT dblink_connect('sopuli_probe',
         'dbname=' || current_database() || ' user=sopuli_probe_runas password=PwRunAsMarker3h host=127.0.0.1')
       AS connected;
SELECT dblink_exec('sopuli_probe',
         'CREATE ROLE sopuli_probe_idle LOGIN PASSWORD ' || quote_literal(:'verifier')) AS idle_session;
SELECT state, query
  FROM pg_stat_activity
 WHERE query LIKE '%sopuli_probe_' || 'idle%' AND pid <> pg_backend_pid();
SELECT dblink_disconnect('sopuli_probe') AS disconnected;
ALTER ROLE sopuli_probe_runas NOLOGIN PASSWORD NULL;

-- ----------------------------------------------------------- CT results --
SELECT pg_sleep(2) IS NULL AS waited;
\echo CT1-CT3 server log, lines this run wrote that hold a verifier or a marker:
SELECT line
  FROM regexp_split_to_table(
         pg_read_file(:'log_file', :log_start,
                      (SELECT size FROM pg_stat_file(:'log_file')) - :log_start),
         E'\n') AS line
 WHERE line LIKE '%Marker%' OR line LIKE '%SCRAM-SHA-256$%';

\echo CT1-CT3 pg_stat_statements, CREATE ROLE entries:
SELECT calls, query FROM pg_stat_statements WHERE query ILIKE 'CREATE ROLE%' ORDER BY query;

\echo CT plaintext check: rows anywhere above that hold the seed password must be none.
SELECT count(*) AS seed_in_pgss FROM pg_stat_statements WHERE query LIKE '%PwSeed' || 'Marker%';

-- -------------------------------------------------------------------- UA1 --
\echo UA1 the run-as role creates a login role with a verifier:
SET ROLE sopuli_probe_runas;
CREATE ROLE sopuli_probe_new LOGIN PASSWORD :'verifier';
RESET ROLE;
SELECT rolname, rolcanlogin, rolinherit, rolsuper, rolcreaterole, rolcreatedb,
       rolreplication, rolbypassrls
  FROM pg_roles WHERE rolname = 'sopuli_probe_new';
\echo UA1 the membership of the creator in the new role:
SELECT m.roleid::regrole AS role, m.grantor::regrole AS grantor, m.admin_option
  FROM pg_auth_members m
 WHERE m.roleid = 'sopuli_probe_new'::regrole AND m.member = 'sopuli_probe_runas'::regrole;
\echo UA1 a create whose name another role has:
SET ROLE sopuli_probe_runas;
\set ON_ERROR_STOP 0
CREATE ROLE sopuli_probe_app_role LOGIN PASSWORD :'verifier';
\set ON_ERROR_STOP 1
RESET ROLE;

-- -------------------------------------------------------------------- UA2 --
\echo UA2 GRANT the role it holds WITH ADMIN OPTION, from 16 WITH INHERIT TRUE:
SET ROLE sopuli_probe_runas;
\if :pg16
GRANT sopuli_probe_app_role TO sopuli_probe_new WITH INHERIT TRUE;
\else
GRANT sopuli_probe_app_role TO sopuli_probe_new;
\endif
RESET ROLE;
SELECT * FROM pg_temp.sopuli_probe_members;
\echo UA2 the same grant again:
SET ROLE sopuli_probe_runas;
\set ON_ERROR_STOP 0
\if :pg16
GRANT sopuli_probe_app_role TO sopuli_probe_new WITH INHERIT TRUE;
\else
GRANT sopuli_probe_app_role TO sopuli_probe_new;
\endif
\set ON_ERROR_STOP 1
RESET ROLE;
SELECT * FROM pg_temp.sopuli_probe_members;

-- -------------------------------------------------------------------- UA3 --
\echo UA3 GRANT a role it holds no membership in:
SET ROLE sopuli_probe_runas;
\set ON_ERROR_STOP 0
GRANT sopuli_probe_other_role TO sopuli_probe_new;
\set ON_ERROR_STOP 1
RESET ROLE;
SELECT * FROM pg_temp.sopuli_probe_members;
REVOKE sopuli_probe_other_role FROM sopuli_probe_new;

-- -------------------------------------------------------------------- UA4 --
\echo UA4 GRANT a role it holds without ADMIN OPTION:
GRANT sopuli_probe_other_role TO sopuli_probe_runas;
SET ROLE sopuli_probe_runas;
\set ON_ERROR_STOP 0
GRANT sopuli_probe_other_role TO sopuli_probe_new;
\set ON_ERROR_STOP 1
RESET ROLE;
SELECT * FROM pg_temp.sopuli_probe_members;
REVOKE sopuli_probe_other_role FROM sopuli_probe_new;
REVOKE sopuli_probe_other_role FROM sopuli_probe_runas;

-- -------------------------------------------------------------------- UA5 --
\echo UA5 REVOKE the membership it granted itself:
SET ROLE sopuli_probe_runas;
REVOKE sopuli_probe_app_role FROM sopuli_probe_new;
RESET ROLE;
SELECT * FROM pg_temp.sopuli_probe_members;

-- -------------------------------------------------------------------- UA6 --
\echo UA6 a membership the bootstrap superuser granted:
CREATE ROLE sopuli_probe_held LOGIN;
GRANT sopuli_probe_app_role TO sopuli_probe_held;
SELECT * FROM pg_temp.sopuli_probe_members;
\echo UA6 plain REVOKE:
SET ROLE sopuli_probe_runas;
\set ON_ERROR_STOP 0
REVOKE sopuli_probe_app_role FROM sopuli_probe_held;
\set ON_ERROR_STOP 1
RESET ROLE;
SELECT * FROM pg_temp.sopuli_probe_members;
\echo UA6 REVOKE ... GRANTED BY the superuser:
SET ROLE sopuli_probe_runas;
\set ON_ERROR_STOP 0
REVOKE sopuli_probe_app_role FROM sopuli_probe_held GRANTED BY postgres;
\set ON_ERROR_STOP 1
RESET ROLE;
SELECT * FROM pg_temp.sopuli_probe_members;
\echo UA6 REVOKE ... GRANTED BY CURRENT_USER:
SET ROLE sopuli_probe_runas;
\set ON_ERROR_STOP 0
REVOKE sopuli_probe_app_role FROM sopuli_probe_held GRANTED BY CURRENT_USER;
\set ON_ERROR_STOP 1
RESET ROLE;
SELECT * FROM pg_temp.sopuli_probe_members;
REVOKE sopuli_probe_app_role FROM sopuli_probe_held;

-- -------------------------------------------------------------------- UA7 --
\echo UA7 a membership a third CREATEROLE role with ADMIN OPTION granted:
SET ROLE sopuli_probe_third;
GRANT sopuli_probe_app_role TO sopuli_probe_held;
RESET ROLE;
SELECT * FROM pg_temp.sopuli_probe_members;
\echo UA7 plain REVOKE:
SET ROLE sopuli_probe_runas;
\set ON_ERROR_STOP 0
REVOKE sopuli_probe_app_role FROM sopuli_probe_held;
\set ON_ERROR_STOP 1
RESET ROLE;
SELECT * FROM pg_temp.sopuli_probe_members;
\echo UA7 REVOKE ... GRANTED BY the third role:
SET ROLE sopuli_probe_runas;
\set ON_ERROR_STOP 0
REVOKE sopuli_probe_app_role FROM sopuli_probe_held GRANTED BY sopuli_probe_third;
\set ON_ERROR_STOP 1
RESET ROLE;
SELECT * FROM pg_temp.sopuli_probe_members;

-- -------------------------------------------------------------------- UA8 --
\echo UA8 the run-as role a member of the third role, which granted the membership again:
REVOKE sopuli_probe_app_role FROM sopuli_probe_held;
SET ROLE sopuli_probe_third;
GRANT sopuli_probe_app_role TO sopuli_probe_held;
RESET ROLE;
GRANT sopuli_probe_third TO sopuli_probe_runas;
SELECT * FROM pg_temp.sopuli_probe_members;
\echo UA8 plain REVOKE:
SET ROLE sopuli_probe_runas;
\set ON_ERROR_STOP 0
REVOKE sopuli_probe_app_role FROM sopuli_probe_held;
\set ON_ERROR_STOP 1
RESET ROLE;
SELECT * FROM pg_temp.sopuli_probe_members;
\echo UA8 REVOKE ... GRANTED BY the third role:
SET ROLE sopuli_probe_runas;
\set ON_ERROR_STOP 0
REVOKE sopuli_probe_app_role FROM sopuli_probe_held GRANTED BY sopuli_probe_third;
\set ON_ERROR_STOP 1
RESET ROLE;
SELECT * FROM pg_temp.sopuli_probe_members;

-- ---------------------------------------------------------------- cleanup --
DROP ROLE sopuli_probe_ct;
DROP ROLE sopuli_probe_idle;
DROP ROLE sopuli_probe_new;
DROP ROLE sopuli_probe_held;
DROP ROLE sopuli_probe_third;
DROP ROLE sopuli_probe_runas;
DROP ROLE sopuli_probe_app_role;
DROP ROLE sopuli_probe_other_role;
DROP ROLE sopuli_probe_seed;
\if :create_dblink
DROP EXTENSION dblink;
\endif
\if :create_pgss
DROP EXTENSION pg_stat_statements;
\endif
