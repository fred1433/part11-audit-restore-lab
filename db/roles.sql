-- Cluster roles. Run as an administrator on every new instance.
-- pg_dump does not carry roles, so a restore starts by replaying this file.
--
--   lab_owner     NOLOGIN. Owns every schema, table and function. Nobody connects as it.
--   lab_migrator  LOGIN. Runs migrations; must SET ROLE lab_owner explicitly (no inheritance).
--   lab_app       The application role. EXECUTE on the API functions and SELECT on records.
--                 No INSERT, UPDATE, DELETE or TRUNCATE on any table.
--
-- psql variables:
--   app_login  LOGIN (default) or NOLOGIN. The restore drill passes NOLOGIN so that no
--              application process or worker can connect to the restored copy.
-- environment:
--   LAB_MIGRATOR_PASSWORD  password for lab_migrator (required).
--   LAB_APP_PASSWORD       password for lab_app (optional; the drill seed logs in with it).

\set ON_ERROR_STOP 1
\getenv migrator_password LAB_MIGRATOR_PASSWORD
\if :{?migrator_password}
\else
  \echo 'LAB_MIGRATOR_PASSWORD is not set'
  \quit 3
\endif
\getenv app_password LAB_APP_PASSWORD
\if :{?app_login}
\else
  \set app_login LOGIN
\endif

SELECT 'CREATE ROLE lab_owner NOLOGIN'
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'lab_owner') \gexec
SELECT 'CREATE ROLE lab_migrator NOLOGIN'
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'lab_migrator') \gexec
SELECT 'CREATE ROLE lab_app NOLOGIN'
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'lab_app') \gexec

ALTER ROLE lab_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
ALTER ROLE lab_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD :'migrator_password';
ALTER ROLE lab_app :app_login NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
\if :{?app_password}
ALTER ROLE lab_app PASSWORD :'app_password';
\endif

-- PostgreSQL 16 syntax: membership without inherited privileges, SET ROLE allowed.
GRANT lab_owner TO lab_migrator WITH INHERIT FALSE, SET TRUE;
