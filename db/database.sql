-- Database-level privileges. Run as an administrator, connected to the lab database.
-- pg_dump without --create does not carry these either, so the drill replays this file too.
\set ON_ERROR_STOP 1
SELECT format('ALTER DATABASE %I OWNER TO lab_owner', current_database()) \gexec
SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database()) \gexec
SELECT format('GRANT CONNECT, TEMPORARY ON DATABASE %I TO lab_app, lab_migrator', current_database()) \gexec
REVOKE ALL ON SCHEMA public FROM PUBLIC;
