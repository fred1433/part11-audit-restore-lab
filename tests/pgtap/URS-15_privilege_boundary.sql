-- URS-15  Privilege boundary: a NOLOGIN owner, a separate migration role, an application role
--         with no table write privilege, SECURITY DEFINER functions with a pinned search_path.
\i tests/lib/begin.sql
SELECT plan(10);
SELECT ok(NOT (SELECT rolcanlogin FROM pg_roles WHERE rolname = 'lab_owner'), 'the owner role cannot log in');
SELECT ok(NOT EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                       WHERE n.nspname IN ('batch', 'audit', 'canon', 'ops') AND c.relowner <> 'lab_owner'::regrole),
  'every table, index and sequence belongs to lab_owner');
SELECT ok(NOT EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
                       WHERE n.nspname IN ('batch', 'audit', 'canon', 'ops') AND p.proowner <> 'lab_owner'::regrole),
  'every function belongs to lab_owner');
SELECT ok(NOT pg_has_role('lab_app', 'lab_owner', 'MEMBER') AND NOT pg_has_role('lab_app', 'lab_migrator', 'MEMBER'),
  'lab_app is not a member of the owner or the migration role');
SELECT ok((SELECT NOT m.inherit_option AND m.set_option FROM pg_auth_members m
            WHERE m.roleid = 'lab_owner'::regrole AND m.member = 'lab_migrator'::regrole),
  'lab_migrator must SET ROLE lab_owner explicitly (membership without inherited privileges)');
SELECT is((SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname IN ('batch', 'audit', 'ops') AND c.relkind IN ('r', 'p')
              AND (has_table_privilege('lab_app', c.oid, 'INSERT') OR has_table_privilege('lab_app', c.oid, 'UPDATE')
                OR has_table_privilege('lab_app', c.oid, 'DELETE') OR has_table_privilege('lab_app', c.oid, 'TRUNCATE'))),
  0::bigint, 'lab_app holds no INSERT, UPDATE, DELETE or TRUNCATE on any record or audit table');
SELECT throws_ok($$SELECT lab_test.app('INSERT INTO batch.entry (lot_id, step_code, field_name, value_num, performed_by, performed_at, row_digest, canon_version) VALUES (''X'', ''WEIGH'', ''x'', 1, ''P-OP1'', now(), ''x'', ''x'')')$$,
  '42501', NULL, 'lab_app cannot insert an entry directly, around the rules');
SELECT is((SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname IN ('batch', 'audit', 'canon', 'ops') AND p.prosecdef
              AND NOT coalesce(EXISTS (SELECT 1 FROM unnest(p.proconfig) c WHERE c LIKE 'search_path=%'), false)),
  0::bigint, 'every SECURITY DEFINER function pins its search_path');
SELECT is((SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname IN ('batch', 'audit', 'canon', 'ops') AND p.prosecdef
              AND (p.proacl IS NULL OR EXISTS (SELECT 1 FROM aclexplode(p.proacl) a WHERE a.grantee = 0))),
  0::bigint, 'PUBLIC cannot execute any SECURITY DEFINER function');
SELECT ok(NOT pg_has_role('lab_app', 'lab_owner', 'SET') AND NOT pg_has_role('lab_app', 'lab_owner', 'USAGE'),
  'lab_app can neither SET ROLE to the owner nor use its privileges');
SELECT * FROM finish();
ROLLBACK;
