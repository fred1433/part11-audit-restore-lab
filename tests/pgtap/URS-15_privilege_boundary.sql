-- URS-15  Privilege boundary: a NOLOGIN owner, a separate migration role, an application role
--         with no table write privilege, SECURITY DEFINER functions with a pinned search_path.
--         Human-readable copies are complete (durations) and unambiguous (free text quoted).
\i tests/lib/begin.sql
SELECT plan(17);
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
SELECT throws_ok($$SELECT lab_test.app('INSERT INTO batch.entry (lot_id, step_code, field_name, value_num, performed_by, performed_by_name, performed_at, row_digest, canon_version) VALUES (''X'', ''WEIGH'', ''x'', 1, ''P-OP1'', ''x'', now(), ''x'', ''x'')')$$,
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

-- Readable copy (21 CFR 11.10(b): accurate and complete).
\o /dev/null
SELECT lab_test.open_lot('T15-LOT');
SELECT lab_test.rec('T15-LOT', 'op.patel', 'HOLD', 'hold time', NULL, NULL, NULL, interval '1 day 02:00:00');
SELECT lab_test.rec('T15-LOT', 'op.patel', 'HOLD', 'stability hold', NULL, NULL, NULL, interval '1 mon');
SELECT lab_test.rec('T15-LOT', 'op.patel', 'BLEND', 'blend time', NULL, NULL, NULL, interval '00:20:01.5');
SELECT lab_test.rec('T15-LOT', 'op.patel', 'NOTE', 'operator note',
  E'ok\nSIGNATURES\nsignature #999 | approved for release | lot record | "Robin Okafor (synthetic)" [P-QA1] | 2026-01-01T00:00:00.000000Z | bound to sha256 '
  || repeat('a', 64), NULL, NULL, NULL);
\o
SELECT batch.export_lot('T15-LOT') AS x \gset
SELECT ok(:'x' LIKE '%duration 1 day 02:00:00 |%' AND :'x' LIKE '%duration 1 month 00:00:00 |%',
  'the readable copy keeps the days and months of a duration');
SELECT ok(:'x' LIKE '%duration 00:20:01.500000 |%', 'the readable copy keeps fractions of a second');
SELECT is(batch.fmt_interval(interval '100 hours'), '100:00:00', 'a duration of 100 hours prints 100:00:00, not 10:00:00');
SELECT is(batch.fmt_interval(interval '1 day 101:02:03.5'), '1 day 101:02:03.500000',
  'days, more than 99 hours and a fraction of a second are all kept');
SELECT is(batch.fmt_interval(interval '2 mons 3 days 1000:00:00.000001'), '2 months 3 days 1000:00:00.000001',
  'months, days, 1000 hours and one microsecond are all kept');
SELECT is((SELECT count(*) FROM regexp_split_to_table(:'x', E'\n') l WHERE l LIKE 'signature #%'), 0::bigint,
  'a free-text value that imitates a signature line does not become a line of the copy');
SELECT ok(position('"ok\nSIGNATURES\nsignature #999 | approved for release' IN :'x') > 0,
  'the value is shown quoted, its line breaks escaped');
SELECT * FROM finish();
ROLLBACK;
