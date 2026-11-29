-- URS-16  Run by scripts/restore_drill.sh on the RESTORED database, after the plain verification
--         and before anything else is written to it. LAB_MANIFEST points to the manifest taken on
--         the source before the dump and kept outside both databases.
\i tests/lib/begin.sql
\getenv manifest_file LAB_MANIFEST
\set m `cat :'manifest_file'`
SELECT plan(8);
-- pgTAP had to be installed to run this file, so the catalog no longer equals the manifest's:
-- the catalog line was checked before, by D-05 (external verifier) and D-06 (in-database).
SELECT is((SELECT count(*) FROM audit.verify_all(:'m'::jsonb) WHERE outcome <> 'verified' AND chain_id <> '(catalog)'), 0::bigint,
  'every restored chain, table count and reference set verifies against the manifest taken before the dump');
SELECT is(audit.manifest() -> 'tables', :'m'::jsonb -> 'tables', 'row counts per table equal the manifest');
SELECT is((SELECT count(*) FROM jsonb_object_keys(audit.manifest() -> 'chains')),
          (SELECT count(*) FROM jsonb_object_keys(:'m'::jsonb -> 'chains')), 'same number of chains as the manifest');
SELECT is(audit.manifest_problem(:'m'::jsonb), NULL, 'the manifest kept outside the databases is complete and well formed');
SELECT is(batch.lot_status('SYN-LOT-0001'), 'released', 'the released lot is still released');
SELECT ok(batch.export_lot('SYN-LOT-0001') LIKE '%corrects entry #%, reason: "Transcription error%'
          AND batch.export_lot('SYN-LOT-0001') LIKE '%| approved for release | lot record | "Robin Okafor (synthetic)" [P-QA1] |%',
  'the restored lot exports with its correction and its signatures');
SELECT ok(NOT (SELECT rolcanlogin FROM pg_roles WHERE rolname = 'lab_app'),
  'on the restored copy the application role cannot log in, so no worker can act on it');
SELECT is(current_setting('server_version_num')::int / 10000, 16, 'restored on PostgreSQL 16');
SELECT * FROM finish();
ROLLBACK;
