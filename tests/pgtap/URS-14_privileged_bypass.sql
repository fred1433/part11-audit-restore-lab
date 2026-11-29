-- URS-14  A privileged bypass is detected, not prevented: the owner can disable a trigger, a
--         superuser can set session_replication_role = replica, and a superuser can even recompute
--         the whole chain. Against a manifest of chain heads kept outside the database, all are seen.
--         Superuser steps run on a local PostgreSQL; Cloud SQL does not grant SUPERUSER.
\i tests/lib/begin.sql
SELECT plan(8);
SELECT lab_test.make_lot('T14-LOT');
SELECT lab_test.release('T14-LOT');
SELECT lab_test.entry_of('T14-LOT', 'magnesium glycinate') AS e1 \gset
SELECT audit.manifest() AS m \gset

SAVEPOINT owner_bypass;
SELECT lab_test.as_owner('ALTER TABLE batch.entry DISABLE TRIGGER entry_append_only');
SELECT lives_ok(format('SELECT lab_test.as_owner(%L)', format('UPDATE batch.entry SET value_num = 40.250 WHERE entry_id = %s', :e1)),
  'prevention stops at the owner: with the trigger disabled, its UPDATE goes through');
SELECT is(audit.verify_outcome('T14-LOT', :'m'::jsonb), 'anomaly_detected', 'the owner''s change is detected');
ROLLBACK TO SAVEPOINT owner_bypass;

SAVEPOINT replica_delete;
SET LOCAL session_replication_role = replica;
DELETE FROM batch.signature WHERE lot_id = 'T14-LOT' AND meaning = 'verified' AND target_entry_id = :e1;
SET LOCAL session_replication_role = origin;
SELECT is(audit.verify_outcome('T14-LOT', :'m'::jsonb), 'anomaly_detected',
  'a signature deleted with session_replication_role = replica is detected');
ROLLBACK TO SAVEPOINT replica_delete;

SAVEPOINT replica_truncate;
SET LOCAL session_replication_role = replica;
SELECT lives_ok('TRUNCATE batch.signature', 'with replica role, even the TRUNCATE trigger is skipped');
SET LOCAL session_replication_role = origin;
SELECT is(audit.verify_outcome('T14-LOT', :'m'::jsonb), 'anomaly_detected', 'the truncated signatures are detected');
ROLLBACK TO SAVEPOINT replica_truncate;

SAVEPOINT rechain;
SELECT lab_test.rewrite_and_rechain('T14-LOT', :e1, 40.250);
SELECT is((SELECT value_num::text FROM batch.entry WHERE entry_id = :e1), '40.250', 'the rewrite took effect');
SELECT is(audit.verify_outcome('T14-LOT'), 'verified',
  'stated limit: without an external anchor, a recomputed chain agrees with itself');
SELECT is(audit.verify_outcome('T14-LOT', :'m'::jsonb), 'anomaly_detected',
  'against the manifest kept outside the database, the recomputed chain is detected');
ROLLBACK TO SAVEPOINT rechain;
SELECT * FROM finish();
ROLLBACK;
