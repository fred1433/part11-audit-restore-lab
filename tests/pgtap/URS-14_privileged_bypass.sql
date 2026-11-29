-- URS-14  A privileged bypass is detected, not prevented: the owner can disable a trigger, a
--         superuser can set session_replication_role = replica, and a superuser can even recompute
--         the whole chain. Against a manifest kept outside the database, all are seen.
--         Superuser steps run on a self-managed PostgreSQL; Cloud SQL does not grant SUPERUSER.
\i tests/lib/begin.sql
SELECT plan(9);
\o /dev/null
SELECT lab_test.make_lot('T14-LOT');
SELECT lab_test.release('T14-LOT');
\o
SELECT lab_test.entry_of('T14-LOT', 'magnesium glycinate') AS e1 \gset
SELECT audit.manifest() AS m \gset

-- Each fault is injected inside a savepoint, its outcome kept in a psql variable, then undone.
SAVEPOINT owner_bypass;
SELECT lab_test.as_owner('ALTER TABLE batch.entry DISABLE TRIGGER entry_append_only');
SELECT lab_test.as_owner(format('UPDATE batch.entry SET value_num = 40.250 WHERE entry_id = %s', :e1));
SELECT (SELECT value_num::text FROM batch.entry WHERE entry_id = :e1) AS v_owner,
       audit.verify_outcome('T14-LOT', :'m'::jsonb) AS o_owner \gset
ROLLBACK TO SAVEPOINT owner_bypass;
SELECT is(:'v_owner'::text, '40.250', 'prevention stops at the owner: with the trigger disabled, its UPDATE goes through');
SELECT is(:'o_owner'::text, 'anomaly_detected', 'the owner''s change is detected');

SAVEPOINT replica_delete;
SET LOCAL session_replication_role = replica;
DELETE FROM batch.signature WHERE lot_id = 'T14-LOT' AND meaning = 'verified' AND target_entry_id = :e1;
SET LOCAL session_replication_role = origin;
SELECT audit.verify_outcome('T14-LOT', :'m'::jsonb) AS o_delete \gset
ROLLBACK TO SAVEPOINT replica_delete;
SELECT is(:'o_delete'::text, 'anomaly_detected', 'a signature deleted with session_replication_role = replica is detected');

SAVEPOINT replica_truncate;
SET LOCAL session_replication_role = replica;
TRUNCATE batch.signature;
SET LOCAL session_replication_role = origin;
SELECT (SELECT count(*) FROM batch.signature) AS n_truncate,
       audit.verify_outcome('T14-LOT', :'m'::jsonb) AS o_truncate \gset
ROLLBACK TO SAVEPOINT replica_truncate;
SELECT is(:n_truncate::bigint, 0::bigint, 'with replica role, even the TRUNCATE trigger is skipped');
SELECT is(:'o_truncate'::text, 'anomaly_detected', 'the truncated signatures are detected');

SAVEPOINT rechain;
SELECT lab_test.rewrite_and_rechain('T14-LOT', :e1, 40.250);
SELECT (SELECT value_num::text FROM batch.entry WHERE entry_id = :e1) AS v_rechain,
       audit.internal_outcome('T14-LOT') AS o_internal,
       audit.verify_outcome('T14-LOT', :'m'::jsonb) AS o_manifest,
       audit.verify_outcome('T14-LOT', audit.manifest()) AS o_late \gset
ROLLBACK TO SAVEPOINT rechain;
SELECT is(:'v_rechain'::text, '40.250', 'the rewrite took effect');
SELECT is(:'o_internal'::text, 'internally_consistent',
  'stated limit: internal checks see a recomputed chain as consistent (and never call that verified)');
SELECT is(:'o_manifest'::text, 'anomaly_detected', 'against the manifest kept outside the database, the recomputed chain is detected');
SELECT is(:'o_late'::text, 'verified',
  'stated limit: a manifest taken after the rewrite describes the rewritten state and cannot see it');
SELECT * FROM finish();
ROLLBACK;
