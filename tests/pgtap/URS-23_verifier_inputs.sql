-- URS-23  The verifier says verified only with a valid manifest and only when everything it
--         relies on matches: the chain head row, the row_digest stored in each row, every lot
--         found in the record tables. Internal checks alone have another name and outcome.
\i tests/lib/begin.sql
SELECT plan(13);
\o /dev/null
SELECT lab_test.make_lot('T23-LOT');
\o
SELECT audit.manifest() AS m \gset
SELECT lab_test.entry_of('T23-LOT', 'magnesium glycinate') AS w1 \gset

SELECT is(audit.verify_outcome('T23-LOT', :'m'::jsonb), 'verified', 'untouched lot, valid manifest: verified');
SELECT is(audit.verify_outcome('T23-LOT', NULL), 'could_not_verify', 'no manifest: could_not_verify, never verified');
SELECT is(audit.verify_outcome('T23-LOT', :'m'::jsonb - 'tables'), 'could_not_verify',
  'a manifest without its table counts: could_not_verify');
SELECT is(audit.verify_outcome('ABSENT', '{"chains": {"ABSENT": {"entries": 0, "signatures": 0}}}'::jsonb), 'could_not_verify',
  'an incomplete manifest for a chain that does not exist: could_not_verify');
SELECT is(audit.verify_outcome('ABSENT', :'m'::jsonb), 'could_not_verify', 'a chain found nowhere: could_not_verify');

SAVEPOINT head_moved;
SET LOCAL session_replication_role = replica;
UPDATE audit.chain_head SET head_seq = 1,
       head_hash = (SELECT event_hash FROM audit.event WHERE chain_id = 'T23-LOT' AND chain_seq = 1)
 WHERE chain_id = 'T23-LOT';
SET LOCAL session_replication_role = origin;
SELECT audit.verify_outcome('T23-LOT', :'m'::jsonb) AS o_head \gset
ROLLBACK TO SAVEPOINT head_moved;
SELECT is(:'o_head'::text, 'anomaly_detected', 'a chain head row moved back after the manifest: anomaly_detected');

SAVEPOINT head_gone;
SET LOCAL session_replication_role = replica;
DELETE FROM audit.chain_head WHERE chain_id = 'T23-LOT';
SET LOCAL session_replication_role = origin;
SELECT audit.verify_outcome('T23-LOT', :'m'::jsonb) AS o_gone \gset
ROLLBACK TO SAVEPOINT head_gone;
SELECT is(:'o_gone'::text, 'anomaly_detected', 'a chain head row deleted: anomaly_detected');

SAVEPOINT digest_col;
SET LOCAL session_replication_role = replica;
UPDATE batch.entry SET row_digest = repeat('0', 64) WHERE entry_id = :w1;
SET LOCAL session_replication_role = origin;
SELECT audit.verify_outcome('T23-LOT', :'m'::jsonb) AS o_col \gset
ROLLBACK TO SAVEPOINT digest_col;
SELECT is(:'o_col'::text, 'anomaly_detected', 'only the row_digest column of an entry changed: anomaly_detected');

SAVEPOINT ghost;
SET LOCAL session_replication_role = replica;
INSERT INTO batch.lot (lot_id, product_name, master_record_ref, opened_by, opened_by_name, opened_at, row_digest, canon_version)
VALUES ('T23-GHOST', 'Injected lot (synthetic)', 'MMR-SYN-07 rev 3', 'P-OP1', 'Alex Moreno (synthetic)', now(), repeat('0', 64), 'canon_v1');
SET LOCAL session_replication_role = origin;
SELECT (SELECT outcome FROM audit.verify_all(:'m'::jsonb) WHERE chain_id = 'T23-GHOST') AS o_ghost \gset
ROLLBACK TO SAVEPOINT ghost;
SELECT is(:'o_ghost'::text, 'anomaly_detected', 'a lot with no chain head and no events, found in batch.lot: anomaly_detected');

SELECT is((SELECT outcome FROM audit.verify_all(NULL)), 'could_not_verify', 'verify_all without a manifest: could_not_verify');
SELECT is(audit.internal_outcome('T23-LOT'), 'internally_consistent', 'internal checks alone never say verified');
SELECT ok(batch.export_lot('T23-LOT') LIKE '%Integrity at export: internally_consistent (internal checks only;%',
  'the readable copy says its integrity line comes from internal checks only');
SELECT is((SELECT count(*) FROM pg_proc WHERE pronamespace = 'audit'::regnamespace
            AND proname IN ('verify_chain', 'verify_outcome', 'verify_all') AND pronargdefaults > 0), 0::bigint,
  'the verification functions have no default for the manifest');
SELECT * FROM finish();
ROLLBACK;
