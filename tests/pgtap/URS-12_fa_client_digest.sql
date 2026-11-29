-- URS-12  Scenario (b), reproduced here: a digest computed client side (Node) through a
--         JavaScript Date keeps milliseconds only; the database verifies at microseconds.
--         Fix: the digest is computed by the database alone; the API accepts none from the client.
\i tests/lib/begin.sql
SELECT plan(4);
\set vectors `cat canon/canon_v1_vectors.json`

SELECT lab_test.open_lot('T12-LOT');
SELECT lab_test.rec('T12-LOT', 'op.moreno', 'WEIGH', 'magnesium glycinate', NULL, 41.250, 'kg', NULL);
SELECT lab_test.rec('T12-LOT', 'op.moreno', 'WEIGH', 'microcrystalline cellulose', NULL, 8.40, 'kg', NULL);
SELECT lab_test.rec('T12-LOT', 'op.patel', 'ENCAP', 'mean fill weight', NULL, 0.502, 'g', NULL);

-- Rows as the application receives them: timestamptz as ISO 8601 text, numeric as text.
SELECT json_agg(json_build_object(
         'entry_id', e.entry_id, 'lot_id', e.lot_id, 'step_code', e.step_code, 'field_name', e.field_name,
         'value_text', e.value_text, 'value_num', e.value_num::text, 'unit', e.unit, 'duration', NULL,
         'performed_by', e.performed_by, 'performed_at', canon.v1_ts(e.performed_at),
         'supersedes_entry_id', e.supersedes_entry_id, 'correction_reason', e.correction_reason)
       ORDER BY e.entry_id) AS rows
  FROM batch.entry e WHERE e.lot_id = 'T12-LOT' \gset
\set client_digests `node tests/scenarios/node_client_digest.mjs :'rows'`
INSERT INTO scenario.client_digest
SELECT (x ->> 'entry_id')::bigint, x ->> 'digest' FROM jsonb_array_elements(:'client_digests'::jsonb) x;

\set node_vector `node tests/scenarios/node_client_digest.mjs --vector canon/canon_v1_vectors.json zero-microseconds`
SELECT is(:'node_vector'::text, (SELECT v ->> 'sha256' FROM jsonb_array_elements(:'vectors'::jsonb) v
                            WHERE v ->> 'name' = 'zero-microseconds'),
  'control: the client code matches canon_v1 when a timestamp has no sub-millisecond digits');
SELECT ok(NOT EXISTS (SELECT 1 FROM pg_proc p WHERE p.pronamespace = 'batch'::regnamespace
                        AND p.proargnames && ARRAY['p_digest', 'p_row_digest']),
  'no API function accepts a record digest from the client');
SELECT is(scenario.verify_client_digest(:'impl', 'T12-LOT'), 'verified',
  'untouched record verifies (digests compared at microsecond precision)');

SET LOCAL session_replication_role = replica;
UPDATE batch.entry SET value_num = 8.04 WHERE entry_id = lab_test.entry_of('T12-LOT', 'microcrystalline cellulose');
SET LOCAL session_replication_role = origin;
SELECT is(scenario.verify_client_digest(:'impl', 'T12-LOT'), 'anomaly_detected',
  'a real alteration is still caught');
SELECT * FROM finish();
ROLLBACK;
