-- URS-06  A signature is bound to the digest of the content signed: it cannot be moved to other
--         content, and a change after signing is reported.
\i tests/lib/begin.sql
SELECT plan(6);
\o /dev/null
SELECT lab_test.make_lot('T06-LOT');
\o
SELECT lab_test.entry_of('T06-LOT', 'magnesium glycinate') AS e1,
       lab_test.entry_of('T06-LOT', 'blend time') AS e3,
       lab_test.entry_of('T06-LOT', 'mean fill weight') AS e4 \gset
SELECT signature_id AS s1 FROM batch.signature WHERE target_entry_id = :e1 \gset

SELECT throws_ok(format('SELECT lab_test.app(%L)',
         format('SELECT batch.sign_entry(''op.moreno'', ''synthetic-op1'', %s, batch.entry_digest(%s))', :e4, :e3)),
  'LB004', NULL, 'a signature presented with the digest of other content is refused');

SELECT batch.lot_digest('T06-LOT') AS stale \gset
SELECT lab_test.rec('T06-LOT', 'op.patel', 'IPC', 'moisture', NULL, 3.0, 'pct', NULL) AS ipc \gset
SELECT throws_ok(format('SELECT lab_test.app(%L)',
         format('SELECT batch.sign_lot(''qa.okafor'', ''synthetic-qa1'', ''T06-LOT'', ''reviewed'', %L)', :'stale')),
  'LB004', NULL, 'a review over a record that changed since it was displayed is refused');

SAVEPOINT modify;
SET LOCAL session_replication_role = replica;
UPDATE batch.entry SET value_num = 4.125 WHERE entry_id = :e1;
SET LOCAL session_replication_role = origin;
SELECT EXISTS (SELECT 1 FROM audit.check_chain_internal('T06-LOT')
                WHERE check_name = 'signature ' || :s1 AND outcome = 'anomaly_detected') AS seen_modified \gset
ROLLBACK TO SAVEPOINT modify;
SELECT ok(:'seen_modified'::boolean,
  'content changed after signing: the signature is reported as no longer matching');

SAVEPOINT copy;
SET LOCAL session_replication_role = replica;
INSERT INTO batch.signature (lot_id, target_kind, target_entry_id, signer_person_id, printed_name, meaning,
                             signed_at, signed_digest, auth_components, auth_user_id, row_digest, canon_version)
SELECT lot_id, target_kind, :e3, signer_person_id, printed_name, meaning, signed_at, signed_digest,
       auth_components, auth_user_id, row_digest, canon_version
  FROM batch.signature WHERE signature_id = :s1
RETURNING signature_id AS copied \gset
SET LOCAL session_replication_role = origin;
SELECT EXISTS (SELECT 1 FROM audit.check_chain_internal('T06-LOT')
                WHERE check_name = 'signature ' || :copied AND outcome = 'anomaly_detected') AS seen_copied \gset
ROLLBACK TO SAVEPOINT copy;
SELECT ok(:'seen_copied'::boolean, 'a signature copied onto another entry is reported');

SELECT lab_test.entry_of('T06-LOT', 'microcrystalline cellulose') AS e2 \gset
\o /dev/null
SELECT lab_test.correct(:e2, 'op.moreno', 8.04, 'kg', 'Transcription error');
\o
SELECT throws_ok(format('SELECT lab_test.verify_entry(%s, ''op.patel'')', :e2),
  'LB003', NULL, 'a corrected (superseded) entry can no longer be signed');
SELECT audit.manifest() AS m \gset
SELECT is(audit.verify_outcome('T06-LOT', :'m'::jsonb), 'verified', 'after the refused attempts the record verifies');
SELECT * FROM finish();
ROLLBACK;
