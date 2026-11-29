-- URS-05  Each signature shows the signer's printed name, the date and time of signing and its
--         meaning, in the record and in its human-readable copy.
\i tests/lib/begin.sql
SELECT plan(5);
\o /dev/null
SELECT lab_test.make_lot('T05-LOT');
SELECT lab_test.release('T05-LOT');
\o

SELECT signature_id AS s, canon.v1_ts(signed_at) AS at FROM batch.signature
 WHERE lot_id = 'T05-LOT' AND meaning = 'approved for release' \gset
SELECT is((SELECT printed_name FROM batch.signature WHERE signature_id = :s), 'Robin Okafor (synthetic)',
  'the release signature carries the printed name from the person record');
SELECT ok(position(format('signature #%s | approved for release | lot record | "Robin Okafor (synthetic)" [P-QA1] | %s', :s, :'at')
                   IN batch.export_lot('T05-LOT')) > 0,
  'the human-readable copy shows name, date and time (UTC) and meaning of the release');
SELECT ok((SELECT bool_and(position(format('signature #%s | %s | %s | %s [%s] | %s | bound to sha256 %s',
                    s.signature_id, s.meaning,
                    CASE WHEN s.target_kind = 'entry' THEN 'entry #' || s.target_entry_id ELSE 'lot record' END,
                    batch.q(s.printed_name), s.signer_person_id, canon.v1_ts(s.signed_at), s.signed_digest)
                  IN batch.export_lot('T05-LOT')) > 0)
             FROM batch.signature s WHERE s.lot_id = 'T05-LOT'),
  'every signature of the lot appears in the human-readable copy with name, time and meaning');
SELECT ok(NOT EXISTS (SELECT 1 FROM pg_proc p WHERE p.pronamespace = 'batch'::regnamespace
                        AND p.proargnames && ARRAY['p_printed_name', 'p_signed_at', 'p_name']),
  'the client cannot supply the printed name or the signing time');
SELECT is((SELECT count(*) FROM batch.signature WHERE lot_id = 'T05-LOT'
            AND (printed_name !~ '[[:alnum:]]' OR signed_at IS NULL OR meaning IS NULL)), 0::bigint,
  'no signature lacks a name, a time or a meaning');
SELECT * FROM finish();
ROLLBACK;
