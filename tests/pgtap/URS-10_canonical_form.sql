-- URS-10  Digests are computed over a specified, versioned canonical form (canon_v1), checked
--         against hand-written byte vectors; verification against a manifest has three outcomes.
\i tests/lib/begin.sql
\set vectors `cat canon/canon_v1_vectors.json`
SELECT jsonb_array_length(:'vectors'::jsonb) * 2 + 4 AS n \gset
SELECT plan(:n);

SELECT is(lab_test.canon_of(v ->> 'table', v -> 'row'), v ->> 'canonical_text',
          format('vector %s (%s): canonical bytes as specified', v ->> 'name', v ->> 'table'))
  FROM jsonb_array_elements(:'vectors'::jsonb) v;
SELECT is(canon.sha256_hex(lab_test.canon_of(v ->> 'table', v -> 'row')), v ->> 'sha256',
          format('vector %s: sha256 as written in the vector file', v ->> 'name'))
  FROM jsonb_array_elements(:'vectors'::jsonb) v;

\o /dev/null
SELECT lab_test.make_lot('T10-LOT');
\o
SELECT audit.manifest() AS m \gset
SELECT is(audit.verify_outcome('T10-LOT', :'m'::jsonb), 'verified', 'untouched record: verified');

SAVEPOINT altered;
SET LOCAL session_replication_role = replica;
UPDATE batch.entry SET value_num = 4.125 WHERE entry_id = lab_test.entry_of('T10-LOT', 'magnesium glycinate');
SET LOCAL session_replication_role = origin;
SELECT audit.verify_outcome('T10-LOT', :'m'::jsonb) AS o_altered \gset
ROLLBACK TO SAVEPOINT altered;
SELECT is(:'o_altered'::text, 'anomaly_detected', 'altered record: anomaly_detected');

SAVEPOINT unknown_form;
SET LOCAL session_replication_role = replica;
UPDATE batch.entry SET canon_version = 'canon_v2' WHERE entry_id = lab_test.entry_of('T10-LOT', 'blend time');
SET LOCAL session_replication_role = origin;
SELECT audit.verify_outcome('T10-LOT', :'m'::jsonb) AS o_unknown \gset
ROLLBACK TO SAVEPOINT unknown_form;
SELECT is(:'o_unknown'::text, 'could_not_verify',
  'a row in a canonical form this verifier does not know: could_not_verify, never verified');

SELECT is(audit.verify_outcome('T10-LOT', jsonb_set(:'m'::jsonb, '{chains}', '{}'::jsonb)), 'could_not_verify',
  'a chain the external manifest does not cover: could_not_verify');
SELECT * FROM finish();
ROLLBACK;
