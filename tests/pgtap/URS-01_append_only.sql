-- URS-01  Batch record rows are append-only: the application role cannot change or remove them,
--         and the trigger refuses the owner too (defence in depth).
\i tests/lib/begin.sql
SELECT plan(9);
\o /dev/null
SELECT lab_test.make_lot('T01-LOT');
\o
SELECT audit.manifest() AS m \gset

SELECT throws_ok($$SELECT lab_test.app('UPDATE batch.entry SET value_num = 1 WHERE lot_id = ''T01-LOT''')$$,
  '42501', NULL, 'lab_app cannot UPDATE a batch record entry');
SELECT throws_ok($$SELECT lab_test.app('DELETE FROM batch.entry WHERE lot_id = ''T01-LOT''')$$,
  '42501', NULL, 'lab_app cannot DELETE a batch record entry');
SELECT throws_ok($$SELECT lab_test.app('TRUNCATE batch.signature')$$,
  '42501', NULL, 'lab_app cannot TRUNCATE signatures');
SELECT throws_ok($$SELECT lab_test.app('UPDATE batch.signature SET meaning = ''reviewed'' WHERE lot_id = ''T01-LOT''')$$,
  '42501', NULL, 'lab_app cannot UPDATE a signature');

SELECT throws_ok($$SELECT lab_test.as_owner('UPDATE batch.entry SET value_num = 1 WHERE lot_id = ''T01-LOT''')$$,
  'LB001', NULL, 'the table owner''s UPDATE is refused by the append-only trigger');
SELECT throws_ok($$SELECT lab_test.as_owner('DELETE FROM batch.signature WHERE lot_id = ''T01-LOT''')$$,
  'LB001', NULL, 'the table owner''s DELETE is refused by the append-only trigger');
SELECT throws_ok($$SELECT lab_test.as_owner('TRUNCATE batch.signature')$$,
  'LB001', NULL, 'the table owner''s TRUNCATE is refused by the statement trigger');
SELECT throws_ok($$SELECT lab_test.as_owner('UPDATE audit.event SET row_digest = ''x'' WHERE chain_id = ''T01-LOT''')$$,
  'LB001', NULL, 'the audit trail refuses UPDATE from its owner');

SELECT is(audit.verify_outcome('T01-LOT', :'m'::jsonb), 'verified',
  'the record still verifies against the manifest taken before the refused attempts');
SELECT * FROM finish();
ROLLBACK;
