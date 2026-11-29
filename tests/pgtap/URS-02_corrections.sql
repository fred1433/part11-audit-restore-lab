-- URS-02  A correction is a new entry that cites the entry it replaces and gives a reason.
--         The original stays stored and visible. (The reason is a rule chosen for this lab.)
\i tests/lib/begin.sql
SELECT plan(11);
\o /dev/null
SELECT lab_test.make_lot('T02-LOT');
\o
SELECT lab_test.entry_of('T02-LOT', 'microcrystalline cellulose') AS e2 \gset

SELECT throws_ok(format('SELECT lab_test.correct(%s, ''op.moreno'', 8.04, ''kg'', '''')', :e2),
  'LB005', NULL, 'a correction with an empty reason is refused');
SELECT throws_ok(format('SELECT lab_test.correct(%s, ''op.moreno'', 8.04, ''kg'', ''   '')', :e2),
  'LB005', NULL, 'a correction with a blank reason is refused');
SELECT throws_ok(format('SELECT lab_test.correct(%s, ''op.moreno'', 8.04, ''kg'', NULL)', :e2),
  'LB005', NULL, 'a correction without a reason is refused');
SELECT throws_ok(format('SELECT lab_test.correct(%s, ''op.moreno'', 8.04, ''kg'', %L)', :e2, E' '),
  'LB005', NULL, 'a reason made of a no-break space (U+00A0) is refused');
SELECT throws_ok(format('SELECT lab_test.correct(%s, ''op.moreno'', 8.04, ''kg'', %L)', :e2, E' \t\n　'),
  'LB005', NULL, 'a reason made of other spaces (em space, tab, line feed, ideographic space) is refused');

SELECT lab_test.correct(:e2, 'op.moreno', 8.04, 'kg', 'Transcription error: balance printout reads 8.04 kg') AS c1 \gset
SELECT audit.manifest() AS m \gset

SELECT is((SELECT supersedes_entry_id FROM batch.entry WHERE entry_id = :c1), :e2::bigint,
  'the correction cites the entry it replaces');
SELECT is((SELECT value_num::text FROM batch.entry WHERE entry_id = :e2), '8.40',
  'the original value is still stored, unchanged');
SELECT throws_ok(format('SELECT lab_test.correct(%s, ''op.moreno'', 8.05, ''kg'', ''second try'')', :e2),
  'LB005', NULL, 'an entry already corrected cannot be corrected again');
SELECT ok(batch.export_lot('T02-LOT') LIKE format('%%entry #%s |%%| SUPERSEDED by entry #%s%%', :e2, :c1),
  'the human-readable copy still shows the original entry, marked superseded');
SELECT ok(batch.export_lot('T02-LOT') LIKE format('%%    corrects entry #%s, reason: "Transcription error: balance printout reads 8.04 kg"%%', :e2),
  'the human-readable copy shows the correction and its reason, quoted');
SELECT is(audit.verify_outcome('T02-LOT', :'m'::jsonb), 'verified', 'a record with a correction verifies');
SELECT * FROM finish();
ROLLBACK;
