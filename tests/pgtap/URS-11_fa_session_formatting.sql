-- URS-11  Scenario (a), reproduced here: a digest over the row's text representation depends on
--         the session (TimeZone, DateStyle, IntervalStyle). Writer in America/Chicago, verifier in
--         UTC (the postgres:16 image default): an untouched record raises an alarm.
--         LAB_IMPL=naive runs the row::text verifier (red); the default runs canon_v1 (green).
\i tests/lib/begin.sql
SELECT plan(4);

SET LOCAL TimeZone = 'America/Chicago';
\o /dev/null
SELECT lab_test.make_lot('T11-LOT');
SELECT scenario.record_naive_digests('T11-LOT');   -- what the row::text writer stores
\o
SELECT audit.manifest() AS m \gset

SELECT is(scenario.verify_session_text(:'impl', 'T11-LOT', :'m'), 'verified',
  'in the writer''s own session (America/Chicago) the untouched record verifies');

SET LOCAL TimeZone = 'UTC';
SELECT is(scenario.verify_session_text(:'impl', 'T11-LOT', :'m'), 'verified',
  'verifier session in UTC: the untouched record verifies');

SET LOCAL TimeZone = 'America/Chicago';
SET LOCAL DateStyle = 'SQL, DMY';
SET LOCAL IntervalStyle = 'iso_8601';
SELECT is(scenario.verify_session_text(:'impl', 'T11-LOT', :'m'), 'verified',
  'writer''s time zone but another DateStyle and IntervalStyle: the untouched record verifies');

-- Back to the writer's own session, where both implementations call the record verified (test 1).
RESET DateStyle; RESET IntervalStyle;
SET LOCAL session_replication_role = replica;
UPDATE batch.entry SET value_num = 4.125 WHERE entry_id = lab_test.entry_of('T11-LOT', 'magnesium glycinate');
SET LOCAL session_replication_role = origin;
SELECT is(scenario.verify_session_text(:'impl', 'T11-LOT', :'m'), 'anomaly_detected',
  'from that verified state, a real alteration is caught');
SELECT * FROM finish();
ROLLBACK;
