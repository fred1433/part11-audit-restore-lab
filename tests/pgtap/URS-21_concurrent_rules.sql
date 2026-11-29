-- URS-21  Business rules hold when two application sessions act on one lot at the same moment.
--         Every write locks the lot first, then checks its rules (db/migrations/003_api.sql).
--         Each race: session s1 holds an open transaction that has written to the lot; session s2
--         sends a conflicting call; the test waits until s2 is seen waiting for a lock
--         (pg_stat_activity, no fixed delay), commits s1, then reads s2's outcome.
\i tests/lib/begin.sql
SELECT plan(10);
SELECT lab_test.run_id('T21A') AS a, lab_test.run_id('T21B') AS b,
       lab_test.run_id('T21C') AS c, lab_test.run_id('T21D') AS d \gset

\o /dev/null
-- Committed starting points, written as lab_app by a setup session in autocommit.
SELECT dblink_connect('setup', lab_test.self_conn());
SELECT r FROM unnest(ARRAY[:'a', :'b', :'c', :'d']) x,
       LATERAL dblink('setup', format('SELECT lab_test.make_lot(%L)::text', x)) AS t (r text);
SELECT r FROM unnest(ARRAY[:'a', :'b']) x,
       LATERAL dblink('setup', format('SELECT lab_test.sign_lot(%L, ''qa.okafor'', ''reviewed'')::text', x)) AS t (r text);
SELECT * FROM dblink('setup', format('SELECT lab_test.rec(%L, ''op.moreno'', ''WEIGH'', ''silicon dioxide'', NULL, 0.410, ''kg'', NULL)::text', :'d')) AS t (r text);
SELECT dblink_disconnect('setup');
\o
SELECT lab_test.entry_of(:'d', 'silicon dioxide') AS dw \gset

-- The calls, each wrapped in scenario.try so that a refusal comes back as 'error <SQLSTATE>'.
SELECT format('SELECT scenario.try(%L)', format(
         'SELECT batch.record_entry(''op.patel'', ''synthetic-op2'', %L, ''IPC'', ''moisture'', NULL, 3.1, ''pct'', NULL)', x)) AS entry_a
  FROM (VALUES (:'a')) v (x) \gset
SELECT format('SELECT scenario.try(%L)', format(
         'SELECT batch.record_entry(''op.patel'', ''synthetic-op2'', %L, ''IPC'', ''moisture'', NULL, 3.1, ''pct'', NULL)', :'b')) AS entry_b,
       format('SELECT scenario.try(%L)', format(
         'SELECT batch.record_entry(''op.patel'', ''synthetic-op2'', %L, ''IPC'', ''moisture'', NULL, 3.1, ''pct'', NULL)', :'c')) AS entry_c,
       format('SELECT scenario.try(%L)', format(
         'SELECT batch.sign_lot(''qa.okafor'', ''synthetic-qa1'', %L, ''approved for release'', batch.lot_digest(%L))', :'a', :'a')) AS release_a,
       format('SELECT scenario.try(%L)', format(
         'SELECT batch.sign_lot(''qa.okafor'', ''synthetic-qa1'', %L, ''approved for release'', batch.lot_digest(%L))', :'b', :'b')) AS release_b,
       format('SELECT scenario.try(%L)', format(
         'SELECT batch.sign_lot(''qa.okafor'', ''synthetic-qa1'', %L, ''reviewed'', batch.lot_digest(%L))', :'c', :'c')) AS review_c,
       format('SELECT scenario.try(%L)', format(
         'SELECT batch.correct_entry(''op.moreno'', ''synthetic-op1'', %s, NULL, 0.401, ''kg'', NULL, ''Transcription error'')', :dw)) AS correct_d,
       format('SELECT scenario.try(%L)', format(
         'SELECT batch.sign_entry(''op.patel'', ''synthetic-op2'', %s, batch.entry_digest(%s))', :dw, :dw)) AS verify_d \gset

\o /dev/null
SELECT lab_test.app_session('s1') AS p1, lab_test.app_session('s2') AS p2 \gset
-- Race 1: an entry (s1, open) against the release of the reviewed lot (s2).
SELECT dblink_exec('s1', 'BEGIN');
SELECT * FROM dblink('s1', :'entry_a') AS t (r text);
SELECT dblink_send_query('s2', :'release_a');
SELECT lab_test.wait_blocked_or_done('s2', :p2) AS w1 \gset
SELECT dblink_exec('s1', 'COMMIT');
SELECT lab_test.result_of('s2') AS out1 \gset
-- Race 2: the release (s1, open) against a new entry (s2).
SELECT dblink_exec('s1', 'BEGIN');
SELECT * FROM dblink('s1', :'release_b') AS t (r text);
SELECT dblink_send_query('s2', :'entry_b');
SELECT lab_test.wait_blocked_or_done('s2', :p2) AS w2 \gset
SELECT dblink_exec('s1', 'COMMIT');
SELECT lab_test.result_of('s2') AS out2 \gset
-- Race 3: an entry (s1, open) against the quality review (s2).
SELECT dblink_exec('s1', 'BEGIN');
SELECT * FROM dblink('s1', :'entry_c') AS t (r text);
SELECT dblink_send_query('s2', :'review_c');
SELECT lab_test.wait_blocked_or_done('s2', :p2) AS w3 \gset
SELECT dblink_exec('s1', 'COMMIT');
SELECT lab_test.result_of('s2') AS out3 \gset
-- Race 4: a correction of a weighing (s1, open) against the second-person verification of it (s2).
SELECT dblink_exec('s1', 'BEGIN');
SELECT * FROM dblink('s1', :'correct_d') AS t (r text);
SELECT dblink_send_query('s2', :'verify_d');
SELECT lab_test.wait_blocked_or_done('s2', :p2) AS w4 \gset
SELECT dblink_exec('s1', 'COMMIT');
SELECT lab_test.result_of('s2') AS out4 \gset
SELECT dblink_disconnect('s1');
SELECT dblink_disconnect('s2');
\o
SELECT audit.manifest() AS m \gset

SELECT is(:'w1' || :'w2' || :'w3' || :'w4', 'blockedblockedblockedblocked',
  'in each race the second session was seen waiting for the lock held by the first');
SELECT matches(:'out1'::text, '^error LB00[34]$',
  'race 1: a release signed while an entry is being recorded is refused once the entry commits');
SELECT is(batch.lot_status(:'a'), 'review required', 'race 1: that lot is not released; its review no longer covers it');
SELECT matches(:'out2'::text, '^error LB003$',
  'race 2: an entry recorded while the lot is being released is refused once the release commits');
SELECT is((SELECT count(*) FROM audit.event ev WHERE ev.chain_id = :'b'
            AND ev.chain_seq > (SELECT max(chain_seq) FROM audit.event e2 JOIN batch.signature s
                                  ON e2.row_table = 'batch.signature' AND e2.row_key = s.signature_id::text
                                 WHERE s.lot_id = :'b' AND s.meaning = 'approved for release')), 0::bigint,
  'race 2: no event follows the release decision');
SELECT is(batch.lot_status(:'b'), 'released', 'race 2: the lot is released');
SELECT matches(:'out3'::text, '^error LB004$',
  'race 3: a review computed before a concurrent entry is refused: the record it was shown is no longer current');
SELECT matches(:'out4'::text, '^error LB003$',
  'race 4: verifying a weighing while it is being corrected is refused once the correction commits');
SELECT is((SELECT count(*) FROM batch.signature s WHERE s.lot_id = :'d' AND s.target_kind = 'entry'
            AND batch.is_superseded(s.target_entry_id)), 0::bigint,
  'race 4: no verification signature sits on a superseded entry');
SELECT is((SELECT count(*) FROM unnest(ARRAY[:'a', :'b', :'c', :'d']) x WHERE audit.verify_outcome(x, :'m'::jsonb) <> 'verified'),
  0::bigint, 'all four lots verify against a manifest taken after the races (no alarm created by the races)');
SELECT * FROM finish();
ROLLBACK;
