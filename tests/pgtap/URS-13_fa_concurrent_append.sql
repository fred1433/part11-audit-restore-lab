-- URS-13  Scenario (c), reproduced here: two transactions append to the same chain at once. A
--         writer that reads the head without locking it forks the chain (two events, same seq):
--         a real chain defect, not a false alarm. Fix: the head row is locked FOR UPDATE and
--         (chain_id, chain_seq) is unique. Writers are separate sessions (dblink) acting as the
--         application login; their writes are committed. No fixed delay: the test waits until
--         the second writer is seen waiting for a lock (fixed) or done (naive).
\i tests/lib/begin.sql
SELECT plan(4);
SELECT lab_test.run_id('T13-' || :'impl') AS chain, lab_test.run_id('T13S-' || :'impl') AS seqchain \gset

\o /dev/null
SELECT lab_test.app_session('w1') AS pid1, lab_test.app_session('w2') AS pid2 \gset
SELECT * FROM dblink('w1', format('SELECT scenario.start_chain(%L, %L)', :'impl', :'chain')) AS t (r text);
SELECT dblink_exec('w1', 'BEGIN');
SELECT * FROM dblink('w1', format('SELECT scenario.append(%L, %L, %L)', :'impl', :'chain', 'writer 1')) AS t (seq bigint);
SELECT dblink_send_query('w2', format('SELECT scenario.append(%L, %L, %L)', :'impl', :'chain', 'writer 2'));
SELECT lab_test.wait_blocked_or_done('w2', :pid2) AS w2_state \gset
SELECT dblink_exec('w1', 'COMMIT');
SELECT * FROM dblink_get_result('w2') AS t (seq bigint);
SELECT * FROM dblink_get_result('w2') AS t (seq bigint);
-- Control chain: the same two appends, one after the other.
SELECT * FROM dblink('w1', format('SELECT scenario.start_chain(%L, %L)', :'impl', :'seqchain')) AS t (r text);
SELECT * FROM dblink('w1', format('SELECT scenario.append(%L, %L, %L)', :'impl', :'seqchain', 'writer 1')) AS t (seq bigint);
SELECT * FROM dblink('w2', format('SELECT scenario.append(%L, %L, %L)', :'impl', :'seqchain', 'writer 2')) AS t (seq bigint);
SELECT dblink_disconnect('w1');
SELECT dblink_disconnect('w2');
\o
SELECT audit.manifest() AS m \gset

SELECT is(scenario.verify_chain(:'impl', :'chain', :'m'), 'verified',
  'two concurrent writers leave one unbroken chain (untouched)');
SELECT is((SELECT count(*) - count(DISTINCT s) FROM scenario.chain_seqs(:'impl', :'chain') s), 0::bigint,
  'no two events share a sequence number');
SELECT is(:'w2_state'::text, CASE WHEN :'impl' = 'naive' THEN 'done' ELSE 'blocked' END,
  'observed: the second writer waits for the lock (fixed), or does not (naive)');

SELECT scenario.verify_chain(:'impl', :'seqchain', :'m') AS before \gset
SELECT scenario.tamper_drop_first(:'impl', :'seqchain');
SELECT is(:'before' || ' then ' || scenario.verify_chain(:'impl', :'seqchain', :'m'), 'verified then anomaly_detected',
  'on a chain written one append at a time, which the implementation under test verifies, a removed event is caught');
SELECT * FROM finish();
ROLLBACK;
