-- URS-13  Scenario (c), reproduced here: two transactions append to the same chain at once. A
--         writer that reads the head without locking it forks the chain (two events, same seq).
--         Fix: the head row is locked FOR UPDATE and (chain_id, chain_seq) is unique.
--         The two writers are real separate sessions (dblink); their writes are committed.
\i tests/lib/begin.sql
SELECT plan(3);
-- A fresh chain id per run, so the file can be rerun on the same database.
SELECT upper('T13-' || :'impl' || '-' || left(md5(clock_timestamp()::text), 6)) AS chain \gset

\o /dev/null
SELECT dblink_connect('w1', lab_test.self_conn());
SELECT dblink_connect('w2', lab_test.self_conn());
SELECT dblink_exec('w1', 'SET ROLE lab_app');
SELECT dblink_exec('w2', 'SET ROLE lab_app');
SELECT * FROM dblink('w1', format('SELECT scenario.start_chain(%L, %L)', :'impl', :'chain')) AS t (r text);

SELECT dblink_exec('w1', 'BEGIN');
SELECT dblink_exec('w2', 'BEGIN');
SELECT * FROM dblink('w1', format('SELECT scenario.append(%L, %L, %L)', :'impl', :'chain', 'writer 1')) AS t (seq bigint);
SELECT dblink_send_query('w2', format('SELECT scenario.append(%L, %L, %L)', :'impl', :'chain', 'writer 2'));
SELECT pg_sleep(0.3);
SELECT dblink_exec('w1', 'COMMIT');
SELECT * FROM dblink_get_result('w2') AS t (seq bigint);
SELECT * FROM dblink_get_result('w2') AS t (seq bigint);
SELECT dblink_exec('w2', 'COMMIT');
SELECT dblink_disconnect('w1');
SELECT dblink_disconnect('w2');
\o

SELECT is(scenario.verify_chain(:'impl', :'chain'), 'verified',
  'two concurrent writers leave one unbroken chain (untouched)');
SELECT is((SELECT count(*) - count(DISTINCT s) FROM scenario.chain_seqs(:'impl', :'chain') s), 0::bigint,
  'no two events share a sequence number');

SELECT scenario.tamper_drop_first(:'impl', :'chain');
SELECT is(scenario.verify_chain(:'impl', :'chain'), 'anomaly_detected',
  'removing an event is still caught');
SELECT * FROM finish();
ROLLBACK;
