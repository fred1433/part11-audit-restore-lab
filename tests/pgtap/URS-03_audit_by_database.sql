-- URS-03  The audit trail is written by the database (triggers), in the same transaction as
--         the operation, and the application role cannot write to it.
\i tests/lib/begin.sql
SELECT plan(9);
\o /dev/null
SELECT lab_test.make_lot('T03-LOT');
\o

SELECT is((SELECT count(*) FROM audit.event WHERE chain_id = 'T03-LOT'),
          (SELECT 1 + (SELECT count(*) FROM batch.entry WHERE lot_id = 'T03-LOT')
                    + (SELECT count(*) FROM batch.signature WHERE lot_id = 'T03-LOT')),
  'one audit event for every record row, written by triggers');

SELECT lab_test.rec('T03-LOT', 'op.patel', 'IPC', 'moisture', NULL, 3.1, 'pct', NULL) AS e \gset
SELECT is((SELECT xmin::text FROM batch.entry WHERE entry_id = :e),
          (SELECT xmin::text FROM audit.event WHERE row_table = 'batch.entry' AND row_key = :'e'),
  'the entry and its audit event were written by the same transaction');
SELECT is((SELECT db_session FROM audit.event WHERE row_table = 'batch.entry' AND row_key = :'e'), 'lab_app',
  'the audit event records the login role of the session (session_user), here the application login');

SAVEPOINT before_rollback;
SELECT lab_test.rec('T03-LOT', 'op.patel', 'IPC', 'moisture', NULL, 3.2, 'pct', NULL) AS e2 \gset
ROLLBACK TO SAVEPOINT before_rollback;
SELECT ok(NOT EXISTS (SELECT 1 FROM batch.entry WHERE entry_id = :e2)
          AND NOT EXISTS (SELECT 1 FROM audit.event WHERE row_table = 'batch.entry' AND row_key = :'e2'),
  'a rolled-back operation leaves neither a record nor an audit event');

SELECT throws_ok($$SELECT lab_test.app('INSERT INTO audit.event (chain_id, chain_seq, row_table, row_key, row_digest, recorded_at, db_session, event_hash, canon_version) VALUES (''T03-LOT'', 99, ''batch.entry'', ''999'', ''x'', now(), ''x'', ''x'', ''canon_v1'')')$$,
  '42501', NULL, 'lab_app cannot insert into the audit trail');
SELECT throws_ok($$SELECT lab_test.app('SELECT audit.append(''T03-LOT'', ''batch.entry'', ''999'', ''x'')')$$,
  '42501', NULL, 'lab_app cannot call the audit append function');
SELECT throws_ok($$SELECT lab_test.app('UPDATE audit.event SET row_digest = ''x'' WHERE chain_id = ''T03-LOT''')$$,
  '42501', NULL, 'lab_app cannot UPDATE the audit trail');
SELECT throws_ok($$SELECT lab_test.app('DELETE FROM audit.event WHERE chain_id = ''T03-LOT''')$$,
  '42501', NULL, 'lab_app cannot DELETE from the audit trail');
SELECT ok((SELECT bool_and(ev.recorded_at >= e.performed_at)
             FROM batch.entry e JOIN audit.event ev ON ev.row_table = 'batch.entry' AND ev.row_key = e.entry_id::text
            WHERE e.lot_id = 'T03-LOT'),
  'audit timestamps come from the database clock and never precede the record they describe');
SELECT * FROM finish();
ROLLBACK;
