-- URS-04  Record and signature times come from the database server clock (clock_timestamp(),
--         stored as timestamptz). No client can supply or backdate them.
\i tests/lib/begin.sql
SELECT plan(6);
\o /dev/null
SELECT lab_test.open_lot('T04-LOT');
\o

SELECT clock_timestamp() AS t0 \gset
SELECT lab_test.rec('T04-LOT', 'op.moreno', 'WEIGH', 'silicon dioxide', NULL, 0.410, 'kg', NULL) AS e \gset
SELECT clock_timestamp() AS t1 \gset
SELECT ok((SELECT performed_at BETWEEN :'t0'::timestamptz AND :'t1'::timestamptz FROM batch.entry WHERE entry_id = :e),
  'performed_at is the server time of the write');

-- A direct INSERT is refused by the guard (URS-22). With the guard disabled (a superuser here),
-- the stamp trigger still replaces the time and the digest the writer supplied.
SAVEPOINT guard_off;
ALTER TABLE batch.entry DISABLE TRIGGER entry_guard;
ALTER TABLE batch.entry DISABLE TRIGGER entry_audit;
INSERT INTO batch.entry (lot_id, step_code, field_name, value_num, unit, performed_by, performed_by_name, performed_at, row_digest, canon_version)
VALUES ('T04-LOT', 'WEIGH', 'backdated attempt', 1, 'kg', 'P-OP1', 'forged name', '2001-01-01T00:00:00Z', 'forged', 'canon_v1');
SELECT (SELECT performed_at >= :'t1'::timestamptz FROM batch.entry WHERE field_name = 'backdated attempt') AS replaced_time,
       (SELECT row_digest = canon.sha256_hex(canon.v1_entry(e)) AND performed_by_name = 'Alex Moreno (synthetic)'
          FROM batch.entry e WHERE field_name = 'backdated attempt') AS replaced_digest \gset
ROLLBACK TO SAVEPOINT guard_off;
SELECT ok(:'replaced_time'::boolean, 'a timestamp supplied by a direct writer is replaced by the server clock');
SELECT ok(:'replaced_digest'::boolean, 'a digest and a printed name supplied by a direct writer are replaced');

SELECT ok(NOT EXISTS (SELECT 1 FROM pg_proc p WHERE p.pronamespace = 'batch'::regnamespace
                        AND ('timestamptz'::regtype = ANY (p.proargtypes) OR 'timestamp'::regtype = ANY (p.proargtypes))),
  'no batch API function takes a timestamp from the client');
SELECT col_type_is('batch', 'entry', 'performed_at', 'timestamp with time zone', 'performed_at is timestamptz');
SELECT col_type_is('batch', 'signature', 'signed_at', 'timestamp with time zone', 'signed_at is timestamptz');
SELECT * FROM finish();
ROLLBACK;
