-- URS-24  What a record says about who did what does not change after the fact: printed names
--         are copied into the record when written; the people, user IDs and migration ledger
--         are anchored in the manifest, so a privileged rename, password reset or deletion is
--         detected against it.
\i tests/lib/begin.sql
SELECT plan(8);
\o /dev/null
SELECT lab_test.make_lot('T24-LOT');
\o
SELECT audit.manifest() AS m \gset

SAVEPOINT renamed;
SELECT lab_test.as_owner('ALTER TABLE batch.person DISABLE TRIGGER person_append_only');
SELECT lab_test.as_owner($$UPDATE batch.person SET printed_name = 'Dana Whitfield (synthetic)' WHERE person_id = 'P-OP1'$$);
SELECT batch.export_lot('T24-LOT') AS x_renamed,
       (SELECT outcome FROM audit.verify_all(:'m'::jsonb) WHERE chain_id = '(reference batch.person)') AS o_renamed \gset
ROLLBACK TO SAVEPOINT renamed;
SELECT ok(position('performed by "Alex Moreno (synthetic)" [P-OP1]' IN :'x_renamed') > 0
          AND position('Dana Whitfield (synthetic)" [P-OP1]' IN :'x_renamed') = 0,
  'after a privileged rename, the readable copy still shows the name recorded at the time');
SELECT is(:'o_renamed'::text, 'anomaly_detected', 'the rename is detected: the people reference set differs from the manifest');

SAVEPOINT reset;
SELECT lab_test.as_owner($$UPDATE batch.credential SET secret_hash = ext.crypt('reset-by-owner', ext.gen_salt('bf', 8)) WHERE user_id = 'qa.whitfield'$$);
SELECT (SELECT outcome FROM audit.verify_all(:'m'::jsonb) WHERE chain_id = '(reference batch.credential)') AS o_reset \gset
ROLLBACK TO SAVEPOINT reset;
SELECT is(:'o_reset'::text, 'anomaly_detected', 'a password reset by the owner is detected against the manifest');

SAVEPOINT no_credentials;
SET LOCAL session_replication_role = replica;
DELETE FROM batch.credential;
SET LOCAL session_replication_role = origin;
SELECT (SELECT string_agg(chain_id, ', ' ORDER BY chain_id) FROM audit.verify_all(:'m'::jsonb) WHERE outcome = 'anomaly_detected') AS o_cred \gset
ROLLBACK TO SAVEPOINT no_credentials;
SELECT is(:'o_cred'::text, '(reference batch.credential), (table batch.credential)',
  'user IDs removed with triggers off: detected by count and by content');

SAVEPOINT ledger;
SET LOCAL session_replication_role = replica;
DELETE FROM ops.schema_migration WHERE version = '004_verify';
SET LOCAL session_replication_role = origin;
SELECT (SELECT string_agg(chain_id, ', ' ORDER BY chain_id) FROM audit.verify_all(:'m'::jsonb) WHERE outcome = 'anomaly_detected') AS o_ledger \gset
ROLLBACK TO SAVEPOINT ledger;
SELECT is(:'o_ledger'::text, '(reference ops.schema_migration), (table ops.schema_migration)', 'a migration removed from the ledger: detected');

SELECT is((SELECT performed_by_name FROM batch.entry WHERE entry_id = lab_test.entry_of('T24-LOT', 'magnesium glycinate')),
  'Alex Moreno (synthetic)', 'an entry keeps the printed name of its performer as written');
SELECT is((SELECT opened_by_name FROM batch.lot WHERE lot_id = 'T24-LOT'), 'Alex Moreno (synthetic)',
  'a lot keeps the printed name of the person who opened it');
SELECT is((SELECT count(*) FROM audit.verify_all(:'m'::jsonb) WHERE outcome <> 'verified'), 0::bigint,
  'untouched: every chain, table count and reference set verifies');
SELECT * FROM finish();
ROLLBACK;
