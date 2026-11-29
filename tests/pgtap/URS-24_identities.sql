-- URS-24  What a record says about who did what does not change after the fact: printed names
--         are copied into the record when written; a signature records the user ID it was made
--         with; every change to people and user IDs appends an event to the 'identities' chain,
--         with the session's login; people, user IDs and migration ledger are also anchored in
--         the manifest, so a privileged rename, password reset or deletion is detected against it.
\i tests/lib/begin.sql
SELECT plan(17);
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
SELECT (SELECT string_agg(chain_id, ', ' ORDER BY chain_id COLLATE "C") FROM audit.verify_all(:'m'::jsonb) WHERE outcome = 'anomaly_detected') AS o_cred \gset
ROLLBACK TO SAVEPOINT no_credentials;
SELECT is(:'o_cred'::text, '(reference batch.credential), (table batch.credential), identities',
  'user IDs removed with triggers off: detected by count, by content and by the identity chain');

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

-- Identity chain: the synthetic people and user IDs were each recorded when created.
SELECT is((SELECT count(*) FROM audit.event WHERE chain_id = 'identities'),
          (SELECT count(*) FROM batch.person) + (SELECT count(*) FROM batch.credential),
  'every person and every user ID has its event on the identity chain');
SELECT throws_ok($$SELECT lab_test.as_owner('DELETE FROM batch.credential WHERE user_id = ''op.patel''')$$, 'LB001', NULL,
  'a user ID is never deleted (deactivate it instead)');

-- A ghost user ID: the owner (migration login after SET ROLE) adds one for P-QA1, without
-- disabling anything; the application then releases a lot with it, through the API.
SAVEPOINT ghost_owner;
\o /dev/null
SELECT lab_test.make_lot('T24-GHOST');
SELECT lab_test.sign_lot('T24-GHOST', 'qa.whitfield', 'reviewed');
\o
SELECT lab_test.as_owner($$INSERT INTO batch.credential (user_id, person_id, secret_hash) VALUES ('ops.helper', 'P-QA1', ext.crypt('ghost-pw', ext.gen_salt('bf', 8)))$$);
SELECT lab_test.app($$SELECT batch.sign_lot('ops.helper', 'ghost-pw', 'T24-GHOST', 'approved for release', batch.lot_digest('T24-GHOST'))$$);
SELECT audit.manifest() AS m_ghost \gset
SELECT (SELECT auth_user_id FROM batch.signature WHERE lot_id = 'T24-GHOST' AND meaning = 'approved for release') AS uid_ghost,
       (SELECT string_agg(db_session, ',') FROM audit.event
         WHERE chain_id = 'identities' AND row_table = 'batch.credential' AND row_key = 'ops.helper') AS sess_ghost,
       (SELECT outcome FROM audit.verify_all(:'m_ghost'::jsonb) WHERE chain_id = 'identities') AS o_ghost,
       (SELECT detail FROM audit.verify_all(:'m_ghost'::jsonb) WHERE chain_id = 'identities') AS d_ghost,
       position('| user ID "ops.helper"' IN batch.export_lot('T24-GHOST')) > 0 AS x_ghost \gset
ROLLBACK TO SAVEPOINT ghost_owner;
SELECT is(:'uid_ghost'::text, 'ops.helper', 'the release signature records the user ID it was made with');
SELECT ok(:'x_ghost'::boolean, 'the readable copy shows that user ID on the signature line');
SELECT is(:'sess_ghost'::text, 'lab_migrator', 'adding the user ID wrote one identity event, by session lab_migrator');
SELECT is(:'o_ghost'::text, 'anomaly_detected',
  'detected even against a manifest taken after the release: an identity changed by the migration login');
SELECT ok(:'d_ghost' LIKE '%batch.credential ops.helper changed by session lab_migrator%', 'the detail names the user ID and the session');

-- The same ghost added by a superuser session (here, the administrator that provisions identities).
SAVEPOINT ghost_admin;
\o /dev/null
SELECT lab_test.make_lot('T24-ADMIN');
SELECT lab_test.sign_lot('T24-ADMIN', 'qa.whitfield', 'reviewed');
\o
INSERT INTO batch.credential (user_id, person_id, secret_hash) VALUES ('adm.helper', 'P-QA1', ext.crypt('ghost-pw', ext.gen_salt('bf', 8)));
SELECT lab_test.app($$SELECT batch.sign_lot('adm.helper', 'ghost-pw', 'T24-ADMIN', 'approved for release', batch.lot_digest('T24-ADMIN'))$$);
SELECT (SELECT auth_user_id FROM batch.signature WHERE lot_id = 'T24-ADMIN' AND meaning = 'approved for release') AS uid_admin,
       (SELECT db_session FROM audit.event WHERE chain_id = 'identities' AND row_key = 'adm.helper') = session_user::text AS sess_admin,
       (SELECT count(*) FROM audit.verify_all(audit.manifest()) WHERE outcome <> 'verified') AS n_admin \gset
ROLLBACK TO SAVEPOINT ghost_admin;
SELECT ok(:'uid_admin' = 'adm.helper' AND :'sess_admin'::boolean,
  'by a superuser: the signature names the user ID and the identity event names that session');
SELECT is(:n_admin::bigint, 0::bigint,
  'stated limit: a user ID added by a superuser session is not flagged; against a manifest taken after, everything verifies');
SELECT * FROM finish();
ROLLBACK;
