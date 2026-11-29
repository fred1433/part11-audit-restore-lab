-- URS-22  Records are created only through the API, by the application login. A direct INSERT by
--         the owner (the migration login after SET ROLE) or by a superuser session is refused
--         (LB006). A role that disables the guard can still write: the verifier then flags the
--         event's session, or the row without an event, and re-checks the release rule.
\i tests/lib/begin.sql
SELECT plan(9);
\o /dev/null
SELECT lab_test.make_lot('T22-LOT');
\o
SELECT audit.manifest() AS m \gset
-- The forgery a reviewer ran: a release signature in the name of P-QA1, no review, no password.
SELECT format($f$INSERT INTO batch.signature (lot_id, target_kind, target_entry_id, signer_person_id, printed_name, meaning, signed_at, signed_digest, auth_components, row_digest, canon_version) VALUES ('T22-LOT', 'lot', NULL, 'P-QA1', 'Robin Okafor (synthetic)', 'approved for release', now(), %L, 'user_id+password', '', '')$f$,
              batch.lot_digest('T22-LOT')) AS forge \gset

SELECT throws_ok(format('SELECT lab_test.as_owner(%L)', :'forge'), 'LB006', NULL,
  'the owner (migration login after SET ROLE) cannot insert a release signature directly');
SELECT throws_ok(:'forge', 'LB006', NULL, 'nor can a superuser session');
SELECT throws_ok($$SELECT lab_test.as_owner('INSERT INTO audit.event (chain_id, chain_seq, row_table, row_key, row_digest, recorded_at, db_session, event_hash, canon_version) VALUES (''T22-LOT'', 99, ''batch.entry'', ''999'', ''x'', now(), ''lab_app'', ''x'', ''canon_v1'')')$$,
  'LB006', NULL, 'the owner cannot insert an audit event');
SELECT throws_ok($$SELECT lab_test.as_owner('UPDATE audit.chain_head SET head_seq = 0 WHERE chain_id = ''T22-LOT''')$$,
  'LB006', NULL, 'the owner cannot move a chain head');
SELECT is(batch.lot_status('T22-LOT'), 'open', 'the lot is still open');

SAVEPOINT guard_off;
SELECT lab_test.as_owner('ALTER TABLE batch.signature DISABLE TRIGGER signature_guard');
SELECT lab_test.as_owner('ALTER TABLE audit.event DISABLE TRIGGER event_guard');
SELECT lab_test.as_owner('ALTER TABLE audit.chain_head DISABLE TRIGGER chain_head_guard');
SELECT lab_test.as_owner(:'forge');
SELECT batch.lot_status('T22-LOT') AS st_forged, audit.verify_outcome('T22-LOT', :'m'::jsonb) AS o_forged,
       audit.internal_outcome('T22-LOT') AS i_forged,
       (SELECT string_agg(detail, '; ') FROM audit.check_chain_internal('T22-LOT')) AS d_forged \gset
ROLLBACK TO SAVEPOINT guard_off;
SELECT is(:'st_forged'::text, 'released', 'stated limit: with the guard triggers disabled, the owner''s forged release goes through');
SELECT ok(:'o_forged' = 'anomaly_detected' AND :'i_forged' = 'anomaly_detected'
          AND :'d_forged' LIKE '%written by session lab_migrator, not by the application login lab_app%',
  'the verifier flags it, even without the manifest: written by session lab_migrator, not the application login');
SELECT ok(:'d_forged' LIKE '%not covered by a quality review%', 'the rule re-check flags a release that no review covers');

SAVEPOINT all_off;
SELECT lab_test.as_owner('ALTER TABLE batch.signature DISABLE TRIGGER USER');
SELECT lab_test.as_owner(:'forge');
SELECT audit.verify_outcome('T22-LOT', :'m'::jsonb) AS o_all,
       (SELECT string_agg(detail, '; ') FROM audit.check_chain_internal('T22-LOT')) AS d_all \gset
ROLLBACK TO SAVEPOINT all_off;
SELECT ok(:'o_all' = 'anomaly_detected' AND :'d_all' LIKE '%row has no audit event%',
  'with every trigger of the table disabled, the forged signature has no audit event and is flagged');
SELECT * FROM finish();
ROLLBACK;
