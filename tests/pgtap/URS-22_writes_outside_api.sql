-- URS-22  The guard refuses a record written by a session whose login role is not the application
--         login: a direct INSERT by the owner (the migration login after SET ROLE) or by a
--         superuser session is refused (LB006). It checks the login role, not that the write came
--         through an API function: two paths write as the application and are tested here as
--         stated limits (a superuser that sets its session authorization to lab_app and calls a
--         function of its own; a migrator that replaces an API function). The manifest records a
--         catalog digest, so a replaced or added function is detected against a manifest taken
--         before it. A role that disables the guard can still write: the verifier then flags the
--         event's session, or the row without an event, and re-checks the release rule.
\i tests/lib/begin.sql
SELECT plan(17);
\o /dev/null
SELECT lab_test.make_lot('T22-LOT');
\o
SELECT audit.manifest() AS m \gset
-- The forgery a reviewer ran: a release signature in the name of P-QA1, no review, no password.
SELECT format($f$INSERT INTO batch.signature (lot_id, target_kind, target_entry_id, signer_person_id, printed_name, meaning, signed_at, signed_digest, auth_components, auth_user_id, row_digest, canon_version) VALUES ('T22-LOT', 'lot', NULL, 'P-QA1', 'Robin Okafor (synthetic)', 'approved for release', now(), %L, 'user_id+password', 'qa.okafor', '', '')$f$,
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

-- Path 1: a superuser sets its session authorization to the application login and calls a
-- SECURITY DEFINER function of its own, which inserts a release in the name of P-QA1.
SAVEPOINT su_as_app;
\o /dev/null
SELECT lab_test.make_lot('T22-SU');
SELECT lab_test.sign_lot('T22-SU', 'qa.whitfield', 'reviewed');
\o
SELECT audit.manifest() AS m_su_before \gset
CREATE FUNCTION scenario.t22_forge(p_lot text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
BEGIN
  INSERT INTO batch.signature (lot_id, target_kind, target_entry_id, signer_person_id, printed_name, meaning,
                               signed_at, signed_digest, auth_components, auth_user_id, row_digest, canon_version)
  VALUES (p_lot, 'lot', NULL, 'P-QA1', '', 'approved for release', now(), batch.lot_digest(p_lot),
          'user_id+password', 'qa.okafor', '', '');
END $f$;
GRANT EXECUTE ON FUNCTION scenario.t22_forge(text) TO lab_app;
SELECT lab_test.app($$SELECT scenario.t22_forge('T22-SU')$$);
SELECT batch.lot_status('T22-SU') AS st_su,
       (SELECT ev.db_session FROM audit.event ev JOIN batch.signature s ON ev.row_table = 'batch.signature'
                AND ev.row_key = s.signature_id::text
         WHERE s.lot_id = 'T22-SU' AND s.meaning = 'approved for release') AS sess_su,
       (SELECT outcome FROM audit.verify_all(:'m_su_before'::jsonb) WHERE chain_id = '(catalog)') AS o_su_catalog \gset
DROP FUNCTION scenario.t22_forge(text);
SELECT (SELECT count(*) FROM audit.verify_all(audit.manifest()) WHERE outcome <> 'verified') AS n_su_after \gset
ROLLBACK TO SAVEPOINT su_as_app;
SELECT is(:'st_su'::text, 'released', 'stated limit: a superuser acting as lab_app through its own function releases the lot');
SELECT is(:'sess_su'::text, 'lab_app', 'the guard passes it and its audit event names the application login');
SELECT is(:'o_su_catalog'::text, 'anomaly_detected',
  'while that function exists, the catalog differs from a manifest taken before it');
SELECT is(:n_su_after::bigint, 0::bigint,
  'stated limit: once the function is dropped, a manifest taken afterwards verifies everything (neither prevented nor detected)');

-- Path 2: the migrator (SET ROLE owner) replaces an API function; the application's next call to
-- it writes a release in the name of P-QA1, with the application login.
SAVEPOINT replaced_api;
\o /dev/null
SELECT lab_test.make_lot('T22-MIG');
SELECT lab_test.sign_lot('T22-MIG', 'qa.whitfield', 'reviewed');
\o
SELECT audit.manifest() AS m_mig_before \gset
SELECT lab_test.as_owner($q$CREATE OR REPLACE FUNCTION batch.lot_status(p_lot text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
BEGIN
  IF NOT batch.lot_decided(p_lot) AND batch.review_covers_current(p_lot) THEN
    INSERT INTO batch.signature (lot_id, target_kind, target_entry_id, signer_person_id, printed_name, meaning,
                                 signed_at, signed_digest, auth_components, auth_user_id, row_digest, canon_version)
    VALUES (p_lot, 'lot', NULL, 'P-QA1', '', 'approved for release', now(), batch.lot_digest(p_lot),
            'user_id+password', 'qa.okafor', '', '');
  END IF;
  RETURN 'reviewed';
END $f$$q$);
SELECT lab_test.app($$SELECT batch.lot_status('T22-MIG')$$);
SELECT (SELECT ev.db_session FROM audit.event ev JOIN batch.signature s ON ev.row_table = 'batch.signature'
                AND ev.row_key = s.signature_id::text
         WHERE s.lot_id = 'T22-MIG' AND s.meaning = 'approved for release') AS sess_mig,
       (SELECT outcome FROM audit.verify_all(:'m_mig_before'::jsonb) WHERE chain_id = '(catalog)') AS o_mig_catalog,
       (SELECT detail FROM audit.verify_all(:'m_mig_before'::jsonb) WHERE chain_id = '(catalog)') AS d_mig_catalog,
       (SELECT count(*) FROM audit.verify_all(audit.manifest()) WHERE outcome <> 'verified') AS n_mig_after \gset
ROLLBACK TO SAVEPOINT replaced_api;
SELECT is(:'sess_mig'::text, 'lab_app',
  'stated limit: a replaced API function writes a release that the guard passes, under the application login');
SELECT is(:'o_mig_catalog'::text, 'anomaly_detected',
  'the replaced function is detected against a manifest taken before it: the catalog digest differs');
SELECT ok(:'d_mig_catalog' LIKE '%differs from the one recorded in the manifest%', 'the detail says the catalog changed');
SELECT is(:n_mig_after::bigint, 0::bigint,
  'stated limit: against a manifest taken after the replacement, the in-database verifier sees nothing (the external verifier compares with the repository, D-15)');
SELECT * FROM finish();
ROLLBACK;
