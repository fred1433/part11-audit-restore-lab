-- Test-only objects, installed by scripts/run_tests.sh in the test database (never in a
-- database that holds records to keep). Run as an administrator.
\set ON_ERROR_STOP 1
CREATE EXTENSION IF NOT EXISTS pgtap;
CREATE EXTENSION IF NOT EXISTS dblink;

DROP SCHEMA IF EXISTS lab_test CASCADE;
DROP SCHEMA IF EXISTS scenario CASCADE;
CREATE SCHEMA lab_test;

-- Run one statement as a login role, then return to the test session.
--   'lab_app'   SET LOCAL SESSION AUTHORIZATION lab_app: session_user and current_user are both
--               lab_app, so the statement has the application's exact privileges and its audit
--               events carry db_session = lab_app, as from a real application connection.
--   'lab_owner' the migration login (session_user lab_migrator) that has done SET ROLE lab_owner.
-- If the statement fails, the error propagates (the enclosing subtransaction restores the session).
CREATE FUNCTION lab_test.as_role(p_role text, q text) RETURNS text LANGUAGE plpgsql AS $$
DECLARE v text;
BEGIN
  IF p_role = 'lab_owner' THEN
    SET LOCAL SESSION AUTHORIZATION lab_migrator;
    SET LOCAL ROLE lab_owner;
  ELSE
    EXECUTE format('SET LOCAL SESSION AUTHORIZATION %I', p_role);
  END IF;
  IF q ~* '^\s*(select|with|values)\M' OR q ~* '\mreturning\M' THEN
    EXECUTE q INTO v;
  ELSE
    EXECUTE q;
  END IF;
  RESET ROLE;
  RESET SESSION AUTHORIZATION;
  RETURN v;
END $$;

CREATE FUNCTION lab_test.app(q text) RETURNS text LANGUAGE sql AS $$ SELECT lab_test.as_role('lab_app', q) $$;
CREATE FUNCTION lab_test.as_owner(q text) RETURNS text LANGUAGE sql AS $$ SELECT lab_test.as_role('lab_owner', q) $$;

CREATE FUNCTION lab_test.pw(p_user text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE p_user WHEN 'op.moreno' THEN 'synthetic-op1' WHEN 'op.patel' THEN 'synthetic-op2'
                     WHEN 'qa.okafor' THEN 'synthetic-qa1' WHEN 'qa.whitfield' THEN 'synthetic-qa2'
                     WHEN 'qa.whitfield.2' THEN 'synthetic-qa2b' END
$$;

-- API calls made as lab_app.
CREATE FUNCTION lab_test.open_lot(p_lot text, p_user text DEFAULT 'op.moreno') RETURNS text LANGUAGE sql AS $$
  SELECT lab_test.app(format('SELECT batch.open_lot(%L, %L, %L, %L, %L)', p_user, lab_test.pw(p_user), p_lot,
                             'Magnesium glycinate 200 mg capsules (synthetic)', 'MMR-SYN-07 rev 3'))
$$;

CREATE FUNCTION lab_test.rec(p_lot text, p_user text, p_step text, p_field text, p_text text,
                             p_num numeric, p_unit text, p_dur interval) RETURNS bigint LANGUAGE sql AS $$
  SELECT lab_test.app(format('SELECT batch.record_entry(%L, %L, %L, %L, %L, %L, %L::numeric, %L, %L::interval)',
                             p_user, lab_test.pw(p_user), p_lot, p_step, p_field, p_text, p_num, p_unit, p_dur))::bigint
$$;

CREATE FUNCTION lab_test.correct(p_entry bigint, p_user text, p_num numeric, p_unit text, p_reason text)
RETURNS bigint LANGUAGE sql AS $$
  SELECT lab_test.app(format('SELECT batch.correct_entry(%L, %L, %s, NULL, %L::numeric, %L, NULL, %L)',
                             p_user, lab_test.pw(p_user), p_entry, p_num, p_unit, p_reason))::bigint
$$;

-- The signer is shown the current digest, then signs it.
CREATE FUNCTION lab_test.verify_entry(p_entry bigint, p_user text) RETURNS bigint LANGUAGE sql AS $$
  SELECT lab_test.app(format('SELECT batch.sign_entry(%L, %L, %s, batch.entry_digest(%s))',
                             p_user, lab_test.pw(p_user), p_entry, p_entry))::bigint
$$;

CREATE FUNCTION lab_test.sign_lot(p_lot text, p_user text, p_meaning text) RETURNS bigint LANGUAGE sql AS $$
  SELECT lab_test.app(format('SELECT batch.sign_lot(%L, %L, %L, %L, batch.lot_digest(%L))',
                             p_user, lab_test.pw(p_user), p_lot, p_meaning, p_lot))::bigint
$$;

CREATE FUNCTION lab_test.entry_of(p_lot text, p_field text) RETURNS bigint LANGUAGE sql AS $$
  SELECT max(entry_id) FROM batch.entry WHERE lot_id = p_lot AND field_name = p_field
$$;

-- A lot ready for quality review: two weighings verified by a second person, a blend, a fill weight.
CREATE FUNCTION lab_test.make_lot(p_lot text) RETURNS void LANGUAGE plpgsql AS $$
DECLARE w1 bigint; w2 bigint;
BEGIN
  PERFORM lab_test.open_lot(p_lot);
  w1 := lab_test.rec(p_lot, 'op.moreno', 'WEIGH', 'magnesium glycinate', NULL, 41.250, 'kg', NULL);
  w2 := lab_test.rec(p_lot, 'op.moreno', 'WEIGH', 'microcrystalline cellulose', NULL, 8.40, 'kg', NULL);
  PERFORM lab_test.rec(p_lot, 'op.patel', 'BLEND', 'blend time', NULL, NULL, NULL, interval '20 minutes');
  PERFORM lab_test.rec(p_lot, 'op.patel', 'ENCAP', 'mean fill weight', NULL, 0.502, 'g', NULL);
  PERFORM lab_test.verify_entry(w1, 'op.patel');
  PERFORM lab_test.verify_entry(w2, 'op.patel');
END $$;

CREATE FUNCTION lab_test.release(p_lot text, p_user text DEFAULT 'qa.okafor') RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  PERFORM lab_test.sign_lot(p_lot, p_user, 'reviewed');
  PERFORM lab_test.sign_lot(p_lot, p_user, 'approved for release');
END $$;

-- Builds the canonical text of a vector row (canon/canon_v1_vectors.json) with the SQL encoders.
CREATE FUNCTION lab_test.canon_of(p_table text, p_row jsonb) RETURNS text LANGUAGE plpgsql AS $$
BEGIN
  RETURN CASE p_table
    WHEN 'batch.lot' THEN canon.v1_lot(jsonb_populate_record(NULL::batch.lot, p_row))
    WHEN 'batch.entry' THEN canon.v1_entry(jsonb_populate_record(NULL::batch.entry, p_row))
    WHEN 'batch.signature' THEN canon.v1_signature(jsonb_populate_record(NULL::batch.signature, p_row))
    WHEN 'batch.person' THEN canon.v1_person(jsonb_populate_record(NULL::batch.person, p_row))
    WHEN 'audit.event' THEN canon.v1_event(p_row ->> 'chain_id', (p_row ->> 'chain_seq')::bigint, p_row ->> 'row_table',
                                           p_row ->> 'row_key', p_row ->> 'row_digest', p_row ->> 'prev_hash',
                                           (p_row ->> 'recorded_at')::timestamptz, p_row ->> 'db_session')
    WHEN 'batch.lot_snapshot' THEN
      'canon_v1' || chr(10) || 'table=batch.lot_snapshot' || chr(10)
      || 'lot_id=' || canon.v1_text(p_row ->> 'lot_id') || chr(10)
      || 'upto_chain_seq=' || canon.v1_int((p_row ->> 'upto_chain_seq')::bigint) || chr(10)
      || coalesce((SELECT string_agg('item=' || (i ->> 'chain_seq') || ':' || (i ->> 'row_table') || ':' || (i ->> 'row_key')
                                     || ':' || canon.v1_text(i ->> 'row_digest') || chr(10), '' ORDER BY (i ->> 'chain_seq')::bigint)
                     FROM jsonb_array_elements(p_row -> 'items') i), '')
  END;
END $$;

-- Connection string for dblink sessions to this same database (local socket, as the test
-- session's own administrator; lab_test.app_session then becomes lab_app).
CREATE FUNCTION lab_test.self_conn() RETURNS text LANGUAGE sql AS $$
  SELECT format('dbname=%s user=%s', current_database(), session_user)
$$;

-- A separate session acting as the application login (session_user = lab_app). Returns its pid.
CREATE FUNCTION lab_test.app_session(p_name text) RETURNS int LANGUAGE plpgsql AS $$
DECLARE v_pid int;
BEGIN
  PERFORM dblink_connect(p_name, lab_test.self_conn());
  PERFORM dblink_exec(p_name, 'SET SESSION AUTHORIZATION lab_app');
  SELECT t.pid INTO v_pid FROM dblink(p_name, 'SELECT pg_backend_pid()') AS t (pid int);
  RETURN v_pid;
END $$;

-- After dblink_send_query: wait until that session is either waiting for a lock (seen in
-- pg_stat_activity) or done. Observation, not a fixed delay; fails after p_timeout.
CREATE FUNCTION lab_test.wait_blocked_or_done(p_name text, p_pid int, p_timeout interval DEFAULT '30 seconds')
RETURNS text LANGUAGE plpgsql AS $$
DECLARE v_deadline timestamptz := clock_timestamp() + p_timeout;
BEGIN
  LOOP
    PERFORM pg_stat_clear_snapshot();
    IF EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = p_pid AND wait_event_type = 'Lock') THEN
      RETURN 'blocked';
    END IF;
    IF dblink_is_busy(p_name) = 0 THEN
      RETURN 'done';
    END IF;
    IF clock_timestamp() > v_deadline THEN
      RAISE EXCEPTION 'session % neither blocked nor finished within %', p_name, p_timeout;
    END IF;
  END LOOP;
END $$;

-- Result of a query sent with dblink_send_query through scenario.try ('ok ...' or 'error <SQLSTATE>').
CREATE FUNCTION lab_test.result_of(p_name text) RETURNS text LANGUAGE plpgsql AS $$
DECLARE v text;
BEGIN
  SELECT t.r INTO v FROM dblink_get_result(p_name) AS t (r text);
  PERFORM 1 FROM dblink_get_result(p_name) AS t (r text);   -- consume the end of the result set
  RETURN v;
END $$;

-- A lot id unique to this run, so files that commit through dblink can be rerun on one database.
CREATE FUNCTION lab_test.run_id(p_prefix text) RETURNS text LANGUAGE sql VOLATILE AS $$
  SELECT upper(p_prefix || '-' || left(md5(clock_timestamp()::text || random()::text), 6))
$$;

-- Fault injection: what a superuser can do. Rewrite one entry, then recompute every digest,
-- every signature binding and the whole chain so that the database agrees with itself.
CREATE FUNCTION lab_test.rewrite_and_rechain(p_lot text, p_entry bigint, p_value numeric) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE r audit.event; v_prev text := NULL; v_digest text; v_hash text;
BEGIN
  SET LOCAL session_replication_role = replica;
  UPDATE batch.entry SET value_num = p_value WHERE entry_id = p_entry;
  FOR r IN SELECT * FROM audit.event WHERE chain_id = p_lot ORDER BY chain_seq LOOP
    IF r.row_table = 'batch.entry' THEN
      UPDATE batch.entry e SET row_digest = canon.sha256_hex(canon.v1_entry(e)) WHERE e.entry_id = r.row_key::bigint;
    ELSIF r.row_table = 'batch.signature' THEN
      UPDATE batch.signature s SET signed_digest = CASE
               WHEN s.target_kind = 'entry' THEN audit.current_row_digest('batch.entry', s.target_entry_id::text)
               ELSE canon.sha256_hex(audit.snapshot_text(p_lot, r.chain_seq - 1)) END
       WHERE s.signature_id = r.row_key::bigint;
      UPDATE batch.signature s SET row_digest = canon.sha256_hex(canon.v1_signature(s)) WHERE s.signature_id = r.row_key::bigint;
    END IF;
    v_digest := audit.current_row_digest(r.row_table, r.row_key);
    v_hash := canon.sha256_hex(canon.v1_event(r.chain_id, r.chain_seq, r.row_table, r.row_key, v_digest,
                                              v_prev, r.recorded_at, r.db_session));
    UPDATE audit.event SET row_digest = v_digest, prev_hash = v_prev, event_hash = v_hash WHERE event_id = r.event_id;
    v_prev := v_hash;
  END LOOP;
  UPDATE audit.chain_head SET head_hash = v_prev WHERE chain_id = p_lot;
  SET LOCAL session_replication_role = origin;
END $$;

-- ---------------------------------------------------------------------------------------
-- Scenario support: the NAIVE implementations that produce false alarms, next to the fixed
-- path. psql variable :impl selects which one a scenario test exercises (naive | fixed).
-- The fixed path verifies against a manifest taken by the test after writing (p_manifest).
CREATE SCHEMA scenario;
GRANT USAGE ON SCHEMA scenario TO lab_app;

-- Run one statement and report its outcome instead of raising: 'ok <value>' or 'error <SQLSTATE>'.
-- Used by the concurrency tests, so that a refused call leaves its session usable.
CREATE FUNCTION scenario.try(q text) RETURNS text LANGUAGE plpgsql AS $$
DECLARE v text;
BEGIN
  EXECUTE q INTO v;
  RETURN 'ok ' || coalesce(v, '');
EXCEPTION WHEN OTHERS THEN
  RETURN 'error ' || SQLSTATE;
END $$;

-- (a) digest of the row's text representation, as the current session prints it.
CREATE TABLE scenario.naive_digest (entry_id bigint PRIMARY KEY, digest text NOT NULL);
CREATE FUNCTION scenario.naive_row_text_digest(e batch.entry) RETURNS text LANGUAGE sql STABLE AS $$
  SELECT encode(sha256(convert_to(e::text, 'UTF8')), 'hex')
$$;
CREATE FUNCTION scenario.record_naive_digests(p_lot text) RETURNS void LANGUAGE sql AS $$
  INSERT INTO scenario.naive_digest SELECT e.entry_id, scenario.naive_row_text_digest(e)
    FROM batch.entry e WHERE e.lot_id = p_lot ON CONFLICT DO NOTHING
$$;
CREATE FUNCTION scenario.verify_session_text(p_impl text, p_lot text, p_manifest jsonb) RETURNS text
LANGUAGE plpgsql STABLE AS $$
BEGIN
  IF p_impl = 'naive' THEN
    RETURN CASE WHEN EXISTS (SELECT 1 FROM batch.entry e JOIN scenario.naive_digest n USING (entry_id)
                              WHERE e.lot_id = p_lot AND n.digest <> scenario.naive_row_text_digest(e))
                THEN 'anomaly_detected' ELSE 'verified' END;
  END IF;
  RETURN audit.verify_outcome(p_lot, p_manifest);
END $$;

-- (b) digest computed by the client (tests/scenarios/node_client_digest.mjs), stored with the row.
CREATE TABLE scenario.client_digest (entry_id bigint PRIMARY KEY, digest text NOT NULL);
CREATE FUNCTION scenario.verify_client_digest(p_impl text, p_lot text, p_manifest jsonb) RETURNS text
LANGUAGE plpgsql STABLE AS $$
BEGIN
  IF p_impl = 'naive' THEN
    RETURN CASE WHEN EXISTS (SELECT 1 FROM batch.entry e JOIN scenario.client_digest c USING (entry_id)
                              WHERE e.lot_id = p_lot AND c.digest <> canon.sha256_hex(canon.v1_entry(e)))
                THEN 'anomaly_detected' ELSE 'verified' END;
  END IF;
  RETURN audit.verify_outcome(p_lot, p_manifest);
END $$;

-- (c) chain append that reads the head without locking it.
CREATE TABLE scenario.naive_event (
  event_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  chain_id text NOT NULL, chain_seq bigint NOT NULL, payload text NOT NULL,
  prev_hash text, event_hash text NOT NULL);
GRANT SELECT, INSERT ON scenario.naive_event TO lab_app;

CREATE FUNCTION scenario.naive_append(p_chain text, p_payload text) RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE v_seq bigint; v_prev text;
BEGIN
  SELECT chain_seq, event_hash INTO v_seq, v_prev FROM scenario.naive_event
   WHERE chain_id = p_chain ORDER BY chain_seq DESC, event_id DESC LIMIT 1;
  v_seq := coalesce(v_seq, 0) + 1;
  INSERT INTO scenario.naive_event (chain_id, chain_seq, payload, prev_hash, event_hash)
  VALUES (p_chain, v_seq, p_payload, v_prev,
          encode(sha256(convert_to(concat_ws('|', p_chain, v_seq, p_payload, v_prev), 'UTF8')), 'hex'));
  RETURN v_seq;
END $$;

CREATE FUNCTION scenario.start_chain(p_impl text, p_chain text) RETURNS text LANGUAGE plpgsql AS $$
BEGIN
  IF p_impl = 'naive' THEN PERFORM scenario.naive_append(p_chain, 'start'); RETURN p_chain; END IF;
  RETURN batch.open_lot('op.moreno', 'synthetic-op1', p_chain, 'Concurrency scenario (synthetic)', 'MMR-SYN-07 rev 3');
END $$;

CREATE FUNCTION scenario.append(p_impl text, p_chain text, p_payload text) RETURNS bigint LANGUAGE plpgsql AS $$
BEGIN
  IF p_impl = 'naive' THEN RETURN scenario.naive_append(p_chain, p_payload); END IF;
  RETURN batch.record_entry('op.moreno', 'synthetic-op1', p_chain, 'NOTE', 'operator note', p_payload, NULL, NULL, NULL);
END $$;

CREATE FUNCTION scenario.verify_chain(p_impl text, p_chain text, p_manifest jsonb) RETURNS text LANGUAGE plpgsql STABLE AS $$
DECLARE r scenario.naive_event; v_expect bigint := 1; v_prev text := NULL;
BEGIN
  IF p_impl <> 'naive' THEN RETURN audit.verify_outcome(p_chain, p_manifest); END IF;
  FOR r IN SELECT * FROM scenario.naive_event WHERE chain_id = p_chain ORDER BY chain_seq, event_id LOOP
    IF r.chain_seq <> v_expect OR r.prev_hash IS DISTINCT FROM v_prev THEN RETURN 'anomaly_detected'; END IF;
    v_prev := r.event_hash; v_expect := r.chain_seq + 1;
  END LOOP;
  RETURN CASE WHEN v_expect = 1 THEN 'could_not_verify' ELSE 'verified' END;
END $$;

CREATE FUNCTION scenario.chain_seqs(p_impl text, p_chain text) RETURNS SETOF bigint LANGUAGE sql STABLE AS $$
  SELECT chain_seq FROM scenario.naive_event WHERE p_impl = 'naive' AND chain_id = p_chain
  UNION ALL
  SELECT chain_seq FROM audit.event WHERE p_impl <> 'naive' AND chain_id = p_chain
$$;

-- Tamper used by scenario (c): remove the first event of the chain (superuser, triggers off).
CREATE FUNCTION scenario.tamper_drop_first(p_impl text, p_chain text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  SET LOCAL session_replication_role = replica;
  IF p_impl = 'naive' THEN
    DELETE FROM scenario.naive_event WHERE event_id = (SELECT min(event_id) FROM scenario.naive_event WHERE chain_id = p_chain);
  ELSE
    DELETE FROM audit.event WHERE chain_id = p_chain AND chain_seq = 1;
  END IF;
  SET LOCAL session_replication_role = origin;
END $$;

GRANT EXECUTE ON FUNCTION scenario.start_chain(text, text), scenario.append(text, text, text),
                          scenario.naive_append(text, text), scenario.try(text) TO lab_app;
