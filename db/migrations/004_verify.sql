-- 004: verifier, manifest of chain heads, human-readable export, grants.
SET ROLE lab_owner;

-- Verifier. Three outcomes only:
--   verified          every check passed
--   anomaly_detected  the stored record differs from what was audited (or from the manifest)
--   could_not_verify  the verifier lacks what it needs (unknown canonical form, chain absent
--                     from the manifest, wrong database encoding). Never reported as verified.
-- Without p_manifest the check is internal only: a superuser who rewrites a row AND recomputes
-- the whole chain is not detected. With a manifest kept outside the database, that is detected.
CREATE FUNCTION audit.verify_chain(p_chain text, p_manifest jsonb DEFAULT NULL)
RETURNS TABLE (check_name text, outcome text, detail text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  r record;
  v_prev text := NULL;
  v_expect bigint := 1;
  v_events bigint := 0;
  v_last audit.event;
  v_cur text;
  v_ver text;
  v_problems int := 0;
  m jsonb;
BEGIN
  IF (SELECT pg_encoding_to_char(encoding) FROM pg_database WHERE datname = current_database()) <> 'UTF8' THEN
    check_name := 'environment'; outcome := 'could_not_verify';
    detail := 'canon_v1 is defined over UTF-8; this database uses another encoding';
    RETURN NEXT; RETURN;
  END IF;

  FOR r IN SELECT * FROM audit.event WHERE chain_id = p_chain ORDER BY chain_seq, event_id LOOP
    v_events := v_events + 1;
    IF r.canon_version <> 'canon_v1' THEN
      check_name := format('event seq %s', r.chain_seq); outcome := 'could_not_verify';
      detail := format('unknown canonical form %s', r.canon_version);
      RETURN NEXT; v_problems := v_problems + 1;
      v_prev := r.event_hash; v_expect := r.chain_seq + 1; CONTINUE;
    END IF;
    IF r.chain_seq <> v_expect THEN
      check_name := format('event seq %s', r.chain_seq); outcome := 'anomaly_detected';
      detail := format('expected sequence %s: gap, duplicate or fork in the chain', v_expect);
      RETURN NEXT; v_problems := v_problems + 1;
    END IF;
    IF r.prev_hash IS DISTINCT FROM v_prev THEN
      check_name := format('event seq %s', r.chain_seq); outcome := 'anomaly_detected';
      detail := 'link to the previous event is broken';
      RETURN NEXT; v_problems := v_problems + 1;
    END IF;
    IF canon.sha256_hex(canon.v1_event(r.chain_id, r.chain_seq, r.row_table, r.row_key, r.row_digest,
                                       r.prev_hash, r.recorded_at, r.db_session)) <> r.event_hash THEN
      check_name := format('event seq %s', r.chain_seq); outcome := 'anomaly_detected';
      detail := 'event hash does not match the event content';
      RETURN NEXT; v_problems := v_problems + 1;
    END IF;

    v_ver := NULL;
    IF r.row_table = 'batch.lot' THEN SELECT canon_version INTO v_ver FROM batch.lot WHERE lot_id = r.row_key;
    ELSIF r.row_table = 'batch.entry' THEN SELECT canon_version INTO v_ver FROM batch.entry WHERE entry_id = r.row_key::bigint;
    ELSIF r.row_table = 'batch.signature' THEN SELECT canon_version INTO v_ver FROM batch.signature WHERE signature_id = r.row_key::bigint;
    END IF;
    v_cur := audit.current_row_digest(r.row_table, r.row_key);
    IF v_cur IS NULL THEN
      check_name := format('%s %s', r.row_table, r.row_key); outcome := 'anomaly_detected';
      detail := format('row audited at seq %s is missing', r.chain_seq);
      RETURN NEXT; v_problems := v_problems + 1;
    ELSIF v_ver <> 'canon_v1' THEN
      check_name := format('%s %s', r.row_table, r.row_key); outcome := 'could_not_verify';
      detail := format('row declares unknown canonical form %s', v_ver);
      RETURN NEXT; v_problems := v_problems + 1;
    ELSIF v_cur <> r.row_digest THEN
      check_name := format('%s %s', r.row_table, r.row_key); outcome := 'anomaly_detected';
      detail := format('row content differs from the digest audited at seq %s', r.chain_seq);
      RETURN NEXT; v_problems := v_problems + 1;
    END IF;

    v_prev := r.event_hash;
    v_expect := r.chain_seq + 1;
    v_last := r;
  END LOOP;

  IF v_events = 0 AND p_manifest IS NULL THEN
    check_name := 'chain'; outcome := 'could_not_verify';
    detail := format('no audit events for %s', p_chain);
    RETURN NEXT; RETURN;
  END IF;

  -- Rows of this lot that have no audit event (inserted with triggers off, or copied in).
  FOR r IN
    SELECT 'batch.lot' AS t, l.lot_id AS k FROM batch.lot l WHERE l.lot_id = p_chain
    UNION ALL SELECT 'batch.entry', e.entry_id::text FROM batch.entry e WHERE e.lot_id = p_chain
    UNION ALL SELECT 'batch.signature', s.signature_id::text FROM batch.signature s WHERE s.lot_id = p_chain
  LOOP
    IF NOT EXISTS (SELECT 1 FROM audit.event ev WHERE ev.row_table = r.t AND ev.row_key = r.k) THEN
      check_name := format('%s %s', r.t, r.k); outcome := 'anomaly_detected';
      detail := 'row has no audit event';
      RETURN NEXT; v_problems := v_problems + 1;
    END IF;
  END LOOP;

  -- Signature/record linking: each signature still matches what it signed.
  FOR r IN
    SELECT s.*, ev.chain_seq AS sig_seq
      FROM batch.signature s
      LEFT JOIN audit.event ev ON ev.row_table = 'batch.signature' AND ev.row_key = s.signature_id::text
     WHERE s.lot_id = p_chain
  LOOP
    IF r.target_kind = 'entry' THEN
      v_cur := audit.current_row_digest('batch.entry', r.target_entry_id::text);
    ELSIF r.sig_seq IS NOT NULL THEN
      v_cur := canon.sha256_hex(audit.snapshot_text(p_chain, r.sig_seq - 1));
    ELSE
      v_cur := NULL;
    END IF;
    IF v_cur IS DISTINCT FROM r.signed_digest THEN
      check_name := format('signature %s', r.signature_id); outcome := 'anomaly_detected';
      detail := format('%s signature by %s no longer matches the content it signed', r.meaning, r.printed_name);
      RETURN NEXT; v_problems := v_problems + 1;
    END IF;
  END LOOP;

  -- External anchor: chain head and row counts recorded outside the database.
  IF p_manifest IS NOT NULL THEN
    m := p_manifest -> 'chains' -> p_chain;
    IF m IS NULL THEN
      check_name := 'manifest'; outcome := 'could_not_verify';
      detail := format('chain %s is not covered by the manifest', p_chain);
      RETURN NEXT; v_problems := v_problems + 1;
    ELSE
      IF (m ->> 'head_seq')::bigint IS DISTINCT FROM v_last.chain_seq
         OR (m ->> 'head_hash') IS DISTINCT FROM v_last.event_hash THEN
        check_name := 'manifest'; outcome := 'anomaly_detected';
        detail := format('chain head is seq %s %s; the manifest recorded seq %s %s',
                         coalesce(v_last.chain_seq::text, 'none'), coalesce(left(v_last.event_hash, 12), ''),
                         m ->> 'head_seq', left(m ->> 'head_hash', 12));
        RETURN NEXT; v_problems := v_problems + 1;
      END IF;
      IF (m ->> 'entries')::bigint IS DISTINCT FROM (SELECT count(*) FROM batch.entry WHERE lot_id = p_chain)
         OR (m ->> 'signatures')::bigint IS DISTINCT FROM (SELECT count(*) FROM batch.signature WHERE lot_id = p_chain) THEN
        check_name := 'manifest'; outcome := 'anomaly_detected';
        detail := format('%s entries and %s signatures; the manifest recorded %s and %s',
                         (SELECT count(*) FROM batch.entry WHERE lot_id = p_chain),
                         (SELECT count(*) FROM batch.signature WHERE lot_id = p_chain),
                         m ->> 'entries', m ->> 'signatures');
        RETURN NEXT; v_problems := v_problems + 1;
      END IF;
    END IF;
  END IF;

  IF v_problems = 0 THEN
    check_name := 'chain'; outcome := 'verified';
    detail := format('%s events, head seq %s %s%s', v_events, v_last.chain_seq, left(v_last.event_hash, 12),
                     CASE WHEN p_manifest IS NULL THEN ', internal checks only (no external manifest)'
                          ELSE ', matches the external manifest' END);
    RETURN NEXT;
  END IF;
END $$;

CREATE FUNCTION audit.outcome_of(p_outcomes text[]) RETURNS text
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
  SELECT CASE WHEN 'anomaly_detected' = ANY (p_outcomes) THEN 'anomaly_detected'
              WHEN 'could_not_verify' = ANY (p_outcomes) OR cardinality(p_outcomes) = 0 THEN 'could_not_verify'
              ELSE 'verified' END
$$;

CREATE FUNCTION audit.verify_outcome(p_chain text, p_manifest jsonb DEFAULT NULL) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT audit.outcome_of(coalesce(array_agg(v.outcome), '{}'))
    FROM audit.verify_chain(p_chain, p_manifest) v
$$;

-- Manifest: what must be kept outside the database (a file here; a locked bucket in production).
CREATE FUNCTION audit.manifest() RETURNS jsonb
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT jsonb_build_object(
    'canon_version', 'canon_v1',
    'taken_at', canon.v1_ts(clock_timestamp()),
    'database', current_database(),
    'chains', coalesce((
      SELECT jsonb_object_agg(h.chain_id, jsonb_build_object(
               'head_seq', h.head_seq,
               'head_hash', h.head_hash,
               'events', (SELECT count(*) FROM audit.event ev WHERE ev.chain_id = h.chain_id),
               'entries', (SELECT count(*) FROM batch.entry e WHERE e.lot_id = h.chain_id),
               'signatures', (SELECT count(*) FROM batch.signature s WHERE s.lot_id = h.chain_id)))
        FROM audit.chain_head h), '{}'::jsonb),
    'tables', jsonb_build_object(
      'batch.person', (SELECT count(*) FROM batch.person),
      'batch.lot', (SELECT count(*) FROM batch.lot),
      'batch.entry', (SELECT count(*) FROM batch.entry),
      'batch.signature', (SELECT count(*) FROM batch.signature),
      'audit.event', (SELECT count(*) FROM audit.event)))
$$;

-- Every chain in the database or in the manifest, plus whole-table counts.
CREATE FUNCTION audit.verify_all(p_manifest jsonb DEFAULT NULL)
RETURNS TABLE (chain_id text, outcome text, detail text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE c text; t text;
BEGIN
  FOR c IN SELECT h.chain_id FROM audit.chain_head h
           UNION SELECT jsonb_object_keys(coalesce(p_manifest -> 'chains', '{}'::jsonb))
           ORDER BY 1 LOOP
    chain_id := c;
    IF NOT EXISTS (SELECT 1 FROM audit.chain_head h WHERE h.chain_id = c) THEN
      outcome := 'anomaly_detected'; detail := 'chain recorded in the manifest is missing from the database';
    ELSE
      outcome := audit.verify_outcome(c, p_manifest);
      detail := (SELECT string_agg(v.check_name || ': ' || v.detail, '; ') FROM audit.verify_chain(c, p_manifest) v);
    END IF;
    RETURN NEXT;
  END LOOP;
  IF p_manifest IS NOT NULL THEN
    FOR t IN SELECT jsonb_object_keys(p_manifest -> 'tables') LOOP
      IF (p_manifest -> 'tables' ->> t)::bigint IS DISTINCT FROM (audit.manifest() -> 'tables' ->> t)::bigint THEN
        chain_id := '(table ' || t || ')'; outcome := 'anomaly_detected';
        detail := format('%s rows; the manifest recorded %s', audit.manifest() -> 'tables' ->> t, p_manifest -> 'tables' ->> t);
        RETURN NEXT;
      END IF;
    END LOOP;
  END IF;
END $$;

-- Human-readable copy of one lot's record: content, corrections, signatures with printed name,
-- date and time (UTC) and meaning, and the integrity outcome at the time of export.
CREATE FUNCTION batch.export_lot(p_lot text) RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  l batch.lot;
  r record;
  out text;
  nl text := chr(10);
BEGIN
  SELECT * INTO l FROM batch.lot WHERE lot_id = p_lot;
  IF NOT FOUND THEN RETURN NULL; END IF;
  out := 'BATCH PRODUCTION RECORD - SYNTHETIC DATA, ILLUSTRATION ONLY' || nl
      || format('Lot: %s | Product: %s | Master record: %s', l.lot_id, l.product_name, l.master_record_ref) || nl
      || format('Opened: %s by %s [%s]', canon.v1_ts(l.opened_at),
                (SELECT printed_name FROM batch.person WHERE person_id = l.opened_by), l.opened_by) || nl
      || format('Status: %s', batch.lot_status(p_lot)) || nl
      || 'Times are database server time, UTC.' || nl || nl
      || 'ENTRIES' || nl;
  FOR r IN SELECT e.*, p.printed_name,
                  (SELECT c.entry_id FROM batch.entry c WHERE c.supersedes_entry_id = e.entry_id) AS superseded_by
             FROM batch.entry e JOIN batch.person p ON p.person_id = e.performed_by
            WHERE e.lot_id = p_lot ORDER BY e.entry_id LOOP
    out := out || format('entry #%s | %s | %s | %s | performed by %s [%s] | %s',
                         r.entry_id, r.step_code, r.field_name,
                         concat_ws(' ', r.value_text, r.value_num::text, r.unit,
                                   CASE WHEN r.duration IS NOT NULL THEN to_char(r.duration, 'HH24:MI:SS') END),
                         r.printed_name, r.performed_by, canon.v1_ts(r.performed_at))
        || CASE WHEN r.superseded_by IS NOT NULL THEN format(' | SUPERSEDED by entry #%s', r.superseded_by) ELSE '' END
        || nl;
    IF r.supersedes_entry_id IS NOT NULL THEN
      out := out || format('    corrects entry #%s, reason: %s', r.supersedes_entry_id, r.correction_reason) || nl;
    END IF;
  END LOOP;
  out := out || nl || 'SIGNATURES' || nl;
  FOR r IN SELECT * FROM batch.signature WHERE lot_id = p_lot ORDER BY signature_id LOOP
    out := out || format('signature #%s | %s | %s | %s [%s] | %s | bound to sha256 %s',
                         r.signature_id, r.meaning,
                         CASE WHEN r.target_kind = 'entry' THEN 'entry #' || r.target_entry_id ELSE 'lot record' END,
                         r.printed_name, r.signer_person_id, canon.v1_ts(r.signed_at), r.signed_digest) || nl;
  END LOOP;
  out := out || nl || format('Integrity at export (internal checks): %s', audit.verify_outcome(p_lot)) || nl;
  RETURN out;
END $$;

-- Grants. lab_app: SELECT on records (not credentials, not audit internals), EXECUTE on the API.
GRANT USAGE ON SCHEMA batch, audit TO lab_app;
GRANT SELECT ON batch.person, batch.lot, batch.entry, batch.signature TO lab_app;
GRANT SELECT ON audit.event TO lab_app;
GRANT EXECUTE ON FUNCTION
  batch.open_lot(text, text, text, text, text),
  batch.record_entry(text, text, text, text, text, text, numeric, text, interval),
  batch.correct_entry(text, text, bigint, text, numeric, text, interval, text),
  batch.sign_entry(text, text, bigint, text),
  batch.sign_lot(text, text, text, text, text),
  batch.entry_digest(bigint),
  batch.lot_digest(text),
  batch.lot_status(text),
  batch.export_lot(text),
  audit.verify_chain(text, jsonb),
  audit.verify_outcome(text, jsonb),
  audit.verify_all(jsonb)
TO lab_app;
