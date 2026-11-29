-- 003: business rules in PL/pgSQL. The application calls these functions; it has no write
-- privilege on any table. Every function is SECURITY DEFINER with a fixed search_path.
SET ROLE lab_owner;

-- Error codes raised by the rules:
--   LB001 append-only violation          LB002 authentication failed
--   LB003 business rule refused          LB004 signed content does not match
--   LB005 correction refused             LB006 write outside the API (tg_guard)
--
-- Concurrency: every function that writes to a lot first locks the lot's chain head row
-- (batch.lock_lot), then checks its rules and computes digests. Two writers to one lot are
-- serialised before any rule is read, so a rule is never checked against a state that another
-- transaction is about to change (tests/pgtap/URS-21_concurrent_rules.sql).

-- Both identification components are checked on every call (no session shortcut).
-- SIMULATION ONLY: a password passed as a SQL argument can surface in pg_stat_activity, in
-- statement logs and in database audit logs. In production, identity is checked by an identity
-- provider outside the database, never by a password given to a PostgreSQL function.
CREATE FUNCTION batch.authenticate(p_user text, p_password text) RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_person text;
BEGIN
  SELECT c.person_id INTO v_person
    FROM batch.credential c
   WHERE c.user_id = p_user AND c.active
     AND p_password IS NOT NULL
     AND c.secret_hash = ext.crypt(p_password, c.secret_hash);
  IF v_person IS NULL THEN
    RAISE EXCEPTION 'authentication failed' USING ERRCODE = 'LB002';
  END IF;
  RETURN v_person;
END $$;

-- Lock the lot's chain head for the rest of the transaction. The row exists from open_lot on.
CREATE FUNCTION batch.lock_lot(p_lot text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM 1 FROM audit.chain_head WHERE chain_id = p_lot FOR UPDATE;
  IF NOT FOUND OR NOT EXISTS (SELECT 1 FROM batch.lot WHERE lot_id = p_lot) THEN
    RAISE EXCEPTION 'unknown lot %', p_lot USING ERRCODE = 'LB003';
  END IF;
END $$;

CREATE FUNCTION batch.is_superseded(p_entry bigint) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM batch.entry WHERE supersedes_entry_id = p_entry)
$$;

CREATE FUNCTION batch.lot_decided(p_lot text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM batch.signature
                  WHERE lot_id = p_lot AND meaning IN ('approved for release', 'rejected'))
$$;

-- Current digest of one audited row, recomputed from its content. NULL if the row is missing.
CREATE FUNCTION audit.current_row_digest(p_table text, p_key text) RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE v text;
BEGIN
  IF p_table = 'batch.lot' THEN
    SELECT canon.sha256_hex(canon.v1_lot(l)) INTO v FROM batch.lot l WHERE l.lot_id = p_key;
  ELSIF p_table = 'batch.entry' THEN
    SELECT canon.sha256_hex(canon.v1_entry(e)) INTO v FROM batch.entry e WHERE e.entry_id = p_key::bigint;
  ELSIF p_table = 'batch.signature' THEN
    SELECT canon.sha256_hex(canon.v1_signature(s)) INTO v FROM batch.signature s WHERE s.signature_id = p_key::bigint;
  ELSIF p_table = 'batch.person' THEN
    SELECT canon.sha256_hex(canon.v1_person(p)) INTO v FROM batch.person p WHERE p.person_id = p_key;
  ELSIF p_table = 'batch.credential' THEN
    SELECT canon.sha256_hex(canon.v1_credential(c)) INTO v FROM batch.credential c WHERE c.user_id = p_key;
  END IF;
  RETURN v;
END $$;

-- Snapshot of a lot's record as of a chain position: every audited row up to p_upto_seq,
-- with its recomputed digest. A lot-level signature is bound to this snapshot.
CREATE FUNCTION audit.snapshot_text(p_lot text, p_upto_seq bigint) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT 'canon_v1' || chr(10)
      || 'table=batch.lot_snapshot' || chr(10)
      || 'lot_id=' || canon.v1_text(p_lot) || chr(10)
      || 'upto_chain_seq=' || canon.v1_int(p_upto_seq) || chr(10)
      || coalesce(string_agg('item=' || ev.chain_seq || ':' || ev.row_table || ':' || ev.row_key || ':'
                             || canon.v1_text(audit.current_row_digest(ev.row_table, ev.row_key)) || chr(10),
                             '' ORDER BY ev.chain_seq), '')
    FROM audit.event ev
   WHERE ev.chain_id = p_lot AND ev.chain_seq <= p_upto_seq
$$;

-- What the signer is shown before signing a lot: the digest of the record as it stands now.
CREATE FUNCTION batch.lot_digest(p_lot text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT canon.sha256_hex(audit.snapshot_text(p_lot,
           (SELECT head_seq FROM audit.chain_head WHERE chain_id = p_lot)))
$$;

-- What the signer is shown before verifying an entry.
CREATE FUNCTION batch.entry_digest(p_entry bigint) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT row_digest FROM batch.entry WHERE entry_id = p_entry
$$;

-- One condition, used by the release rule and by the status: the latest quality review covers
-- the record as it stands (after it, nothing but lot-level signatures).
CREATE FUNCTION batch.review_covers_current(p_lot text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH review AS (
    SELECT max(ev.chain_seq) AS seq
      FROM batch.signature s
      JOIN audit.event ev ON ev.row_table = 'batch.signature' AND ev.row_key = s.signature_id::text
     WHERE s.lot_id = p_lot AND s.meaning = 'reviewed')
  SELECT (SELECT seq FROM review) IS NOT NULL
     AND NOT EXISTS (
       SELECT 1 FROM audit.event ev
        WHERE ev.chain_id = p_lot AND ev.chain_seq > (SELECT seq FROM review)
          AND (ev.row_table = 'batch.entry'
               OR EXISTS (SELECT 1 FROM batch.signature s2
                           WHERE ev.row_table = 'batch.signature' AND s2.signature_id = ev.row_key::bigint
                             AND s2.target_kind = 'entry')))
$$;

CREATE FUNCTION batch.open_lot(p_user text, p_password text, p_lot text, p_product text,
                               p_master_record text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_person text := batch.authenticate(p_user, p_password);
BEGIN
  -- No lock to take: the lot's primary key serialises two openings of the same lot.
  INSERT INTO batch.lot (lot_id, product_name, master_record_ref, opened_by, opened_by_name, opened_at,
                         row_digest, canon_version)
  VALUES (p_lot, p_product, p_master_record, v_person, '', clock_timestamp(), '', '');
  RETURN p_lot;
END $$;

CREATE FUNCTION batch.record_entry(p_user text, p_password text, p_lot text, p_step text, p_field text,
                                   p_value_text text, p_value_num numeric, p_unit text,
                                   p_duration interval) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_person text := batch.authenticate(p_user, p_password);
  v_id bigint;
BEGIN
  PERFORM batch.lock_lot(p_lot);
  IF batch.lot_decided(p_lot) THEN
    RAISE EXCEPTION 'lot % already has a release decision; it takes no new entries', p_lot USING ERRCODE = 'LB003';
  END IF;
  INSERT INTO batch.entry (lot_id, step_code, field_name, value_text, value_num, unit, duration,
                           performed_by, performed_by_name, performed_at, row_digest, canon_version)
  VALUES (p_lot, p_step, p_field, p_value_text, p_value_num, p_unit, p_duration,
          v_person, '', clock_timestamp(), '', '')
  RETURNING entry_id INTO v_id;
  RETURN v_id;
END $$;

-- A correction is a new entry that cites the one it replaces and says why.
CREATE FUNCTION batch.correct_entry(p_user text, p_password text, p_entry bigint,
                                    p_value_text text, p_value_num numeric, p_unit text,
                                    p_duration interval, p_reason text) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_person text := batch.authenticate(p_user, p_password);
  v_lot text;
  o batch.entry;
  v_id bigint;
BEGIN
  IF p_reason IS NULL OR p_reason !~ '[[:alnum:]]' THEN
    RAISE EXCEPTION 'a correction needs a reason (a letter or a digit, not spaces alone)' USING ERRCODE = 'LB005';
  END IF;
  SELECT lot_id INTO v_lot FROM batch.entry WHERE entry_id = p_entry;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'unknown entry %', p_entry USING ERRCODE = 'LB005';
  END IF;
  PERFORM batch.lock_lot(v_lot);
  -- Read again under the lock: a concurrent correction may have committed meanwhile.
  SELECT * INTO o FROM batch.entry WHERE entry_id = p_entry;
  IF batch.is_superseded(p_entry) THEN
    RAISE EXCEPTION 'entry % has already been corrected; correct the latest entry', p_entry USING ERRCODE = 'LB005';
  END IF;
  IF batch.lot_decided(o.lot_id) THEN
    RAISE EXCEPTION 'lot % already has a release decision', o.lot_id USING ERRCODE = 'LB005';
  END IF;
  INSERT INTO batch.entry (lot_id, step_code, field_name, value_text, value_num, unit, duration,
                           performed_by, performed_by_name, performed_at, supersedes_entry_id,
                           correction_reason, row_digest, canon_version)
  VALUES (o.lot_id, o.step_code, o.field_name, p_value_text, p_value_num, p_unit, p_duration,
          v_person, '', clock_timestamp(), p_entry, p_reason, '', '')
  RETURNING entry_id INTO v_id;
  RETURN v_id;
END $$;

-- Second-person verification of an entry (e.g. a weighing). The caller passes the digest the
-- signer was shown; if the stored content differs, nothing is signed.
CREATE FUNCTION batch.sign_entry(p_user text, p_password text, p_entry bigint,
                                 p_expected_digest text) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_person text := batch.authenticate(p_user, p_password);
  v_lot text;
  e batch.entry;
  v_now text;
  v_id bigint;
BEGIN
  SELECT lot_id INTO v_lot FROM batch.entry WHERE entry_id = p_entry;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'unknown entry %', p_entry USING ERRCODE = 'LB003';
  END IF;
  PERFORM batch.lock_lot(v_lot);
  SELECT * INTO e FROM batch.entry WHERE entry_id = p_entry;
  v_now := canon.sha256_hex(canon.v1_entry(e));
  IF v_now <> e.row_digest OR p_expected_digest IS DISTINCT FROM v_now THEN
    RAISE EXCEPTION 'the content shown to the signer does not match entry %', p_entry USING ERRCODE = 'LB004';
  END IF;
  IF batch.is_superseded(p_entry) THEN
    RAISE EXCEPTION 'entry % has been corrected; sign the correction', p_entry USING ERRCODE = 'LB003';
  END IF;
  IF batch.lot_decided(e.lot_id) THEN
    RAISE EXCEPTION 'lot % already has a release decision', e.lot_id USING ERRCODE = 'LB003';
  END IF;
  IF e.performed_by = v_person THEN
    RAISE EXCEPTION 'the person who performed entry % cannot verify it', p_entry USING ERRCODE = 'LB003';
  END IF;
  INSERT INTO batch.signature (lot_id, target_kind, target_entry_id, signer_person_id, printed_name, meaning,
                               signed_at, signed_digest, auth_components, auth_user_id, row_digest, canon_version)
  VALUES (e.lot_id, 'entry', p_entry, v_person, '', 'verified',
          clock_timestamp(), v_now, 'user_id+password', p_user, '', '')
  RETURNING signature_id INTO v_id;
  RETURN v_id;
END $$;

-- Lot-level signatures by quality control: 'reviewed', then 'approved for release' or 'rejected'.
-- URS-08 (a rule chosen for this lab): the reviewer and the releaser must be quality personnel
-- and must not be a person who performed any entry of the lot. Persons are compared, not accounts.
CREATE FUNCTION batch.sign_lot(p_user text, p_password text, p_lot text, p_meaning text,
                               p_expected_digest text) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_person text := batch.authenticate(p_user, p_password);
  p batch.person;
  v_now text;
  v_id bigint;
BEGIN
  IF p_meaning NOT IN ('reviewed', 'approved for release', 'rejected') THEN
    RAISE EXCEPTION 'meaning % is not a lot-level signature', p_meaning USING ERRCODE = 'LB003';
  END IF;
  PERFORM batch.lock_lot(p_lot);
  SELECT * INTO p FROM batch.person WHERE person_id = v_person;
  IF NOT p.is_quality THEN
    RAISE EXCEPTION 'only quality control personnel can sign a lot as %', p_meaning USING ERRCODE = 'LB003';
  END IF;
  IF EXISTS (SELECT 1 FROM batch.entry WHERE lot_id = p_lot AND performed_by = v_person) THEN
    RAISE EXCEPTION 'URS-08: % performed entries of lot % and cannot sign it as %',
                    p.printed_name, p_lot, p_meaning USING ERRCODE = 'LB003';
  END IF;
  IF batch.lot_decided(p_lot) THEN
    RAISE EXCEPTION 'lot % already has a release decision', p_lot USING ERRCODE = 'LB003';
  END IF;
  v_now := batch.lot_digest(p_lot);
  IF p_expected_digest IS DISTINCT FROM v_now THEN
    RAISE EXCEPTION 'the record shown to the signer is not the current record of lot %', p_lot USING ERRCODE = 'LB004';
  END IF;

  IF p_meaning = 'reviewed' THEN
    IF EXISTS (SELECT 1 FROM batch.entry e
                WHERE e.lot_id = p_lot AND e.step_code = 'WEIGH' AND NOT batch.is_superseded(e.entry_id)
                  AND NOT EXISTS (SELECT 1 FROM batch.signature s
                                   WHERE s.target_entry_id = e.entry_id AND s.meaning = 'verified')) THEN
      RAISE EXCEPTION 'every weighing of lot % needs a second-person verification before review', p_lot
        USING ERRCODE = 'LB003';
    END IF;
  ELSIF NOT batch.review_covers_current(p_lot) THEN
    RAISE EXCEPTION 'lot % has no quality review of its current record', p_lot USING ERRCODE = 'LB003';
  END IF;

  INSERT INTO batch.signature (lot_id, target_kind, target_entry_id, signer_person_id, printed_name, meaning,
                               signed_at, signed_digest, auth_components, auth_user_id, row_digest, canon_version)
  VALUES (p_lot, 'lot', NULL, v_person, '', p_meaning, clock_timestamp(), v_now,
          'user_id+password', p_user, '', '')
  RETURNING signature_id INTO v_id;
  RETURN v_id;
END $$;

-- 'review required': a review exists but the record changed after it (same condition as release).
CREATE FUNCTION batch.lot_status(p_lot text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT CASE
    WHEN EXISTS (SELECT 1 FROM batch.signature WHERE lot_id = p_lot AND meaning = 'approved for release') THEN 'released'
    WHEN EXISTS (SELECT 1 FROM batch.signature WHERE lot_id = p_lot AND meaning = 'rejected') THEN 'rejected'
    WHEN batch.review_covers_current(p_lot) THEN 'reviewed'
    WHEN EXISTS (SELECT 1 FROM batch.signature WHERE lot_id = p_lot AND meaning = 'reviewed') THEN 'review required'
    WHEN EXISTS (SELECT 1 FROM batch.lot WHERE lot_id = p_lot) THEN 'open'
  END
$$;
