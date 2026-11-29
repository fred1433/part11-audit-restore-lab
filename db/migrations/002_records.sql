-- 002: append-only records, canonical row forms, audit trail written by the database.
SET ROLE lab_owner;

CREATE TABLE batch.person (
  person_id    text PRIMARY KEY CHECK (person_id ~ '^[A-Z0-9-]+$'),
  printed_name text NOT NULL CHECK (printed_name ~ '[[:alnum:]]'),
  is_quality   boolean NOT NULL DEFAULT false   -- quality control personnel
);

-- Simulated identification components: a user ID and a password, stored as a bcrypt hash.
-- A person may hold several user IDs; rules compare persons, not accounts.
-- This table changes (deactivation, password reset) but rows are never deleted. Every INSERT on
-- batch.person and every INSERT or UPDATE here appends an event to the 'identities' chain.
CREATE TABLE batch.credential (
  user_id     text PRIMARY KEY,
  person_id   text NOT NULL REFERENCES batch.person,
  secret_hash text NOT NULL CHECK (secret_hash LIKE '$2a$%'),
  active      boolean NOT NULL DEFAULT true
);

-- Printed names are copied into the records when written (opened_by_name, performed_by_name,
-- and printed_name on signatures): renaming a person later does not change what a record says.
CREATE TABLE batch.lot (
  lot_id            text PRIMARY KEY CHECK (lot_id ~ '^[A-Z0-9-]+$'),
  product_name      text NOT NULL,
  master_record_ref text NOT NULL,
  opened_by         text NOT NULL REFERENCES batch.person,
  opened_by_name    text NOT NULL,
  opened_at         timestamptz NOT NULL,
  row_digest        text NOT NULL,
  canon_version     text NOT NULL
);

CREATE TABLE batch.entry (
  entry_id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  lot_id              text NOT NULL REFERENCES batch.lot,
  step_code           text NOT NULL CHECK (step_code ~ '^[A-Z_]+$'),
  field_name          text NOT NULL CHECK (field_name ~ '[[:alnum:]]'),
  value_text          text,
  value_num           numeric,
  unit                text,
  duration            interval CHECK (duration >= interval '0'),
  performed_by        text NOT NULL REFERENCES batch.person,
  performed_by_name   text NOT NULL,
  performed_at        timestamptz NOT NULL,
  supersedes_entry_id bigint REFERENCES batch.entry,
  correction_reason   text,
  row_digest          text NOT NULL,
  canon_version       text NOT NULL,
  CONSTRAINT correction_has_reason CHECK ((supersedes_entry_id IS NULL) = (correction_reason IS NULL)),
  -- a reason must hold a letter or a digit: spaces alone (no-break spaces included) are refused
  CONSTRAINT reason_not_blank CHECK (correction_reason IS NULL OR correction_reason ~ '[[:alnum:]]'),
  CONSTRAINT has_a_value CHECK (num_nonnulls(value_text, value_num, duration) >= 1)
);
CREATE UNIQUE INDEX entry_superseded_once ON batch.entry (supersedes_entry_id)
  WHERE supersedes_entry_id IS NOT NULL;
CREATE INDEX entry_lot ON batch.entry (lot_id);

CREATE TABLE batch.signature (
  signature_id     bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  lot_id           text NOT NULL REFERENCES batch.lot,
  target_kind      text NOT NULL CHECK (target_kind IN ('entry', 'lot')),
  target_entry_id  bigint REFERENCES batch.entry,
  signer_person_id text NOT NULL REFERENCES batch.person,
  printed_name     text NOT NULL,
  meaning          text NOT NULL CHECK (meaning IN ('verified', 'reviewed', 'approved for release', 'rejected')),
  signed_at        timestamptz NOT NULL,
  signed_digest    text NOT NULL CHECK (signed_digest ~ '^[0-9a-f]{64}$'),
  auth_components  text NOT NULL,
  auth_user_id     text NOT NULL,          -- the user ID whose password was checked for this signing
  row_digest       text NOT NULL,
  canon_version    text NOT NULL,
  CHECK ((target_kind = 'entry') = (target_entry_id IS NOT NULL)),
  CHECK ((target_kind = 'entry') = (meaning = 'verified'))
);
CREATE UNIQUE INDEX one_release_decision ON batch.signature (lot_id)
  WHERE meaning IN ('approved for release', 'rejected');
CREATE INDEX signature_lot ON batch.signature (lot_id);

-- Audit trail: one hash chain per lot, and one for identities (audit.identity_chain()). chain_head
-- is the locked pointer that serialises every write to a chain (the API locks a lot's head first,
-- before checking any rule).
CREATE TABLE audit.chain_head (
  chain_id  text PRIMARY KEY,
  head_seq  bigint NOT NULL,
  head_hash text
);

CREATE TABLE audit.event (
  event_id      bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  chain_id      text NOT NULL,
  chain_seq     bigint NOT NULL CHECK (chain_seq >= 1),
  row_table     text NOT NULL,
  row_key       text NOT NULL,
  row_digest    text NOT NULL,
  prev_hash     text,
  recorded_at   timestamptz NOT NULL,
  db_session    text NOT NULL,          -- session_user: the login role, not a role set with SET ROLE
  event_hash    text NOT NULL,
  canon_version text NOT NULL,
  UNIQUE (chain_id, chain_seq)
);
-- A record row has one event. An identity row has one event per change.
CREATE UNIQUE INDEX event_row_once ON audit.event (row_table, row_key) WHERE chain_id <> 'identities';

-- Canonical row forms (canon/canon_v1.md). Field order is part of the specification.
CREATE FUNCTION canon.v1_lot(l batch.lot) RETURNS text
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
  SELECT 'canon_v1' || chr(10)
      || 'table=batch.lot' || chr(10)
      || 'lot_id=' || canon.v1_text(l.lot_id) || chr(10)
      || 'product_name=' || canon.v1_text(l.product_name) || chr(10)
      || 'master_record_ref=' || canon.v1_text(l.master_record_ref) || chr(10)
      || 'opened_by=' || canon.v1_text(l.opened_by) || chr(10)
      || 'opened_by_name=' || canon.v1_text(l.opened_by_name) || chr(10)
      || 'opened_at=' || canon.v1_ts(l.opened_at) || chr(10)
$$;

CREATE FUNCTION canon.v1_entry(e batch.entry) RETURNS text
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
  SELECT 'canon_v1' || chr(10)
      || 'table=batch.entry' || chr(10)
      || 'entry_id=' || canon.v1_int(e.entry_id) || chr(10)
      || 'lot_id=' || canon.v1_text(e.lot_id) || chr(10)
      || 'step_code=' || canon.v1_text(e.step_code) || chr(10)
      || 'field_name=' || canon.v1_text(e.field_name) || chr(10)
      || 'value_text=' || canon.v1_text(e.value_text) || chr(10)
      || 'value_num=' || canon.v1_num(e.value_num) || chr(10)
      || 'unit=' || canon.v1_text(e.unit) || chr(10)
      || 'duration=' || canon.v1_interval(e.duration) || chr(10)
      || 'performed_by=' || canon.v1_text(e.performed_by) || chr(10)
      || 'performed_by_name=' || canon.v1_text(e.performed_by_name) || chr(10)
      || 'performed_at=' || canon.v1_ts(e.performed_at) || chr(10)
      || 'supersedes_entry_id=' || canon.v1_int(e.supersedes_entry_id) || chr(10)
      || 'correction_reason=' || canon.v1_text(e.correction_reason) || chr(10)
$$;

CREATE FUNCTION canon.v1_signature(s batch.signature) RETURNS text
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
  SELECT 'canon_v1' || chr(10)
      || 'table=batch.signature' || chr(10)
      || 'signature_id=' || canon.v1_int(s.signature_id) || chr(10)
      || 'lot_id=' || canon.v1_text(s.lot_id) || chr(10)
      || 'target_kind=' || canon.v1_text(s.target_kind) || chr(10)
      || 'target_entry_id=' || canon.v1_int(s.target_entry_id) || chr(10)
      || 'signer_person_id=' || canon.v1_text(s.signer_person_id) || chr(10)
      || 'printed_name=' || canon.v1_text(s.printed_name) || chr(10)
      || 'meaning=' || canon.v1_text(s.meaning) || chr(10)
      || 'signed_at=' || canon.v1_ts(s.signed_at) || chr(10)
      || 'signed_digest=' || canon.v1_text(s.signed_digest) || chr(10)
      || 'auth_components=' || canon.v1_text(s.auth_components) || chr(10)
      || 'auth_user_id=' || canon.v1_text(s.auth_user_id) || chr(10)
$$;

CREATE FUNCTION canon.v1_event(p_chain text, p_seq bigint, p_table text, p_key text, p_digest text,
                               p_prev text, p_at timestamptz, p_session text) RETURNS text
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
  SELECT 'canon_v1' || chr(10)
      || 'table=audit.event' || chr(10)
      || 'chain_id=' || canon.v1_text(p_chain) || chr(10)
      || 'chain_seq=' || canon.v1_int(p_seq) || chr(10)
      || 'row_table=' || canon.v1_text(p_table) || chr(10)
      || 'row_key=' || canon.v1_text(p_key) || chr(10)
      || 'row_digest=' || canon.v1_text(p_digest) || chr(10)
      || 'prev_hash=' || canon.v1_text(p_prev) || chr(10)
      || 'recorded_at=' || canon.v1_ts(p_at) || chr(10)
      || 'db_session=' || canon.v1_text(p_session) || chr(10)
$$;

-- Reference rows (people, user IDs, migration ledger): anchored in the manifest by a set digest;
-- people and user IDs are also chained, one event per change ('identities').
CREATE FUNCTION canon.v1_person(p batch.person) RETURNS text
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
  SELECT 'canon_v1' || chr(10)
      || 'table=batch.person' || chr(10)
      || 'person_id=' || canon.v1_text(p.person_id) || chr(10)
      || 'printed_name=' || canon.v1_text(p.printed_name) || chr(10)
      || 'is_quality=' || canon.v1_bool(p.is_quality) || chr(10)
$$;

CREATE FUNCTION canon.v1_credential(c batch.credential) RETURNS text
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
  SELECT 'canon_v1' || chr(10)
      || 'table=batch.credential' || chr(10)
      || 'user_id=' || canon.v1_text(c.user_id) || chr(10)
      || 'person_id=' || canon.v1_text(c.person_id) || chr(10)
      || 'secret_hash=' || canon.v1_text(c.secret_hash) || chr(10)
      || 'active=' || canon.v1_bool(c.active) || chr(10)
$$;

CREATE FUNCTION canon.v1_schema_migration(m ops.schema_migration) RETURNS text
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
  SELECT 'canon_v1' || chr(10)
      || 'table=ops.schema_migration' || chr(10)
      || 'version=' || canon.v1_text(m.version) || chr(10)
      || 'file_sha256=' || canon.v1_text(m.file_sha256) || chr(10)
      || 'applied_at=' || canon.v1_ts(m.applied_at) || chr(10)
      || 'applied_by=' || canon.v1_text(m.applied_by) || chr(10)
$$;

-- Append one event to a lot's chain. The head row is locked FOR UPDATE (the API functions have
-- already locked it), so two transactions writing to the same lot are serialised.
CREATE FUNCTION audit.append(p_chain text, p_table text, p_key text, p_digest text) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  h audit.chain_head;
  v_seq bigint;
  v_at timestamptz;
  v_hash text;
BEGIN
  INSERT INTO audit.chain_head (chain_id, head_seq, head_hash) VALUES (p_chain, 0, NULL)
    ON CONFLICT (chain_id) DO NOTHING;
  SELECT * INTO h FROM audit.chain_head WHERE chain_id = p_chain FOR UPDATE;
  v_seq := h.head_seq + 1;
  v_at := clock_timestamp();   -- taken after the lock, so time order follows chain order
  v_hash := canon.sha256_hex(canon.v1_event(p_chain, v_seq, p_table, p_key, p_digest,
                                            h.head_hash, v_at, session_user::text));
  INSERT INTO audit.event (chain_id, chain_seq, row_table, row_key, row_digest, prev_hash,
                           recorded_at, db_session, event_hash, canon_version)
  VALUES (p_chain, v_seq, p_table, p_key, p_digest, h.head_hash, v_at, session_user, v_hash, 'canon_v1');
  UPDATE audit.chain_head SET head_seq = v_seq, head_hash = v_hash WHERE chain_id = p_chain;
  RETURN v_seq;
END $$;

-- BEFORE INSERT (and UPDATE on chain_head). What it checks is the login role of the session
-- (session_user): a record, signature, event or chain head move is refused unless the session
-- logged in as the application login. It does not check that the write came through an API
-- function. So the owner (the migration login after SET ROLE) and a superuser session are
-- refused (LB006), but two paths write as the application and pass, both tested in
-- tests/pgtap/URS-22_writes_outside_api.sql: a superuser that sets its session authorization to
-- lab_app and calls a function of its own, and a migrator that replaces an API function, which
-- the application then calls. A role that can disable this trigger can also write; the verifier
-- then flags the event's session, or the row without an event.
-- Events and the head of the identity chain are written only from inside the identity trigger
-- (trigger depth 2), by whatever session changed the identity.
CREATE FUNCTION batch.tg_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF TG_TABLE_NAME IN ('event', 'chain_head') THEN
    IF to_jsonb(NEW) ->> 'chain_id' = audit.identity_chain() THEN
      IF pg_trigger_depth() < 2 THEN
        RAISE EXCEPTION '%.%: % refused; the identity chain is written only by the identity trigger',
                        TG_TABLE_SCHEMA, TG_TABLE_NAME, TG_OP USING ERRCODE = 'LB006';
      END IF;
      RETURN NEW;
    END IF;
  END IF;
  IF session_user::text IS DISTINCT FROM audit.app_login_role() THEN
    RAISE EXCEPTION '%.%: % refused for session %; records are written only through the API by %',
                    TG_TABLE_SCHEMA, TG_TABLE_NAME, TG_OP, session_user, audit.app_login_role()
      USING ERRCODE = 'LB006';
  END IF;
  RETURN NEW;
END $$;

-- BEFORE INSERT: the database sets the time, the canonical version, the printed names and the
-- digest. Whatever the caller put in these columns is overwritten.
CREATE FUNCTION batch.tg_stamp() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  NEW.canon_version := 'canon_v1';
  IF TG_TABLE_NAME = 'lot' THEN
    NEW.opened_at := clock_timestamp();
    NEW.opened_by_name := (SELECT printed_name FROM batch.person WHERE person_id = NEW.opened_by);
    NEW.row_digest := canon.sha256_hex(canon.v1_lot(NEW));
  ELSIF TG_TABLE_NAME = 'entry' THEN
    NEW.performed_at := clock_timestamp();
    NEW.performed_by_name := (SELECT printed_name FROM batch.person WHERE person_id = NEW.performed_by);
    NEW.row_digest := canon.sha256_hex(canon.v1_entry(NEW));
  ELSIF TG_TABLE_NAME = 'signature' THEN
    NEW.signed_at := clock_timestamp();
    NEW.printed_name := (SELECT printed_name FROM batch.person WHERE person_id = NEW.signer_person_id);
    NEW.row_digest := canon.sha256_hex(canon.v1_signature(NEW));
  END IF;
  RETURN NEW;
END $$;

-- AFTER INSERT: the audit event is written in the same transaction as the record.
CREATE FUNCTION batch.tg_audit() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_key text;
BEGIN
  v_key := CASE TG_TABLE_NAME WHEN 'lot' THEN NEW.lot_id
                              WHEN 'entry' THEN (to_jsonb(NEW) ->> 'entry_id')
                              WHEN 'signature' THEN (to_jsonb(NEW) ->> 'signature_id') END;
  PERFORM audit.append(NEW.lot_id, TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME, v_key, NEW.row_digest);
  RETURN NULL;
END $$;

-- AFTER INSERT on batch.person, AFTER INSERT OR UPDATE on batch.credential: an event on the identity
-- chain, in the same transaction, with the digest of the row as it now is and the session's login.
CREATE FUNCTION batch.tg_identity_audit() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF TG_TABLE_NAME = 'person' THEN
    PERFORM audit.append(audit.identity_chain(), 'batch.person', NEW.person_id, canon.sha256_hex(canon.v1_person(NEW)));
  ELSE
    PERFORM audit.append(audit.identity_chain(), 'batch.credential', NEW.user_id, canon.sha256_hex(canon.v1_credential(NEW)));
  END IF;
  RETURN NULL;
END $$;

-- Defence in depth: refuse UPDATE, DELETE and TRUNCATE whoever asks, owner included.
-- This stops ordinary sessions. A table owner can still DISABLE the trigger and a superuser can
-- set session_replication_role = replica; those cases are detected by the verifier, not prevented.
CREATE FUNCTION batch.tg_append_only() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  RAISE EXCEPTION '%.% is append-only: % refused', TG_TABLE_SCHEMA, TG_TABLE_NAME, TG_OP
    USING ERRCODE = 'LB001',
          HINT = 'Record a correction (batch.correct_entry) instead of changing a row.';
END $$;

CREATE TRIGGER lot_guard BEFORE INSERT ON batch.lot FOR EACH ROW EXECUTE FUNCTION batch.tg_guard();
CREATE TRIGGER entry_guard BEFORE INSERT ON batch.entry FOR EACH ROW EXECUTE FUNCTION batch.tg_guard();
CREATE TRIGGER signature_guard BEFORE INSERT ON batch.signature FOR EACH ROW EXECUTE FUNCTION batch.tg_guard();
CREATE TRIGGER event_guard BEFORE INSERT ON audit.event FOR EACH ROW EXECUTE FUNCTION batch.tg_guard();
CREATE TRIGGER chain_head_guard BEFORE INSERT OR UPDATE ON audit.chain_head
  FOR EACH ROW EXECUTE FUNCTION batch.tg_guard();

CREATE TRIGGER lot_stamp BEFORE INSERT ON batch.lot FOR EACH ROW EXECUTE FUNCTION batch.tg_stamp();
CREATE TRIGGER entry_stamp BEFORE INSERT ON batch.entry FOR EACH ROW EXECUTE FUNCTION batch.tg_stamp();
CREATE TRIGGER signature_stamp BEFORE INSERT ON batch.signature FOR EACH ROW EXECUTE FUNCTION batch.tg_stamp();

CREATE TRIGGER lot_audit AFTER INSERT ON batch.lot FOR EACH ROW EXECUTE FUNCTION batch.tg_audit();
CREATE TRIGGER entry_audit AFTER INSERT ON batch.entry FOR EACH ROW EXECUTE FUNCTION batch.tg_audit();
CREATE TRIGGER signature_audit AFTER INSERT ON batch.signature FOR EACH ROW EXECUTE FUNCTION batch.tg_audit();

CREATE TRIGGER person_identity_audit AFTER INSERT ON batch.person
  FOR EACH ROW EXECUTE FUNCTION batch.tg_identity_audit();
CREATE TRIGGER credential_identity_audit AFTER INSERT OR UPDATE ON batch.credential
  FOR EACH ROW EXECUTE FUNCTION batch.tg_identity_audit();

CREATE TRIGGER person_append_only BEFORE UPDATE OR DELETE ON batch.person
  FOR EACH ROW EXECUTE FUNCTION batch.tg_append_only();
CREATE TRIGGER credential_no_delete BEFORE DELETE ON batch.credential
  FOR EACH ROW EXECUTE FUNCTION batch.tg_append_only();
CREATE TRIGGER lot_append_only BEFORE UPDATE OR DELETE ON batch.lot
  FOR EACH ROW EXECUTE FUNCTION batch.tg_append_only();
CREATE TRIGGER entry_append_only BEFORE UPDATE OR DELETE ON batch.entry
  FOR EACH ROW EXECUTE FUNCTION batch.tg_append_only();
CREATE TRIGGER signature_append_only BEFORE UPDATE OR DELETE ON batch.signature
  FOR EACH ROW EXECUTE FUNCTION batch.tg_append_only();
CREATE TRIGGER event_append_only BEFORE UPDATE OR DELETE ON audit.event
  FOR EACH ROW EXECUTE FUNCTION batch.tg_append_only();
CREATE TRIGGER chain_head_no_delete BEFORE DELETE ON audit.chain_head
  FOR EACH ROW EXECUTE FUNCTION batch.tg_append_only();
CREATE TRIGGER migration_append_only BEFORE UPDATE OR DELETE ON ops.schema_migration
  FOR EACH ROW EXECUTE FUNCTION batch.tg_append_only();

CREATE TRIGGER person_no_truncate BEFORE TRUNCATE ON batch.person
  FOR EACH STATEMENT EXECUTE FUNCTION batch.tg_append_only();
CREATE TRIGGER credential_no_truncate BEFORE TRUNCATE ON batch.credential
  FOR EACH STATEMENT EXECUTE FUNCTION batch.tg_append_only();
CREATE TRIGGER lot_no_truncate BEFORE TRUNCATE ON batch.lot
  FOR EACH STATEMENT EXECUTE FUNCTION batch.tg_append_only();
CREATE TRIGGER entry_no_truncate BEFORE TRUNCATE ON batch.entry
  FOR EACH STATEMENT EXECUTE FUNCTION batch.tg_append_only();
CREATE TRIGGER signature_no_truncate BEFORE TRUNCATE ON batch.signature
  FOR EACH STATEMENT EXECUTE FUNCTION batch.tg_append_only();
CREATE TRIGGER event_no_truncate BEFORE TRUNCATE ON audit.event
  FOR EACH STATEMENT EXECUTE FUNCTION batch.tg_append_only();
CREATE TRIGGER chain_head_no_truncate BEFORE TRUNCATE ON audit.chain_head
  FOR EACH STATEMENT EXECUTE FUNCTION batch.tg_append_only();
CREATE TRIGGER migration_no_truncate BEFORE TRUNCATE ON ops.schema_migration
  FOR EACH STATEMENT EXECUTE FUNCTION batch.tg_append_only();
