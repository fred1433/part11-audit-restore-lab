-- 001: schemas, pgcrypto, canon_v1 field encoders.
-- Run by lab_migrator. Every object is created by, and owned by, lab_owner.
SET ROLE lab_owner;

-- Functions created by lab_owner are not executable by PUBLIC unless granted.
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

CREATE SCHEMA ext;
CREATE EXTENSION pgcrypto WITH SCHEMA ext;   -- trusted extension: no superuser needed

CREATE SCHEMA canon;   -- canonical forms and digests (spec: canon/canon_v1.md)
CREATE SCHEMA batch;   -- batch production records, signatures, API
CREATE SCHEMA audit;   -- hash-chained audit trail, verifier, manifest
CREATE SCHEMA ops;     -- migration ledger
REVOKE ALL ON SCHEMA ext, canon, batch, audit, ops FROM PUBLIC;

-- The one login role allowed to create records. It holds no table privilege, so it writes through
-- functions, but the guard trigger checks the login role (session_user), not which function the
-- write came through. The verifier flags any record event written by another session.
CREATE FUNCTION audit.app_login_role() RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = pg_catalog AS $$ SELECT 'lab_app'::text $$;

-- The migration login (it reaches the owner with SET ROLE). An identity change written by this
-- login or by the application login is flagged by the verifier.
CREATE FUNCTION audit.migration_login_role() RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = pg_catalog AS $$ SELECT 'lab_migrator'::text $$;

-- The hash chain of identities: people and user IDs. Lowercase, so it can never be a lot ID.
CREATE FUNCTION audit.identity_chain() RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = pg_catalog AS $$ SELECT 'identities'::text $$;

CREATE TABLE ops.schema_migration (
  version     text PRIMARY KEY,
  file_sha256 text NOT NULL,
  applied_at  timestamptz NOT NULL DEFAULT clock_timestamp(),
  applied_by  text NOT NULL DEFAULT session_user
);

-- canon_v1 field encoders. They depend on no session setting:
-- no TimeZone, DateStyle, IntervalStyle, extra_float_digits or lc_* is read.

-- text: NULL is \N; backslash, LF and CR are escaped; nothing else is changed.
CREATE FUNCTION canon.v1_text(t text) RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = pg_catalog AS $$
  SELECT CASE WHEN t IS NULL THEN '\N'
              ELSE replace(replace(replace(t, '\', '\\'), chr(10), '\n'), chr(13), '\r') END
$$;

-- timestamptz: UTC, ISO 8601, always six fractional digits, suffix Z.
CREATE FUNCTION canon.v1_ts(ts timestamptz) RETURNS text
LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE SET search_path = pg_catalog AS $$
BEGIN
  IF ts IS NULL THEN RETURN '\N'; END IF;
  IF NOT isfinite(ts) THEN
    RAISE EXCEPTION 'canon_v1 has no encoding for an infinite timestamp' USING ERRCODE = '22008';
  END IF;
  RETURN to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"');
END $$;

-- numeric: PostgreSQL's plain decimal text, which keeps the stored scale (1.50 stays 1.50).
CREATE FUNCTION canon.v1_num(n numeric) RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = pg_catalog AS $$
  SELECT CASE WHEN n IS NULL THEN '\N' ELSE n::text END
$$;

CREATE FUNCTION canon.v1_int(i bigint) RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = pg_catalog AS $$
  SELECT CASE WHEN i IS NULL THEN '\N' ELSE i::text END
$$;

-- boolean: t or f.
CREATE FUNCTION canon.v1_bool(b boolean) RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = pg_catalog AS $$
  SELECT CASE WHEN b IS NULL THEN '\N' WHEN b THEN 't' ELSE 'f' END
$$;

-- interval: P<months>M<days>DT<seconds with six decimals>S, components kept apart.
CREATE FUNCTION canon.v1_interval(i interval) RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = pg_catalog AS $$
  SELECT CASE WHEN i IS NULL THEN '\N' ELSE format('P%sM%sDT%sS',
           (extract(year FROM i) * 12 + extract(month FROM i))::bigint,
           extract(day FROM i)::bigint,
           (extract(hour FROM i) * 3600 + extract(minute FROM i) * 60 + extract(second FROM i))::numeric(30,6))
         END
$$;

-- digest: SHA-256 over the UTF-8 bytes, lowercase hex.
CREATE FUNCTION canon.sha256_hex(t text) RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = pg_catalog AS $$
  SELECT encode(ext.digest(convert_to(t, 'UTF8'), 'sha256'), 'hex')
$$;
