-- 004: verifier, manifest, human-readable export, grants.
SET ROLE lab_owner;

-- Outcomes:
--   verified               every check passed against a valid manifest kept outside the database
--   anomaly_detected       the stored records differ from what was audited, from a rule, or from the manifest
--   could_not_verify       the verifier lacks what it needs (no manifest or an invalid one, chain absent
--                          from the manifest, unknown canonical form, wrong database encoding)
--   internally_consistent  internal checks only (audit.check_chain_internal): never reported as verified,
--                          because a role that rewrites rows and the whole chain passes them.
-- This verifier lives in the database it checks: whoever can replace its functions can make it say
-- anything. The restore drill therefore verifies the restored copy with scripts/verify_external.py,
-- which reads the stored values through built-in output functions, recomputes canon_v1 itself and
-- compares the catalog with the repository's (db/catalog_reference.txt).

-- Catalog items: one line per object that a restore or a privileged role could add or change
-- (schemas, tables, columns, constraints, indexes, functions, operators, casts, triggers and their
-- state, rules and views, policies, types, extensions, event triggers, languages, default
-- privileges, search_path settings of the lab roles and of the database, other catalog objects).
-- Built-in objects (oid below 16384) are left out. scripts/verify_external.py runs the same query
-- (CATALOG_SQL); scripts/run_tests.sh checks that both give the same lines.
CREATE FUNCTION audit.catalog_items() RETURNS SETOF text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH ns AS (
    SELECT n.oid, n.nspname FROM pg_namespace n
     WHERE n.nspname <> ALL (ARRAY['pg_catalog', 'information_schema', 'pg_toast']::name[])
       AND n.nspname !~ '^pg_(toast_)?temp_'
  )
  SELECT format('schema | %s | owner=%s acl=%s', n.nspname, CASE WHEN n.nspowner = '10'::oid THEN 'bootstrap superuser' ELSE pg_get_userbyid(n.nspowner)::text END,
                (SELECT coalesce(string_agg(g.x, ',' ORDER BY g.x COLLATE "C"), '') FROM (SELECT format('%s:%s:%s:%s', CASE WHEN a.grantee = '0'::oid THEN 'PUBLIC' WHEN a.grantee = '10'::oid THEN 'bootstrap superuser' ELSE pg_get_userbyid(a.grantee)::text END, a.privilege_type, a.is_grantable, CASE WHEN a.grantor = '0'::oid THEN 'PUBLIC' WHEN a.grantor = '10'::oid THEN 'bootstrap superuser' ELSE pg_get_userbyid(a.grantor)::text END) AS x FROM aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) a) g))
    FROM pg_namespace n JOIN ns ON ns.oid = n.oid
  UNION ALL
  SELECT format('relation | %s.%s | kind=%s owner=%s acl=%s rls=%s force_rls=%s', ns.nspname, c.relname, c.relkind,
                CASE WHEN c.relowner = '10'::oid THEN 'bootstrap superuser' ELSE pg_get_userbyid(c.relowner)::text END,
                (SELECT coalesce(string_agg(g.x, ',' ORDER BY g.x COLLATE "C"), '') FROM (SELECT format('%s:%s:%s:%s', CASE WHEN a.grantee = '0'::oid THEN 'PUBLIC' WHEN a.grantee = '10'::oid THEN 'bootstrap superuser' ELSE pg_get_userbyid(a.grantee)::text END, a.privilege_type, a.is_grantable, CASE WHEN a.grantor = '0'::oid THEN 'PUBLIC' WHEN a.grantor = '10'::oid THEN 'bootstrap superuser' ELSE pg_get_userbyid(a.grantor)::text END) AS x FROM aclexplode(coalesce(c.relacl, CASE WHEN c.relkind = 'S' THEN acldefault('s', c.relowner) ELSE acldefault('r', c.relowner) END)) a) g),
                c.relrowsecurity, c.relforcerowsecurity)
    FROM pg_class c JOIN ns ON ns.oid = c.relnamespace
  UNION ALL
  SELECT format('column | %s.%s.%s | type=%s notnull=%s default=%s identity=%s generated=%s collation=%s acl=%s',
                ns.nspname, c.relname, a.attname, format_type(a.atttypid, a.atttypmod), a.attnotnull,
                pg_get_expr(d.adbin, d.adrelid), a.attidentity, a.attgenerated,
                (SELECT co.collname FROM pg_collation co WHERE co.oid = a.attcollation), (SELECT coalesce(string_agg(g.x, ',' ORDER BY g.x COLLATE "C"), '') FROM (SELECT format('%s:%s:%s:%s', CASE WHEN a2.grantee = '0'::oid THEN 'PUBLIC' WHEN a2.grantee = '10'::oid THEN 'bootstrap superuser' ELSE pg_get_userbyid(a2.grantee)::text END, a2.privilege_type, a2.is_grantable, CASE WHEN a2.grantor = '0'::oid THEN 'PUBLIC' WHEN a2.grantor = '10'::oid THEN 'bootstrap superuser' ELSE pg_get_userbyid(a2.grantor)::text END) AS x FROM aclexplode(a.attacl) a2) g))
    FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN ns ON ns.oid = c.relnamespace
    LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
   WHERE a.attnum > '0'::int2 AND NOT a.attisdropped
  UNION ALL
  SELECT format('constraint | %s.%s.%s | %s', ns.nspname, c.relname, k.conname, pg_get_constraintdef(k.oid))
    FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid JOIN ns ON ns.oid = c.relnamespace
  UNION ALL
  SELECT format('index | %s.%s | %s', ns.nspname, c.relname, pg_get_indexdef(c.oid))
    FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid JOIN ns ON ns.oid = c.relnamespace
  UNION ALL
  SELECT format('function | %s.%s(%s) | kind=%s owner=%s acl=%s definition_sha256=%s', n.nspname, p.proname,
                pg_get_function_identity_arguments(p.oid), p.prokind, CASE WHEN p.proowner = '10'::oid THEN 'bootstrap superuser' ELSE pg_get_userbyid(p.proowner)::text END,
                (SELECT coalesce(string_agg(g.x, ',' ORDER BY g.x COLLATE "C"), '') FROM (SELECT format('%s:%s:%s:%s', CASE WHEN a.grantee = '0'::oid THEN 'PUBLIC' WHEN a.grantee = '10'::oid THEN 'bootstrap superuser' ELSE pg_get_userbyid(a.grantee)::text END, a.privilege_type, a.is_grantable, CASE WHEN a.grantor = '0'::oid THEN 'PUBLIC' WHEN a.grantor = '10'::oid THEN 'bootstrap superuser' ELSE pg_get_userbyid(a.grantor)::text END) AS x FROM aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a) g),
                encode(sha256(convert_to(CASE WHEN p.prokind = 'a' THEN p.prosrc ELSE pg_get_functiondef(p.oid) END,
                                         'UTF8')), 'hex'))
    FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
   WHERE p.oid >= '16384'::oid
  UNION ALL
  SELECT format('operator | %s.%s(%s, %s) | function=%s', n.nspname, o.oprname, format_type(o.oprleft, NULL),
                format_type(o.oprright, NULL), o.oprcode)
    FROM pg_operator o JOIN pg_namespace n ON n.oid = o.oprnamespace
   WHERE o.oid >= '16384'::oid
  UNION ALL
  SELECT format('cast | %s -> %s | function=%s context=%s method=%s', format_type(k.castsource, NULL),
                format_type(k.casttarget, NULL),
                (SELECT format('%s.%s(%s)', n.nspname, p.proname, pg_get_function_identity_arguments(p.oid))
                   FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE p.oid = k.castfunc),
                k.castcontext, k.castmethod)
    FROM pg_cast k
   WHERE k.oid >= '16384'::oid
  UNION ALL
  SELECT format('trigger | %s.%s.%s | enabled=%s %s', n.nspname, c.relname, t.tgname, t.tgenabled, pg_get_triggerdef(t.oid))
    FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace
   WHERE NOT t.tgisinternal
  UNION ALL
  SELECT format('rule | %s.%s.%s | definition_sha256=%s', n.nspname, c.relname, r.rulename,
                encode(sha256(convert_to(pg_get_ruledef(r.oid), 'UTF8')), 'hex'))
    FROM pg_rewrite r JOIN pg_class c ON c.oid = r.ev_class JOIN pg_namespace n ON n.oid = c.relnamespace
   WHERE r.oid >= '16384'::oid
  UNION ALL
  SELECT format('policy | %s.%s.%s | command=%s permissive=%s roles=%s using=%s check=%s', ns.nspname, c.relname,
                p.polname, p.polcmd, p.polpermissive, ARRAY(SELECT pg_get_userbyid(r) FROM unnest(p.polroles) r ORDER BY 1),
                pg_get_expr(p.polqual, p.polrelid), pg_get_expr(p.polwithcheck, p.polrelid))
    FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid JOIN ns ON ns.oid = c.relnamespace
  UNION ALL
  SELECT format('type | %s.%s | type=%s', n.nspname, t.typname, t.typtype)
    FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
   WHERE t.oid >= '16384'::oid AND t.typrelid = '0'::oid
  UNION ALL
  SELECT format('extension | %s | version=%s schema=%s owner=%s', e.extname, e.extversion, n.nspname,
                CASE WHEN e.extowner = '10'::oid THEN 'bootstrap superuser' ELSE pg_get_userbyid(e.extowner)::text END)
    FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace
   WHERE e.oid >= '16384'::oid
  UNION ALL
  SELECT format('event trigger | %s | event=%s enabled=%s function=%s', e.evtname, e.evtevent, e.evtenabled,
                (SELECT format('%s.%s', n.nspname, p.proname) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
                  WHERE p.oid = e.evtfoid))
    FROM pg_event_trigger e
  UNION ALL
  SELECT format('language | %s | trusted=%s', l.lanname, l.lanpltrusted) FROM pg_language l WHERE l.oid >= '16384'::oid
  UNION ALL
  SELECT format('default privileges | %s.%s.%s | %s', CASE WHEN d.defaclrole = '10'::oid THEN 'bootstrap superuser' ELSE pg_get_userbyid(d.defaclrole)::text END,
                (SELECT n.nspname FROM pg_namespace n WHERE n.oid = d.defaclnamespace), d.defaclobjtype, (SELECT coalesce(string_agg(g.x, ',' ORDER BY g.x COLLATE "C"), '') FROM (SELECT format('%s:%s:%s:%s', CASE WHEN a.grantee = '0'::oid THEN 'PUBLIC' WHEN a.grantee = '10'::oid THEN 'bootstrap superuser' ELSE pg_get_userbyid(a.grantee)::text END, a.privilege_type, a.is_grantable, CASE WHEN a.grantor = '0'::oid THEN 'PUBLIC' WHEN a.grantor = '10'::oid THEN 'bootstrap superuser' ELSE pg_get_userbyid(a.grantor)::text END) AS x FROM aclexplode(d.defaclacl) a) g))
    FROM pg_default_acl d
  UNION ALL
  SELECT format('setting | %s, %s | %s',
                CASE WHEN s.setdatabase = '0'::oid THEN 'every database' ELSE 'this database' END,
                CASE WHEN s.setrole = '0'::oid THEN 'every role' ELSE pg_get_userbyid(s.setrole) END, c.cfg)
    FROM pg_db_role_setting s CROSS JOIN LATERAL unnest(s.setconfig) AS c (cfg)
   WHERE (s.setdatabase = '0'::oid OR s.setdatabase = (SELECT d.oid FROM pg_database d WHERE d.datname = current_database()))
     AND (s.setrole = '0'::oid OR s.setrole IN (SELECT r.oid FROM pg_roles r WHERE r.rolname LIKE 'lab\_%'))
     AND c.cfg LIKE 'search\_path=%'
  UNION ALL
  SELECT format('other | %s | %s', x.cat, x.name) FROM (
              SELECT 'collation' AS cat, collname::text AS name FROM pg_collation WHERE oid >= '16384'::oid
    UNION ALL SELECT 'conversion', conname::text FROM pg_conversion WHERE oid >= '16384'::oid
    UNION ALL SELECT 'operator class', opcname::text FROM pg_opclass WHERE oid >= '16384'::oid
    UNION ALL SELECT 'operator family', opfname::text FROM pg_opfamily WHERE oid >= '16384'::oid
    UNION ALL SELECT 'access method', amname::text FROM pg_am WHERE oid >= '16384'::oid
    UNION ALL SELECT 'text search configuration', cfgname::text FROM pg_ts_config WHERE oid >= '16384'::oid
    UNION ALL SELECT 'text search dictionary', dictname::text FROM pg_ts_dict WHERE oid >= '16384'::oid
    UNION ALL SELECT 'text search parser', prsname::text FROM pg_ts_parser WHERE oid >= '16384'::oid
    UNION ALL SELECT 'text search template', tmplname::text FROM pg_ts_template WHERE oid >= '16384'::oid
    UNION ALL SELECT 'foreign data wrapper', fdwname::text FROM pg_foreign_data_wrapper WHERE oid >= '16384'::oid
    UNION ALL SELECT 'foreign server', srvname::text FROM pg_foreign_server WHERE oid >= '16384'::oid
    UNION ALL SELECT 'publication', pubname::text FROM pg_publication WHERE oid >= '16384'::oid
    UNION ALL SELECT 'extended statistics', stxname::text FROM pg_statistic_ext WHERE oid >= '16384'::oid
    UNION ALL SELECT 'transform', format('%s %s', format_type(trftype, NULL),
                                        (SELECT lanname FROM pg_language WHERE oid = trflang))
                FROM pg_transform WHERE oid >= '16384'::oid
  ) x
$$;

-- Digest of the catalog items, recorded in the manifest: a function replaced, a trigger disabled,
-- a cast or a schema added between the manifest and the verification is reported.
CREATE FUNCTION audit.catalog_digest() RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT canon.sha256_hex('lab_catalog_v1' || chr(10) || coalesce(string_agg(l || chr(10), '' ORDER BY l COLLATE "C"), ''))
    FROM audit.catalog_items() l
$$;

-- Tables and reference sets covered by the manifest.
CREATE FUNCTION audit.manifest_tables() RETURNS text[]
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
  SELECT ARRAY['batch.person', 'batch.credential', 'ops.schema_migration', 'batch.lot', 'batch.entry',
               'batch.signature', 'audit.event', 'audit.chain_head']
$$;

CREATE FUNCTION audit.reference_tables() RETURNS text[]
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
  SELECT ARRAY['batch.person', 'batch.credential', 'ops.schema_migration']
$$;

CREATE FUNCTION audit.is_count(j jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
  SELECT coalesce(jsonb_typeof(j) = 'number' AND j::text ~ '^[0-9]+$', false)
$$;

CREATE FUNCTION audit.is_sha256(j jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
  SELECT coalesce(jsonb_typeof(j) = 'string' AND (j #>> '{}') ~ '^[0-9a-f]{64}$', false)
$$;

-- NULL when the manifest can be used; otherwise what is wrong with it.
CREATE FUNCTION audit.manifest_problem(m jsonb) RETURNS text
LANGUAGE plpgsql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
DECLARE k text; v jsonb; t text;
BEGIN
  IF m IS NULL THEN RETURN 'no manifest was given'; END IF;
  IF jsonb_typeof(m) <> 'object' THEN RETURN 'the manifest is not a JSON object'; END IF;
  IF m ->> 'manifest_format' IS DISTINCT FROM 'lab_manifest_v3' THEN
    RETURN format('unknown manifest format %s', coalesce(m ->> 'manifest_format', '(missing)'));
  END IF;
  IF m ->> 'canon_version' IS DISTINCT FROM 'canon_v1' THEN
    RETURN format('unknown canonical form %s', coalesce(m ->> 'canon_version', '(missing)'));
  END IF;
  IF jsonb_typeof(m -> 'chains') IS DISTINCT FROM 'object' THEN RETURN 'the manifest has no chains object'; END IF;
  FOR k, v IN SELECT key, value FROM jsonb_each(m -> 'chains') LOOP
    IF jsonb_typeof(v) <> 'object' THEN RETURN format('chain %s: not an object', k); END IF;
    IF NOT audit.is_count(v -> 'head_seq') OR (v ->> 'head_seq')::bigint < 1 THEN
      RETURN format('chain %s: head_seq must be an integer of at least 1', k);
    END IF;
    IF NOT audit.is_sha256(v -> 'head_hash') THEN RETURN format('chain %s: head_hash must be a SHA-256', k); END IF;
    FOREACH t IN ARRAY ARRAY['events', 'entries', 'signatures'] LOOP
      IF NOT audit.is_count(v -> t) THEN RETURN format('chain %s: %s must be a count', k, t); END IF;
    END LOOP;
  END LOOP;
  IF jsonb_typeof(m -> 'tables') IS DISTINCT FROM 'object' THEN RETURN 'the manifest has no tables object'; END IF;
  FOREACH t IN ARRAY audit.manifest_tables() LOOP
    IF NOT audit.is_count(m -> 'tables' -> t) THEN RETURN format('tables: no count for %s', t); END IF;
  END LOOP;
  IF jsonb_typeof(m -> 'reference') IS DISTINCT FROM 'object' THEN RETURN 'the manifest has no reference object'; END IF;
  FOREACH t IN ARRAY audit.reference_tables() LOOP
    IF NOT audit.is_sha256(m -> 'reference' -> t) THEN RETURN format('reference: no digest for %s', t); END IF;
  END LOOP;
  IF NOT audit.is_sha256(m -> 'catalog') THEN RETURN 'the manifest has no catalog digest'; END IF;
  RETURN NULL;
END $$;

CREATE FUNCTION audit.table_count(p_table text) RETURNS bigint
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE n bigint;
BEGIN
  IF NOT p_table = ANY (audit.manifest_tables()) THEN RAISE EXCEPTION 'not a manifest table: %', p_table; END IF;
  EXECUTE format('SELECT count(*) FROM %s', p_table::regclass) INTO n;
  RETURN n;
END $$;

-- Digest of a reference set: one line per row, rows ordered by key as bytes (COLLATE "C").
CREATE FUNCTION audit.reference_digest(p_table text) RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE body text;
BEGIN
  IF p_table = 'batch.person' THEN
    SELECT string_agg('row=' || canon.sha256_hex(canon.v1_person(p)) || chr(10), '' ORDER BY p.person_id COLLATE "C")
      INTO body FROM batch.person p;
  ELSIF p_table = 'batch.credential' THEN
    SELECT string_agg('row=' || canon.sha256_hex(canon.v1_credential(c)) || chr(10), '' ORDER BY c.user_id COLLATE "C")
      INTO body FROM batch.credential c;
  ELSIF p_table = 'ops.schema_migration' THEN
    SELECT string_agg('row=' || canon.sha256_hex(canon.v1_schema_migration(s)) || chr(10), '' ORDER BY s.version COLLATE "C")
      INTO body FROM ops.schema_migration s;
  ELSE
    RAISE EXCEPTION 'not a reference set: %', p_table;
  END IF;
  RETURN canon.sha256_hex('canon_v1' || chr(10) || 'table=reference_set' || chr(10) || 'set=' || p_table || chr(10)
                          || coalesce(body, ''));
END $$;

-- Findings for one chain: one row per problem found, nothing when all checks pass.
-- p_manifest NULL means internal checks only (used by check_chain_internal).
CREATE FUNCTION audit.chain_findings(p_chain text, p_manifest jsonb)
RETURNS TABLE (check_name text, outcome text, detail text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  r record;
  v_prev text := NULL;
  v_expect bigint := 1;
  v_events bigint := 0;
  v_last audit.event;
  v_cur text;
  v_stored text;
  v_ver text;
  v_lot boolean;
  h audit.chain_head;
  v_decision bigint;
  v_review bigint;
  mc jsonb;
  v_identity boolean := p_chain = audit.identity_chain();
BEGIN
  IF (SELECT pg_encoding_to_char(encoding) FROM pg_database WHERE datname = current_database()) <> 'UTF8' THEN
    check_name := 'environment'; outcome := 'could_not_verify';
    detail := 'canon_v1 is defined over UTF-8; this database uses another encoding';
    RETURN NEXT; RETURN;
  END IF;
  v_lot := EXISTS (SELECT 1 FROM batch.lot WHERE lot_id = p_chain);
  mc := p_manifest -> 'chains' -> p_chain;

  -- 1. The chain itself: order, links, event hashes, writer session, audited rows.
  FOR r IN SELECT * FROM audit.event WHERE chain_id = p_chain ORDER BY chain_seq, event_id LOOP
    v_events := v_events + 1;
    IF r.canon_version <> 'canon_v1' THEN
      check_name := format('event seq %s', r.chain_seq); outcome := 'could_not_verify';
      detail := format('unknown canonical form %s', r.canon_version); RETURN NEXT;
      v_prev := r.event_hash; v_expect := r.chain_seq + 1; v_last := r; CONTINUE;
    END IF;
    IF r.chain_seq <> v_expect THEN
      check_name := format('event seq %s', r.chain_seq); outcome := 'anomaly_detected';
      detail := format('expected sequence %s: gap, duplicate or fork in the chain', v_expect); RETURN NEXT;
    END IF;
    IF r.prev_hash IS DISTINCT FROM v_prev THEN
      check_name := format('event seq %s', r.chain_seq); outcome := 'anomaly_detected';
      detail := 'link to the previous event is broken'; RETURN NEXT;
    END IF;
    IF canon.sha256_hex(canon.v1_event(r.chain_id, r.chain_seq, r.row_table, r.row_key, r.row_digest,
                                       r.prev_hash, r.recorded_at, r.db_session)) <> r.event_hash THEN
      check_name := format('event seq %s', r.chain_seq); outcome := 'anomaly_detected';
      detail := 'event hash does not match the event content'; RETURN NEXT;
    END IF;
    IF v_identity THEN
      IF r.db_session IN (audit.app_login_role(), audit.migration_login_role()) THEN
        check_name := format('event seq %s', r.chain_seq); outcome := 'anomaly_detected';
        detail := format('%s %s changed by session %s: identities are not changed by the application or the migration login',
                         r.row_table, r.row_key, r.db_session);
        RETURN NEXT;
      END IF;
      -- Only the latest event of an identity row can be compared with the row as it is now.
      v_cur := audit.current_row_digest(r.row_table, r.row_key);
      IF v_cur IS NULL THEN
        check_name := format('%s %s', r.row_table, r.row_key); outcome := 'anomaly_detected';
        detail := format('row audited at seq %s is missing', r.chain_seq); RETURN NEXT;
      ELSIF v_cur <> r.row_digest AND NOT EXISTS (
              SELECT 1 FROM audit.event l WHERE l.chain_id = p_chain AND l.row_table = r.row_table
                 AND l.row_key = r.row_key AND l.chain_seq > r.chain_seq) THEN
        check_name := format('%s %s', r.row_table, r.row_key); outcome := 'anomaly_detected';
        detail := format('row content differs from its last audited state (seq %s)', r.chain_seq); RETURN NEXT;
      END IF;
      v_prev := r.event_hash; v_expect := r.chain_seq + 1; v_last := r;
      CONTINUE;
    END IF;
    IF r.db_session IS DISTINCT FROM audit.app_login_role() THEN
      check_name := format('event seq %s', r.chain_seq); outcome := 'anomaly_detected';
      detail := format('written by session %s, not by the application login %s', r.db_session, audit.app_login_role());
      RETURN NEXT;
    END IF;

    v_ver := NULL; v_stored := NULL;
    IF r.row_table = 'batch.lot' THEN
      SELECT canon_version, row_digest INTO v_ver, v_stored FROM batch.lot WHERE lot_id = r.row_key;
    ELSIF r.row_table = 'batch.entry' THEN
      SELECT canon_version, row_digest INTO v_ver, v_stored FROM batch.entry WHERE entry_id = r.row_key::bigint;
    ELSIF r.row_table = 'batch.signature' THEN
      SELECT canon_version, row_digest INTO v_ver, v_stored FROM batch.signature WHERE signature_id = r.row_key::bigint;
    END IF;
    v_cur := audit.current_row_digest(r.row_table, r.row_key);
    IF v_cur IS NULL THEN
      check_name := format('%s %s', r.row_table, r.row_key); outcome := 'anomaly_detected';
      detail := format('row audited at seq %s is missing', r.chain_seq); RETURN NEXT;
    ELSIF v_ver <> 'canon_v1' THEN
      check_name := format('%s %s', r.row_table, r.row_key); outcome := 'could_not_verify';
      detail := format('row declares unknown canonical form %s', v_ver); RETURN NEXT;
    ELSE
      IF v_cur <> r.row_digest THEN
        check_name := format('%s %s', r.row_table, r.row_key); outcome := 'anomaly_detected';
        detail := format('row content differs from the digest audited at seq %s', r.chain_seq); RETURN NEXT;
      END IF;
      IF v_stored IS DISTINCT FROM v_cur THEN
        check_name := format('%s %s', r.row_table, r.row_key); outcome := 'anomaly_detected';
        detail := 'the row_digest stored in the row differs from its content'; RETURN NEXT;
      END IF;
    END IF;
    v_prev := r.event_hash; v_expect := r.chain_seq + 1; v_last := r;
  END LOOP;

  IF v_events = 0 THEN
    IF mc IS NULL AND NOT v_lot THEN
      check_name := 'chain'; outcome := 'could_not_verify';
      detail := format('no chain %s in the database', p_chain); RETURN NEXT; RETURN;
    END IF;
    check_name := 'chain'; outcome := 'anomaly_detected';
    detail := CASE WHEN v_lot THEN 'the lot has no audit events'
                   ELSE 'chain recorded in the manifest has no audit events in the database' END;
    RETURN NEXT;
  END IF;

  -- 2. Rows of this lot (or, for the identity chain, people and user IDs) that have no audit event
  --    (inserted with triggers off, or copied in).
  FOR r IN
    SELECT 'batch.lot' AS t, l.lot_id AS k FROM batch.lot l WHERE l.lot_id = p_chain
    UNION ALL SELECT 'batch.entry', e.entry_id::text FROM batch.entry e WHERE e.lot_id = p_chain
    UNION ALL SELECT 'batch.signature', s.signature_id::text FROM batch.signature s WHERE s.lot_id = p_chain
    UNION ALL SELECT 'batch.person', p.person_id FROM batch.person p WHERE v_identity
    UNION ALL SELECT 'batch.credential', c.user_id FROM batch.credential c WHERE v_identity
  LOOP
    IF NOT EXISTS (SELECT 1 FROM audit.event ev WHERE ev.row_table = r.t AND ev.row_key = r.k AND ev.chain_id = p_chain) THEN
      check_name := format('%s %s', r.t, r.k); outcome := 'anomaly_detected';
      detail := 'row has no audit event'; RETURN NEXT;
    END IF;
  END LOOP;

  -- 3. The stored chain head must point at the end of the chain recomputed above.
  SELECT * INTO h FROM audit.chain_head WHERE chain_id = p_chain;
  IF NOT FOUND THEN
    IF v_events > 0 OR v_lot THEN
      check_name := 'chain head'; outcome := 'anomaly_detected';
      detail := 'the chain head row is missing'; RETURN NEXT;
    END IF;
  ELSIF h.head_seq IS DISTINCT FROM coalesce(v_last.chain_seq, 0) OR h.head_hash IS DISTINCT FROM v_last.event_hash THEN
    check_name := 'chain head'; outcome := 'anomaly_detected';
    detail := format('the chain head row says seq %s %s; the chain ends at seq %s %s',
                     h.head_seq, coalesce(left(h.head_hash, 12), 'none'),
                     coalesce(v_last.chain_seq::text, '0'), coalesce(left(v_last.event_hash, 12), 'none'));
    RETURN NEXT;
  END IF;

  -- 4. Signature/record linking: each signature still matches what it signed.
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
      RETURN NEXT;
    END IF;
  END LOOP;

  -- 5. Rules re-checked on the stored record, whoever wrote it.
  SELECT min(ev.chain_seq) INTO v_decision
    FROM batch.signature s JOIN audit.event ev ON ev.row_table = 'batch.signature' AND ev.row_key = s.signature_id::text
   WHERE s.lot_id = p_chain AND s.meaning IN ('approved for release', 'rejected');
  IF v_decision IS NOT NULL THEN
    IF EXISTS (SELECT 1 FROM audit.event ev WHERE ev.chain_id = p_chain AND ev.chain_seq > v_decision) THEN
      check_name := 'rule'; outcome := 'anomaly_detected';
      detail := format('%s event(s) recorded after the release decision at seq %s',
                       (SELECT count(*) FROM audit.event ev WHERE ev.chain_id = p_chain AND ev.chain_seq > v_decision),
                       v_decision);
      RETURN NEXT;
    END IF;
    SELECT max(ev.chain_seq) INTO v_review
      FROM batch.signature s JOIN audit.event ev ON ev.row_table = 'batch.signature' AND ev.row_key = s.signature_id::text
     WHERE s.lot_id = p_chain AND s.meaning = 'reviewed' AND ev.chain_seq < v_decision;
    IF v_review IS NULL OR EXISTS (
         SELECT 1 FROM audit.event ev
          WHERE ev.chain_id = p_chain AND ev.chain_seq > v_review AND ev.chain_seq < v_decision
            AND (ev.row_table = 'batch.entry'
                 OR EXISTS (SELECT 1 FROM batch.signature s2 WHERE ev.row_table = 'batch.signature'
                               AND s2.signature_id = ev.row_key::bigint AND s2.target_kind = 'entry'))) THEN
      check_name := 'rule'; outcome := 'anomaly_detected';
      detail := format('the release decision at seq %s is not covered by a quality review of the record as it stood', v_decision);
      RETURN NEXT;
    END IF;
  END IF;
  FOR r IN SELECT s.signature_id FROM batch.signature s JOIN batch.entry e ON e.entry_id = s.target_entry_id
            WHERE s.lot_id = p_chain AND s.target_kind = 'entry' AND s.signer_person_id = e.performed_by LOOP
    check_name := format('signature %s', r.signature_id); outcome := 'anomaly_detected';
    detail := 'an entry is verified by the person who performed it'; RETURN NEXT;
  END LOOP;

  -- 6. External anchor: head and counts recorded outside the database.
  IF p_manifest IS NOT NULL THEN
    IF mc IS NULL THEN
      check_name := 'manifest'; outcome := 'could_not_verify';
      detail := format('chain %s is not covered by the manifest', p_chain); RETURN NEXT;
    ELSE
      IF (mc ->> 'head_seq')::bigint IS DISTINCT FROM v_last.chain_seq OR (mc ->> 'head_hash') IS DISTINCT FROM v_last.event_hash THEN
        check_name := 'manifest'; outcome := 'anomaly_detected';
        detail := format('the chain ends at seq %s %s; the manifest recorded seq %s %s',
                         coalesce(v_last.chain_seq::text, 'none'), coalesce(left(v_last.event_hash, 12), ''),
                         mc ->> 'head_seq', left(mc ->> 'head_hash', 12));
        RETURN NEXT;
      END IF;
      IF (mc ->> 'events')::bigint <> v_events
         OR (mc ->> 'entries')::bigint <> (SELECT count(*) FROM batch.entry WHERE lot_id = p_chain)
         OR (mc ->> 'signatures')::bigint <> (SELECT count(*) FROM batch.signature WHERE lot_id = p_chain) THEN
        check_name := 'manifest'; outcome := 'anomaly_detected';
        detail := format('%s events, %s entries and %s signatures; the manifest recorded %s, %s and %s', v_events,
                         (SELECT count(*) FROM batch.entry WHERE lot_id = p_chain),
                         (SELECT count(*) FROM batch.signature WHERE lot_id = p_chain),
                         mc ->> 'events', mc ->> 'entries', mc ->> 'signatures');
        RETURN NEXT;
      END IF;
    END IF;
  END IF;
END $$;

CREATE FUNCTION audit.outcome_of(p_outcomes text[]) RETURNS text
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
  SELECT CASE WHEN 'anomaly_detected' = ANY (p_outcomes) THEN 'anomaly_detected'
              WHEN cardinality(p_outcomes) = 0 OR 'could_not_verify' = ANY (p_outcomes) THEN 'could_not_verify'
              WHEN p_outcomes <@ ARRAY['verified'] THEN 'verified'
              WHEN p_outcomes <@ ARRAY['internally_consistent'] THEN 'internally_consistent'
              ELSE 'could_not_verify' END
$$;

-- Verification against a manifest. There is no default: without a valid manifest the answer is
-- could_not_verify, never verified.
CREATE FUNCTION audit.verify_chain(p_chain text, p_manifest jsonb)
RETURNS TABLE (check_name text, outcome text, detail text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_problem text := audit.manifest_problem(p_manifest); n int := 0; r record;
BEGIN
  IF v_problem IS NOT NULL THEN
    check_name := 'manifest'; outcome := 'could_not_verify'; detail := v_problem; RETURN NEXT; RETURN;
  END IF;
  FOR r IN SELECT * FROM audit.chain_findings(p_chain, p_manifest) LOOP
    check_name := r.check_name; outcome := r.outcome; detail := r.detail; n := n + 1; RETURN NEXT;
  END LOOP;
  IF n = 0 THEN
    check_name := 'chain'; outcome := 'verified';
    detail := format('head seq %s %s matches the external manifest', p_manifest -> 'chains' -> p_chain ->> 'head_seq',
                     left(p_manifest -> 'chains' -> p_chain ->> 'head_hash', 12));
    RETURN NEXT;
  END IF;
END $$;

CREATE FUNCTION audit.verify_outcome(p_chain text, p_manifest jsonb) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT audit.outcome_of(coalesce(array_agg(v.outcome), '{}')) FROM audit.verify_chain(p_chain, p_manifest) v
$$;

-- Internal checks only, under another name and another success outcome.
CREATE FUNCTION audit.check_chain_internal(p_chain text)
RETURNS TABLE (check_name text, outcome text, detail text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE n int := 0; r record;
BEGIN
  FOR r IN SELECT * FROM audit.chain_findings(p_chain, NULL) LOOP
    check_name := r.check_name; outcome := r.outcome; detail := r.detail; n := n + 1; RETURN NEXT;
  END LOOP;
  IF n = 0 THEN
    check_name := 'chain'; outcome := 'internally_consistent';
    detail := 'internal checks only, no external manifest: not a verification'; RETURN NEXT;
  END IF;
END $$;

CREATE FUNCTION audit.internal_outcome(p_chain text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT audit.outcome_of(coalesce(array_agg(v.outcome), '{}')) FROM audit.check_chain_internal(p_chain) v
$$;

-- Manifest: what must be kept outside the database (a file here; a locked bucket in production).
CREATE FUNCTION audit.manifest() RETURNS jsonb
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT jsonb_build_object(
    'manifest_format', 'lab_manifest_v3',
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
    'tables', (SELECT jsonb_object_agg(t, audit.table_count(t)) FROM unnest(audit.manifest_tables()) t),
    'reference', (SELECT jsonb_object_agg(t, audit.reference_digest(t)) FROM unnest(audit.reference_tables()) t),
    'catalog', audit.catalog_digest())
$$;

-- Every chain found in the manifest, the audit tables or the record tables, then every table count,
-- every reference set and the catalog digest.
CREATE FUNCTION audit.verify_all(p_manifest jsonb)
RETURNS TABLE (chain_id text, outcome text, detail text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE c text; t text; v_problem text := audit.manifest_problem(p_manifest);
BEGIN
  IF v_problem IS NOT NULL THEN
    chain_id := '(manifest)'; outcome := 'could_not_verify'; detail := v_problem; RETURN NEXT; RETURN;
  END IF;
  FOR c IN SELECT h.chain_id FROM audit.chain_head h
           UNION SELECT ev.chain_id FROM audit.event ev
           UNION SELECT l.lot_id FROM batch.lot l
           UNION SELECT e.lot_id FROM batch.entry e
           UNION SELECT s.lot_id FROM batch.signature s
           UNION SELECT jsonb_object_keys(p_manifest -> 'chains')
           ORDER BY 1 LOOP
    chain_id := c;
    SELECT audit.outcome_of(coalesce(array_agg(v.outcome), '{}')), string_agg(v.check_name || ': ' || v.detail, '; ')
      INTO outcome, detail FROM audit.verify_chain(c, p_manifest) v;
    RETURN NEXT;
  END LOOP;
  FOREACH t IN ARRAY audit.manifest_tables() LOOP
    IF (p_manifest -> 'tables' ->> t)::bigint <> audit.table_count(t) THEN
      chain_id := '(table ' || t || ')'; outcome := 'anomaly_detected';
      detail := format('%s rows; the manifest recorded %s', audit.table_count(t), p_manifest -> 'tables' ->> t);
      RETURN NEXT;
    END IF;
  END LOOP;
  FOREACH t IN ARRAY audit.reference_tables() LOOP
    IF (p_manifest -> 'reference' ->> t) <> audit.reference_digest(t) THEN
      chain_id := '(reference ' || t || ')'; outcome := 'anomaly_detected';
      detail := 'the content of this reference set differs from the manifest';
      RETURN NEXT;
    END IF;
  END LOOP;
  IF (p_manifest ->> 'catalog') <> audit.catalog_digest() THEN
    chain_id := '(catalog)'; outcome := 'anomaly_detected';
    detail := 'the catalog (functions, triggers and their state, casts, tables, other objects) differs from the one recorded in the manifest';
    RETURN NEXT;
  END IF;
END $$;

-- Readable duration: months, days and time kept apart, fractions of a second kept, hours not
-- truncated (100 hours print 100:00:00).
CREATE FUNCTION batch.fmt_interval(i interval) RETURNS text
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
  SELECT CASE WHEN i IS NULL THEN NULL ELSE concat_ws(' ',
           CASE WHEN m <> 0 THEN m || CASE WHEN abs(m) = 1 THEN ' month' ELSE ' months' END END,
           CASE WHEN d <> 0 THEN d || CASE WHEN abs(d) = 1 THEN ' day' ELSE ' days' END END,
           CASE WHEN s < 0 THEN '-' ELSE '' END
             || lpad(div(trunc(abs(s)), 3600)::text, greatest(2, length(div(trunc(abs(s)), 3600)::text)), '0') || ':'
             || lpad(div(mod(trunc(abs(s)), 3600), 60)::text, 2, '0') || ':'
             || lpad(mod(trunc(abs(s)), 60)::text, 2, '0')
             || CASE WHEN abs(s) <> trunc(abs(s)) THEN '.' || lpad(((abs(s) - trunc(abs(s))) * 1000000)::bigint::text, 6, '0')
                     ELSE '' END) END
    FROM (SELECT (extract(year FROM i) * 12 + extract(month FROM i))::bigint AS m,
                 extract(day FROM i)::bigint AS d,
                 extract(hour FROM i) * 3600 + extract(minute FROM i) * 60 + extract(second FROM i) AS s) x
$$;

-- Free text in the readable copy: quoted, with newlines, quotes and backslashes escaped (JSON
-- string rules), so a value can never pass for a line of the document's structure.
CREATE FUNCTION batch.q(t text) RETURNS text
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
  SELECT CASE WHEN t IS NULL THEN 'NULL' ELSE to_jsonb(t)::text END
$$;

-- Human-readable copy of one lot's record: content, corrections, signatures with printed name,
-- date and time (UTC) and meaning. Names are those stored in the records when written.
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
      || 'Free text is quoted, with line breaks, quotes and backslashes escaped as \n, \" and \\.' || nl
      || format('Lot: %s | Product: %s | Master record: %s', l.lot_id, batch.q(l.product_name), batch.q(l.master_record_ref)) || nl
      || format('Opened: %s by %s [%s]', canon.v1_ts(l.opened_at), batch.q(l.opened_by_name), l.opened_by) || nl
      || format('Status: %s', batch.lot_status(p_lot)) || nl
      || 'Times are database server time, UTC.' || nl || nl
      || 'ENTRIES' || nl;
  FOR r IN SELECT e.*, (SELECT c.entry_id FROM batch.entry c WHERE c.supersedes_entry_id = e.entry_id) AS superseded_by
             FROM batch.entry e WHERE e.lot_id = p_lot ORDER BY e.entry_id LOOP
    out := out || format('entry #%s | %s | %s = %s | performed by %s [%s] | %s',
                         r.entry_id, r.step_code, batch.q(r.field_name),
                         concat_ws(' ', CASE WHEN r.value_text IS NOT NULL THEN batch.q(r.value_text) END,
                                   r.value_num::text,
                                   CASE WHEN r.unit IS NOT NULL THEN batch.q(r.unit) END,
                                   CASE WHEN r.duration IS NOT NULL THEN 'duration ' || batch.fmt_interval(r.duration) END),
                         batch.q(r.performed_by_name), r.performed_by, canon.v1_ts(r.performed_at))
        || CASE WHEN r.superseded_by IS NOT NULL THEN format(' | SUPERSEDED by entry #%s', r.superseded_by) ELSE '' END
        || nl;
    IF r.supersedes_entry_id IS NOT NULL THEN
      out := out || format('    corrects entry #%s, reason: %s', r.supersedes_entry_id, batch.q(r.correction_reason)) || nl;
    END IF;
  END LOOP;
  out := out || nl || 'SIGNATURES' || nl;
  FOR r IN SELECT * FROM batch.signature WHERE lot_id = p_lot ORDER BY signature_id LOOP
    out := out || format('signature #%s | %s | %s | %s [%s] | %s | bound to sha256 %s | user ID %s',
                         r.signature_id, r.meaning,
                         CASE WHEN r.target_kind = 'entry' THEN 'entry #' || r.target_entry_id ELSE 'lot record' END,
                         batch.q(r.printed_name), r.signer_person_id, canon.v1_ts(r.signed_at), r.signed_digest,
                         batch.q(r.auth_user_id)) || nl;
  END LOOP;
  out := out || nl || format('Integrity at export: %s (internal checks only; verification needs the external manifest)',
                             audit.internal_outcome(p_lot)) || nl;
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
  audit.verify_all(jsonb),
  audit.check_chain_internal(text),
  audit.internal_outcome(text)
TO lab_app;
