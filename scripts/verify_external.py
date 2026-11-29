#!/usr/bin/env python3
"""External verifier: checks a database against a manifest, reading stored values directly.

The verifier functions in the database (db/migrations/004_verify.sql) travel with every dump: a
dump whose functions were replaced can make them say anything. This script does not call them.
It reads every value through PostgreSQL's built-in output functions, as JSON (a numeric arrives
as numeric_out prints it, a time as its epoch, an interval by its components), never through a
cast, function or operator defined in the database, and recomputes canon_v1, digests, event
hashes, chain links, signature bindings, rule checks, table counts and reference digests itself
(canon/canon_v1.py). It also lists the catalog (CATALOG_SQL) and compares it:
  - with the repository's catalog, db/catalog_reference.txt (a clean install from
    db/migrations): any object added, missing or changed gives could_not_verify, with the list;
  - with the catalog digest recorded in the manifest: a difference gives anomaly_detected.
It trusts PostgreSQL itself (its built-in types, functions and catalog). A dump restored by a
superuser can alter those; the restore drill restores as lab_owner, which cannot.

usage: verify_external.py --manifest <manifest.json> --db <database> [--out <file>] [--catalog <file>]
       verify_external.py --catalog-of <database>      prints the catalog lines of a database
Connection: the usual PGHOST, PGPORT, PGUSER, PGPASSWORD (psql must be on PATH).
Prints one line per chain or check: "<chain> | <outcome> | <detail>", then the overall outcome.
Exit status: 0 verified, 1 anomaly_detected, 2 could_not_verify.
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
from collections import Counter
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "canon"))
import canon_v1 as c  # noqa: E402

APP_LOGIN = "lab_app"
MIGRATION_LOGIN = "lab_migrator"
IDENTITY_CHAIN = "identities"
TABLES = ["batch.person", "batch.credential", "ops.schema_migration", "batch.lot", "batch.entry",
          "batch.signature", "audit.event", "audit.chain_head"]
REFERENCE = ["batch.person", "batch.credential", "ops.schema_migration"]
SHA = re.compile(r"^[0-9a-f]{64}$")
CATALOG_REFERENCE = ROOT / "db" / "catalog_reference.txt"

# Same query as audit.catalog_items() in db/migrations/004_verify.sql (scripts/run_tests.sh checks
# that both give the same lines). Built-in functions only, called with their exact signatures.
CATALOG_SQL = r"""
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
"""

# Values as JSON: built-in output functions only. No ::text, no operator on a value.
DATA_SQL = r"""
SELECT json_build_object(
 'encoding', pg_encoding_to_char((SELECT encoding FROM pg_database WHERE datname = current_database())),
 'catalog', (SELECT json_agg(l) FROM (%(catalog)s) AS cat (l)),
 'structure', (SELECT coalesce(json_agg(json_build_object('schema', n.nspname, 'rel', k.relname, 'kind', k.relkind,
                 'rls', k.relrowsecurity, 'rules', (SELECT count(*) FROM pg_rewrite w WHERE w.ev_class = k.oid))), '[]')
                 FROM pg_class k JOIN pg_namespace n ON n.oid = k.relnamespace
                WHERE n.nspname = ANY (ARRAY['batch', 'audit', 'ops']::name[])),
 'batch.person', (SELECT coalesce(json_agg(json_build_object('person_id', person_id, 'printed_name', printed_name,
                 'is_quality', is_quality)), '[]') FROM batch.person),
 'batch.credential', (SELECT coalesce(json_agg(json_build_object('user_id', user_id, 'person_id', person_id,
                 'secret_hash', secret_hash, 'active', active)), '[]') FROM batch.credential),
 'ops.schema_migration', (SELECT coalesce(json_agg(json_build_object('version', version, 'file_sha256', file_sha256,
                 'applied_at', extract(epoch FROM applied_at), 'applied_by', applied_by)), '[]') FROM ops.schema_migration),
 'batch.lot', (SELECT coalesce(json_agg(json_build_object('lot_id', lot_id, 'product_name', product_name,
                 'master_record_ref', master_record_ref, 'opened_by', opened_by, 'opened_by_name', opened_by_name,
                 'opened_at', extract(epoch FROM opened_at), 'row_digest', row_digest,
                 'canon_version', canon_version)), '[]') FROM batch.lot),
 'batch.entry', (SELECT coalesce(json_agg(json_build_object('entry_id', entry_id, 'lot_id', lot_id,
                 'step_code', step_code, 'field_name', field_name, 'value_text', value_text,
                 'value_num', value_num, 'unit', unit,
                 'd_year', extract(year FROM duration), 'd_month', extract(month FROM duration),
                 'd_day', extract(day FROM duration), 'd_hour', extract(hour FROM duration),
                 'd_minute', extract(minute FROM duration), 'd_second', extract(second FROM duration),
                 'performed_by', performed_by, 'performed_by_name', performed_by_name,
                 'performed_at', extract(epoch FROM performed_at), 'supersedes_entry_id', supersedes_entry_id,
                 'correction_reason', correction_reason, 'row_digest', row_digest,
                 'canon_version', canon_version)), '[]') FROM batch.entry),
 'batch.signature', (SELECT coalesce(json_agg(json_build_object('signature_id', signature_id, 'lot_id', lot_id,
                 'target_kind', target_kind, 'target_entry_id', target_entry_id, 'signer_person_id', signer_person_id,
                 'printed_name', printed_name, 'meaning', meaning, 'signed_at', extract(epoch FROM signed_at),
                 'signed_digest', signed_digest, 'auth_components', auth_components, 'auth_user_id', auth_user_id,
                 'row_digest', row_digest, 'canon_version', canon_version)), '[]') FROM batch.signature),
 'audit.event', (SELECT coalesce(json_agg(json_build_object('event_id', event_id, 'chain_id', chain_id,
                 'chain_seq', chain_seq, 'row_table', row_table, 'row_key', row_key, 'row_digest', row_digest,
                 'prev_hash', prev_hash, 'recorded_at', extract(epoch FROM recorded_at),
                 'db_session', db_session, 'event_hash', event_hash, 'canon_version', canon_version)), '[]') FROM audit.event),
 'audit.chain_head', (SELECT coalesce(json_agg(json_build_object('chain_id', chain_id, 'head_seq', head_seq,
                 'head_hash', head_hash)), '[]') FROM audit.chain_head))
""" % {"catalog": CATALOG_SQL}


def psql_json(db, sql):
    # One read-only transaction: the catalog and the rows come from the same snapshot.
    cmd = ["psql", "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", "-d", db,
           "-c", "SET search_path = pg_catalog, pg_temp",
           # Session settings that change how values print are pinned here, whatever the
           # database or role defaults are (a restored copy may carry other defaults).
           "-c", "SET client_encoding = 'UTF8'", "-c", "SET DateStyle = 'ISO, YMD'",
           "-c", "SET IntervalStyle = 'postgres'", "-c", "SET extra_float_digits = 1",
           "-c", "SET TimeZone = 'UTC'", "-c", "SET bytea_output = 'hex'",
           "-c", "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY", "-c", sql, "-c", "COMMIT"]
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(p.stderr.strip() or "psql failed")
    return json.loads(p.stdout, parse_float=Decimal)


def read_database(db):
    return psql_json(db, DATA_SQL)


def read_catalog(db):
    return psql_json(db, "SELECT json_agg(l) FROM (%s) AS cat (l)" % CATALOG_SQL) or []


def catalog_digest(lines):
    ordered = sorted(lines, key=lambda s: s.encode("utf-8"))   # bytes order, as COLLATE "C"
    return hashlib.sha256(("lab_catalog_v1\n" + "".join(l + "\n" for l in ordered)).encode("utf-8")).hexdigest()


def load_reference(path):
    return [l for l in Path(path).read_text(encoding="utf-8").splitlines() if l and not l.startswith("#")]


def catalog_differences(reference, actual):
    """Objects added, missing or changed, by kind and name (the first two fields of a line)."""
    def by_id(lines):
        d = {}
        for l in lines:
            kind, name = (l.split(" | ") + ["", ""])[:2]
            d.setdefault("%s %s" % (kind, name), Counter())[l] += 1
        return d
    ref, act = by_id(reference), by_id(actual)
    out = []
    for k in sorted(set(ref) | set(act)):
        if k not in ref:
            out.append("extra " + k)
        elif k not in act:
            out.append("missing " + k)
        elif ref[k] != act[k]:
            out.append("changed " + k)
    return out


def is_count(v):
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def manifest_problem(m):
    if not isinstance(m, dict):
        return "the manifest is not a JSON object"
    if m.get("manifest_format") != "lab_manifest_v3":
        return "unknown manifest format %s" % m.get("manifest_format", "(missing)")
    if m.get("canon_version") != "canon_v1":
        return "unknown canonical form %s" % m.get("canon_version", "(missing)")
    if not isinstance(m.get("chains"), dict):
        return "the manifest has no chains object"
    for k, v in m["chains"].items():
        if not isinstance(v, dict):
            return "chain %s: not an object" % k
        if not is_count(v.get("head_seq")) or v["head_seq"] < 1:
            return "chain %s: head_seq must be an integer of at least 1" % k
        if not isinstance(v.get("head_hash"), str) or not SHA.match(v["head_hash"]):
            return "chain %s: head_hash must be a SHA-256" % k
        for f in ("events", "entries", "signatures"):
            if not is_count(v.get(f)):
                return "chain %s: %s must be a count" % (k, f)
    if not isinstance(m.get("tables"), dict):
        return "the manifest has no tables object"
    for t in TABLES:
        if not is_count(m["tables"].get(t)):
            return "tables: no count for %s" % t
    if not isinstance(m.get("reference"), dict):
        return "the manifest has no reference object"
    for t in REFERENCE:
        if not isinstance(m["reference"].get(t), str) or not SHA.match(m["reference"][t]):
            return "reference: no digest for %s" % t
    if not isinstance(m.get("catalog"), str) or not SHA.match(m["catalog"]):
        return "the manifest has no catalog digest"
    return None


def pg_numeric(v):
    """A numeric as numeric_out printed it (JSON number, or a string for NaN and infinities)."""
    if v is None or isinstance(v, str):
        return v
    if isinstance(v, bool):
        raise ValueError("a boolean where a numeric was expected")
    return str(v) if isinstance(v, int) else format(v, "f")


def native(d):
    """Rows as read from PostgreSQL into the Python values canon_v1.py expects."""
    ts = lambda v: c.ts_from_epoch(pg_numeric(v))  # noqa: E731
    for r in d["batch.lot"]:
        r["opened_at"] = ts(r["opened_at"])
    for r in d["batch.entry"]:
        r["value_num"] = pg_numeric(r["value_num"])
        r["performed_at"] = ts(r["performed_at"])
        if r["d_year"] is None:
            r["duration"] = None
        else:
            dec = lambda k: Decimal(pg_numeric(r[k]))  # noqa: E731
            r["duration"] = (int(dec("d_year")) * 12 + int(dec("d_month")), int(dec("d_day")),
                             dec("d_hour") * 3600 + dec("d_minute") * 60 + dec("d_second"))
    for r in d["batch.signature"]:
        r["signed_at"] = ts(r["signed_at"])
    for r in d["audit.event"]:
        r["recorded_at"] = ts(r["recorded_at"])
    for r in d["ops.schema_migration"]:
        r["applied_at"] = ts(r["applied_at"])
    return d


class Db:
    def __init__(self, d):
        self.d = d
        self.lots = {r["lot_id"]: r for r in d["batch.lot"]}
        self.entries = {str(r["entry_id"]): r for r in d["batch.entry"]}
        self.signatures = {str(r["signature_id"]): r for r in d["batch.signature"]}
        self.people = {r["person_id"]: r for r in d["batch.person"]}
        self.credentials = {r["user_id"]: r for r in d["batch.credential"]}
        self.heads = {r["chain_id"]: r for r in d["audit.chain_head"]}
        self.events = {}
        for e in d["audit.event"]:
            self.events.setdefault(e["chain_id"], []).append(e)
        for evs in self.events.values():
            evs.sort(key=lambda e: (e["chain_seq"], e["event_id"]))
        self.event_of = {(e["row_table"], e["row_key"]): e for e in d["audit.event"] if e["chain_id"] != IDENTITY_CHAIN}

    def row(self, table, key):
        return {"batch.lot": self.lots, "batch.entry": self.entries, "batch.signature": self.signatures,
                "batch.person": self.people, "batch.credential": self.credentials}.get(table, {}).get(key)

    def current_digest(self, table, key):
        r = self.row(table, key)
        if r is None:
            return None
        form = {"batch.lot": c.lot, "batch.entry": c.entry, "batch.signature": c.signature,
                "batch.person": c.person, "batch.credential": c.credential}[table]
        return c.sha256_hex(form(r))

    def snapshot(self, chain, upto):
        items = [(e["chain_seq"], e["row_table"], e["row_key"], self.current_digest(e["row_table"], e["row_key"]))
                 for e in self.events.get(chain, []) if e["chain_seq"] <= upto]
        return c.sha256_hex(c.lot_snapshot(chain, upto, items))


def chain_findings(db, chain, m):
    out = []
    add = lambda name, outcome, detail: out.append((name, outcome, detail))  # noqa: E731
    mc = m["chains"].get(chain)
    identity = chain == IDENTITY_CHAIN
    events = db.events.get(chain, [])
    prev, expect, last = None, 1, None
    for i, e in enumerate(events):
        name = "event seq %s" % e["chain_seq"]
        if e["canon_version"] != "canon_v1":
            add(name, "could_not_verify", "unknown canonical form %s" % e["canon_version"])
            prev, expect, last = e["event_hash"], e["chain_seq"] + 1, e
            continue
        if e["chain_seq"] != expect:
            add(name, "anomaly_detected", "expected sequence %s: gap, duplicate or fork in the chain" % expect)
        if e["prev_hash"] != prev:
            add(name, "anomaly_detected", "link to the previous event is broken")
        if c.sha256_hex(c.event(e)) != e["event_hash"]:
            add(name, "anomaly_detected", "event hash does not match the event content")
        rname = "%s %s" % (e["row_table"], e["row_key"])
        if identity:
            if e["db_session"] in (APP_LOGIN, MIGRATION_LOGIN):
                add(name, "anomaly_detected", "%s %s changed by session %s: identities are not changed by the "
                    "application or the migration login" % (e["row_table"], e["row_key"], e["db_session"]))
            cur = db.current_digest(e["row_table"], e["row_key"])
            later = any(x["row_table"] == e["row_table"] and x["row_key"] == e["row_key"] for x in events[i + 1:])
            if cur is None:
                add(rname, "anomaly_detected", "row audited at seq %s is missing" % e["chain_seq"])
            elif cur != e["row_digest"] and not later:
                add(rname, "anomaly_detected", "row content differs from its last audited state (seq %s)" % e["chain_seq"])
            prev, expect, last = e["event_hash"], e["chain_seq"] + 1, e
            continue
        if e["db_session"] != APP_LOGIN:
            add(name, "anomaly_detected", "written by session %s, not by the application login %s" % (e["db_session"], APP_LOGIN))
        row = db.row(e["row_table"], e["row_key"])
        if row is None:
            add(rname, "anomaly_detected", "row audited at seq %s is missing" % e["chain_seq"])
        elif row["canon_version"] != "canon_v1":
            add(rname, "could_not_verify", "row declares unknown canonical form %s" % row["canon_version"])
        else:
            cur = db.current_digest(e["row_table"], e["row_key"])
            if cur != e["row_digest"]:
                add(rname, "anomaly_detected", "row content differs from the digest audited at seq %s" % e["chain_seq"])
            if row["row_digest"] != cur:
                add(rname, "anomaly_detected", "the row_digest stored in the row differs from its content")
        prev, expect, last = e["event_hash"], e["chain_seq"] + 1, e

    if not events:
        if mc is None and chain not in db.lots:
            add("chain", "could_not_verify", "no chain %s in the database" % chain)
            return out
        add("chain", "anomaly_detected", "the lot has no audit events" if chain in db.lots
            else "chain recorded in the manifest has no audit events in the database")

    if identity:
        audited = {(e["row_table"], e["row_key"]) for e in events}
        rows = [("batch.person", k) for k in db.people] + [("batch.credential", k) for k in db.credentials]
        for t, k in rows:
            if (t, k) not in audited:
                add("%s %s" % (t, k), "anomaly_detected", "row has no audit event")
    else:
        rows = ([("batch.lot", chain)] if chain in db.lots else []) \
            + [("batch.entry", k) for k, r in db.entries.items() if r["lot_id"] == chain] \
            + [("batch.signature", k) for k, r in db.signatures.items() if r["lot_id"] == chain]
        for t, k in rows:
            ev = db.event_of.get((t, k))
            if ev is None or ev["chain_id"] != chain:
                add("%s %s" % (t, k), "anomaly_detected", "row has no audit event")

    h = db.heads.get(chain)
    end_seq, end_hash = (last["chain_seq"], last["event_hash"]) if last else (0, None)
    if h is None:
        if events or chain in db.lots:
            add("chain head", "anomaly_detected", "the chain head row is missing")
    elif h["head_seq"] != end_seq or h["head_hash"] != end_hash:
        add("chain head", "anomaly_detected", "the chain head row says seq %s; the chain ends at seq %s" % (h["head_seq"], end_seq))

    sigs = [s for s in db.signatures.values() if s["lot_id"] == chain]
    for s in sigs:
        ev = db.event_of.get(("batch.signature", str(s["signature_id"])))
        if s["target_kind"] == "entry":
            cur = db.current_digest("batch.entry", str(s["target_entry_id"]))
        elif ev is not None:
            cur = db.snapshot(chain, ev["chain_seq"] - 1)
        else:
            cur = None
        if cur != s["signed_digest"]:
            add("signature %s" % s["signature_id"], "anomaly_detected",
                "%s signature by %s no longer matches the content it signed" % (s["meaning"], s["printed_name"]))

    def seq_of(s):
        ev = db.event_of.get(("batch.signature", str(s["signature_id"])))
        return ev["chain_seq"] if ev else None
    decisions = [seq_of(s) for s in sigs if s["meaning"] in ("approved for release", "rejected") and seq_of(s)]
    if decisions:
        dec = min(decisions)
        after = [e for e in events if e["chain_seq"] > dec]
        if after:
            add("rule", "anomaly_detected", "%s event(s) recorded after the release decision at seq %s" % (len(after), dec))
        reviews = [seq_of(s) for s in sigs if s["meaning"] == "reviewed" and seq_of(s) and seq_of(s) < dec]
        review = max(reviews) if reviews else None

        def changes_record(e):
            if e["row_table"] == "batch.entry":
                return True
            s = db.signatures.get(e["row_key"]) if e["row_table"] == "batch.signature" else None
            return s is not None and s["target_kind"] == "entry"
        if review is None or any(review < e["chain_seq"] < dec and changes_record(e) for e in events):
            add("rule", "anomaly_detected",
                "the release decision at seq %s is not covered by a quality review of the record as it stood" % dec)
    for s in sigs:
        if s["target_kind"] == "entry":
            e = db.entries.get(str(s["target_entry_id"]))
            if e is not None and e["performed_by"] == s["signer_person_id"]:
                add("signature %s" % s["signature_id"], "anomaly_detected", "an entry is verified by the person who performed it")

    if mc is None:
        add("manifest", "could_not_verify", "chain %s is not covered by the manifest" % chain)
    else:
        if mc["head_seq"] != (last["chain_seq"] if last else None) or mc["head_hash"] != (last["event_hash"] if last else None):
            add("manifest", "anomaly_detected", "the chain ends at seq %s; the manifest recorded seq %s"
                % (last["chain_seq"] if last else "none", mc["head_seq"]))
        n_e = sum(1 for r in db.entries.values() if r["lot_id"] == chain)
        if mc["events"] != len(events) or mc["entries"] != n_e or mc["signatures"] != len(sigs):
            add("manifest", "anomaly_detected", "%s events, %s entries and %s signatures; the manifest recorded %s, %s and %s"
                % (len(events), n_e, len(sigs), mc["events"], mc["entries"], mc["signatures"]))
    return out


def outcome_of(outcomes):
    if "anomaly_detected" in outcomes:
        return "anomaly_detected"
    if not outcomes or "could_not_verify" in outcomes or any(o != "verified" for o in outcomes):
        return "could_not_verify"
    return "verified"


def verify(d, m, reference):
    """Returns [(chain or check, outcome, detail)]."""
    problem = manifest_problem(m)
    if problem:
        return [("(manifest)", "could_not_verify", problem)]
    if d["encoding"] != "UTF8":
        return [("(environment)", "could_not_verify", "canon_v1 is defined over UTF-8; this database uses %s" % d["encoding"])]
    lines = []
    catalog = d["catalog"] or []
    if reference is None:
        lines.append(("(catalog)", "could_not_verify", "no repository catalog to compare with"))
    else:
        diff = catalog_differences(reference, catalog)
        if diff:
            shown = diff[:12] + (["and %s more" % (len(diff) - 12)] if len(diff) > 12 else [])
            lines.append(("(catalog)", "could_not_verify", "differs from the repository's catalog "
                          "(db/catalog_reference.txt): " + "; ".join(shown)))
    if catalog_digest(catalog) != m["catalog"]:
        lines.append(("(catalog vs manifest)", "anomaly_detected", "the catalog differs from the one recorded in the manifest"))
    found = {"%s.%s" % (s["schema"], s["rel"]): s for s in d["structure"]}
    bad = []
    for t in TABLES:
        s = found.get(t)
        if s is None or s["kind"] != "r" or s["rules"] or s["rls"]:
            bad.append(("(structure %s)" % t, "could_not_verify",
                        "not a plain table without rules or row security: rows read here may not be the stored rows"))
    if bad:
        return lines + bad
    db = Db(native(d))
    chains = set(db.heads) | set(db.events) | set(db.lots) | {r["lot_id"] for r in db.entries.values()} \
        | {r["lot_id"] for r in db.signatures.values()} | set(m["chains"])
    for ch in sorted(chains):
        f = chain_findings(db, ch, m)
        if f:
            lines.append((ch, outcome_of([o for _, o, _ in f]), "; ".join("%s: %s" % (n, x) for n, _, x in f)))
        else:
            lines.append((ch, "verified", "head seq %s matches the external manifest" % m["chains"][ch]["head_seq"]))
    for t in TABLES:
        n = len(d[t])
        if n != m["tables"][t]:
            lines.append(("(table %s)" % t, "anomaly_detected", "%s rows; the manifest recorded %s" % (n, m["tables"][t])))
    for t in REFERENCE:
        if c.reference_digest(t, d[t]) != m["reference"][t]:
            lines.append(("(reference %s)" % t, "anomaly_detected", "the content of this reference set differs from the manifest"))
    return lines


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--manifest")
    ap.add_argument("--db")
    ap.add_argument("--out")
    ap.add_argument("--catalog", default=str(CATALOG_REFERENCE), help="repository catalog (default: %(default)s)")
    ap.add_argument("--catalog-of", metavar="DATABASE", help="print the catalog lines of DATABASE and exit")
    a = ap.parse_args()
    if a.catalog_of:
        lines = sorted(read_catalog(a.catalog_of), key=lambda s: s.encode("utf-8"))
        sys.stdout.write("".join(l + "\n" for l in lines))
        return
    if not a.manifest or not a.db:
        ap.error("--manifest and --db are required (or --catalog-of)")
    try:
        reference = load_reference(a.catalog)
    except OSError:
        reference = None
    try:
        m = json.loads(Path(a.manifest).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        lines = [("(manifest)", "could_not_verify", "cannot read the manifest: %s" % e)]
    else:
        try:
            lines = verify(read_database(a.db), m, reference)
        except (RuntimeError, ValueError, KeyError, TypeError, ArithmeticError) as e:
            lines = [("(database)", "could_not_verify", "cannot read the database: %s" % e)]
    overall = outcome_of([o for _, o, _ in lines])
    text = "".join("%s | %s | %s\n" % l for l in lines)
    if a.out:
        Path(a.out).write_text(text, encoding="utf-8")
    sys.stdout.write(text)
    print("overall: %s" % overall)
    sys.exit({"verified": 0, "anomaly_detected": 1}.get(overall, 2))


if __name__ == "__main__":
    main()
