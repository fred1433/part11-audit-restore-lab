#!/usr/bin/env python3
"""External verifier: checks a database against a manifest without running its code.

The verifier functions in the database (db/migrations/004_verify.sql) travel with every dump: a
dump whose functions were replaced can make them say anything. This script only reads rows, with
PostgreSQL's built-in functions, and recomputes canon_v1, digests, event hashes, chain links,
signature bindings, rule checks, table counts and reference digests itself (canon/canon_v1.py).
It trusts PostgreSQL itself (its catalog and built-in functions), not the lab's schemas.

usage: verify_external.py --manifest <manifest.json> --db <database> [--out <file>]
Connection: the usual PGHOST, PGPORT, PGUSER, PGPASSWORD (psql must be on PATH).
Prints one line per chain or check: "<chain> | <outcome> | <detail>", then the overall outcome.
Exit status: 0 verified, 1 anomaly_detected, 2 could_not_verify.
"""
import argparse
import json
import re
import subprocess
import sys
from decimal import Decimal
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "canon"))
import canon_v1 as c  # noqa: E402

APP_LOGIN = "lab_app"
TABLES = ["batch.person", "batch.credential", "ops.schema_migration", "batch.lot", "batch.entry",
          "batch.signature", "audit.event", "audit.chain_head"]
REFERENCE = ["batch.person", "batch.credential", "ops.schema_migration"]
SHA = re.compile(r"^[0-9a-f]{64}$")

# Every value is read through a built-in function; timestamps as epoch seconds (exact numeric).
QUERY = r"""
SELECT json_build_object(
 'encoding', pg_encoding_to_char((SELECT encoding FROM pg_database WHERE datname = current_database())),
 'structure', (SELECT coalesce(json_agg(json_build_object('rel', n.nspname || '.' || k.relname, 'kind', k.relkind,
                 'rls', k.relrowsecurity, 'rules', (SELECT count(*) FROM pg_rewrite w WHERE w.ev_class = k.oid))), '[]')
                 FROM pg_class k JOIN pg_namespace n ON n.oid = k.relnamespace
                WHERE n.nspname || '.' || k.relname = ANY (ARRAY[%(tables)s])),
 'batch.person', (SELECT coalesce(json_agg(json_build_object('person_id', person_id, 'printed_name', printed_name,
                 'is_quality', is_quality)), '[]') FROM batch.person),
 'batch.credential', (SELECT coalesce(json_agg(json_build_object('user_id', user_id, 'person_id', person_id,
                 'secret_hash', secret_hash, 'active', active)), '[]') FROM batch.credential),
 'ops.schema_migration', (SELECT coalesce(json_agg(json_build_object('version', version, 'file_sha256', file_sha256,
                 'applied_at', extract(epoch FROM applied_at)::text, 'applied_by', applied_by)), '[]') FROM ops.schema_migration),
 'batch.lot', (SELECT coalesce(json_agg(json_build_object('lot_id', lot_id, 'product_name', product_name,
                 'master_record_ref', master_record_ref, 'opened_by', opened_by, 'opened_by_name', opened_by_name,
                 'opened_at', extract(epoch FROM opened_at)::text, 'row_digest', row_digest,
                 'canon_version', canon_version)), '[]') FROM batch.lot),
 'batch.entry', (SELECT coalesce(json_agg(json_build_object('entry_id', entry_id, 'lot_id', lot_id,
                 'step_code', step_code, 'field_name', field_name, 'value_text', value_text,
                 'value_num', value_num::text, 'unit', unit,
                 'd_months', (extract(year FROM duration) * 12 + extract(month FROM duration))::text,
                 'd_days', extract(day FROM duration)::text,
                 'd_seconds', (extract(hour FROM duration) * 3600 + extract(minute FROM duration) * 60
                               + extract(second FROM duration))::text,
                 'performed_by', performed_by, 'performed_by_name', performed_by_name,
                 'performed_at', extract(epoch FROM performed_at)::text, 'supersedes_entry_id', supersedes_entry_id,
                 'correction_reason', correction_reason, 'row_digest', row_digest,
                 'canon_version', canon_version)), '[]') FROM batch.entry),
 'batch.signature', (SELECT coalesce(json_agg(json_build_object('signature_id', signature_id, 'lot_id', lot_id,
                 'target_kind', target_kind, 'target_entry_id', target_entry_id, 'signer_person_id', signer_person_id,
                 'printed_name', printed_name, 'meaning', meaning, 'signed_at', extract(epoch FROM signed_at)::text,
                 'signed_digest', signed_digest, 'auth_components', auth_components, 'row_digest', row_digest,
                 'canon_version', canon_version)), '[]') FROM batch.signature),
 'audit.event', (SELECT coalesce(json_agg(json_build_object('event_id', event_id, 'chain_id', chain_id,
                 'chain_seq', chain_seq, 'row_table', row_table, 'row_key', row_key, 'row_digest', row_digest,
                 'prev_hash', prev_hash, 'recorded_at', extract(epoch FROM recorded_at)::text,
                 'db_session', db_session, 'event_hash', event_hash, 'canon_version', canon_version)), '[]') FROM audit.event),
 'audit.chain_head', (SELECT coalesce(json_agg(json_build_object('chain_id', chain_id, 'head_seq', head_seq,
                 'head_hash', head_hash)), '[]') FROM audit.chain_head))
""" % {"tables": ", ".join("'%s'" % t for t in TABLES)}


def read_database(db):
    cmd = ["psql", "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", "-d", db,
           "-c", "SET search_path = pg_catalog, pg_temp", "-c", QUERY]
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(p.stderr.strip() or "psql failed")
    return json.loads(p.stdout)


def is_count(v):
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def manifest_problem(m):
    if not isinstance(m, dict):
        return "the manifest is not a JSON object"
    if m.get("manifest_format") != "lab_manifest_v2":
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
    return None


def native(d):
    """Rows as read from PostgreSQL into the Python values canon_v1.py expects."""
    for r in d["batch.lot"]:
        r["opened_at"] = c.ts_from_epoch(r["opened_at"])
    for r in d["batch.entry"]:
        r["performed_at"] = c.ts_from_epoch(r["performed_at"])
        r["duration"] = None if r["d_months"] is None else (int(Decimal(r["d_months"])), int(Decimal(r["d_days"])),
                                                            Decimal(r["d_seconds"]))
    for r in d["batch.signature"]:
        r["signed_at"] = c.ts_from_epoch(r["signed_at"])
    for r in d["audit.event"]:
        r["recorded_at"] = c.ts_from_epoch(r["recorded_at"])
    for r in d["ops.schema_migration"]:
        r["applied_at"] = c.ts_from_epoch(r["applied_at"])
    return d


class Db:
    def __init__(self, d):
        self.d = d
        self.lots = {r["lot_id"]: r for r in d["batch.lot"]}
        self.entries = {str(r["entry_id"]): r for r in d["batch.entry"]}
        self.signatures = {str(r["signature_id"]): r for r in d["batch.signature"]}
        self.heads = {r["chain_id"]: r for r in d["audit.chain_head"]}
        self.events = {}
        for e in d["audit.event"]:
            self.events.setdefault(e["chain_id"], []).append(e)
        for evs in self.events.values():
            evs.sort(key=lambda e: (e["chain_seq"], e["event_id"]))
        self.event_of = {(e["row_table"], e["row_key"]): e for e in d["audit.event"]}

    def row(self, table, key):
        return {"batch.lot": self.lots, "batch.entry": self.entries, "batch.signature": self.signatures}.get(table, {}).get(key)

    def current_digest(self, table, key):
        r = self.row(table, key)
        if r is None:
            return None
        form = {"batch.lot": c.lot, "batch.entry": c.entry, "batch.signature": c.signature}[table]
        return c.sha256_hex(form(r))

    def snapshot(self, chain, upto):
        items = [(e["chain_seq"], e["row_table"], e["row_key"], self.current_digest(e["row_table"], e["row_key"]))
                 for e in self.events.get(chain, []) if e["chain_seq"] <= upto]
        return c.sha256_hex(c.lot_snapshot(chain, upto, items))


def chain_findings(db, chain, m):
    out = []
    add = lambda name, outcome, detail: out.append((name, outcome, detail))  # noqa: E731
    mc = m["chains"].get(chain)
    events = db.events.get(chain, [])
    prev, expect, last = None, 1, None
    for e in events:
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
        if e["db_session"] != APP_LOGIN:
            add(name, "anomaly_detected", "written by session %s, not by the application login %s" % (e["db_session"], APP_LOGIN))
        row = db.row(e["row_table"], e["row_key"])
        rname = "%s %s" % (e["row_table"], e["row_key"])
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


def verify(d, m):
    """Returns [(chain or check, outcome, detail)]."""
    problem = manifest_problem(m)
    if problem:
        return [("(manifest)", "could_not_verify", problem)]
    if d["encoding"] != "UTF8":
        return [("(environment)", "could_not_verify", "canon_v1 is defined over UTF-8; this database uses %s" % d["encoding"])]
    lines = []
    found = {s["rel"]: s for s in d["structure"]}
    for t in TABLES:
        s = found.get(t)
        if s is None or s["kind"] != "r" or s["rules"] or s["rls"]:
            lines.append(("(structure %s)" % t, "could_not_verify",
                          "not a plain table without rules or row security: rows read here may not be the stored rows"))
    if lines:
        return lines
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
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--db", required=True)
    ap.add_argument("--out")
    a = ap.parse_args()
    try:
        m = json.loads(Path(a.manifest).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        lines = [("(manifest)", "could_not_verify", "cannot read the manifest: %s" % e)]
    else:
        try:
            lines = verify(read_database(a.db), m)
        except (RuntimeError, ValueError, KeyError) as e:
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
