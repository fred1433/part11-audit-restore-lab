"""canon_v1 in Python (standard library only), written from canon/canon_v1.md.

A second implementation, independent of the SQL code in db/migrations/: the vectors in
canon_v1_vectors.json are checked against both, and scripts/verify_external.py uses this one to
recompute digests itself, from values read with PostgreSQL's built-in output functions.

Row values are Python values: text as str or None, integers as int, numeric as the str that
PostgreSQL prints (numeric_out), timestamps as aware datetime, booleans as bool, intervals as a tuple
(months, days, seconds as Decimal) or None.
"""
import hashlib
import re
from datetime import datetime, timedelta, timezone
from decimal import Decimal

NULL = "\\N"
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def text(v):
    if v is None:
        return NULL
    return v.replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r")


def ts(v):
    if v is None:
        return NULL
    u = v.astimezone(timezone.utc)
    return u.strftime("%Y-%m-%dT%H:%M:%S") + ".%06dZ" % u.microsecond


def num(v):
    return NULL if v is None else str(v)


def integer(v):
    return NULL if v is None else str(int(v))


def boolean(v):
    return NULL if v is None else ("t" if v else "f")


def interval(v):
    if v is None:
        return NULL
    months, days, seconds = v
    return "P%dM%dDT%sS" % (months, days, Decimal(seconds).quantize(Decimal("0.000001")))


def sha256_hex(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def _form(table, fields):
    return "canon_v1\n" + "table=%s\n" % table + "".join("%s=%s\n" % (k, v) for k, v in fields)


def lot(r):
    return _form("batch.lot", [
        ("lot_id", text(r["lot_id"])), ("product_name", text(r["product_name"])),
        ("master_record_ref", text(r["master_record_ref"])), ("opened_by", text(r["opened_by"])),
        ("opened_by_name", text(r["opened_by_name"])), ("opened_at", ts(r["opened_at"]))])


def entry(r):
    return _form("batch.entry", [
        ("entry_id", integer(r["entry_id"])), ("lot_id", text(r["lot_id"])), ("step_code", text(r["step_code"])),
        ("field_name", text(r["field_name"])), ("value_text", text(r["value_text"])),
        ("value_num", num(r["value_num"])), ("unit", text(r["unit"])), ("duration", interval(r["duration"])),
        ("performed_by", text(r["performed_by"])), ("performed_by_name", text(r["performed_by_name"])),
        ("performed_at", ts(r["performed_at"])), ("supersedes_entry_id", integer(r["supersedes_entry_id"])),
        ("correction_reason", text(r["correction_reason"]))])


def signature(r):
    return _form("batch.signature", [
        ("signature_id", integer(r["signature_id"])), ("lot_id", text(r["lot_id"])),
        ("target_kind", text(r["target_kind"])), ("target_entry_id", integer(r["target_entry_id"])),
        ("signer_person_id", text(r["signer_person_id"])), ("printed_name", text(r["printed_name"])),
        ("meaning", text(r["meaning"])), ("signed_at", ts(r["signed_at"])),
        ("signed_digest", text(r["signed_digest"])), ("auth_components", text(r["auth_components"])),
        ("auth_user_id", text(r["auth_user_id"]))])


def event(r):
    return _form("audit.event", [
        ("chain_id", text(r["chain_id"])), ("chain_seq", integer(r["chain_seq"])), ("row_table", text(r["row_table"])),
        ("row_key", text(r["row_key"])), ("row_digest", text(r["row_digest"])), ("prev_hash", text(r["prev_hash"])),
        ("recorded_at", ts(r["recorded_at"])), ("db_session", text(r["db_session"]))])


def lot_snapshot(lot_id, upto_seq, items):
    """items: (chain_seq, row_table, row_key, current row digest or None), in chain order."""
    head = _form("batch.lot_snapshot", [("lot_id", text(lot_id)), ("upto_chain_seq", integer(upto_seq))])
    return head + "".join("item=%d:%s:%s:%s\n" % (seq, t, k, text(d)) for seq, t, k, d in items)


def person(r):
    return _form("batch.person", [
        ("person_id", text(r["person_id"])), ("printed_name", text(r["printed_name"])),
        ("is_quality", boolean(r["is_quality"]))])


def credential(r):
    return _form("batch.credential", [
        ("user_id", text(r["user_id"])), ("person_id", text(r["person_id"])),
        ("secret_hash", text(r["secret_hash"])), ("active", boolean(r["active"]))])


def schema_migration(r):
    return _form("ops.schema_migration", [
        ("version", text(r["version"])), ("file_sha256", text(r["file_sha256"])),
        ("applied_at", ts(r["applied_at"])), ("applied_by", text(r["applied_by"]))])


REFERENCE_FORMS = {"batch.person": (person, "person_id"), "batch.credential": (credential, "user_id"),
                   "ops.schema_migration": (schema_migration, "version")}


def reference_digest(table, rows):
    form, key = REFERENCE_FORMS[table]
    ordered = sorted(rows, key=lambda r: r[key].encode("utf-8"))   # bytes order, as COLLATE "C"
    body = "".join("row=%s\n" % sha256_hex(form(r)) for r in ordered)
    return sha256_hex("canon_v1\ntable=reference_set\nset=%s\n" % table + body)


# Parsers for the vector file and for values read from PostgreSQL.
_ISO = re.compile(r"^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.(\d{1,6}))?(Z|[+-]\d\d:\d\d)$")
_IVL = re.compile(r"^P(-?\d+)M(-?\d+)DT(-?\d+(?:\.\d+)?)S$")


def ts_from_iso(s):
    m = _ISO.match(s)
    if not m:
        raise ValueError("not an ISO 8601 timestamp: %r" % s)
    y, mo, d, h, mi, se, frac, off = m.groups()
    micro = int((frac or "0").ljust(6, "0"))
    if off == "Z":
        tz = timezone.utc
    else:
        sign = 1 if off[0] == "+" else -1
        tz = timezone(sign * timedelta(hours=int(off[1:3]), minutes=int(off[4:6])))
    return datetime(int(y), int(mo), int(d), int(h), int(mi), int(se), micro, tzinfo=tz)


def ts_from_epoch(s):
    """extract(epoch FROM timestamptz)::text, exact to the microsecond."""
    if s is None:
        return None
    if s in ("Infinity", "-Infinity"):
        raise ValueError("canon_v1 has no encoding for an infinite timestamp")
    return EPOCH + timedelta(microseconds=int(Decimal(s) * 1000000))


def interval_from_canon(s):
    if s is None:
        return None
    m = _IVL.match(s)
    if not m:
        raise ValueError("not a canon_v1 interval: %r" % s)
    return int(m.group(1)), int(m.group(2)), Decimal(m.group(3))


def row_from_vector(table, row):
    """Vector rows hold timestamps as ISO 8601 text and intervals in canon_v1 form."""
    r = dict(row)
    for k in ("opened_at", "performed_at", "signed_at", "recorded_at", "applied_at"):
        if k in r and r[k] is not None:
            r[k] = ts_from_iso(r[k])
    if "duration" in r:
        r["duration"] = interval_from_canon(r["duration"])
    return r


def vector_text(table, row):
    r = row_from_vector(table, row)
    if table == "batch.lot_snapshot":
        return lot_snapshot(r["lot_id"], r["upto_chain_seq"],
                            [(i["chain_seq"], i["row_table"], i["row_key"], i["row_digest"]) for i in r["items"]])
    forms = {"batch.lot": lot, "batch.entry": entry, "batch.signature": signature, "audit.event": event,
             "batch.person": person, "batch.credential": credential, "ops.schema_migration": schema_migration}
    return forms[table](r)
