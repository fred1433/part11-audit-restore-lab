# canon_v1: canonical form of an audited row

A digest is only as stable as the bytes it is computed over. `canon_v1` fixes those bytes so that
the same row gives the same digest in any session, on any server, before and after a restore.
Implementations: in SQL, `db/migrations/001_foundation.sql` (field encoders) and `002_records.sql`
(rows); in Python, `canon/canon_v1.py` (standard library only), written from this page and used by
`scripts/verify_external.py`. Test vectors: `canon_v1_vectors.json`, checked against the SQL code by
`tests/pgtap/URS-10_canonical_form.sql` and against the Python code by `canon/check_vectors.py`.

## Layout

```
canon_v1\n
table=<schema.table>\n
<field>=<encoded value>\n      one line per field, in the order listed below, last line included
```

- Encoding: UTF-8. No Unicode normalisation: the bytes stored are the bytes hashed.
- Line end: LF (`0x0A`) after every line, including the last.
- Digest: SHA-256 of those bytes, lowercase hexadecimal (64 characters).
- The database encoding must be UTF8; otherwise the verifier returns `could_not_verify`.

## Values

| Type | Encoding | Example |
|---|---|---|
| NULL (any type) | `\N` | `value_text=\N` |
| text | as stored, with `\` written `\\`, LF written `\n`, CR written `\r` | `reason=a\nb` |
| empty text | nothing after `=` (distinct from NULL) | `unit=` |
| timestamptz | UTC, `YYYY-MM-DDTHH:MM:SS.ffffffZ`, always six fractional digits | `2026-11-29T14:03:07.123456Z` |
| numeric | PostgreSQL's plain decimal text: stored scale kept, no exponent, no `+` | `41.250` (not `41.25`) |
| bigint | decimal | `12` |
| boolean | `t` or `f` | `is_quality=t` |
| interval | `P<months>M<days>DT<seconds>S`, seconds with six decimals, components kept apart | `P0M0DT1200.000000S` |

Why these choices:

- **timestamptz in UTC, from the value.** The text PostgreSQL prints for a timestamptz depends on the
  session (`TimeZone`, `DateStyle`). `canon_v1` reads the instant itself (`AT TIME ZONE 'UTC'`,
  `to_char`), so no session setting enters the bytes. Six digits always: PostgreSQL stores microseconds.
- **numeric keeps its scale.** `41.250` and `41.25` are equal numbers but different records (the
  first says the balance read three decimals). numeric output does not depend on the session;
  `extra_float_digits` affects only float4 and float8, which this schema does not use.
- **interval by components.** PostgreSQL keeps months, days and microseconds apart (a month is not a
  fixed number of days), so the form keeps them apart too. The printed text depends on `IntervalStyle`;
  this form does not.
- **NULL is not the empty string.** `\N` cannot collide with text, because a literal backslash is
  always written `\\`.

## Fields, in order

`batch.lot`: lot_id, product_name, master_record_ref, opened_by, opened_by_name, opened_at

`batch.entry`: entry_id, lot_id, step_code, field_name, value_text, value_num, unit, duration,
performed_by, performed_by_name, performed_at, supersedes_entry_id, correction_reason

`opened_by_name` and `performed_by_name` are the printed names copied from `batch.person` when the
row is written, so the record keeps who did what even if a person row is later changed.

`batch.signature`: signature_id, lot_id, target_kind, target_entry_id, signer_person_id,
printed_name, meaning, signed_at, signed_digest, auth_components, auth_user_id

`auth_user_id` is the user ID whose password was checked for that signing: a person may hold
several user IDs, and the signature says which one produced it.

`audit.event` (event hash): chain_id, chain_seq, row_table, row_key, row_digest, prev_hash,
recorded_at, db_session

`batch.lot_snapshot` (what a lot-level signature binds to): lot_id, upto_chain_seq, then one
`item=<chain_seq>:<row_table>:<row_key>:<row digest>` line per audited row up to that position.

Reference rows (anchored in the manifest by a set digest; people and user IDs are also chained,
one `audit.event` per change on the chain `identities`, whose `row_digest` is the digest of the row
after the change):

`batch.person`: person_id, printed_name, is_quality

`batch.credential`: user_id, person_id, secret_hash, active

`ops.schema_migration`: version, file_sha256, applied_at, applied_by

Reference set digest of a table: SHA-256 of `canon_v1\ntable=reference_set\nset=<schema.table>\n`
followed by one `row=<SHA-256 of the row's form>\n` line per row, rows ordered by their key
compared as bytes (`COLLATE "C"`).

Columns that hold the digest itself (`row_digest`) and the form name (`canon_version`) are not
part of the bytes: the first line names the form.

## Versioning

Every audited row stores `canon_version`. A future `canon_v2` is a new set of functions, used for
new rows only. **Stored digests are never recomputed**: recomputing old digests to make a check
pass would erase the evidence the check exists to keep. The verifier dispatches on
`canon_version` and returns `could_not_verify` for a form it does not know, never `verified`.

## Test vectors

`canon_v1_vectors.json` holds rows (lot, entries, signatures, audit events, a lot snapshot, a
person) with the bytes written by hand from this page and the SHA-256 of those bytes, computed with
Python's `hashlib`, not with the SQL code. To recheck the digests and the Python implementation
without PostgreSQL: `python3 canon/check_vectors.py`.
