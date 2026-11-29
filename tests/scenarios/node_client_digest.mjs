// Scenario (b): an application computes the record digest itself, client side.
//
// It follows canon_v1 to the letter, with one difference that is easy to miss: the timestamp
// goes through a JavaScript Date (the default type node-postgres gives a timestamptz), and a
// Date holds milliseconds. 14:03:07.123456Z becomes 14:03:07.123000Z, so the digest differs
// from the one the database computes at microsecond precision, on an untouched record.
//
// Usage:
//   node node_client_digest.mjs '<json array of entry rows>'      -> [{entry_id, digest}, ...]
//   node node_client_digest.mjs --vector <vectors.json> <name>    -> digest of one canon vector
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

const text = (v) => (v === null || v === undefined)
  ? '\\N'
  : String(v).replaceAll('\\', '\\\\').replaceAll('\n', '\\n').replaceAll('\r', '\\r');

// The client-side step: parse into a Date, print with six digits as canon_v1 asks.
const ts = (v) => {
  if (v === null || v === undefined) return '\\N';
  const iso = new Date(v).toISOString();          // e.g. 2026-11-29T14:03:07.123Z
  return iso.replace(/Z$/, '000Z');                // 2026-11-29T14:03:07.123000Z
};

const num = (v) => (v === null || v === undefined) ? '\\N' : String(v);  // numeric arrives as text

function canonEntry(r) {
  if (r.duration !== null && r.duration !== undefined) {
    throw new Error('this scenario client does not encode intervals');
  }
  const lines = [
    'canon_v1',
    'table=batch.entry',
    `entry_id=${num(r.entry_id)}`,
    `lot_id=${text(r.lot_id)}`,
    `step_code=${text(r.step_code)}`,
    `field_name=${text(r.field_name)}`,
    `value_text=${text(r.value_text)}`,
    `value_num=${num(r.value_num)}`,
    `unit=${text(r.unit)}`,
    'duration=\\N',
    `performed_by=${text(r.performed_by)}`,
    `performed_by_name=${text(r.performed_by_name)}`,
    `performed_at=${ts(r.performed_at)}`,
    `supersedes_entry_id=${num(r.supersedes_entry_id)}`,
    `correction_reason=${text(r.correction_reason)}`,
  ];
  return lines.join('\n') + '\n';
}

const sha256 = (s) => createHash('sha256').update(Buffer.from(s, 'utf8')).digest('hex');

const args = process.argv.slice(2);
if (args[0] === '--vector') {
  const vectors = JSON.parse(readFileSync(args[1], 'utf8'));
  const v = vectors.find((x) => x.name === args[2]);
  if (!v) { console.error(`no vector named ${args[2]}`); process.exit(2); }
  process.stdout.write(sha256(canonEntry(v.row)));
} else if (args.length === 1) {
  const rows = JSON.parse(args[0]);
  process.stdout.write(JSON.stringify(rows.map((r) => ({ entry_id: r.entry_id, digest: sha256(canonEntry(r)) }))));
} else {
  console.error('usage: node_client_digest.mjs <rows-json> | --vector <file> <name>');
  process.exit(2);
}
