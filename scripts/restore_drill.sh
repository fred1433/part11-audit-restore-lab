#!/usr/bin/env bash
# Restore drill, logical export restore (pg_dump / pg_restore). One script, in order:
#   1 source database, synthetic records written by a real lab_app connection, committed
#   2 writes suspended (application role NOLOGIN); lab-only freeze, see docs/runbook.md section 3
#   3 manifest (chain heads, counts, reference digests), written outside the database
#   4 pg_dump; manifest taken again: state unchanged; writes resumed on the source
#   5 roles recreated on a blank instance, restore as lab_owner (not a superuser)
#   6 verification BEFORE anything is written: external verifier (stored values read with built-in
#     output functions, catalog compared with the repository's), then the in-database verifier
#   7 readable export, pgTAP on the copy (pgTAP removed again afterwards)
#   8 negative controls: a row removed, a value changed with the verifier replaced, the same with a
#     cast that disguises the value, an API function replaced, the user IDs and migration ledger
#     removed: each must fail; the dump with the cast is also refused by a restore as lab_owner
#   9 full pgTAP suite on a second restored copy (it writes test data); the first copy is left as
#     restored, so it still verifies after the drill
# Writes out/drill/ and the dated report out/drill/restore-drill-report.md.
source "$(dirname "$0")/lib.sh"
: "${TARGET_PGHOST:?set TARGET_PGHOST to a blank PostgreSQL 16 instance}"
: "${TARGET_PGPORT:=5432}" "${TARGET_PGUSER:=postgres}" "${TARGET_PGPASSWORD:=}"
SRC_DB=lab_drill
rm -rf out/drill
mkdir -p out/drill
D=out/drill
RESULTS=$D/results.tsv; STEPS=$D/steps.tsv; ENVF=$D/env.tsv; OBS=$D/observations.tsv
: > "$RESULTS"; : > "$STEPS"; : > "$ENVF"; : > "$OBS"

step()   { printf '%s\t%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >> "$STEPS"; log "$*"; }
record() { printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$@" >> "$RESULTS"; log "  [$6] $1 $3: $5"; }
envv()   { printf '%s\t%s\n' "$1" "$2" >> "$ENVF"; }
obs()    { printf '%s\t%s\n' "$1" "$2" >> "$OBS"; }
verdict() { [[ "$1" == "$2" ]] && echo PASS || echo FAIL; }
tgt() { PGHOST="$TARGET_PGHOST" PGPORT="$TARGET_PGPORT" PGUSER="$TARGET_PGUSER" PGPASSWORD="$TARGET_PGPASSWORD" "$@"; }
# tgt_owner: on the target, as the migration login, which then acts as lab_owner (not a superuser).
tgt_owner() { PGHOST="$TARGET_PGHOST" PGPORT="$TARGET_PGPORT" PGUSER=lab_migrator PGPASSWORD="$LAB_MIGRATOR_PASSWORD" "$@"; }
# restore_as_owner <db>: blank database on the target, privileges, then pg_restore --role=lab_owner.
restore_as_owner() {
  check_db_name "$1"
  tgt "${PSQL[@]}" -d postgres -c "DROP DATABASE IF EXISTS $1" -c "CREATE DATABASE $1" >/dev/null
  tgt "${PSQL[@]}" -d "$1" -f db/database.sql
  tgt_owner pg_restore --exit-on-error --role=lab_owner -d "$1" "$D/lab_drill.dump"
}
# has_all <file> <text>...: every text is found in the file.
has_all() { local f="$1"; shift; for t in "$@"; do grep -qF -- "$t" "$f" || return 1; done; }
sha() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1 || shasum -a 256 "$1" | cut -d' ' -f1; }
# verify_indb <tgt|src> <db> <out>: in-database verify_all against the manifest; prints the outcome.
verify_indb() {
  local where="$1" db="$2" out="$3" runner=()
  [[ "$where" == tgt ]] && runner=(tgt)
  ${runner[@]+"${runner[@]}"} "${PSQL[@]}" -At -F ' | ' -d "$db" -v manifest_file="$D/manifest.json" -f scripts/sql/verify_all.sql > "$out"
  if grep -q ' | anomaly_detected | ' "$out"; then echo anomaly_detected
  elif grep -q ' | could_not_verify | ' "$out" || [[ ! -s "$out" ]]; then echo could_not_verify
  else echo verified; fi
}
# verify_ext <db> <out>: external verifier on the target; prints the outcome.
verify_ext() {
  tgt python3 scripts/verify_external.py --manifest "$D/manifest.json" --db "$1" --out "$2" > /dev/null || true
  if grep -q ' | anomaly_detected | ' "$2"; then echo anomaly_detected
  elif grep -q ' | could_not_verify | ' "$2" || [[ ! -s "$2" ]]; then echo could_not_verify
  else echo verified; fi
}
anomalies() { grep ' | anomaly_detected | ' "$1" | awk -F' [|] ' '{printf "%s%s: %s", (NR > 1 ? " / " : ""), $1, $3}'; }

envv started_utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
envv commit "$(git rev-parse HEAD 2>/dev/null || echo unknown)"
envv working_tree "$( [[ -z "$(git status --porcelain 2>/dev/null)" ]] && echo clean || echo 'modified (see git status)')"
envv image "${LAB_IMAGE:-not recorded (set LAB_IMAGE)}"
envv source_server "$("${PSQL[@]}" -At -d postgres -c 'SELECT version()')"
envv target_server "$(tgt "${PSQL[@]}" -At -d postgres -c 'SELECT version()')"
envv pg_dump "$(pg_dump --version)"
envv pg_restore "$(pg_restore --version)"
envv python "$(python3 --version 2>&1)"
envv catalog_reference_sha256 "$(sha db/catalog_reference.txt)"
[[ -n "${GITHUB_RUN_ID:-}" ]] && envv ci_run "${GITHUB_SERVER_URL}/${GITHUB_REPOSITORY}/actions/runs/${GITHUB_RUN_ID}"

# 1 ------------------------------------------------------------------------------------------
step "source: fresh database $SRC_DB (roles, privileges, migrations as lab_migrator, synthetic people)"
fresh_db "$SRC_DB"
"${PSQL[@]}" -d "$SRC_DB" -c "ALTER DATABASE $SRC_DB SET timezone = 'America/Chicago'"
step "source: synthetic records written through the API by a lab_app connection, committed"
PGUSER=lab_app PGPASSWORD="$LAB_APP_PASSWORD" "${PSQL[@]}" -d "$SRC_DB" -f scripts/seed_synthetic.sql
counts="$("${PSQL[@]}" -At -d "$SRC_DB" -c "SELECT format('%s lots, %s entries (of which corrections: %s), %s signatures, %s audit events, all written by session %s',
  (SELECT count(*) FROM batch.lot), (SELECT count(*) FROM batch.entry),
  (SELECT count(*) FROM batch.entry WHERE supersedes_entry_id IS NOT NULL),
  (SELECT count(*) FROM batch.signature), (SELECT count(*) FROM audit.event),
  (SELECT string_agg(DISTINCT db_session, ', ') FROM audit.event))")"
envv dataset "$counts"
n_entries="$("${PSQL[@]}" -At -d "$SRC_DB" -c "SELECT count(*) FROM batch.entry")"
[[ "$n_entries" -gt 0 ]] || die "seed produced no entries"

# 2 ------------------------------------------------------------------------------------------
step "writes suspended: lab_app set NOLOGIN on the source, its sessions terminated (lab freeze)"
resume_writes() { "${PSQL[@]}" -d postgres -c "ALTER ROLE lab_app LOGIN" >/dev/null 2>&1 || true; }
trap resume_writes EXIT
"${PSQL[@]}" -d postgres -c "ALTER ROLE lab_app NOLOGIN" \
  -c "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE usename = 'lab_app'" >/dev/null

# 3 ------------------------------------------------------------------------------------------
step "manifest (chain heads, counts, reference digests) taken on the source, written outside the database"
"${PSQL[@]}" -At -d "$SRC_DB" -c "SELECT jsonb_pretty(audit.manifest())" > "$D/manifest.json"
envv manifest_sha256 "$(sha "$D/manifest.json")"
o="$(verify_indb src "$SRC_DB" "$D/verify_source.txt")"
record D-01 URS-16 "source verifies against its manifest before the dump (in-database verifier)" verified "$o" "$(verdict "$o" verified)"
"${PSQL[@]}" -At -F $'\t' -d "$SRC_DB" -f /dev/stdin > "$D/probe_row_text_source.tsv" <<'SQL'
SELECT entry_id, encode(sha256(convert_to(e::text, 'UTF8')), 'hex') FROM batch.entry e ORDER BY 1;
SQL
src_tz="$("${PSQL[@]}" -At -d "$SRC_DB" -c 'SHOW TimeZone')"

# 4 ------------------------------------------------------------------------------------------
step "pg_dump -Fc of $SRC_DB"
pg_dump -Fc -d "$SRC_DB" -f "$D/lab_drill.dump"
envv dump_sha256 "$(sha "$D/lab_drill.dump")"
same="$("${PSQL[@]}" -At -d "$SRC_DB" -v manifest_file="$D/manifest.json" -f scripts/sql/same_state.sql)"
record D-02 URS-16 "state unchanged between manifest and dump" "manifest after the dump equals the one before" \
  "$([[ "$same" == t ]] && echo equal || echo different)" "$(verdict "$same" t)"
[[ "$same" == t ]] || die "the source changed between the manifest and the dump"
step "writes resumed on the source (lab_app LOGIN), right after the stability check"
resume_writes; trap - EXIT
login="$("${PSQL[@]}" -At -d postgres -c "SELECT rolcanlogin FROM pg_roles WHERE rolname = 'lab_app'")"
record D-03 URS-19 "writes resumed on the source once manifest and dump are taken" "lab_app can log in again" \
  "$([[ "$login" == t ]] && echo yes || echo no)" "$(verdict "$login" t)"

# 5 ------------------------------------------------------------------------------------------
step "target: check the instance is blank"
blank="$(tgt "${PSQL[@]}" -At -d postgres -c "SELECT (SELECT count(*) FROM pg_roles WHERE rolname LIKE 'lab\_%') + (SELECT count(*) FROM pg_database WHERE datname LIKE 'lab\_%')")"
record D-04 URS-16 "restore target is a blank instance" "no lab role, no lab database" \
  "$blank lab roles or databases found" "$(verdict "$blank" 0)"
[[ "$blank" == 0 ]] || die "the target is not blank (restart it: docker compose restart blank)"
step "target: roles recreated explicitly from db/roles.sql (pg_dump does not carry roles), lab_app NOLOGIN"
tgt "${PSQL[@]}" -d postgres -v app_login=NOLOGIN -f db/roles.sql
step "pg_restore into the blank instance, connected as lab_migrator with --role=lab_owner (not a superuser)"
restore_as_owner "$SRC_DB"

# 6 ------------------------------------------------------------------------------------------
step "restored records verified against the manifest, before anything is written: external verifier, then in-database"
o="$(verify_ext "$SRC_DB" "$D/verify_restored_external.txt")"
record D-05 URS-16 "restored copy, external verifier (scripts/verify_external.py: stored values read with built-in output functions, catalog compared with the repository's and with the manifest)" verified "$o" "$(verdict "$o" verified)"
o="$(verify_indb tgt "$SRC_DB" "$D/verify_restored.txt")"
record D-06 URS-16 "restored copy, in-database verifier (functions restored from the dump)" verified "$o" "$(verdict "$o" verified)"
tgt_tz="$(tgt "${PSQL[@]}" -At -d "$SRC_DB" -c 'SHOW TimeZone')"
tgt "${PSQL[@]}" -At -F $'\t' -d "$SRC_DB" -f /dev/stdin > "$D/probe_row_text_restored.tsv" <<'SQL'
SELECT entry_id, encode(sha256(convert_to(e::text, 'UTF8')), 'hex') FROM batch.entry e ORDER BY 1;
SQL
moved="$(python3 -c 'import sys
a = dict(l.split("\t") for l in open(sys.argv[1]).read().split("\n") if l)
b = dict(l.split("\t") for l in open(sys.argv[2]).read().split("\n") if l)
print(sum(1 for k in a if a[k] != b.get(k)), len(a))' "$D/probe_row_text_source.tsv" "$D/probe_row_text_restored.tsv")"
obs "Session time zone" "source database default: $src_tz; restored database default: $tgt_tz. pg_dump without --create does not carry ALTER DATABASE ... SET timezone."
obs "Scenario (a) across this restore" "digests over row::text that change between source and restored copy, default sessions: ${moved% *} of ${moved#* } entries. canon_v1 digests: verified (D-05, D-06)."

# 7 ------------------------------------------------------------------------------------------
step "human-readable export of the restored lot SYN-LOT-0001"
tgt "${PSQL[@]}" -At -d "$SRC_DB" -c "SELECT batch.export_lot('SYN-LOT-0001')" > "$D/SYN-LOT-0001_restored.txt"
x="$D/SYN-LOT-0001_restored.txt"
if grep -q '^    corrects entry #[0-9]*, reason: "Transcription error' "$x" && grep -q '| SUPERSEDED by entry #' "$x" \
   && grep -q '^signature #[0-9]* | approved for release | lot record | "Robin Okafor (synthetic)" \[P-QA1\] |' "$x" \
   && grep -q '^signature #[0-9]* | verified | entry #' "$x" && grep -q 'duration 00:20:00' "$x" \
   && grep -q 'performed by "Alex Moreno (synthetic)" \[P-OP1\]' "$x"; then ex=complete; else ex=incomplete; fi
record D-07 URS-15 "human-readable copy of the restored lot" "content, correction, signatures with name, time, meaning" \
  "$ex (SYN-LOT-0001_restored.txt)" "$(verdict "$ex" complete)"

step "pgTAP on the restored copy (tests/drill/URS-16_restored_record.sql)"
tgt "${PSQL[@]}" -d "$SRC_DB" -c "CREATE EXTENSION IF NOT EXISTS pgtap" >/dev/null
set +e
tgt env LAB_MANIFEST="$D/manifest.json" pg_prove -v -d "$SRC_DB" tests/drill/URS-16_restored_record.sql > "$D/restored_record.tap" 2>&1
rc=$?
set -e
n_ok="$(grep -cE '^ok [0-9]+' "$D/restored_record.tap" || true)"; n_all="$(grep -cE '^(not )?ok [0-9]+' "$D/restored_record.tap" || true)"
record D-08 "URS-16, URS-19" "restored-record assertions (pgTAP)" "all pass" "$n_ok/$n_all pass" "$( [[ $rc -eq 0 && $n_all -gt 0 ]] && echo PASS || echo FAIL)"
tgt "${PSQL[@]}" -d "$SRC_DB" -c "DROP EXTENSION pgtap" >/dev/null   # the copy is left with the catalog it was restored with

# 8 ------------------------------------------------------------------------------------------
step "negative controls: altered copies of the same dump must fail verification"
pg_restore -f "$D/lab_drill_plain.sql" "$D/lab_drill.dump"
sig_id="$("${PSQL[@]}" -At -d "$SRC_DB" -c "SELECT signature_id FROM batch.signature WHERE lot_id = 'SYN-LOT-0001' AND meaning = 'approved for release'")"
ent_id="$("${PSQL[@]}" -At -d "$SRC_DB" -c "SELECT max(entry_id) FROM batch.entry WHERE lot_id = 'SYN-LOT-0002'")"
w1_id="$("${PSQL[@]}" -At -d "$SRC_DB" -c "SELECT min(entry_id) FROM batch.entry WHERE lot_id = 'SYN-LOT-0001' AND field_name = 'magnesium glycinate'")"
python3 scripts/drop_dump_row.py "$D/lab_drill_plain.sql" batch.signature "$sig_id" > "$D/neg_signature.sql"
python3 scripts/drop_dump_row.py "$D/lab_drill_plain.sql" batch.entry "$ent_id" > "$D/neg_entry.sql"
python3 scripts/tamper_dump.py "$D/lab_drill_plain.sql" batch.entry "$w1_id" value_num 41.250 14.250 \
  tests/drill/replace_verifier.sql > "$D/neg_value_and_verifier.sql"
cat "$D/neg_value_and_verifier.sql" tests/drill/add_cast.sql > "$D/neg_cast.sql"
cat "$D/lab_drill_plain.sql" tests/drill/replace_api_function.sql > "$D/neg_api_function.sql"
python3 scripts/drop_dump_row.py "$D/lab_drill_plain.sql" batch.credential '*' \
  | python3 scripts/drop_dump_row.py /dev/stdin ops.schema_migration '*' > "$D/neg_identity.sql"
load_neg() {  # load_neg <db> <file> [superuser]: as lab_owner, like the restore above, unless "superuser"
  check_db_name "$1"
  tgt "${PSQL[@]}" -d postgres -c "DROP DATABASE IF EXISTS $1" -c "CREATE DATABASE $1" >/dev/null
  tgt "${PSQL[@]}" -d "$1" -f db/database.sql
  if [[ "${3:-}" == superuser ]]; then tgt "${PSQL[@]}" -d "$1" -f "$2" > /dev/null
  else tgt_owner "${PSQL[@]}" -d "$1" -c "SET ROLE lab_owner" -f "$2" > /dev/null; fi
}
neg() {  # neg <id> <db> <file> <what>: external verifier must say anomaly_detected; drill pgTAP must fail
  local id="$1" db="$2" file="$3" what="$4" o rc
  load_neg "$db" "$file"
  o="$(verify_ext "$db" "$D/verify_${db}_external.txt")"
  record "$id" URS-16 "restore of a dump $what (external verifier)" anomaly_detected "$o: $(anomalies "$D/verify_${db}_external.txt")" "$(verdict "$o" anomaly_detected)"
  tgt "${PSQL[@]}" -d "$db" -c "CREATE EXTENSION IF NOT EXISTS pgtap" >/dev/null
  set +e
  tgt env LAB_MANIFEST="$D/manifest.json" pg_prove -d "$db" tests/drill/URS-16_restored_record.sql > "$D/restored_record_$db.tap" 2>&1
  rc=$?
  set -e
  record "$id-T" URS-16 "restored-record pgTAP on that copy" "fails" "$( [[ $rc -ne 0 ]] && echo 'fails (exit '$rc')' || echo passes)" "$( [[ $rc -ne 0 ]] && echo PASS || echo FAIL)"
}
neg D-09 lab_drill_neg_signature "$D/neg_signature.sql" "missing the release signature (signature $sig_id)"
neg D-10 lab_drill_neg_entry "$D/neg_entry.sql" "missing one entry (entry $ent_id)"

db=lab_drill_neg_verifier
load_neg "$db" "$D/neg_value_and_verifier.sql"
o="$(verify_ext "$db" "$D/verify_${db}_external.txt")"
oi="$(verify_indb tgt "$db" "$D/verify_${db}.txt")"
record D-11 URS-16 "restore of a dump with entry $w1_id changed (41.250 to 14.250 kg) and the in-database verifier replaced" \
  "external verifier: anomaly_detected" "$o: $(anomalies "$D/verify_${db}_external.txt"). The replaced in-database verifier says: $oi" \
  "$(verdict "$o" anomaly_detected)"
neg D-12 lab_drill_neg_identity "$D/neg_identity.sql" "without its user IDs (batch.credential) and migration ledger (ops.schema_migration)"
oi="$(verify_indb tgt lab_drill_neg_identity "$D/verify_lab_drill_neg_identity.txt")"
obs "D-12, in-database verifier" "on the copy without user IDs and migration ledger: $oi"

# D-14: the D-11 dump plus a cast (numeric AS text) that prints 41.250 where 14.250 is stored.
db=lab_drill_neg_cast
load_neg "$db" "$D/neg_cast.sql" superuser
o="$(verify_ext "$db" "$D/verify_${db}_external.txt")"
shown="$(tgt "${PSQL[@]}" -At -d "$db" -c "SELECT value_num::text FROM batch.entry WHERE entry_id = $w1_id")"
read_by_verifier="$(tgt python3 -c 'import sys; sys.path.insert(0, "scripts"); import verify_external as v
d = v.read_database(sys.argv[1]); print(v.pg_numeric(next(e["value_num"] for e in d["batch.entry"] if e["entry_id"] == int(sys.argv[2]))))' "$db" "$w1_id")"
expect=("extra cast numeric -> text" "extra function public.num_as_text(n numeric)" "changed function audit.current_row_digest(p_table text, p_key text)")
ok=FAIL; [[ "$o" != verified && "$read_by_verifier" == 14.250 ]] && has_all "$D/verify_${db}_external.txt" "${expect[@]}" && ok=PASS
record D-14 URS-16 "restore, as a superuser, of the D-11 dump plus CREATE CAST (numeric AS text) that prints 41.250 for the stored 14.250" \
  "external verifier: not verified; reads 14.250; lists the cast, its function and the replaced verifier" \
  "$o; value_num::text on that copy shows $shown, the external verifier reads $read_by_verifier; catalog: $(grep -o 'differs from the repository.*' "$D/verify_${db}_external.txt" | head -c 400)" "$ok"
db=lab_drill_neg_cast_owner
check_db_name "$db"
tgt "${PSQL[@]}" -d postgres -c "DROP DATABASE IF EXISTS $db" -c "CREATE DATABASE $db" >/dev/null
tgt "${PSQL[@]}" -d "$db" -f db/database.sql
set +e
tgt_owner "${PSQL[@]}" -d "$db" -c "SET ROLE lab_owner" -f "$D/neg_cast.sql" > "$D/restore_${db}.log" 2>&1
rc=$?
set -e
err="$(grep -m1 'ERROR' "$D/restore_${db}.log" | sed 's/^.*ERROR: *//')"
ok=FAIL; [[ $rc -ne 0 && "$err" == *"must be owner of type"* ]] && ok=PASS
record D-14-R URS-16 "the same dump restored as lab_owner (the drill's restore path, not a superuser)" "refused at CREATE CAST" \
  "$( [[ $rc -ne 0 ]] && echo "refused: $err" || echo 'loaded')" "$ok"

# D-15: a dump whose values are untouched but whose API function batch.lot_status was replaced.
db=lab_drill_neg_api
load_neg "$db" "$D/neg_api_function.sql"
o="$(verify_ext "$db" "$D/verify_${db}_external.txt")"
ok=FAIL; [[ "$o" != verified ]] && has_all "$D/verify_${db}_external.txt" "could_not_verify | differs from the repository's catalog" "changed function batch.lot_status(p_lot text)" && ok=PASS
record D-15 "URS-16, URS-22" "restore, as lab_owner, of a dump with its values untouched and the API function batch.lot_status replaced" \
  "external verifier: not verified; lists the replaced function" \
  "$o: $(grep -o 'changed function batch.lot_status([^;]*' "$D/verify_${db}_external.txt" | head -n 1); records: $(grep -c ' | verified | ' "$D/verify_${db}_external.txt") lines verified" "$ok"
# D-16: the restored copy, untouched, but with other session defaults set on its database. How values
# and constraints print must not depend on them: the external verifier pins its own session settings.
tgt "${PSQL[@]}" -d postgres -c "ALTER DATABASE $SRC_DB SET IntervalStyle = 'sql_standard'" \
  -c "ALTER DATABASE $SRC_DB SET DateStyle = 'SQL, DMY'" -c "ALTER DATABASE $SRC_DB SET extra_float_digits = 3" \
  -c "ALTER DATABASE $SRC_DB SET TimeZone = 'Asia/Tokyo'" >/dev/null
o="$(verify_ext "$SRC_DB" "$D/verify_restored_other_defaults_external.txt")"
record D-16 URS-16 "restored copy, untouched, with other database defaults (IntervalStyle sql_standard, DateStyle SQL DMY, extra_float_digits 3, TimeZone Asia/Tokyo)" \
  verified "$o" "$(verdict "$o" verified)"
tgt "${PSQL[@]}" -d postgres -c "ALTER DATABASE $SRC_DB RESET ALL" >/dev/null
for db in lab_drill_neg_signature lab_drill_neg_entry lab_drill_neg_verifier lab_drill_neg_identity \
          lab_drill_neg_cast lab_drill_neg_cast_owner lab_drill_neg_api; do
  tgt "${PSQL[@]}" -d postgres -c "DROP DATABASE IF EXISTS $db" >/dev/null
done

# 9 ------------------------------------------------------------------------------------------
step "full pgTAP suite on a second copy, lab_drill_suite, restored the same way (it writes test data); $SRC_DB stays as restored"
restore_as_owner lab_drill_suite
set +e
tgt env LAB_SKIP_SETUP=1 LAB_TEST_DB=lab_drill_suite LAB_OUT="$D/suite" bash scripts/run_tests.sh > "$D/suite_on_restored.log" 2>&1
rc=$?
set -e
n_ok="$(grep -cE '^ok [0-9]+' "$D/suite/tests/suite.tap" 2>/dev/null || true)"; n_all="$(grep -cE '^(not )?ok [0-9]+' "$D/suite/tests/suite.tap" 2>/dev/null || true)"
record D-13 URS-16 "pgTAP suite run on a second restored copy (lab_drill_suite)" "all pass" "$n_ok/$n_all pass" "$( [[ $rc -eq 0 && $n_all -gt 0 ]] && echo PASS || echo FAIL)"
envv pgtap "$(tgt "${PSQL[@]}" -At -d lab_drill_suite -c 'SELECT pgtap_version()')"
tgt "${PSQL[@]}" -d postgres -c "DROP DATABASE IF EXISTS lab_drill_suite WITH (FORCE)" >/dev/null
envv finished_utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)"

python3 scripts/write_drill_report.py "$D"
