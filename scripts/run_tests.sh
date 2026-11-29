#!/usr/bin/env bash
# Full pgTAP suite on a fresh database, then the reproduction run: the three scenarios against
# their naive implementations, which must fail exactly where expected.
source "$(dirname "$0")/lib.sh"
DB="${LAB_TEST_DB:-lab_test}"
OUT="$LAB_OUT/tests"; mkdir -p "$OUT"
printf '{"commit": "%s", "started_utc": "%s"}\n' "$(git rev-parse HEAD 2>/dev/null || echo unknown)" \
  "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$OUT/run.json"

if [[ "${LAB_SKIP_SETUP:-0}" != 1 ]]; then
  log "fresh database $DB"
  fresh_db "$DB"
fi
log "catalog of $DB, before any test object, against the repository's (db/catalog_reference.txt)"
python3 scripts/verify_external.py --catalog-of "$DB" > "$OUT/catalog.txt"
grep -v '^#' db/catalog_reference.txt | diff - "$OUT/catalog.txt" > "$OUT/catalog.diff" \
  || { head -n 20 "$OUT/catalog.diff" >&2; die "the catalog of $DB differs from db/catalog_reference.txt (make catalog regenerates it)"; }
"${PSQL[@]}" -d "$DB" -f tests/lib/setup.sql >/dev/null
log "catalog query: scripts/verify_external.py and audit.catalog_items() give the same lines"
python3 scripts/verify_external.py --catalog-of "$DB" > "$OUT/catalog_external.txt"
"${PSQL[@]}" -At -d "$DB" -c 'SELECT l FROM audit.catalog_items() l ORDER BY l COLLATE "C"' > "$OUT/catalog_indb.txt"
cmp -s "$OUT/catalog_external.txt" "$OUT/catalog_indb.txt" \
  || die "audit.catalog_items() and CATALOG_SQL in scripts/verify_external.py differ"

log "pgTAP suite (fixed implementations)"
set +e
LAB_IMPL=fixed pg_prove -v -d "$DB" tests/pgtap/*.sql > "$OUT/suite.tap" 2>&1
rc=$?
set -e
tail -n 4 "$OUT/suite.tap" >&2
[[ $rc -eq 0 ]] || { grep -E '^not ok|Failed|Dubious' "$OUT/suite.tap" >&2 || true; die "pgTAP suite failed"; }

log "reproduction: scenarios (a), (b), (c) against the naive implementations (must fail)"
set +e
LAB_IMPL=naive pg_prove -v -d "$DB" tests/pgtap/URS-11_*.sql tests/pgtap/URS-12_*.sql tests/pgtap/URS-13_*.sql \
  > "$OUT/naive.tap" 2>&1
rc_naive=$?
set -e
[[ $rc_naive -ne 0 ]] || die "the naive implementations passed: the scenarios no longer reproduce anything"
python3 scripts/check_reproduction.py "$OUT/naive.tap"
log "tests done: suite green, naive implementations red as expected"
