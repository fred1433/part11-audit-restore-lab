# Shared helpers. Source instance: PGHOST/PGPORT/PGUSER/PGPASSWORD (an administrator).
# Blank restore instance: TARGET_PGHOST/TARGET_PGPORT/TARGET_PGUSER/TARGET_PGPASSWORD.
set -euo pipefail

: "${LAB_MIGRATOR_PASSWORD:=local-lab-only-migrator}"
export LAB_MIGRATOR_PASSWORD
: "${LAB_APP_PASSWORD:=local-lab-only-app}"
export LAB_APP_PASSWORD
: "${LAB_OUT:=out}"
export LAB_OUT
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

PSQL=(psql -X -q -v ON_ERROR_STOP=1)

log() { printf '%s  %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }

# Only databases named lab_* are ever dropped or created by these scripts.
check_db_name() { [[ "$1" =~ ^lab_[a-z0-9_]+$ ]] || die "refusing database name '$1' (must match lab_*)"; }

# fresh_db <dbname>: drop and recreate on the source instance, roles, privileges, migrations.
fresh_db() {
  local db="$1"; check_db_name "$db"
  "${PSQL[@]}" -d postgres -c "DROP DATABASE IF EXISTS $db WITH (FORCE)" -c "CREATE DATABASE $db"
  "${PSQL[@]}" -d postgres -f db/roles.sql
  "${PSQL[@]}" -d "$db" -f db/database.sql
  migrate "$db"
  "${PSQL[@]}" -d "$db" -f db/reference/synthetic_people.sql
}

# migrate <dbname>: apply db/migrations/*.sql in order, each in one transaction, as lab_migrator.
migrate() {
  local db="$1" f v sum
  for f in db/migrations/*.sql; do
    v="$(basename "$f" .sql)"
    sum="$(sha256sum "$f" 2>/dev/null | cut -d' ' -f1 || shasum -a 256 "$f" | cut -d' ' -f1)"
    PGUSER=lab_migrator PGPASSWORD="$LAB_MIGRATOR_PASSWORD" "${PSQL[@]}" -d "$db" -1 -f "$f" \
      -c "INSERT INTO ops.schema_migration (version, file_sha256) VALUES ('$v', '$sum')"
  done
}
