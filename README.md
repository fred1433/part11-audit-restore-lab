# part11-audit-restore-lab

[![ci](https://github.com/fred1433/part11-audit-restore-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/fred1433/part11-audit-restore-lab/actions/workflows/ci.yml)

**An illustration lab, not a validated system.** A PostgreSQL 16 batch-record database for a
fictional dietary supplement lot, with its business rules in PL/pgSQL, tested inside the database
with pgTAP. It reproduces three ways an audit-trail check can raise an alarm on an untouched record,
fixes each one, and ends with a restore drill that re-verifies the restored records. Every name,
lot and value is synthetic.

Three things to check first:

- **The database writes the audit trail.** A trigger appends a hash-chained event in the same
  transaction as the record (same `xmin`); the application role cannot write, change or delete it
  (`tests/pgtap/URS-03_audit_by_database.sql`).
- **The server clock sets every time.** `clock_timestamp()`, stored as `timestamptz` and hashed in
  UTC. `clock_timestamp()` rather than `now()`: `now()` is the start of the transaction, which in a
  long transaction can come before the action it stamps. No API function takes a time from the
  client (`URS-04`).
- **Requirement, test and executed result are linked.** [Traceability matrix](reports/traceability-matrix.md)
  and [restore drill record](reports/restore-drill-2026-11-29.md), both from CI run [46269546416](https://github.com/fred1433/part11-audit-restore-lab/actions/runs/46269546416).

## 1. The anomaly, reproduced

Each scenario is reproduced here with synthetic data. It is a mechanism worth ruling out, not a
claim about any particular system. Each test file runs twice: against the naive implementation,
where the assertion "the untouched record verifies" fails (red), and against the fix (green).
In both runs a real alteration is still caught.

| | What the naive check does | Why an untouched record fails | Fix | Test |
|---|---|---|---|---|
| (a) | hashes `row::text` | the text depends on the session: written in `America/Chicago`, checked in UTC (the `postgres:16` image default), or under another `DateStyle` / `IntervalStyle` | hash a specified form, `canon_v1` | `URS-11` |
| (b) | the Node client hashes the row | a JavaScript `Date` keeps milliseconds: `.123456Z` becomes `.123000Z`, the database checks microseconds | the database alone computes digests | `URS-12` |
| (c) | appends after reading the chain head, no lock | two concurrent transactions read the same head and fork the chain (two events, same sequence) | head row `FOR UPDATE`, unique `(chain_id, chain_seq)` | `URS-13` |

Scenario (c) uses two real sessions (dblink), so the interleaving is the real one. The drill shows
(a) across a restore too: the source database had `TimeZone` set at database level, `pg_dump`
without `--create` does not carry it, and every `row::text` digest differs on the restored copy,
while `canon_v1` verifies.

```
LAB_IMPL=naive pg_prove -v -d lab_test tests/pgtap/URS-1[123]_*.sql   # red where the false alarm is
pg_prove -v -d lab_test tests/pgtap/URS-1[123]_*.sql                  # green
```

after `make test`, which creates `lab_test`. With Docker:

```
docker compose run --rm -e LAB_IMPL=naive lab pg_prove -v -d lab_test tests/pgtap/URS-1[123]_*.sql
```

`make test` runs both and fails if the naive run stops failing exactly where expected
(`scripts/check_reproduction.py`).

## 2. The fix and its tests

**A specified canonical form.** [`canon/canon_v1.md`](canon/canon_v1.md) fixes fields, order,
encoding, NULL against empty string, `timestamptz` in UTC at the microsecond, `numeric` with its
stored scale (`41.250` is not `41.25`). The vectors in `canon/canon_v1_vectors.json` hold bytes
written by hand and their SHA-256, computed outside the SQL code. Stored digests are never
recomputed; a new form would be a new version. The verifier returns `verified`,
`anomaly_detected` or `could_not_verify`, and never `verified` when it lacks what it needs.

**Prevented for the application, detected for privileged roles.**

| Attempt | Role | Result |
|---|---|---|
| UPDATE, DELETE, TRUNCATE a record, signature or audit event | `lab_app` | refused: no privilege (42501) |
| the same | table owner | refused by trigger (LB001) |
| `DISABLE TRIGGER`, then UPDATE | table owner | goes through; detected |
| `session_replication_role = replica`, DELETE or TRUNCATE | superuser | goes through; detected |
| rewrite a row and recompute every digest and the whole chain | superuser | internal check says `verified`; against the manifest of chain heads kept outside the database, `anomaly_detected` |

The owner role is NOLOGIN; migrations run as a separate role that must `SET ROLE` (PostgreSQL 16
`WITH INHERIT FALSE`); the application role only executes `SECURITY DEFINER` functions with a
pinned `search_path` and reads records. The superuser rows ran on a self-managed PostgreSQL 16 (the CI service container). Cloud SQL
does not grant SUPERUSER, so which of these a privileged Cloud SQL role can do has to be checked on
the real instance; the detection does not depend on it.

**Rules in the database.** A correction is a new entry that cites the old one with a reason (empty
refused); a signature carries printed name, server time and meaning, and is bound to the digest of
what was signed; signing and recording need a user ID and a password (bcrypt via pgcrypto,
simulated identification); a weighing is verified by a second person. Release rule, chosen for this
lab: no release without a quality review, and neither the reviewer nor the releaser may be a person
who performed an entry of the lot (persons are compared, not user IDs).

Tests run with the application's real privileges: `lab_test.as_role()` switches to `lab_app` with
`SET LOCAL ROLE` for one statement. One pgTAP file per requirement in `tests/pgtap/`, listed in
[`requirements.yaml`](requirements.yaml) with the CFR paragraph each one cites.

## 3. The restore proof

`scripts/restore_drill.sh`, one script, logical export restore:

```mermaid
flowchart LR
  A["source: committed synthetic lots,<br/>signatures, a correction"] --> B["writes suspended<br/>lab_app NOLOGIN"]
  B --> C["manifest of chain heads<br/>written outside the database"]
  C --> D["pg_dump -Fc<br/>manifest unchanged after"]
  D --> E["blank instance:<br/>roles recreated explicitly"]
  E --> F["pg_restore"]
  F --> G["verify against the manifest<br/>before anything is written"]
  G --> H["readable export,<br/>pgTAP on the copy"]
  D --> N["same dump minus one signature,<br/>minus one entry: must fail"]
```

The record of the CI run is committed: [reports/restore-drill-2026-11-29.md](reports/restore-drill-2026-11-29.md)
(environment pinned: commit, PostgreSQL version, image digest; then requirement, trial, expected,
obtained, verdict). It tested commit `b24f809`; the commit that added it changed only `reports/`
and links in this README. Raw outputs of that run are in `reports/ci-run-46269546416/`; every CI
run regenerates them as the `evidence` artifact. The readable copy of the restored lot is
[reports/SYN-LOT-0001_restored.txt](reports/SYN-LOT-0001_restored.txt). Cloud SQL point-in-time
recovery, which creates a new instance, is in the [runbook](docs/runbook.md) and was not executed
here.

## Run it

With Docker (no port is published; the servers are reachable only from the lab container):

```
docker compose up -d --wait
docker compose run --rm lab make test
docker compose run --rm lab make drill
```

The drill needs a blank second instance: to run it again, `docker compose restart blank` first
(its data lives in memory). `docker compose down` removes everything.

With a local PostgreSQL 16 that has pgTAP and `pg_prove`: set `PGHOST`, `PGUSER`, `PGPASSWORD` for
the source and `TARGET_PGHOST` (and `TARGET_PGPORT`) for an empty second instance, then `make test`,
`make drill`, `make matrix`. The scripts only create or drop databases named `lab_*`.

## Simulated or not executed

- Simulated: the two identification components (user ID and password against a bcrypt hash) stand
  in for an identity provider; password policy and sessions are not modelled.
- Self-managed PostgreSQL only: the superuser bypasses (Cloud SQL has no SUPERUSER).
- Not executed: Cloud SQL point-in-time recovery, Cloud SQL export and import, bucket retention
  lock, backup alerts, secrets and access reviews. They are written in
  [`docs/runbook.md`](docs/runbook.md), a template to adapt under change control.
- Out of scope: device checks, controls over systems documentation, §11.300 password controls.

## Layout

```
db/roles.sql, db/database.sql      roles and database privileges (replayed on a restore)
db/migrations/                     schema, canon_v1, rules, verifier (run as lab_migrator)
canon/                             canon_v1 specification and hand-written vectors
tests/pgtap/                       one file per requirement; tests/lib/setup.sql holds the naive scenarios
tests/drill/                       assertions run on the restored copy
scripts/                           run_tests.sh, restore_drill.sh, report and matrix builders
reports/                           committed evidence from one CI run
docs/runbook.md                    runbook template
```

---

Built by Frederic de Lavenne de Choulot, The AI Pipe. A 15-minute call: https://cal.theaipipe.com
