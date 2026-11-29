# part11-audit-restore-lab

[![ci](https://github.com/fred1433/part11-audit-restore-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/fred1433/part11-audit-restore-lab/actions/workflows/ci.yml)

**An illustration lab, not a validated system.** A PostgreSQL 16 batch-record database for a
fictional dietary supplement lot, with its business rules in PL/pgSQL, tested inside the database
with pgTAP. It reproduces three audit-verification failure scenarios: two false positives and a
concurrent-write chain defect. It fixes each one, and ends with a restore drill that re-verifies
the restored records with a verifier that runs none of the restored code. Every name, lot and
value is synthetic.

Four things to check first:

- **The database writes the audit trail.** A trigger appends a hash-chained event in the same
  transaction as the record (same `xmin`), recording the login role of the session; the
  application role cannot write, change or delete it (`tests/pgtap/URS-03_audit_by_database.sql`).
- **The server clock sets every time.** `clock_timestamp()`, stored as `timestamptz` and hashed in
  UTC. `clock_timestamp()` rather than `now()`: `now()` is the start of the transaction, which in a
  long transaction can come before the action it stamps. No API function takes a time from the
  client (`URS-04`).
- **A restored copy is judged from outside.** `scripts/verify_external.py` reads the rows and
  recomputes every digest and chain in Python from the specification; a dump whose values and
  in-database verifier were both altered is caught by it, while the replaced verifier says
  `verified` (drill trial D-11).
- **Requirement, test and executed result are linked.** [Traceability matrix](reports/traceability-matrix.md)
  and [restore drill record](reports/restore-drill-2026-11-29.md), both from CI run [46274526715](https://github.com/fred1433/part11-audit-restore-lab/actions/runs/46274526715).
  A requirement is PASS there only when every piece of evidence it declares in
  [`requirements.yaml`](requirements.yaml) is present, complete and passed.

## 1. The three scenarios, reproduced

Each scenario is reproduced here with synthetic data. It is a mechanism worth ruling out, not a
claim about any particular system. Each test file runs twice: against the naive implementation
(red where the scenario says) and against the fix (green). In both runs a real alteration, made
from a state the implementation under test calls verified, is caught.

| | Kind | What the naive code does | What goes wrong | Fix | Test |
|---|---|---|---|---|---|
| (a) | false positive | hashes `row::text` | the text depends on the session: written in `America/Chicago`, checked in UTC (the `postgres:16` image default), or under another `DateStyle` / `IntervalStyle` | hash a specified form, `canon_v1` | `URS-11` |
| (b) | false positive | the Node client hashes the row | a JavaScript `Date` keeps milliseconds: `.123456Z` becomes `.123000Z`, the database checks microseconds | the database alone computes digests | `URS-12` |
| (c) | chain defect | appends after reading the chain head, no lock | two concurrent sessions read the same head and fork the chain (two events, same sequence): the audit trail is really broken | head row `FOR UPDATE`, unique `(chain_id, chain_seq)` | `URS-13` |

Scenario (c) uses two real application sessions (dblink); the test waits until the second session
is seen waiting for the lock (`pg_stat_activity`), with no fixed delay. The drill shows (a) across
a restore too: the source database had `TimeZone` set at database level, `pg_dump` without
`--create` does not carry it, and every `row::text` digest differs on the restored copy, while
`canon_v1` verifies.

After `make test` (which creates `lab_test`), with Docker:

```
docker-compose run --rm -e LAB_IMPL=naive lab bash -c 'pg_prove -v -d lab_test tests/pgtap/URS-1[123]_*.sql'   # red where the scenario is
docker-compose run --rm lab bash -c 'pg_prove -v -d lab_test tests/pgtap/URS-1[123]_*.sql'                     # green
```

`make test` runs both and fails unless the naive run fails exactly where expected
(`scripts/check_reproduction.py`).

## 2. The fix and its tests

**A specified canonical form.** [`canon/canon_v1.md`](canon/canon_v1.md) fixes fields, order,
encoding, NULL against empty string, `timestamptz` in UTC at the microsecond, `numeric` with its
stored scale (`41.250` is not `41.25`). The vectors in `canon/canon_v1_vectors.json` (lot, entries,
signatures, audit events, lot snapshot, person) hold bytes written by hand and their SHA-256,
computed outside the SQL code; they are checked against the SQL code and against a second,
Python implementation (`canon/canon_v1.py`). Stored digests are never recomputed.

**Three outcomes, and `verified` only with a manifest.** The verifier returns `verified`,
`anomaly_detected` or `could_not_verify`. It needs a manifest kept outside the database (chain
heads, row counts per table, content digests of people, user IDs and migration ledger): without a
valid one the outcome is `could_not_verify`. It checks the chain head row, the digest stored in each
row, and every lot found in the record tables, not only those with a chain. Internal checks
without a manifest are called `internally_consistent`, never `verified` (`URS-23`).

**What is prevented, detected, or neither.** Each line is a test.

| Attempt | Who | Prevented | Detected | Test |
|---|---|---|---|---|
| UPDATE, DELETE, TRUNCATE a record, signature or audit event | `lab_app` | yes: no privilege (42501) | | `URS-01`, `URS-03` |
| the same | table owner | yes: append-only trigger (LB001) | | `URS-01` |
| INSERT a record, a signature (a forged release), an audit event; move a chain head | owner (migration login after `SET ROLE`) or superuser session | yes: guard trigger, only the application login writes, through the API (LB006) | | `URS-22` |
| disable the guard, then insert a forged release | owner | no | yes, even without a manifest: event written by session `lab_migrator`; release covered by no review | `URS-22` |
| disable every trigger of the table, then insert | owner | no | yes: row with no audit event | `URS-22` |
| `DISABLE TRIGGER`, then UPDATE | owner | no | yes, against the manifest | `URS-14` |
| `session_replication_role = replica`, DELETE or TRUNCATE | superuser | no | yes, against the manifest | `URS-14` |
| rewrite a row and recompute every digest and the whole chain | superuser | no | against a manifest taken before: yes. Internal checks: `internally_consistent`. A manifest taken after: no | `URS-14` |
| rename a person, reset a password, delete user IDs or ledger rows | owner, superuser | no | yes, against the manifest; the record keeps the printed names it was written with | `URS-24`, D-12 |
| alter values in a dump and replace the in-database verifier | whoever restores it | no | yes, by the external verifier; the replaced verifier says `verified` | D-11 |

**Neither prevented nor detected**, and stated as such: a role that can become the owner can
disable the guard, write events that name the application login, recompute every chain and
replace the verifier before any manifest is taken; someone holding both an owner-capable login and
the application password can write as the application; a superuser of a self-managed server can
alter PostgreSQL itself, which the external verifier trusts to report the rows. That is outside
what a database can protect; [runbook section 9](docs/runbook.md#9-access) says how access to
those roles is controlled.

The owner role is NOLOGIN; migrations run as a separate role that must `SET ROLE` (PostgreSQL 16
`WITH INHERIT FALSE`); the application role only executes `SECURITY DEFINER` functions with a
pinned `search_path` and reads records. Superuser steps ran on a self-managed PostgreSQL 16 (the
CI service container). Cloud SQL does not grant SUPERUSER, so which of these a privileged Cloud SQL
role can do has to be checked on the real instance.

**Rules in the database, also under concurrency.** A correction is a new entry that cites the old
one with a reason (empty or whitespace-only refused, no-break and em spaces included); a signature
carries printed name, server time and meaning, and is bound to the digest of what was signed;
signing and recording need a user ID and a password (bcrypt via pgcrypto, a simulation); a weighing
is verified by a second person. Release rule, chosen for this lab: no release without a quality
review of the current record, and neither the reviewer nor the releaser may be a person who
performed an entry of the lot (persons are compared, not user IDs); after a correction the status
says `review required`, by the same condition that refuses release. Every API write locks the lot
first, then checks its rules: `URS-21` races two application sessions (release against a new
entry, entry against release, review against entry, verification against correction) and none
leaves a decision the rules would refuse.

Tests run as the application login: `lab_test.as_role()` uses `SET LOCAL SESSION AUTHORIZATION
lab_app` for one statement, so `session_user` is what the application would be. Each tested
requirement has its pgTAP file or drill trials, listed in [`requirements.yaml`](requirements.yaml)
with the CFR paragraph it cites (text read on eCFR).

## 3. The restore proof

`scripts/restore_drill.sh`, one script, logical export restore:

```mermaid
flowchart TD
  A["source: synthetic lots written by the application login<br/>writes frozen for the lab, manifest kept outside"] --> B["pg_dump -Fc<br/>manifest unchanged after it, writes resumed"]
  B --> C["blank instance: roles recreated, lab_app NOLOGIN, pg_restore"]
  C --> D["external verifier and in-database verifier<br/>before anything is written to the copy"]
  D --> E["readable export, pgTAP on the copy"]
  B --> N["negative controls: dumps missing a signature, an entry, the user IDs;<br/>a dump with a value and its verifier altered: each must fail"]
```

The record of the CI run is committed: [reports/restore-drill-2026-11-29.md](reports/restore-drill-2026-11-29.md)
(environment pinned: commit, PostgreSQL version, image digest; then requirement, trial, expected,
obtained, verdict). It tested commit `c54d9ab`; `reports/` is committed so that a reader sees the
executed evidence without running anything, and the commit that added it changed only `reports/`
and links in this README. Raw outputs of that run are in `reports/ci-run-46274526715/`; every CI run
regenerates them as the `evidence` artifact. The readable copy of the restored lot is
[reports/SYN-LOT-0001_restored.txt](reports/SYN-LOT-0001_restored.txt).

The freeze used here (application role NOLOGIN) is a lab method. For a live database, the runbook
gives the snapshot method (`pg_export_snapshot()` and `pg_dump --snapshot`), not executed here.

## Run it

With Docker (no port is published; the servers are reachable only from the lab container):

```
docker-compose up -d --wait
docker-compose run --rm lab make test
docker-compose run --rm lab make drill
docker-compose run --rm lab make matrix
docker-compose run --rm lab python3 scripts/verify_external.py --manifest out/drill/manifest.json --db lab_drill
```

With the Compose v2 plugin, `docker compose` works the same. The drill needs a blank second
instance: to run it again, `docker-compose restart blank` first (its data lives in memory).
`docker-compose down` removes everything. Without a database, `python3 canon/check_vectors.py` and
`python3 -m unittest discover -s tests/tools` check the vectors and the evidence generators.

With a local PostgreSQL 16 that has pgTAP and `pg_prove`: set `PGHOST`, `PGUSER` (a superuser),
`PGPASSWORD` for the source and `TARGET_PGHOST` (and `TARGET_PGPORT`) for an empty second instance,
then `make test`, `make drill`, `make matrix`. Condition on `pg_hba.conf`: the concurrency tests
open dblink sessions over the server's local socket as that superuser without a password, so local
socket connections must be trusted for it; `lab_app` and `lab_migrator` log in with a password from
`PGHOST`. The scripts only create or drop databases named `lab_*`.

## Simulated or not executed

- Simulated: the two identification components (user ID and password against a bcrypt hash) stand
  in for an identity provider. The password is passed to an SQL function, which a real system must
  never do (runbook section 8); password policy and sessions are not modelled.
- Self-managed PostgreSQL only: the superuser bypasses (Cloud SQL has no SUPERUSER).
- Not executed: Cloud SQL point-in-time recovery (and the prefix verification it needs, not
  implemented), Cloud SQL export and import, the snapshot-consistent export, bucket retention lock,
  backup alerts, secrets and access reviews. They are written in [`docs/runbook.md`](docs/runbook.md),
  a template to adapt under change control.
- Out of scope: device checks, controls over systems documentation, §11.300 password controls.

---

Built by Frederic de Lavenne de Choulot, The AI Pipe. A 15-minute call: https://cal.theaipipe.com
