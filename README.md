# part11-audit-restore-lab

[![ci](https://github.com/fred1433/part11-audit-restore-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/fred1433/part11-audit-restore-lab/actions/workflows/ci.yml)

**An illustration lab, not a validated system.** A PostgreSQL 16 batch-record database for a
fictional dietary supplement lot, with its business rules in PL/pgSQL, tested inside the database
with pgTAP. It reproduces three audit-verification failure scenarios: two false positives and a
concurrent-write chain defect. It fixes each one, and ends with a restore drill that re-verifies
the restored records with an external verifier that reads stored values directly, under session
settings it pins itself, and refuses a restored database whose schema objects differ from the
repository's. Every name, lot and value is
synthetic.

Four things to check first:

- **The database writes the audit trail.** A trigger appends a hash-chained event in the same
  transaction as the record (same `xmin`), recording the login role of the session; the
  application role cannot write, change or delete it (`tests/pgtap/URS-03_audit_by_database.sql`).
  People and user IDs have their own chain, and a signature records the user ID it was made with
  (`URS-24`).
- **The server clock sets every time.** `clock_timestamp()`, stored as `timestamptz` and hashed in
  UTC. `clock_timestamp()` rather than `now()`: `now()` is the start of the transaction, which in a
  long transaction can come before the action it stamps. No API function takes a time from the
  client (`URS-04`).
- **A restored copy is judged from outside.** `scripts/verify_external.py` reads every value through
  PostgreSQL's built-in output functions (as JSON), never through a cast, function or operator
  defined in the database, and recomputes every digest and chain in Python from the specification.
  It returns `could_not_verify` when the catalog (schemas, tables, functions, operators, casts,
  triggers, rules and views, `search_path` settings, other objects) differs from
  [`db/catalog_reference.txt`](db/catalog_reference.txt), a clean install of the migrations. A dump
  whose values and in-database verifier were both altered is caught, while the replaced verifier
  says `verified` (D-11); so is the same dump with a cast that prints the original value (D-14).
- **Requirement, test and executed result are linked.** [Traceability matrix](reports/traceability-matrix.md)
  and [restore drill record](reports/restore-drill-2026-11-29.md), both from CI run [46278649237](https://github.com/fred1433/part11-audit-restore-lab/actions/runs/46278649237).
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
heads, row counts per table, content digests of people, user IDs and migration ledger, and a digest
of the catalog): without a valid one the outcome is `could_not_verify`. It checks the chain head
row, the digest stored in each row, every lot found in the record tables, not only those with a
chain, and the catalog against the manifest. Internal checks without a manifest are called
`internally_consistent`, never `verified` (`URS-23`).

**What is prevented, detected, or neither.** Each line is a test. This is the only copy of the
table; [runbook section 9](docs/runbook.md#9-access) refers to it.

| Attempt | Who | Prevented | Detected | Test |
|---|---|---|---|---|
| UPDATE, DELETE, TRUNCATE a record, signature or audit event | `lab_app` | yes: no privilege (42501) | | `URS-01`, `URS-03` |
| the same | table owner | yes: append-only trigger (LB001) | | `URS-01` |
| INSERT a record, a signature (a forged release), an audit event; move a chain head | owner (migration login after `SET ROLE`), or a superuser session under its own login | yes: the guard trigger refuses every login role but `lab_app` (LB006). It checks the login role (`session_user`), not that the write came through an API function | | `URS-22` |
| set the session authorization to `lab_app`, then call a `SECURITY DEFINER` function of its own that writes a release | superuser | no: the login role is `lab_app` | while that function exists, the catalog differs from a manifest taken before it. Once it is dropped: no; the event names `lab_app` and a manifest taken afterwards verifies | `URS-22` |
| replace an API function (`batch.lot_status`) so that the application's next call writes a release | migrator (`SET ROLE` owner) | no | while it stays replaced: against a manifest taken before (catalog digest), and by the external verifier against the repository's catalog. Put back before the next manifest: no | `URS-22`, D-15 |
| disable the guard, then insert a forged release | owner | no | yes, even without a manifest: event written by session `lab_migrator`; release covered by no review | `URS-22` |
| disable every trigger of the table, then insert | owner | no | yes: row with no audit event | `URS-22` |
| `DISABLE TRIGGER`, then UPDATE | owner | no | yes, against the manifest | `URS-14` |
| `session_replication_role = replica`, DELETE or TRUNCATE | superuser | no | yes, against the manifest | `URS-14` |
| rewrite a row and recompute every digest and the whole chain | superuser | no | against a manifest taken before: yes. Internal checks: `internally_consistent`. A manifest taken after: no | `URS-14` |
| add a user ID for a person, then release a lot through the API with it | owner (migration login) | no | yes, even against a manifest taken after: the `identities` chain records the change by `lab_migrator`; the signature names the user ID | `URS-24` |
| the same | superuser session | no | no: the change is recorded with that login and the signature names the user ID, but nothing is flagged | `URS-24` |
| rename a person, reset a password, delete user IDs or ledger rows | owner, superuser | no | yes, against the manifest; the record keeps the printed names it was written with | `URS-24`, D-12 |
| alter values in a dump and replace the in-database verifier | whoever restores it | no | yes, by the external verifier (values and catalog); the replaced verifier says `verified` | D-11 |
| add to that dump a cast (numeric AS text) that prints the original value | whoever restores it as a superuser | yes, by restoring as `lab_owner`: refused at `CREATE CAST` | yes: the external verifier reads the stored 14.250 and lists the cast | D-14, D-14-R |
| replace an API function in a dump | whoever restores it | no | yes: the external verifier lists the changed function | D-15 |

The lines with "no" in both columns are this lab's limits, each shown by its test. Two more are
not in the table because no test here can show them: someone holding both an owner-capable login
and the application password can write as the application; a superuser of a self-managed server
can alter PostgreSQL itself (its catalog, its built-in functions), which the external verifier
trusts to report the stored values. That is outside what a database can protect;
[runbook section 9](docs/runbook.md#9-access) says how access to those roles is controlled.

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
flowchart LR
  A["<b>1. Source</b><br/>synthetic lots<br/>writes frozen"] --> B["<b>2. pg_dump</b><br/>manifest kept<br/>outside"]
  B --> C["<b>3. Blank instance</b><br/>roles recreated<br/>restore as lab_owner"]
  C --> D["<b>4. Verify first</b><br/>external, then<br/>in-database"]
  D --> E["<b>5. Use the copy</b><br/>readable export<br/>pgTAP"]
  B --> N["<b>Negative controls</b><br/>6 altered dumps<br/>each must fail"]
```

The restore connects as the migration login with `--role=lab_owner`: no superuser, so the dump
cannot add a cast on a built-in type or an object in `pg_catalog` (D-14-R). The full test suite
runs on a second restored copy, so the first one still verifies after the drill.

The record of the CI run is committed: [reports/restore-drill-2026-11-29.md](reports/restore-drill-2026-11-29.md)
(environment pinned: commit, PostgreSQL version, image digest; then requirement, trial, expected,
obtained, verdict). It tested commit `3748ed5`; `reports/` is committed so that a reader sees the
executed evidence without running anything, and the commit that added it changed only `reports/`
and links in this README. Raw outputs of that run are in `reports/ci-run-46278649237/`; every CI run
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
docker-compose run --rm -e PGHOST=blank lab python3 scripts/verify_external.py --manifest out/drill/manifest.json --db lab_drill
```

The last command verifies the restored copy (`PGHOST=blank`) again, after the drill: `overall: verified`.

With the Compose v2 plugin, `docker compose` works the same. The drill needs a blank second
instance: to run it again, `docker-compose restart blank` first (its data lives in memory).
`docker-compose down` removes everything. After a change to `db/migrations`, `make catalog`
regenerates `db/catalog_reference.txt`; `make test` fails while a fresh install differs from it.
Without a database, `python3 canon/check_vectors.py` and `python3 -m unittest discover -s tests/tools`
check the vectors and the evidence generators.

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
