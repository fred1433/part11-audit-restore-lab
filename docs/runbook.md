# Runbook template: PostgreSQL 16 on Cloud SQL, batch-record database

A model to adapt under change control, not a procedure for any particular installation.
Placeholders are in angle brackets (`<INSTANCE>`, `<BUCKET>`, `<REGION>`). Every section says what
**ran here** (in this lab: PostgreSQL 16 containers, in CI and with Docker) and what **remains to execute** on a real
environment. `gcloud` commands are given for orientation: check each one against the current
Google Cloud documentation before it enters an approved procedure.

## 0. Conventions

- Roles: `lab_owner` (NOLOGIN, owns everything), `lab_migrator` (migrations, must `SET ROLE`),
  `lab_app` (API functions and SELECT only). On Cloud SQL there is no SUPERUSER; the highest role is
  `cloudsqlsuperuser`. Decide and write down who holds it, and how that access is logged.
- Verification outcomes: `verified`, `anomaly_detected`, `could_not_verify`. Only `verified` is
  green. `could_not_verify` is never closed as a false alarm without a written reason.
- Manifest: the chain heads and row counts (`audit.manifest()`), stored outside the database.

## 1. Deploy (schema migrations)

Ran here: `scripts/lib.sh` applies `db/migrations/*.sql` in order, one transaction per file, as
`lab_migrator`, and records each file's SHA-256 in `ops.schema_migration`.

To execute on a real environment:
1. The change record names the migration files and their SHA-256.
2. Take a manifest (section 3) and keep it with the change record.
3. Apply as the migration role; never as the application role.
4. Run the pgTAP suite against the migrated database (a validation copy first).
5. Verify all chains against the manifest of step 2. Expected: `verified` for every chain.
6. Compare `ops.schema_migration` with the change record.

A migration never updates stored digests. A new canonical form is a new version used for new rows.

## 2. Release (application)

To execute: deploy the API and the worker images by digest; record image digests, commit and
migration version in the release record. Roll back by image digest. No release changes data
outside a migration that went through section 1.

## 3. Backup

Ran here: `pg_dump -Fc` of a committed synthetic dataset, manifest taken on the same state
(writes suspended, manifest checked again after the dump), both files hashed.

To execute on a real environment:
1. Cloud SQL automated backups and point-in-time recovery are enabled (instance settings,
   retention days recorded).
2. A scheduled logical export, separate from automated backups, for example
   `gcloud sql export sql <INSTANCE> gs://<BUCKET>/exports/<DATE>/lab.sql.gz --database=<DB>`.
3. With each export, the manifest (`SELECT audit.manifest()`) is written next to it, with a
   SHA-256 of both files.
4. The bucket has a retention policy, locked once approved, so neither exports nor manifests can be
   deleted or replaced before the retention period ends.
5. The export service account can write to the bucket and cannot delete.

## 4. Restore (logical export)

Ran here, in full: `scripts/restore_drill.sh`. Its dated record is in `reports/`.

Order, which matters:
1. Restore into a new, empty instance or database. Never over the source.
2. Recreate roles explicitly first (`db/roles.sql`, application role NOLOGIN): a dump does not
   carry roles, nor `ALTER DATABASE ... SET` settings when made without `--create`.
3. Apply database-level privileges (`db/database.sql`), then restore.
4. Verify every chain against the manifest stored with the export, **before anything is written
   to the restored copy** (no test data, no reseeding, no application start).
5. Export a readable copy of one released lot and file it with the drill record.
6. Only then run the test suite on the copy, and decide about any use of it.

Observed here: the source database had `TimeZone = America/Chicago` set at database level; the
restored database ran in the server default (UTC). A digest over `row::text` changes across such a
restore; a digest over `canon_v1` does not (see the drill record).

## 5. Point-in-time recovery (Cloud SQL)

Not executed here. A Cloud SQL PITR creates a **new instance**, for example
`gcloud sql instances clone <INSTANCE> <NEW_INSTANCE> --point-in-time=<RFC3339 UTC time>`.

To execute as a drill:
1. Choose the target time and the manifest taken closest before it.
2. Clone; nothing connects to the new instance yet (section 7).
3. Verify all chains on the clone against that manifest. Rows written after the manifest are
   expected: report them separately; every chain head of the manifest must still be present,
   unchanged, at its position.
4. Record times, instance names, outcomes; delete the clone or keep it per the change record.

## 6. Alerts

Each alert says what was checked, the outcome, and the first triage step.

| Alert | Check | First triage step |
|---|---|---|
| Export missing | newest export older than the schedule allows | export job logs; bucket listing |
| Export size | size differs from the previous export beyond the agreed bound | row counts in the two manifests |
| Export checksum | stored SHA-256 differs from the file | treat as altered; do not restore from it |
| Manifest missing | export without manifest | restore cannot be verified: `could_not_verify` |
| Chain `anomaly_detected` | verifier on production or on a restored copy | read `audit.verify_chain` details; compare with the last manifest; quality is informed |
| Chain `could_not_verify` | unknown canonical form, chain absent from the manifest | fix the verifier input, rerun; never close as green |

Before calling an anomaly a false alarm, rule out the three causes reproduced in this lab, each in
writing: a digest over session-dependent text (TimeZone, DateStyle, IntervalStyle); a digest
computed outside the database with less precision; concurrent appends to one chain without a lock.
Then, and only then, decide whether it is a real change.

## 7. Drills: keep the restored copy inert

During any drill or PITR:
- The application role is NOLOGIN on the copy (ran here, checked by the drill).
- No API, worker or scheduled job is pointed at the copy: workers read their connection from
  configuration that the drill does not touch, and scheduled jobs that could target the copy are
  paused for the drill (for example `gcloud scheduler jobs pause <JOB> --location=<REGION>`).
- Outbound integrations (email, label printers, ERP exports) are disabled for the copy.
- Writes on the source are suspended only for the manifest and dump window, then resumed (ran here).

## 8. Secrets

To execute: database passwords in Secret Manager, one secret per role, read by the service that
needs it; rotation dates recorded; no secret in the repository, the image or CI logs. In this lab,
passwords are throwaway values for local and CI databases only.

## 9. Access

To execute: list who holds `cloudsqlsuperuser`, the migration role and console access; review on a
fixed schedule; break-glass access is time-limited and logged. A privileged change outside a
migration is detected by verification against the manifest, not prevented by the database.
