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
  green, and it needs a valid manifest. `could_not_verify` is never closed as a false alarm without
  a written reason. Internal checks without a manifest (`audit.check_chain_internal`) return
  `internally_consistent` at best: never green on their own.
- Manifest: format `lab_manifest_v2` (`audit.manifest()`): chain heads, row counts per table and
  content digests of the people, user IDs and migration ledger. It is kept outside the database,
  apart from the exports, in storage the database credentials cannot write.
- Verifiers: `audit.verify_all(<manifest>)` in the database, and `scripts/verify_external.py`, which
  reads the rows with `psql` and recomputes `canon_v1` and the chains in Python. A restored copy is
  judged by the external one: the in-database verifier came with the dump (drill trial D-11).

## 1. Deploy (schema migrations)

Ran here: `scripts/lib.sh` applies `db/migrations/*.sql` in order, one transaction per file, as
`lab_migrator`, and records each file's SHA-256 in `ops.schema_migration`.

To execute on a real environment:
1. The change record names the migration files and their SHA-256.
2. Take a manifest (section 3) and keep it with the change record.
3. Apply as the migration role; never as the application role.
4. Run the pgTAP suite against the migrated database (a validation copy first).
5. Verify all chains against the manifest of step 2 (in the database and with
   `scripts/verify_external.py`). Expected: `verified` for every chain, table and reference set.
   A migration that changes the people, user IDs or ledger changes the reference digests: take a
   new manifest after it and file both with the change record.
6. Compare `ops.schema_migration` with the change record.

A migration never updates stored digests. A new canonical form is a new version used for new rows.

## 2. Release (application)

To execute: deploy the API and the worker images by digest; record image digests, commit and
migration version in the release record. Roll back by image digest. No release changes data
outside a migration that went through section 1.

## 3. Backup

Ran here: `pg_dump -Fc` of a committed synthetic dataset, manifest taken on the same state, both
files hashed. The lab gets that state with a **freeze reserved to the lab**: the application role is
set NOLOGIN and its sessions are terminated, the manifest is taken, the dump made, the manifest
taken again and compared (drill trial D-02); writes resume right after that check, and also if the
script fails (D-03). A production database is not frozen this way.

A manifest only helps if it describes exactly the state that was exported. Not executed here, the
method for a live database: in one session, `BEGIN ISOLATION LEVEL REPEATABLE READ;` then
`SELECT pg_export_snapshot();` and `SELECT audit.manifest();` in that same transaction, which stays
open while `pg_dump --snapshot=<snapshot id>` runs from a controlled client; then `COMMIT`. If an
export tool cannot be given that snapshot, its export is not bound to the manifest: use the
`pg_dump --snapshot` path, or a write freeze approved for the window.

To execute on a real environment:
1. Cloud SQL automated backups and point-in-time recovery are enabled (instance settings,
   retention days recorded).
2. A scheduled logical export, separate from automated backups, for example
   `gcloud sql export sql <INSTANCE> gs://<BUCKET>/exports/<DATE>/lab.sql.gz --database=<DB>`.
3. With each export, its manifest (taken on the same snapshot, as above) is written to a separate
   location the export and database credentials cannot write after the fact, with a SHA-256 of
   both files.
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
4. Verify every chain against the manifest of that export, **before anything is written to the
   restored copy** (no test data, no reseeding, no application start), with
   `scripts/verify_external.py`, which runs no function that came with the dump. Its verdict is
   the one recorded. The in-database verifier may be run too; on a dump that was altered together
   with its verifier, it says `verified` (D-11), so its verdict alone proves nothing.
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
   expected there. **Not implemented in this lab:** the verifiers compare a chain with the
   manifest exactly, so a clone holding later rows comes out `anomaly_detected`. A prefix check
   (every chain head of the manifest present, unchanged, at its position; later rows reported
   separately; later rows themselves verified against a later manifest) must be written and
   tested before this step can be executed.
4. Record times, instance names, outcomes; delete the clone or keep it per the change record.

## 6. Alerts

Each alert says what was checked, the outcome, and the first triage step.

| Alert | Check | First triage step |
|---|---|---|
| Export missing | newest export older than the schedule allows | export job logs; bucket listing |
| Export size | size differs from the previous export beyond the agreed bound | row counts in the two manifests |
| Export checksum | stored SHA-256 differs from the file | treat as altered; do not restore from it |
| Manifest missing | export without manifest | restore cannot be verified: `could_not_verify` |
| Chain `anomaly_detected` | verifier on production or on a restored copy | read the details of both verifiers; compare with the last manifest; quality is informed |
| Chain `could_not_verify` | no or incomplete manifest, unknown canonical form, chain absent from the manifest | fix the verifier input, rerun; never close as green |
| `internally_consistent` only | internal checks ran without a manifest | obtain the manifest and verify; not green |

The lab reproduces three audit-verification failure scenarios: two false positives and a
concurrent-write chain defect. Use them as investigation leads, not as an exhaustive list of
causes, and record each in writing:
- false positive: a digest over session-dependent text (TimeZone, DateStyle, IntervalStyle);
- false positive: a digest computed outside the database with less precision;
- not a false alarm: concurrent appends to one chain without a lock fork the chain. The records
  may be intact, but the audit trail itself is defective; it is handled as a defect.
An anomaly is closed as a false positive only with the cause shown on the records concerned.

## 7. Drills: keep the restored copy inert

During any drill or PITR:
- The application role is NOLOGIN on the copy (ran here, checked by the drill).
- No API, worker or scheduled job is pointed at the copy: workers read their connection from
  configuration that the drill does not touch, and scheduled jobs that could target the copy are
  paused for the drill (for example `gcloud scheduler jobs pause <JOB> --location=<REGION>`).
- Outbound integrations (email, label printers, ERP exports) are disabled for the copy.
- Lab only: writes on the source are suspended for the manifest and dump window. They resume once
  the manifest taken after the dump equals the one before, and the resume also runs when a step
  fails (ran here, D-02 and D-03). On a production database, use the snapshot method of section 3.

## 8. Secrets

To execute: database passwords in Secret Manager, one secret per role, read by the service that
needs it; rotation dates recorded; no secret in the repository, the image or CI logs. In this lab,
passwords are throwaway values for local and CI databases only.

`batch.authenticate` takes a password as an SQL parameter. That is a simulation of the second
identification component, for this lab only: a password given to a PostgreSQL function can reach
statement logs, `pg_stat_activity` and error reports. On a real system, the identity provider
checks the credentials and the database receives an assertion, never a password.

## 9. Access

To execute: list who holds `cloudsqlsuperuser`, the migration role, `CREATEROLE` and console
access; review on a fixed schedule; break-glass access is time-limited and logged.

What the database does about privileged roles (each line has a test, `requirements.yaml`):
- **Prevented.** A direct INSERT of a record, signature, audit event or chain head by any session
  other than the application login, including the owner (migration login after `SET ROLE`) and a
  superuser session (guard trigger, LB006, URS-22). UPDATE, DELETE, TRUNCATE by the owner
  (append-only triggers, LB001, URS-01).
- **Detected, not prevented.** A role that can disable triggers can still write. Against a manifest
  taken before: changed or removed rows, a recomputed chain, a moved or deleted chain head
  (URS-14, URS-23). Without a manifest too: an event written by another session than the
  application login, a row with no event, a release no review covers (URS-22). Renamed people, reset
  passwords, removed user IDs or ledger rows, against the manifest (URS-24, D-12).
- **Neither.** A role that can become the owner can disable the guard, write events that name the
  application login, recompute every chain and replace the in-database verifier, all before a
  manifest is taken: nothing inside the database can tell. Someone holding both an owner-capable
  login and the application password can write as the application. A superuser of a self-managed
  server can alter PostgreSQL itself, which the external verifier trusts to report the rows. These
  are outside what the database can protect; they are controlled by who holds those credentials,
  by manifests taken often and kept outside, and by the external verifier.

PostgreSQL 16 notes for Cloud SQL, to check on the instance: `ALTER ... OWNER TO lab_owner`
requires the role running it to be able to `SET ROLE lab_owner` (membership with the SET option),
since `cloudsqlsuperuser` is not a superuser. A role with `CREATEROLE` holds `ADMIN OPTION` on the
roles it creates and so can grant itself membership in them (`createrole_self_grant` only adds
that membership automatically); it counts as owner-capable in the review above.
