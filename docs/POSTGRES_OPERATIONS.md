# PostgreSQL Phase 1A operations

This runbook covers the first PostgreSQL cutover only. The Compose backup worker can upload to S3-compatible object storage, but a deployment-specific bucket, identity, lifecycle policy, TLS, and production credentials still need configuration and validation.

## Roles and connection paths

- `complyguard_app` is the application login: `NOSUPERUSER`, `NOBYPASSRLS`, and not an owner of protected tables. The API must use this role only.
- `complyguard_backup` is a separate read-only login used only by the backup worker. It has `BYPASSRLS` so logical dumps include every tenant, but it is not a superuser, has no database/role creation flags, owns no tables, and receives no write grants. Treat its credential as highly sensitive customer-data access and keep it out of the API container.
- A schema-owner/admin connection applies migrations and performs one-time data copy. Do not pass it to the API container.
- `complyguard_auth` is a non-login role owned by fixed pre-authentication lookup/consume functions. The runtime role must never be a member of it.
- `docker/01-create-app-role.sh` creates the runtime role during first Compose database initialization. Existing volumes do not rerun initialization scripts; provision/rotate roles explicitly when reusing a volume.

The runtime store refuses startup if it detects a superuser, `BYPASSRLS`, table ownership, helper-role membership, missing forced RLS, or a missing migration table.

## Apply and verify schema

1. Prepare `.env` from `.env.example`. Generate separate high-entropy admin, app, and backup passwords. Percent-encode passwords used in connection URLs. Provision a private S3-compatible bucket and least-privilege upload/read identity for the backup worker. Generate an age key pair using an approved age client; keep the private identity offline and put only the public recipient in `.env`.
2. Start only PostgreSQL and verify it is healthy: `docker compose --env-file .env -f docker/docker-compose.yml up -d postgres`.
3. Apply the checksummed SQL migrations with the admin URL: `docker compose --env-file .env -f docker/docker-compose.yml run --rm database-migration`.
4. Verify the app role is not privileged and the protected tables have both `relrowsecurity` and `relforcerowsecurity` set. A missing or empty `app.current_tenant_id` must return no customer rows; cross-tenant writes must fail.
5. Run `python -m app.db.migrate_sqlite_to_postgres --source <verified-copy.sqlite3> --target <admin-url>` against a fresh migrated destination. The source opens read-only. The destination is refused if customer/control-plane tables contain rows. One transaction copies all tables, verifies per-table row counts and SHA-256 fingerprints, and advances the audit identity sequence.
6. Rehearse rollback before cutover by discarding the disposable target and applying migrations/data copy again from the untouched source. CI now runs this sequence against a synthetic multi-tenant fixture and checks the source file's SHA-256 before and after. No automated PostgreSQL-to-SQLite reverse migration exists.
7. Start the API with only `COMPLYGUARD_DATABASE_URL` set to `complyguard_app`; confirm health reports `postgresql`, register two separate test tenants, and exercise login, model save/read, assessment, report, audit, password reset, export, and deletion.

The SQLite source is preserved by the copy tool. Switching back to it is a rollback only before new writes are accepted in PostgreSQL; after cutover writes, first reconcile those writes or restore PostgreSQL. Do not silently switch to a stale SQLite file.

## Backup and recovery

Compose writes age-encrypted `pg_dump` archives using the dedicated `complyguard_backup` role to the local `backend-backups` Docker volume, uploads the archive and checksum to `COMPLYGUARD_BACKUP_S3_URI`, downloads the remote archive again, and compares SHA-256 before reporting success. AWS S3 server-side AES-256 encryption is requested in addition to client-side age encryption. Configure a private bucket and scope the workload identity to `s3:PutObject`, `s3:GetObject`, and any multipart-upload actions required by the selected client, limited to the backup prefix; add only the bucket-list/location permissions the selected endpoint requires. The worker does not delete remote objects: set a bucket lifecycle rule for both archive and checksum retention. Do not put long-lived cloud credentials in source control. The health check becomes healthy only after a successful local run and remote digest verification, then becomes unhealthy if no verified run occurred in the last 48 hours. Connect this signal to external monitoring.

Keep the private age identity separately from the host. The restore helper requires the adjacent `.sha256` file, rejects a nonempty target, restores in one transaction, reapplies runtime/helper role grants and safe security-definer function owners, checks forced RLS, and verifies that the runtime role cannot read tenant rows without transaction scope. CI has exercised this helper against a clean PostgreSQL 16 target and then signed into the restored API to read the saved model, report, and audit chain. The continuous backup sidecar also starts, produces a new remotely digest-verified archive, and reaches healthy status in CI. These are test-only checks using Moto as the S3-compatible endpoint, not a recovery test from the deployment's real provider. Configure bucket lifecycle retention separately from local 30-day rotation.

To rehearse recovery, provision an empty PostgreSQL database plus the safe cluster-global `complyguard_app`, `complyguard_auth`, and read-only `complyguard_backup` roles. Set `COMPLYGUARD_BACKUP_IDENTITY_FILE`, `COMPLYGUARD_RESTORE_DATABASE_URL` to a trusted database administrator URL, and `COMPLYGUARD_RESTORE_APP_URL` to the non-owner app URL. Run `docker/restore-postgres-backup.sh <archive>` from the repository checkout so it can find `backend/app/db/postgres/restore_finalize.sql`. Verify tenant, user, model, report, and audit-chain counts, then exercise application reads. Record measured RPO/RTO and the restore date. A successful `pg_dump` alone is not a restore test.

## Pool and RLS behavior

Each tenant-scoped call uses one pool transaction. The store sets `app.current_tenant_id` through PostgreSQL's transaction-local `set_config(..., true)` and explicitly clears it for unscoped control-plane calls. PostgreSQL resets this local setting on commit/rollback, preventing a prior tenant from carrying into the next pooled request. The app's SQL queries retain tenant predicates as defense in depth.

RLS is forced so table owners are subject to policies; PostgreSQL superusers and roles with `BYPASSRLS` can still bypass RLS, so neither may run the application. See the official [PostgreSQL Row Security Policies](https://www.postgresql.org/docs/current/ddl-rowsecurity.html) and [`set_config`](https://www.postgresql.org/docs/current/functions-admin.html) references.

## Current validation boundary

The [latest GitHub Actions run](https://github.com/Yassine-Sec/ComplyGuard-AI/actions/runs/43625750932), at commit `1cbdc50`, passed all 48 discovered tests with no skips against PostgreSQL 16. The integration suite covers forced RLS, transaction-local context, forced connection reuse, concurrent tenant reads through a four-connection pool, tenant read/write denial, security-definer grants, the read-only backup role, and isolated SQLite-to-PostgreSQL migration verification. CI also built and started PostgreSQL, migrations, API, Nginx, and backup images; migrated a synthetic two-tenant SQLite fixture to a disposable target, discarded it, checked the SQLite source fingerprint stayed unchanged, and repeated the copy into the Compose database. The migrated customer login, report, audit chain, cross-tenant denial, and data persistence after API restart passed. CI uploaded an age-encrypted dump to a temporary Moto S3 endpoint, verified the remote checksum, restored to an empty PostgreSQL database, compared row fingerprints across all 12 application tables, checked unscoped RLS denial, and read the saved customer data through the restored API. The continuous sidecar created an additional verified archive and passed its health check. This does not test a production-shaped customer database, a real cloud bucket/workload identity, provider-specific SSE/lifecycle, or a live cutover. Phase 1A remains unaccepted for production until those real deployment data, provider, and operations gates are rehearsed.
