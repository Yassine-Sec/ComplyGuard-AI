# ComplyGuard AI

ComplyGuard AI is an early-stage AI governance workflow product. It provides an authenticated workspace for recording AI systems, running a configured screening questionnaire, reviewing pattern-based scanner findings, and keeping workspace records. It is not a compliance certificate, legal opinion, or production-ready enterprise service.

## Current engineering status

- The API supports password-backed accounts, signed sessions with server-side revocation, optional email verification and password reset, tenant-scoped authorization, assessments, reports, audit events, account export/deletion, sales requests, and optional Stripe integration.
- SQLite remains the local-development fallback. A pooled PostgreSQL adapter, checksummed migrations, forced row-level security (RLS), and a verified SQLite-to-PostgreSQL copier are now implemented behind `COMPLYGUARD_DATABASE_URL`.
- PostgreSQL tenant context is transaction-local. The runtime connection must use the dedicated non-owner `complyguard_app` role; schema migrations run separately with an administrator connection.
- The backup worker uses a third, read-only `complyguard_backup` role with `BYPASSRLS` so full logical dumps include every tenant. This role can read all customer data, must have a separate secret, and must never be exposed to the API.
- The PostgreSQL adapter and migrations are **not yet accepted for production**. This Windows environment has no Docker Engine or native PostgreSQL server. Local PostgreSQL-compatible checks were run with temporary PGlite and a test-only role setup; they are useful smoke evidence, not a substitute for native PostgreSQL, Docker, or deployment acceptance.
- PostgreSQL backups are encrypted with age and retained in a local Docker volume by the Compose design. The current stack has no configured off-host backup destination and no completed restore rehearsal.
- The repository contains no production credentials, live deployment, customer/revenue evidence, independent security review, or verified company valuation. A target sale price above USD 30,000 is not supported by evidence currently present here.
- The source is now in a private GitHub repository at [Yassine-Sec/ComplyGuard-AI](https://github.com/Yassine-Sec/ComplyGuard-AI). GitHub Actions run `PostgreSQL 16`, all 48 tests without skips, and Docker builds for backend, frontend, and backup images. This workflow builds images but does not start the full stack or prove live S3 backup/restore.

## Product behavior and limits

The screening rules are configured and deterministic; scanner coverage is pattern-based. Cross-framework figures are illustrative references, not separate ISO/IEC 42001, NIST AI RMF, or GDPR audits. Reports support human review and do not establish legal compliance. The current release does not include MFA, SSO, full organization/RBAC administration, a verified regulatory knowledge base, evidence management, approvals, or a RAG assistant. See [`docs/ENTERPRISE_BUILD_SPEC.md`](docs/ENTERPRISE_BUILD_SPEC.md) for the staged roadmap and acceptance gates.

Stripe Checkout, signed subscription webhooks, and the billing portal require the operator's real credentials, product prices, HTTPS domain, and end-to-end provider testing. SMTP delivery also requires operator configuration. None of these external services is proven live in this workspace.

## Local development

Start the API and workspace in separate PowerShell terminals:

```powershell
py -3.14 backend/main.py
py -3.14 -m http.server 4174 --directory frontend
```

Open `http://127.0.0.1:4174/`. Local API requests use `http://127.0.0.1:8000/api/v1`. To preview marketing pages, run `py -3.14 -m http.server 4175 --directory website` and open `http://127.0.0.1:4175/`. The basic static server does not implement the production `/workspace/` Nginx route.

For PostgreSQL, install `backend/requirements.txt`, provision separate migration-owner, non-owner application, and restricted backup roles, apply migrations with `COMPLYGUARD_DATABASE_MIGRATION_URL`, then run the app with `COMPLYGUARD_DATABASE_URL` set to the application role. See [`docs/POSTGRES_OPERATIONS.md`](docs/POSTGRES_OPERATIONS.md). Never point the application at the migration/admin or backup role.

## Verification

Run `py -3.14 scripts/verify.py` to compile backend Python, run the discovered backend tests, and syntax-check browser JavaScript. PostgreSQL RLS, backup-role, and migration tests require their respective `COMPLYGUARD_TEST_DATABASE_URL`, `COMPLYGUARD_TEST_BACKUP_URL`, and `COMPLYGUARD_TEST_ADMIN_URL` disposable-database settings. `make test-postgres` requires all three and fails rather than silently skipping. Set `COMPLYGUARD_VERIFY_DOCKER_CONFIG=1` to request Compose validation; it fails explicitly if Docker is absent.

The earlier SQLite/Nginx build had local browser and container smoke evidence at 320–1440 pixel widths. GitHub CI now runs the PostgreSQL-specific test suite against PostgreSQL 16 and successfully builds all three images. It does not start the full Compose stack. The latest run and remaining acceptance gaps are recorded in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`docs/POSTGRES_OPERATIONS.md`](docs/POSTGRES_OPERATIONS.md).

## Deployment and before accepting customers

Compose defines PostgreSQL, a one-shot migration job, the API, Nginx, and a backup sidecar that encrypts with age, uploads to a configured S3-compatible bucket, and verifies the remote digest. GitHub CI builds the images and validates Compose interpolation, but does not start the stack. Runtime health, Nginx behavior in the full stack, remote backup upload, and restore remain unverified. Configure the private bucket, workload identity and lifecycle rule, external HTTPS/TLS endpoint, production secret storage, SMTP, payment-provider testing, monitoring, and a successful restore rehearsal before customer use.

Complete the operator identity and support/privacy details, obtain deployment-specific legal review and an independent security assessment, validate screening claims with qualified experts, and document ownership and third-party asset rights. See [`docs/SOURCE_AND_ASSET_PROVENANCE.md`](docs/SOURCE_AND_ASSET_PROVENANCE.md) and [`acquisition/ACQUISITION_MEMO.md`](acquisition/ACQUISITION_MEMO.md). No evidence here supports a particular acquisition valuation.

## Key files

- `frontend/`, `website/` — workspace and marketing UI.
- `backend/app/api/v1/server.py` — authenticated API and workflows.
- `backend/app/db/store.py` — SQLite fallback implementation.
- `backend/app/db/postgres_store.py` and `backend/app/db/postgres/migrations/` — PostgreSQL adapter and authoritative schema migrations.
- `backend/app/db/migrate_sqlite_to_postgres.py` — read-only-source copy with row-count and SHA-256 verification.
- `docker/` — planned PostgreSQL/Nginx deployment and backup scripts.
- `docs/` — implementation boundaries, operations, product specification, and provenance.
