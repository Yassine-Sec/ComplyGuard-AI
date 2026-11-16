# ComplyGuard AI

ComplyGuard AI is an early-stage AI governance workflow product. It provides an authenticated workspace for recording AI systems, running a configured screening questionnaire, reviewing pattern-based scanner findings, and keeping workspace records. It is not a compliance certificate, legal opinion, or production-ready enterprise service.

## Current engineering status

- The API supports password-backed accounts, signed sessions with server-side revocation, optional email verification and password reset, tenant-scoped authorization, assessments, reports, audit events, account export/deletion, sales requests, and optional Stripe integration. Registration offers plan selection, but every new account starts on the server-enforced Starter trial; paid access requires a verified billing event.
- Choosing a paid plan during signup opens a dedicated plan-review screen. It only enables Stripe-hosted checkout when the selected Price ID, provider secret, verified-webhook secret, and return origin are configured; production also requires a live Stripe key and HTTPS. The page does not invent prices, and the final amount is displayed by Stripe before payment.
- SQLite remains the local-development fallback. A pooled PostgreSQL adapter, checksummed migrations, forced row-level security (RLS), and a verified SQLite-to-PostgreSQL copier are now implemented behind `COMPLYGUARD_DATABASE_URL`.
- PostgreSQL tenant context is transaction-local. The runtime connection must use the dedicated non-owner `complyguard_app` role; schema migrations run separately with an administrator connection.
- The backup worker uses a third, read-only `complyguard_backup` role with `BYPASSRLS` so full logical dumps include every tenant. This role can read all customer data, must have a separate secret, and must never be exposed to the API.
- The PostgreSQL adapter and migrations are **not yet accepted for production**. This Windows environment has no Docker Engine or native PostgreSQL server. Local PostgreSQL-compatible checks were run with temporary PGlite and a test-only role setup; they are useful smoke evidence, not a substitute for native PostgreSQL, Docker, or deployment acceptance.
- PostgreSQL backup and recovery now pass a GitHub Actions integration run using PostgreSQL 16 and a temporary Moto S3 test server: age encryption, upload, remote SHA-256 read-back, restore into an empty database, forced-RLS checks, row comparisons for all 12 tables, and an authenticated post-restore API read. This does not test a real cloud bucket, workload identity, lifecycle policy, or provider-side SSE configuration.
- The repository contains no production credentials, live deployment, customer/revenue evidence, independent security review, or verified company valuation. A target sale price above USD 30,000 is not supported by evidence currently present here.
- The implemented security controls, their evidence, and their unsatisfied enterprise gates are listed in [`docs/SECURITY_LAYERS.md`](docs/SECURITY_LAYERS.md). Browser sessions use `HttpOnly` cookies with CSRF checks; MFA, SSO, managed production operations, and an independent security assessment remain outstanding.
- The source is in a private GitHub repository at [Yassine-Sec/ComplyGuard-AI](https://github.com/Yassine-Sec/ComplyGuard-AI). The prior baseline [GitHub Actions run](https://github.com/Yassine-Sec/ComplyGuard-AI/actions/runs/43626241437) passed all 48 tests against PostgreSQL 16 and built all three images. It also rehearsed SQLite migration using synthetic two-tenant data, verified the source file stayed unchanged after discarding the scratch target, checked the migrated customer journey and tenant isolation after an API restart, and ran one-shot plus continuous encrypted backup against a temporary Moto S3 test endpoint. This is CI evidence, not a live deployment, real-provider recovery, or migration of customer data. The current uncommitted governance-workflow changes have separate local verification and need their own CI run after publishing.

## Product behavior and limits

The workspace now stores AI-system ownership and lifecycle metadata, exposes tenant-scoped assessment history, and records assessment inputs, screening-rule versions, source snapshots, findings, and human-review status in its reports. Sprint 1 adds a versioned evidence catalog, manual private evidence upload, system/control links, SHA-256 verification, audit events, and evidence-coverage views. The selected EU AI Act prompts are partial and not counsel-reviewed; ISO/IEC 42001 is a source reference only because its licensed clauses are not loaded. Coverage is not compliance. Screening rules remain configured and deterministic; scanner coverage is pattern-based. Cross-framework figures are illustrative, not separate ISO/IEC 42001, NIST AI RMF, or GDPR audits. The current release still does not include MFA, SSO, full organization/RBAC administration, evidence approvals/version history/retention workflows, tasks, or a RAG assistant. See [`docs/ENTERPRISE_BUILD_SPEC.md`](docs/ENTERPRISE_BUILD_SPEC.md) for the staged roadmap and acceptance gates.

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

The earlier SQLite/Nginx build had local browser and container smoke evidence at 320–1440 pixel widths. The current GitHub CI run starts PostgreSQL, migrations, API, and Nginx; checks the marketing and Workspace pages plus the authenticated AI-system-to-report journey; verifies tenant isolation and persistence after an API restart; rehearses migration from a synthetic two-tenant SQLite fixture; and tests age-encrypted backup/restore against a temporary S3-compatible test server. It also starts the continuous backup sidecar and requires a new verified archive plus a healthy status. CI does not test a production-shaped customer database, a real cloud bucket, provider identity/lifecycle/SSE, or a live cutover/rollback. See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`docs/POSTGRES_OPERATIONS.md`](docs/POSTGRES_OPERATIONS.md).

## Deployment and before accepting customers

Compose defines PostgreSQL, a one-shot migration job, the API, Nginx, and a backup sidecar that encrypts with age, uploads to a configured S3-compatible bucket, and verifies the remote digest. CI starts both the one-shot and continuous backup paths against a temporary Moto S3 test endpoint and checks the sidecar health status. It has not tested a real provider, workload identity, bucket lifecycle, production server-side encryption, a production-shaped source database, or a live rollback after cutover. Configure those deployment-specific items plus HTTPS/TLS, production secret storage, SMTP, payment-provider testing, and external monitoring before customer use.

Complete the operator identity and support/privacy details, obtain deployment-specific legal review and an independent security assessment, validate screening claims with qualified experts, and document ownership and third-party asset rights. See [`docs/SOURCE_AND_ASSET_PROVENANCE.md`](docs/SOURCE_AND_ASSET_PROVENANCE.md) and [`acquisition/ACQUISITION_MEMO.md`](acquisition/ACQUISITION_MEMO.md). No evidence here supports a particular acquisition valuation.

## Key files

- `frontend/`, `website/` — workspace and marketing UI.
- `backend/app/api/v1/server.py` — authenticated API and workflows.
- `backend/app/db/store.py` — SQLite fallback implementation.
- `backend/app/db/postgres_store.py` and `backend/app/db/postgres/migrations/` — PostgreSQL adapter and authoritative schema migrations.
- `backend/app/db/migrate_sqlite_to_postgres.py` — read-only-source copy with row-count and SHA-256 verification.
- `docker/` — PostgreSQL/Nginx Compose services and backup/restore operations scripts, smoke-tested in CI.
- `docs/` — implementation boundaries, operations, product specification, and provenance.
