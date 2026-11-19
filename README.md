# ComplyGuard AI

ComplyGuard AI is a pre-revenue AI governance workflow product. It provides an authenticated workspace for recording AI systems, running a configured screening questionnaire, reviewing pattern-based scanner findings, managing evidence reviews, and keeping tenant-scoped records. It is not a compliance certificate, legal opinion, or production-ready enterprise service.

## Current engineering status

- The API supports password-backed accounts, signed sessions with server-side revocation, optional email verification and password reset, tenant-scoped authorization, assessments, reports, audit events, account export/deletion, team invitations, role management, scoped auditors, evidence review, optional privileged TOTP MFA, and optional Stripe integration. Registration offers plan selection, but every new account starts on the server-enforced Starter trial; paid access requires a verified billing event.
- Choosing a paid plan during signup opens a dedicated plan-review screen. It only enables Stripe-hosted checkout when the selected Price ID, provider secret, verified-webhook secret, and return origin are configured; production also requires a live Stripe key and HTTPS. The page does not invent prices, and the final amount is displayed by Stripe before payment.
- SQLite remains the local-development fallback. A pooled PostgreSQL adapter, checksummed migrations, forced row-level security (RLS), and a verified SQLite-to-PostgreSQL copier are now implemented behind `COMPLYGUARD_DATABASE_URL`.
- PostgreSQL tenant context is transaction-local. The runtime connection must use the dedicated non-owner `complyguard_app` role; schema migrations run separately with an administrator connection.
- The backup worker uses a third, read-only `complyguard_backup` role with `BYPASSRLS` so full logical dumps include every tenant. This role can read all customer data, must have a separate secret, and must never be exposed to the API.
- Latest CI on the current revision passed on 18 Nov 2026: [push run 44351931938](https://github.com/Yassine-Sec/ComplyGuard-AI/actions/runs/44351931938) and [pull-request run 44351946675](https://github.com/Yassine-Sec/ComplyGuard-AI/actions/runs/44351946675). Both tested PostgreSQL 16, migrations `0001`–`0007`, RLS, Docker Compose, Nginx, customer flow, and synthetic backup/restore. CI also installs the Python 3.12 hash-pinned [`backend/requirements.lock`](backend/requirements.lock) and audits the resolved dependencies. The PostgreSQL and Docker integration checks ran on GitHub-hosted Ubuntu because this Windows workstation has no Docker Engine or native PostgreSQL server.
- PostgreSQL backup and recovery pass GitHub Actions integration using PostgreSQL 16 and a temporary Moto S3 test server: age encryption, upload, remote SHA-256 read-back, restore into an empty database, forced-RLS checks, row-count/fingerprint comparisons, and an authenticated post-restore API read. This does not test a real cloud bucket, workload identity, lifecycle policy, or provider-side SSE configuration.
- The repository contains no production credentials, customer/revenue evidence, independent security review, or verified company valuation. A seller target of USD 50,000–75,000 is not supported by evidence currently present here.
- The security controls, evidence, and open production gates are listed in [`docs/SECURITY_LAYERS.md`](docs/SECURITY_LAYERS.md). Browser sessions use `HttpOnly` cookies with CSRF checks. TOTP MFA and team roles are implemented in this branch; SSO, passkeys, step-up authentication, managed production operations, and independent security review remain outstanding.
- The source is in a private GitHub repository at [Yassine-Sec/ComplyGuard-AI](https://github.com/Yassine-Sec/ComplyGuard-AI). The latest acceptance links are above. These runs are CI evidence, not a live deployment, real-provider recovery, or migration of customer data.

## Product behavior and limits

The workspace includes tenant-scoped system records, assessment history, versioned evidence prompts, manual private evidence upload, approval history, scoped auditor review, audit-package exports, and a read-only GitHub metadata collector. Owners/admins can issue a per-system runtime guard key; the deterministic guard endpoint logs categorical findings and keyed HMAC-SHA-256 fingerprints without storing prompt/response text. Its `BLOCK` response must be enforced by the caller; this is not a model proxy, a complete PII detector, or a measured latency SLA. GitHub scans require a user action after the seven-day interval; there is no background scheduler. The selected EU AI Act prompts are partial and not counsel-reviewed; ISO/IEC 42001 is a source reference only because its licensed clauses are not loaded. Coverage is not compliance. There is no LLM/RAG analyzer, SSO, passkey support, monthly guard usage metering, or real paid subscription configured. See [`docs/SPRINT_2_4_ACCEPTANCE.md`](docs/SPRINT_2_4_ACCEPTANCE.md) and [`docs/ENTERPRISE_BUILD_SPEC.md`](docs/ENTERPRISE_BUILD_SPEC.md).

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

The latest [pull-request CI run](https://github.com/Yassine-Sec/ComplyGuard-AI/actions/runs/44351946675) starts PostgreSQL, migrations, API, and Nginx; checks the marketing and Workspace pages plus the authenticated AI-system-to-report journey; verifies tenant isolation and persistence after an API restart; rehearses migration from a synthetic two-tenant SQLite fixture; and tests age-encrypted backup/restore against a temporary S3-compatible test server. It also starts the continuous backup sidecar and requires a new verified archive plus a healthy status. CI does not test a production-shaped customer database, a real cloud bucket, provider identity/lifecycle/SSE, or a live cutover/rollback. See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`docs/POSTGRES_OPERATIONS.md`](docs/POSTGRES_OPERATIONS.md).

## Deployment and before accepting customers

Compose defines PostgreSQL, a one-shot migration job, the API, Nginx, and a backup sidecar that encrypts with age, uploads to a configured S3-compatible bucket, and verifies the remote digest. CI starts both the one-shot and continuous backup paths against a temporary Moto S3 test endpoint and checks the sidecar health status. It has not tested a real provider, workload identity, bucket lifecycle, production server-side encryption, a production-shaped source database, or a live rollback after cutover. Configure those deployment-specific items plus HTTPS/TLS, production secret storage, SMTP, payment-provider testing, and external monitoring before customer use.

### Live deployment status (checked 19 Nov 2026)

No live host or public domain is configured, and this workstation has no deployment `.env`, Docker/Podman, or hosting-provider CLI. The local preview at `http://127.0.0.1:4174/` returned HTTP 200, but it is only reachable on this workstation. GitHub CI is not evidence of a public deployment. A real Compose launch requires the PostgreSQL role credentials, an HTTPS public origin, an `age` backup recipient, and a private off-host S3-compatible bucket. SMTP is needed for email verification and invitations; real billing requires separately configured provider credentials and a verified webhook.

Complete the operator identity and support/privacy details, obtain deployment-specific legal review and an independent security assessment, validate screening claims with qualified experts, and document ownership and third-party asset rights. See [`docs/SOURCE_AND_ASSET_PROVENANCE.md`](docs/SOURCE_AND_ASSET_PROVENANCE.md) and [`acquisition/ACQUISITION_MEMO.md`](acquisition/ACQUISITION_MEMO.md). No evidence here supports a particular acquisition valuation.

## Key files

- `frontend/`, `website/` — workspace and marketing UI.
- `backend/app/api/v1/server.py` — authenticated API and workflows.
- `backend/app/db/store.py` — SQLite fallback implementation.
- `backend/app/db/postgres_store.py` and `backend/app/db/postgres/migrations/` — PostgreSQL adapter and authoritative schema migrations.
- `backend/app/db/migrate_sqlite_to_postgres.py` — read-only-source copy with row-count and SHA-256 verification.
- `docker/` — PostgreSQL/Nginx Compose services and backup/restore operations scripts, smoke-tested in CI.
- `backend/requirements.lock` — Python 3.12 dependency pins with hashes, used by Docker and CI.
- `docs/SOFTWARE_BILL_OF_MATERIALS.md` — preliminary software and asset inventory; not a complete signed SBOM or ownership opinion.
- `docs/` — implementation boundaries, operations, product specification, and provenance.
