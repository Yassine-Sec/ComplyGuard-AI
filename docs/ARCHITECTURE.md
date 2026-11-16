# ComplyGuard AI — Current Implementation Architecture

**Status:** early-stage MVP; Phase 1A PostgreSQL/RLS/migration and Docker/Nginx acceptance passed in GitHub Actions on 16 Nov 2026. Production operations, MFA, live storage/scanning, and independent assurance remain open. This is not a certification or legal assessment.

## Runtime and persistence

The service uses a modular monolith:

    Browser -> Nginx static site and /api proxy
    Python API -> authenticated route dispatcher
    Route dispatcher -> SQLiteStore (local/dev fallback)
                     -> PostgresStore (when COMPLYGUARD_DATABASE_URL is set)
    Domain services -> risk screening, PII patterns, mapping, report generation

`PostgresStore` uses psycopg's connection pool and the same store contract as SQLite. Every tenant-owned store operation requires a tenant ID; the transaction sets `app.current_tenant_id` with transaction-local `set_config(..., true)`. The PostgreSQL migrations enable and force RLS for tenants, users, models, assessments, reports, audit logs, verification/reset tokens, and sessions. Missing scope returns no tenant rows and rejects writes. Startup refuses a runtime DB role that is a superuser, has `BYPASSRLS`, owns a protected table, or belongs to the narrow authentication helper role.

PostgreSQL migrations are checksummed and applied separately with `python -m app.db.migrate_postgres` using a schema-owner/admin URL. `migrate_sqlite_to_postgres.py` opens the SQLite source read-only, refuses a populated destination, copies records in one PostgreSQL transaction, then compares row counts and deterministic SHA-256 fingerprints. A failure rolls back the destination transaction; the SQLite source remains available for rollback. No live deployment has been migrated.

The backup sidecar uses a third database role, `complyguard_backup`, with read-only table/sequence grants and `BYPASSRLS` so it can create a complete logical dump. It is neither a superuser nor a table owner, and is not passed to the API. This role can read all tenant data and must be treated as a sensitive, separately controlled credential.

## Authentication and authorization

- Passwords use PBKDF2-HMAC-SHA256. Sessions are signed, one-hour bearer JWTs with a server-side revocation record.
- JWT decoding now rejects non-canonical base64url segments to prevent equivalent signature encodings from being accepted.
- Tenant ID is checked against the session and included in database reads for user lookup and active-session checks. Auth sessions and verification/reset tokens carry tenant ID; single-use token consumption returns both user and tenant IDs.
- PostgreSQL pre-authentication is limited to fixed `SECURITY DEFINER` lookup/consume functions owned by a non-login helper role. The application role is not a member of that helper role.
- MFA, passkeys, SSO, full RBAC administration, invitations, and a complete team-management UI are not implemented. Browser sessions use `HttpOnly` cookies with CSRF protection; Bearer tokens remain available to non-browser clients.

## Audit and data lifecycle

The SQLite store persists tenant-scoped model, assessment, report, and audit records. PostgreSQL mirrors the current schema, including JSON payloads stored as text and a sequence-backed audit log. The audit hash chain detects edits in the configured database; it is not externally immutable storage or certification evidence. User export omits password hashes and session secrets. Owner deletion confirms the current password and exact workspace name.

The current backup utility remains available for SQLite. The PostgreSQL Compose worker writes and validates a custom-format `pg_dump`, encrypts it with age, uploads the archive and checksum to a configured S3-compatible destination, re-downloads the archive, and verifies its SHA-256 before reporting success. CI has exercised the one-shot worker against a temporary Moto S3 server, restored into a clean PostgreSQL 16 database, and separately started the continuous sidecar until it produced a new verified archive and passed the health check. No production bucket/workload identity, lifecycle rule, or real cloud-provider SSE/recovery configuration has been exercised; disaster-recovery acceptance remains deployment-specific.

## AI and regulatory scope

AI-system records include owner, department, lifecycle stage, data sources, deployment context, human-oversight notes, and assessment/review timestamps. A tenant-scoped update route records lifecycle transitions in the hash-linked audit trail. Saved assessments retain a scoped input snapshot, questionnaire/rule version, matched potential flags, control findings and reported answers, and pending human-review state. Reports carry the source-catalog revision and link only to the configured official domains.

The Regulatory Center currently serves one small, versioned EU AI Act timeline snapshot with official-source links and a visible `NOT_REVIEWED_BY_COUNSEL` status. It is not a complete provision-level requirements database, change-monitoring service, system-specific applicability analysis, or legal opinion. The product supports manual, tenant-scoped evidence uploads and evidence-coverage tracking, but does not yet provide evidence approvals/version history, assigned tasks, MFA/SSO, or proof of model safety. Reports remain scoped screening outputs and must not be described as a certification or legal determination.

## Security headers and browser content

Nginx adds CSP, clickjacking, MIME-sniffing, referrer, and permissions headers. The standard-library API handler now also sets restrictive headers; printable HTML permits inline styles but disallows scripts. Dynamic customer-facing values in the current `innerHTML` templates are escaped and covered by source regression checks. The workspace still loads Tailwind from its CDN and Google Fonts remotely; these supply-chain dependencies should be pinned or self-hosted for a stricter deployment.

## Deployment and current validation

The prior SQLite Docker/Nginx image and browser flow had local smoke evidence. The prior baseline [GitHub Actions run](https://github.com/Yassine-Sec/ComplyGuard-AI/actions/runs/43626241437) at commit `d6ddfef` passed 48 tests on PostgreSQL 16 and built the backend/frontend/backup images. It also migrated a synthetic two-tenant SQLite fixture into a disposable PostgreSQL target and discarded the target while checking the source fingerprint was unchanged, then migrated the same source into the Compose database. Marketing and Workspace routes, migrated customer login, AI-system/report/audit reads, cross-tenant access denial, and persistence after backend restart passed. A one-shot worker uploaded an age-encrypted archive to temporary Moto S3, verified its remote digest, and restored it to a clean database. The continuous backup sidecar then produced another verified archive and passed its health check.

The local run on 16 Nov 2026 completed 77 backend tests on Python 3.14: 69 passed and 8 PostgreSQL/admin-database cases were skipped because this Windows workspace has no PostgreSQL service. Four Node syntax checks, `pip-audit` (no known vulnerabilities in the resolved requirements), and Bandit (zero high-severity findings) passed. Browser checks cover the signed-out workspace and fictional sample at 320–1440 CSS pixels; an isolated browser/API flow verified registration, system creation, evidence upload, readiness update, and download integrity. The current [GitHub Actions run 43895182763](https://github.com/Yassine-Sec/ComplyGuard-AI/actions/runs/43895182763) at `17ffcfe` passed all 77 tests with no skips on PostgreSQL 16, including migrations `0003`/`0004`, transaction-local tenant context, forced connection reuse, concurrent pool access, cross-tenant read/write denial, and backup-role restrictions. Its Docker/Nginx acceptance flow built and ran the stack, migrated a synthetic SQLite workspace, exercised customer login and reports, uploaded an age-encrypted backup to a temporary Moto S3 emulator, restored it to a clean database, compared row counts and SHA-256 fingerprints, and read restored data through the API. This is repeatable CI evidence, not a production deployment or independent review: real cloud IAM/lifecycle/SSE, live email/payment, production cutover/rollback, accessibility/load tests, and legal/security reviews remain open. Docker is unavailable in this Windows workspace. The private source repository is [Yassine-Sec/ComplyGuard-AI](https://github.com/Yassine-Sec/ComplyGuard-AI); passing CI does not prove chain of title or authorship before the baseline commits.

## External assurance and ownership gaps

- No independent penetration test, SOC 2 or ISO certification, incident exercise, production monitoring evidence, or completed data-retention program is included.
- Privacy and terms are drafts and need the actual operator details, processors, hosting locations, retention commitments, and counsel review.
- The private GitHub remote has a local baseline and subsequent commits; that history does not prove authorship before the first commit, chain of title, trademark ownership, or rights to third-party content. See `docs/SOURCE_AND_ASSET_PROVENANCE.md` for the current inventory and open checks.
- No customers, revenue, or validated sale price are present. A target over $30,000 is not supported by evidence in this repository.
