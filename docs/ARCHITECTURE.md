# ComplyGuard AI — Current Implementation Architecture

**Status:** early-stage MVP; Phase 0 is in progress and Phase 1A code is implemented but not accepted. This is a code-path description, not a production assurance report, certification, or legal assessment.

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
- MFA, passkeys, SSO, cookie-based sessions, full RBAC administration, invitations, and a complete team-management UI are not implemented. The browser still stores its bearer token in `localStorage`.

## Audit and data lifecycle

The SQLite store persists tenant-scoped model, assessment, report, and audit records. PostgreSQL mirrors the current schema, including JSON payloads stored as text and a sequence-backed audit log. The audit hash chain detects edits in the configured database; it is not externally immutable storage or certification evidence. User export omits password hashes and session secrets. Owner deletion confirms the current password and exact workspace name.

The current backup utility remains available for SQLite. The PostgreSQL Compose worker encrypts `pg_dump` output with age, uploads to a configured S3-compatible destination, re-downloads and verifies the remote SHA-256, and marks the health check only after that succeeds. This repository contains no configured bucket/workload identity or remote lifecycle rule, and no restore rehearsal has passed; disaster-recovery acceptance is still pending.

## AI and regulatory scope

The current service provides a configured EU AI Act screening questionnaire, pattern-based text scanning, a basic cross-framework mapping, and printable reports. It does not provide full statutory coverage, legal advice, a validated regulatory knowledge base, continuous monitoring, evidence management, approval workflows, or proof of model safety. Reports remain scoped screening outputs and should not be described as a certification or legal determination.

## Security headers and browser content

Nginx adds CSP, clickjacking, MIME-sniffing, referrer, and permissions headers. The standard-library API handler now also sets restrictive headers; printable HTML permits inline styles but disallows scripts. Dynamic customer-facing values in the current `innerHTML` templates are escaped and covered by source regression checks. The workspace still loads Tailwind from its CDN and Google Fonts remotely; these supply-chain dependencies should be pinned or self-hosted for a stricter deployment.

## Deployment and current validation

The prior SQLite Docker/Nginx image and browser flow had local smoke evidence. GitHub Actions run `PostgreSQL 16`, apply the checksummed migrations, execute the database integration suite, validate Compose configuration, and build the backend/frontend/backup images. The current workflow does not start the full Compose stack, run Nginx health/routes against PostgreSQL, upload to S3, or perform a restore. Docker and native PostgreSQL are unavailable in this Windows workspace.

The latest local run completed 48 backend tests on Python 3.14; 7 PostgreSQL-specific cases were skipped locally, and three Node syntax checks passed. GitHub Actions run `PostgreSQL 16` and passed all 48 tests with no skips, including transaction-local context, forced connection reuse, concurrent tenant reads through a four-connection pool, cross-tenant write denial, the read-only backup role, and the isolated SQLite-to-PostgreSQL migration test. Compose configuration parsed and all three images built successfully. The CI workflow did not start the Compose stack, perform a production-shaped migration/rollback, upload or restore an S3 backup, or test live health/routes. Earlier temporary PGlite evidence remains a separate, weaker local smoke. No current browser/device pass, independent security review, legal review, off-host restore, or public deployment was performed in this turn. The private source repository is [Yassine-Sec/ComplyGuard-AI](https://github.com/Yassine-Sec/ComplyGuard-AI); passing CI does not prove chain of title or authorship before the baseline commits.

## External assurance and ownership gaps

- No independent penetration test, SOC 2 or ISO certification, incident exercise, production monitoring evidence, or completed data-retention program is included.
- Privacy and terms are drafts and need the actual operator details, processors, hosting locations, retention commitments, and counsel review.
- The private GitHub remote has a local baseline and subsequent commits; that history does not prove authorship before the first commit, chain of title, trademark ownership, or rights to third-party content. See `docs/SOURCE_AND_ASSET_PROVENANCE.md` for the current inventory and open checks.
- No customers, revenue, or validated sale price are present. A target over $30,000 is not supported by evidence in this repository.
