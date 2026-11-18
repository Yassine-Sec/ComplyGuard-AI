# ComplyGuard AI — Current Implementation Architecture

**Status:** pre-revenue MVP. PostgreSQL 16, migrations `0001`–`0007`, tenant RLS, Docker/Compose, Nginx, API customer flow, and emulator-based backup/restore passed the current branch's GitHub Actions runs on 18 Nov 2026 ([push](https://github.com/Yassine-Sec/ComplyGuard-AI/actions/runs/44322879738), [PR](https://github.com/Yassine-Sec/ComplyGuard-AI/actions/runs/44324081679)). No public production deployment or independent assurance is included. This is not a certification or legal assessment.

## Runtime and persistence

The service uses a modular monolith:

    Browser -> Nginx static site and /api proxy
    Python API -> authenticated route dispatcher
    Route dispatcher -> SQLiteStore (local/dev fallback)
                     -> PostgresStore (when COMPLYGUARD_DATABASE_URL is set)
    Domain services -> risk screening, PII patterns, mapping, report generation

`PostgresStore` uses psycopg's connection pool and the same store contract as SQLite. Every tenant-owned store operation requires a tenant ID; the transaction sets `app.current_tenant_id` and request principal with transaction-local `set_config(..., true)`. The current source migrations target 20 forced-RLS tenant tables, including team, reviews, GitHub snapshots, MFA recovery hashes, guard keys, and guard events. Missing scope returns no tenant rows and rejects writes. Startup refuses a runtime DB role that is a superuser, has `BYPASSRLS`, owns a protected table, or belongs to an auth, workflow, or backup helper role. Migration `0005`–`0007` RLS and role behavior passed the linked native PostgreSQL CI runs.

PostgreSQL migrations are checksummed and applied separately with `python -m app.db.migrate_postgres` using a schema-owner/admin URL. `migrate_sqlite_to_postgres.py` opens the SQLite source read-only, refuses a populated destination, copies records in one PostgreSQL transaction, then compares row counts and deterministic SHA-256 fingerprints. A failure rolls back the destination transaction; the SQLite source remains available for rollback. No live deployment has been migrated.

The backup sidecar uses a third database role, `complyguard_backup`, with read-only table/sequence grants and `BYPASSRLS` so it can create a complete logical dump. It is neither a superuser nor a table owner, and is not passed to the API. This role can read all tenant data and must be treated as a sensitive, separately controlled credential.

## Authentication and authorization

- Passwords use PBKDF2-HMAC-SHA256. Sessions are signed, one-hour bearer JWTs with a server-side revocation record.
- JWT decoding now rejects non-canonical base64url segments to prevent equivalent signature encodings from being accepted.
- Tenant ID is checked against the session and included in database reads for user lookup and active-session checks. Auth sessions and verification/reset tokens carry tenant ID; single-use token consumption returns both user and tenant IDs.
- PostgreSQL pre-authentication is limited to fixed `SECURITY DEFINER` lookup/consume functions owned by a non-login helper role. The application role is not a member of that helper role.
- This branch adds owner/admin/compliance-officer/developer and scoped read-only auditor roles; expiring invitations; member deactivation; TOTP MFA with one-use recovery codes and session rotation; and a team UI. Owner and Compliance Officer accounts can be required to use MFA in production. Passkeys, SSO, step-up reauthentication, and an MFA recovery/support flow are not implemented. Browser sessions use `HttpOnly` cookies with CSRF protection; Bearer tokens remain available to non-browser clients.

## Audit and data lifecycle

The SQLite store persists tenant-scoped model, assessment, report, and audit records. PostgreSQL mirrors the current schema, including JSON payloads stored as text and a sequence-backed audit log. The audit hash chain detects edits in the configured database; it is not externally immutable storage or certification evidence. User export omits password hashes and session secrets. Owner deletion confirms the current password and exact workspace name.

The current backup utility remains available for SQLite. The PostgreSQL Compose worker writes and validates a custom-format `pg_dump`, encrypts it with age, uploads the archive and checksum to a configured S3-compatible destination, re-downloads the archive, and verifies its SHA-256 before reporting success. CI has exercised the one-shot worker against a temporary Moto S3 server, restored into a clean PostgreSQL 16 database, and separately started the continuous sidecar until it produced a new verified archive and passed the health check. No production bucket/workload identity, lifecycle rule, or real cloud-provider SSE/recovery configuration has been exercised; disaster-recovery acceptance remains deployment-specific.

## AI and regulatory scope

AI-system records include owner, department, lifecycle stage, data sources, deployment context, human-oversight notes, and assessment/review timestamps. A tenant-scoped update route records lifecycle transitions in the hash-linked audit trail. Saved assessments retain a scoped input snapshot, questionnaire/rule version, matched potential flags, control findings and reported answers, and pending human-review state. Reports carry the source-catalog revision and link only to the configured official domains.

The Regulatory Center currently serves one small, versioned EU AI Act timeline snapshot with official-source links and a visible `NOT_REVIEWED_BY_COUNSEL` status. It is not a complete provision-level requirements database, change-monitoring service, system-specific applicability analysis, or legal opinion. This branch adds Compliance-Officer evidence approval with separation of duties, append-only review records, scoped external auditor views, and hash-verified ZIP/PDF exports. The deterministic pattern guard endpoint can issue a block signal and save metadata-only events; it does not proxy/stop model traffic, is not a full PII detector, and has no measured latency SLA. The GitHub collector saves metadata snapshots when an authorized user runs it; a scheduled background worker is not implemented. Reports remain scoped screening outputs and must not be described as a certification or legal determination. See `docs/SPRINT_2_4_ACCEPTANCE.md` for current limits.

## Security headers and browser content

Nginx adds CSP, clickjacking, MIME-sniffing, referrer, and permissions headers. The standard-library API handler now also sets restrictive headers; printable HTML permits inline styles but disallows scripts. Dynamic customer-facing values in the current `innerHTML` templates are escaped and covered by source regression checks. The workspace still loads Tailwind from its CDN and Google Fonts remotely; these supply-chain dependencies should be pinned or self-hosted for a stricter deployment.

## Deployment and current validation

Earlier runs documented the baseline Docker/Nginx and PostgreSQL work. Current branch evidence is the [push acceptance run](https://github.com/Yassine-Sec/ComplyGuard-AI/actions/runs/44322879738) and the [PR acceptance run](https://github.com/Yassine-Sec/ComplyGuard-AI/actions/runs/44324081679). Both applied migrations `0001`–`0007`, ran PostgreSQL RLS and SQLite migration checks, and passed the Compose/Nginx customer and backup/restore smoke. Local `scripts/verify.py` passes 87 tests with nine PostgreSQL/admin-database skips on this Windows host. All CI data is synthetic and the S3 service is Moto; these results are not a public deployment or independent review.

## External assurance and ownership gaps

- No independent penetration test, SOC 2 or ISO certification, incident exercise, production monitoring evidence, or completed data-retention program is included.
- Privacy and terms are drafts and need the actual operator details, processors, hosting locations, retention commitments, and counsel review.
- The private GitHub remote has a local baseline and subsequent commits; that history does not prove authorship before the first commit, chain of title, trademark ownership, or rights to third-party content. See `docs/SOURCE_AND_ASSET_PROVENANCE.md` for the current inventory and open checks.
- No customers, revenue, or validated sale price are present. The seller's requested USD 50,000–75,000 ask is not supported by evidence in this repository.
