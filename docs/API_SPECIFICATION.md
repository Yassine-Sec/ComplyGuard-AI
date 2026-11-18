# ComplyGuard AI API — Implemented Routes

Base path: /api/v1. The standard-library HTTP server is the configured Compose runtime. The API is an early-stage, single-node implementation and has not been independently security-tested.

## Authentication

All routes require JSON request objects where a body is accepted. Protected routes require Authorization: Bearer <access_token>. Access tokens last one hour and are checked against an active server-side session and its current tenant and role. Registration returns an access token in local development. Production can require a verified email before sign-in.

| Method and route | Access | Behavior |
| --- | --- | --- |
| GET /health | Public | Runtime status, selected persistence backend, and authentication indicators. It does not recalculate every tenant's audit chain. |
| POST /auth/register | Public | Creates the first owner and a 14-day trial workspace. Password length is 12–128 characters. |
| POST /auth/login | Public | Checks email/password and applies account and IP rate limits. |
| POST /auth/logout | Authenticated | Revokes the current session. |
| GET /auth/me | Authenticated | Returns current user and workspace subscription state. |
| POST /auth/verify-email | Public token | Consumes a one-time email verification token. |
| POST /auth/verification/resend | Public | Resends verification when SMTP is configured; response is intentionally generic. |
| POST /auth/password/forgot | Public | Sends a one-time reset link when SMTP is configured; response is intentionally generic. |
| POST /auth/password/reset | Public token | Consumes a one-time token, changes the password, and revokes existing sessions. |

The account UI includes sign-in, registration, password reset, export, and owner-confirmed workspace deletion. User invitations, team management, SSO, and a password-change UI are not implemented.

## Workspace routes

All routes in this section require an authenticated session. A user's tenant is resolved from the server-side account record; a client-provided tenant ID does not grant access.

| Method and route | Behavior |
| --- | --- |
| GET /models | Lists current-workspace AI-system records, including lifecycle, owner, department, data profile, context, oversight, and review timestamps. |
| POST /models | Adds an AI system, subject to the current plan's model limit; owner is assigned from the authenticated user. |
| PATCH /models/{model_id} | Updates validated inventory fields for a system in the current workspace. Owner reassignment and human-review dates are not accepted. Lifecycle transitions are recorded in the audit chain. |
| GET /frameworks | Lists the versioned framework registry and concise evidence prompts. EU AI Act prompts cite official provisions and remain marked `NOT_REVIEWED_BY_COUNSEL`; ISO/IEC 42001 is only a reference until licensed clause content is supplied. |
| GET /models/{model_id}/readiness | Returns system-specific controls, source/edition, missing versus in-review state, linked evidence, and evidence coverage. The percentage measures attached evidence only; it is not an assessment or legal conclusion. |
| GET /models/{model_id}/evidence | Lists evidence metadata for one system in the current workspace. Storage keys are never returned. |
| POST /evidence | Uploads base64-encoded PDF, PNG, JPEG, UTF-8 TXT, or JSON content up to 512 KiB, verifies its signature and scope, stores it privately, hashes it with SHA-256, links it to one applicable control, and records an audit event. Production requires S3-compatible private storage and a reachable ClamAV scanner; local development evidence is explicitly marked not scanned. |
| GET /evidence/{evidence_id}/download | Reads an artifact only within its owning workspace, verifies its byte count and SHA-256 before returning an octet-stream download payload, and records the access event. |
| GET /regulatory/catalog | Returns the authenticated, versioned EU AI Act timeline snapshot and its official source references. The catalog is explicitly not a complete or counsel-reviewed requirements library. |
| GET /assessments | Lists assessment summaries for the current workspace. |
| GET /assessments/{assessment_id} | Returns a saved assessment snapshot only when it belongs to the current workspace. |
| POST /assessments/evaluate | Requires a workspace-owned model and every configured screening/control answer. Returns a deterministic screening result with input snapshot, rule-engine and source-catalog versions, flags, open findings, and human-review status; saves an assessment, printable report, and audit event. |
| GET /reports | Lists saved report summaries and review/source provenance for the current workspace, newest first. |
| GET /reports/{report_id}/printable | Returns printable HTML only when the report belongs to the current workspace, with its source snapshot and review limitations. |
| POST /guardrails/scan | Scans at most 50,000 characters for configured patterns and records summary metadata without intentionally retaining the submitted text. |
| GET /audit/logs | Returns current-workspace events and recalculates the workspace hash chain. |
| GET /account/export | Owner/admin export without password hashes. |
| POST /account/delete | Owner only. Requires the current password and exact workspace name; permanently cascades deletion. |

## Plans, payments, and sales requests

| Method and route | Access | Behavior |
| --- | --- | --- |
| GET /billing/plans | Public | Returns plan capabilities, trial length, and whether each billing interval is ready for checkout. Readiness requires the Stripe key, selected Price ID, webhook-signing secret, and valid return origin; production requires a live key and HTTPS. It contains no assumed price amounts. |
| GET /billing/status | Authenticated | Returns trial/subscription state and checkout/portal configuration indicators. |
| POST /billing/checkout | Authenticated | Creates a hosted Stripe subscription checkout session only when the secret key, selected Price ID, webhook-signing secret, and public URL are configured. |
| POST /billing/portal | Authenticated | Creates a Stripe billing-portal session for a workspace with a linked Stripe customer. |
| POST /billing/webhook | Stripe signature | Verifies a timestamped Stripe-Signature and applies supported subscription lifecycle events idempotently. |
| POST /leads | Public | Stores a walkthrough request after required consent, field validation, honeypot and rate-limit checks. SMTP notification is optional. |
| GET /sales/leads | Authenticated operator allowlist | Lists contact requests only when the signed-in user's email is in COMPLYGUARD_ADMIN_EMAILS. |

The signup flow opens a plan-review screen for paid selections, then sends the user to Stripe-hosted Checkout only when that interval is configured. Checkout and the billing portal return a service-unavailable response until real provider values are configured. No payment provider credentials or successful live transaction are included in this repository.

## Storage and operational behavior

SQLite is the local-development fallback. When `COMPLYGUARD_DATABASE_URL` is set, the API uses the pooled PostgreSQL adapter; each tenant operation sets transaction-local RLS context and still applies explicit tenant predicates. PostgreSQL migrations are authoritative for that backend. The runtime role must not own protected tables or have superuser/BYPASSRLS privileges. Tenant RLS covers evidence artifacts, system-control status, and evidence links. See `docs/POSTGRES_OPERATIONS.md` for migration and recovery boundaries.

Evidence objects use opaque tenant-scoped keys, never public ACLs, and include server-side encryption on S3 (`AES256` by default or a configured KMS key). Downloads are authenticated through the API and rechecked against the stored SHA-256. Local files are stored under an ignored private data directory for development only. Configure `COMPLYGUARD_EVIDENCE_S3_BUCKET`, `COMPLYGUARD_EVIDENCE_SSE`, and `COMPLYGUARD_CLAMAV_HOST` before enabling production uploads. The current branch includes an approval UI and reviewer history; artifact version history, expiration reminders, and malware quarantine review are not implemented.

## Team, review and runtime guard routes (current feature branch)

The following paths are implemented in `codex/sprints-2-4-governance`; migrations `0005`–`0007` and the associated RLS/API paths passed PostgreSQL 16 and Compose CI ([PR run](https://github.com/Yassine-Sec/ComplyGuard-AI/actions/runs/44324081679)). Treat this as a tested MVP API, not an independently security-reviewed production service.

| Method and path | Auth | Purpose |
|---|---|---|
| `GET /api/v1/team/members`, `GET /api/v1/team/invites` | Workspace session | List roles, member activity and invitations. |
| `POST /api/v1/team/invites`, `PATCH /api/v1/team/members/{id}` | Owner/Admin session | Invite or change allowed member access; admin cannot grant privileged roles. |
| `POST /api/v1/team/invites/accept` | Single-use invitation token | Create the invited account and attach only invitation-scoped auditor systems. |
| `POST /api/v1/evidence/review` | Compliance Officer session | Approve/reject clean evidence with reviewer separation, reason and expected SHA-256. |
| `GET /api/v1/auditor/systems`, `GET /api/v1/auditor/systems/{id}` | Scoped auditor session | Read assigned system metadata and approved clean evidence; notes are append-only. |
| `GET /api/v1/auditor/systems/{id}/package` | Scoped auditor session | Download verified ZIP/PDF evidence package. |
| `GET /api/v1/integrations/github`, `POST /api/v1/integrations/github` | Owner/Admin session | List sources or collect an initial one-repository GitHub metadata snapshot. |
| `POST /api/v1/integrations/github/{id}/scan`, `POST /api/v1/integrations/github/{id}/revoke` | Owner/Admin session | Run a due scan or disconnect the source. No scheduled worker runs scans automatically. |
| `GET /api/v1/guard/keys?system_id=…`, `POST /api/v1/guard/keys` | Owner/Admin session | List safe key metadata or issue a one-time revealed, system-scoped key. |
| `POST /api/v1/guard/keys/{id}/revoke` | Owner/Admin session | Revoke the key. |
| `POST /api/v1/guard/inspect` | `X-ComplyGuard-Key: cg_live_…` or `Authorization: Bearer cg_live_…` | Inspect prompt/response strings up to 4,000 characters each and return `ALLOW`/`BLOCK`. |
| `GET /api/v1/guard/events?system_id=…` | Owner/Admin/Compliance Officer session | Read the most recent 100 metadata-only system events. |

The guard endpoint uses configured deterministic patterns, not an LLM or complete PII classifier. It stores decision categories, scan time and keyed HMAC-SHA-256 fingerprints, not text or matched samples. Production requires a separate `COMPLYGUARD_GUARD_FINGERPRINT_KEY`; back it up separately and rotate it with a documented plan. A `BLOCK` is advisory until the calling application enforces it. No 150ms SLA or monthly request quota is claimed. The raw API key is never returned by list routes or included in the audit package.

The SQLite backup utility is `backend/backup_db.py`. The PostgreSQL backup image has been built and its one-shot worker passed current-branch GitHub Actions runs: it created an age-encrypted dump, uploaded it to a temporary Moto S3 endpoint, verified the remote SHA-256, restored into a clean PostgreSQL database, compared row fingerprints for the 17 tables listed in the Compose restore smoke, and passed post-restore tenant/RLS/API checks. New team/MFA/guard tables are covered by migration/RLS/API checks but have no populated test rows in that restore fixture. CI also started the continuous sidecar, verified a new successful remote-digest backup, and observed a healthy status. That test endpoint is an emulator, not the deployment's real object store. Production backup acceptance still requires the selected provider's bucket/workload identity, server-side encryption and lifecycle policy, external monitoring, and a recovery rehearsal with measured RPO/RTO.

The default API deployment is same-origin behind Nginx, whose HTTP listener needs an external TLS-terminating proxy. Direct local development origins are explicitly allowlisted. Production startup requires a unique random secret of at least 64 characters and a public HTTPS URL. Production registration with email verification requires working SMTP.

## Important product limits

- The questionnaire covers a configured subset of screening questions. It does not determine legal status or establish full EU AI Act compliance.
- The catalog is a small versioned timeline snapshot. It does not contain complete provision-level requirements, automatic change monitoring, legal review, or a system-specific applicability decision.
- Assessment findings are suggestions for human review. Manual evidence upload and source-linked coverage are implemented, but approval/sign-off, version history, expiry, assigned tasks, and decision workflows are not. The product does not determine legal applicability.
- Scanner coverage is pattern-based and can miss or misclassify input.
- Framework mapping values are illustrative references, not independent framework audits.
- Hash-linked audit records provide database-level tamper evidence, not externally immutable logging or SOC 2 certification.
- The PostgreSQL adapter has passed native-server CI integration, synthetic migration discard/re-copy, tenant-isolation, and Moto-based backup/restore checks, but not a production cutover or real-provider recovery. Do not scale horizontally or promise high availability based on the adapter's implementation alone.
