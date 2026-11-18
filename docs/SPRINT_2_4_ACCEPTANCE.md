# Sprint 2–4 implementation and acceptance record

**Release boundary:** feature work in progress on `codex/sprints-2-4-governance`. PostgreSQL/Docker CI for the new migrations and API paths has not yet run for this branch. Local SQLite tests are not production acceptance.

## Sprint 2 — Organization access and review controls

- Workspace roles are `owner`, `admin`, `compliance_officer`, `developer`, and scoped `auditor_readonly`. Owners/admins can invite members; invitation tokens are single use and expire. Admins cannot grant or change privileged roles. The last active owner/admin cannot be removed accidentally by a role update.
- Deactivation revokes the member's sessions and outstanding auth tokens, and closes auditor scopes. A disabled user cannot authenticate.
- Owners and Compliance Officers can enroll TOTP MFA. Production can require it through `COMPLYGUARD_REQUIRE_PRIVILEGED_MFA`; ten one-use recovery codes are returned once. Secret material is encrypted with a separate configured key, recovery codes are stored as hashes, TOTP steps cannot be replayed, and enrollment rotates the session.
- Evidence approval requires the Compliance Officer role, a clean file scan, a reason, a matching SHA-256, and a reviewer other than the uploader. The evidence record stores the current approval status; each review is append-only. A file change requires a new artifact rather than editing the approved bytes.
- Current gaps: no passkeys, SSO, step-up reauthentication, MFA-disable/recovery support flow, invitation email delivery until SMTP is configured, or formal legal/privacy review.

## Sprint 3 — External auditor and evidence package

- A read-only auditor receives a one-time invitation scoped to named AI systems with an expiry. The API hides unassigned systems and only exposes evidence marked approved and malware-scanned clean.
- Auditors can leave append-only comments or verification/change-request decisions. Reviewer identity and time are stored. ZIP/PDF exports include the system snapshot, approved files, hashes, report/source versions, review history, and linked audit events. Export verifies file size and SHA-256 before packaging.
- The package is an evidence export, not an external audit opinion or certification. CI/local acceptance for the branch is pending.

## Sprint 4 — GitHub evidence collection

- The GitHub App collector obtains a short-lived installation token scoped to one repository and read-only metadata/content/administration permissions. It records a bounded file-path snapshot, commit SHA and branch-protection metadata; it does not fetch source file contents or make a compliance conclusion.
- Snapshots are hashed, human-review pending, and append-only. Connection revocation is available in the Workspace.
- The seven-day interval is enforced when an authorized user requests a scan. There is **no background scheduler** to run due scans automatically yet. Real GitHub App registration, private-key handling, and sandbox/revocation acceptance require deployment credentials.

## Runtime Guardrail API

- Owners/admins can issue up to ten active, system-scoped keys. The raw `cg_live_…` value is shown once; the database stores only SHA-256 of a cryptographically random key and a short prefix. Revocation is immediate. PostgreSQL resolves keys through a narrow non-login helper function; RLS and a transaction-local key ID restrict event writes to the mapped tenant/system.
- `POST /api/v1/guard/inspect` accepts a prompt and/or response up to 4,000 characters each. It applies deterministic configured pattern checks and returns `ALLOW` or `BLOCK`, categories, and measured scan time. The client application must enforce the returned action; ComplyGuard does not proxy model traffic, rewrite content, or stop an upstream request itself.
- Inspection events retain categories, decision, risk band, scan time, and keyed HMAC-SHA-256 input fingerprints; they do not retain prompt/response text or matched samples. Production requires a separate `COMPLYGUARD_GUARD_FINGERPRINT_KEY` (at least 32 random bytes); keep it in the operator's secret manager and include it in the disaster-recovery key inventory. The endpoint fails closed with `503` if an event cannot be stored. Limits are 300 requests/minute per key plus an invalid-key network throttle. This is not a measured 150ms service-level objective, a complete PII detector, or a substitute for an independent safety layer.
- The existing pattern scanner is not an LLM judge. A source-grounded EU AI Act/ISO 42001 RAG analyzer is **not implemented**. The regulatory catalog remains partial and explicitly not reviewed by counsel.
- Usage is not metered into monthly plan entitlements yet. Do not advertise a 50,000-request allowance or sell this endpoint as a managed proxy service.

## Verification gates for this branch

Local evidence recorded before CI: the dedicated MFA/team/auditor/GitHub/guard API suite passed 9 tests; `node --check frontend/app.js` and Python compilation passed. The local environment has no native PostgreSQL/Docker, so PostgreSQL migrations, RLS, restore-finalization, container build, and Nginx acceptance remain unverified until the GitHub Actions run for this branch completes. Do not use an earlier CI run as evidence for migrations `0005`–`0007`.

Required before calling the release production-ready:

1. PostgreSQL 16 CI passes all migrations, key-scoped insert/select/revoke behavior, row-level isolation, SQLite migration fingerprint checks, restore grant checks, and API integration.
2. Compose builds and smoke tests pass; execute the authenticated UI flow at phone, tablet, and desktop sizes with keyboard and reduced-motion checks.
3. Configure and test real S3/R2, GitHub App, SMTP, Stripe, HTTPS, monitoring and secret storage in isolated staging.
4. Add a supervised background scan worker or keep the collector explicitly manual; add monthly guard usage metering before describing quotas in plan copy.
5. Complete independent security and legal review, chain-of-title and SBOM review, retention/deletion policy, customer pilot evidence, and attributable revenue records.

An Acquire.com asking price of USD 50,000–75,000 is a seller-selected target only. This code and test record do not substantiate that valuation without buyers, revenue, or market evidence.
