# Sprint 2–4 implementation and acceptance record

**Release boundary:** the feature branch `codex/sprints-2-4-governance` passed PostgreSQL 16, RLS, Docker Compose, Nginx, customer-flow, and backup/restore CI on 18 Nov 2026 ([push run](https://github.com/Yassine-Sec/ComplyGuard-AI/actions/runs/44322879738), [PR run](https://github.com/Yassine-Sec/ComplyGuard-AI/actions/runs/44324081679)). This verifies the automated CI fixture, not a live production deployment or independent security/legal review.

## Sprint 2 — Organization access and review controls

- Workspace roles are `owner`, `admin`, `compliance_officer`, `developer`, and scoped `auditor_readonly`. Owners/admins can invite members; invitation tokens are single use and expire. Admins cannot grant or change privileged roles. The last active owner/admin cannot be removed accidentally by a role update.
- Deactivation revokes the member's sessions and outstanding auth tokens, and closes auditor scopes. A disabled user cannot authenticate.
- Owners and Compliance Officers can enroll TOTP MFA. Production can require it through `COMPLYGUARD_REQUIRE_PRIVILEGED_MFA`; ten one-use recovery codes are returned once. Secret material is encrypted with a separate configured key, recovery codes are stored as hashes, TOTP steps cannot be replayed, and enrollment rotates the session.
- Evidence approval requires the Compliance Officer role, a clean file scan, a reason, a matching SHA-256, and a reviewer other than the uploader. The evidence record stores the current approval status; each review is append-only. A file change requires a new artifact rather than editing the approved bytes.
- Current gaps: no passkeys, SSO, step-up reauthentication, MFA-disable/recovery support flow, invitation email delivery until SMTP is configured, or formal legal/privacy review.

## Sprint 3 — External auditor and evidence package

- A read-only auditor receives a one-time invitation scoped to named AI systems with an expiry. The API hides unassigned systems and only exposes evidence marked approved and malware-scanned clean.
- Auditors can leave append-only comments or verification/change-request decisions. Reviewer identity and time are stored. ZIP/PDF exports include the system snapshot, approved files, hashes, report/source versions, review history, and linked audit events. Export verifies file size and SHA-256 before packaging.
- The package is an evidence export, not an external audit opinion or certification. Its auditor scope, review history, ZIP/PDF response integrity, tenant isolation, and database policies passed this branch's automated tests.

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

## Verification evidence

- Local `scripts/verify.py`: 87 tests passed; nine PostgreSQL/admin-database tests skipped because this Windows host has no PostgreSQL service. Python compilation and JavaScript syntax checks passed.
- The push and PR CI runs linked above both passed on PostgreSQL 16 and Docker Compose. They applied checksummed migrations `0001`–`0007`, ran native RLS/tenant-context and migration tests, and exercised the Compose customer flow and encrypted backup/restore against Moto.
- Restore smoke compared row fingerprints for the 17 tables in its explicit Compose fixture. The new team, MFA, GitHub, and guard tables passed migrations/RLS/API tests, but those tables contain no seeded rows in that restore fixture; production recovery for populated records in those new tables still needs a dedicated rehearsal.
- CI does not exercise a customer-selected cloud bucket, real GitHub App credentials, SMTP, real Stripe checkout, public HTTPS staging, or production-scale/load behavior. The live-provider and legal/security review gates below remain open.

Required before calling the release production-ready:

1. Keep CI green for every future change and repeat a pre-release PostgreSQL/RLS migration and restore review.
2. Perform a staging accessibility and interaction review at phone, tablet, and desktop sizes, including keyboard and reduced-motion behavior.
3. Configure and test real S3/R2, GitHub App, SMTP, Stripe, HTTPS, monitoring and secret storage in isolated staging.
4. Add a supervised background scan worker or keep the collector explicitly manual; add monthly guard usage metering before describing quotas in plan copy.
5. Complete independent security and legal review, chain-of-title and SBOM review, retention/deletion policy, customer pilot evidence, and attributable revenue records.

An Acquire.com asking price of USD 50,000–75,000 is a seller-selected target only. This code and test record do not substantiate that valuation without buyers, revenue, or market evidence.
