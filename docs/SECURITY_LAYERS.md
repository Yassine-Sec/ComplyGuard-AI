# Security layers and current release boundary

This is an engineering inventory, not a certification or a claim that the service is ready for regulated enterprise data. Security comes from independent controls that limit different failure modes; a count of controls is not a security guarantee.

## Controls implemented in the current codebase

| Layer | Control | Evidence and limitation |
|---|---|---|
| 1. Password storage | PBKDF2-SHA256, 600,000 iterations, random 16-byte salt, constant-time comparison; verifier caps accepted work factors and validates salt/digest sizes | Covered by password hashing and malformed-hash parameter tests; password reset revokes existing sessions. |
| 2. Authentication abuse | Persistent, bounded registration and sign-in throttles, with per-account/network keys; expired attempt keys, sessions, and auth tokens are pruned | Covered by API behavior, including a test that an active lockout is not pruned early. Production proxy IP forwarding must be configured and trusted correctly. |
| 3. Session validation | Signed HS256 token, one-hour expiry, server-side session record, revocation, and browser-only `HttpOnly`, `SameSite=Lax` cookies; production cookies use the `__Host-` prefix and `Secure` | Browser writes require a matching CSRF cookie/header and an allowed `Origin`. Browser responses do not expose the bearer token. Privileged TOTP MFA, hashed one-use recovery codes, anti-replay and session rotation passed the branch API/PostgreSQL CI. Passkeys and step-up authentication remain open. |
| 4. Application authorization | Authenticated routes resolve the organization from the stored session; Owner/Admin/Compliance Officer/Developer roles, expiring invitations, deactivation/session revocation, auditor system scopes and evidence-approval separation of duties | API, tenant isolation, and native PostgreSQL policy behavior passed CI. SSO and passkeys are not implemented. |
| 5. Database isolation | PostgreSQL forced RLS, transaction-local tenant/principal context, and a non-owner runtime role without `BYPASSRLS`; the current source defines 20 tenant-scoped RLS tables | Migrations `0001`–`0007`, forced RLS, pooled-connection reuse, key/event scoping, and migration integrity passed branch CI. A production-shaped deployment and customer-data migration are still untested. |
| 6. Privilege separation | Separate migration-owner, application, and read-only backup roles | Backup `BYPASSRLS` is intentionally broad read access to every tenant. Its credential must remain isolated to the backup worker, be rotated and monitored, and never be available to the API. |
| 7. Browser/API response hardening | Strict script CSP at Nginx, security headers on API responses, credentialed CORS limited to configured origins, and HTML escaping before inserting customer data | Cookie/CSRF behavior is exercised over the HTTP adapter and source-policy tests. HttpOnly reduces token theft; XSS can still perform actions in a live session, so CSP and output escaping remain important. |
| 8. Audit integrity | Tenant-scoped event records form a SHA-256 hash chain with verification on read | Tampering with a stored event is detectable. The chain is not externally signed or immutable against an attacker who can rewrite the whole database. |
| 9. Backup confidentiality and recovery | PostgreSQL archives are encrypted with age, uploaded to a private S3-compatible destination, checked with SHA-256, and restored into a clean database in CI | CI used PostgreSQL 16 and a temporary Moto S3 endpoint. A real provider, production identity/lifecycle policy, isolated key recovery, and measured RPO/RTO still need rehearsal. |
| 10. Regression gates | API, authorization, tenant isolation, crypto, report escaping, source-policy tests, CI dependency audit, and high-severity Bandit gate | The 18 Nov branch CI runs passed `pip-audit`, Bandit, backend/API tests, PostgreSQL migrations/RLS, and Compose acceptance. This is an automated baseline, not a guarantee against unknown or future vulnerabilities. |
| 11. Runtime text guard | Per-system high-entropy API key, hash-only storage, tenant/system-scoped RLS, 300/minute key throttle, bounded deterministic scan, and metadata-only keyed HMAC-SHA-256 telemetry | Key/event database behavior passed branch CI. The caller must enforce the returned `BLOCK`; the API is not a proxy and has no measured 150ms SLA. Pattern coverage is incomplete; no prompts or responses are retained. |

## Required before large-company or regulated-data use

- Keep CI green for the MFA, organization/RBAC, auditor, and scoped guard-key migrations; add passkeys, step-up checks, SSO, and a secure MFA recovery support flow only with real IdP/device test cases.
- Rehearse all new PostgreSQL RLS policies, pooled connection reuse, function privileges, and role privileges in the selected production-shaped deployment.
- Configure HTTPS, trusted proxy boundaries, managed secrets, external monitoring, incident response, retention and deletion procedures, and a real object-storage backup/restore rehearsal.
- Obtain an independent security assessment and resolve or document its findings before claiming enterprise readiness.

## Plan selection and entitlements

Registration requires the terms/privacy consent flag at the API and records that acceptance in the workspace-creation audit event. It lets a new owner choose a desired tier for the onboarding path. The server always creates a time-limited Starter trial; a browser-provided tier cannot elevate database entitlements. Paid access changes only after a verified billing event. If checkout is not configured, the selected paid tier remains inactive and the page says so.

## Release wording

Describe these as implemented security controls with the evidence above. Do not describe the product as protected by a fixed number of “firewalls,” certified, breach-proof, or Enterprise Ready until the corresponding deployment and independent-review gates have passed.
