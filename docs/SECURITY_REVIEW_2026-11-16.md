# ComplyGuard AI security review — 16 Nov 2026

## Scope

Manual review of the current local code for authentication, authorization, sessions/CSRF, tenant isolation, evidence handling, payment routes, audit records, SQL construction, and deployment boundaries. This is not an independent penetration test, production audit, certification, or legal review.

## Fixes made in this review

| Finding | Change | Verification |
|---|---|---|
| Any non-auditor member could reach billing checkout/portal | Require `Owner` or `Admin` for both billing mutation endpoints | API tests assert `403` for Compliance Officer, Contributor, and Auditor; Owner/Admin reach provider configuration checks |
| Contributor role had broad write access, including assessment issuance | Restrict contributor writes to AI-system records, evidence uploads, and personal account security paths; assessment issuance is denied | API test verifies inventory creation succeeds and assessment issuance returns `403` |
| Expired throttle, session, and one-time-token rows could accumulate indefinitely | Prune stale login attempts, expired sessions, and expired auth tokens; preserve unexpired lockouts; add supporting indexes and PostgreSQL migration `0004` | SQLite test covers expiry and active-lockout preservation; PostgreSQL migration test is still pending |
| Corrupt stored password hash could request an extreme PBKDF2 cost | Bound accepted iteration count and validate salt/digest lengths before deriving | Tests reject over-limit, under-limit, and malformed hash records |

## Controls rechecked

- Browser sessions use `HttpOnly` cookies; state-changing cookie requests require a matching CSRF value and allowed `Origin`.
- Sessions are server-side revocable; a password reset revokes the account's active sessions.
- Password creation uses PBKDF2-SHA256 with 600,000 iterations, a random 16-byte salt, and constant-time digest comparison.
- Customer API routes resolve the tenant from the stored session. PostgreSQL uses forced RLS and transaction-local tenant context; SQLite and API tests cover cross-tenant denial.
- Uploads are type/signature checked, capped at 512 KiB, SHA-256 hashed, tenant/system/control scoped, and served as downloads rather than inline active content.
- Production evidence uploads fail closed without S3-compatible private storage and ClamAV configuration. Local development evidence is explicitly marked not scanned.
- Audit events use a per-tenant hash chain. The chain detects edits but does not stop an attacker with database write access from rewriting the full chain.
- Reports escape customer values; browser-facing sources are checked for inline-script policy and dynamic HTML insertion.
- Billing webhook signatures and duplicate event handling have API tests.

## Automated checks run

- `py -3.14 scripts/verify.py`: 77 tests, zero failures, zero errors; 8 PostgreSQL/admin-database cases skipped because no disposable PostgreSQL test service/URLs were available.
- `py -3.14 -m pip_audit -r backend/requirements.txt`: no known vulnerabilities found for the resolved Python dependency set on this date. Requirements are ranges, not a lockfile, so the resolved set can change.
- `py -3.14 -m bandit -r backend/app -lll`: no high-severity findings across 3,775 source lines. The full medium-severity report contains fixed Stripe HTTPS calls and SQL identifiers drawn from internal migration/schema allowlists; those are review notes, not an independent scanner certification.
- Four JavaScript syntax checks and `git diff --check` passed.

## Open release gates

| Priority | Gate | Why it remains open |
|---|---|---|
| P1 | MFA for Owner/Compliance Officer, recovery codes, and step-up checks | No MFA enrollment/login flow exists yet |
| P1 | PostgreSQL 0003/0004 native migration, RLS, pooled cleanup checks | Current local run skipped all 8 PostgreSQL/admin database cases |
| P1 | Real private object storage and ClamAV | Local tests use a filesystem adapter and mock S3 client; no live provider/bucket was configured |
| P1 | Independent security assessment | No external penetration test or threat-model review is attached |
| P2 | Invitations, deactivation, full membership/RBAC, compliance sign-off | Initial route restrictions exist; no end-user membership, approval, or immutable sign-off flow exists |
| P2 | Pinned dependency lock/SBOM and container-image audit | Runtime Python requirements are range-based; no generated SBOM or image CVE scan is attached |
| P2 | External audit anchoring and retention/deletion operations | Current audit hash chain is database-resident and has no external immutable anchor |

**Release conclusion:** useful security layers are implemented and locally verified, but this build is not Enterprise Ready and should not receive regulated customer data until the P1 gates are proven in a deployed environment.
