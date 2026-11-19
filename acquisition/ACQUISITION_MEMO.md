# ComplyGuard AI — Acquisition Diligence Draft

**Target marketplace:** Acquire.com
**Asset stage:** Pre-revenue governance MVP; current feature branch passed PostgreSQL 16 and Docker Compose CI, with live-provider and independent-review gates open
**Owner's target ask:** USD 50,000–75,000; this is a seller-set target, not a supported or independently validated valuation
**Transfer scope:** Source files, current marketing/workspace prototype, deployment configuration, documentation, and archived mockups, subject to chain-of-title and dependency review

This memo is a factual diligence draft. No claim of production readiness, certification, revenue, customer adoption, or valuation should be made without separate evidence.

## 1. What the buyer receives

ComplyGuard AI is a governance workflow prototype with:

- a public marketing page, privacy and terms drafts, and a private authenticated workspace;
- password-backed accounts, session revocation, optional email verification/reset, privileged TOTP MFA with one-use recovery codes, tenant-scoped API authorization, and a 14-day trial;
- organization invitations, explicit workspace roles, member deactivation, scoped external auditors, evidence approval with separation of duties, append-only review notes, and verified audit-package export (current branch; automated PostgreSQL acceptance passed);
- SQLite local-development persistence and a newly implemented, optional PostgreSQL adapter with forced RLS, checksummed migrations, and a SQLite-to-PostgreSQL copier;
- configured AI inventory, deterministic screening questionnaire, pattern-based PII/prompt-injection scanner, report, and hash-linked audit workflows;
- a per-system `cg_live_…` guard key and bounded deterministic inspection endpoint that stores only categorical telemetry and input fingerprints; the endpoint returns an action that the caller must enforce and is not a model-traffic proxy;
- a read-only GitHub App metadata collector that does not read repository file contents; scans are user-triggered after a due interval, with no automatic background scheduler;
- a Stripe Checkout, signed subscription-webhook, and billing-portal integration that is present in code but requires the buyer/operator's keys, Stripe product prices, HTTPS domain, webhook setup, and end-to-end payment testing;
- Docker/Nginx/PostgreSQL deployment files and a backup sidecar that supports age encryption, S3-compatible upload, and remote digest verification; GitHub Actions built the images, rehearsed a synthetic SQLite migration and discard/re-copy rollback, exercised the PostgreSQL/API/Nginx customer path, restored an encrypted backup, and checked continuous backup health, but no public production deployment exists;
- archived disconnected interface mockups under acquisition/legacy-mocks for inspection. They are not the current product or part of the Docker image.
- a preliminary component and external-asset inventory in [`../docs/SOFTWARE_BILL_OF_MATERIALS.md`](../docs/SOFTWARE_BILL_OF_MATERIALS.md); it still needs a release-image SBOM, dependency/image pinning, license-notice verification, and chain-of-title review.

Cross-framework mappings are illustrative references derived from questionnaire answers. The application is not a compliance certificate, legal service, independent ISO/IEC 42001 or NIST audit, or guarantee of regulatory status.

## 2. Commercial evidence and price expectation

This workspace contains no customer contracts, paid accounts, revenue, traffic analytics, conversion data, retention, operating-cost history, or validated willingness-to-pay evidence. Product plan prices and monthly guard usage quotas are not configured. Stripe credentials, product Price IDs, and transaction history are absent. The requested USD 50,000–75,000 range is a negotiation target only; it is not supported by customer, revenue, or market-comparable evidence in this repository.

An ask above USD 30,000 can be used as a negotiation target, but cannot be supported as a valuation based on this repository. The seller should collect evidence of usage, demand, and recurring revenue, prepare comparable sales, and explain the asset's legal ownership and technical risk before presenting a valuation to buyers.

## 3. Verification performed in this workspace

- On the current branch, nine dedicated local tests cover TOTP and recovery replay, session rotation, team deactivation, evidence approval, auditor scoping/package integrity, GitHub snapshot gating, and per-system guard-key inspection/revocation. The complete local suite passed 87 tests; nine PostgreSQL/admin cases skipped locally because this Windows environment has no database service.
- Current branch [PR CI run](https://github.com/Yassine-Sec/ComplyGuard-AI/actions/runs/44351946675) passed PostgreSQL 16 migrations and RLS, the Compose and Nginx customer journey, plus encrypted backup/restore checks. It used synthetic data and Moto S3; it is not production deployment or independent assurance.
- GitHub Actions run [43625750932](https://github.com/Yassine-Sec/ComplyGuard-AI/actions/runs/43625750932), at commit `1cbdc50`, passed all 48 discovered tests with no skips against PostgreSQL 16. This included transaction-local tenant context, forced connection reuse, concurrent tenant reads through a four-connection pool, cross-tenant access denial, backup-role read-only behavior across tenants, and isolated SQLite-to-PostgreSQL migration verification. CI migrated a synthetic two-tenant SQLite fixture to a disposable database, discarded it while confirming that the source file was unchanged, then migrated the source into the Compose database. The authenticated customer/report/audit flow, tenant isolation, and API restart persistence passed.
- Earlier temporary PGlite testing passed the sequential RLS/adapter tests and the backup-role read-only test, plus a 12-table synthetic SQLite-to-PostgreSQL row-count/SHA-256 copy and restore-finalization SQL smoke. PGlite is PostgreSQL-compatible WASM, not a native PostgreSQL service; native PostgreSQL coverage is now provided by the linked CI run.
- A separate earlier SQLite/Nginx test run exercised 23 browser/API smoke checks and 80 route/view layout checks at 320–1440 pixels, plus four local SQLite backup integrity checks. That evidence applies to the earlier SQLite container configuration only; it does not validate the current PostgreSQL Compose path.
- CI ran the backup image as a one-shot worker against a temporary Moto S3 endpoint: age-encrypted upload, remote download and SHA-256 check, restore to a clean PostgreSQL 16 database, post-restore unscoped-RLS denial, and row fingerprint comparison for the 17 tables in the Compose restore smoke all passed. The new team/MFA/guard tables have migration/RLS/API coverage but are empty in that backup fixture. CI then started the continuous sidecar, verified another remote-digest backup, and observed healthy status. The S3 endpoint is an emulator, not a real AWS or customer-selected S3-compatible service; no provider credentials, production bucket, lifecycle rule, or measured RPO/RTO were tested.
- CI used synthetic SQLite data, not a production-shaped customer copy, and did not rehearse a live cutover/rollback, provider-specific bucket IAM/SSE settings, or external deployment monitoring. Docker and native PostgreSQL are unavailable in this Windows workspace, so runtime checks ran on GitHub-hosted Ubuntu. Independent security/legal review, real customer evidence, live email/payment, and revenue evidence remain outstanding.

The current CI run validates the current feature migrations and Compose acceptance flow. It remains an automated test environment, not an external assurance report or a production load/accessibility/penetration test. See [`../docs/SPRINT_2_4_ACCEPTANCE.md`](../docs/SPRINT_2_4_ACCEPTANCE.md) for implementation boundaries and the remaining live-service gates.

## 4. Remaining work before customer launch

- **Operator and legal documents:** identify the seller/operator and support/privacy contact; complete the privacy and terms drafts; review applicable law, customer roles, processing agreements, retention, incident notice, and sales claims with qualified counsel.
- **Account delivery:** configure SMTP and verify production registration, email verification, password recovery, contact notification, deliverability, domain reputation, and abuse controls.
- **Payments:** create Stripe products and Price IDs, configure webhook signing and subscription portal settings, set taxes and billing/cancellation/refund terms, then test checkout, renewal, failure, cancellation, and reconciliation in test and live modes.
- **Hosting and security:** create a production HTTPS endpoint and TLS proxy; set the unique secret; secure the host and volumes; conduct an independent security review, XSS/token review, and penetration test; define monitoring and incident response.
- **Data durability:** configure the real private S3-compatible bucket, provider workload identity, server-side encryption and lifecycle retention; run the continuous backup sidecar and external health monitoring; rehearse recovery and record measured RPO/RTO.
- **Scale:** PostgreSQL adapter and RLS passed native PostgreSQL CI tests, but are not accepted for a production cutover; migrate a production-shaped SQLite copy and rehearse rollback before routing customer writes to PostgreSQL or promising high availability.
- **Regulatory quality:** review rules and questionnaire language against current and future amendments; document coverage and exclusions; obtain qualified legal review before customer reliance.
- **Ownership:** the project now has a private GitHub repository at [Yassine-Sec/ComplyGuard-AI](https://github.com/Yassine-Sec/ComplyGuard-AI), with baseline commit `ef665d3` and follow-up engineering commits. This records the tree and configured Git identity from the baseline onward; it does not prove authorship of earlier files, chain of title, or trademark rights. No software license or complete chain-of-title package is present. Verify contributor rights and third-party assets, fonts, icons, and names; agree how repository ownership/access will transfer to a buyer.
- **Demand and valuation:** produce attributable customer evidence and financial records if the sale ask is meant to reflect traction rather than an owner-set target.

## 5. Repository handover map

- frontend/ — authenticated workspace, client JavaScript/styles, Nginx configuration
- website/ — marketing page and legal-document drafts
- backend/ — API, domain services, SQLite storage, tests, and backup command
- docker/ — Dockerfiles and Compose service definitions
- docs/ — current architecture and API route notes
- acquisition/legacy-mocks/ — preserved interface prototypes, explicitly excluded from the current deployment
- acquisition/previews/workspace-mobile.png — 390-pixel mobile rendering captured during browser QA
- acquisition/previews/marketing-*.png and acquisition/previews/workspace-overview-*.png — current Docker-rendered mobile and desktop screenshots; workspace screenshots use a synthetic QA account with one sample system and no customer data
- .env.example — configuration names and placeholders only; no production secrets
- Private GitHub source repository — [Yassine-Sec/ComplyGuard-AI](https://github.com/Yassine-Sec/ComplyGuard-AI); access must be transferred or an agreed source export provided during a sale

No live user data, customer agreements, production credentials, revenue evidence, external security report, regulatory certificate, or verified trademark rights are included in the handover folder. The private remote contains the committed source history from baseline `ef665d3` onward, but does not prove prior authorship or legal ownership of the materials.
