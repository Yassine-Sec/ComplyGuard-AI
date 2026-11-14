# ComplyGuard AI — Acquisition Diligence Draft

**Target marketplace:** Acquire.com
**Asset stage:** Pre-revenue, single-node product prototype
**Owner's target ask:** More than USD 30,000; this is an owner target, not a supported or independently validated valuation
**Transfer scope:** Source files, current marketing/workspace prototype, deployment configuration, documentation, and archived mockups, subject to chain-of-title and dependency review

This memo is a factual diligence draft. No claim of production readiness, certification, revenue, customer adoption, or valuation should be made without separate evidence.

## 1. What the buyer receives

ComplyGuard AI is a governance workflow prototype with:

- a public marketing page, privacy and terms drafts, and a private authenticated workspace;
- password-backed accounts, session revocation, optional email verification/reset, tenant-scoped API authorization, and a 14-day trial;
- SQLite local-development persistence and a newly implemented, optional PostgreSQL adapter with forced RLS, checksummed migrations, and a SQLite-to-PostgreSQL copier;
- configured AI inventory, deterministic screening questionnaire, pattern-based PII/prompt-injection scanner, report, and hash-linked audit workflows;
- a Stripe Checkout, signed subscription-webhook, and billing-portal integration that is present in code but requires the buyer/operator's keys, Stripe product prices, HTTPS domain, webhook setup, and end-to-end payment testing;
- Docker/Nginx/PostgreSQL deployment files and a backup sidecar that supports age encryption, S3-compatible upload, and remote digest verification; the previous SQLite container build was smoke-tested, but the current PostgreSQL Compose path has not been built here and no public production deployment exists;
- archived disconnected interface mockups under acquisition/legacy-mocks for inspection. They are not the current product or part of the Docker image.

Cross-framework mappings are illustrative references derived from questionnaire answers. The application is not a compliance certificate, legal service, independent ISO/IEC 42001 or NIST audit, or guarantee of regulatory status.

## 2. Commercial evidence and price expectation

This workspace contains no customer contracts, paid accounts, revenue, traffic analytics, conversion data, retention, operating-cost history, or validated willingness-to-pay evidence. Product plan amounts have deliberately been removed from the customer UI until real prices are set. Stripe credentials, product Price IDs, and transaction history are absent.

An ask above USD 30,000 can be used as a negotiation target, but cannot be supported as a valuation based on this repository. The seller should collect evidence of usage, demand, and recurring revenue, prepare comparable sales, and explain the asset's legal ownership and technical risk before presenting a valuation to buyers.

## 3. Verification performed in this workspace

- The current local verifier completed 48 backend tests with 0 failures/errors and 7 PostgreSQL-server-specific skips; Python compilation and three Node JavaScript syntax checks also passed.
- Earlier temporary PGlite testing passed the sequential RLS/adapter tests and the backup-role read-only test, plus a 12-table synthetic SQLite-to-PostgreSQL row-count/SHA-256 copy and restore-finalization SQL smoke. The latest concurrent pool regression awaits native PostgreSQL CI. PGlite is PostgreSQL-compatible WASM, not a native PostgreSQL service.
- A separate earlier SQLite/Nginx test run exercised 23 browser/API smoke checks and 80 route/view layout checks at 320–1440 pixels, plus four local SQLite backup integrity checks. That evidence applies to the earlier SQLite container configuration only; it does not validate the current PostgreSQL Compose path.
- No current Docker build, native PostgreSQL test, production backup/restore, public route, live email, or payment transaction was performed in this workspace. Docker, `psql`, and a native PostgreSQL server are not available here.
- The new S3-compatible off-host upload, checksum verification, and backup-health indicator are implemented but have no deployment credentials/bucket configuration here; no restore rehearsal was completed. Independent security review, legal review, and customer evidence also remain outstanding.

These checks demonstrate selected local workflows and are not an external assurance report or a production load/accessibility/penetration test.

## 4. Remaining work before customer launch

- **Operator and legal documents:** identify the seller/operator and support/privacy contact; complete the privacy and terms drafts; review applicable law, customer roles, processing agreements, retention, incident notice, and sales claims with qualified counsel.
- **Account delivery:** configure SMTP and verify production registration, email verification, password recovery, contact notification, deliverability, domain reputation, and abuse controls.
- **Payments:** create Stripe products and Price IDs, configure webhook signing and subscription portal settings, set taxes and billing/cancellation/refund terms, then test checkout, renewal, failure, cancellation, and reconciliation in test and live modes.
- **Hosting and security:** create a production HTTPS endpoint and TLS proxy; set the unique secret; secure the host and volumes; conduct an independent security review, XSS/token review, and penetration test; define monitoring and incident response.
- **Data durability:** build and validate the PostgreSQL backup job in Docker, configure the private S3-compatible bucket and workload identity/lifecycle retention, monitor the backup health check, and rehearse restore.
- **Scale:** PostgreSQL adapter and RLS are implemented but not accepted; run the migration, native PostgreSQL isolation suite, and rollback rehearsal before routing customer writes to PostgreSQL or promising high availability.
- **Regulatory quality:** review rules and questionnaire language against current and future amendments; document coverage and exclusions; obtain qualified legal review before customer reliance.
- **Ownership:** the workspace had no Git history/remote, software license, chain-of-title package, or trademark clearance. A new local baseline commit can document the present tree and configured author but cannot prove authorship of earlier work. Verify contributor rights and third-party assets, fonts, icons, and names; confirm the history and asset inventory before transfer.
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

No live user data, customer agreements, remote Git repository, production credentials, revenue evidence, external security report, regulatory certificate, or verified trademark rights are included in the handover folder. The new local baseline Git commit records the current tree only; it does not prove prior authorship.
