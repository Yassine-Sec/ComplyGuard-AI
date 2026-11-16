# ComplyGuard AI — Technical Build Floorplan

**Product direction:** ComplyGuard AI v2.0 — Enterprise Edition
**Status:** staged build plan; this document does not claim that planned modules exist
**Architecture:** extend the current product as a modular monolith; split services only when measured scale or isolation needs justify it
**Current design reference:** existing editorial system in `website/`, `frontend/workspace.css`, and the privacy/terms pages

## 1. Product and design rules

ComplyGuard should connect an AI system to its risk decisions, controls, evidence, assigned work, and review history. Every generated result must show its scope, rule/data version, source, and review limitations. The product supports human review; it must not imply legal advice, regulatory approval, certification, or that an automated scan proves safety.

Preserve one visual identity across marketing, workspace, privacy, terms, and future modules:

| Token | Value | Use |
|---|---|---|
| Paper | `#f2f0e9` | Public and document surfaces |
| Paper light | `#faf9f5` | Cards and forms |
| Ink | `#1e2a24` | Primary text |
| Muted | `#465148` | Supporting text, chosen for readable contrast on paper surfaces |
| Forest | `#21372c` | Brand surface and primary action |
| Forest soft | `#314b3d` | Secondary brand surface |
| Clay | `#bd5b40` | Editorial emphasis and warm accent |
| Focus ring | `#21372c` | Keyboard focus on light surfaces; light paper ring on dark surfaces |
| Line | `#d7d5cc` | Quiet borders |
| Display / body / detail | Instrument Serif / Manrope / IBM Plex Mono | Consistent typographic hierarchy |

The Workspace may retain its dark working canvas, but its paper, forest, clay, ink, type, focus states, spacing, motion, and error patterns must stay within this system. Motion is restrained, purposeful, keyboard-safe, and respects `prefers-reduced-motion`. New sections are added only with working behavior and tests; no decorative fake modules.

### Design workflow

The local Codex skill set includes `design-taste-frontend` for page direction/browser visual review and `emil-design-eng` for interaction, motion, and component polish. They are development aids, not runtime dependencies, and are not included in the application bundle. The exact upstream license/attribution should be checked before copying any skill text or assets; the product UI and source files remain subject to the separate provenance review.

### v2.0 product outcome

ComplyGuard is intended to manage governance work continuously, not stop at producing a scan or report. The primary user journey is:

1. Register an AI system, provider/model version, business owner, purpose, deployment context, and data profile.
2. Validate missing information and guide the owner through a scoped risk review.
3. Link the review to versioned, source-backed requirements for the selected regulatory frameworks.
4. Show missing or expired evidence and request the specific artifacts needed for human review.
5. Create accountable tasks for owners, reviewers, and approvers, with due dates and status history.
6. Record model, policy, evidence, and decision changes in the audit trail.
7. Refresh the assessment and report when relevant inputs or requirements change.

Every step must be tenant-scoped, permission-checked, attributable to a user or system action, and traceable to the exact rule and evidence versions. The scanner remains one optional control in this workflow; it is not the product's organizing principle.

### Cross-cutting product requirements

- **Observability:** structured logs, request IDs, health/readiness probes, latency/error metrics, and alerts. Never log credentials, session tokens, evidence contents, or raw customer prompts.
- **Data governance:** data classification, tenant access reviews, export/deletion behavior, retention periods, subprocessors, residency, and subject-request handling have named owners and audit evidence.
- **Disaster recovery:** define RPO/RTO per deployment, encrypt backups, keep a separately controlled off-host copy, and rehearse restore into a clean environment.
- **Feature flags:** every staged feature can be disabled globally and per tenant; flag changes are permission-checked and audited.
- **API lifecycle:** all public routes live under `/api/v1`; document request/response contracts, additive change rules, deprecation windows, and compatibility tests.
- **Regulatory knowledge provenance:** each requirement records framework, jurisdiction, provision, exact edition, official source URL, publication/effective dates, applicability, source owner, author, reviewer, review status, and last verified date. Change proposals are reviewed and versioned; old assessments keep their original rule edition.
- **Human decision management:** risk acceptance, rejection, and reassessment decisions record the decision-maker, reason, evidence and rule versions used, timestamp, and next review date. No silent overwrite of past decisions.

### Release train

| Release | Scope | Gate |
|---|---|---|
| v1.1 | PostgreSQL, secure sessions, tenant RLS | data parity, RLS isolation, restore and security acceptance |
| v1.2 | MFA, RBAC and enterprise SSO | identity lifecycle and recovery tests |
| v1.3 | AI inventory and explainable risk | ownership, scope, versions and human overrides |
| v1.4 | Regulatory intelligence and evidence | source/edition review and evidence access tests |
| v1.5 | Tasks, decisions, approvals and audit | authorized transitions and complete decision history |
| v1.6 | Security testing and monitoring | bounded tests, alerts and operations exercises |
| v1.7 | AI assistant and integrations | permission, citation, abstention and disconnect tests |
| v2.0 | Enterprise release | all release gates plus legal/security review and three pilots |

Customer interviews run alongside v1.1–v1.4; do not wait for v2.0 to validate demand. Start a pilot only after the secure inventory → risk → source-backed requirement → evidence → task/approval → audit/report journey works in a deployed environment.

### Non-negotiable implementation gates

1. No feature is complete without a real backend path, authorization checks, and regression tests.
2. No compliance finding is shown without its source, exact rule/data version, scope, and review limits.
3. No Enterprise capability is advertised before its acceptance tests and evidence are attached to the release record.
4. Keep a modular monolith while the product and team are small; add a service boundary only for a measured scaling or isolation reason.

## 2. Current verified baseline

- Password registration/sign-in, revocable sessions, browser `HttpOnly` cookies with CSRF checks, minimal role checks, tenant-scoped API, and SQLite persistence are implemented. This is not yet enterprise identity: MFA, passkeys, SSO, and full role administration remain unimplemented.
- The product has tenant-scoped AI-system inventory metadata (owner, department, lifecycle, data sources, deployment context, and oversight notes), validated inventory updates with audited lifecycle transitions, saved assessment snapshots with rule/source versions, potential flags and reported control answers, open findings, a versioned EU AI Act timeline snapshot, printable provenance reports, workspace export/deletion, lead capture, chained audit records, and a first manual evidence workflow. The evidence slice adds source-linked prompts, private file storage, tenant/system/control links, hash verification, and audit events. This remains a partial governance workflow, not a complete regulatory engine or AI-safety test suite; approval decisions, tasks, evidence version history, and automated collectors are not implemented.
- Earlier Docker/Nginx and PostgreSQL CI evidence applies to previous migrations and deployment configuration. The current local verification on 16 Nov 2026 completed 77 backend tests with no failures; 8 PostgreSQL/admin-database cases were skipped because disposable PostgreSQL test URLs are unavailable. Four JavaScript syntax checks passed. The resolved Python requirements had no known findings in `pip-audit`; Bandit returned no high-severity findings, with medium warnings reviewed as fixed HTTPS provider calls and internally constrained SQL identifiers. Browser checks exercised the fictional sample and signed-out workspace from 320 to 1440 CSS pixels; an isolated API/browser flow registered a workspace, created a system, uploaded evidence, observed coverage move from 0% to 33%, and downloaded the verified file. New tests cover contributor write scope, billing roles, expired-auth-state cleanup, and malformed password-hash parameters. The prior baseline GitHub Actions run [43626241437](https://github.com/Yassine-Sec/ComplyGuard-AI/actions/runs/43626241437) at `d6ddfef` passed 48 tests with no skips against PostgreSQL 16, including RLS, forced connection reuse, concurrent pool reads, backup-role restrictions, and isolated migration verification. That run migrated a synthetic two-tenant SQLite fixture to a disposable target, discarded the target, verified the source file remained unchanged, and repeated the copy into the Compose database. The authenticated customer/report/audit path, cross-tenant denial, and persistence after API restart passed. The run also uploaded an age-encrypted dump to a temporary Moto S3 endpoint, verified it remotely, restored to an empty database, compared all 12 table fingerprints, read customer data through the restored API, and started the continuous backup sidecar through its successful archive and healthy status. The prior governance-workflow commit `a7ed957` passed GitHub Actions run [43721660657](https://github.com/Yassine-Sec/ComplyGuard-AI/actions/runs/43721660657): 52 backend/security/SQLite/PostgreSQL tests passed with zero skips against its then-current schema; Docker Compose migration, customer, backup, and restore smoke steps also passed. Those CI runs do not exercise the new evidence or auth-retention migrations; the current local changes need a fresh CI run.
- The design/accessibility gate was also run against the public marketing page and the signed-out workspace screen. After addressing text contrast, keyboard focus, small touch targets, and tablet navigation, the public page gate remains `OPEN` with 99 findings in its final bounded round. Its remaining issues include section-height/spacing consistency, split-grid alignment, and several heuristic warnings around the intentionally illustrative customer UI; this is a known design review item, not a release-readiness pass. The generated gate report is local-only and excluded from Git.
- No public deployment, real production bucket/credentials, production-customer-shaped data migration or live cutover/rollback, legal review, independent penetration test, customer, or revenue evidence is present. The CI S3 endpoint is an emulator, so deployment-provider IAM, SSE, lifecycle, and real-provider recovery still need verification.

## 3. Build sequence and acceptance gates

### Phase 0 — Source and security baseline (P0; in progress)

**Implemented in this workspace:** first-party inline scripts and event handlers are externalized; Nginx `script-src` disallows `unsafe-inline`; backend responses add security headers; dynamic API-rendered content has source regression checks; JWT base64url decoding rejects non-canonical aliases; contributor, billing, and owner-only permissions have API checks; expired auth state is pruned; `pip-audit` and a high-severity Bandit gate were added to CI. The 16 Nov 2026 local run passes 77 backend tests (8 PostgreSQL/admin-database cases skipped because no disposable test URLs are configured) and four JavaScript syntax checks. Responsive browser checks cover 320–1440 CSS pixels and an isolated customer flow covers evidence upload/download. The prior CI baseline passes all 48 tests against PostgreSQL 16 and exercises the Compose customer route through Nginx. Current uncommitted migrations require a fresh CI run.

**Still to build/configure:** preserve CI evidence; finish the dependency/asset/ownership inventory and source assignments; move deployment secrets to an operator-controlled secret store. Keep the backend port private.

**Accept when:** backend tests pass; browser registration and every workspace workflow pass under the stricter CSP; security headers are asserted in tests; no inline event handler or executable inline block remains on served pages; no `.env`, SQLite customer database, or QA data is in version control.

### Phase 1 — Production data and identity (P0)

Deliver this in three separately testable slices so a failed identity rollout cannot corrupt data migrations:

#### Phase 1A — PostgreSQL and tenant isolation

**Implemented in this workspace, pending acceptance:** psycopg pooled PostgreSQL adapter; checksummed versioned schema migrations; a read-only SQLite source copier with row-count and SHA-256 verification; transaction-local `set_config` tenant scope; `ENABLE` + `FORCE ROW LEVEL SECURITY` on tenant-owned tables; runtime checks that reject a superuser, `BYPASSRLS`, table owner, or membership in the narrow authentication helper role; tenant-scoped auth sessions and one-use tokens.

**CI gates now passed using synthetic test data:** migration to a disposable native PostgreSQL database, discard-and-recopy while verifying the SQLite source hash is unchanged, migration into the Compose database, API login/report/audit checks, tenant isolation after migration and API restart, one-shot backup upload/digest verification, clean restore, all-12-table comparisons, post-restore API reads, and continuous sidecar health plus a newly verified archive.

**Still required for Phase 1A production acceptance:** rehearse against an approved production-shaped data copy and document the real pre-cutover rollback procedure; configure the real S3-compatible bucket, workload identity, server-side encryption and lifecycle policy; record RPO/RTO; and repeat encrypted off-host recovery against the selected provider. The product database is not serving a live deployment.

**Accept when:** production-shaped data migrates with matching row counts and integrity checks; migration and rollback have been rehearsed from a clean snapshot; pooled connections cannot retain a prior tenant context; cross-tenant reads/writes fail at both API and database layers; restore passes into a clean environment.

#### Phase 1B — MFA and secure sessions

**Build:** add optional authenticator-app TOTP and WebAuthn/passkeys; one-use recovery codes; MFA enrollment/removal and recovery policy; step-up authentication for sensitive actions; login throttling and abuse monitoring. Browser `HttpOnly` cookies and CSRF defenses are implemented and need deployment-level acceptance.

**Accept when:** cookie flags and rotation are asserted; CSRF, replay, recovery-code reuse, MFA bypass, lost-device recovery, and session revocation cases are tested; high-risk owner actions require fresh authentication; unauthenticated and cross-tenant requests remain denied.

#### Phase 1C — Enterprise SSO and organization access

**Build:** organization membership, invitations, and explicit RBAC; OIDC SSO for Google Workspace and Microsoft Entra ID first, with SAML 2.0 for enterprise IdPs; verified-domain ownership and per-organization IdP configuration; just-in-time provisioning and deprovisioning; SCIM only after the OIDC/SAML membership model is stable; audited owner/admin changes.

**Accept when:** issuer, audience, signature, nonce/state, redirect URI, domain-to-tenant binding, disabled-user, IdP outage, and provisioning/deprovisioning cases are tested; users cannot self-assign roles or join an organization by email-domain guess; organization membership and permission changes are auditable.

#### Phase 1D — Production operations and review

**Build:** TLS/WAF, monitoring, incident response, encrypted off-host backups, retention controls, and an independent security review.

**Accept when:** production startup fails closed on insecure configuration; restore, alerting, and incident exercises pass; the reviewer has no unresolved critical/high findings or the owner has documented and accepted each remaining risk.

**Accept when:** parallel isolation tests pass at API and database layers; wrong-tenant reads/writes are denied; expired/revoked sessions fail; CSRF and rate-limit tests pass; migration preserves record counts and hashes; restore works into a clean environment; production startup fails closed on insecure configuration.

### Phase 2 — AI inventory and lifecycle

**Implemented as an MVP slice:** workspace AI-system records include provider/model version, owner, department, purpose, data sources/sensitivity, deployment context, human-oversight notes, lifecycle state, last assessment/review date, and authenticated update validation. Lifecycle changes create an audit event with previous and new state. The initial role policy now makes contributors inventory/evidence writers without assessment issuance, restricts billing to Owner/Admin, and keeps auditors read-only. API tests cover those denials and cross-tenant update denial.

**Still to build:** invitations and membership administration, role assignment/deactivation, MFA and recovery, compliance-officer sign-off, owner reassignment with role checks, vendor inventory, policy references, structured system documentation, approvals for sensitive changes, and a queryable change-history view. The current owner is the user who created the record; human review dates are intentionally not editable through the inventory endpoint.

**Accept when:** every field is tenant-scoped, role-checked, validated, audited, exportable, deletable, and covered by API/UI tests. Existing system records migrate without silently losing fields.

### Phase 3 — Explainable risk management

**Implemented as an MVP slice:** the configured questionnaire records its answer snapshot, assessment schema version, deterministic rule-engine version, source-catalog version/revision, triggered source flags, control findings with the reported answer, suggested action, and a pending-human-review state. Tenant-scoped assessment detail/list routes and report provenance are covered by persistence and isolation tests.

**Still to build:** richer affected-person and harm inputs, independent scoring calibration, mitigation tasks, reviewer assignment, risk acceptance/rejection, recorded decision reasons and next-review dates, version comparison/history UI, and separate approvals for high-impact decisions.

**Accept when:** each score has a reproducible explanation and engine version; human overrides require identity, reason, and audit event; no band is presented as a legal determination.

### Phase 4 — Regulatory intelligence

**Implemented as an MVP slice:** an authenticated EU AI Act timeline snapshot records catalog ID/version, source revision, official URLs, provisions, publication/effective dates, scope notes, last-verified date, and the explicit `NOT_REVIEWED_BY_COUNSEL` state. The screen sorts milestones by effective date. Assessment and printable report records carry the exact catalog/rule versions used.

**Still to build:** a complete source-reviewed provision-level requirement set, jurisdiction and actor applicability logic, coverage and exceptions, change detection, reviewed rule update proposals, and distinct requirement sets for ISO/IEC 42001, NIST AI RMF, and GDPR. The current snapshot is planning context only; no automated legal applicability determination is made.

**Accept when:** each requirement is traceable to an authoritative source and exact edition; framework assessments are not copied from a single questionnaire; updates are diffable, testable, rollbackable, and reviewed by a qualified subject-matter owner. The rule set remains explicitly partial until counsel validates its coverage.

### Phase 5 — Evidence and approval

**Implemented in Sprint 1 (manual-evidence slice):** a versioned framework catalog records the EU AI Act edition and official EUR-Lex source; concise prompts cover Articles 9–15 for systems screened high-risk and Article 50 for limited-risk systems. A product-defined baseline applies to every system. ISO/IEC 42001 is registered as a reference but has no copied clause text because licensed content is not loaded. The Workspace shows missing/in-review prompts and an evidence-coverage percentage derived from linked artifacts; it is not a compliance score. PDF, PNG, JPEG, UTF-8 TXT, and JSON uploads are limited to 512 KiB, checked against file signatures, SHA-256 hashed, linked to the current system/control scope, and audited on upload/download. SQLite development files use a private local directory; production uploads fail closed without a configured S3-compatible bucket and ClamAV host. PostgreSQL tenant RLS covers evidence artifacts, control status, and evidence links. SQLite-to-PostgreSQL migration now checks those tables and moves local evidence to the configured destination store when needed.

**Still to build:** artifact version history, reviewer approvals and immutable sign-off, expiry/retention controls, rejected/quarantined file workflows, export bundles containing file bytes, and external-provider malware-scanner/S3 acceptance. Local development uploads are marked `NOT_SCANNED_DEVELOPMENT`; do not use them for customer documents.

**Accept when:** unauthorized cross-tenant downloads are denied at API and database layers; native PostgreSQL, real S3 permissions/encryption, and ClamAV clean/blocked/unavailable cases pass; oversized and mismatched-signature files are rejected; evidence versions, deletion, retention, and backups have a tested runbook. Do not accept executable or active-content formats by default.

### Phase 6 — Tasks and workflows

**Build:** create tasks from findings, assignee and due dates, priority, comments, evidence links, status transitions, reminders, and approvals with separation of duties.

**Accept when:** every transition is authorized and audited; tenant and project boundaries hold; notifications are idempotent and can be disabled; overdue and assigned views match stored data.

### Phase 7 — Security testing and monitoring

**Build:** bounded, opt-in tests for privacy, prompt-injection robustness, bias/performance evidence supplied by the customer, and human-oversight checks; store test scope, inputs/outputs policy, model/version, limits, findings, and reviewer. Add consent-based monitoring with explicit scope, configurable alerts, and a clear disconnect path.

**Accept when:** the module never describes a finite test as proof of safety; test reproducibility and data minimization are checked; rate/cost bounds and cancellation work; results link to exact model and test version.

### Phase 8 — Integrations and assistant

**Build:** individually permissioned connectors for OpenAI, Azure AI, AWS Bedrock, Google Vertex AI, document sources, and selected ticketing/chat/Git systems; scoped OAuth/API credentials in secrets storage; event replay and disconnect controls. Add a retrieval assistant only over approved customer evidence and versioned regulatory sources, with citations, source edition, abstention, and human review.

**Accept when:** least-privilege and revocation tests pass; no cross-tenant retrieval is possible; citations resolve to the text shown; unsupported answers abstain; vendor outages, rate limits, and deletion are tested. No connector is advertised before a real sandbox integration test.

### Phase 9 — Commercial release and transfer

**Build:** production subscription usage metering, invoices/receipts, cancellation and upgrade/downgrade behavior, tax and billing terms; accessible enterprise dashboard; operator/support/legal pages; CI/CD, observability, alerting, support playbook, and backup SLO. Recruit three distinct pilot organizations and onboard them through the complete system-to-evidence-to-task-to-report journey.

**Accept when:** Stripe test and live checks are performed by the legal operator; HTTPS and email are verified on the actual domain; independent security and legal reviews are recorded; restore, accessibility, browser, load, and incident exercises pass; source ownership and third-party licenses are documented; each of the three pilots completes the core workflow and provides documented feedback with consent; any sale price is supported by attributable evidence.

## 4. Test gates for every change

1. Backend unit and API tests, including invalid input, authorization, tenant boundary, and data deletion.
2. Browser flow tests for the customer path affected by the change at narrow mobile, tablet, and desktop sizes; keyboard and reduced-motion checks for UI changes.
3. Database migration/rollback and backup/restore checks for schema or persistence changes.
4. Security checks for CSP, HTML escaping, sessions, rate limiting, file handling, secrets, and dependency changes as relevant.
5. Docker build, Compose configuration, Nginx syntax, health checks, public/API routing, and a non-production smoke run before a release candidate.

Passing local tests does not replace an external penetration test, legal review, provider onboarding, production operations, or real customer evidence.

## 5. v2.0 Enterprise Edition release gate

The current repository is an MVP prototype and does not pass this gate. Do not label the product “Enterprise Ready” or imply that all listed capabilities are implemented until evidence for every gate is attached to the release record.

- **Production foundation:** PostgreSQL is serving the deployed product; the SQLite migration and rollback are rehearsed; RLS and tenant-isolation tests pass; encrypted off-host backups restore successfully.
- **Identity:** secure cookie sessions and CSRF controls replace browser `localStorage` tokens; MFA recovery paths pass; Google Workspace and Microsoft Entra OIDC, SAML, and RBAC have tested onboarding and offboarding paths.
- **Continuous governance:** the full inventory → risk review → versioned requirements → evidence → tasks/approvals → audit history → refreshed report flow works end to end.
- **Regulatory quality:** each framework has its own versioned requirement set with authoritative references, effective dates, review ownership, change history, and documented scope limits.
- **Evidence and AI assistance:** access-controlled evidence lifecycle works; the RAG assistant cites approved, versioned sources and abstains when support is missing.
- **Operations and integrations:** security checks, monitoring, incident response, provider/document integrations, and billing have successful sandbox and failure-path evidence.
- **Independent and customer validation:** legal and independent security reviews are recorded; three real pilot organizations complete the workflow; product ownership, dependencies, and third-party rights are documented.

Until then, describe the product by its verified MVP scope and call the rest a roadmap. The $30,000+ sale target remains unvalidated without attributable demand, customer, or revenue evidence.
