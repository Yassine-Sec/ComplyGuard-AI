# Software and asset inventory

**Snapshot date:** 18 Nov 2026
**Scope:** Source and configured runtime inventory for pre-sale diligence. This is not a signed legal opinion, a complete CycloneDX/SPDX SBOM, or proof of ownership. Production Docker and CI now install the committed Python 3.12 `backend/requirements.lock` with package hashes; local development may still install from the version-ranged source file.

## Python runtime dependencies

Declared directly in `backend/requirements.txt`:

| Distribution | Declared range | Locked version | Purpose | License status |
|---|---|---:|---|---|
| `psycopg` + `psycopg-binary` + `psycopg-pool` | `psycopg[binary,pool]>=3.2,<4` | `3.3.9` / `3.3.9` / `3.3.3` | PostgreSQL driver, binary distribution, and connection pool | Verify the exact selected distributions' bundled license notices before transfer. The metadata-only inventory returned `UNKNOWN`. |
| `boto3` | `>=1.34,<2` | `1.44.5` | S3-compatible backup/evidence clients | PyPI metadata reports Apache-2.0; retain upstream notices for the resolved dependency tree. |
| `PyJWT[crypto]` | `>=2.10,<3` | `2.15.1` | Signed session tokens and cryptographic support | Verify and record SPDX identifiers for the selected release and crypto extra; current metadata-only report returned `UNKNOWN`. |
| `reportlab` | `>=4.3,<5` | `4.5.1` | PDF report and audit-package generation | PyPI metadata reports BSD; verify the included notice for the exact release. |

`backend/requirements.txt` remains the human-maintained constraint input. `backend/requirements.lock` pins the Python 3.12 dependency resolution and package hashes; CI and the backend Docker image install from that lock. The CI audit checks this resolved set for known advisories, but does not replace license-text collection or review of transitive dependencies. Generate a machine-readable SBOM from the exact release image before transfer.

## Container and CI components

| Component | Declared source | Pinning status |
|---|---|---|
| Backend image | `python:3.12-slim` (`docker/Dockerfile.backend`) | Floating tag; pin by digest for a reproducible release. |
| Database and backup image | `postgres:16-alpine` (`docker/Dockerfile.backup`, CI PostgreSQL service) | Major/minor tag, not pinned by digest. |
| Nginx frontend | `nginx:alpine` (`docker/Dockerfile.frontend`) | Floating tag; pin by digest for a reproducible release. |
| GitHub Actions | `actions/checkout@v7`, `actions/setup-python@v7`, `actions/setup-node@v7` | Major-version refs; record resolved action commits in the release build attestation. |

## Browser-delivered assets

- `website/` and `frontend/` have no committed npm package manifest or JavaScript dependency lockfile; application behavior is plain HTML, CSS, and JavaScript.
- The production-facing pages request Instrument Serif, Manrope, and IBM Plex Mono from Google Fonts at runtime. Font files are not stored in the repository. Record the exact font source/release and preserve the upstream license notices before transfer.
- `frontend/index.html` loads Tailwind CSS from `cdn.tailwindcss.com`; it is an external, unpinned runtime dependency and should be replaced with a pinned/self-hosted production build before a strict supply-chain handoff.
- Most product icons are inline SVG markup. No icon package or remote image library is declared in the current frontend.
- `acquisition/legacy-mocks/` is archived, disconnected mockup material and is not copied into the Docker frontend image. It contains additional older CDN and font references; review separately if transferring or reusing those files.

## External services (not bundled libraries)

The application can call GitHub, Stripe, SMTP, and S3-compatible APIs when configured. CI uses PostgreSQL and a temporary Moto S3 emulator. No customer-selected cloud bucket, live payment account, production SMTP account, or GitHub App credentials are part of this repository.

## Handoff actions

1. Produce a machine-readable SBOM from the exact release container, including transitive Python and OS packages and image digests.
2. Pin container base images by digest, run vulnerability and license policy checks, and retain the lockfile and SBOM alongside the release tag.
3. Verify license texts/notices for each distribution and font, resolve metadata entries marked `UNKNOWN`, and document attribution obligations.
4. Review source, fonts, logos, archived mockups, domain, trademarks, and all contributor/contractor assignments for chain of title.

Creating this inventory does not prove legal ownership of project content or transfer rights.
