# Source, dependency, and asset provenance register

**Review date:** 2026-11-14
**Purpose:** due-diligence inventory only. This register is not a legal opinion or proof of ownership.

## Project source and chain of title

- The workspace had no `.git` directory or remote when this review began. It now has a private remote at [Yassine-Sec/ComplyGuard-AI](https://github.com/Yassine-Sec/ComplyGuard-AI) with baseline commit `ef665d3` and subsequent engineering commits. This history records the configured Git identity and the tree from the first commit forward; it cannot prove who originally authored earlier files or establish chain of title.
- No contributor assignment, employment IP clause, contractor transfer, trademark clearance, or third-party asset permission record was found in the repository. The project operator must retain those documents outside this codebase.
- The prior build floorplan references the Emil Kowalski design engineering skill and taste-skill repository as development aids. They are not installed runtime dependencies and their source is not bundled with the product. Verify exact upstream licensing and preserve notices before copying any skill source or assets into the repository.

## Runtime and external dependencies

| Component | Current use | License / provenance status | Action |
|---|---|---|---|
| Python standard library | API, SQLite store, tests | Python Software Foundation license | No extra runtime dependency on SQLite deployments |
| `psycopg[binary,pool]` | New optional PostgreSQL adapter | Declared in `backend/requirements.txt`; verify bundled wheel and transitive licenses from lock/SBOM before release | Generate and retain a dependency lock and SBOM; review binary distribution terms |
| Moto `server` extra | CI-only S3 API test endpoint, pinned in `.github/workflows/ci.yml`; not used by customer deployments | Test-only dependency, not bundled in runtime images. Verify upstream license and dependency metadata before reuse or redistribution; see [Moto server mode](https://docs.getmoto.org/en/stable/docs/server_mode.html) | Keep isolated to CI and record its exact version in release evidence |
| AWS CLI (Alpine package) | S3-compatible encrypted backup upload and remote verification | Packaged by Alpine Linux; Apache-2.0 package metadata. Confirm the exact image repository/package at release and include it in the image SBOM | Capture the image digest and package version; review the S3 identity and IAM policy |
| Nginx Alpine | Frontend container and reverse proxy | Upstream Nginx and Alpine package licenses | Capture exact image digest and SBOM for each release |
| PostgreSQL 16 Alpine | New Compose database service | PostgreSQL License and Alpine package licenses | Capture image digest and SBOM; keep a supported PostgreSQL major |
| Tailwind CDN | Workspace CSS utility runtime | Remote, unpinned CDN script; exact delivered version is not fixed in source | Pin/self-host and review license before a commercial release |
| Google Fonts | Instrument Serif, Manrope, IBM Plex Mono, Inter and JetBrains Mono CSS/fonts | Google Fonts catalog fonts are generally OFL; confirm each used family and preserve notices | Prefer self-hosted font files with exact OFL notices and reviewed privacy impact |
| Inline SVG/CSS graphics | Workspace and marketing visual treatment | Stored as project code; no separate asset files found in the current `frontend/` and `website/` trees | Record original author/source for any externally copied graphic |

## Media and customer assets

The current `frontend/` and `website/` trees contain HTML, CSS, JavaScript, and inline SVG treatment; no raster photos, stock images, video, or customer-provided media files were found in those directories. This is a directory-level inventory, not a complete scan of every acquisition attachment or generated artifact.

## Release evidence still required

1. Preserve the private GitHub remote and release tags/signatures; confirm whether the buyer receives the repository and access transfer or a reviewed export.
2. Identify every contributor and obtain written assignment/license evidence for code, logos, copy, fonts, and embedded SVG.
3. Add exact dependency versions, checksums, container digests, and a machine-generated SBOM to each release.
4. Self-host or pin CDN dependencies and retain upstream license notices.
5. Document trademark and domain ownership separately from source ownership.
