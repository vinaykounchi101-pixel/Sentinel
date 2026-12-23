# Sentinel — Standard Project Folder Structure

**Version:** 0.2-proposal  
**Status:** Proposed repository blueprint for project-owner review — **DO NOT create application directories yet**  
**Related:** `SENTINEL_ARCHITECTURE.md`, `SENTINEL_SRS.md`, `SENTINEL_ARCHITECTURE_DECISION_RECORDS.md`

---

## 1. Purpose

Defines the target monorepo layout for Sentinel and distinguishes it from the minimal folder subset needed for Sentinel `0.1.0`. Every major directory aligns directly with `SENTINEL_ARCHITECTURE.md` (including explicit `ai/` gateway module and clarified `workers/` ownership).

## 2. Design Rules

1. **One source of truth:** domain rules, authz, scope validation, orchestration, findings, and evidence live in `backend/src/sentinel/`, never duplicated in `apps/`.
2. **Strict dependency direction:** `apps/` → `api/` → `application/` → `domain/` + `ports/`; `infrastructure/` implements `ports/`; `integrations/` implement adapter contracts.
3. **Isolation:** scanners and future plugins execute in `workers/scanner_worker/`, never inside `api/`.
4. **No secrets/runtime files in Git:** databases, caches, logs, raw outputs, and evidence stay excluded.
5. **No empty premature scaffolding:** desktop, cloud, AI, SDK, and future adapters are created only when approved.
6. **Optional tools remain optional:** core boots cleanly with zero external scanner binaries installed.

## 3. Complete Future Repository Tree (Target Logical Layout)

```text
sentinel/
├── README.md
├── LICENSE                         # Added after ADR-0010 core license decision
├── NOTICE                          # Third-party notices (Apache 2.0, etc.)
├── CONTRIBUTING.md
├── SECURITY.md                     # Vulnerability disclosure policy
├── CHANGELOG.md
├── VERSION
├── .gitignore
├── .gitattributes
├── .editorconfig
├── .env.example                    # Placeholders only; never real secrets
├── pyproject.toml                  # Python workspace config (if selected, ADR-0002)
├── package.json                    # Frontend workspace config (if selected, ADR-0002)
├── pnpm-workspace.yaml             # If pnpm is selected
│
├── apps/
│   ├── web/                        # Web UI (routes, components, features, API client)
│   ├── cli/                        # CLI (commands, output formatters; calls API only)
│   └── desktop/                    # Later (Stage 5): desktop shell (e.g. Tauri, ADR-0009)
│
├── backend/
│   ├── src/
│   │   └── sentinel/
│   │       ├── api/                # REST routes (/api/v1), middleware, OpenAPI schemas
│   │       ├── application/        # Use cases (projects, scope, assets, scans, findings, evidence, reports, integrations)
│   │       ├── domain/             # Pure domain entities, value objects, policies (no framework imports)
│   │       ├── ports/              # Abstract interfaces (persistence, scanner, queue, secrets, ai, notifications)
│   │       ├── infrastructure/     # Concrete implementations (database, artifact_store, queue, process, secrets, logging, filesystem)
│   │       ├── security/           # Mandatory shared enforcement (local_api, authn, authz, scope_validation, ssrf, redaction, audit, rate_limits)
│   │       ├── workers/            # CONTROL-PLANE Worker Supervisor, resource-limit policy & IPC protocol client
│   │       ├── ai/                 # Optional/Later: AI Gateway (provider abstraction, context minimizer, prompt-injection framing)
│   │       ├── reporting/          # JSON/HTML/SARIF/XML report generators (provenance header enforced)
│   │       ├── configuration/      # Typed settings, safe defaults, cache/data path resolver
│   │       ├── observability/      # Structured secret-free logging, health/readiness
│   │       └── main.py             # Application entrypoint
│   └── tests/                      # unit/, integration/, api/, security/, contract/
│
├── workers/
│   └── scanner_worker/             # ISOLATED RUNTIME subprocess entrypoint hosting a single adapter execution
│       ├── src/
│       └── tests/
│
├── integrations/                   # First-party scanner adapters (versioned contracts)
│   ├── _template/                  # Starter adapter template
│   ├── nuclei/                     # adapter/, schemas/, profiles/, tests/
│   ├── zap/                        # adapter/, schemas/, profiles/, tests/
│   ├── semgrep/                    # adapter/, rules/ (owned/permissive only!), schemas/, tests/
│   ├── trivy/                      # adapter/, schemas/, profiles/, tests/
│   └── nmap/                       # Later (Stage 6): BYO external adapter pending NPSL review
│
├── plugins/                        # Later (Stage 6+): Future out-of-process plugin SDK/manifest specs (no in-process exec)
│
├── packages/
│   ├── contracts/                  # Shared versioned API, job, finding & adapter contracts
│   ├── schemas/                    # JSON Schema / interchange schemas
│   ├── sdk-python/                 # Later: Python SDK
│   └── sdk-typescript/             # Later: TypeScript SDK
│
├── database/
│   ├── migrations/                 # Versioned SQLite/PostgreSQL migrations
│   ├── seeds/                      # Synthetic dev fixtures only
│   └── schemas/
│
├── config/
│   ├── defaults/                   # Safe non-secret defaults
│   ├── policies/                   # Scope/SSRF/redaction policy presets
│   ├── scan_profiles/              # Passive-first scanner presets
│   └── logging/
│
├── tests/                          # Cross-module: end_to_end/, regression/, performance/, security/, fixtures/
├── docs/                           # Foundational specs, ADRs (docs/decisions/), user/ops guides
├── deployment/                     # local/, self-hosted/, cloud/ (later), containers/ (optional), scripts/
├── scripts/                        # development/, build/, test/, release/, maintenance/
├── tools/                          # Repo quality/security tooling only (never scanner binaries)
├── artifacts/                      # Runtime only (Git-ignored): reports/, evidence/, scan_output/, exports/
├── data/                           # Runtime only (Git-ignored): database/, cache/, logs/, temporary/
└── .github/                        # workflows/, ISSUE_TEMPLATE/, PULL_REQUEST_TEMPLATE.md
```

## 4. Clarification: `backend/src/sentinel/workers/` vs. `workers/scanner_worker/`

- **`backend/src/sentinel/workers/`** belongs to the **trusted control plane** (starts, monitors, resource-limits via Windows Job Objects, sends jobs to, and terminates child processes).
- **`workers/scanner_worker/`** is the **isolated subprocess runtime entrypoint** spawned by the supervisor with stripped env vars, restricted working dir, and `shell=False` to run a single adapter.

This cleanly resolves the v0.1-draft ambiguity flagged in `SENTINEL_DOCUMENTATION_REVIEW.md` (`F-005`).

## 5. Minimal Sentinel `0.1.0` Implementation Subset

When implementation is eventually approved (Stages 1–3), create **only** the directories required for the approved MVP:

```text
sentinel/
├── apps/web/
├── apps/cli/
├── backend/src/sentinel/
│   ├── api/
│   ├── application/
│   ├── domain/
│   ├── ports/
│   ├── infrastructure/
│   ├── security/
│   ├── workers/
│   ├── reporting/
│   ├── configuration/
│   └── observability/
├── workers/scanner_worker/
├── integrations/
│   ├── nuclei/
│   └── zap/
├── packages/contracts/
├── database/migrations/
├── config/defaults/
├── tests/
├── docs/
├── scripts/
└── .github/workflows/
```

Add `integrations/semgrep/` and `integrations/trivy/` only when code/dependency scope is approved; add `backend/src/sentinel/ai/` only when optional AI work begins; add `integrations/nmap/`, `plugins/`, `apps/desktop/`, `deployment/cloud/`, and SDKs only when their respective stages are authorized.

## 6. Naming Conventions

- Python modules/packages: `snake_case`; classes: `PascalCase`; constants: `UPPER_SNAKE_CASE`.
- TypeScript/React components: `PascalCase`; functions/vars: `camelCase`.
- API routes: `/api/v1/...` lowercase resource names.
- DB tables/columns: `snake_case` (finalized in `ADR-0005`).
- Adapter IDs: lowercase (`nuclei`, `zap`, `semgrep`, `trivy`, `nmap`).
- Tests: `test_<behavior>.py`; Requirement IDs follow `SENTINEL_SRS.md`; ADRs numbered `0001-<slug>.md`.

## 7. Approval Boundary

This document is a **proposed blueprint only**. Do not initialize a Git repository or create any application directories above until explicitly authorized by the project owner.
