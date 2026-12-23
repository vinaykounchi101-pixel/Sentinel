# Sentinel — Standard Project Folder Structure

**Version:** 0.3.1-proposal  
**Status:** Proposed repository blueprint for project-owner review — **DO NOT create application directories yet**  
**Related:** `SENTINEL_ARCHITECTURE.md`, `SENTINEL_PRD.md` §7.1, `SENTINEL_ARCHITECTURE_DECISION_RECORDS.md`

---

## 1. Purpose & Design Rules

Defines the complete future monorepo layout and the minimal subset for **Sentinel `0.1.0`** (explicitly distinguishing Stage 2 vertical slice from Increment A Web/API and Increment B Code/Dependency).

Rules: (1) Single source of truth in `backend/src/sentinel/`; (2) Strict dependency direction (`apps/` → `api/` → `application/` → `domain/` + `ports/`; `infrastructure/` implements `ports/`); (3) Scanners execute inside `workers/scanner_worker/`, never inside `api/`; (4) No secrets/runtime files in Git; (5) No premature empty scaffolding; (6) Core boots with zero external scanner binaries installed.

## 2. Complete Future Repository Tree (Target Logical Layout)

```text
sentinel/
├── README.md, LICENSE, NOTICE, CONTRIBUTING.md, SECURITY.md, CHANGELOG.md, VERSION
├── .gitignore, .gitattributes, .editorconfig, .env.example
├── pyproject.toml / package.json / pnpm-workspace.yaml   # Per ADR-0002
├── apps/
│   ├── web/                        # Web UI (calls /api/v1 only)
│   ├── cli/                        # CLI (calls /api/v1 or IPC per ADR-0003)
│   └── desktop/                    # Later (Stage 5, ADR-0009)
├── backend/
│   ├── src/sentinel/
│   │   ├── api/                    # REST (/api/v1), middleware, CSRF/Origin/Host, OpenAPI
│   │   ├── application/            # Use cases (projects, scope, assets, scans, findings, evidence, reports, integrations)
│   │   ├── domain/                 # Pure domain entities/policies (zero framework imports)
│   │   ├── ports/                  # Interfaces (persistence, scanner, queue, secrets, ai, notifications)
│   │   ├── infrastructure/         # Concrete DB, artifact_store, queue, process, secrets, logging, filesystem
│   │   ├── security/               # local_api, authn, authz, scope_validation, ssrf, redaction, audit, rate_limits
│   │   ├── workers/                # CONTROL-PLANE Worker Supervisor, Job Object containment & OS restriction client
│   │   ├── ai/                     # Optional/Later: AI Gateway
│   │   ├── reporting/              # JSON/HTML/SARIF/XML exporters (provenance + isolation disclosure)
│   │   ├── configuration/          # Typed settings, safe defaults, cache/data paths off C:
│   │   ├── observability/          # Secret-free structured logging, health/readiness
│   │   └── main.py
│   └── tests/                      # unit/, integration/, api/, security/, contract/
├── workers/
│   └── scanner_worker/             # ISOLATED RUNTIME subprocess entrypoint hosting one adapter
├── integrations/                   # First-party adapters (versioned contracts)
│   ├── _template/
│   ├── nuclei/                     # 0.1.0 Increment A (Stage 3)
│   ├── zap/                        # 0.1.0 Increment A (Stage 3)
│   ├── semgrep/                    # 0.1.0 Increment B (Stage 4) — owned/permissive rules only
│   ├── trivy/                      # 0.1.0 Increment B (Stage 4) — optional/on-demand
│   └── nmap/                       # Later (Stage 6) — BYO external adapter pending legal review
├── plugins/                        # Later (Stage 6+) — out-of-process plugin specs
├── packages/
│   ├── contracts/                  # Shared versioned API, job, finding & adapter contracts
│   ├── schemas/                    # JSON Schema / interchange schemas
│   ├── sdk-python/                 # Later
│   └── sdk-typescript/             # Later
├── database/ (migrations/, seeds/, schemas/)
├── config/ (defaults/, policies/, scan_profiles/, logging/)
├── tests/ (end_to_end/, regression/, performance/, security/, fixtures/)
├── docs/                           # Foundational specs, ADRs (docs/decisions/), guides
├── deployment/ (local/, self-hosted/, cloud/ [later], containers/ [optional], scripts/)
├── scripts/, tools/, .github/
├── artifacts/                      # Runtime only (Git-ignored): redacted_original/, reports/, exports/
└── data/                           # Runtime only (Git-ignored): database/, cache/, logs/, temporary/
```

## 3. Clarification: `backend/src/sentinel/workers/` vs. `workers/scanner_worker/`

- **`backend/src/sentinel/workers/`** = **control-plane supervisor** (Job Object containment, Stage 1 Restricted Token/AppContainer wrapper if validated, timeouts, cancel, IPC client).
- **`workers/scanner_worker/`** = **isolated subprocess runtime entrypoint** running one adapter.

## 4. Minimal Sentinel `0.1.0` Subset (Vertical Slice → Inc. A → Inc. B)

```text
sentinel/
├── apps/web/ & apps/cli/
├── backend/src/sentinel/
│   ├── api/, application/, domain/, ports/, infrastructure/
│   ├── security/, workers/, reporting/, configuration/, observability/
├── workers/scanner_worker/
├── integrations/
│   ├── nuclei/          # Add in Stage 3 (0.1.0 Increment A)
│   ├── zap/             # Add in Stage 3 (0.1.0 Increment A)
│   ├── semgrep/         # Add in Stage 4 (0.1.0 Increment B)
│   └── trivy/           # Add in Stage 4 (0.1.0 Increment B, optional)
├── packages/contracts/
├── database/migrations/
├── config/defaults/
├── tests/, docs/, scripts/, .github/workflows/
```

*Stage 2 (first working vertical slice) uses a controlled mock adapter before adding `nuclei/` and `zap/`. Keep `ai/`, `nmap/`, `plugins/`, `apps/desktop/`, `deployment/cloud/`, and SDKs out of `0.1.0` until explicitly approved.*

## 5. Approval Boundary

Proposed blueprint only. Do **not** initialize a repo or create any application directories until approved by the project owner.
