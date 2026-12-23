# Sentinel — Standard Project Folder Structure

**Document:** `SENTINEL_PROJECT_STRUCTURE.md`  
**Version:** 0.1-draft  
**Status:** Proposed structure for project-owner review  
**Applies to:** Sentinel monorepo  
**Related documents:** PRD, SRS, Architecture, Security Specification, Data Architecture, Integration Specification, Deployment Architecture, Licensing Strategy and Development Roadmap.

---

## 1. Purpose

This document defines a proposed, maintainable monorepo layout for Sentinel. It identifies where application code, interfaces, scanner adapters, shared contracts, tests, configuration, documentation and deployment assets belong.

The structure is designed around the agreed product direction:

- One shared Sentinel Core used by the web application, CLI, desktop application, API and background workers.
- A modular-monolith control plane initially, with isolated worker processes for scanner execution.
- Local-first Windows development, with a future path to self-hosted and cloud deployments.
- External scanners treated as replaceable integrations rather than the Sentinel core.
- Security, testing, licensing and documentation treated as first-class parts of the repository.

This is a **proposed blueprint**, not a claim that these directories already exist. The exact technology stack and some future components remain subject to architecture decisions.

## 2. Design rules

1. **One source of truth:** domain rules, authorization, scope validation, scan orchestration, findings and evidence logic live in shared backend modules—not duplicated in the UI or CLI.
2. **Clear dependency direction:** interfaces call application services; application services depend on domain contracts; adapters implement integration ports. Domain logic must not depend on a specific scanner or UI framework.
3. **Isolation:** scanners and future third-party plugins execute outside the trusted core process.
4. **Contracts before coupling:** modules communicate through typed interfaces and versioned schemas.
5. **Tests live with clear ownership:** unit tests may sit beside modules or in a central test tree; cross-module and end-to-end tests belong in the central test tree.
6. **No secrets in Git:** credentials, tokens, private keys, local databases, raw scan output and sensitive evidence are excluded from version control.
7. **No premature microservices:** the initial repository is a modular monolith plus isolated worker processes. Separate deployable services are introduced only when justified.
8. **Future interfaces do not justify empty scaffolding:** desktop, cloud and advanced plugin directories can be introduced when their work is approved.
9. **External tools are optional:** the application must start and operate its core workflows even if optional scanner binaries are absent.
10. **Security controls are shared:** all entry points use the same policy, authorization and audit services.

## 3. Proposed repository tree

The following is the target logical layout. Directories marked **later** need not be created in the first implementation increment.

```text
sentinel/
├── README.md
├── LICENSE                         # Added after core license decision
├── NOTICE                          # Third-party notices, where applicable
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md              # If the project adopts one
├── SECURITY.md                     # Vulnerability reporting policy
├── CHANGELOG.md
├── VERSION                         # Or another single version source
├── .gitignore
├── .gitattributes
├── .editorconfig
├── .env.example                    # Names/placeholders only; never real secrets
├── pyproject.toml                  # Python workspace/tool configuration, if selected
├── package.json                    # Frontend workspace configuration, if selected
├── pnpm-workspace.yaml             # If pnpm is selected
├── Makefile                        # Optional cross-platform task shortcuts
│
├── apps/
│   ├── web/                        # Web user interface
│   │   ├── src/
│   │   │   ├── app/                # Routes/pages and layouts
│   │   │   ├── components/         # Reusable presentation components
│   │   │   ├── features/           # Project, assets, scans, findings, reports
│   │   │   ├── hooks/
│   │   │   ├── lib/                # API client and UI utilities
│   │   │   ├── styles/
│   │   │   └── types/              # UI-only types; shared contracts imported
│   │   ├── public/
│   │   ├── tests/
│   │   └── README.md
│   │
│   ├── cli/                        # Command-line interface
│   │   ├── src/
│   │   │   └── sentinel_cli/
│   │   │       ├── commands/
│   │   │       ├── output/
│   │   │       └── config/
│   │   ├── tests/
│   │   └── README.md
│   │
│   └── desktop/                    # Later: desktop shell (e.g. Tauri)
│       ├── src/
│       ├── assets/
│       └── README.md
│
├── backend/
│   ├── src/
│   │   └── sentinel/
│   │       ├── api/                # HTTP routes, middleware, request/response wiring
│   │       │   ├── routes/
│   │       │   ├── middleware/
│   │       │   ├── dependencies/
│   │       │   └── schemas/
│   │       │
│   │       ├── application/        # Use cases and orchestration services
│   │       │   ├── projects/
│   │       │   ├── scope/
│   │       │   ├── assets/
│   │       │   ├── scans/
│   │       │   ├── findings/
│   │       │   ├── evidence/
│   │       │   ├── reports/
│   │       │   └── integrations/
│   │       │
│   │       ├── domain/             # Core entities, value objects and policies
│   │       │   ├── projects/
│   │       │   ├── assets/
│   │       │   ├── scope/
│   │       │   ├── scans/
│   │       │   ├── findings/
│   │       │   ├── evidence/
│   │       │   ├── risk/
│   │       │   └── shared/
│   │       │
│   │       ├── ports/              # Interfaces required by application/domain
│   │       │   ├── persistence/
│   │       │   ├── scanner/
│   │       │   ├── queue/
│   │       │   ├── secrets/
│   │       │   └── notifications/
│   │       │
│   │       ├── infrastructure/     # Implementations of ports
│   │       │   ├── database/
│   │       │   ├── artifact_store/
│   │       │   ├── queue/
│   │       │   ├── process/
│   │       │   ├── secrets/
│   │       │   ├── logging/
│   │       │   └── filesystem/
│   │       │
│   │       ├── security/           # Shared security enforcement
│   │       │   ├── local_api/
│   │       │   ├── authentication/
│   │       │   ├── authorization/
│   │       │   ├── scope_validation/
│   │       │   ├── ssrf/
│   │       │   ├── redaction/
│   │       │   ├── audit/
│   │       │   └── rate_limits/
│   │       │
│   │       ├── workers/            # Worker supervisor and worker protocol
│   │       │   ├── supervisor/
│   │       │   ├── runtime/
│   │       │   ├── resource_limits/
│   │       │   └── protocols/
│   │       │
│   │       ├── reporting/
│   │       ├── configuration/
│   │       ├── observability/
│   │       └── main.py
│   │
│   ├── tests/
│   │   ├── unit/
│   │   ├── integration/
│   │   ├── api/
│   │   ├── security/
│   │   └── contract/
│   └── README.md
│
├── workers/
│   ├── scanner_worker/             # Restricted scanner process entry point
│   │   ├── src/
│   │   ├── tests/
│   │   └── README.md
│   └── README.md
│
├── integrations/
│   ├── _template/                  # Adapter starter template and contract example
│   ├── nuclei/
│   │   ├── adapter/
│   │   ├── schemas/
│   │   ├── profiles/
│   │   ├── tests/
│   │   └── README.md
│   ├── zap/
│   │   ├── adapter/
│   │   ├── schemas/
│   │   ├── profiles/
│   │   ├── tests/
│   │   └── README.md
│   ├── semgrep/
│   │   ├── adapter/
│   │   ├── rules/                  # Only owned or license-approved rules
│   │   ├── schemas/
│   │   ├── tests/
│   │   └── README.md
│   ├── trivy/
│   │   ├── adapter/
│   │   ├── schemas/
│   │   ├── profiles/
│   │   ├── tests/
│   │   └── README.md
│   └── nmap/                       # Later; BYO tool pending license decision
│       ├── adapter/
│       ├── schemas/
│       ├── profiles/
│       ├── tests/
│       └── README.md
│
├── packages/
│   ├── contracts/                  # Versioned API/job/finding/adapter contracts
│   ├── schemas/                    # JSON Schema and interchange schemas
│   ├── sdk-python/                 # Later: supported Python SDK
│   └── sdk-typescript/             # Later: supported TypeScript SDK
│
├── database/
│   ├── migrations/
│   ├── seeds/                      # Synthetic development data only
│   ├── schemas/
│   └── README.md
│
├── config/
│   ├── defaults/                   # Safe, non-secret defaults
│   ├── policies/
│   ├── scan_profiles/
│   ├── logging/
│   └── README.md
│
├── tests/
│   ├── end_to_end/
│   ├── regression/
│   ├── performance/
│   ├── security/
│   ├── fixtures/
│   └── README.md
│
├── docs/
│   ├── product/
│   ├── requirements/
│   ├── architecture/
│   ├── security/
│   ├── data/
│   ├── integrations/
│   ├── deployment/
│   ├── licensing/
│   ├── development/
│   ├── user/
│   ├── operations/
│   └── decisions/                  # Architecture Decision Records (ADRs)
│
├── deployment/
│   ├── local/
│   ├── self-hosted/
│   ├── cloud/                      # Later; no provider assumed
│   ├── containers/                 # Optional, not required for local MVP
│   ├── scripts/
│   └── README.md
│
├── scripts/
│   ├── development/
│   ├── build/
│   ├── test/
│   ├── release/
│   └── maintenance/
│
├── tools/                          # Repo tooling only; not third-party scanner binaries
│   ├── code_quality/
│   ├── security_checks/
│   └── generators/
│
├── artifacts/                      # Runtime-generated; ignored by Git
│   ├── reports/
│   ├── evidence/
│   ├── scan_output/
│   └── exports/
│
├── data/                           # Runtime local data; ignored by Git
│   ├── database/
│   ├── cache/
│   ├── logs/
│   └── temporary/
│
└── .github/
    ├── workflows/
    ├── ISSUE_TEMPLATE/
    └── PULL_REQUEST_TEMPLATE.md
```

## 4. Responsibilities and dependency boundaries

### 4.1 `apps/`
Contains user-facing applications only. UI code must not invoke scanner binaries directly, implement target authorization independently or connect directly to the database. It calls the Sentinel API and displays server-authoritative state.

### 4.2 `backend/.../domain/`
Contains business concepts and rules that should not depend on FastAPI, SQLAlchemy, React, a scanner executable or a cloud provider. Examples include finding status transitions, asset identity rules and scope policy concepts.

### 4.3 `backend/.../application/`
Implements use cases: create project, validate scope, request scan, cancel job, normalize results, triage finding and generate report. It coordinates domain objects and ports.

### 4.4 `backend/.../api/`
Translates HTTP requests into application calls. It handles transport concerns, not scanner execution or core business policy. Authentication, origin checks, request limits and authorization must be enforced through shared security services/middleware.

### 4.5 `backend/.../ports/` and `infrastructure/`
Ports define what the application needs. Infrastructure supplies implementations such as SQLite/PostgreSQL repositories, local artifact storage, process launching and secrets storage. This separation makes future deployment changes less invasive.

### 4.6 `backend/.../security/`
Holds reusable enforcement logic. No interface or adapter may create a weaker parallel implementation. Security modules are not optional convenience utilities; relevant checks must be mandatory in the execution path.

### 4.7 `workers/` and `integrations/`
Workers run scanner tasks with restricted privileges. Integrations define scanner-specific command construction, preflight checks and parsers. A scanner adapter must not have direct access to unrestricted core secrets or unrelated project data.

### 4.8 `packages/`
Contains contracts shared across backend, CLI, web and workers. Avoid copying the same schema into several applications. Contracts must be versioned and compatibility-tested.

### 4.9 `database/`
Contains migration history and schema assets. Application code should access persistence through repository abstractions rather than scattering SQL across modules.

### 4.10 `config/`
Contains safe defaults and version-controlled example policies. Deployment secrets and user-specific configuration must live outside the repository in an appropriate protected location.

### 4.11 `artifacts/` and `data/`
Runtime directories only. They must be excluded from Git. They may contain sensitive evidence, logs, databases and exports; access permissions, redaction, retention and backup rules apply.

## 5. Initial implementation subset

Do not create every future directory just to make the tree look complete. The first implementation should create only the folders needed for the approved MVP, likely:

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
│   └── configuration/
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

Add Semgrep and Trivy when the code/dependency workflow is approved. Add Nmap only after its integration and licensing boundary is reviewed. Add desktop, cloud, SDK and plugin marketplace structures only when those deliverables are authorized.

## 6. Naming conventions

- Python packages and modules: `snake_case`.
- Python classes and types: `PascalCase`.
- Python constants: `UPPER_SNAKE_CASE`.
- TypeScript/React components: `PascalCase`; functions and variables: `camelCase`.
- API paths: consistent lowercase resource naming; version public API routes (for example `/api/v1/...`).
- Database tables/columns: one consistent convention selected in the database ADR; proposed `snake_case`.
- Tests: `test_<behavior>.py` for pytest; UI tests named by feature/behavior.
- Adapter IDs: stable lowercase identifiers such as `nuclei`, `zap`, `semgrep`, `trivy`, `nmap`.
- Requirement IDs: preserve the IDs in `SENTINEL_SRS.md`.
- ADR files: sequential number and short title, e.g. `0001-modular-monolith.md`.

## 7. Test placement and minimum coverage

| Test type | Location | Purpose |
|---|---|---|
| Unit | Module-local or `backend/tests/unit/` | Domain rules and isolated functions |
| Integration | `backend/tests/integration/` | Database, repositories, worker protocol |
| API | `backend/tests/api/` | Routes, validation, auth and permissions |
| Adapter contract | `backend/tests/contract/` and adapter `tests/` | Adapter behavior and schema compatibility |
| Security | `backend/tests/security/`, `tests/security/` | SSRF, CSRF, injection, isolation, redaction |
| End-to-end | `tests/end_to_end/` | Real user workflows across interfaces |
| Regression | `tests/regression/` | Previously discovered defects |
| Performance | `tests/performance/` | Resource limits, concurrency and response time |

Every SRS MUST requirement should map to test evidence. Do not rely only on manual smoke tests.

## 8. Configuration, secrets and generated files

### Version-controlled
- `.env.example` with placeholder values only.
- Safe default configuration.
- Example scan profiles with non-destructive settings.
- JSON schemas and API contracts.
- Documentation and test fixtures containing synthetic data.

### Never version-control
- `.env` files containing real values.
- API keys, cookies, passwords, tokens or private keys.
- Local database files and backups.
- Raw scan output or customer evidence.
- User exports and reports containing sensitive data.
- Tool caches, downloaded vulnerability databases and binaries.
- Logs containing personal data or secrets.
- Production certificates or signing keys.

The `.gitignore` must cover these patterns, but ignore rules are not a substitute for secret scanning and review.

## 9. Documentation placement

The foundational specifications should live in `docs/` after the repository is created, with the root README linking to them. Suggested mapping:

```text
docs/
├── product/SENTINEL_PRD.md
├── requirements/SENTINEL_SRS.md
├── architecture/SENTINEL_ARCHITECTURE.md
├── architecture/SENTINEL_PROJECT_STRUCTURE.md
├── security/SENTINEL_SECURITY_SPECIFICATION.md
├── data/SENTINEL_DATA_ARCHITECTURE.md
├── integrations/SENTINEL_INTEGRATION_SPECIFICATION.md
├── deployment/SENTINEL_DEPLOYMENT_ARCHITECTURE.md
├── licensing/SENTINEL_LICENSING_STRATEGY.md
└── development/SENTINEL_DEVELOPMENT_ROADMAP.md
```

## 10. Architecture decision records required before implementation

Create ADRs for at least:
1. Backend/frontend stack and workspace strategy.
2. Modular monolith and module dependency rules.
3. Local API bootstrap and browser security.
4. Worker isolation strategy on Windows.
5. Database and migration approach.
6. Job queue and scheduling strategy.
7. Evidence storage, encryption and retention.
8. Adapter contract and plugin trust model.
9. Desktop packaging, if included.
10. Core license and third-party distribution strategy.

Each ADR should state context, options, decision, consequences, security implications and revisit conditions.

## 11. Repository quality gates

Before merging a change:
- Formatting, linting, type checks and relevant tests pass.
- Security-sensitive changes include threat analysis and regression tests.
- No secrets or runtime artifacts are committed.
- New dependencies have license and supply-chain review.
- Public API and shared contract changes are versioned.
- Documentation and examples are updated.
- Scanner adapters cannot bypass scope, worker isolation or redaction controls.

## 12. Open decisions

The final tree depends on the approved framework versions, monorepo tooling, Python packaging strategy, frontend package manager, worker sandbox mechanism, desktop technology and plugin model. Those decisions should be made in ADRs; the directory layout must not force an unreviewed technology choice.

## 13. Approval note

This document is a proposed repository blueprint for review. It does not authorize creation of the repository, installation of dependencies, changes to the user's machine or implementation by Antigravity. Those actions remain subject to the project's approval workflow.
