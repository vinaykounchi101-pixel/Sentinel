# Sentinel — Technical Architecture

**Version:** 0.1-draft | **Status:** Proposed architecture for review

## 1. Architectural goals

- One coherent product across web, CLI, desktop, API and background agent.
- Local-first operation with a path to self-hosted and cloud deployment.
- Low operational complexity for the first release.
- Strong isolation between trusted control-plane code and untrusted scanner execution.
- Replaceable integrations and storage backends.
- Testable security boundaries and explicit data contracts.

## 2. Recommended architectural style

**Proposed:** Modular monolith control plane with isolated worker processes.

A microservices-first design is not recommended for the initial local product because it increases deployment, memory and operational complexity. The core should be organized into modules with explicit interfaces so selected components can be separated later if scaling requires it.

### Logical components

1. **Experience layer:** Web UI, CLI, API and later desktop shell.
2. **API/control plane:** Authentication/local access gate, project services, policy enforcement, orchestration and reporting.
3. **Domain services:** Projects, assets, scope, scans, findings, evidence, risk, integrations and audit.
4. **Persistence:** Relational database and controlled artifact store.
5. **Job coordinator:** Queue, scheduling, cancellation and job state.
6. **Worker supervisor:** Starts, monitors and terminates isolated scanner processes.
7. **Adapters:** Nuclei, ZAP, Semgrep, Trivy, Nmap and future integrations.
8. **Optional AI gateway:** Provider abstraction, redaction, consent and prompt/data policy.
9. **Observability:** Structured operational logs, audit events and health status.

## 3. Candidate technology choices (not finalized)

| Concern | Candidate | Rationale / caveat |
|---|---|---|
| Backend | Python + FastAPI | Ecosystem and existing tool compatibility |
| Frontend | Next.js + React + Tailwind CSS | Rich web application |
| CLI | Python CLI framework | Shared backend/domain libraries |
| ORM/data validation | SQLAlchemy + Pydantic | Python ecosystem |
| Local database | SQLite | Low-ops local deployment |
| Remote database | PostgreSQL | Multi-user and hosted deployments |
| Job queue | DB-backed/lightweight queue initially | Avoid unnecessary Redis/broker requirement |
| Worker execution | Separate restricted processes | Isolation and fault containment |
| Desktop shell | Tauri candidate | Evaluate only after local web workflows |
| Tests | Pytest plus frontend/API tests | Automated quality gates |

These are candidates, not immutable commitments. A short architecture decision record (ADR) should justify each selection before implementation.

## 4. Module boundaries

- **Projects & Scope:** ownership, authorization attestation, target rules and exclusions.
- **Asset Management:** asset identity, relationships, observations and provenance.
- **Scan Orchestration:** profiles, jobs, scheduling, cancellation and state.
- **Integration Runtime:** adapter registry, tool discovery, version checks and worker execution.
- **Findings:** normalization, fingerprints, deduplication, status and history.
- **Evidence:** artifact storage, hashing, redaction and retention.
- **Risk:** severity normalization, confidence and contextual scoring.
- **Reporting:** exports, templates and report provenance.
- **Identity & Policy:** local access and remote authentication/authorization.
- **AI Gateway:** optional provider routing, consent and safety policy.
- **Audit & Operations:** immutable-style append-only audit events and system health.

Modules must not bypass shared policy services by invoking scanner binaries directly from UI code.

## 5. Request and execution flow

1. An interface submits a typed request to the API.
2. The API authenticates/validates the caller and project permission.
3. Scope service validates target and authorization profile.
4. Orchestrator creates a durable job record.
5. Worker supervisor constructs a safe adapter invocation.
6. Worker runs under restricted identity/resources.
7. Output is size-limited, parsed defensively and redacted.
8. Normalized findings and evidence references are persisted.
9. Job state and audit records are updated.
10. All interfaces read the same job and finding records.

## 6. Adapter contract

Each adapter should expose:
- `id`, version and supported tool/version range.
- Capability declaration and supported target types.
- Preflight validation and policy requirements.
- Safe argument construction using arrays, never shell interpolation.
- Worker execution specification and resource profile.
- Output parser and schema validation.
- Secret redaction hooks plus central redaction enforcement.
- Normalization into common finding/evidence contracts.
- Health check, version detection and actionable error reporting.

Adapter output is untrusted input. The core must validate it independently.

## 7. API and interface model

The API is the shared contract. REST/OpenAPI is the proposed starting point. The CLI should call the local API or shared application services through a documented interface; it must not maintain a separate database or scanner pipeline. The desktop app, if built, should package or supervise the same core services rather than fork product logic.

Use explicit API versioning. Breaking changes require migration notes and compatibility tests.

## 8. Persistence

SQLite is the proposed local default. PostgreSQL is the proposed remote deployment database. Avoid premature adoption of a graph database or OpenSearch; relational asset relationships and indexed queries should be evaluated first. Raw artifacts belong in a controlled file/object store, not unbounded database blobs.

## 9. Configuration and secrets

- Separate user settings, project policy, scanner configuration and deployment secrets.
- Never store secrets in plaintext configuration or logs.
- Use OS-protected secret storage where available; remote deployments require a dedicated secrets-management strategy.
- Defaults must be safe and documented.
- Configuration changes affecting scan scope or safety should be audited.

## 10. Deployment evolution

- **Local:** single-user service, loopback API, SQLite, local artifact store, isolated workers.
- **Self-hosted:** authenticated multi-user deployment, PostgreSQL option, managed worker pool, backup and audit operations.
- **Cloud:** tenant isolation, remote worker pools, quotas, secure secrets, observability and data residency controls.

The same domain model and adapter contracts should be retained across profiles.

## 11. Architecture decisions still open

Exact framework versions, packaging, process sandboxing mechanism on Windows, queue implementation, desktop shell, database migration tooling, plugin execution model and cloud topology require ADRs and feasibility tests.
