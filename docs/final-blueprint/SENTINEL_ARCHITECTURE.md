# Sentinel — Technical Architecture

**Version:** 0.2-proposal  
**Status:** Proposed architecture for project-owner review; NOT implementation authorization  
**Related:** `SENTINEL_SRS.md`, `SENTINEL_SECURITY_SPECIFICATION.md`, `SENTINEL_PROJECT_STRUCTURE.md`, `SENTINEL_ARCHITECTURE_DECISION_RECORDS.md`

---

## 1. Architectural Goals

- One coherent product across web, CLI, desktop, API, and background agent.
- Local-first operation on modest Windows hardware (`[Tested]` 15.32 GB RAM, no Docker/Npcap/admin) with a clean path to self-hosted and cloud deployment.
- Low operational complexity for the initial release.
- Strong isolation between trusted control-plane code and untrusted scanner execution.
- Replaceable integrations, databases, and optional AI providers.
- Testable security boundaries and explicit versioned data contracts.

## 2. Recommended Architectural Style

`[Recommended]` **Modular monolith control plane with isolated scanner worker processes.** (See `ADR-0001`.)

`[Documented]` Research comparing modular monolith, microservices, and hybrid designs (`SENTINEL_ARCHITECTURE_RESEARCH.md`) confirmed that microservices-first designs carry heavy RAM and operational overhead (observed in OpenCTI, OpenVAS, Security Onion) unsuitable for an initial local Windows product.

## 3. Per-Component Architecture Matrix

| Component | Responsibility | Interfaces / Dependencies | Data Ownership | Security Boundaries | Failure Behavior | Testing Approach | Status |
|---|---|---|---|---|---|---|---|
| **Experience Layer (Web / CLI / Desktop)** | User workflows, dashboards, presets, report viewing, local lifecycle (desktop later) | Calls `/api/v1/*` REST/OpenAPI only; zero direct DB or scanner calls | None (stateless UI/CLI view over server state) | Browser-to-local-API (`Origin`/`Host`/CSRF/token) | Displays actionable error; never falls back to direct binary exec | E2E, UI component, CLI parity | Web/CLI: **Initial (0.1.0)**; Desktop: **Later (Stage 5)** |
| **API & Control Plane** | HTTP routing, schema validation, API versioning, request limits, auth/local access gate | Depends on Application Services & Security Layer; exposes OpenAPI | None (delegates to domain services) | Trust Boundary 1 & 2 (untrusted client input) | Rejects malformed/unauthorized requests with structured `4xx/5xx`; no stack traces leaked | AT, ST, CT | **Initial (0.1.0)** |
| **Identity & Policy (Security Layer)** | Local API bootstrap gate, remote auth/RBAC (later), scope/SSRF/DNS/redirect validation, rate limits, recursive redaction, audit | Called as mandatory middleware/service by API, Orchestrator, Adapters, AI Gateway | Audit events, policy decisions | Enforces Trust Boundaries 1–8 | Fail-closed: policy/redaction failure blocks scan or persistence | ST, UT | Local gate/SSRF/redaction: **Initial**; Remote RBAC: **Later (Stage 7)** |
| **Projects, Scope & Assets Domain** | Project lifecycle, target scopes, authorization attestation, asset identity & observations | Depends on Persistence & Audit ports; framework-agnostic domain logic | Projects, Scopes, Assets, Asset Observations | Prevents unscoped scans & cross-project/tenant leaks | Rejects invalid state transitions & out-of-scope targets | UT, IT, AT | **Initial (0.1.0)** |
| **Scan Orchestrator / Job Coordinator** | Scan profiles, job queue, lifecycle state machine, cancellation, concurrency/rate caps | Depends on Scope, Persistence, Queue Port, Worker Supervisor | Scan Jobs, Scan Profiles | Validates scope/profile before dispatch; cannot bypass policy | Marks interrupted jobs `Failed/Interrupted` on restart; propagates cancel | IT, PT, ST | **Initial (0.1.0)** |
| **Worker Supervisor (Control Plane)** | Launches, monitors, resource-limits, and terminates isolated `scanner_worker` processes | OS process API (`shell=False`, Windows Job Objects); IPC protocol | Runtime process metadata, exit codes, timeouts | Trust Boundary 3 (core ↔ untrusted worker) | Kills process tree on timeout/cancel; isolates crashes from core PID | IT, ST, PT | **Initial (0.1.0)** |
| **Scanner Worker Runtime (`scanner_worker`)** | Separate restricted process hosting adapter execution; bounded stdout/stderr capture (`UTF-8` replace) | Invoked by Worker Supervisor; executes one Adapter | Temporary working dir only (cleaned post-run) | Trust Boundary 3, 4, 5 (no core secrets, restricted dir) | Crashes/OOMs locally; returns structured exit/error record | IT, ST | **Initial (0.1.0)** |
| **Integration Runtime / Adapters** | Versioned adapter registry, preflight/version checks, safe arg arrays, parsing, normalization hooks | Implements `ScannerAdapter` port; outputs untrusted raw data | Tool metadata, parser versions | Trust Boundary 4 & 5; all output passed to central redaction | Missing binary = `ToolUnavailable`; bad output quarantined | CT, IT, ST | Nuclei/ZAP: **Stage 3**; Semgrep/Trivy: **Stage 4**; Nmap: **Stage 6** |
| **Findings & Risk Engine** | Common normalization, stable fingerprinting, dedup, status transitions, provenance, contextual risk scoring | Consumes redacted parsed findings; writes via Persistence port | Source Findings, Findings, Finding History, Risk Assessments | Preserves source severity & proof status; no AI auto-close | Unparseable findings quarantined; dedup replayable from source | UT, IT, CT | Core/dedup: **Initial**; Composite Risk: **Later** |
| **Evidence & Artifact Store** | Controlled storage of redacted/raw artifacts, SHA-256 hashing, size limits, retention | Local filesystem (initial) / object store (future) via port | Artifact blobs & hash metadata | Trust Boundary 5 & 8; outside web root, no exec permissions | Rejects oversized artifacts; flags hash mismatch | IT, ST | **Initial (0.1.0)** |
| **Reporting Service** | Generates JSON, HTML, SARIF/XML exports with mandatory provenance & limitations | Reads Findings, Evidence, Jobs, Scope | Generated Report metadata | Exports redacted content only; sanitizes HTML output | Partial export fails cleanly without leaking unredacted raw data | CT, IT, E2E | **Initial (0.1.0)** |
| **Persistence Layer** | Relational metadata storage, transactional integrity, schema migrations | SQLite (local default) / PostgreSQL (remote profile) | All relational domain tables | Tenant/project scoping on every query | Rolls back failed transactions; backup required pre-migration | IT | SQLite: **Initial**; PostgreSQL: **Stage 7** |
| **AI Gateway (Optional)** | Provider abstraction, context minimization, pre-LLM redaction, opt-in consent, prompt-injection framing | Invoked on-demand only; zero access to worker execution | None (stateless gateway; audit records calls) | Trust Boundary 7; external calls opt-in only | Fails gracefully; core unaffected when disabled or unreachable | ST, UT | **Optional / Later** |
| **Observability & Audit** | Structured secret-free logs, append-oriented audit events, health/readiness endpoints | Receives events from all control-plane modules | Operational logs, Audit Events | Redacts secrets from logs & errors | Falls back to stderr/local file; never crashes scan flow | IT, ST | **Initial (0.1.0)** |

## 4. Candidate Technology Stack `[Recommended / Open decision]`

| Concern | Candidate | Rationale / Caveat | ADR |
|---|---|---|---|
| Backend | Python + FastAPI | Strong security-tool & scripting ecosystem; async API + OpenAPI | ADR-0001 / Open |
| Frontend | Next.js + React + Tailwind CSS | Rich web UI; separate workspace | ADR-0001 / Open |
| CLI | Python CLI framework | Shares typed contracts & API client | ADR-0001 / Open |
| ORM / Validation | SQLAlchemy + Pydantic | Clean relational portability & schema validation | ADR-0005 / Open |
| Local DB | SQLite | Zero-ops local default | ADR-0005 / Open |
| Remote DB | PostgreSQL | Multi-user & hosted deployments | ADR-0005 / Open |
| Job Queue | DB-backed lightweight queue | Avoids Redis/RabbitMQ overhead initially | ADR-0006 / Open |
| Worker Isolation | Separate OS processes + Windows Job Objects | No Docker required; prototype in Stage 1 | ADR-0004 / Open |
| Desktop Shell | Tauri (candidate) | Lightweight candidate; evaluate in Stage 5 | ADR-0009 / Open |
| Testing | Pytest + frontend/API test suites | Automated quality gates | ADR-0001 / Open |

*None of these candidates are approved until their corresponding ADR is accepted.*

## 5. End-to-End Request and Execution Flow

1. User submits a typed request via Web UI, CLI, or API (`/api/v1/...`).
2. **Security Layer** verifies caller identity (local bootstrap gate or remote auth) and project permission.
3. **Scope Service** validates target syntax, authorization attestation, exclusions, and IP/SSRF policy.
4. **Orchestrator** creates a durable `ScanJob` record (`Queued`) and emits an audit event.
5. **Worker Supervisor** spawns an isolated `scanner_worker` process using `shell=False` argument arrays and resource limits.
6. **Adapter** executes tool with bounded stdout/stderr (`encoding="utf-8", errors="replace"` on Windows).
7. **Core Pipeline** size-limits, defensively parses, quarantines malformed payloads, and runs **central recursive redaction** (including `extracted-results`).
8. **Findings & Evidence** compute SHA-256 hashes, store redacted artifacts, normalize/deduplicate findings, and link source observations.
9. **Orchestrator** updates terminal job status, timestamps, exit code, and audit record.
10. Web UI, CLI, and API read the same authoritative server records.

## 6. Cross-Module Dependency Rules

- `apps/` → `api/` (via versioned HTTP/OpenAPI) only.
- `api/` → `application/` + `security/` only.
- `application/` → `domain/` + `ports/` + `security/` only.
- `domain/` → zero framework, scanner, DB, or UI imports.
- `infrastructure/` implements `ports/`.
- `integrations/` implement adapter contract; run inside `workers/scanner_worker/`, never inside `api/`.
- `ai/` is optional and isolated behind a port; zero direct dependency from `domain/` or `workers/`.

## 7. Open Architecture Decisions

Tracked formally in `SENTINEL_ARCHITECTURE_DECISION_RECORDS.md` (framework versions, monorepo tooling, local API bootstrap, Windows worker sandbox mechanism, queue implementation, evidence encryption, plugin trust model, desktop shell, and cloud topology).
