# Sentinel — Technical Architecture

**Version:** 0.3.1-proposal  
**Status:** Proposed architecture for project-owner review; NOT implementation authorization  
**Related:** `SENTINEL_SRS.md`, `SENTINEL_SECURITY_SPECIFICATION.md`, `SENTINEL_PROJECT_STRUCTURE.md`, `SENTINEL_ARCHITECTURE_DECISION_RECORDS.md`

---

## 1. Architectural Goals

- One coherent product across web, CLI, desktop (later), API, and background agent (later).
- Local-first operation on modest Windows hardware (`[Tested]` `15.32 GB` RAM, no Docker/Npcap/admin) with an evolution path to self-hosted and cloud deployments.
- Strong separation between trusted control-plane code and untrusted scanner execution—**without overstating Windows containment as full OS security isolation** until experimentally verified.
- Replaceable integrations, databases, and optional AI providers.

## 2. Recommended Architectural Style

`[Recommended]` **Modular monolith control plane with isolated scanner worker processes (`ADR-0001`).** Microservices-first designs remain unsuitable for local Windows workstations due to RAM and operational overhead (`[Documented]` `SENTINEL_ARCHITECTURE_RESEARCH.md`).

## 3. Per-Component Architecture Matrix

| Component | Responsibility | Interfaces / Dependencies | Data Ownership | Security Boundaries | Failure Behavior | Testing Approach | Status |
|---|---|---|---|---|---|---|---|
| **Experience Layer (Web / CLI / Desktop)** | User workflows, presets, report views, local lifecycle (desktop later) | Calls `/api/v1/*` (or IPC for CLI per `ADR-0003`); zero direct DB or scanner calls | None (stateless view) | TB-1 (browser→local API; bootstrap token, CSRF, CSP) | Actionable error; never falls back to direct binary exec | E2E, UI, CLI parity | Web/CLI: **Slice (Stage 2)**; Desktop: **Stage 5** |
| **API & Control Plane** | HTTP routing, schema validation, versioning, request limits, auth/local access gate | Calls Application & Security layers; exposes OpenAPI | None | TB-1 & TB-2 (untrusted client input) | Structured `4xx/5xx`; no stack traces | AT, ST, CT | **Slice (Stage 2)** |
| **Identity & Policy (Security Layer)** | Local API bootstrap gate (`ADR-0003`), remote auth/RBAC (later), scope/SSRF/DNS/redirect policy, rate limits, recursive redaction, audit | Mandatory middleware/service across API, Orchestrator, Adapters, AI | Audit events, policy decisions | Enforces TB-1 through TB-8 | Fail-closed: policy/redaction failure blocks execution or persistence | ST, UT | Local gate/SSRF/redaction: **Stage 1–2**; Remote RBAC: **Stage 7** |
| **Projects, Scope & Assets Domain** | Project lifecycle, target scopes, attestation, asset identity & observations | Persistence & Audit ports; zero framework imports | Projects, Scopes, Assets, Observations | Prevents unscoped scans & cross-project/tenant leaks | Rejects invalid transitions & out-of-scope targets | UT, IT, AT | **Slice (Stage 2)** |
| **Scan Orchestrator / Job Coordinator** | Scan profiles, DB-backed queue, state machine, cancellation, concurrency/rate caps | Scope, Persistence, Queue port, Worker Supervisor | Scan Jobs, Scan Profiles | Validates scope/profile before dispatch | Marks interrupted jobs `Failed/Interrupted` on restart | IT, PT, ST | **Slice (Stage 2)** |
| **Worker Supervisor (Control Plane)** | Spawns, monitors, applies **Job Object resource containment** (and Restricted Token/AppContainer if `ISO-01..ISO-08` pass), enforces `close_fds`/env allowlist, purges orphaned temp workspaces on restart | OS process API (`shell=False`), IPC protocol | Runtime process metadata, exit codes, timeouts | TB-3; **process separation alone does NOT protect secrets** | Kills process tree on timeout/cancel; purges temp dir; isolates crash from core PID | IT, ST (`ISO-01..ISO-08`), PT | **Stage 1–2** |
| **Scanner Worker Runtime (`scanner_worker`)** | Separate OS process running one adapter; bounded in-memory stdout/stderr (`UTF-8` replace) or controlled per-job temp workspace for file-writing scanners | Invoked by Worker Supervisor | Ephemeral user-DACL per-job temp dir (purged post-ingest) | TB-3, TB-4, TB-5 | Crashes/OOMs locally; orphaned temp dir purged on core restart | IT, ST | **Stage 1–2** |
| **Integration Runtime / Adapters** | Adapter registry, preflight/version checks, safe arg arrays, parsing, normalization | Implements `ScannerAdapter` port; outputs untrusted data | Tool metadata, parser versions | TB-4, TB-5; all output sent to central redaction | Missing binary = `ToolUnavailable`; bad output quarantined | CT, IT, ST | Mock: **Stage 2**; Inc A (Nuclei/ZAP): **Stage 3**; Inc B (Semgrep/Trivy): **Stage 4**; Nmap: **Stage 6** |
| **Findings & Risk Engine** | Normalized Findings, stable fingerprinting, dedup, `Source Finding` replay, triage transitions, contextual risk (later) | Consumes redacted parsed output; Persistence port | Source Findings, Normalized Findings, Finding History, Risk Assessments | Preserves source severity & proof status; no AI auto-close | Unparseable findings quarantined; replayable from redacted source | UT, IT, CT | Core/dedup: **Stage 2**; Composite Risk: **Later** |
| **Evidence & Artifact Store** | Three-tier evidence management: **Redacted Original-Format Scanner Output** (default), metadata link to **Normalized Findings**, and placeholder port for **Optional Encrypted Unredacted Forensic Evidence** (`OFF`/open) | Local FS (Profile A) / object store (Profile C) via port | Artifact blobs, `evidence_tier`, `redaction_status`, SHA-256 | TB-5, TB-8; outside web root, non-executable | Rejects oversized artifacts; flags hash mismatch | IT, ST | Default redacted-only: **Stage 2**; Optional raw mode: **Open** |
| **Reporting Service** | JSON, HTML, SARIF/XML exports with mandatory provenance, isolation status & limitations | Reads Findings, Evidence, Jobs, Scope | Report metadata | Exports redacted content only; sanitizes HTML | Fails cleanly without leaking raw data | CT, IT, E2E | **Stage 2** |
| **Persistence Layer** | Relational metadata storage, transactions, versioned migrations | SQLite (Profile A) / PostgreSQL (Profiles B/C) | All relational tables | Tenant/project scoping on every query | Rollback failed txns; backup pre-migration | IT | SQLite: **Stage 2**; PostgreSQL: **Stage 7** |
| **AI Gateway (Optional)** | Provider abstraction, context minimizer, pre-LLM redaction, opt-in consent, prompt-injection framing | On-demand only; zero worker-exec access | None (stateless; calls audited) | TB-7; external calls opt-in | Fails gracefully; core unaffected | ST, UT | **Optional / Later** |
| **Observability & Audit** | Structured secret-free logs, append-oriented audit events, health/readiness | Receives events from all control-plane modules | Operational logs, Audit Events | Redacts secrets from logs & errors | Falls back safely; never crashes scans | IT, ST | **Stage 1–2** |

## 4. Candidate Technology Stack `[Recommended / Open decision]`

Unchanged candidates awaiting ADR acceptance: Python + FastAPI, Next.js + React + Tailwind CSS, Python CLI framework, SQLAlchemy + Pydantic, SQLite (local) / PostgreSQL (remote), DB-backed lightweight queue, Windows subprocess + Job Objects (+ Restricted Token/AppContainer evaluation), Tauri desktop candidate (Stage 5), Pytest + frontend/API suites.

## 5. Execution Flow & Cross-Module Dependency Rules

1. Caller → `/api/v1/...` (or CLI IPC per `ADR-0003`) → **Security Layer** (token/CSRF/origin/authz) → **Scope Service** (attestation/SSRF/IP) → **Orchestrator** (`ScanJob: Queued`) → **Worker Supervisor** (`shell=False`, Job Object containment + any proven Stage 1 OS restriction) → **Adapter** (`UTF-8` replace bounded output) → **Central Recursive Redaction** (incl. `extracted-results`) → **Evidence Store** (**Redacted Original-Format Scanner Output**, SHA-256) + **Findings Engine** (**Normalized Findings** + `Source Finding` replay) → **Audit & Interfaces**.
2. Dependency rules: `apps/` → `api/` only; `api/` → `application/` + `security/`; `application/` → `domain/` + `ports/` + `security/`; `domain/` has zero framework/UI/DB/scanner imports; `integrations/` run in `workers/scanner_worker/`, never inside `api/`.
