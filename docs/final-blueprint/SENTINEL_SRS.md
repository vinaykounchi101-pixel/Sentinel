# Sentinel — Software Requirements Specification (SRS)

**Version:** 0.2-proposal  
**Status:** Proposal for project-owner review; NOT implementation authorization  
**Parent:** `SENTINEL_PRD.md`

---

## 1. Purpose and Conventions

This SRS converts the product direction in `SENTINEL_PRD.md` into unique, testable software requirements with explicit acceptance criteria, verification methods, and traceability.

Priority labels:
- **MUST** — required for a safe, usable initial release.
- **SHOULD** — strongly recommended; may be staged with documented rationale.
- **COULD** — optional or later capability.
- **LATER** — deferred past MVP until explicitly approved.

Verification methods: **UT** (Unit Test), **IT** (Integration Test), **AT** (API Test), **CT** (Contract Test), **ST** (Security Test), **E2E** (End-to-End Test), **PT** (Performance Test), **MI** (Manual Inspection/Review).

---

## 2. System Context

Sentinel consists of: (1) a shared core/control plane, (2) web, CLI, desktop (later), and API interfaces, (3) background job orchestration, (4) isolated scanner workers/adapters, (5) persistent project/asset/scan/finding/evidence storage, and (6) optional AI and external-service connectors. All interfaces MUST use the same authorization, scope validation, job, and findings services.

## 3. Operating Assumptions

- `[Assumption]` Initial deployment is a local single-user Windows 11 environment (`~16 GB` RAM, no Docker, no Npcap, no administrator privileges).
- `[Open decision]` No interactive login screen in initial local mode; exact bootstrap token mechanism TBD.
- `[Recommended]` Local service MUST still reject unauthorized browser-originated or remote requests.
- `[Recommended]` Any remotely reachable deployment MUST enable authentication, authorization, and tenant isolation.
- `[Recommended]` Scans are permitted only against explicitly authorized targets.

---

## 4. Functional Requirements

### 4.1 Projects and Scope (`SRS-PROJ-*`)

| ID | Priority | Requirement | Acceptance Criteria | Verification |
|---|---|---|---|---|
| SRS-PROJ-001 | MUST | Create, view, update, and archive projects. | CRUD operations persist via API and reflect identically in Web UI and CLI; archived projects reject new scans. | AT, E2E |
| SRS-PROJ-002 | MUST | Associate every assessment with a project and explicit target scope. | Scan creation fails with `4xx` validation error if `project_id` or `scope_id` is missing. | AT, UT |
| SRS-PROJ-003 | MUST | Record authorization basis/user attestation for each scan scope. | Attestation text/type, actor, and timestamp are saved and visible in audit log and reports. | AT, IT |
| SRS-PROJ-004 | MUST | Validate targets against scope and IP policy before scheduling execution. | Out-of-scope, malformed, or blocked-IP targets are rejected before a worker process is spawned. | UT, ST |
| SRS-PROJ-005 | MUST | Distinguish authorized local-lab/private-network profiles from public-target profiles. | Loopback/RFC1918 targets are blocked under public profile and permitted only with explicit local-lab profile opt-in. | UT, ST |
| SRS-PROJ-006 | SHOULD | Support reusable scope definitions, exclusions, and per-project scan policies. | Exclusions override inclusions deterministically; verified with overlapping CIDR/path rules. | UT, AT |

### 4.2 Assets (`SRS-ASSET-*`)

| ID | Priority | Requirement | Acceptance Criteria | Verification |
|---|---|---|---|---|
| SRS-ASSET-001 | MUST | Represent discovered assets associated with a project. | Assets link to `project_id` and are queryable via API, UI, and CLI. | IT, AT |
| SRS-ASSET-002 | MUST | Support extensible asset types (domain, URL, host, IP, port, service, repo, file, package, container, cloud resource). | Schema validates type-specific canonical keys without breaking existing types. | UT, CT |
| SRS-ASSET-003 | MUST | Preserve discovery source and observation timestamps. | Each asset observation records `adapter_id`, `scan_job_id`, and `observed_at` UTC timestamp. | IT |
| SRS-ASSET-004 | SHOULD | Correlate observations of the same asset without discarding source-specific identifiers. | Duplicate URL/host observations link to one canonical asset with separate observation rows. | UT, IT |

### 4.3 Scan Orchestration (`SRS-SCAN-*`)

| ID | Priority | Requirement | Acceptance Criteria | Verification |
|---|---|---|---|---|
| SRS-SCAN-001 | MUST | Create, queue, start, cancel, and report status of scan jobs. | Job transitions through valid states (`Queued → Running → Succeeded/Failed/Cancelled/TimedOut`). | IT, AT, E2E |
| SRS-SCAN-002 | MUST | Record project, scope, profile, adapter, tool version, rules/template version, configuration, start/end times, and exit code. | Every completed/failed job contains complete provenance metadata retrievable via API. | IT, AT |
| SRS-SCAN-003 | MUST | Enforce per-target concurrency, request-rate, and wall-clock timeout limits. | Jobs exceeding timeout or configured limits are terminated and marked `TimedOut` or rejected. | PT, ST |
| SRS-SCAN-004 | MUST | Execute scanner processes outside the core process with bounded privileges and resources. | Core PID survives simulated scanner crash (`SIGKILL`/exit `1`) and memory exhaustion test. | IT, ST |
| SRS-SCAN-005 | MUST | Use argument arrays with `shell=False`; never build shell strings from user input. | Static check and injection payloads (`;`, `&`, `|`, `$(...)`, backticks) never spawn shell or execute injected commands. | ST, UT |
| SRS-SCAN-006 | MUST | Support safe cancellation and full process-tree termination. | Cancelling a running job terminates parent and child scanner PIDs within configured grace window. | IT, ST |
| SRS-SCAN-007 | MUST | Isolate scanner crashes, malformed output, and timeouts from the core service. | Core API health endpoint remains `200 OK` and continues serving other jobs after worker failure. | IT, ST |
| SRS-SCAN-008 | SHOULD | Support scheduled/recurring scans after safe scheduling controls exist. | Cron/interval schedules honor scope checks and concurrency caps on each firing. | IT |
| SRS-SCAN-009 | SHOULD | Expose live/polled scan status and redacted logs across supported interfaces. | Job status started in CLI is visible in Web UI within polling/refresh interval and vice versa. | E2E |

### 4.4 Scanner Integrations (`SRS-INT-*`)

| ID | Priority | Requirement | Acceptance Criteria | Verification |
|---|---|---|---|---|
| SRS-INT-001 | MUST | Implement a versioned adapter contract across all integrations. | Every adapter passes automated contract test suite (`validate_scope`, `build_args`, `parse`, `redact`, `normalize`). | CT |
| SRS-INT-002 | MUST | Validate supported target types and options before execution. | Unsupported target type (e.g., passing a git URL to passive HTTP scanner) returns actionable `4xx` error. | UT, CT |
| SRS-INT-003 | MUST | Parse structured output where available and preserve raw artifacts safely. | Valid JSON/JSONL/SARIF/XML outputs parse into normalized findings; raw artifact reference is recorded. | IT, CT |
| SRS-INT-004 | MUST | Record tool version, rules/templates version (where available), exit code, and runtime metadata. | Missing version metadata is flagged explicitly as `unknown`, never fabricated. | CT, IT |
| SRS-INT-005 | MUST | Route all adapter output through the central redaction pipeline prior to persistence or downstream use. | Seeded secret tokens in any output field are redacted before DB insert, artifact save, UI, or export. | ST, IT |
| SRS-INT-006 | SHOULD | Support JSON, JSONL, SARIF, or XML output formats when tools provide them. | Parsers handle documented schema versions and reject oversized/deeply nested payloads. | CT, ST |
| SRS-INT-007 | MUST | Report missing tools, incompatible versions, or missing DBs/templates with actionable errors. | Removing a binary yields a clear `ToolUnavailable` error without crashing core startup. | IT, E2E |

### 4.5 Tool-Specific Requirements (`SRS-NUC-*`, `SRS-ZAP-*`, `SRS-SEMG-*`, `SRS-TRIVY-*`, `SRS-NMAP-*`)

| ID | Priority | Requirement | Acceptance Criteria | Verification |
|---|---|---|---|---|
| SRS-NUC-001 | MUST (Web MVP) | Nuclei adapter uses safe, explicitly selected templates and offline/automation flags (`-duc -ni -ud`) `[Tested]`. | Runs against benign localhost lab without hanging for template/update network checks. | IT, CT |
| SRS-NUC-002 | MUST (Web MVP) | Redact Nuclei JSONL output across **every** field, explicitly including `extracted-results` `[Tested]`. | Test fixture containing `Set-Cookie` in both `response` and `extracted-results` produces zero raw secret leaks. | ST |
| SRS-ZAP-001 | MUST (Web MVP) | OWASP ZAP adapter supports passive-first profile with bounded JVM heap (`-Xmx`), spider depth, and duration `[Tested]`. | Passive run respects configured `-Xmx` cap and completes/times out cleanly without runaway memory. | IT, PT |
| SRS-ZAP-002 | MUST (Web MVP) | ZAP stdout/stderr decoding tolerates Windows encoding variation (CP1252 `0x97` via `encoding="utf-8", errors="replace"`) `[Tested]`. | Fixture emitting raw `0x97` bytes completes result collection with zero `UnicodeDecodeError`. | UT, IT |
| SRS-SEMG-001 | MUST (Code MVP) | Semgrep adapter supports controlled rulesets (Sentinel-owned/permissive) with recorded rule provenance and license `[Documented]`. | Refuses or warns on unapproved restricted registry packs; records rule source/hash in job metadata. | CT, MI |
| SRS-SEMG-002 | SHOULD (Code MVP) | Handle overlapping `pattern` and `taint` rule matches on identical code location `[Tested]`. | Synthetic `eval(user_expr)` test case deduplicates/correlates both matches cleanly without losing rule provenance. | UT, IT |
| SRS-TRIVY-001 | SHOULD | Trivy adapter is optional/on-demand, exposes cache path/size, and uses verified `v0.77.0` flag `--skip-check-update` `[Tested]`. | Core starts without Trivy installed; cache dir is configurable away from `C:`. | IT, CT |
| SRS-NMAP-001 | LATER | Nmap remains an optional BYO external adapter (`-sT -sV -oX`, no Npcap/admin assumed) pending NPSL legal review. | XML parsed safely with XXE disabled; no automated bundling of Nmap or Npcap. | CT, ST |

### 4.6 Findings and Triage (`SRS-FIND-*`)

| ID | Priority | Requirement | Acceptance Criteria | Verification |
|---|---|---|---|---|
| SRS-FIND-001 | MUST | Normalize scanner results into a common finding representation. | Findings from Nuclei, ZAP (and later Semgrep/Trivy/Nmap) share identical mandatory top-level fields. | CT, IT |
| SRS-FIND-002 | MUST | Retain source tool, rule ID, asset association, severity, confidence, proof status, timestamps, and evidence references. | Source severity is preserved alongside normalized severity; none are collapsed into one opaque number. | UT, IT |
| SRS-FIND-003 | MUST | Deduplicate findings using a stable fingerprint while preserving all source observations. | Re-running an identical scan updates `last_seen` and links observations rather than duplicating rows. | UT, IT |
| SRS-FIND-004 | MUST | Distinguish `Confirmed`, `Heuristic`, `Informational`, and `Not assessed` proof statuses. | UI/API/report explicitly label scanner alerts as heuristic unless verified. | UT, E2E |
| SRS-FIND-005 | MUST | Support triage statuses: `Open`, `Triaged`, `False Positive`, `Accepted Risk`, `Fixed`, and `Reopened`. | Aligned with `SENTINEL_DATA_ARCHITECTURE.md`; invalid transitions rejected; transitions audited. | UT, AT |
| SRS-FIND-006 | SHOULD | Support finding history and repeated-scan diffing. | Users can view new, resolved, unchanged, and reopened findings between two scans of the same project. | IT, E2E |

### 4.7 Evidence and Reporting (`SRS-EVID-*`, `SRS-REP-*`)

| ID | Priority | Requirement | Acceptance Criteria | Verification |
|---|---|---|---|---|
| SRS-EVID-001 | MUST | Associate every evidence artifact with its producing scan job and finding(s). | Orphaned artifacts are prevented or flagged by integrity checks. | IT |
| SRS-EVID-002 | MUST | Store large raw artifacts separately from normalized DB rows with access controls and retention rules. | DB contains metadata/hash/path pointer; artifact file lives in controlled store outside web root. | IT, ST |
| SRS-EVID-003 | MUST | Redact secrets before persistence, display, export, logging, indexing, or AI submission. | Automated canary secret suite passes across DB, API, UI, HTML/JSON reports, and mocked AI payload. | ST |
| SRS-EVID-004 | SHOULD | Compute cryptographic hash (SHA-256) for stored artifacts. | Integrity check detects a single-byte modification to a stored artifact file. | UT, IT |
| SRS-REP-001 | SHOULD | Export reports in JSON and HTML, with SARIF/XML where applicable. | Exported files validate against format specs and open cleanly offline. | IT, E2E |
| SRS-REP-002 | MUST | Include tool versions, rules/template versions, scan timestamps, scope, and known limitations in every report. | Report schema test fails if provenance header fields are absent. | CT, AT |

### 4.8 Data and Storage (`SRS-DATA-*`)

| ID | Priority | Requirement | Acceptance Criteria | Verification |
|---|---|---|---|---|
| SRS-DATA-001 | MUST | Store project, asset, scan, finding, and audit metadata in a relational store with versioned migrations. | Clean schema initialization and forward migration succeed on SQLite (local default). | IT |
| SRS-DATA-002 | MUST | Exclude runtime databases, caches, logs, and evidence artifacts from version control and executable directories. | Path resolver enforces dedicated data directory configurable away from `C:`. | UT, MI |
| SRS-DATA-003 | SHOULD | Provide documented backup and restore workflow preserving DB + artifact hash consistency. | Restoring a backup into a clean data dir passes artifact hash verification. | IT |
| SRS-DATA-004 | SHOULD | Enforce configurable artifact/cache retention and size caps. | Reaching configured limit warns or prunes per policy without corrupting DB references. | IT, PT |
| SRS-DATA-005 | SHOULD | Keep domain repositories free of SQLite-only syntax to preserve PostgreSQL migration path. | Repository integration suite runs against PostgreSQL when Profile B is enabled. | IT |

### 4.9 Interfaces (`SRS-UI-*`, `SRS-CLI-*`, `SRS-API-*`, `SRS-XINT-*`)

| ID | Priority | Requirement | Acceptance Criteria | Verification |
|---|---|---|---|---|
| SRS-UI-001 | MUST | Web UI exposes project, scope, scan, finding, triage, and report workflows. | All primary MVP use cases complete in browser without CLI fallback. | E2E |
| SRS-CLI-001 | MUST | CLI calls the same backend API/application services as the Web UI. | Zero duplicate scanner logic or separate DB file exists in CLI package. | MI, IT |
| SRS-API-001 | MUST | Expose a versioned REST API (e.g., `/api/v1/...`) documented via OpenAPI. | OpenAPI spec generates automatically and passes schema validation tests. | AT, CT |
| SRS-XINT-001 | MUST | Jobs and findings initiated in one interface are discoverable in all other enabled interfaces. | Job created via CLI appears in Web UI and API with matching ID, status, and findings. | E2E |
| SRS-DESK-001 | LATER | Desktop shell supervises core services without duplicating business logic. | Deferred until Stage 5 evaluation and owner approval. | MI |
| SRS-AGENT-001 | LATER | Background agent executes approved jobs under a defined identity and policy. | Deferred until Stage 7 multi-user/remote design. | MI |

### 4.10 AI Assistance (`SRS-AI-*`)

| ID | Priority | Requirement | Acceptance Criteria | Verification |
|---|---|---|---|---|
| SRS-AI-001 | COULD | Optional AI module may explain findings, summarize evidence, suggest prioritization, and draft remediation. | Core works identically with AI disabled. | IT, E2E |
| SRS-AI-002 | MUST (if AI enabled) | AI is never the sole authority for severity, exploitability, or finding closure. | AI suggestions are tagged `AI-Suggested` and cannot auto-close findings. | UT, AT |
| SRS-AI-003 | MUST (if external AI enabled) | External AI transmission is opt-in, disclosed, and limited to minimal redacted content. | Prompt-builder strips secrets and blocks external calls unless user explicitly enables provider. | ST, UT |
| SRS-AI-004 | MUST | AI cannot autonomously launch scans, exploit targets, or modify external systems. | No tool-execution privilege is granted to summarization/triage prompts; prompt injection test cannot trigger actions. | ST |

---

## 5. Non-Functional Requirements

### 5.1 Security (`SRS-NFR-SEC-*`)

| ID | Priority | Requirement | Acceptance Criteria | Verification |
|---|---|---|---|---|
| SRS-NFR-SEC-001 | MUST | Bind local API to loopback (`127.0.0.1` / `::1`) by default. | Attempting default startup listens only on loopback, not `0.0.0.0`. | ST, IT |
| SRS-NFR-SEC-002 | MUST | Enforce `Host`/`Origin` validation, strict CORS allowlists, CSRF protection, and local bootstrap token. | Cross-origin POST/fetch from unauthorized origin and mismatched `Host` header return `403`. | ST, AT |
| SRS-NFR-SEC-003 | MUST | Remote deployments require authentication, RBAC, and tenant isolation. | Cross-tenant read/write returns `403/404` in remote test profile. | ST, AT |
| SRS-NFR-SEC-004 | MUST | Scanner workers run least-privileged with restricted working directory, stripped env vars, and resource caps. | Worker cannot read core secret store or parent config files in isolation test. | ST |
| SRS-NFR-SEC-005 | MUST | Treat all inputs, scanner outputs, archives, templates, and plugins as untrusted. | XXE, path traversal, zip-bomb, and oversized JSON fixtures are safely rejected/quarantined. | ST |
| SRS-NFR-SEC-006 | MUST | Apply SSRF and DNS-rebinding defenses at execution and redirect time. | Redirect from allowed domain to `169.254.169.254` or `127.0.0.1` (outside local-lab profile) is blocked. | ST |

### 5.2 Reliability, Performance, Compatibility, Privacy & Maintainability

| ID | Priority | Requirement | Acceptance Criteria | Verification |
|---|---|---|---|---|
| SRS-NFR-REL-001 | MUST | Quarantine or safely reject malformed scanner output. | Truncated JSONL/XML marks job warning/failed and quarantines raw file without crash. | IT, ST |
| SRS-NFR-REL-002 | MUST | Recover interrupted jobs to a deterministic terminal or resumable state on restart. | Killing core mid-scan leaves job marked `Interrupted/Failed` after restart, never stuck `Running` forever. | IT |
| SRS-NFR-PERF-001 | MUST | Enforce configurable limits for CPU, memory, runtime, concurrency, output size, and temp storage. | Exceeding output-byte cap stops ingestion cleanly with explicit error. | PT, ST |
| SRS-NFR-PERF-002 | MUST | Optional/heavy integrations must not be required for core startup. | Core boots cleanly with zero external scanner binaries on `PATH`. | IT |
| SRS-NFR-PERF-003 | SHOULD | Practical operation on `16 GB` RAM Windows 11 workstation profile `[Assumption]`. | Idle core + UI footprint measured in Stage 1 prototype; target finalized post-measurement. | PT |
| SRS-NFR-COMP-001 | MUST | Initial primary target is Windows 11 64-bit without Docker, Npcap, or admin/UAC `[Assumption]`. | Full MVP smoke suite passes on non-admin Windows 11 host without Docker/Npcap. | E2E |
| SRS-NFR-COMP-002 | SHOULD | Keep domain/core code portable for later Linux/macOS support. | No hard-coded Windows drive letters or shell syntax in domain/application layers. | UT, MI |
| SRS-NFR-PRIV-001 | MUST | Local storage is the default. | Zero outbound telemetry or cloud storage calls on default installation. | ST, IT |
| SRS-NFR-PRIV-002 | MUST | Telemetry is disabled by default. | Outbound network monitor records zero telemetry traffic in default local mode. | ST |
| SRS-NFR-USE-001 | SHOULD | Coexistence of beginner presets and expert configuration. | Passive preset requires minimal inputs; advanced view exposes supported adapter flags. | E2E, MI |
| SRS-NFR-USE-002 | MUST | Clearly distinguish scanner observations from verified findings. | UI/reports display proof status badge on every finding. | E2E, MI |
| SRS-NFR-MNT-001 | MUST | Version core interfaces, APIs, and adapters. | Breaking contract changes increment major version and trigger contract test checks. | CT, MI |
| SRS-NFR-MNT-002 | MUST | Automated unit, integration, security, and regression tests gate releases. | CI workflow blocks merge on failing tests or critical/high security defects. | MI |

---

## 6. Requirements Traceability Matrix (RTM Summary)

| PRD Goal | SRS IDs | Architecture Component(s) | Primary Security Controls | Test Types | Roadmap Stage |
|---|---|---|---|---|---|
| PRD-G1 (Unified workspace) | PROJ-001..006, ASSET-001..004, UI-001, XINT-001 | Experience, API, Projects & Scope, Assets | Local API gate, authz | AT, IT, E2E | Stage 2 |
| PRD-G2 (Tool orchestration) | SCAN-001..009, INT-001..007, NUC-001, ZAP-001..002, SEMG-001..002, TRIVY-001, NMAP-001 | Coordinator, Worker Supervisor, Integration Runtime | `shell=False`, Job Objects, timeouts | CT, IT, PT, ST | Stages 1, 3, 4, 6 |
| PRD-G3 (Normalized findings) | FIND-001..006, EVID-001..004 | Findings, Evidence, Data Layer | Redaction, SHA-256 hashes | UT, IT, CT, ST | Stage 2 |
| PRD-G4 (Repeatability & triage) | SCAN-002, FIND-003..006, REP-001..002 | Findings, Reporting, Persistence | Audit events | UT, IT, E2E | Stages 2, 3 |
| PRD-G5 (Safe defaults & authz) | PROJ-003..005, NUC-002, EVID-003, NFR-SEC-001..006 | Security Layer (SSRF, Redaction, Local API) | DNS pinning, redirect check, recursive redaction | ST, UT, AT | Stages 1, 3 |
| PRD-G6 (Local-first Windows) | DATA-001..005, NFR-PERF-001..003, NFR-COMP-001..002 | Infrastructure, Deployment Config | Loopback bind, disk quotas | IT, PT, E2E | Stages 1, 2, 5, 7 |
| PRD-G7 (Multi-interface parity) | UI-001, CLI-001, API-001, XINT-001, DESK-001, AGENT-001 | Experience Layer, REST/OpenAPI | Shared policy enforcement | AT, E2E | Stages 2, 5, 7 |
| PRD-G8 (Extensibility) | INT-001..007, NFR-MNT-001 | Integration Runtime, Contracts | Plugin permission sandbox | CT, ST | Stages 2, 6 |
| PRD-G9 (Optional safe AI) | AI-001..004 | AI Gateway (optional/later) | Pre-LLM redaction, no auto-action | ST, UT | Stage 3+ (optional) |
| PRD-G10 (OSS core / low cost) | NFR-PRIV-001..002, NFR-PERF-002 | Licensing & Dependency Policy | SBOM & license review | MI | Stage 0+ (all gates) |

---

## 7. Open SRS Decisions

- `[Open decision]` Exact local API token/bootstrap mechanism (ADR-0003).
- `[Open decision]` Remote authentication provider and RBAC model (Stage 7).
- `[Open decision]` Numerical defaults for concurrency, CPU/RAM/disk limits, and retention periods (post-Stage 1 prototype).
- `[Open decision]` Optional encrypted unredacted evidence mode (default is redacted-only).
- `[Open decision]` Exact minimum Windows/Linux/macOS versions and MVP domain boundary.
