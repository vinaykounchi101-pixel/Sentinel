# Sentinel — Software Requirements Specification (SRS)

**Version:** 0.3.1-proposal  
**Status:** Proposal for project-owner review; NOT implementation authorization  
**Parent:** `SENTINEL_PRD.md`

---

## 1. Purpose and Conventions

Converts `SENTINEL_PRD.md` into unique, testable requirements with acceptance criteria, verification methods, and traceability.

Priority labels: **MUST** (required for safe, usable release), **SHOULD** (strongly recommended), **COULD** (optional/later), **LATER** (deferred past `0.1.0`).  
Verification methods: **UT** (Unit), **IT** (Integration), **AT** (API), **CT** (Contract), **ST** (Security), **E2E** (End-to-End), **PT** (Performance), **MI** (Manual Inspection/Review).

---

## 2. System Context & Operating Assumptions

Sentinel comprises: (1) shared core/control plane, (2) Web, CLI, Desktop (later), and API interfaces, (3) background job orchestration, (4) isolated scanner workers/adapters, (5) persistent metadata and evidence stores, and (6) optional AI/external connectors. All interfaces MUST share identical authorization, scope validation, job, and findings services.

- `[Assumption]` Initial target: local single-user Windows 11 64-bit (`~16 GB` RAM, no Docker, no Npcap, no admin privileges).
- `[Open decision]` No interactive login screen locally; exact bootstrap-token model selected in `ADR-0003`.
- `[Recommended]` Local service MUST reject unauthorized browser-originated or remote requests; remote deployments MUST enforce authn, RBAC, and tenant isolation.

---

## 3. Functional Requirements

### 3.1 Projects and Scope (`SRS-PROJ-*`)

| ID | Priority | Requirement | Acceptance Criteria | Verification |
|---|---|---|---|---|
| SRS-PROJ-001 | MUST | Create, view, update, and archive projects. | CRUD persists via API and matches across Web UI/CLI; archived projects reject new scans. | AT, E2E |
| SRS-PROJ-002 | MUST | Associate every assessment with a project and explicit target scope. | Scan creation fails (`4xx`) if `project_id` or `scope_id` is missing. | AT, UT |
| SRS-PROJ-003 | MUST | Record authorization basis/user attestation for each scope. | Attestation, actor, and UTC timestamp saved and displayed in audit log and reports. | AT, IT |
| SRS-PROJ-004 | MUST | Validate targets against scope and IP policy before scheduling. | Out-of-scope, malformed, or blocked-IP targets rejected before worker spawn. | UT, ST |
| SRS-PROJ-005 | MUST | Distinguish authorized local-lab/private profiles from public-target profiles. | Loopback/RFC1918 blocked under public profile; allowed only with explicit local-lab opt-in. | UT, ST |
| SRS-PROJ-006 | SHOULD | Support reusable scope definitions, exclusions, and per-project policies. | Exclusions override inclusions deterministically for overlapping CIDR/path rules. | UT, AT |

### 3.2 Assets (`SRS-ASSET-*`)

| ID | Priority | Requirement | Acceptance Criteria | Verification |
|---|---|---|---|---|
| SRS-ASSET-001 | MUST | Represent discovered assets linked to a project. | Assets link to `project_id` and are queryable via API, UI, and CLI. | IT, AT |
| SRS-ASSET-002 | MUST | Support extensible asset types (domain, URL, host, IP, port, service, repo, file, package, container, cloud). | Schema validates type-specific canonical keys without breaking existing types. | UT, CT |
| SRS-ASSET-003 | MUST | Preserve discovery source and observation timestamps. | Observations store `adapter_id`, `scan_job_id`, and UTC `observed_at`. | IT |
| SRS-ASSET-004 | SHOULD | Correlate repeated observations without losing source identifiers. | Duplicate URL/host observations link to one canonical asset with separate observation rows. | UT, IT |

### 3.3 Scan Orchestration (`SRS-SCAN-*`)

| ID | Priority | Requirement | Acceptance Criteria | Verification |
|---|---|---|---|---|
| SRS-SCAN-001 | MUST | Create, queue, start, cancel, and report status of scan jobs. | Valid state machine (`Queued → Running → Succeeded/Failed/Cancelled/TimedOut`). | IT, AT, E2E |
| SRS-SCAN-002 | MUST | Record project, scope, profile, adapter, tool version, rules/template version, config, start/end times, and exit code. | Completed/failed job exposes full provenance metadata via API. | IT, AT |
| SRS-SCAN-003 | MUST | Enforce per-target concurrency, request-rate, and wall-clock timeout limits. | Over-limit jobs are throttled, rejected, or terminated as `TimedOut`. | PT, ST |
| SRS-SCAN-004 | MUST | Execute scanner processes outside the core process with Job Object resource containment. | Core PID survives simulated scanner crash/exit/OOM; process-tree limits enforced. *(Note: Job Objects do NOT constitute filesystem/secret-store isolation — see `SRS-NFR-SEC-004`.)* | IT, ST |
| SRS-SCAN-005 | MUST | Use argument arrays with `shell=False`; never build shell command strings from user input. | Static audit and injection payloads (`;`, `&`, `|`, `$(...)`, backticks) never invoke a shell. | ST, UT |
| SRS-SCAN-006 | MUST | Support safe cancellation and full process-tree termination. | Cancel terminates parent and child scanner PIDs within grace window. | IT, ST |
| SRS-SCAN-007 | MUST | Isolate scanner crashes, malformed output, and timeouts from core service. | Core health endpoint remains `200 OK` and processes other jobs after worker failure. | IT, ST |
| SRS-SCAN-008 | SHOULD | Support scheduled/recurring scans after safe controls exist. | Schedules re-validate scope and concurrency caps on each firing. | IT |
| SRS-SCAN-009 | SHOULD | Expose live/polled scan status and redacted logs across interfaces. | CLI-initiated job status is visible in Web UI within refresh interval and vice versa. | E2E |

### 3.4 Scanner Integrations (`SRS-INT-*`)

| ID | Priority | Requirement | Acceptance Criteria | Verification |
|---|---|---|---|---|
| SRS-INT-001 | MUST | Implement a versioned adapter contract across all integrations. | Every adapter passes contract suite (`validate_scope`, `build_args`, `parse`, `redact`, `normalize`). | CT |
| SRS-INT-002 | MUST | Validate supported target types and options pre-execution. | Unsupported target type returns actionable `4xx` error before worker spawn. | UT, CT |
| SRS-INT-003 | MUST | Parse structured output and safely persist **redacted original-format scanner output**. | Valid JSON/JSONL/SARIF/XML parsed into normalized findings; redacted original-format artifact stored. | IT, CT |
| SRS-INT-004 | MUST | Record tool version, rules/templates version (where available), exit code, and metadata. | Missing version flagged explicitly as `unknown`, never fabricated. | CT, IT |
| SRS-INT-005 | MUST | Route all adapter output through central recursive redaction prior to persistence or downstream use. | Canary secrets in any field are redacted before DB insert, artifact write, UI, export, or AI call. | ST, IT |
| SRS-INT-006 | SHOULD | Support JSON, JSONL, SARIF, or XML where tools provide them. | Parsers handle documented versions and reject oversized/deeply nested payloads. | CT, ST |
| SRS-INT-007 | MUST | Report missing tools, incompatible versions, or missing DBs/templates actionably. | Removing a binary yields `ToolUnavailable` without breaking core startup. | IT, E2E |

### 3.5 Tool-Specific Requirements (`0.1.0` Increments A & B + Later)

| ID | Priority | Requirement | Acceptance Criteria | Verification |
|---|---|---|---|---|
| SRS-NUC-001 | MUST (`0.1.0` Inc. A) | Nuclei uses safe, explicitly selected templates and automation flags (`-duc -ni -ud`) `[Tested]`. | Runs against localhost lab without hanging for network update checks. | IT, CT |
| SRS-NUC-002 | MUST (`0.1.0` Inc. A) | Redact Nuclei JSONL across **every** field, including `extracted-results` `[Tested]`. | Fixture with `Set-Cookie` in `response` and `extracted-results` produces zero raw secret leaks. | ST |
| SRS-ZAP-001 | MUST (`0.1.0` Inc. A) | OWASP ZAP supports passive-first profile with bounded JVM heap (`-Xmx`), spider depth, and duration `[Tested]`. | Respects `-Xmx` cap and completes or times out cleanly without runaway memory. | IT, PT |
| SRS-ZAP-002 | MUST (`0.1.0` Inc. A) | ZAP stdout/stderr decoding tolerates Windows encoding variation (CP1252 `0x97` via `encoding="utf-8", errors="replace"`) `[Tested]`. | Fixture emitting raw `0x97` completes with zero `UnicodeDecodeError`. | UT, IT |
| SRS-SEMG-001 | MUST (`0.1.0` Inc. B) | Semgrep CE supports controlled rulesets (Sentinel-owned/permissive) with recorded provenance and license `[Documented]`. | Blocks/warns on unapproved restricted registry packs; records rule source/hash in job metadata. | CT, MI |
| SRS-SEMG-002 | SHOULD (`0.1.0` Inc. B) | Handle overlapping `pattern` and `taint` rule matches on identical line `[Tested]`. | Synthetic `eval(user_expr)` line-24 test correlates both matches without losing rule provenance. | UT, IT |
| SRS-TRIVY-001 | SHOULD (`0.1.0` Inc. B) | Trivy is optional/on-demand, exposes cache path/size, and uses verified `v0.77.0` flag `--skip-check-update` `[Tested]`. | Core boots without Trivy installed; cache dir configurable off `C:`. | IT, CT |
| SRS-NMAP-001 | LATER (Stage 6) | Nmap remains optional BYO external adapter (`-sT -sV -oX`, no Npcap/admin assumed) pending NPSL legal review. | XML parsed with XXE disabled; no automatic bundling of Nmap or Npcap. | CT, ST |

### 3.6 Findings and Triage (`SRS-FIND-*`)

| ID | Priority | Requirement | Acceptance Criteria | Verification |
|---|---|---|---|---|
| SRS-FIND-001 | MUST | Normalize scanner results into common **Normalized Findings** representation. | Findings across Inc. A & B share identical mandatory top-level fields. | CT, IT |
| SRS-FIND-002 | MUST | Preserve source tool, rule ID, asset link, source & normalized severity, confidence, proof status, timestamps, and evidence refs. | Source severity preserved alongside normalized severity; not collapsed into one score. | UT, IT |
| SRS-FIND-003 | MUST | Deduplicate via stable fingerprint while retaining all `Source Finding` observations. | Re-running identical scan updates `last_seen` without duplicating open rows. | UT, IT |
| SRS-FIND-004 | MUST | Distinguish `Confirmed`, `Heuristic`, `Informational`, and `Not assessed` proof statuses. | UI/API/report explicitly label alerts as heuristic unless verified. | UT, E2E |
| SRS-FIND-005 | MUST | Support triage statuses: `Open`, `Triaged`, `False Positive`, `Accepted Risk`, `Fixed`, `Reopened`. | Aligned with `SENTINEL_DATA_ARCHITECTURE.md`; invalid transitions rejected and audited. | UT, AT |
| SRS-FIND-006 | SHOULD | Support finding history and repeated-scan diffing. | Shows new, resolved, unchanged, and reopened findings across two scans. | IT, E2E |

### 3.7 Evidence and Reporting (`SRS-EVID-*`, `SRS-REP-*`)

| ID | Priority | Requirement | Acceptance Criteria | Verification |
|---|---|---|---|---|
| SRS-EVID-001 | MUST | Distinguish **Redacted Original-Format Scanner Output**, **Normalized Findings**, and **Optional Encrypted Unredacted Forensic Evidence** (`OFF` by default). | Artifact metadata explicitly records `evidence_tier` and `redaction_status`. | IT, CT |
| SRS-EVID-002 | MUST | Store artifact payloads separately from normalized DB rows outside web root with access controls and retention policy. | DB holds metadata/hash/path pointer; blob resides in controlled non-executable dir. | IT, ST |
| SRS-EVID-003 | MUST | Redacted-only default: redact secrets **before persistent storage** across scanner output, `extracted-results`, structured findings, logs, reports, exceptions, crash reports, diagnostic bundles, and AI prompts. | Canary suite passes across DB, Tier 1 artifact, logs, tracebacks, diagnostic bundle, HTML/JSON reports, and mocked AI payload. | ST |
| SRS-EVID-004 | SHOULD | Compute SHA-256 hash for every stored artifact. | Integrity check detects single-byte modification. | UT, IT |
| SRS-EVID-005 | LATER / Open | Optional encrypted unredacted forensic evidence mode (Tier 3; only if explicitly opted in and approved in `ADR-0007`). | Disabled by default; requires encryption, key mgmt, audit log, and owner approval before build. | ST, MI |
| SRS-EVID-006 | MUST | Handle stdout vs. file-writing scanners safely: prefer bounded in-memory capture; for file-writing scanners use a unique, current-user-DACL, non-executable per-job temp workspace off `C:` with immediate post-ingest deletion and startup crash-recovery purge. | Simulated crash leaves zero unredacted temp files after backend restart; normal run deletes temp file in `finally` block. | IT, ST |
| SRS-REP-001 | SHOULD | Export JSON and HTML reports, plus SARIF/XML where applicable. | Exports validate against format specs and open cleanly offline. | IT, E2E |
| SRS-REP-002 | MUST | Include tool versions, rules/template versions, scan time, scope, isolation status, and limitations in every report. | Report schema test fails if provenance header fields are absent. | CT, AT |

### 3.8 Data and Storage (`SRS-DATA-*`)

| ID | Priority | Requirement | Acceptance Criteria | Verification |
|---|---|---|---|---|
| SRS-DATA-001 | MUST | Relational metadata store with versioned migrations. | Clean init + forward migration succeed on SQLite (local default). | IT |
| SRS-DATA-002 | MUST | Exclude runtime DBs, caches, logs, and artifacts from Git and executable dirs. | Path resolver allows configuring data/cache dirs off `C:`. | UT, MI |
| SRS-DATA-003 | SHOULD | Documented backup/restore preserving DB + artifact hash consistency. | Restored backup passes SHA-256 verification. | IT |
| SRS-DATA-004 | SHOULD | Configurable artifact/cache retention and size caps. | Hitting cap warns or prunes per policy without dangling DB refs. | IT, PT |
| SRS-DATA-005 | SHOULD | Avoid SQLite-only syntax in domain repositories. | Integration suite passes on PostgreSQL in Profile B. | IT |

### 3.9 Interfaces (`SRS-UI-*`, `SRS-CLI-*`, `SRS-API-*`, `SRS-XINT-*`) & AI (`SRS-AI-*`)

| ID | Priority | Requirement | Acceptance Criteria | Verification |
|---|---|---|---|---|
| SRS-UI-001 | MUST | Web UI exposes project, scope, scan, finding, triage, and report workflows. | Primary workflows complete in browser without CLI fallback. | E2E |
| SRS-CLI-001 | MUST | CLI calls the same backend API/services as Web UI (or IPC per `ADR-0003`). | Zero duplicate scanner logic or separate DB in CLI package. | MI, IT |
| SRS-API-001 | MUST | Versioned REST API (`/api/v1/...`) documented via OpenAPI. | OpenAPI spec generated and schema-validated. | AT, CT |
| SRS-XINT-001 | MUST | Jobs and findings created via one interface are discoverable in all others. | CLI-created job visible in Web UI/API with matching ID and findings. | E2E |
| SRS-DESK-001 | LATER | Desktop shell supervises core without duplicating business logic. | Deferred to Stage 5 (`ADR-0009`). | MI |
| SRS-AGENT-001 | LATER | Background agent executes approved jobs under defined identity/policy. | Deferred to Stage 7. | MI |
| SRS-AI-001 | COULD | Optional AI explains findings, summarizes evidence, drafts remediation. | Core works identically with AI disabled. | IT, E2E |
| SRS-AI-002 | MUST (if AI) | AI never solely decides severity, exploitability, or finding closure. | Tagged `AI-Suggested`; cannot auto-close findings. | UT, AT |
| SRS-AI-003 | MUST (if ext AI) | External AI calls opt-in, disclosed, minimal redacted content only. | Blocks external calls unless explicitly enabled; strips secrets. | ST, UT |
| SRS-AI-004 | MUST | AI cannot autonomously launch scans, exploit targets, or modify systems. | Zero tool-call privileges in triage prompts; prompt-injection test fails to trigger action. | ST |

---

## 4. Non-Functional Requirements

### 4.1 Security (`SRS-NFR-SEC-*`)

| ID | Priority | Requirement | Acceptance Criteria | Verification |
|---|---|---|---|---|
| SRS-NFR-SEC-001 | MUST | Bind local API to loopback (`127.0.0.1` / `::1`) by default. | Default startup refuses `0.0.0.0` unless remote auth is explicitly enabled. | ST, IT |
| SRS-NFR-SEC-002 | MUST | Enforce `Host`/`Origin` checks, strict CORS, CSRF protection, **no `localStorage` for sensitive credentials**, and bootstrap-token auth (`ADR-0003` B1/B2 — **unproven until Stage 1 prototype passes review**). | Passes `B1-T1` through `B1-T8` (incl. 10-way concurrent exchange race & multi-instance isolation) and `B2-T1` (ACL/DPAPI check + residual risk doc). | ST, AT |
| SRS-NFR-SEC-003 | MUST | Remote deployments require authn, RBAC, and tenant isolation. | Cross-tenant read/write returns `403/404`. | ST, AT |
| SRS-NFR-SEC-004 | MUST | **Windows Worker Isolation Gate:** Execute Stage 1 matrix `ISO-01..ISO-08` (`SENTINEL_SECURITY_SPECIFICATION.md` §4.2) covering R/W/M/D on DB/config/secrets/user files, Credential Manager & DPAPI, inherited handles/env/temp, child-process limits, network egress, reparse points/symlinks/traversal, crash cleanup, and tool compatibility. Do **not** claim process separation or Job Objects protect Sentinel secrets. | Recorded OS error codes, hashes, and per-tool matrix reviewed by owner. **Blocks Stage 3+ real scanner execution until PASS or explicit owner risk acceptance.** | ST, MI |
| SRS-NFR-SEC-005 | MUST | Treat all inputs, scanner outputs, archives, templates, and plugins as untrusted. | XXE, path traversal, zip-bomb, deep JSON, and CP1252 `0x97` fixtures safely rejected/quarantined. | ST |
| SRS-NFR-SEC-006 | MUST | Apply SSRF and DNS-rebinding defenses at execution and redirect time. | `302` redirect to `169.254.169.254` or `127.0.0.1` (outside local-lab profile) blocked. | ST |

### 4.2 Reliability, Performance, Compatibility, Privacy & Maintainability

| ID | Priority | Requirement | Acceptance Criteria | Verification |
|---|---|---|---|---|
| SRS-NFR-REL-001 | MUST | Quarantine or safely reject malformed scanner output. | Truncated JSONL/XML marks job warning/failed and quarantines file without crash. | IT, ST |
| SRS-NFR-REL-002 | MUST | Recover interrupted jobs to deterministic terminal/resumable state on restart. | Killing core mid-scan leaves job `Interrupted/Failed` post-restart. | IT |
| SRS-NFR-PERF-001 | MUST | Configurable limits for CPU, memory, runtime, concurrency, output size, temp storage. | Exceeding output-byte cap stops ingestion cleanly with explicit error. | PT, ST |
| SRS-NFR-PERF-002 | MUST | Optional/heavy integrations not required for core startup. | Core boots with zero external scanner binaries on `PATH`. | IT |
| SRS-NFR-PERF-003 | SHOULD | Practical operation on `16 GB` RAM Windows 11 workstation `[Assumption]`. | Idle footprint measured in Stage 1 prototype. | PT |
| SRS-NFR-COMP-001 | MUST | Primary target: Windows 11 64-bit without Docker, Npcap, or admin/UAC `[Assumption]`. | Smoke suite passes on non-admin Windows 11 host. | E2E |
| SRS-NFR-COMP-002 | SHOULD | Keep core/domain portable for later Linux/macOS support. | No hard-coded Windows drive letters or shell syntax in domain/application layers. | UT, MI |
| SRS-NFR-PRIV-001 | MUST | Local storage is default; telemetry disabled by default. | Zero outbound telemetry traffic in default local mode. | ST, IT |
| SRS-NFR-USE-001 | SHOULD | Beginner safe presets coexist with expert configuration. | Passive preset needs minimal inputs; advanced view exposes safe adapter flags. | E2E, MI |
| SRS-NFR-USE-002 | MUST | Clearly distinguish scanner observations from verified findings. | Proof-status badge displayed on every finding. | E2E, MI |
| SRS-NFR-MNT-001 | MUST | Version core interfaces, APIs, and adapters. | Breaking changes increment major version with contract checks. | CT, MI |
| SRS-NFR-MNT-002 | MUST | Automated unit, integration, security, and regression tests gate releases. | CI blocks merge on failing tests or unresolved Critical/High defects. | MI |

---

## 5. Requirements Traceability Matrix (RTM Summary)

| PRD Goal | SRS IDs | Architecture Component(s) | Primary Security Controls | Tests | Stage |
|---|---|---|---|---|---|
| PRD-G1 (Workspace) | PROJ-001..006, ASSET-001..004, UI-001, XINT-001 | Experience, API, Projects/Scope, Assets | Local API gate (`ADR-0003`) | AT, IT, E2E | Stage 2 |
| PRD-G2 (Orchestration) | SCAN-001..009, INT-001..007, NUC-001, ZAP-001..002, SEMG-001..002, TRIVY-001, NMAP-001 | Coordinator, Worker Supervisor, Integration Runtime | `shell=False`, Job Object containment + Stage 1 Restricted Token/AppContainer gate | CT, IT, PT, ST | Stages 1, 2, 3 (Inc A), 4 (Inc B), 6 |
| PRD-G3 (Findings & Evidence) | FIND-001..006, EVID-001..005 | Findings, Evidence, Data Layer | Three-tier model, redacted-only default, SHA-256 | UT, IT, CT, ST | Stage 2 |
| PRD-G4 (Repeatability) | SCAN-002, FIND-003..006, REP-001..002 | Findings, Reporting, Persistence | Audit events | UT, IT, E2E | Stages 2–4 |
| PRD-G5 (Safety & Authz) | PROJ-003..005, NUC-002, EVID-003, NFR-SEC-001..006 | Security Layer (Local API, SSRF, Redaction, Isolation) | DNS pinning, redirect check, recursive redaction, bootstrap token | ST, UT, AT | Stages 1, 3, 4 |
| PRD-G6 (Local-first Win) | DATA-001..005, NFR-PERF-001..003, NFR-COMP-001..002 | Infrastructure, Deployment Config | Loopback bind, disk quotas off `C:` | IT, PT, E2E | Stages 1, 2, 5, 7 |
| PRD-G7 (Multi-interface) | UI-001, CLI-001, API-001, XINT-001, DESK-001, AGENT-001 | Experience, REST/OpenAPI | Shared policy enforcement | AT, E2E | Stages 2, 5, 7 |
| PRD-G8 (Extensibility) | INT-001..007, NFR-MNT-001 | Integration Runtime, Contracts | Plugin permission sandbox | CT, ST | Stages 2, 6 |
| PRD-G9 (Optional AI) | AI-001..004 | AI Gateway (optional) | Pre-LLM redaction, no auto-action | ST, UT | Stage 3+ |
| PRD-G10 (OSS / Low cost) | NFR-PRIV-001, NFR-PERF-002 | Licensing & Dependency Policy | Qualified license review & SBOM | MI | Stage 0+ |
