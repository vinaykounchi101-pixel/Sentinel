# Sentinel — Software Requirements Specification (SRS)

**Version:** 0.1-draft  
**Status:** Draft for review; requirements are proposed unless marked mandatory  
**Parent:** `SENTINEL_PRD.md`

## 1. Purpose and conventions

This SRS converts the product direction into testable software requirements. Requirement IDs are stable references for design, implementation and verification.

Priority labels:
- **MUST** — required for a safe, usable initial release.
- **SHOULD** — strongly recommended; may be staged with documented rationale.
- **COULD** — optional or later capability.

The SRS does not authorize implementation. Requirements marked TBD require a project-owner decision or technical design.

## 2. System context

Sentinel consists of:
1. A shared core/control plane.
2. Web, CLI, desktop and API interfaces.
3. Background job orchestration.
4. Isolated scanner workers/adapters.
5. Persistent project, asset, scan, finding and evidence data.
6. Optional AI and external-service connectors.

All interfaces MUST use the same authorization, scope validation, job and findings services rather than implementing independent scanner logic.

## 3. User and operating assumptions

- Initial deployment is a local single-user Windows environment.
- No interactive login screen is required in the initial local mode.
- The local service MUST nevertheless reject unauthorized browser-originated or remote requests.
- Any remotely reachable deployment MUST enable authentication and authorization.
- Scans are permitted only against targets the user owns or is explicitly authorized to assess.
- Third-party scanner binaries may be separately installed or optionally bundled only after license and distribution review.

## 4. Functional requirements

### 4.1 Projects and scope

- **SRS-PROJ-001 (MUST):** The system shall allow a user to create, view, update and archive a project.
- **SRS-PROJ-002 (MUST):** Each assessment shall be associated with a project and an explicit target scope.
- **SRS-PROJ-003 (MUST):** The system shall record the authorization basis or user attestation associated with a scan scope.
- **SRS-PROJ-004 (MUST):** The system shall validate targets before scheduling scanner execution.
- **SRS-PROJ-005 (MUST):** The system shall distinguish explicitly authorized local-lab/private-network profiles from ordinary public-target profiles.
- **SRS-PROJ-006 (SHOULD):** The system should support reusable scope definitions, exclusions and per-project scan policies.

### 4.2 Assets

- **SRS-ASSET-001 (MUST):** The system shall represent discovered assets and associate them with projects.
- **SRS-ASSET-002 (MUST):** Asset types shall be extensible to domains, URLs, hosts, IP addresses, ports, services, repositories, files, packages, containers and cloud resources.
- **SRS-ASSET-003 (MUST):** Asset records shall preserve discovery source and observation time.
- **SRS-ASSET-004 (SHOULD):** The system should correlate observations of the same asset without discarding source-specific identifiers.

### 4.3 Scan orchestration

- **SRS-SCAN-001 (MUST):** The system shall create, queue, start, cancel and report the status of scan jobs.
- **SRS-SCAN-002 (MUST):** A scan job shall record project, scope, profile, adapter, tool version, configuration, start/end times and final status.
- **SRS-SCAN-003 (MUST):** The system shall enforce per-target concurrency, request-rate and execution-time limits.
- **SRS-SCAN-004 (MUST):** Scanner processes shall execute outside the trusted core process with bounded privileges and resources.
- **SRS-SCAN-005 (MUST):** The system shall use argument arrays and safe process APIs; it shall not construct shell command strings from user input.
- **SRS-SCAN-006 (MUST):** The system shall support safe cancellation and cleanup of child processes.
- **SRS-SCAN-007 (MUST):** A scanner crash, malformed output or timeout shall not crash the core service.
- **SRS-SCAN-008 (SHOULD):** The system should support scheduled and recurring scans after safe scheduling controls are implemented.
- **SRS-SCAN-009 (SHOULD):** The system should make scan status and results visible across all supported interfaces.

### 4.4 Scanner integrations

- **SRS-INT-001 (MUST):** Integrations shall implement a versioned adapter contract.
- **SRS-INT-002 (MUST):** Each adapter shall validate supported targets and options before execution.
- **SRS-INT-003 (MUST):** Each adapter shall parse structured output where available and preserve raw artifacts.
- **SRS-INT-004 (MUST):** Each adapter shall identify tool version, rules/templates version where available, exit code and execution metadata.
- **SRS-INT-005 (MUST):** Each adapter shall pass all output through the common redaction pipeline before persistence or downstream use.
- **SRS-INT-006 (SHOULD):** Adapters should support JSON, JSONL, SARIF or XML formats when the tool provides them.
- **SRS-INT-007 (MUST):** Missing tools, incompatible versions and unavailable templates/databases shall produce actionable errors rather than silent success.

### 4.5 Initial integrations

- **SRS-NUC-001 (MUST for proposed web MVP):** Nuclei integration shall use safe, explicitly selected templates and documented update/network behavior.
- **SRS-NUC-002 (MUST):** Nuclei JSONL output shall be redacted across every field, including `extracted-results`.
- **SRS-ZAP-001 (MUST for proposed web MVP):** ZAP shall support a passive-first profile with bounded memory, spider depth and duration.
- **SRS-ZAP-002 (MUST):** ZAP process output shall tolerate Windows encoding variation without crashing result collection.
- **SRS-SEMG-001 (MUST for proposed code MVP):** Semgrep integration shall support controlled rulesets and clearly identify rule provenance and license.
- **SRS-TRIVY-001 (SHOULD):** Trivy shall be optional/on-demand initially and expose cache size/update behavior.
- **SRS-NMAP-001 (LATER):** Nmap shall be an optional external/BYO adapter until licensing and packaging decisions are resolved.

### 4.6 Findings and triage

- **SRS-FIND-001 (MUST):** The system shall normalize scanner results into a common finding representation.
- **SRS-FIND-002 (MUST):** A finding shall retain source tool, source rule ID, asset association, severity, confidence/proof status, timestamps and evidence references where available.
- **SRS-FIND-003 (MUST):** The system shall deduplicate findings using a stable fingerprint while preserving links to all source observations.
- **SRS-FIND-004 (MUST):** The system shall distinguish confirmed, heuristic and informational observations.
- **SRS-FIND-005 (MUST):** Users shall be able to triage findings using statuses such as Open, Triaged, False Positive, Accepted Risk and Fixed.
- **SRS-FIND-006 (SHOULD):** The system should support finding history and repeated-scan comparison.

### 4.7 Evidence and reporting

- **SRS-EVID-001 (MUST):** Evidence shall be associated with the scan and finding that produced it.
- **SRS-EVID-002 (MUST):** Raw artifacts shall be stored separately from normalized records with access controls and retention policy.
- **SRS-EVID-003 (MUST):** Secrets shall be redacted before evidence is persisted, exported, displayed or submitted to AI services, unless a separately approved secure exception exists.
- **SRS-EVID-004 (SHOULD):** Evidence artifacts should be hashed to support integrity checks.
- **SRS-REP-001 (SHOULD):** The system should export reports in JSON and HTML, with SARIF/XML support where applicable.
- **SRS-REP-002 (MUST):** Reports shall identify tool versions, scan time, scope and limitations.

### 4.8 Interfaces

- **SRS-UI-001 (MUST):** The web interface shall expose core project, scope, scan, finding and report workflows.
- **SRS-CLI-001 (MUST):** The CLI shall use the same backend services and data as the web interface.
- **SRS-API-001 (MUST):** The API shall be versioned and documented using an appropriate machine-readable contract such as OpenAPI.
- **SRS-DESK-001 (LATER):** A desktop shell may provide local lifecycle and native integration capabilities without duplicating core business logic.
- **SRS-AGENT-001 (LATER):** A background agent may execute approved jobs under a defined identity and policy.
- **SRS-XINT-001 (MUST):** Jobs and results initiated through one interface shall be discoverable through other enabled interfaces.

### 4.9 AI assistance

- **SRS-AI-001 (COULD):** AI may explain findings, summarize evidence, suggest prioritization and draft remediation guidance.
- **SRS-AI-002 (MUST if AI enabled):** AI shall not be the sole authority for severity, exploitability or closure decisions.
- **SRS-AI-003 (MUST if external AI enabled):** External data transmission shall be opt-in, disclosed and limited to the minimum necessary redacted content.
- **SRS-AI-004 (MUST):** AI shall not autonomously execute scans, exploit targets or modify external systems without explicit human approval.

## 5. Non-functional requirements

### 5.1 Security
- **SRS-NFR-SEC-001 (MUST):** Local API shall bind to loopback by default.
- **SRS-NFR-SEC-002 (MUST):** Local API shall implement origin/Host validation, strict CORS and appropriate CSRF defenses.
- **SRS-NFR-SEC-003 (MUST):** Remote deployments shall require authentication, authorization and tenant isolation.
- **SRS-NFR-SEC-004 (MUST):** Scanner workers shall run least-privileged and resource-bounded.
- **SRS-NFR-SEC-005 (MUST):** Inputs, scanner output, archives, templates and plugin content shall be treated as untrusted.
- **SRS-NFR-SEC-006 (MUST):** SSRF and DNS-rebinding protections shall be applied at execution and redirect time.

### 5.2 Reliability and resilience
- **SRS-NFR-REL-001 (MUST):** Malformed scanner output shall be quarantined or rejected safely.
- **SRS-NFR-REL-002 (MUST):** Interrupted jobs shall have a recoverable terminal or resumable state.
- **SRS-NFR-REL-003 (SHOULD):** Database migrations and backup/restore procedures should be tested.

### 5.3 Performance and resource management
- **SRS-NFR-PERF-001 (MUST):** Jobs shall have configurable limits for CPU, memory, runtime, concurrency, output size and temporary storage.
- **SRS-NFR-PERF-002 (MUST):** Heavy integrations shall be optional and must not be required for core startup.
- **SRS-NFR-PERF-003 (SHOULD):** Initial local deployment should be practical on the documented approximately 16 GB RAM workstation profile.

### 5.4 Privacy and usability
- **SRS-NFR-PRIV-001 (MUST):** Local storage shall be the default.
- **SRS-NFR-PRIV-002 (MUST):** Telemetry shall be disabled by default.
- **SRS-NFR-USE-001 (SHOULD):** Beginner presets and expert configuration should coexist.
- **SRS-NFR-USE-002 (MUST):** The system shall clearly distinguish scanner observations from verified findings.

### 5.5 Maintainability and portability
- **SRS-NFR-MNT-001 (MUST):** Core interfaces and adapters shall be versioned.
- **SRS-NFR-MNT-002 (MUST):** Automated unit, integration, security and regression tests shall gate releases.
- **SRS-NFR-MNT-003 (SHOULD):** Business logic should remain independent of a specific UI framework and deployment target.

## 6. Core use cases

1. Create a project and declare authorized target scope.
2. Validate scope and select a passive web assessment profile.
3. Run Nuclei and ZAP through isolated workers.
4. Normalize, redact, deduplicate and store findings.
5. Review evidence and triage findings in the web UI.
6. Inspect the same job through the CLI/API.
7. Run code/dependency analysis against an authorized local repository.
8. Export a report with provenance and limitations.
9. Cancel a job and verify child processes terminate.
10. Restore project data from a tested backup.

## 7. Verification requirements

Every MUST requirement shall map to one or more automated tests, manual test cases or security test cases. The implementation plan must maintain a requirements traceability matrix with requirement ID, design component, test ID, result and outstanding defect.

## 8. Open SRS decisions

- Exact local API token/bootstrap mechanism.
- Supported authentication provider and RBAC model for remote deployments.
- Exact resource-limit values and concurrency defaults.
- Retention defaults and backup encryption model.
- Exact report formats and import/export scope.
- Supported operating systems and minimum hardware.
- MVP inclusion of both proposed domains.
