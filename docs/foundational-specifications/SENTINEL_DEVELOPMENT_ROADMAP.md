# Sentinel — Development Roadmap

**Version:** 0.1-draft | **Status:** Proposed sequence; no implementation authorization

## 1. Roadmap principles

- Complete and approve the foundational documents before implementation.
- Build the smallest useful product slice with security controls included from day one.
- Validate architecture and Windows isolation feasibility early.
- Integrate proven tools; build the unified workflow and security controls internally.
- Avoid heavyweight infrastructure until usage justifies it.
- Deliver in reviewable increments with tests and evidence.
- Do not make irreversible system changes or incur costs without approval.

## 2. Stage 0 — Specification and owner decisions

Deliverables:
- Review and approve PRD and SRS.
- Review architecture, security, data, integration, deployment and licensing specifications.
- Decide core license and initial release scope.
- Resolve local API bootstrap/authentication design.
- Define the MVP acceptance criteria and supported environment.
- Create a requirements traceability matrix and initial risk register.

**Exit gate:** Project owner explicitly approves the baseline specifications. No code is authorized before this gate.

## 3. Stage 1 — Technical validation and foundation

Proposed activities:
- Establish repository structure, contribution rules and development environment.
- Create ADRs for stack, database, API, packaging and worker isolation.
- Prototype local API security and browser-origin defenses.
- Prototype isolated worker execution and process-tree cancellation on Windows.
- Validate artifact storage, secret redaction and output parsing.
- Establish CI, dependency scanning, tests, formatting and type checks.

**Exit gate:** Security architecture prototypes pass defined tests; no scanner integration is exposed to users yet.

## 4. Stage 2 — Core platform vertical slice

- Projects and authorized scope.
- Asset model and initial asset inventory.
- Scan job lifecycle and job status.
- Adapter contract and worker supervisor.
- Finding normalization, provenance and deduplication.
- Redacted evidence store and audit events.
- Minimal web UI and CLI using the same API/core.
- JSON/HTML reporting.

**Exit gate:** End-to-end workflow works with a controlled mock adapter and security regression tests.

## 5. Stage 3 — Web/API security MVP

- Nuclei adapter with reviewed templates and output redaction.
- OWASP ZAP passive-first adapter with resource limits.
- Target scope/SSRF/DNS/redirect policy enforcement.
- Safe scan profiles and explicit active-scan approval.
- Findings triage and report workflow.
- Controlled local test lab and regression corpus.

**Exit gate:** All relevant SRS MUST requirements and security tests pass; evidence of safe behavior is reviewed.

## 6. Stage 4 — Code and dependency security

- Semgrep adapter with Sentinel-authored/permissive rules.
- Trivy optional adapter with cache controls.
- Repository/file/package asset relationships.
- SARIF and dependency finding normalization.
- Secret detection and redaction validation.

**Exit gate:** Rule provenance and licensing documented; output and secrets tests pass.

## 7. Stage 5 — Interface and packaging expansion

- Improve CLI parity.
- Evaluate desktop packaging (Tauri or alternative).
- Local installer and upgrade/rollback process.
- Backup/restore and retention.
- User experience testing for beginner and expert workflows.

## 8. Stage 6 — Network and ecosystem integrations

- Nmap BYO adapter after licensing review.
- Optional Shodan/Censys BYOK connectors.
- OpenCTI/MISP threat-intelligence connectors.
- Wazuh/Security Onion alert ingestion.
- OpenVAS/GVM connector.
- Plugin permission model and compatibility framework.

Each integration is separately prioritized by user value, licensing, security, maintenance and infrastructure cost.

## 9. Stage 7 — Multi-user and cloud readiness

- Authentication, RBAC and tenant isolation.
- PostgreSQL deployment profile.
- Worker pool and queue evolution.
- Cloud security, quotas, observability, data residency and disaster recovery.
- Security assessment and operational readiness review.

## 10. Quality gates for every stage

- Requirements traceability updated.
- Unit, integration, end-to-end and regression tests pass.
- Security tests cover new trust boundaries.
- No unresolved critical/high security defect.
- Dependency/license review complete.
- Documentation and migration notes updated.
- Tool versions, test scope and evidence recorded.
- Project owner approval obtained at defined milestone boundaries.

## 11. Current state

Research is substantially complete. Five tools were installed and tested locally: Nuclei v3.11.1, OWASP ZAP v2.17.1, Trivy v0.77.0, Semgrep 1.190.0 CE and portable Nmap 7.92. Sentinel itself has not been implemented.

The research archive notes that the tested Nmap version was 7.92, while 7.993 was identified as a newer official release in the subsequent review. The portable 7.92 test remains valid evidence, but documentation must not call it current. Do not install 7.993 or Npcap without separate approval.

## 12. Roadmap decisions still open

MVP domain sequencing, whether interactive HTTP Repeater/OAST belongs in the first release, exact milestones, release cadence, team capacity, supported platforms and cloud timing remain open. No dates are invented in this roadmap.
