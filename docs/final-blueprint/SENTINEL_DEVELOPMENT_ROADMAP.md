# Sentinel — Development Roadmap

**Version:** 0.2-proposal  
**Status:** Proposed staged delivery sequence — **NO implementation authorization**  
**Related:** `SENTINEL_SRS.md`, `SENTINEL_ARCHITECTURE_DECISION_RECORDS.md`, `SENTINEL_BLUEPRINT_REVIEW_CHECKLIST.md`

---

## 1. Roadmap Principles

- Complete and formally approve the blueprint baseline before writing any application code.
- Validate Windows worker isolation and local API security **before** exposing real scanners.
- Deliver small, reviewable vertical slices with automated tests and security gates at every stage.
- Avoid Docker/heavy infrastructure prerequisites for initial local workstation use.
- No dates are invented in this roadmap; timeline depends on owner decisions and capacity.

## 2. Stage Overview & Inter-Stage Dependencies

| Stage | Name | Depends On | Primary SRS Gates | Exit Gate / Deliverable |
|---|---|---|---|---|
| **Stage 0** | Blueprint Review & Owner Decisions | Research package | All `Open decision` items prioritized | Owner explicitly approves baseline docs & key ADRs (`0001–0005`, `0010`). **Zero code before this gate.** |
| **Stage 1** | Technical Validation & Foundation | Stage 0 approval | `SRS-NFR-SEC-001..006`, `SRS-SCAN-004..006`, `SRS-DATA-001..002`, `SRS-NFR-COMP-001` | Repo scaffold (minimal `0.1.0` subset), CI/lint/type/security checks, Windows Job Object + cancel prototype, local API CSRF/Origin/token prototype, redaction canary prototype. |
| **Stage 2** | Core Platform Vertical Slice | Stage 1 passed | `SRS-PROJ-001..005`, `SRS-ASSET-001..003`, `SRS-SCAN-001..007`, `SRS-FIND-001..005`, `SRS-EVID-001..004`, `SRS-REP-002`, `SRS-UI-001`, `SRS-CLI-001`, `SRS-API-001`, `SRS-XINT-001` | End-to-end flow using a **controlled mock adapter** across API, minimal Web UI, CLI, SQLite, redacted evidence store, and JSON/HTML export. |
| **Stage 3** | Web / API Security MVP | Stage 2 passed | `SRS-NUC-001..002`, `SRS-ZAP-001..002`, `SRS-INT-001..007`, `SRS-NFR-REL-001..002` | Nuclei (`-duc -ni -ud`, full `extracted-results` redaction) + OWASP ZAP (passive-first, `-Xmx`, CP1252 `0x97` handling), SSRF/DNS/redirect enforcement, triage UI, benign localhost regression corpus. |
| **Stage 4** | Code & Dependency Security | Stage 2 passed + MVP scope decision | `SRS-SEMG-001..002`, `SRS-TRIVY-001` | Semgrep CE (Sentinel/permissive rules, `pattern`+`taint` dedup) + optional Trivy (`--skip-check-update`, cache off `C:`), SARIF normalization, rule provenance checks. |
| **Stage 5** | Interface & Packaging Expansion | Stage 3 passed | `SRS-DESK-001`, `SRS-DATA-003..004`, `SRS-NFR-USE-001` | CLI parity polish, desktop shell evaluation (Tauri candidate, `ADR-0009`), local installer/upgrade/rollback, backup/restore verification, beginner/expert UX testing. |
| **Stage 6** | Network & Ecosystem Integrations | Stage 3 passed + Licensing review | `SRS-NMAP-001` + integration reviews | Optional Nmap BYO (`-sT -sV -oX`, NPSL respected), BYOK Shodan/Censys, external OpenCTI/MISP/Wazuh/OpenVAS connectors, plugin permission sandbox design (`ADR-0008`). |
| **Stage 7** | Multi-User & Cloud Readiness | Stages 3–5 passed + Remote ADRs | `SRS-NFR-SEC-003`, `SRS-DATA-005`, `SRS-AGENT-001` | Authn/RBAC/tenant isolation, PostgreSQL profile, managed worker pool, quotas, cloud DR/observability, full security assessment. |

## 3. Universal Quality Gate (Every Stage)

- Requirements traceability matrix (`SENTINEL_SRS.md` §6) updated with actual test IDs and results.
- Automated unit, integration, contract, security, and regression tests pass in CI.
- **Zero** unresolved Critical or High security defects.
- SBOM, dependency, and license/notice review completed.
- Documentation, ADRs, and migration notes updated.
- Exact tool versions, test scope, and raw evidence hashes recorded.
- Explicit project-owner sign-off before advancing to the next major stage.

## 4. Current State & Evidence Caveat

- `[Tested]` Five tools were tested locally on `D:\sentinel_lab\`: Nuclei `v3.11.1`, OWASP ZAP `v2.17.1`, Trivy `v0.77.0`, Semgrep `1.190.0` CE, and portable Nmap `7.92` (no Npcap). **Sentinel itself has NOT been implemented.**
- `[Open decision]` Prior v0.1 draft docs noted Nmap `7.993` as a newer official release; `7.993` is **not** documented in `SENTINEL_FINAL_RESEARCH/SOURCE_REGISTER.md` or `HANDS_ON_TESTING_RESULTS.md`. Only `7.92` portable is `[Tested]`. No upgrade or Npcap install is authorized.

## 5. Open Roadmap Decisions

`[Open decision]` Stage 3 + Stage 4 combined vs. sequential MVP release; interactive HTTP Repeater/OAST placement; desktop shell timing; release cadence; supported OS rollout order; cloud readiness timing.
