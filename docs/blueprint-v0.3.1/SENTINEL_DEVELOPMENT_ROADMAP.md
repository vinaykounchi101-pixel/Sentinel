# Sentinel — Development Roadmap

**Version:** 0.3.1-proposal  
**Status:** Proposed staged delivery sequence — **NO implementation authorization**  
**Related:** `SENTINEL_SRS.md`, `SENTINEL_ARCHITECTURE_DECISION_RECORDS.md`, `SENTINEL_BLUEPRINT_REVIEW_CHECKLIST.md`

---

## 1. Roadmap Principles

- Approve the blueprint baseline before writing any application code.
- Execute the **Stage 1 Restricted Token / AppContainer feasibility test** and **local API bootstrap-token prototype** *before* exposing real scanners.
- Explicitly distinguish the **first working vertical slice (Stage 2)** from the **intended `0.1.0` dual-domain scope (Stage 3 Increment A + Stage 4 Increment B)**.
- No dates are invented; sequencing reflects technical and approval dependencies.

## 2. Stage Overview, Scope Milestones & Exit Gates

| Stage | Name | Scope Role | Depends On | Primary SRS Gates | Exit Gate / Deliverable |
|---|---|---|---|---|---|
| **Stage 0** | Blueprint Review & Owner Decisions | Gate | v0.3 package | All `P0` decisions | Owner approves baseline docs + `ADR-0001..0005`, `ADR-0010`. **Zero code before this gate.** |
| **Stage 1** | Technical Validation & Isolation Gate | Foundation | Stage 0 | `SRS-NFR-SEC-001..006`, `SRS-SCAN-004..006`, `SRS-EVID-006`, `SRS-DATA-001..002`, `SRS-NFR-COMP-001` | Minimal repo scaffold; CI/lint/type/security checks; **ADR-0003 prototype passing `B1-T1..B1-T8` & `B2-T1`**; **ADR-0004 Job Object containment + `ISO-01..ISO-08` feasibility matrix**; pre-persistence redaction + temp-workspace crash-purge prototype. **Blocks Stage 3+ until owner reviews `ISO-01..ISO-08` evidence.** |
| **Stage 2** | **First Working Vertical Slice** *(NOT full `0.1.0`)* | Vertical Slice | Stage 1 passed | `SRS-PROJ-001..005`, `SRS-ASSET-001..003`, `SRS-SCAN-001..007`, `SRS-FIND-001..005`, `SRS-EVID-001..004`, `SRS-REP-002`, `SRS-UI-001`, `SRS-CLI-001`, `SRS-API-001`, `SRS-XINT-001` | End-to-end flow using a **controlled mock adapter**: API, minimal Web UI, CLI, SQLite, **Tier 1 Redacted Original-Format** + **Tier 2 Normalized Findings**, JSON/HTML reporting. |
| **Stage 3** | **`0.1.0` Increment A — Web / API Security** | Initial Domain A | Stage 2 + **Stage 1 Isolation Gate review** | `SRS-NUC-001..002`, `SRS-ZAP-001..002`, `SRS-INT-001..007`, `SRS-NFR-REL-001..002` | Nuclei (`-duc -ni -ud`, full `extracted-results` redaction) + OWASP ZAP (passive-first, `-Xmx`, CP1252 `0x97`), SSRF/DNS/redirect enforcement, triage UI, localhost regression corpus. *(Optional preview tag if owner chooses.)* |
| **Stage 4** | **`0.1.0` Increment B — Code / Dependency Security** | Initial Domain B (**completes intended `0.1.0`**) | Stage 2 + **Stage 1 Isolation Gate review** | `SRS-SEMG-001..002`, `SRS-TRIVY-001` | Semgrep CE (Sentinel/permissive rules, `pattern`+`taint` line-24 dedup) + optional Trivy (`--skip-check-update`, cache off `C:`), SARIF normalization, rule provenance & license check. |
| **Stage 5** | Interface & Packaging Expansion | Post-`0.1.0` | `0.1.0` (Stages 3–4) | `SRS-DESK-001`, `SRS-DATA-003..004`, `SRS-NFR-USE-001` | CLI parity polish, desktop evaluation (`ADR-0009`), local installer/upgrade/rollback, backup/restore, UX testing. |
| **Stage 6** | Network & Ecosystem Integrations | Expansion | `0.1.0` + Legal review | `SRS-NMAP-001` | Optional Nmap BYO (`-sT -sV -oX`, NPSL respected), BYOK Shodan/Censys, external OpenCTI/MISP/Wazuh/OpenVAS connectors, plugin sandbox (`ADR-0008`). |
| **Stage 7** | Multi-User & Cloud Readiness | Hosted Scale | Stages 3–5 + Remote ADRs + Legal review | `SRS-NFR-SEC-003`, `SRS-DATA-005`, `SRS-AGENT-001` | Authn/RBAC/tenant isolation, PostgreSQL profile, managed worker pool, quotas, cloud DR/observability. |

## 3. Universal Quality Gate (Every Stage)

- RTM updated with actual test IDs and results.
- Automated unit, integration, contract, security, and regression tests pass in CI.
- **Zero** unresolved Critical or High security defects.
- SBOM, dependency, and qualified license/notice review completed for the actual distribution model.
- Documentation, ADRs, isolation disclosures, and migration notes updated.
- Exact tool versions, scope, and evidence hashes recorded; project-owner sign-off obtained.

## 4. Current State & Evidence Caveat

- `[Tested]` Five tools tested locally on `D:\sentinel_lab\`: Nuclei `v3.11.1`, OWASP ZAP `v2.17.1`, Trivy `v0.77.0`, Semgrep `1.190.0` CE, and portable Nmap `7.92` (no Npcap). **Sentinel itself has NOT been implemented.**
- `[Open decision]` Prior v0.1 note of Nmap `7.993` is **not** recorded in `SENTINEL_FINAL_RESEARCH/SOURCE_REGISTER.md` or `HANDS_ON_TESTING_RESULTS.md`. Only `7.92` portable is `[Tested]`. No upgrade or Npcap install is authorized.
