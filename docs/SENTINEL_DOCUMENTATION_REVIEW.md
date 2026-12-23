# Sentinel — Foundational Documentation Review Report (v0.1-draft)

**Date:** 2026-12-23  
**Reviewed Package:** `SENTINEL_FOUNDATIONAL_DOCUMENTATION_v0.1_DRAFT_WITH_STRUCTURE (1).zip`  
**Extracted Location:** `docs/foundational-specifications/`  
**Supporting Research Source:** `SENTINEL_FINAL_RESEARCH/` (extracted directory present in workspace)  
**Reviewer Status:** Documentation audit only — **no implementation started or authorized**

---

## 1. Archive Integrity and Extraction Result

| Check | Result | Details |
|---|---|---|
| Archive located | **PASS (with filename note)** | Found in project root as `SENTINEL_FOUNDATIONAL_DOCUMENTATION_v0.1_DRAFT_WITH_STRUCTURE (1).zip` (`37,406` bytes). Expected prompt name omitted ` (1)`. Original file preserved unmodified. |
| SHA-256 baseline | **RECORDED** | `FCBCD08A2BCEEADCC568DF237AE75412699A9372C1530F3C8C15260F43CA6316` |
| ZIP readability & CRC/stream check | **PASS** | All `11` entries opened and decompressed cleanly with exact byte count match and zero errors. |
| Extraction target | **PASS** | Extracted flat into `docs/foundational-specifications/`. All `11` Markdown files present, readable, and non-empty. |
| Original archive preservation | **PASS** | Original ZIP untouched in project root. Existing `SENTINEL_FINAL_RESEARCH/` and `SENTINEL_COMPETITOR_RESEARCH/` directories untouched. |
| Related research archive note | **INFO** | `SENTINEL_FINAL_RESEARCH.zip` and `SENTINEL_COMPETITOR_RESEARCH.zip` referenced in docs are **not** present as `.zip` files in the project root; their extracted directories (`SENTINEL_FINAL_RESEARCH/`, `SENTINEL_COMPETITOR_RESEARCH/`) are present and were inspected directly. |

---

## 2. Documents Found in v0.1-draft Archive

All 11 expected Markdown documents were present inside `SENTINEL_FOUNDATIONAL_DOCUMENTATION/` in the archive and extracted to `docs/foundational-specifications/`:

| # | Filename | Size (bytes) | Lines | Status |
|---|---|---|---|---|
| 1 | `README.md` | 2,780 | 45 | Readable, non-empty (incomplete index — see F-003) |
| 2 | `SENTINEL_PRD.md` | 9,025 | 152 | Readable, non-empty |
| 3 | `SENTINEL_SRS.md` | 12,387 | 179 | Readable, non-empty |
| 4 | `SENTINEL_ARCHITECTURE.md` | 6,888 | 121 | Readable, non-empty |
| 5 | `SENTINEL_SECURITY_SPECIFICATION.md` | 8,280 | 149 | Readable, non-empty |
| 6 | `SENTINEL_DATA_ARCHITECTURE.md` | 6,302 | 121 | Readable, non-empty |
| 7 | `SENTINEL_INTEGRATION_SPECIFICATION.md` | 5,816 | 112 | Readable, non-empty |
| 8 | `SENTINEL_DEPLOYMENT_ARCHITECTURE.md` | 4,335 | 90 | Readable, non-empty |
| 9 | `SENTINEL_LICENSING_STRATEGY.md` | 4,739 | 82 | Readable, non-empty |
| 10 | `SENTINEL_DEVELOPMENT_ROADMAP.md` | 5,398 | 119 | Readable, non-empty |
| 11 | `SENTINEL_PROJECT_STRUCTURE.md` | 20,694 | 449 | Readable, non-empty |

---

## 3. Documentation Completeness Assessment

The v0.1-draft suite is well-structured, disciplined about avoiding premature implementation, and captures the strategic direction accurately. However, it is **not yet implementation-planning ready** because of missing deliverables, missing testable acceptance criteria, missing evidence-status tagging, and unaddressed cross-document gaps.

| Area | Completeness | Summary |
|---|---|---|
| Product Vision & Scope (`PRD`) | **Good (Draft)** | Clear boundaries, non-goals, and open decisions. Needs evidence tags and explicit Phase 1 wedge tie-in. |
| Software Requirements (`SRS`) | **Partial** | Good ID taxonomy and MUST/SHOULD/COULD labels, but lacks Acceptance Criteria, Verification Methods, Compatibility requirements, `SRS-DATA-*` IDs, and a Requirements Traceability Matrix (RTM). |
| Technical Architecture | **Partial** | Logical components and modular monolith direction are sound, but lacks per-component contracts (data ownership, failure behavior, testing approach, initial vs. future status). |
| Security Specification | **Partial** | Strong mandatory principles (SSRF, redaction, local API protection), but lacks a structured Threat Register with prerequisites, residual risk, and explicit Windows single-user isolation feasibility analysis. |
| Data Architecture | **Good (Conceptual)** | Well-defined conceptual entities and separation of raw vs. redacted evidence. Status enum mismatch with SRS (`Reopened`). |
| Integration Specification | **Good (Draft)** | Captures the 5 tested tools and key caveats, but omits several hands-on flags/quirks verified in `HANDS_ON_TESTING_RESULTS.md`. |
| Deployment Architecture | **Good (Draft)** | Correctly models Local / Self-hosted / Cloud profiles and host constraints. Needs explicit GiB/GB clarity and no-Docker/no-Npcap/no-admin constraints. |
| Licensing Strategy | **Good (Draft)** | Accurately distinguishes tool licenses and explicitly flags that this is not legal advice. Needs formal legal review gate before bundling/SaaS. |
| Development Roadmap | **Partial** | Logical stages, but lacks explicit inter-stage dependencies, SRS-linked exit criteria, and measurable acceptance gates. |
| Project Structure | **Good (Draft)** | Detailed and well-reasoned; has minor alignment gaps with Architecture (`ai/` gateway, `workers/` duplication). |
| ADRs (`SENTINEL_ARCHITECTURE_DECISION_RECORDS.md`) | **Missing** | Referenced in `SENTINEL_ARCHITECTURE.md` and `SENTINEL_PROJECT_STRUCTURE.md` §10, but no ADR document exists in the v0.1-draft archive. |
| Blueprint Review Checklist | **Missing** | Not included in the v0.1-draft archive. |

---

## 4. Cross-Document Consistency Assessment

- **PRD vs. SRS:** Consistent on core direction (local-first, no interactive login initially, mandatory local API security, open-source core, AI advisory only). Gap: SRS lacks explicit IDs for some PRD goals (e.g., beginner-vs-expert presets only `SHOULD`, no `SRS-DATA-*` requirements for backup/retention).
- **SRS vs. Architecture:** Mostly consistent. Architecture mentions `AI Gateway` and `Risk` as distinct modules, while SRS treats risk scoring implicitly and AI as `COULD`.
- **Architecture vs. Project Structure:** Two concrete mismatches: `AI Gateway` is listed as a logical component in `SENTINEL_ARCHITECTURE.md` §2/§4 but has no dedicated module directory in `SENTINEL_PROJECT_STRUCTURE.md`; and `workers/` appears both at the repo root (`workers/scanner_worker/`) and inside `backend/src/sentinel/workers/` without clarifying exact runtime packaging boundaries.
- **Data Architecture vs. SRS:** `SENTINEL_DATA_ARCHITECTURE.md` §3 lists finding statuses including `Reopened`, whereas `SENTINEL_SRS.md` (`SRS-FIND-005`) omits `Reopened`.
- **Integration Spec vs. Research Evidence:** Several concrete, tested findings from `SENTINEL_FINAL_RESEARCH/HANDS_ON_TESTING_RESULTS.md` are missing or softened in `SENTINEL_INTEGRATION_SPECIFICATION.md`: Nuclei `-duc -ni -ud` flags (prevented 60s hang), Trivy `--skip-check-update` (vs. `--skip-check-bundle-update`), Semgrep `pattern`+`taint` duplicate firing on line 24 (`eval(user_expr)`), and ZAP's exact Python mitigation (`encoding="utf-8", errors="replace"`).
- **README vs. Archive Contents:** `README.md` lists only 9 documents and omits `SENTINEL_PROJECT_STRUCTURE.md`.
- **Archive Filename vs. Expected Name:** On-disk ZIP has ` (1)` suffix (`SENTINEL_FOUNDATIONAL_DOCUMENTATION_v0.1_DRAFT_WITH_STRUCTURE (1).zip`).

---

## 5. Findings Register

| ID | Severity | Affected Document(s) | Explanation | Impact | Proposed Resolution |
|---|---|---|---|---|---|
| **F-001** | **High** | `SENTINEL_SRS.md` (All sections) | Requirements lack per-item Acceptance Criteria, Verification Methods, and a Requirements Traceability Matrix linking PRD ↔ SRS ↔ Architecture ↔ Security ↔ Tests ↔ Roadmap. | Requirements cannot be objectively verified or used to gate implementation milestones. | Add Acceptance Criteria, Verification Methods, `SRS-DATA-*`, `SRS-COMP-*`, and a full RTM table. |
| **F-002** | **High** | `SENTINEL_SECURITY_SPECIFICATION.md` (§2, §6, §12) | Lacks a structured Threat Register (scenario, affected component, prerequisites, impact, mitigation, residual risk, test) and an explicit Windows single-user isolation feasibility analysis (no Docker, no Npcap, no admin/UAC). | Local Windows worker isolation and local API threat model remain too abstract to engineer safely. | Add a structured Threat Register and dedicated Windows Single-User Security Analysis section. |
| **F-003** | **High** | Missing deliverable (`SENTINEL_ARCHITECTURE_DECISION_RECORDS.md`) | `SENTINEL_ARCHITECTURE.md` and `SENTINEL_PROJECT_STRUCTURE.md` §10 require ADRs before implementation, but no ADR document exists in the v0.1-draft archive. | Candidate technologies and security mechanisms could be silently treated as approved decisions. | Author `SENTINEL_ARCHITECTURE_DECISION_RECORDS.md` distinguishing Agreed Direction, Proposed Option, and Open Decision. |
| **F-004** | **High** | `SENTINEL_ARCHITECTURE.md` (§2, §4) | Major components lack explicit per-component definitions for Responsibility, Interfaces/Dependencies, Data Ownership, Security Boundaries, Failure Behavior, Testing Approach, and Initial vs. Future status. | Ambiguous ownership and boundary drift risk during implementation. | Add a complete Component Matrix covering every major architectural component. |
| **F-005** | **Medium** | `SENTINEL_ARCHITECTURE.md` vs. `SENTINEL_PROJECT_STRUCTURE.md` (§3, §4) | `AI Gateway` has no corresponding module directory under `backend/src/sentinel/`, and `workers/` appears both at root (`workers/scanner_worker/`) and inside `backend/src/sentinel/workers/`. | Confusion over where AI orchestration and worker runtime code belong. | Add `backend/src/sentinel/ai/` (later/optional) and explicitly separate control-plane `workers/` supervisor from standalone `workers/scanner_worker/` entry point. |
| **F-006** | **Medium** | `SENTINEL_INTEGRATION_SPECIFICATION.md` (§4) vs. `HANDS_ON_TESTING_RESULTS.md` | Omits specific verified operational flags/quirks: Nuclei `-duc -ni -ud`, Trivy `--skip-check-update` (not `--skip-check-bundle-update`), Semgrep `pattern`+`taint` duplicate line-24 finding requiring dedup, and ZAP `encoding="utf-8", errors="replace"`. | Implementers could hit already-discovered hangs, CLI flag errors, duplicate alerts, or stdout decode crashes. | Document all verified operational flags, versions, checksums, and quirks directly in the tool matrix. |
| **F-007** | **Medium** | All v0.1-draft documents | Statements are not consistently tagged with evidence level (**Tested**, **Documented**, **Recommended**, **Assumption**, **Open decision**). | Risk of confusing recommendations or assumptions with tested research facts. | Add a standardized Evidence Legend and tag key statements across all deliverables. |
| **F-008** | **Medium** | `SENTINEL_DATA_ARCHITECTURE.md` (§3) vs. `SENTINEL_SRS.md` (`SRS-FIND-005`) | Finding status enum includes `Reopened` in Data Architecture but omits it in SRS. | Schema/API/UI state-machine mismatch. | Align both documents to include `Reopened` (or document exclusion rationale). |
| **F-009** | **Medium** | `SENTINEL_DEVELOPMENT_ROADMAP.md` (§2–§9) | Stages lack explicit inter-stage dependency references, SRS requirement ID gate mappings, and concrete exit evidence criteria. | Unclear prerequisites before starting later stages (e.g., licensing review before Nmap, Stage 1 isolation before Stage 3 scanners). | Add a dependency matrix and explicit SRS-linked exit gates for Stages 0–7. |
| **F-010** | **Low** | `README.md` (Documents list) | Lists only 9 of the 11 files in the archive, omitting `SENTINEL_PROJECT_STRUCTURE.md`. | Readers navigating from `README.md` may miss the project structure specification. | Update `README.md` to index every document in the package. |
| **F-011** | **Low** | `SENTINEL_DEPLOYMENT_ARCHITECTURE.md` (§5) vs. `HARDWARE_AND_DEPLOYMENT_REQUIREMENTS.md` | Minor unit inconsistency: `~3.75 GB` vs. `3,745.56 MB` (`~3.66 GiB`) and `1.93 GB` vs. `1,925.76 MB` (`~1.88 GiB`) due to decimal GB vs. binary GiB. | Minor confusion in disk budget checks. | Report exact measured MB alongside decimal GB / binary GiB clarification. |
| **F-012** | **Low** | `README.md` & `SENTINEL_DEVELOPMENT_ROADMAP.md` (§11) | References Nmap `7.993` as a newer official release found in "subsequent review," which does not appear in `SENTINEL_FINAL_RESEARCH/SOURCE_REGISTER.md` or `HANDS_ON_TESTING_RESULTS.md`. | Could be mistaken for locally verified evidence. | Clearly mark `7.993` as unverified external note not present in the local research archive; keep `7.92` portable as the only tested version. |
| **F-013** | **Informational** | Project root archive filename | Archive is named `SENTINEL_FOUNDATIONAL_DOCUMENTATION_v0.1_DRAFT_WITH_STRUCTURE (1).zip` rather than without ` (1)`. Also `SENTINEL_FINAL_RESEARCH.zip` and `SENTINEL_COMPETITOR_RESEARCH.zip` exist only as extracted folders in the workspace root. | Reference mismatch only; archive integrity is unaffected. | Preserve original filename unmodified; record exact filename and SHA-256 in review records. |
| **F-014** | **Informational** | `SENTINEL_LICENSING_STRATEGY.md` (§4) | Licensing table matches `LICENSING_AND_COMMERCIAL_CONSIDERATIONS.md`, but requires qualified legal counsel verification before redistribution, bundling, or SaaS offering. | Non-technical compliance risk if skipped. | Keep explicit legal-review gate before any public redistribution or commercial launch. |

---

## 6. Security and Safety Concerns Highlighted

1. **Local API Exposure Without Login:** Agreed direction is no interactive login screen in local single-user mode, which creates a high-value SSRF/CSRF/DNS-rebinding surface from hostile browser tabs unless strict loopback binding, `Host`/`Origin` checks, strict CORS, CSRF tokens, and a non-browser-readable local bootstrap token are implemented and verified.
2. **Windows Process Isolation Feasibility:** Without Docker or Administrator privileges, OS-level containerization is not assumed. Windows Job Objects (memory/process-tree termination), restricted working directories, least-privilege environment stripping, `shell=False`, and bounded stdout/stderr parsing must be prototyped in Stage 1 and documented honestly as residual risk compared to VM/container isolation.
3. **Nuclei `extracted-results` Secret Leakage (Tested):** Verified in local lab testing — cookie redacted in `response` but leaked in `extracted-results`. Central field-recursive redaction is mandatory before persistence, UI rendering, export, or LLM calls.
4. **Prompt Injection via Target Responses:** Scanned HTTP responses, headers, HTML comments, and repository files are untrusted input and must be isolated as quoted data before optional AI processing.

---

## 7. Licensing and Integration Questions Requiring Verification

- **Core License Selection:** MIT vs. Apache 2.0 vs. open-core / DCO / CLA policy (not yet selected).
- **Semgrep Registry Rules (`p/...`):** Engine is LGPL-2.1; registry rules carry Semgrep Rules License v1.0 restrictions (no commercial/SaaS resale). Confirm rule-authoring and bundling boundary with legal counsel.
- **Nmap & Npcap:** Nmap uses NPSL (OEM license required for proprietary embedding); Npcap is proprietary freeware. Keep Nmap BYO external CLI unless OEM licensing is approved.
- **Deferred Copyleft / Source-Available Tools:** MISP (AGPLv3), OpenVAS/GVM (GPLv2+/AGPLv3), Wazuh (GPLv2 manager/agent + Apache 2.0 components), Security Onion 2.4 (ELv2 — restricts SaaS/MSP hosting). All require legal review prior to any embedding or hosted integration.

---

## 8. Recommended Corrections (Document & Section References)

1. `README.md` — Index all documents in the package (fixing F-010) and include an Evidence Status Legend (fixing F-007).
2. `SENTINEL_SRS.md` — Add Acceptance Criteria, Verification Methods, `SRS-DATA-*`, `SRS-COMP-*`, align `Reopened` status (F-008), and add full Requirements Traceability Matrix (F-001).
3. `SENTINEL_ARCHITECTURE.md` — Add per-component contract matrix covering Responsibility, Interfaces/Dependencies, Data Ownership, Security Boundaries, Failure Behavior, Testing Approach, and Initial vs. Future status (F-004).
4. `SENTINEL_SECURITY_SPECIFICATION.md` — Add structured Threat Register and Windows Single-User Isolation Analysis (F-002).
5. `SENTINEL_INTEGRATION_SPECIFICATION.md` — Add complete per-tool matrix carrying all verified flags, quirks, checksums, and output formats from `HANDS_ON_TESTING_RESULTS.md` (F-006).
6. `SENTINEL_PROJECT_STRUCTURE.md` — Add optional/later `backend/src/sentinel/ai/` and clarify control-plane `workers/` vs. `workers/scanner_worker/` (F-005).
7. `SENTINEL_DEVELOPMENT_ROADMAP.md` — Add explicit inter-stage dependencies, SRS-linked exit gates, and qualify Nmap `7.993` note (F-009, F-012).
8. `SENTINEL_DEPLOYMENT_ARCHITECTURE.md` — Clarify MB vs. decimal GB / binary GiB measurements (F-011).
9. New Document: `SENTINEL_ARCHITECTURE_DECISION_RECORDS.md` — Provide formal ADRs (F-003).
10. New Document: `SENTINEL_BLUEPRINT_REVIEW_CHECKLIST.md` — Provide structured owner review checklist.

---

## 9. Decisions Requiring Project-Owner Approval

1. **Core Open-Source License** (MIT vs. Apache 2.0 vs. other) and contribution policy (DCO/CLA).
2. **MVP Scope Boundary** — Automated Web/API Assessment (Nuclei + ZAP) only vs. bundled with Code/Dependency (Semgrep + Trivy) vs. Interactive HTTP Workbench.
3. **Local API Authentication / Bootstrap Mechanism** for no-login single-user Windows mode.
4. **Windows Worker Isolation Approach** (Job Objects + restricted process vs. optional WSL2/container profile).
5. **Candidate Technology Stack ADRs** (Python/FastAPI, Next.js/React/Tailwind, SQLite/PostgreSQL, Tauri desktop).
6. **Evidence Retention & Optional Unredacted Mode** (default redacted-only vs. encrypted opt-in raw evidence).
7. **Supported OS & Minimum Hardware Policy** (Windows 11 primary, Linux/macOS timing).
8. **Commercial Feature Boundary** (if any) and legal review timing for Nmap/Semgrep rules/deferred tools.

---

## 10. Final Recommendation

**Recommendation: NOT YET READY for implementation planning using v0.1-draft alone; READY for owner review via the upgraded v0.2-proposal blueprint.**

The v0.1-draft foundational set provides a strong strategic foundation with zero critical contradictions in product vision, security posture, or licensing awareness. However, before authorizing implementation planning, the project owner should review the upgraded 13-document proposal package (prepared separately in `docs/final-blueprint/` without overwriting v0.1-draft) and formally approve the prioritized open decisions listed above.
