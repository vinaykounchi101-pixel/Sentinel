# Sentinel — Blueprint Cross-Document Consistency Review Report (v0.2-proposal)

**Date:** 2026-12-23  
**Reviewed Package:** `docs/final-blueprint/` (13 Markdown deliverables, `v0.2-proposal`)  
**Comparison Sources:** `docs/foundational-specifications/` (`v0.1-draft`), `SENTINEL_FINAL_RESEARCH/` (2026-12-21)  
**Status:** Independent cross-document audit — **NOT implementation authorization**

---

## 1. Cross-Document Consistency Matrix

| Check | Result | Assessment |
|---|---|---|
| **PRD vs. SRS** | **PASS (with open decisions noted)** | All 10 PRD goals (`PRD-G1..G10`) map directly to SRS requirement groups and appear in `SENTINEL_SRS.md` §6 RTM. MVP scope (`Web/API` vs. `Web/API + Code`) and HTTP Repeater remain explicitly flagged `[Open decision]` in both. |
| **SRS vs. Architecture** | **PASS** | Every SRS requirement group maps to an explicit component in `SENTINEL_ARCHITECTURE.md` §3 with responsibility, interface, data ownership, security boundary, failure behavior, test approach, and status. |
| **Architecture vs. Project Structure** | **PASS** | Resolved v0.1 mismatches: `backend/src/sentinel/ai/` added (optional/later), `plugins/` added (Stage 6+), and `backend/src/sentinel/workers/` (control-plane supervisor) cleanly separated from `workers/scanner_worker/` (isolated runtime entrypoint). |
| **Architecture vs. Deployment Profiles** | **PASS** | Profiles A (Local Windows, no Docker/Npcap/admin), B (Self-hosted, PostgreSQL/RBAC), and C (Cloud, multi-tenant) reuse the exact same modular-monolith + worker architecture. Measured MB vs. binary GiB / decimal GB units clarified. |
| **Security Spec vs. Every Architecture Component** | **PASS** | Trust Boundaries `TB-1..TB-8` and Threats `T-01..T-10` map explicitly to every component in `SENTINEL_ARCHITECTURE.md` §3, including honest Windows single-user residual risk analysis. |
| **Data Architecture vs. Finding / Evidence / Audit** | **PASS** | Finding statuses aligned (`Open`, `Triaged`, `False Positive`, `Accepted Risk`, `Fixed`, `Reopened` in both SRS `SRS-FIND-005` and Data Arch §3). Semgrep `pattern`+`taint` line-24 dedup addressed via `Source Finding` replay model. Default redacted-only storage aligned. |
| **Integration Spec vs. Actual Tool Research** | **PASS** | All 5 `[Tested]` tools carry exact verified versions, checksums, sizes, runtimes, flags (`-duc -ni -ud`, `--skip-check-update`, `-Xmx1g`, `-sT -sV -oX`), and operational hazards (`extracted-results` cookie leak, CP1252 `0x97`, Semgrep line-24 double-fire). Unverified v0.1 note (`Nmap 7.993`) is explicitly qualified. |
| **Licensing Strategy vs. Integration & Distribution** | **PASS** | Restrictive licenses (`Semgrep Rules License v1.0`, `Nmap NPSL`, `Npcap proprietary`, `MISP AGPLv3`, `OpenVAS GPLv2+/AGPLv3`, `Wazuh GPLv2`, `Security Onion ELv2`) are explicitly matched to non-bundled/BYO/external patterns with legal-review gates. |
| **Roadmap vs. Dependencies & Acceptance Criteria** | **PASS** | Stages 0–7 carry explicit inter-stage dependencies, SRS requirement ID gate lists, and universal quality gates. Zero invented dates. |
| **ADRs vs. Agreed vs. Open Decisions** | **PASS** | `ADR-0001..0010` explicitly mark zero ADRs as Final/Approved for coding; Agreed Directions, Proposed Recommendations, and Open Decisions are clearly separated. |

---

## 2. Findings Table (Residual Risks, Open Items & Audit Trace)

| ID | Severity | Document Reference(s) | Explanation | Proposed Correction / Action |
|---|---|---|---|---|
| **BR-01** | **High** | `ADR-0003`, `SENTINEL_SECURITY_SPECIFICATION.md` §5 | Exact local API bootstrap token mechanism for no-login single-user mode is designed conceptually but **not yet selected or prototyped**. | Owner selects mechanism in Stage 0; prototype and test CSRF/Origin/DNS-rebinding in Stage 1 before any scanner exposure. |
| **BR-02** | **High** | `ADR-0004`, `SENTINEL_SECURITY_SPECIFICATION.md` §4 | Non-admin Windows subprocess isolation (Job Objects) still shares the user SID without Restricted Tokens/AppContainer or a VM/container. | Prototype Windows Job Objects + evaluate Restricted Token feasibility in Stage 1; keep MVP restricted to trusted first-party adapters. |
| **BR-03** | **High** | `ADR-0010`, `SENTINEL_LICENSING_STRATEGY.md` §3–§4 | Sentinel core license is unselected, and third-party license assessments are research-observed (not legal advice). | Select core license in Stage 0; obtain qualified legal counsel review before public redistribution, bundling, or commercialization. |
| **BR-04** | **Medium** | `SENTINEL_PRD.md` §7.1, `SENTINEL_DEVELOPMENT_ROADMAP.md` §2 | MVP scope boundary (`Web/API` only vs. `Web/API + Code/Dependency` vs. interactive HTTP Workbench) remains open. | Owner decides in Stage 0 using `SENTINEL_BLUEPRINT_REVIEW_CHECKLIST.md`. |
| **BR-05** | **Medium** | `SENTINEL_SRS.md` §7, `SENTINEL_DATA_ARCHITECTURE.md` §11 | Numerical performance/resource limits, retention defaults, physical table schema, and optional encrypted unredacted evidence mode are TBD. | Finalize numerical defaults using Stage 1 prototype measurements; keep default storage redacted-only. |
| **BR-06** | **Low** | `README.md`, `SENTINEL_INTEGRATION_SPECIFICATION.md` §3, `SENTINEL_DEVELOPMENT_ROADMAP.md` §4 | Prior v0.1 draft docs mentioned Nmap `7.993`, which is not recorded in `SENTINEL_FINAL_RESEARCH/SOURCE_REGISTER.md` or `HANDS_ON_TESTING_RESULTS.md`. | Kept explicitly labeled as unverified external note; only `7.92` portable is treated as `[Tested]`. Verify officially only if Nmap work is approved in Stage 6. |
| **BR-07** | **Informational** | Workspace root | `SENTINEL_FOUNDATIONAL_DOCUMENTATION_v0.1_DRAFT_WITH_STRUCTURE (1).zip` carries a ` (1)` suffix, and `SENTINEL_FINAL_RESEARCH.zip` / `SENTINEL_COMPETITOR_RESEARCH.zip` exist only as extracted folders in the root. | Preserved unmodified as received; recorded accurately for audit provenance. |

---

## 3. Audit Conclusion

The `v0.2-proposal` 13-document blueprint resolves all structural, traceability, evidence-tagging, and alignment defects identified in the `v0.1-draft` review (`docs/SENTINEL_DOCUMENTATION_REVIEW.md`).

All remaining High/Medium items (`BR-01` through `BR-05`) are **genuine project-owner decisions or Stage 1 prototype validations** — they are intentionally surfaced rather than silently assumed.

**Recommendation:** Ready for **project-owner review and Stage 0 sign-off** via `SENTINEL_BLUEPRINT_REVIEW_CHECKLIST.md`. **Do NOT start implementation until explicit approval is granted.**
