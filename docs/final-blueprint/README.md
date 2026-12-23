# Sentinel — Final Blueprint Documentation Package (Index)

**Version:** 0.2-proposal  
**Status:** Complete blueprint proposal for project-owner review — **NOT implementation authorization**  
**Date:** 2026-12-23  
**Source Baseline:**
- `SENTINEL_FOUNDATIONAL_DOCUMENTATION_v0.1_DRAFT_WITH_STRUCTURE (1).zip` (preserved unmodified in project root; extracted to `docs/foundational-specifications/`)
- `SENTINEL_FINAL_RESEARCH/` (extracted research package present in project root, dated 2026-12-21; **note:** referenced `.zip` files `SENTINEL_FINAL_RESEARCH.zip` and `SENTINEL_COMPETITOR_RESEARCH.zip` were not present as `.zip` archives on disk, only extracted directories)
- `SENTINEL_COMPETITOR_RESEARCH/` (preserved unmodified in project root)

---

## Standardized Evidence Status Legend

Every key technical or product statement across this package uses one of the following tags:

- **`[Tested]`** — Directly demonstrated in the local Windows research lab (`D:\sentinel_lab\`) or verified live public interface as recorded in `SENTINEL_FINAL_RESEARCH/HANDS_ON_TESTING_RESULTS.md`.
- **`[Documented]`** — Supported by official vendor/project documentation, primary license texts, or recorded sources in `SENTINEL_FINAL_RESEARCH/SOURCE_REGISTER.md`.
- **`[Recommended]`** — An engineering or product recommendation awaiting approval; not a tested fact or final commitment.
- **`[Assumption]`** — Working premise not yet experimentally verified.
- **`[Open decision]`** — Unresolved choice requiring explicit project-owner approval.

---

## Complete Document Index (13 Deliverables)

| # | Document | Purpose |
|---|---|---|
| 1 | [README.md](README.md) | Package index, reading order, evidence legend, and provenance caveats |
| 2 | [SENTINEL_PRD.md](SENTINEL_PRD.md) | Product vision, goals, non-goals, staged domains, success measures, and open product decisions |
| 3 | [SENTINEL_SRS.md](SENTINEL_SRS.md) | Complete testable requirements (functional, NFR, security, performance, compatibility, data/storage, integration), acceptance criteria, verification methods, and Requirements Traceability Matrix |
| 4 | [SENTINEL_ARCHITECTURE.md](SENTINEL_ARCHITECTURE.md) | Proposed modular-monolith + isolated-worker architecture with full per-component ownership, interface, security, failure, and testing matrix |
| 5 | [SENTINEL_SECURITY_SPECIFICATION.md](SENTINEL_SECURITY_SPECIFICATION.md) | Threat model, structured Threat Register, local API protection, SSRF/DNS-rebinding defenses, secret redaction, and explicit Windows single-user isolation analysis |
| 6 | [SENTINEL_DATA_ARCHITECTURE.md](SENTINEL_DATA_ARCHITECTURE.md) | Conceptual domain entities, finding model (aligned with SRS), deduplication, asset identity, evidence storage, retention, and database strategy |
| 7 | [SENTINEL_INTEGRATION_SPECIFICATION.md](SENTINEL_INTEGRATION_SPECIFICATION.md) | Versioned adapter contract, plugin model, and full research-grounded external tool matrix (tested flags, quirks, checksums, licenses, replacement options) |
| 8 | [SENTINEL_DEPLOYMENT_ARCHITECTURE.md](SENTINEL_DEPLOYMENT_ARCHITECTURE.md) | Local Windows workstation, self-hosted, and future cloud deployment profiles with measured MB/GB/GiB resource baselines |
| 9 | [SENTINEL_LICENSING_STRATEGY.md](SENTINEL_LICENSING_STRATEGY.md) | Core license candidates, research-observed third-party license matrix, commercial boundary options, and compliance/legal review gates |
| 10 | [SENTINEL_DEVELOPMENT_ROADMAP.md](SENTINEL_DEVELOPMENT_ROADMAP.md) | Staged delivery plan (Stages 0–7), explicit inter-stage dependencies, SRS-linked exit gates, and quality criteria |
| 11 | [SENTINEL_ARCHITECTURE_DECISION_RECORDS.md](SENTINEL_ARCHITECTURE_DECISION_RECORDS.md) | Formal Architecture Decision Records (ADR-0001 to ADR-0010) separating agreed directions, proposed options, and open decisions |
| 12 | [SENTINEL_PROJECT_STRUCTURE.md](SENTINEL_PROJECT_STRUCTURE.md) | Target monorepo structure vs. minimal Sentinel `0.1.0` subset, dependency rules, naming, testing placement, and documentation mapping |
| 13 | [SENTINEL_BLUEPRINT_REVIEW_CHECKLIST.md](SENTINEL_BLUEPRINT_REVIEW_CHECKLIST.md) | Structured project-owner approval checklist covering all domains, risks, and open decisions |

*Companion audit report (stored alongside this package):* `SENTINEL_BLUEPRINT_REVIEW_REPORT.md` (cross-document consistency audit and findings register).

---

## Recommended Reading Order

1. Start with `SENTINEL_PRD.md` and `SENTINEL_SRS.md` to confirm product scope and requirements.
2. Review `SENTINEL_ARCHITECTURE.md`, `SENTINEL_SECURITY_SPECIFICATION.md`, and `SENTINEL_DATA_ARCHITECTURE.md`.
3. Verify external tool assumptions and license risks in `SENTINEL_INTEGRATION_SPECIFICATION.md` and `SENTINEL_LICENSING_STRATEGY.md`.
4. Check `SENTINEL_DEPLOYMENT_ARCHITECTURE.md`, `SENTINEL_PROJECT_STRUCTURE.md`, and `SENTINEL_DEVELOPMENT_ROADMAP.md`.
5. Review unresolved choices in `SENTINEL_ARCHITECTURE_DECISION_RECORDS.md` and sign off using `SENTINEL_BLUEPRINT_REVIEW_CHECKLIST.md`.

---

## Key Research Provenance & Caveats

- `[Tested]` Five tools were installed and tested strictly on `D:\sentinel_lab\` (`3,745.56 MB` / `~3.66 GiB` / `~3.75 GB` decimal; `0.00 GB` bloat on `C:`) against benign localhost `127.0.0.1:18080` and benign repo `D:\sentinel_lab\batch2_test_repo`: **Nuclei `v3.11.1`**, **OWASP ZAP `v2.17.1`**, **Trivy `v0.77.0`**, **Semgrep `1.190.0` CE**, and **Nmap `7.92` portable (no Npcap, no admin)**.
- `[Tested]` Key verified hazards: Nuclei leaked cookies in `extracted-results` while redacting `response` (and hung 60s without `-duc -ni -ud`); ZAP emitted CP1252 byte `0x97` on Windows stdout; Trivy's OCI DB cache measured `1,925.76 MB` (`~1.88 GiB` / `~1.93 GB` decimal) and used `--skip-check-update`; Semgrep CE supported single-file `mode: taint` and double-fired `pattern`+`taint` on line 24 (`eval(user_expr)`).
- `[Open decision]` The v0.1-draft docs noted Nmap `7.993` as a newer official release found in a subsequent review; however, `7.993` is **not** recorded in `SENTINEL_FINAL_RESEARCH/SOURCE_REGISTER.md` or `HANDS_ON_TESTING_RESULTS.md`. Only `7.92` portable is `[Tested]`. No upgrade or Npcap installation is authorized.
- **No Sentinel application code, repository initialization, package installation, or scaffolding has been performed.**
