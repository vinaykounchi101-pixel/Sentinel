# Sentinel — Final Blueprint Documentation Package (v0.3 Proposal — Index)

**Version:** 0.3-proposal  
**Status:** Updated blueprint proposal for project-owner review — **NOT implementation authorization**  
**Date:** 2026-12-23  
**Previous Baseline (Preserved Unchanged):** `docs/final-blueprint/` (`v0.2-proposal`) & `docs/SENTINEL_FINAL_BLUEPRINT_v0.2_PROPOSAL.zip`  
**Original v0.1 Baseline (Preserved Unchanged):** `docs/foundational-specifications/` & `SENTINEL_FOUNDATIONAL_DOCUMENTATION_v0.1_DRAFT_WITH_STRUCTURE (1).zip`  
**Research Sources (Preserved Unchanged):** `SENTINEL_FINAL_RESEARCH/` & `SENTINEL_COMPETITOR_RESEARCH/`

---

## What Changed in v0.3

1. **Windows Worker Isolation Clarity (`ADR-0004`, Security Spec, Architecture, SRS, Roadmap):** Explicitly separates Windows Job Object *resource/lifecycle containment* from genuine *OS security isolation*. Removes any claim of filesystem/secret-store isolation unless demonstrated. Adds a Stage 1 **Restricted Token / AppContainer feasibility test** and an **explicit release gate**.
2. **Expanded `ADR-0003` Local API Security:** Compares concrete bootstrap-token alternatives (`B1` ephemeral launch exchange + HttpOnly cookie, `B2` DPAPI/ACL-protected token file, `B3` named-pipe IPC for CLI alongside loopback HTTP), detailing browser delivery, CLI auth, lifecycle, revocation, XSS considerations, and CSRF/DNS-rebinding verification tests.
3. **Aligned Initial `0.1.0` Product Scope (`PRD`, `SRS`, `Roadmap`, `Project Structure`):** Both **Web/API security** (`Nuclei`, `OWASP ZAP`) and **Code/Dependency security** (`Semgrep` CE, optional `Trivy`) are initial product domains delivered incrementally—explicitly distinguishing the **first working vertical slice** (Stage 2 mock adapter) from **Increment A** (Stage 3 Web/API) and **Increment B** (Stage 4 Code/Dependency).
4. **Precise Evidence Terminology (`Data Arch`, `Security Spec`, `SRS`, `Architecture`, `Integration Spec`):** Standardizes three tiers: **(1) Redacted Original-Format Scanner Output**, **(2) Normalized Findings**, and **(3) Optional Encrypted Unredacted Forensic Evidence** (`OFF` by default; `[Open decision]`). Redacted-only remains the default.
5. **Qualified Licensing Statements (`Licensing`, `Integration Spec`, `ADR-0010`, `PRD`, `Roadmap`):** Qualifies claims across **internal use, modification, bundling/redistribution, subprocess invocation, and hosted-service/SaaS arrangements**. No tool is called unconditionally "safe" without context and legal review.

See `docs/SENTINEL_BLUEPRINT_v0.3_REVIEW_REPORT.md` for the complete correction log and affected requirement IDs.

---

## Standardized Evidence Status Legend

- **`[Tested]`** — Directly demonstrated in the local Windows research lab (`D:\sentinel_lab\`) or verified live public interface (`SENTINEL_FINAL_RESEARCH/HANDS_ON_TESTING_RESULTS.md`).
- **`[Documented]`** — Supported by official vendor/project documentation, primary license texts, or recorded sources (`SENTINEL_FINAL_RESEARCH/SOURCE_REGISTER.md`).
- **`[Recommended]`** — An engineering or product recommendation awaiting approval; not a tested fact or final commitment.
- **`[Assumption]`** — Working premise not yet experimentally verified.
- **`[Open decision]`** — Unresolved choice requiring explicit project-owner approval.

---

## Complete Document Index (13 Deliverables)

| # | Document | Purpose |
|---|---|---|
| 1 | [README.md](README.md) | Package index, v0.3 change summary, evidence legend, and provenance caveats |
| 2 | [SENTINEL_PRD.md](SENTINEL_PRD.md) | Product vision, goals, non-goals, aligned `0.1.0` dual-domain scope, and open decisions |
| 3 | [SENTINEL_SRS.md](SENTINEL_SRS.md) | Testable requirements, acceptance criteria, verification methods, isolation gate, evidence tiers, and RTM |
| 4 | [SENTINEL_ARCHITECTURE.md](SENTINEL_ARCHITECTURE.md) | Modular-monolith + isolated-worker architecture with per-component matrix |
| 5 | [SENTINEL_SECURITY_SPECIFICATION.md](SENTINEL_SECURITY_SPECIFICATION.md) | Threat Register, Windows containment vs. isolation analysis, Restricted Token/AppContainer gate, local API security, evidence tiers |
| 6 | [SENTINEL_DATA_ARCHITECTURE.md](SENTINEL_DATA_ARCHITECTURE.md) | Conceptual entities, unified finding model, three-tier evidence architecture, DB strategy |
| 7 | [SENTINEL_INTEGRATION_SPECIFICATION.md](SENTINEL_INTEGRATION_SPECIFICATION.md) | Adapter contract, plugin model, research-grounded tool matrix with qualified licensing |
| 8 | [SENTINEL_DEPLOYMENT_ARCHITECTURE.md](SENTINEL_DEPLOYMENT_ARCHITECTURE.md) | Local Windows, self-hosted, and cloud profiles with measured MB/GiB/GB baselines |
| 9 | [SENTINEL_LICENSING_STRATEGY.md](SENTINEL_LICENSING_STRATEGY.md) | Qualified third-party license matrix by usage scenario, core license options, compliance gate |
| 10 | [SENTINEL_DEVELOPMENT_ROADMAP.md](SENTINEL_DEVELOPMENT_ROADMAP.md) | Stages 0–7, vertical slice vs. Increment A/B, Restricted Token/AppContainer gate, SRS-linked exits |
| 11 | [SENTINEL_ARCHITECTURE_DECISION_RECORDS.md](SENTINEL_ARCHITECTURE_DECISION_RECORDS.md) | `ADR-0001`–`ADR-0010` with expanded `ADR-0003` (local API) and `ADR-0004` (Windows isolation) |
| 12 | [SENTINEL_PROJECT_STRUCTURE.md](SENTINEL_PROJECT_STRUCTURE.md) | Target monorepo tree vs. minimal `0.1.0` subset (reflecting Increment A + B) |
| 13 | [SENTINEL_BLUEPRINT_REVIEW_CHECKLIST.md](SENTINEL_BLUEPRINT_REVIEW_CHECKLIST.md) | Updated project-owner sign-off checklist covering all v0.3 gates |

*Companion audit report:* `SENTINEL_BLUEPRINT_v0.3_REVIEW_REPORT.md` (included in the v0.3 ZIP and stored at `docs/SENTINEL_BLUEPRINT_v0.3_REVIEW_REPORT.md`).

---

## Key Provenance Caveats

- `[Tested]` Five tools tested strictly on `D:\sentinel_lab\` (`3,745.56 MB` / `~3.66 GiB` / `~3.75 GB` decimal; `0.00 GB` bloat on `C:`): **Nuclei `v3.11.1`**, **OWASP ZAP `v2.17.1`**, **Trivy `v0.77.0`**, **Semgrep `1.190.0` CE**, and **Nmap `7.92` portable (no Npcap, no admin)**.
- `[Open decision]` Prior v0.1-draft docs mentioned Nmap `7.993`, which is **not** recorded in `SENTINEL_FINAL_RESEARCH/SOURCE_REGISTER.md` or `HANDS_ON_TESTING_RESULTS.md`. Only `7.92` portable is `[Tested]`. No upgrade or Npcap installation is authorized.
- **No Sentinel application code, repository initialization, package installation, or scaffolding has been performed.**
