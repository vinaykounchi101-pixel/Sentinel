# Sentinel — Final Blueprint Documentation Package (v0.3.1 Proposal — Index)

**Version:** 0.3.1-proposal  
**Status:** Final documentation refinement for project-owner review — **NOT implementation authorization**  
**Date:** 2026-12-24  
**Previous Baseline (Preserved Unchanged):** `docs/blueprint-v0.3/` (`v0.3-proposal`) & `docs/SENTINEL_FINAL_BLUEPRINT_v0.3_PROPOSAL.zip`  
**Earlier Baselines (Preserved Unchanged):** `docs/final-blueprint/` (`v0.2`), `docs/foundational-specifications/` (`v0.1`), `SENTINEL_FOUNDATIONAL_DOCUMENTATION_v0.1_DRAFT_WITH_STRUCTURE (1).zip`, `SENTINEL_FINAL_RESEARCH/`, `SENTINEL_COMPETITOR_RESEARCH/`

---

## What Changed in v0.3.1

1. **Windows Worker-Isolation Specification (`Security Spec §4.2`, `ADR-0004`, `SRS-NFR-SEC-004`):** Expanded into the measurable 8-row test matrix `ISO-01..ISO-08` covering DB/config/secrets/user files (R/W/M/D), Windows Credential Manager & DPAPI, inherited handles/env/temp files, child-process limits, network/outbound controls, reparse points/symlinks/traversal, crash/termination cleanup, and compatibility with all four `0.1.0` tools.
2. **Local API Bootstrap Specification (`ADR-0003`, `SRS-NFR-SEC-002`):** Detailed B1 (generation, fragment transfer, atomic exchange, expiry/invalidation, replay/race protection, concurrent tabs & multi-instance isolation, port binding, Origin/Host/DNS rebinding/CSRF/XSS, rotation/revocation, no `localStorage`) and B2 (Windows ACL + DPAPI + same-user residual risk), plus `B1-T1..B1-T8` and `B2-T1` acceptance tests. **Neither B1 nor B2 is presented as proven until Stage 1 prototype passes review.**
3. **Operational Evidence Handling & Redaction (`Security Spec §6`, `Data Arch §6.1`, `SRS-EVID-003/006`, `Integration Spec §2`):** Specified pre-persistence redaction across all outputs/logs/exceptions/crash reports/diagnostic bundles/AI prompts, stdout bounded in-memory capture vs. controlled user-DACL per-job temp workspace for file-writing scanners, immediate deletion, and startup crash-recovery purge. Three evidence tiers preserved verbatim (redacted-only default).

See `CHANGELOG_v0.3.1.md` and `docs/SENTINEL_BLUEPRINT_v0.3.1_REVIEW_REPORT.md` for full change details.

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
