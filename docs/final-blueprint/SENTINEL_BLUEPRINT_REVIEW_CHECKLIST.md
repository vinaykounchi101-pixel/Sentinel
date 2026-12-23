# Sentinel — Blueprint Review Checklist (Project Owner Sign-Off)

**Version:** 0.2-proposal  
**Status:** Ready for project-owner review — **NOT implementation authorization**  
**Date:** 2026-12-23

Use this checklist to record approval or requested changes for each major area before authorizing Stage 1 technical validation.

---

## 1. Documentation Completeness & Provenance
- [ ] Confirmed all 13 blueprint documents in `docs/final-blueprint/` are present and readable.
- [ ] Confirmed `SENTINEL_BLUEPRINT_REVIEW_REPORT.md` cross-document audit has been reviewed.
- [ ] Confirmed original archives/research directories remain preserved and unmodified.
- [ ] Confirmed evidence tags (`[Tested]`, `[Documented]`, `[Recommended]`, `[Assumption]`, `[Open decision]`) accurately distinguish facts from proposals.
- [ ] Confirmed Nmap `7.993` note is treated as unverified external note (only `7.92` portable is `[Tested]`).

## 2. Prioritized Unresolved Decisions Requiring Owner Approval

### P0 — Required Before Stage 1 (Foundation / Prototyping)
- [ ] **ADR-0010 (Core License):** Select MIT vs. Apache 2.0 vs. other OSI license + DCO/CLA policy.
- [ ] **PRD §11 / MVP Scope:** Confirm Web/API only (`Nuclei` + `ZAP`) vs. Web/API + Code/Dependency (`Semgrep` + `Trivy`).
- [ ] **ADR-0003 (Local API Security):** Approve loopback + `Host`/`Origin`/CORS/CSRF + bootstrap token approach for no-login single-user mode.
- [ ] **ADR-0004 (Windows Worker Isolation):** Approve prototyping Windows Job Objects + restricted child process (and optionally evaluating Restricted Tokens/AppContainer) without Docker/Npcap/admin.
- [ ] **ADR-0002 (Technology Stack):** Confirm or revise candidate stack (Python/FastAPI, Next.js/React/Tailwind, Python CLI, package manager).
- [ ] **ADR-0005 (Database & Migrations):** Confirm SQLite local default + PostgreSQL remote target.

### P1 — Required Before Stage 3 (Web MVP Release)
- [ ] **PRD §11 (Interactive Workbench):** Confirm whether HTTP History/Repeater/OAST is deferred past MVP.
- [ ] **ADR-0007 (Evidence Policy):** Confirm default redacted-only artifact storage vs. optional encrypted raw unredacted mode.
- [ ] **SRS §7 (Resource Defaults):** Approve initial CPU/RAM/timeout/output-size/retention limits after Stage 1 measurements.
- [ ] **Deployment §7 (OS Support):** Confirm Windows 11 64-bit as sole primary target for `0.1.0`.

### P2 — Required Before Stages 4–7 / Commercialization
- [ ] **Licensing §7 (Legal Review):** Schedule legal review before bundling Semgrep rules, Nmap/Npcap (NPSL/OEM), or offering SaaS/commercial tiers.
- [ ] **ADR-0008 (Plugin Trust Model):** Confirm first-party adapters only for MVP; sandbox design prior to third-party plugins.
- [ ] **ADR-0009 (Desktop Packaging):** Confirm deferral of Tauri/desktop shell evaluation to Stage 5.
- [ ] **Commercial Boundary:** Define optional paid/hosted features (if any) without crippling core local security.

## 3. Formal Gate Sign-Off

| Field | Value |
|---|---|
| Reviewer / Project Owner | _Pending_ |
| Review Date | _Pending_ |
| Decision | `[ ] Approved for Stage 1 Planning` / `[ ] Revisions Requested` / `[ ] Deferred` |
| Conditions / Notes | _Pending_ |

*Reminder: No implementation, package installation, repository initialization, or application folder creation is authorized until this checklist is explicitly approved.*
