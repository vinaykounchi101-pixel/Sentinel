# Sentinel — Blueprint Review Checklist (v0.3.1 Proposal — Project Owner Sign-Off)

**Version:** 0.3.1-proposal  
**Status:** Ready for project-owner review — **NOT implementation authorization**  
**Date:** 2026-12-24

---

## 1. Verification of v0.3.1 Refinements

- [ ] **Refinement 1 (Windows Worker Isolation):** Confirmed `ISO-01..ISO-08` cover DB/config/secrets/user files (R/W/M/D), Credential Manager & DPAPI, inherited handles/env/temp files, child-process limits, network/outbound controls, reparse points/symlinks/traversal, crash/termination cleanup, and tool compatibility — with measurable pass criteria, required evidence, honest residual risk, and explicit owner decision gate before real scanners run.
- [ ] **Refinement 2 (Local API Bootstrap `ADR-0003`):** Confirmed `B1` covers generation/transfer, atomic exchange/validation/expiry/invalidation, interception/replay/race protection, concurrent launches & multi-instance isolation, port binding, Origin/Host/DNS-rebinding/CSRF/XSS, rotation/revocation, and no `localStorage`; `B2` documents Windows ACL/DPAPI + same-user residual risk; `B1-T1..B1-T8` and `B2-T1` defined and **explicitly marked unproven until Stage 1 prototype passes review**.
- [ ] **Refinement 3 (Evidence Handling & Redaction):** Confirmed pre-persistence redaction across scanner output, `extracted-results`, structured findings, logs, reports, exceptions, crash reports, diagnostic bundles, and AI prompts; bounded in-memory stdout capture vs. controlled user-DACL per-job temp workspace for file-writing scanners; immediate deletion + startup crash-recovery purge (`SRS-EVID-006`). Three evidence tiers preserved verbatim (redacted-only default).
- [ ] Confirmed v0.3, v0.2, v0.1 baselines and all original research archives/evidence remain untouched.

## 2. Prioritized Unresolved Decisions Requiring Owner Approval

### P0 — Required Before Stage 1 (Foundation / Prototyping)
- [ ] **ADR-0010 (Core License):** Select MIT vs. Apache 2.0 vs. other OSI license + DCO/CLA policy.
- [ ] **ADR-0003 (Local API Bootstrap):** Select prototype target (`B1` ephemeral exchange + `B2` ACL token file hybrid recommended, vs. adding `B3` Named Pipe for CLI).
- [ ] **ADR-0004 (Windows Worker Isolation):** Approve Stage 1 Job Object containment + Restricted Token / AppContainer feasibility test and release gate.
- [ ] **ADR-0002 (Tech Stack):** Confirm/revise Python/FastAPI, Next.js/React/Tailwind, Python CLI, package manager.
- [ ] **ADR-0005 (Database):** Confirm SQLite local default + PostgreSQL remote target.
- [ ] **PRD §7.1 / `0.1.0` Release Timing:** Confirm `0.1.0` tags after Increment A + B (default v0.3 plan) vs. optional `0.1.0-alpha` after Increment A.

### P1 — Required Before Stage 3+ (Scanner Execution)
- [ ] **Stage 1 Isolation Gate Outcome:** Review actual Restricted Token / AppContainer test results before authorizing real scanner execution.
- [ ] **ADR-0007 (Tier 3 Evidence):** Confirm default redacted-only remains sufficient for `0.1.0` (or define encrypted Tier 3 requirements).
- [ ] **SRS §7 (Resource Defaults):** Approve CPU/RAM/timeout/output-size/retention limits from Stage 1 measurements.
- [ ] **Deployment §2 (OS Support):** Confirm Windows 11 64-bit as primary `0.1.0` target.

### P2 — Required Before Stages 5–7 / Redistribution / SaaS
- [ ] **Licensing Legal Review:** Obtain qualified legal review before bundling, public redistribution, or hosted/commercial offerings (especially Semgrep LGPL-2.1 & Rules v1.0, Nmap NPSL/OEM, AGPLv3/GPLv2/ELv2).
- [ ] **ADR-0008 / ADR-0009:** Plugin sandbox design (Stage 6) and desktop shell evaluation (Stage 5).
- [ ] **Commercial Feature Boundary:** Define optional paid/hosted features (if any).

## 3. Formal Gate Sign-Off

| Field | Value |
|---|---|
| Reviewer / Project Owner | _Pending_ |
| Review Date | _Pending_ |
| Decision | `[ ] Approved for Stage 1 Planning` / `[ ] Revisions Requested` / `[ ] Deferred` |
| Conditions / Notes | _Pending_ |

*No implementation, package installation, repository initialization, or application folder creation is authorized until this checklist is explicitly approved.*
