# Sentinel — Blueprint Review Checklist (v0.3 Proposal — Project Owner Sign-Off)

**Version:** 0.3-proposal  
**Status:** Ready for project-owner review — **NOT implementation authorization**  
**Date:** 2026-12-23

---

## 1. Verification of v0.3 Corrections

- [ ] **Finding 1 (Isolation vs. Containment):** Confirmed Windows Job Objects are described strictly as resource/lifecycle containment; no unverified filesystem or secret-store isolation is claimed; Stage 1 Restricted Token / AppContainer feasibility test & release gate are present (`ADR-0004`, `SRS-NFR-SEC-004`, Security Spec §4.2).
- [ ] **Finding 2 (`ADR-0003` Local API Security):** Confirmed `B1`, `B2`, and `B3` alternatives, browser token delivery, CLI auth, lifecycle/revocation, XSS considerations, and CSRF/DNS-rebinding tests are explicitly documented.
- [ ] **Finding 3 (Aligned `0.1.0` Scope):** Confirmed **both** Web/API (`Nuclei`, `ZAP`) and Code/Dependency (`Semgrep` CE, optional `Trivy`) are initial `0.1.0` domains delivered incrementally, distinct from the Stage 2 mock-adapter vertical slice.
- [ ] **Finding 4 (Evidence Terminology):** Confirmed three-tier naming: **Redacted Original-Format Scanner Output** (default), **Normalized Findings** (default), and **Optional Encrypted Unredacted Forensic Evidence** (`OFF` by default; `[Open decision]`).
- [ ] **Finding 5 (Qualified Licensing):** Confirmed licensing statements are qualified across internal use, modification, bundling/redistribution, subprocess invocation, and hosted-service/SaaS arrangements.
- [ ] Confirmed v0.2 baseline, v0.1 baseline, and original research directories remain untouched.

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
