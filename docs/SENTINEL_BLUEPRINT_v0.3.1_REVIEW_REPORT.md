# Sentinel — Blueprint v0.3.1 Review Report

**Date:** 2026-12-24  
**Package Path:** `docs/blueprint-v0.3.1/` (`v0.3.1-proposal`, 13 blueprint docs + `CHANGELOG_v0.3.1.md`)  
**ZIP Archive:** `docs/SENTINEL_FINAL_BLUEPRINT_v0.3.1_PROPOSAL.zip` (15 total entries incl. this report)  
**Preserved Baselines:** `v0.3` (`docs/blueprint-v0.3/` & `SENTINEL_FINAL_BLUEPRINT_v0.3_PROPOSAL.zip`), `v0.2` (`docs/final-blueprint/` & `SENTINEL_FINAL_BLUEPRINT_v0.2_PROPOSAL.zip`), `v0.1` (`docs/foundational-specifications/` & `SENTINEL_FOUNDATIONAL_DOCUMENTATION_v0.1_DRAFT_WITH_STRUCTURE (1).zip`), `SENTINEL_FINAL_RESEARCH/`, `SENTINEL_COMPETITOR_RESEARCH/` — **all untouched**  
**Status:** Documentation refinement complete — **NO implementation, prototype code, scans, or system changes performed**

---

## 1. Refinements Completed & Verified Across Documents

1. **Windows Worker-Isolation Specification (`SENTINEL_SECURITY_SPECIFICATION.md` §4.2, `ADR-0004`, `SRS-NFR-SEC-004`, `SENTINEL_ARCHITECTURE.md`, `SENTINEL_DEVELOPMENT_ROADMAP.md`):**
   - Explicitly separates **resource/lifecycle containment** (Windows Job Objects) from **actual security isolation** (OS SID/DACL/network boundaries).
   - Never claims process separation alone protects Sentinel secrets.
   - Defines measurable 8-row test matrix `ISO-01..ISO-08`: DB/config/secrets/user files (R/W/M/D), Windows Credential Manager & DPAPI, inherited handles/env/temp files, child-process limits, network/outbound controls, reparse points/symlinks/traversal, crash/termination cleanup, and compatibility across `nuclei.exe`, `java`/ZAP, Semgrep Python `venv`, and `trivy.exe`.
   - Defines explicit pass/fail criteria, required evidence, and a **Stage 3+ owner decision gate** if Restricted Tokens/AppContainer cannot provide adequate isolation while maintaining tool compatibility.

2. **Local API Bootstrap Specification (`ADR-0003`, `SENTINEL_SECURITY_SPECIFICATION.md` §5, `SRS-NFR-SEC-002`, `SENTINEL_DEVELOPMENT_ROADMAP.md`):**
   - **Option B1 (Browser):** Generation (`>=256-bit` CSPRNG in memory), direct handle/pipe transfer to launcher, URL fragment delivery (`#launch=<code>`), immediate `history.replaceState` clear, atomic lock/delete-on-read exchange (`POST /api/v1/auth/local/exchange`), replay/expiry/race protection, concurrent browser tabs & multiple Sentinel instances (`instance_id`, dynamic port, port-scoped cookie), loopback-only binding, `Host`/`Origin`/DNS-rebinding/CSRF/XSS/CSP defenses, rotation/revocation (`/revoke` + restart invalidation), and strict prohibition on `localStorage`/`sessionStorage`/IndexedDB for sensitive credentials.
   - **Option B2 (CLI):** Windows current-user-only DACL (inheritance disabled) + DPAPI `CurrentUser`-scope encrypted runtime token file under `%LOCALAPPDATA%\Sentinel\instances\<instance_id>\runtime.token`, with **explicit residual risk** documented for malicious processes running under the same Windows user SID.
   - Defines concrete tests `B1-T1..B1-T8` and `B2-T1`. **Neither B1 nor B2 is presented as proven until its Stage 1 prototype passes review.**

3. **Operational Evidence Handling & Redaction (`SENTINEL_SECURITY_SPECIFICATION.md` §6, `SENTINEL_DATA_ARCHITECTURE.md` §6.1, `SRS-EVID-003/006`, `SENTINEL_INTEGRATION_SPECIFICATION.md` §2):**
   - Enforces **pre-persistence redaction** (not display-only) across scanner output, `extracted-results`, structured findings, logs, reports, exceptions, tracebacks, crash reports, diagnostic bundles, and AI prompts.
   - Defines **bounded in-memory capture** (preferred for stdout-streaming tools) vs. **controlled unique per-job temporary workspace** (current-user-only DACL, non-executable, off `C:`) for **file-writing scanners**, with immediate deletion in a `finally` block and **startup crash-recovery purge** of orphaned job directories.
   - Preserves the **three evidence tiers verbatim**: (1) Redacted original-format scanner output (default), (2) Normalized findings (default), (3) Optional encrypted unredacted forensic evidence (disabled by default; `[Open decision]`).

---

## 2. Cross-Document Consistency & Test-Status Honesty

- **Scope, Licensing & Stack Preserved:** Product scope (`0.1.0` dual-domain Increment A + Increment B, distinct from Stage 2 mock-adapter vertical slice), qualified licensing matrix, candidate tech stack, and repository structure were **not** silently altered.
- **No Unperformed Tests Marked Passed:** All newly specified verification tests (`ISO-01..ISO-08`, `B1-T1..B1-T8`, `B2-T1`, and `SRS-EVID-006` crash-purge test) are **Stage 1 requirements pending future prototype execution** — none have been executed or marked passed.
- **Traceability Maintained:** `SENTINEL_SRS.md` (`SRS-NFR-SEC-002`, `SRS-NFR-SEC-004`, `SRS-EVID-003`, `SRS-EVID-006`), `SENTINEL_ARCHITECTURE.md`, `SENTINEL_SECURITY_SPECIFICATION.md`, `SENTINEL_DATA_ARCHITECTURE.md`, `SENTINEL_INTEGRATION_SPECIFICATION.md`, `SENTINEL_DEVELOPMENT_ROADMAP.md`, `ADR-0003`, `ADR-0004`, and `SENTINEL_BLUEPRINT_REVIEW_CHECKLIST.md` are aligned.

---

## 3. Remaining Unresolved Risks, Assumptions & Owner Decisions

- **Unproven Controls (Pending Stage 1 Prototype):** Both Windows Restricted Token/AppContainer isolation (`ISO-01..ISO-08`) and local API bootstrap designs (`B1`/`B2`, `B1-T1..B1-T8`, `B2-T1`) are **design specifications only** until prototyped and tested.
- **Same-User Windows Residual Risk:** Under non-admin single-user Windows without verified AppContainer/VM boundaries, same-user-SID processes can access user-ACL/DPAPI data (`B2` token file, potentially DB/user files).
- **SSD Secure-Erase Limitation:** Unlinking/best-effort overwriting temporary files from file-writing scanners cannot guarantee physical erasure on wear-leveled SSDs.
- **Owner Decisions Still Open:**
  - `P0`: Core license & DCO/CLA (`ADR-0010`), `ADR-0003` prototype choice (`B1`/`B2` vs. adding `B3` Named Pipe), `ADR-0004` Stage 1 test authorization, tech stack (`ADR-0002`), DB (`ADR-0005`), `0.1.0` tag timing (`Inc. A+B` vs. `0.1.0-alpha`).
  - `P1`: Stage 1 `ISO-01..ISO-08` gate review before Stage 3+, Tier 3 optional forensic evidence (`ADR-0007`), numerical resource/TTL/retention limits, Windows 11 target confirmation.
  - `P2`: Legal review before bundling/redistribution/SaaS, plugin sandbox (`ADR-0008`), desktop packaging (`ADR-0009`), commercial boundary.
