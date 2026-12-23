# Sentinel Blueprint Change Log — v0.3.1

**Date:** 2026-12-24  
**Base Version:** `v0.3-proposal` (`docs/blueprint-v0.3/`, preserved unchanged)  
**Target Version:** `v0.3.1-proposal` (`docs/blueprint-v0.3.1/`)

| Document | Reason for Change |
|---|---|
| `README.md` | Updated version header to `0.3.1-proposal`, preserved v0.3 baseline reference, summarized the three operational refinements, and linked `CHANGELOG_v0.3.1.md`. |
| `SENTINEL_SECURITY_SPECIFICATION.md` | Added 8-row measurable Windows worker-isolation feasibility test matrix (`ISO-01..ISO-08`) with pass criteria, evidence required, and Stage 3+ owner release gate; added §6.1–§6.2 operational pre-persistence redaction, file-writing scanner temp workspace permissions, cleanup, crash recovery, and diagnostic/crash-report redaction. |
| `SENTINEL_ARCHITECTURE_DECISION_RECORDS.md` | Refined `ADR-0003` with complete B1 operational bootstrap flow (generation, fragment transfer, atomic exchange, race/replay protection, multi-instance isolation, port binding, CSRF/Host/Origin/DNS rebinding/XSS, revocation, no `localStorage`), B2 ACL/DPAPI + same-user residual risk, and tests `B1-T1..B1-T8`, `B2-T1` (marked unproven until Stage 1 prototype review). Aligned `ADR-0004` with `ISO-01..ISO-08`. |
| `SENTINEL_DATA_ARCHITECTURE.md` | Added §6.1 operational stdout vs. file-writing capture modes, user-DACL per-job temp workspace, immediate deletion, startup crash-recovery purge, and redaction of debug/exception/diagnostic bundles while keeping the three evidence tiers intact. |
| `SENTINEL_SRS.md` | Expanded `SRS-EVID-003` (pre-persistence & diagnostic redaction), added `SRS-EVID-006` (stdout vs. file-writing temp workspace & crash-recovery purge), and aligned `SRS-NFR-SEC-002` (`B1-T1..B1-T8`, `B2-T1`) and `SRS-NFR-SEC-004` (`ISO-01..ISO-08`). |
| `SENTINEL_ARCHITECTURE.md` | Updated Worker Supervisor & `scanner_worker` component matrix rows with `ISO-01..ISO-08`, `close_fds`/env allowlist, controlled temp workspace, and restart purge responsibility; reiterated that process separation alone does not protect secrets. |
| `SENTINEL_INTEGRATION_SPECIFICATION.md` | Updated standard adapter lifecycle to reflect `ISO-01..ISO-08`, bounded in-memory stdout vs. controlled per-job temp dir for file-writing tools, pre-persistence redaction, and temp-file deletion (`SRS-EVID-006`). |
| `SENTINEL_DEVELOPMENT_ROADMAP.md` | Aligned Stage 1 exit gate with `B1-T1..B1-T8`, `B2-T1`, `ISO-01..ISO-08`, and `SRS-EVID-006` temp-workspace crash-purge prototype. |
| `SENTINEL_BLUEPRINT_REVIEW_CHECKLIST.md` | Updated version and Section 1 checklist items to verify all three v0.3.1 refinements before owner sign-off. |
| `SENTINEL_PRD.md` | Version header bumped to `0.3.1-proposal` (scope & strategy intentionally unchanged). |
| `SENTINEL_DEPLOYMENT_ARCHITECTURE.md` | Version header bumped to `0.3.1-proposal` (deployment profiles & measurements intentionally unchanged). |
| `SENTINEL_LICENSING_STRATEGY.md` | Version header bumped to `0.3.1-proposal` (qualified licensing matrix intentionally unchanged). |
| `SENTINEL_PROJECT_STRUCTURE.md` | Version header bumped to `0.3.1-proposal` (directory structure intentionally unchanged). |
