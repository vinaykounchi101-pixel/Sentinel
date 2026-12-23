# Sentinel — Repository Session Memory

*Note: Antigravity has no separate built-in vector memory service; this file serves as the persistent repository memory read on `"hi"` and updated on `"bye"`.*

## Session Snapshot (2026-12-24)
- **Active rule file:** `.agents/rules/sentinel-session-rules.md` (auto-loaded by Antigravity; `AGENTS_SENTINEL.md` left untouched).
- **Stage status:** Stage 1 Core Foundation is implemented, live-verified (`16/16` Playwright/CLI/security E2E), regression-tested (`23/23` pytest, Alembic exit `0`, `tsc --noEmit` exit `0`, `next build` exit `0`), and awaiting project-owner acceptance.
- **Isolation status:** `ISO-01..ISO-08` ran with harmless synthetic canary processes (`4 PASSED`, `2 FAILED`, `1 UNSUPPORTED`, `1 UNTESTED`). Confirmed same-user-SID child process can read `canary.db` and decrypt `CurrentUser` DPAPI blob. Real scanners **must stay disabled** (`allow_real_scanners=false`) until owner approves isolation gate decision.
- **Preserved baselines:** `docs/blueprint-v0.3.1/`, `docs/blueprint-v0.3/`, `docs/final-blueprint/`, `docs/foundational-specifications/`, original ZIPs, `SENTINEL_FINAL_RESEARCH/`, `SENTINEL_COMPETITOR_RESEARCH/` — all untouched.
- **Where to resume next:** Read `docs/stage-1/PROGRESS.md`, `docs/stage-1/TECHNICAL.md`, and `docs/stage-1/STAGE_1_COMPLETION_REPORT.md`; await owner decision on `ADR-0004` / `ISO-08` and `ADR-0010` before any Stage 3 (`Nuclei` + `OWASP ZAP`) work.
