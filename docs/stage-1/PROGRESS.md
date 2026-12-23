# Sentinel — Project Progress

**Last Updated:** 2026-12-24  
**Current Stage:** **Stage 1 Core Foundation — Implemented & Verified (Pending Owner Acceptance)**  
**Next Gate:** Project-owner decision on Windows worker isolation (`ADR-0004` / `ISO-01..ISO-08`) before enabling any real scanner execution (`Nuclei`, `OWASP ZAP`, `Semgrep`, `Trivy`, `Nmap`).

## Completed Milestones
- [x] Foundational documentation inspected, audited, and upgraded (`v0.1-draft` → `v0.2-proposal` → `v0.3-proposal` → `v0.3.1-proposal`, all prior baselines preserved unchanged).
- [x] Stage 1 modular monolith implemented (`backend/`, `apps/web/`, `apps/cli/`, `database/migrations/`, `scripts/`, `workers/isolation_harness/`).
- [x] Security foundations implemented & tested (`ADR-0003` B1+B2 local API bootstrap, CSRF/Origin/`Host`/DNS-rebinding/CORS/CSP, recursive pre-persistence redaction, SSRF/private/metadata IP blocking, path traversal/reparse checks, temp workspace + startup crash purge).
- [x] Live application E2E verification passed (`16/16` checks via real Chrome Playwright + separate running FastAPI & Next.js processes + live CLI parity + browser refresh restore). Screenshots saved in `docs/stage-1/evidence/`.
- [x] Windows isolation feasibility harness executed (`ISO-01..ISO-08`: 4 PASSED, 2 FAILED, 1 UNSUPPORTED, 1 UNTESTED — real scanners NOT invoked).
- [x] Regression suite green: **23/23 pytest** (`1.85s`), Alembic migration exit `0`, frontend `tsc --noEmit` exit `0`, `next build` (`next@15.5.31`) exit `0`.
- [x] Session protocol rules saved as auto-loaded workspace rule: `.agents/rules/sentinel-session-rules.md`.

## Open Owner Decisions
1. Windows worker isolation path before Stage 3 (`allow_real_scanners` remains `false`): prototype `CreateRestrictedToken`/AppContainer (`ISO-08`), explicitly accept same-user residual risk for checksum-verified first-party adapters, or require WSL2/VM/container isolation.
2. Core open-source license & DCO/CLA (`ADR-0010`).
3. Tier 3 optional encrypted unredacted forensic evidence (`ADR-0007`, currently disabled).
