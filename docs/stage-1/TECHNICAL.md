# Sentinel — Technical Reference (Stages 1–5)

**Last Updated:** 2026-12-24 | **Version:** `0.1.0-stage1` (Stages 1–5 implemented)

## Stack & Ports
- **Backend:** Python `3.12.10` + FastAPI `0.115.6` + SQLAlchemy `2.0.37` + Alembic `1.14.1` + Pydantic (isolated venv: `backend/.venv`), loopback default `127.0.0.1:8000`.
- **Frontend:** Next.js `15.5.31` (patched CVE-2025-66478) + React `19.0.0` + TypeScript `5.7.3` + Tailwind CSS `3.4.17` (`apps/web`), loopback default `127.0.0.1:3000`.
- **CLI:** Click-based CLI (`apps/cli/src/sentinel_cli/cli.py`) calling the shared `/api/v1/*` API via `B2` DPAPI/user-DACL runtime token (`trust_env=False`).
- **Database:** SQLite (`data/database/sentinel.db`, WAL + `foreign_keys=ON` + `busy_timeout=10000`), migrations `0001_initial` → `0002_stage2_workflows` → `0003_stage3_gates_and_adapters` → `0004_stage4_intelligence` → `0005_stage5_operations`.
- **Scanners:** `allow_real_scanners=false` hard-enforced. Only `MockScannerAdapter` (`2.0.0`) runs. Stage 3 adapters (`nuclei`, `zap`, `semgrep`, `trivy`) are gated behind 9 mandatory fail-closed security gates.
- **Risk Scoring:** `sentinel-risk/v1.1` (`domain/risk_scoring.py`) — `Accepted Risk` preserves full technical risk score and sets `risk_accepted=True`.

## Key Files
- Reports & addenda: `docs/stage-1/STAGE_1_COMPLETION_REPORT.md`, `docs/stage-1-security-hardening/*.md`
- Workers & adapters: `workers/supervisor.py`, `workers/job_objects.py` (`CREATE_SUSPENDED`), `workers/runner_process.py`, `workers/sarif.py`, `workers/wsl_probe.py`, `workers/adapters/`
- Security: `security/gates.py`, `security/egress_proxy.py`, `security/scope.py`, `security/redaction.py`, `security/middleware.py`, `security/paths.py`, `security/local_api.py`
- Services: `application/services.py`, `application/analytics.py`, `application/operations.py`, `infrastructure/reports.py`
- Live E2E script & evidence: `scripts/verify_stage1_live.py`, `docs/stage-1/evidence/live_e2e_results.json`, `01..05*.png`
- Isolation harness & results: `workers/isolation_harness/run_iso_feasibility.py`, `ISO_FEASIBILITY_RESULTS.md`

## Verified Environment Observations (2026-12-24)
- `wsl.exe --status` / `-l -v` returned `Wsl/E_ACCESSDENIED` inside the sandbox.
- Windows host PATH: `semgrep` present (not executed), `nuclei`/`zap`/`trivy`/`docker` not found.
- Live E2E shutdown on Windows uses `forced_termination` fallback honestly (`frontend` exit `1`, `backend` exit `3`).
