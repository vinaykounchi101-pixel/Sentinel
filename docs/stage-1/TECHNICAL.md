# Sentinel — Technical Reference (Stage 1)

**Last Updated:** 2026-12-24 | **Version:** `0.1.0-stage1`

## Stack & Ports
- **Backend:** Python `3.12.10` + FastAPI `0.115.6` + SQLAlchemy `2.0.37` + Alembic `1.14.1` + Pydantic (isolated venv: `backend/.venv`), loopback default `127.0.0.1:8000`.
- **Frontend:** Next.js `15.5.31` (patched CVE-2025-66478) + React `19.0.0` + TypeScript `5.7.3` + Tailwind CSS `3.4.17` (`apps/web`), loopback default `127.0.0.1:3000`.
- **CLI:** Click-based CLI (`apps/cli/src/sentinel_cli/cli.py`) calling the shared `/api/v1/*` API via `B2` DPAPI/user-DACL runtime token (`trust_env=False`).
- **Database:** SQLite (`data/database/sentinel.db`, WAL + `foreign_keys=ON` + `busy_timeout=10000`), portable ORM for future PostgreSQL.
- **Scanners:** `allow_real_scanners=false` hard-enforced. Only `MockScannerAdapter` is registered.

## Key Security & Verification Files
- Detailed notes & dependency inventory: `docs/stage-1/STAGE_1_IMPLEMENTATION_NOTES.md`
- Full Stage 1 report: `docs/stage-1/STAGE_1_COMPLETION_REPORT.md`
- Live E2E script & evidence: `scripts/verify_stage1_live.py`, `docs/stage-1/evidence/live_e2e_results.json`, `01..05*.png`
- B1 Local Browser Launcher: `scripts/launch_sentinel.py`
- Isolation harness & results: `workers/isolation_harness/run_iso_feasibility.py`, `ISO_FEASIBILITY_RESULTS.md`

## Defects Remediated During Stage 1 Verification
1. Added `GET /api/v1/auth/local/session` (HttpOnly cookie refresh restore, zero `localStorage`) and `POST /api/v1/auth/local/issue-launch-code` (`cli-bearer` only).
2. Fixed comma-separated `SENTINEL_ALLOWED_ORIGINS` parsing via `Annotated[list[str], NoDecode]` (+ test).
3. Added `trust_env=False` on local loopback `httpx.Client` calls (`launch_sentinel.py`, `cli.py`).
4. Added `PRAGMA busy_timeout=10000;` to SQLite engine pragmas (`database.py`).
5. Stabilized frontend `refreshAll` (`useCallback([])` + `cache: "no-store"`).
6. Upgraded `next` from `15.1.6` to patched `15.5.31`.
