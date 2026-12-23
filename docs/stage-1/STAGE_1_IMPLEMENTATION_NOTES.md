# Sentinel — Stage 1 Implementation Notes & Security/Database Reference

**Version:** `0.1.0-stage1`  
**Date:** 2026-12-24  
**Blueprint Reference:** `docs/blueprint-v0.3.1/`

---

## 1. Architecture Implementation Notes

Sentinel Stage 1 is implemented as a **modular monolith** with clean module boundaries:

- `backend/src/sentinel/configuration/` — typed `pydantic-settings` config (`allow_real_scanners=False` and `telemetry_enabled=False` enforced by validators).
- `backend/src/sentinel/observability/` — `RedactingJsonFormatter` ensuring logs and exceptions never emit raw secrets.
- `backend/src/sentinel/domain/` — framework-free enums, finding status transitions (incl. `Reopened`), asset canonicalization, and project-scoped SHA-256 deduplication fingerprinting.
- `backend/src/sentinel/security/` — recursive secret redaction (`redaction.py`), safe path/traversal/reparse-point validation & Windows user-only DACL (`paths.py`), target scope & SSRF/private/metadata IP blocking (`scope.py`), `ADR-0003` B1+B2 local API auth manager (`local_api.py`), and `Host`/`Origin`/CORS/CSP/request-size middleware (`middleware.py`).
- `backend/src/sentinel/infrastructure/` — SQLAlchemy 2.0 portable engine/ORM (`database.py`, `orm.py`) and Tier 1 redacted artifact store + per-job temp workspace + startup crash purge (`artifacts.py`).
- `backend/src/sentinel/workers/` — versioned `ScannerAdapter` contract (`protocol.py`), Windows Job Object containment probe (`job_objects.py`, explicitly labeled NOT a security sandbox), controlled `MockScannerAdapter` (`mock_adapter.py`), and `WorkerSupervisor` (`supervisor.py`).
- `backend/src/sentinel/application/` — shared services used identically by Web UI, CLI, and REST API (`services.py`).
- `backend/src/sentinel/api/` — versioned `/api/v1/*` FastAPI routes, dependencies, and Pydantic schemas.
- `apps/cli/` — Click CLI reading B2 DPAPI/ACL runtime token file and calling `/api/v1/*`.
- `apps/web/` — Next.js 15 + React 19 + TypeScript + Tailwind CSS UI displaying real backend data with in-memory CSRF nonce and zero `localStorage` credential storage.

## 2. Database Schema & Migration (`database/migrations/versions/0001_initial_schema.py`)

Tables created with standard SQLAlchemy types (SQLite local Stage 1; PostgreSQL-ready for Profiles B/C):
`projects`, `scopes`, `assets`, `scan_profiles`, `scanner_adapters`, `scan_jobs`, `evidence_artifacts`, `findings`, `source_findings`, `reports`, `audit_events`.

Migration check verified locally: `alembic upgrade head` → `alembic downgrade base` → `alembic upgrade head` (exit code `0`).

## 3. Dependency Inventory (Pinned, Free/Open-Source)

**Backend (`backend/requirements.txt` & `requirements-dev.txt`):**
- `fastapi==0.115.6` (MIT) — REST API + OpenAPI generation
- `uvicorn==0.34.0` (BSD-3) — loopback ASGI server
- `pydantic==2.10.5` / `pydantic-settings==2.7.1` (MIT) — typed validation & config
- `sqlalchemy==2.0.37` (MIT) — ORM portable across SQLite/PostgreSQL
- `alembic==1.14.1` (MIT) — versioned schema migrations
- `cryptography==44.0.0` (Apache-2.0/BSD-3) — crypto primitives
- `python-dotenv==1.0.1` (BSD-3) — `.env` loader
- `httpx==0.28.1` (BSD-3) — CLI & API test client
- `click==8.1.8` (BSD-3) — CLI framework
- `rich==13.9.4` (MIT) — CLI formatting
- `pywin32==308` (PSF) — Windows DPAPI, DACL & Job Objects
- `pytest==8.3.4` (MIT) — automated test runner

**Frontend (`apps/web/package.json`):**
- `next@15.5.31` (MIT; upgraded from `15.1.6` due to CVE-2025-66478 deprecation warning), `react@19.0.0` (MIT), `react-dom@19.0.0` (MIT), `lucide-react@0.474.0` (ISC)
- Dev: `typescript@5.7.3`, `tailwindcss@3.4.17`, `postcss@8.5.1`, `autoprefixer@10.4.20`, `@types/*`

## 4. Known Limitations & Unresolved Risks

- **Mock adapters only:** Real `Nuclei`, `OWASP ZAP`, `Semgrep`, `Trivy`, and `Nmap` execution is intentionally blocked in Stage 1 (`403 Forbidden`).
- **Windows Worker Isolation (`ISO-01..ISO-08`) Pending:** `workers/isolation_harness/` documents the feasibility test plan. Restricted Tokens / AppContainer have **not** been executed against real scanner binaries yet.
- **Same-User Windows Residual Risk (`B2`):** Any malicious process running under the same Windows user SID can access user-ACL/DPAPI-protected files (`runtime.token`, local SQLite DB).
- **Browser Launch UX:** Stage 1 backend generates an in-memory one-time launch code on startup (`app.state.initial_launch_code`); a dedicated local launcher script to open `http://127.0.0.1:3000/#launch=<code>` securely via pipe/IPC is queued for the next milestone.
- **Local HTTP (`secure=False` cookie flag):** Used strictly for loopback HTTP `127.0.0.1`; remote/self-hosted profiles require TLS and `Secure` cookies.
- **Global `sse-starlette` notice:** System Python site-packages includes an unrelated `sse-starlette 4.0.1` package that warns on `starlette 0.41.3` inside `--system-site-packages` venv; Sentinel does not import `sse-starlette`.
