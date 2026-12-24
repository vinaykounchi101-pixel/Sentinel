# Sentinel — Stage 1 Final Verification & Completion Report

**Date:** 2026-12-24  
**Version:** `0.1.0-stage1`  
**Specification Baseline:** `docs/blueprint-v0.3.1/` (preserved unchanged)  
**Real Scanners Executed:** **NONE** (`allow_real_scanners=false` enforced throughout)

---

## 1. Regression & Build Verification Results

| Check | Command | Result | Details |
|---|---|---|---|
| **Backend pytest suite** | `pytest -v -c backend/pyproject.toml backend/tests` | **PASS (23/23)** | `1.85s`; 1 benign Starlette/anyio deprecation warning. Added 2 regression tests during verification: `test_b1_session_restore_and_launcher_issue_restricted_to_b2` and `test_allowed_origins_env_comma_separated`. |
| **Alembic DB migrations** | `alembic upgrade head` | **PASS (exit 0)** | Clean SQLite migration verified (`upgrade → downgrade → upgrade` also previously passed). |
| **Frontend TypeScript check** | `npm.cmd run typecheck` (`tsc --noEmit`) | **PASS (exit 0)** | Zero errors. |
| **Frontend production build** | `npm.cmd run build` (`next@15.5.31`) | **PASS (exit 0)** | Compiled in `2.3s`, lint/types valid, static pages generated (`/` `6.32 kB`, First Load JS `109 kB`). |

---

## 2. Live Application, Browser (Playwright) & CLI E2E Results

Executed via `scripts/verify_stage1_live.py` with **separate running FastAPI (`127.0.0.1:8000`) and Next.js (`127.0.0.1:3000`) processes** and real **Google Chrome** via Playwright (`channel="chrome"`).

Evidence JSON: `docs/stage-1/evidence/live_e2e_results.json`

| Check | Result | Notes |
|---|---|---|
| Backend & frontend started as separate processes | **PASS** | Isolated temp DB/artifacts/runtime token |
| `B2` launcher issued one-time `B1` launch code | **PASS** | `scripts/launch_sentinel.py` → `POST /api/v1/auth/local/issue-launch-code` (`cli-bearer` only; cookie returns `403`) |
| 1. Dashboard loads live backend data | **PASS** | `01_dashboard_live.png` |
| `B1` URL fragment `#launch=<code>` cleared immediately | **PASS** | `window.location.hash === ""` |
| `B1` Zero sensitive credentials in `localStorage`/`sessionStorage` | **PASS** | `localStorage.length === 0 && sessionStorage.length === 0` |
| 2. Project creation & listing in Web UI | **PASS** | `02_projects.png` |
| 3. Asset creation & listing in Web UI | **PASS** | Registered `http://127.0.0.1:18080/` |
| 4 & 5. Mock scan submitted via Web UI + progress/final status | **PASS** | `03_scans_web.png` (`DEMO/MOCK`, `Status: Succeeded (100%) • Via: web`) |
| 6. Findings appear in UI (secrets redacted) | **PASS** | `04_findings_ui.png` (`Set-Cookie: [REDACTED]`, `Authorization: [REDACTED]`; zero canary leaks) |
| 7. CLI connects to live backend & submits mock scan | **PASS** | `sentinel_cli.cli mock-scan` succeeded via `B2` token |
| 8. CLI-created job appears in Web UI | **PASS** | `05_scans_after_refresh_cli_parity.png` (`Via: cli`) |
| 9. Web-created job appears through CLI | **PASS** | `sentinel_cli.cli jobs` returned both `web` and `cli` jobs |
| 10. Browser refresh preserves authenticated state | **PASS** | `page.reload()` called `GET /api/v1/auth/local/session` (`200 OK`) via `HttpOnly` cookie and kept session intact |
| Live replay rejection (`launch_code` reused) | **PASS** | Returned `401` |
| Live DNS-rebinding / invalid `Host` rejection | **PASS** | Returned `403` |
| Live cross-origin `Origin` rejection | **PASS** | Returned `403` |

### Captured Screenshots (`docs/stage-1/evidence/`)
1. `docs/stage-1/evidence/01_dashboard_live.png`
2. `docs/stage-1/evidence/02_projects.png`
3. `docs/stage-1/evidence/03_scans_web.png`
4. `docs/stage-1/evidence/04_findings_ui.png`
5. `docs/stage-1/evidence/05_scans_after_refresh_cli_parity.png`

---

## 3. Defects Found & Remediated During Final Verification

1. **Browser refresh lost session UI state (`apps/web/` + `routes.py`):** Added `GET /api/v1/auth/local/session` (restores `csrf_nonce` using the `HttpOnly` cookie without `localStorage`) and `POST /api/v1/auth/local/issue-launch-code` (strictly restricted to `cli-bearer`, returns `403` to browser cookies).
2. **Comma-separated `SENTINEL_ALLOWED_ORIGINS` env parsing bug (`settings.py`):** `pydantic-settings` tried JSON-decoding `list[str]` before the validator ran. Fixed with `Annotated[list[str], NoDecode]` and added regression test `test_allowed_origins_env_comma_separated`.
3. **Loopback proxy-leak / sandbox proxy interception (`launch_sentinel.py`, `cli.py`):** Added `trust_env=False` to local `httpx.Client` instances so `B2` bearer tokens and `B1` launch codes are never routed through `HTTP_PROXY`.
4. **SQLite concurrent-write hygiene (`database.py`):** Added `PRAGMA busy_timeout=10000;` alongside `WAL` and `foreign_keys=ON`.
5. **React effect stability (`apps/web/src/app/page.tsx` + `api.ts`):** Added `cache: "no-store"` on `apiRequest` and stabilized `refreshAll` (`useCallback([])` with functional `selectedProjectId` updater).

---

## 4. Windows Worker-Isolation Feasibility Results (`ISO-01..ISO-08`)

Executed via `workers/isolation_harness/run_iso_feasibility.py` (harmless synthetic canary processes only; zero real scanners, zero external connections, zero OS setting changes).

Full report: `workers/isolation_harness/ISO_FEASIBILITY_RESULTS.md` & `iso_feasibility_results.json`  
`win32security.CreateRestrictedToken` API present: **`True`**

| ID | Domain | Status | Summary Evidence |
|---|---|---|---|
| **ISO-01** | Core DB, config, secrets & user files (R/W/M/D) | **FAILED** | Same-user-SID child process **read** `canary.db` (`READ_OK:15`) despite user-only DACL. |
| **ISO-02** | DPAPI & Credential Manager access | **FAILED** | Same-user-SID child process **decrypted** `CurrentUser` DPAPI blob. (Credential Manager **UNTESTED**; shares same SID boundary.) |
| **ISO-03** | Inherited handles, env vars & per-job temp dir | **PASSED** | `close_fds=True` + minimal env blocked `SENTINEL_ISO_CANARY_ENV` (`LEAKED=False`). |
| **ISO-04** | Job Object resource & lifecycle containment | **PASSED** | `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` terminated child PID `21200`. *(Containment only, NOT isolation.)* |
| **ISO-05** | OS-level outbound network restrictions | **UNSUPPORTED** | Non-admin host cannot enforce Windows Firewall / AppContainer net caps without admin/VM/Docker. |
| **ISO-06** | Path traversal & reparse validation | **PASSED** | `resolve_within_root` blocked `..\\core_protected\\canary.secret`. |
| **ISO-07** | Temp-file cleanup & crash recovery | **PASSED** | Per-job temp workspace removed cleanly (+ startup purge tested in pytest). |
| **ISO-08** | Scanner compatibility under Restricted Token/AppContainer | **UNTESTED** | Real scanner binaries explicitly not invoked in Stage 1. |

**Clear Separation:** **4 PASSED** (`ISO-03`, `04`, `06`, `07`) · **2 FAILED** (`ISO-01`, `02`) · **1 UNSUPPORTED** (`ISO-05`) · **1 UNTESTED** (`ISO-08`).

---

## 5. Remaining Risks & Stage 1 Acceptance Recommendation

- **Same-user Windows Residual Risk (Empirically Confirmed):** Under standard non-admin single-user Windows execution, **process separation and Windows Job Objects do NOT isolate Sentinel's SQLite DB, config, DPAPI blobs, or `B2` runtime token file from a compromised child process running as the same user SID.**
- **Minor UI polish note:** Two benign console `404` logs appeared in headless Chrome (likely `/favicon.ico`); zero API endpoints returned `>=400` during the live E2E flow.
- **Explicit Recommendation:**
  - **Stage 1 Core Foundation:** **READY TO ACCEPT** (all 10 live browser/CLI flows, `B1`/`B2` bootstrap verification, redaction, migrations, typecheck, build, and 23/23 backend tests pass).
  - **Real Scanner Execution (`Nuclei`, `OWASP ZAP`, `Semgrep`, `Trivy`, `Nmap`):** **DO NOT ENABLE YET.** Keep `allow_real_scanners=false` until the project owner explicitly decides between: (1) prototyping a `CreateRestrictedToken`/AppContainer sandbox (`ISO-08`), (2) explicitly accepting same-user residual risk for checksum-verified first-party adapters only, or (3) requiring WSL2/VM/container isolation for scanner execution.

All prior documentation baselines (`v0.1`, `v0.2`, `v0.3`, `v0.3.1`) and research archives remain untouched.

---

## Addendum — Stage 1 Security Hardening Milestone (2026-12-24)

A focused security-hardening pass was completed against baseline commit `f6941e6ad54a318529832a9ed7049a673fc4df7e` (mock adapters only; `allow_real_scanners=false` enforced throughout):

- **Worker supervision (P1):** Replaced thread-based execution with separately supervised child processes (`sentinel.workers.runner_process`), `WindowsJobObject` (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), minimal env, `close_fds=True`, bounded real-time `read1` output cap, confirmed termination prior to temp cleanup, and `supervisor.shutdown()` on backend exit.
- **SSRF / DNS / redirects (P2):** Enabled DNS resolution in `prepare_scan_job`, added alternate IPv4 parsing and expanded metadata blocklists, and added `NetworkTargetPolicy` with DNS pinning and redirect-hop revalidation.
- **Redaction (P3):** Expanded URL credential/query/fragment redaction and ensured targets, scopes, assets, finding endpoints, reports, and audit records are redacted before persistence.
- **Request body limits (P4):** Rewrote `LocalApiSecurityMiddleware` as pure ASGI middleware enforcing actual received byte counts across chunked/streamed/spoofed/conflicting `Content-Length` requests before handlers execute.
- **Fail-safe storage (P5):** Fail-closed ACL (`SetNamedSecurityInfo`) and DPAPI protection (removed silent Windows plaintext fallback), atomic protected writes, concurrent init lock, and existing-file ACL verification.
- **Additional hardening (P6):** Removed user-controlled `run_sync` from the API, sanitized launcher/CLI errors, added `referrer: "no-referrer"`, and hardened `scripts/verify_stage1_live.py` (always-written evidence JSON, process exit states, bounded timeouts, strict readiness checks).

**Hardening verification results:** `35/35` backend pytest passed (`6.99s`), Alembic `upgrade → downgrade → upgrade` passed (exit `0`), frontend `typecheck` + `build` passed (exit `0`), live Playwright Chrome + CLI E2E passed (`16/16`), secret pattern scan returned `0` hits.  
**Full deliverables:** `docs/stage-1-security-hardening/` (`SECURITY_HARDENING_REPORT.md`, `SECURITY_TEST_MATRIX.md`, `ISOLATION_DECISION.md`, `REMAINING_RISKS.md`).  
**Real scanner execution remains disabled** pending owner decisions on `ISO-01`/`ISO-02`/`ISO-05`/`ISO-08`.
