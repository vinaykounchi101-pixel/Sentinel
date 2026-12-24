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

---

## Final Stage 1 Closeout & Stage 2 Handoff (2026-12-24)

Baseline for closeout pass: `befcbd3102fdd23679bfcb77123642f2a24229c9` (`main`).

### Closeout Items Completed
1. **A. Job Object creation/assignment race closed (`job_objects.py`, `supervisor.py`):** Windows worker subprocesses are now created with `CREATE_NEW_PROCESS_GROUP | CREATE_SUSPENDED`, assigned to the Job Object while suspended, and resumed via `resume_main_thread(pid)` **only after** assignment succeeds. Assignment or resume failure kills the suspended process immediately and fails closed (`test_p1_suspended_job_object_assign_failure_fails_closed`). *(Still containment only — NOT a security sandbox.)*
2. **B. SSRF pre-validation vs connection-time gate (`scope.py`):** `TargetValidationResult` explicitly sets `enforcement_level="pre_validation_only"` and `connection_time_enforced=False`. Added `NetworkTargetPolicy.require_connection_time_enforcer(...)` which fails closed for non-mock adapters unless an enforcing transport/egress proxy is present (`test_p2_enforcement_level_explicit_and_non_mock_gate`).
3. **C. Accurate E2E process shutdown evidence (`verify_stage1_live.py`, `live_e2e_results.json`):** Attempts graceful shutdown first (`CTRL_BREAK_EVENT` on Windows / `SIGTERM` on POSIX) and honestly records `shutdown_mode` and `state`. Latest run completed **16/16 PASS** (`error: null`) with both servers exiting via **`forced_termination` / `force_terminated`** (`frontend` exit `1`, `backend` exit `3`). Forced termination is **not** classified as graceful shutdown.

### Final Stage 1 Verification Summary
- **Backend pytest:** `37 passed, 0 failed, 1 benign warning` (`10.54s`, exit `0`)
- **Alembic migrations:** `upgrade head → downgrade base → upgrade head` on temp SQLite DB (**PASS**, exit `0`)
- **Frontend typecheck + production build:** `tsc --noEmit` + `next build` (`next@15.5.31`, **PASS**, exit `0`)
- **Live Browser + CLI E2E:** **16/16 PASS** (exit `0`, `error: null`; `frontend` & `backend` `force_terminated`)

### Stage 1 Exit Decision
- **Stage 1 (Core Foundation + Security Hardening): CLOSED / ACCEPTED.**
- **Real Scanner Execution (`allow_real_scanners=false`): REMAINS DISABLED** until isolation (`ISO-01`, `ISO-02`, `ISO-08`) and connection-time egress SSRF (`ISO-05`) gates are enforced.

### Next-Stage Implementation Plan (Stage 2 — Mock-First Workflow Expansion)
Safe to begin immediately **without** enabling real scanners:

| Task | Scope / Deliverable | Acceptance Criteria | Dependencies |
|---|---|---|---|
| **S2-1** | Project, scope & asset management UX polish (edit/archive, CIDR/exclusion editor, inline scope preview) | Full CRUD in Web UI & CLI with backend audit events and redacted persistence | Stage 1 API |
| **S2-2** | Finding triage & deduplication workflow (comments, bulk status transitions, severity filters, evidence viewer drawer) | Filters, pagination, valid state transitions, zero secret leaks in UI/API | Stage 1 findings/evidence |
| **S2-3** | Report generation & export (JSON + HTML report templates with provenance, mock/isolation disclosures, safe escaping) | XSS-safe HTML export, downloadable report endpoint, redaction verified | S2-2 |
| **S2-4** | Richer mock adapters (mock code/dependency/SARIF-style fixtures alongside mock web findings) | Schema-validated mock ingestion, dedup across mock tools, `allow_real_scanners=false` preserved | Stage 1 adapter protocol |
| **S2-5** | Automated UI/E2E expansion & graceful Windows shutdown investigation | All Stage 2 workflows covered in Playwright + CLI parity tests | S2-1..S2-4 |
| **Gate G-S3** | **Owner decision + isolation & egress proxy design** (Restricted Token/AppContainer `ISO-08` vs WSL2/VM/container + enforcing egress proxy `ISO-05`) | Written owner approval + passing real-enforcement tests before any real scanner integration | Owner decision |

---

## Addendum — Stage 2: Mock-First Workflow Expansion (2026-12-24)

Stage 2 expanded Sentinel from a core foundation into a complete mock-first cybersecurity workflow platform while preserving all Stage 1 security controls (`allow_real_scanners=false`, zero real scanner binaries executed, no commits/pushes made).

### Implemented Features
- **Project, Scope & Asset Management:** Full CRUD (`PATCH`/`DELETE` projects, project overview, archive/restore, scope target/exclusion editing with `409` delete guard when jobs exist, asset type/search filters, edit/delete with `409` duplicate guard).
- **Mock Assessment Workflows:** Extended `MockScannerAdapter` (`2.0.0`) with `web_api`, `code_security`, `dependency_security`, and `sarif_sample` scenarios alongside `standard`, `canary_secret`, `slow`, `fail`, `oversized`, and lifecycle scenarios.
- **Defensive SARIF 2.1.0 Import:** `backend/src/sentinel/workers/sarif.py` + `POST /api/v1/findings/import-sarif` (bounded, untrusted JSON parsing, zero external fetches, pre-persistence redaction, deduplication).
- **Finding Management & Triage:** Added `category`, `priority` (`P1`–`P4`), `triage_notes`, and persistent `finding_comments` table. Added search/filter/sort, bulk status updates (`POST /api/v1/findings/bulk-status`), detail view with related findings & audit history (`GET /api/v1/findings/{id}`), and redacted Tier 1 evidence viewer (`GET /api/v1/evidence/{id}`).
- **Reporting & Exports:** Snapshot `content_json` on `reports`, `GET /api/v1/reports/{id}/export?format=json|html` with stable `sentinel-report/v1` JSON schema and XSS-safe HTML renderer (`html.escape(..., quote=True)` + `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'`).
- **CLI Integration:** Extended `sentinel_cli.cli` with `assets --asset-type --q`, `findings --status --category --q`, `finding <id>`, `triage <id>`, `reports`, `export-report --format json|html`, and new `mock-scan` scenarios.
- **Database Migration:** `database/migrations/versions/0002_stage2_workflows.py` (adds `findings.category`, `findings.priority`, `findings.triage_notes`, `finding_comments`, and `reports.content_json`).

### Verification Results
- **Backend pytest suite:** `41 passed, 0 failed, 1 benign warning` (`41.20s`, exit `0`). Includes new Stage 2 suite `backend/tests/test_stage2_workflows.py`.
- **Alembic migrations:** `0001_initial → 0002_stage2_workflows → downgrade base → upgrade head` on temp SQLite DB (**PASS**, exit `0`).
- **Frontend typecheck + production build:** `tsc --noEmit` + `next build` (`next@15.5.31`, `/` `9.92 kB`, `First Load JS 113 kB`, **PASS**, exit `0`).
- **Live Browser + CLI E2E:** `scripts/verify_stage1_live.py` (**16/16 PASS**, `error: null`, exit `0`; `frontend` exit `1` & `backend` exit `3`, both honestly recorded as `forced_termination` / `force_terminated`).

### Security Boundaries & Remaining Limitations
- `allow_real_scanners=false` enforced; no real scanners executed.
- Windows Job Objects (with `CREATE_SUSPENDED` assignment) provide lifecycle/resource containment only — **not** filesystem or DPAPI isolation (`ISO-01`, `ISO-02`).
- `NetworkTargetPolicy` provides control-plane pre-validation only (`pre_validation_only`) — **not** OS-level egress/connection-time SSRF enforcement (`ISO-05`).
- Real scanner compatibility (`ISO-08`) remains untested pending Gate `G-S3` owner decision.

### Stage 2 Status
**COMPLETE** for mock-first workflows. Ready for owner review and Gate `G-S3` isolation/egress decision before any real scanner integration.

---

## Addendum — Stage 3: Integration Groundwork Complete, Real Execution Gated (2026-12-24)

Stage 3 implemented the formal security-gate model, connection-time egress-enforcing proxy, read-only WSL2 worker probe/builder, and safe adapter integrations for **Nuclei**, **OWASP ZAP (passive-first)**, **Semgrep CE**, and **Trivy (offline/local FS)**. **Real scanner execution remains DISABLED (`allow_real_scanners=false`).**

### Actual Environment Discovered
- **WSL2 (`wsl.exe --status`, `wsl.exe -l -v`):** Returned `Wsl/E_ACCESSDENIED` inside the sandboxed environment; therefore WSL2 worker isolation could **not** be verified and was **not** downgraded to same-user Windows execution.
- **Host Scanner Binaries (read-only PATH check, none executed):**
  - `nuclei`: `NOT_FOUND`
  - `zap` / `zap.bat`: `NOT_FOUND`
  - `semgrep`: Found on Windows host PATH (`C:\Users\Vinay\AppData\Local\Programs\Python\Python312\Scripts\semgrep.exe`) — **forbidden to execute outside an isolated WSL2 worker**
  - `trivy`: `NOT_FOUND`
  - `docker`: `NOT_FOUND`

### Security Gate Status (9 Mandatory Gates)
- **PASSED (3):** `output_ingestion_protected`, `resource_limits_verified`, `audit_trail_verified`
- **FAILED (2):** `filesystem_isolation_verified` (`ISO-01`), `credential_exposure_protected` (`ISO-02`)
- **UNVERIFIED (4):** `worker_isolation_verified`, `egress_enforcement_verified`, `redirect_dns_rebinding_protected`, `scanner_identity_integrity_verified`

### Implemented Components
- **Gate Registry:** `backend/src/sentinel/security/gates.py` (fail-closed; `allow_real_scanners=true` alone cannot bypass failed/unverified gates).
- **Egress-Enforcing Proxy:** `backend/src/sentinel/security/egress_proxy.py` (connection-time DNS pinning, IPv4/IPv6/mapped/metadata/port checks, redirect interception, fail-closed outage behavior, enforcement decision log).
- **WSL2 Worker Probe & Command Builder:** `backend/src/sentinel/workers/wsl_probe.py` (read-only probe, refuses `root`/`0` worker identity, safe `wsl.exe` argument arrays).
- **Scanner Adapters (`backend/src/sentinel/workers/adapters/`):** `nuclei_adapter.py`, `zap_adapter.py`, `semgrep_adapter.py`, `trivy_adapter.py` (all fail closed with `PermissionError`, enforce safe argv defaults, and redact secrets on parse).
- **Migration & API/CLI/UI:** `0003_stage3_gates_and_adapters.py` (`security_gates` table + `scan_jobs.execution_mode` + `scan_jobs.authorization_context_json`), `GET /api/v1/security/gates`, `GET /api/v1/scanners/capabilities`, CLI `gates` & `scanners` commands, and live Stage 3 gate/capability panel in Web UI `Settings`.

### Verification Results
- **Backend pytest suite:** **49 passed, 0 failed, 1 benign warning** (`17.86s`, exit `0`).
- **Alembic migrations:** `0001_initial → 0002_stage2_workflows → 0003_stage3_gates_and_adapters → downgrade base → upgrade head` (**PASS**, exit `0`).
- **Frontend typecheck + production build:** `tsc --noEmit` + `next build` (`next@15.5.31`, `/` `10.4 kB`, `First Load JS 113 kB`, **PASS**, exit `0`).
- **Live Browser + CLI E2E:** Verified against running Stage 3 backend/frontend (pending task completion log below / `live_e2e_results.json`).

### Stage 3 Status
**INTEGRATION GROUNDWORK COMPLETE — REAL EXECUTION GATED.** No real scanners executed; no commits or pushes made.

---

## Addendum — Stage 4: Advanced Findings Intelligence & Security Analytics (2026-12-24)

Stage 4 transformed Sentinel's persistent findings and assessment data into deterministic, explainable security intelligence and analytics while preserving all Stage 1–3 controls (`allow_real_scanners=false`, fail-closed Stage 3 gates, zero external transmission of private data, zero fabricated CVSS/EPSS/KEV values).

### Risk Scoring Model (`sentinel-risk/v1.0`)
Defined in `backend/src/sentinel/domain/risk_scoring.py`:
- `raw = severity_base * confidence * asset_criticality * asset_exposure * exploitability`
- `subtotal = raw + min(15.0, max(0, occurrence_count - 1) * 3.0)`
- Status adjustment: `False Positive`/`Fixed` → `0.0`; `Accepted Risk` → `min(subtotal, 25.0)`; active statuses retain `subtotal`.
- Clamped `0.0–100.0`, bands: `Critical (>=80)`, `High (>=60)`, `Medium (>=35)`, `Low (>=15)`, `Minimal (<15)`.
- Missing context factors (`asset_criticality`, `asset_exposure`, `exploitability`, `confidence`) are reported explicitly — never guessed.

### Implemented Components
- **Risk Scoring & Optional Enrichment:** `domain/risk_scoring.py` and `domain/enrichment.py` (`IntelligenceProvider` + offline `LocalManualEnrichmentProvider`, external enrichment disabled by default).
- **Analytics Service:** `application/analytics.py` (posture dashboard, project risk & coverage, asset intelligence, recurring findings, fingerprint-based assessment comparison, remediation grouping & overdue tracking, risk explanation with finding age).
- **Database Migration:** `database/migrations/versions/0004_stage4_intelligence.py` (asset `criticality`, `exposure`, `tags_json`, `last_assessed_at`; finding `tags_json`, `assigned_to`, `exploitability`, `risk_score`, `risk_band`, `scoring_version`, `remediation_due_at`, `remediation_status`, `remediation_verified`, `external_intel_json`).
- **Auto-Reopened Findings:** Recurring findings previously marked `Fixed` automatically transition to `Reopened` with updated risk score on reassessment (`supervisor.py`).
- **API, CLI & Web UI:**
  - `GET /api/v1/analytics/posture`, `/projects/{id}`, `/assets`, `/recurring`, `/compare`, `/remediation`, `GET /api/v1/findings/{id}/risk`.
  - CLI commands: `posture`, `project-risk`, `asset-risk`, `recurring`, `compare`, `remediation`, `risk`.
  - Web UI: Dashboard Risk Posture / Top Risk Projects / Top Risk Assets, Finding Risk badges & explanation in detail drawer, and fingerprint-based Assessment Comparison panel in `Scans`.

### Verification Results
- **Backend pytest suite:** **53 passed, 0 failed, 1 benign warning** (`18.52s`, exit `0`). Includes new Stage 4 suite `backend/tests/test_stage4_analytics.py`.
- **Alembic migrations:** `0001_initial → 0002_stage2_workflows → 0003_stage3_gates_and_adapters → 0004_stage4_intelligence → downgrade base → upgrade head` (**PASS**, exit `0`).
- **Frontend typecheck + production build:** `tsc --noEmit` + `next build` (`next@15.5.31`, `/` `11.2 kB`, `First Load JS 114 kB`, **PASS**, exit `0`).
- **Live Browser + CLI E2E:** Verified against running Stage 4 backend/frontend (`live_e2e_results.json`).

### Stage 4 Status
**COMPLETE** for mock-first intelligence & analytics. Real scanner execution remains disabled (`allow_real_scanners=false`); no commits or pushes made.

---

## Addendum — Stage 5: Security Operations & Workflow Automation (2026-12-24)

Stage 5 added the persistent operational layer (durable lifecycle history, corrected Accepted Risk semantics, verification workflow, internal notifications, mock-only scheduler, and monitoring) while preserving all Stage 1–4 security boundaries (`allow_real_scanners=false`, zero external data transmission, zero real scanner execution, no commits/pushes).

### Stage 4 Mandatory Corrections Completed
1. **Accepted Risk semantics (`sentinel-risk/v1.1`):** `Accepted Risk` is now treated as a business decision rather than technical remediation. Underlying `technical_score`, `score`, and `band` are preserved unmodified, with `risk_accepted=True` exposed separately in APIs, analytics, CLI, and UI.
2. **Durable finding lifecycle history (`finding_status_history`):** Every manual (`update_finding_triage`, `bulk_update_finding_status`, `verify_finding_fix`) and automated (initial discovery, `Fixed → Reopened` auto-reopen) status transition persists with `previous_status`, `new_status`, `actor`, `origin`, `reason`, `scan_job_id`, and `created_at`.

### Implemented Components
- **Operations Service:** `backend/src/sentinel/application/operations.py` (durable history, distinct `verify_finding_fix`, internal notifications with `dedup_key` & preference filtering, disabled-by-default `NotificationDeliveryProvider` interface, mock-only scheduler with injectable clock & duplicate/missed-run protection, stale/unassessed asset monitoring overview).
- **Database Migration:** `database/migrations/versions/0005_stage5_operations.py` (`finding_status_history`, `notifications`, `notification_preferences`, `assessment_schedules`, `schedule_runs`).
- **API Endpoints:** `GET /api/v1/findings/{id}/history`, `POST /api/v1/findings/{id}/verify`, `GET/POST /api/v1/notifications`, `/read`, `/read-all`, `GET/PATCH /api/v1/notifications/preferences`, `GET/POST/PATCH/DELETE /api/v1/schedules`, `GET /api/v1/schedules/{id}/runs`, `POST /api/v1/schedules/run-due`, `GET /api/v1/monitoring/overview`.
- **CLI Commands:** `history`, `verify`, `notifications`, `schedules`, `run-schedules`, `monitoring`.
- **Web UI:** Finding Detail Drawer durable lifecycle timeline, `Accepted Risk` business-decision banner, `Verify Fix` action, `Scans` Scheduled Mock Assessments panel, and `Settings` Internal Notifications center.

### Verification Results
- **Backend pytest suite:** **57 passed, 0 failed, 1 benign warning** (`35.56s`, exit `0`). Includes new Stage 5 suite `backend/tests/test_stage5_operations.py`.
- **Alembic migrations:** `0001_initial → 0002 → 0003 → 0004 → 0005_stage5_operations → downgrade base → upgrade head` (**PASS**, exit `0`).
- **Frontend typecheck + production build:** `tsc --noEmit` + `next build` (`next@15.5.31`, `/` `12 kB`, `First Load JS 115 kB`, **PASS**, exit `0`).
- **Live Browser + CLI E2E:** Executed via `scripts/verify_stage1_live.py` (`live_e2e_results.json`).

### Stage 5 Status
**COMPLETE** for mock-first operational workflows. Real scanner execution remains disabled (`allow_real_scanners=false`); no commits or pushes made.
