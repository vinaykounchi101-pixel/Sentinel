# Sentinel — Stage 1 Security Hardening Report

**Date:** 2026-12-24  
**Repository:** `vinaykounchi101-pixel/Sentinel`  
**Branch:** `main`  
**Baseline Commit:** `f6941e6ad54a318529832a9ed7049a673fc4df7e`  
**Real Scanners Executed:** **NONE** (`allow_real_scanners=false` enforced throughout)

---

## 1. Executive Summary

All safely remediable findings across Priorities 1–6 were verified against baseline source code, fixed with minimal targeted changes, and validated by regression tests (`35/35` pytest, Alembic `upgrade → downgrade → upgrade`, frontend `tsc --noEmit` + `next build`, and `16/16` live Playwright Chrome + CLI E2E checks).

**Unresolved blockers before real scanners can be enabled:** Same-user Windows SID isolation (`ISO-01`, `ISO-02`), OS-level outbound network enforcement (`ISO-05`), and scanner compatibility under Restricted Token/AppContainer (`ISO-08`). See `ISOLATION_DECISION.md` and `REMAINING_RISKS.md`.

---

## 2. Verified Findings, Root Causes & Remediations

### Priority 1 — Worker Lifecycle & Process Supervision
- **Verified Status:** **CONFIRMED & FIXED (containment only; NOT isolation)**
- **Root Cause:** `WorkerSupervisor._execute_job` ran adapters inside Python daemon threads. On timeout it waited 1s, marked `TimedOut`, and deleted the per-job temp directory even if the thread was still alive. `job_objects.py` only probed `win32job` without creating/assigning Job Objects. No `shutdown()` hook existed.
- **Changed Files:**
  - `backend/src/sentinel/workers/job_objects.py` (added `WindowsJobObject` + `force_kill_process_tree`)
  - `backend/src/sentinel/workers/runner_process.py` (new standalone mock-only worker subprocess entrypoint)
  - `backend/src/sentinel/workers/supervisor.py` (subprocess execution, `shell=False`, `close_fds=True`, minimal env, Job Object assignment, real-time `read1` bounded stdout/stderr capture, confirmed termination before status update & temp cleanup, `shutdown()`)
  - `backend/src/sentinel/main.py` (calls `supervisor.shutdown(timeout_seconds=5.0)` in lifespan exit)
- **Key Bug Found During Testing:** `proc.stdout.read(8192)` buffered small JSON-line events (`child_pid`, `progress`) and `overflow_event` raced with `proc.poll()`. Fixed with `read1(8192)` and post-loop `overflow_event` check.
- **Residual Risk:** Windows Job Objects provide lifecycle/resource containment only — NOT filesystem/DPAPI isolation.

### Priority 2 — SSRF, DNS Rebinding & Redirect Enforcement
- **Verified Status:** **CONFIRMED & FIXED (control-plane policy; OS egress enforcement remains unresolved)**
- **Root Cause:** `services.prepare_scan_job` passed `resolve_dns=False`. `scope.py` did not parse alternate IPv4 forms (decimal/hex/octal/short), lacked several cloud metadata hostnames/IPs, and had no centralized pinned DNS or redirect-hop revalidation policy.
- **Changed Files:**
  - `backend/src/sentinel/security/scope.py` (alternate IPv4 normalization via `socket.inet_aton`, IPv4-mapped IPv6 unwrapping, expanded metadata IP/hostname blocklists, port validation, `NetworkTargetPolicy` with `resolve_and_pin_target`, `assert_pinned_connection_unchanged`, and `validate_redirect_hop`)
  - `backend/src/sentinel/application/services.py` (uses `NetworkTargetPolicy.resolve_and_pin_target(target)` in `prepare_scan_job`)
- **Residual Risk:** External scanner binaries open their own sockets; full connection-time enforcement requires an egress proxy or container/VM network boundary.

### Priority 3 — Sensitive-Data Redaction Across Persistence & Responses
- **Verified Status:** **CONFIRMED & FIXED**
- **Root Cause:** `redaction.py` missed secret URL query/fragment parameters and URL-encoded `user%3Apass@`. `services.py` did not redact `scope` names/targets, `asset.value`/`canonical_key`, `job.target`, or `report.summary_json`. `supervisor.py` persisted `finding.endpoint_or_location` and `asset.value` raw.
- **Changed Files:**
  - `backend/src/sentinel/security/redaction.py` (URL `user:pass@` incl. `%3a`, secret query/fragment params preserving normal params like `?page=2&sort=asc`)
  - `backend/src/sentinel/application/services.py` (redacts scope, asset, job target, profile/job options, report summary before DB persistence; strips `run_sync`)
  - `backend/src/sentinel/workers/supervisor.py` (redacts `job.target`, `asset.value`, `finding.endpoint_or_location`, and audit/error payloads before persistence)

### Priority 4 — Enforce Actual Request Body Limits
- **Verified Status:** **CONFIRMED & FIXED**
- **Root Cause:** `LocalApiSecurityMiddleware` only checked the `Content-Length` header, allowing missing/chunked/spoofed/conflicting headers to bypass `max_request_bytes`.
- **Changed Files:**
  - `backend/src/sentinel/security/middleware.py` (rewritten as pure ASGI middleware; rejects malformed/negative/conflicting `Content-Length` with `400`, reads actual request body chunks up to `max_request_bytes + 1` with `body_read_timeout_seconds`, returns `413` **before** downstream handlers are invoked, avoids `BaseHTTPMiddleware` deadlocks)

### Priority 5 — Fail-Safe Storage Permissions & Secret Protection
- **Verified Status:** **CONFIRMED & FIXED**
- **Root Cause:** `apply_current_user_only_acl` swallowed all exceptions and callers ignored its return value. `_dpapi_protect` silently fell back to `PLAIN_FALLBACK:` on Windows. Token files were written non-atomically before ACL application, with no concurrency lock or existing-file ACL check.
- **Changed Files:**
  - `backend/src/sentinel/security/paths.py` (`SecurityStorageError`, `SetNamedSecurityInfo` with `PROTECTED_DACL_SECURITY_INFORMATION`, `required=True` fail-closed mode, `verify_current_user_only_acl` blocking broad SIDs and recognizing `S-1-3-4` owner rights, `atomic_write_protected_bytes`)
  - `backend/src/sentinel/security/local_api.py` (removed silent Windows plaintext fallback, rejects `PLAIN_FALLBACK:` when `require_dpapi=True`, atomic protected token writes, `_token_init_lock`, existing-file ACL verification on read, non-secret `protection_diagnostics()`)
  - `backend/src/sentinel/infrastructure/artifacts.py` (`required=True` ACL enforcement and atomic protected artifact writes)

### Priority 6 — Additional Hardening
- **Verified Status:** **CONFIRMED & FIXED**
- **Changed Files:**
  - `backend/src/sentinel/security/paths.py` (post-resolve `os.lstat` re-check to narrow symlink/reparse TOCTOU)
  - `backend/src/sentinel/api/routes.py` (removed user-controlled `run_sync` from `POST /api/v1/jobs`; added non-secret `cli_protection_diagnostics` to `/api/v1/system/status`)
  - `apps/web/src/app/page.tsx` (removed `run_sync`; polls async supervised worker job until terminal status)
  - `apps/web/src/app/layout.tsx` (added `referrer: "no-referrer"`)
  - `apps/cli/src/sentinel_cli/cli.py` (client-side polling for `--sync`; sanitized error output)
  - `scripts/launch_sentinel.py` (sanitized error output; does not echo arbitrary backend response body)
  - `scripts/verify_stage1_live.py` (always writes `live_e2e_results.json` in `finally:`, captures process exit codes/states, bounded subprocess timeouts, strict Sentinel readiness checks)

---

## 3. Verification Results Summary

| Suite | Command | Exit Code | Result |
|---|---|---|---|
| Backend pytest | `pytest -v -c backend/pyproject.toml backend/tests` | `0` | **37 passed, 0 failed, 1 benign warning** (`10.54s`) |
| Alembic migrations | `upgrade head` → `downgrade base` → `upgrade head` (temp SQLite DB) | `0` | **PASS** |
| Frontend typecheck + build | `npm.cmd run typecheck` + `npm.cmd run build` | `0` | **PASS** (`next@15.5.31`, `/` `6.43 kB`, `First Load JS 109 kB`) |
| Live Browser + CLI E2E | `python scripts/verify_stage1_live.py` | `0` | **16/16 PASS** (`error: null`; `frontend` exit `1` & `backend` exit `3`, both `forced_termination`) |
| Secret-pattern source scan | Python regex scan of `backend/src/` | `0` | **0 hits** |

### Final Closeout Addendum (2026-12-24, post-`befcbd3`)
- **Job Object creation race closed:** `supervisor.py` spawns Windows workers with `CREATE_SUSPENDED`, calls `assign_process`, fails closed if assignment fails, and only then calls `resume_main_thread(pid)`.
- **SSRF boundary explicit:** `TargetValidationResult` carries `enforcement_level="pre_validation_only"` and `connection_time_enforced=False`; `NetworkTargetPolicy.require_connection_time_enforcer` blocks non-mock network adapters lacking an enforcing transport/proxy.
- **Shutdown evidence accurate:** `verify_stage1_live.py` attempts `CTRL_BREAK_EVENT`/`SIGTERM` first and honestly labels Windows fallback kills as `forced_termination` / `force_terminated` (never graceful).
- **Stage 1 status:** **CLOSED** for mock-only foundation. Real scanner execution remains **DISABLED** pending owner isolation/egress decisions (`G-S3`).

Baseline documentation (`docs/blueprint-v0.3.1/` and prior versions) and research archives were left untouched.
