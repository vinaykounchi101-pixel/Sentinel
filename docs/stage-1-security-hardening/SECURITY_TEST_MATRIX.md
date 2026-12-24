# Sentinel — Stage 1 Security Hardening Test Matrix

**Date:** 2026-12-24  
**Baseline Commit:** `f6941e6ad54a318529832a9ed7049a673fc4df7e`  
**Note:** Synthetic canary values and mock adapters ONLY. Zero real scanners executed.

| Finding / ID | Test Name | Expected Behavior | Actual Result | Status | Evidence Reference |
|---|---|---|---|---|---|
| **P1-01** | `test_p1_worker_ignores_cancel_is_force_terminated` | Worker ignoring cancel is force-terminated at timeout and temp workspace is deleted only afterward | `status == "TimedOut"`, temp dir removed | **PASS** | `backend/tests/test_security_hardening.py` |
| **P1-02** | `test_p1_worker_spawn_child_tree_terminated_on_cancel` | Cancelling a job kills the spawned child process PID as well as the worker | Child PID confirmed dead via OS handle check, `status == "Cancelled"`, temp dir removed | **PASS** | `backend/tests/test_security_hardening.py` |
| **P1-03** | `test_p1_worker_crash_handled_cleanly` | Abrupt worker crash (`os._exit(42)`) transitions job to `Failed` with exit code `42` and cleans temp dir | `status == "Failed"`, `exit_code == 42`, temp dir removed | **PASS** | `backend/tests/test_security_hardening.py` |
| **P1-04** | `test_p1_user_run_sync_ignored_in_api` | User-supplied `run_sync=True` is ignored by API; job returns `Queued` immediately | `status == "Queued"` immediately | **PASS** | `backend/tests/test_security_hardening.py` |
| **P1-05** | `test_mock_scan_fail_oversized_and_cancel` | Fail, oversized stdout limit, and slow cancel scenarios terminate cleanly | All 3 pass; oversized rejected with `exceeds configured limit` | **PASS** | `backend/tests/test_worker_and_api.py` |
| **P1-06** | `test_p1_suspended_job_object_assign_failure_fails_closed` | Suspended worker whose Job Object assignment fails is killed before resume and job marked `Failed` | `status == "Failed"`, error cites Job Object | **PASS** | `backend/tests/test_security_hardening.py` |
| **P2-01** | `test_p2_alternate_ip_and_metadata_hostnames_blocked` | Decimal/hex/octal/short loopback, IPv4-mapped IPv6, cloud metadata hostnames/IPs, and `ftp://` rejected | All 10 raise `ScopeViolationError` | **PASS** | `backend/tests/test_security_hardening.py` |
| **P2-02** | `test_p2_dns_resolution_rebinding_and_redirects` | Validated DNS pinned; rebinding IP change, bad DNS IP, redirect to private/out-of-scope host, loops, and excess redirects blocked | All assertions pass | **PASS** | `backend/tests/test_security_hardening.py` |
| **P2-03** | `test_p2_enforcement_level_explicit_and_non_mock_gate` | Validation marks `pre_validation_only` / `connection_time_enforced=False`; non-mock without enforcing transport fails closed | Raises `ScopeViolationError` for non-mock; mock allowed | **PASS** | `backend/tests/test_security_hardening.py` |
| **P3-01** | `test_p3_url_creds_and_query_params_redacted_without_corrupting_normal_urls` | URL passwords, secret query/fragment params redacted; normal `?page=2&sort=asc` preserved | All canary tokens removed; normal URL unchanged | **PASS** | `backend/tests/test_security_hardening.py` |
| **P3-02** | `test_p3_no_canary_secrets_in_db_api_or_reports` | Asset URLs, job targets, findings, evidence, and reports contain zero canary secrets in API or raw SQLite dump | Raw `iterdump()` and API responses contain zero canary secrets | **PASS** | `backend/tests/test_security_hardening.py` |
| **P4-01** | `test_p4_actual_body_limit_chunked_exact_malformed_and_conflicting` | Exact limit passes; oversized CL, chunked w/o CL, spoofed CL rejected with `413` before handler; malformed/conflicting CL rejected with `400` | All 6 sub-cases pass; `handler_called is False` on rejections | **PASS** | `backend/tests/test_security_hardening.py` |
| **P5-01** | `test_p5_acl_failure_fails_closed` | ACL setup error raises `SecurityStorageError` when `required=True` | `SecurityStorageError` raised | **PASS** | `backend/tests/test_security_hardening.py` |
| **P5-02** | `test_p5_dpapi_failure_forbids_plaintext_fallback` | Windows DPAPI failure raises `SecurityStorageError` and `PLAIN_FALLBACK:` is rejected | `SecurityStorageError` raised | **PASS** | `backend/tests/test_security_hardening.py` |
| **P5-03** | `test_p5_concurrent_token_init_and_diagnostics_no_secret` | 6 concurrent token inits succeed atomically; diagnostics expose no token values; atomic write applies ACL | All assertions pass | **PASS** | `backend/tests/test_security_hardening.py` |
| **P6-01** | Live E2E (`verify_stage1_live.py`) | Separate backend/frontend processes, Playwright Chrome, CLI parity, strict readiness, always-written evidence JSON, accurate shutdown mode | **16/16 PASS**, `error: null`; `frontend` exit `1` & `backend` exit `3`, both `forced_termination` / `force_terminated` | **PASS** | `docs/stage-1/evidence/live_e2e_results.json` |
| **REG-01** | Full backend suite (`test_redaction`, `test_scope_and_paths`, `test_security_api`, `test_worker_and_api`, `test_security_hardening`) | No regressions | **37/37 PASS** (`10.54s`) | **PASS** | pytest output |
| **REG-02** | Alembic migrations (`upgrade → downgrade → upgrade`) | Reversible SQLite migration on temp DB | Exit `0` | **PASS** | alembic output |
| **REG-03** | Frontend `tsc --noEmit` + `next build` | Clean TypeScript & production build | Exit `0` | **PASS** | next build output |
| **SEC-01** | Secret pattern scan (`backend/src/`) | No accidental private keys / cloud tokens committed | `0` hits | **PASS** | Python regex scan |
