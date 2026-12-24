# Sentinel — Worker Isolation Decision Record (`Stage 1 Security Hardening`)

**Date:** 2026-12-24  
**Baseline Commit:** `f6941e6ad54a318529832a9ed7049a673fc4df7e`  
**Real Scanners Enabled:** **NO** (`allow_real_scanners=false`)

---

## 1. Current Windows Isolation Boundary

Sentinel executes mock worker jobs as **separately supervised child processes** (`sentinel.workers.runner_process`) under the current non-admin Windows user SID with:
- `shell=False`, explicit argv array, `close_fds=True`, per-job `cwd`
- Minimal explicit environment (`PATH`, `SYSTEMROOT`, `WINDIR`, `COMSPEC`, `PATHEXT`, `PYTHONPATH`, `PYTHONNOUSERSITE`, `TEMP`/`TMP`/`TMPDIR` pointed at the per-job workspace)
- Windows Job Object containment (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, `JOB_OBJECT_LIMIT_ACTIVE_PROCESS`) assigned **while the worker is `CREATE_SUSPENDED`**, resumed via `resume_main_thread(pid)` only after assignment succeeds (fails closed if assignment fails), with `taskkill /F /T /PID` fallback
- Bounded execution time, bounded stdout/stderr byte capture, and confirmed termination before workspace cleanup

## 2. What Windows Job Objects Do and Do Not Protect

| Capability | Provided by Job Objects? | Status |
|---|---|---|
| Process-tree termination on cancel/timeout/shutdown | **Yes** | Verified (`test_p1_worker_spawn_child_tree_terminated_on_cancel`, `ISO-04`) |
| Active process count / basic resource limits | **Yes** | Configured (`active_process_limit=8`) |
| Filesystem read/write/delete isolation from same-user data | **No** | **FAILED** in `ISO-01` (`canary.db` read by child process) |
| DPAPI / Credential Manager isolation | **No** | **FAILED** in `ISO-02` (`CurrentUser` DPAPI blob decrypted by child) |
| Outbound network / SSRF OS-level enforcement | **No** | **UNSUPPORTED** on non-admin host (`ISO-05`) |

> **Never describe Windows Job Objects as a security sandbox.** They provide lifecycle and resource containment only.

## 3. Tested vs. Proposed Controls

### Actually Tested (`ISO-01..ISO-08` & Stage 1 Hardening)
- **PASSED (`ISO-03`, `04`, `06`, `07` + P1 tests):** Minimal env & `close_fds`, Job Object process-tree kill (including spawned child PID & cancel-ignoring worker), path traversal/reparse blocking, per-job temp cleanup after confirmed termination.
- **FAILED (`ISO-01`, `02`):** Same-user-SID child process can read Sentinel DB/files and decrypt `CurrentUser` DPAPI blobs despite user-only DACLs.
- **UNSUPPORTED (`ISO-05`):** OS-level outbound network restriction without admin/VM/container.
- **UNTESTED (`ISO-08`):** Real scanner binary compatibility under Restricted Token or AppContainer.

### Proposed (Not Yet Implemented / Requires Owner Decision)
1. **Windows `CreateRestrictedToken` / AppContainer Prototype (`ISO-08`):**
   - Pros: Native Windows, no VM overhead, can restrict SID/DACL access and network capabilities.
   - Trade-offs: Complex compatibility testing per scanner (`Nuclei`, `ZAP`, `Semgrep`, `Trivy`), AppContainer networking rules require explicit configuration.
2. **WSL2 / VM / Container Isolation:**
   - Pros: Strongest practical isolation boundary for filesystem, DPAPI/Credential Manager, and egress networking (dedicated virtual network / proxy).
   - Trade-offs: Higher setup complexity, requires WSL2/Docker/VM installation (cannot be done without owner approval and system-level changes).
3. **Dedicated Egress Proxy for Connection-Time SSRF Enforcement:**
   - Required to eliminate DNS-rebinding/redirect TOCTOU for external scanner binaries that open their own sockets.

## 4. Decision & Recommendation

**Do NOT enable real scanners (`allow_real_scanners` MUST remain `false`).**  
No evidence supports claiming filesystem, secret-store, or OS-level network isolation on standard non-admin Windows hosts. Enabling real scanners requires an explicit owner decision on the isolation architecture and completed verification of `ISO-08`.
