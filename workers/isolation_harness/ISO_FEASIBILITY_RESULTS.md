# Windows Worker-Isolation Feasibility Results (`ISO-01..ISO-08`)

**Executed:** `2026-12-23T21:56:44.130833+00:00`  
**Platform:** `win32` | **Python:** `3.12.10`  
**`CreateRestrictedToken` API present:** `True`  
**Real scanners executed:** `False` (harmless synthetic canary processes only)

| Test ID | Domain | Status | Control Tested | Evidence | Residual Risk |
|---|---|---|---|---|---|
| **ISO-01** | Core DB, config, secrets & user files (R/W/M/D) | **FAILED** | Standard non-admin subprocess + user-only DACL (same SID) | rc=0, stdout=READ_OK:15 | CONFIRMED: Same-user-SID child process CAN read/modify/delete core DB, config, and secret files despite user-only DACL. Process separation alone does NOT protect secrets. |
| **ISO-02** | Windows DPAPI & Credential Manager access | **FAILED** | DPAPI CurrentUser decryption from same-user child process (CredMan not enumerated) | Same-user child process decrypted CurrentUser DPAPI blob. | CONFIRMED: Any process running as the same Windows user SID can invoke CryptUnprotectData on CurrentUser-scoped DPAPI blobs. Windows Credential Manager remains UNTESTED in this harness and shares the same-user SID boundary. |
| **ISO-03** | Inherited handles, env var allowlist & per-job temp dir | **PASSED** | shell=False, close_fds=True, explicit minimal env dict, per-job TEMP | rc=0, stdout=LEAKED=False | TEMP=C:\Users\Vinay\AppData\Local\Temp\sentinel_iso_xm7jszpj\job_temp | Env/handle hygiene passes cleanly, but is not a kernel filesystem boundary. |
| **ISO-04** | Job Object resource & lifecycle containment (process-tree kill) | **PASSED** | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE + ActiveProcessLimit=2 | KILL_ON_JOB_CLOSE terminated child PID 21200 (rc=0). | Resource/lifecycle containment ONLY — NOT filesystem or secret-store security isolation. |
| **ISO-05** | OS-level outbound network access restrictions | **UNSUPPORTED** | Non-admin Windows single-user host (no firewall rules / no AppContainer net capability) | Sentinel does not modify Windows Firewall or require Admin/Docker. Policy/SSRF validation runs in Sentinel core. | A compromised scanner binary can initiate arbitrary outbound TCP/UDP connections unless AppContainer/VM/firewall isolation is applied. |
| **ISO-06** | Path traversal & reparse-point validation (Sentinel resolver) | **PASSED** | sentinel.security.paths.resolve_within_root traversal rejection | traversal_blocked=True (NTFS junction/symlink creation skipped if unprivileged). | Protects Sentinel's own file operations; does NOT stop a same-user binary invoking OS APIs directly. |
| **ISO-07** | Temporary-file cleanup & crash recovery | **PASSED** | Per-job temp workspace cleanup (plus ArtifactStore.purge_orphaned_temp_dirs verified in pytest) | temp_dir_removed=True | SSD wear-leveling prevents guaranteed physical secure erase of unlinked files. |
| **ISO-08** | Scanner compatibility under Restricted Token / AppContainer | **UNTESTED** | Explicitly NOT executed in Stage 1 (real scanners forbidden). | Nuclei, OWASP ZAP, Semgrep, and Trivy binaries were NOT invoked. | Restricted Token / AppContainer compatibility with JVM (ZAP), Python venv (Semgrep), Go binaries (Nuclei/Trivy), and OCI cache remains unverified. |

## Gate Conclusion (ADR-0004)

**REAL SCANNER EXECUTION MUST REMAIN DISABLED** until the project owner reviews these results and either:
1. Authorizes prototyping a `CreateRestrictedToken` / AppContainer sandbox against real tools in a dedicated test stage, **or**
2. Explicitly accepts the documented same-user Windows residual risk for checksum-verified first-party adapters only, **or**
3. Requires optional WSL2 / VM / container isolation for scanner execution.
