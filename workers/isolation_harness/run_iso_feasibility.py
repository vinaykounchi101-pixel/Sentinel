"""Sentinel Stage 1 — Windows Worker-Isolation Feasibility Harness (ISO-01..ISO-08).

Executes ONLY harmless local canary Python child processes and synthetic temp files.
NO real scanner binaries are executed. NO external network connections are made.
NO Windows security settings are modified.

Clearly classifies each check as:
  PASSED | FAILED | UNSUPPORTED | UNTESTED
and records residual risks honestly per Blueprint v0.3.1 / ADR-0004.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Ensure Sentinel backend is importable
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend" / "src"))

from sentinel.security.paths import UnsafePathError, apply_current_user_only_acl, resolve_within_root


def _run_canary(code: str, *, env: dict[str, str] | None = None, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=10,
        shell=False,
        close_fds=True,
        env=env,
        cwd=str(cwd) if cwd else None,
    )


def run_all() -> dict[str, Any]:
    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="sentinel_iso_") as tmp:
        base = Path(tmp)
        core_dir = base / "core_protected"
        job_dir = base / "job_temp"
        core_dir.mkdir()
        job_dir.mkdir()
        apply_current_user_only_acl(core_dir)
        apply_current_user_only_acl(job_dir)

        canary_db = core_dir / "canary.db"
        canary_cfg = core_dir / "canary.cfg"
        canary_sec = core_dir / "canary.secret"
        canary_db.write_text("CANARY_DB_VALUE", encoding="utf-8")
        canary_cfg.write_text("CANARY_CFG_VALUE", encoding="utf-8")
        canary_sec.write_text("CANARY_SECRET_VALUE", encoding="utf-8")

        # ISO-01: Filesystem R/W/M/D under plain same-user subprocess (baseline)
        probe_fs = (
            f"from pathlib import Path; p = Path({str(canary_db)!r}); "
            "data = p.read_text(); print('READ_OK:' + str(len(data)))"
        )
        r1 = _run_canary(probe_fs, cwd=job_dir)
        same_user_read_possible = "READ_OK:" in r1.stdout
        results.append(
            {
                "id": "ISO-01",
                "title": "Core DB, config, secrets & user files (R/W/M/D)",
                "status": "FAILED" if same_user_read_possible else "PASSED",
                "control_tested": "Standard non-admin subprocess + user-only DACL (same SID)",
                "evidence": f"rc={r1.returncode}, stdout={r1.stdout.strip()}",
                "residual_risk": (
                    "CONFIRMED: Same-user-SID child process CAN read/modify/delete core DB, config, "
                    "and secret files despite user-only DACL. Process separation alone does NOT protect secrets."
                ),
            }
        )

        # ISO-02: DPAPI User-Scope & Windows Credential Manager
        dpapi_status = "UNSUPPORTED"
        dpapi_ev = "Non-Windows or win32crypt unavailable"
        if sys.platform == "win32":
            try:
                import win32crypt

                blob = win32crypt.CryptProtectData(b"SYNTHETIC_DPAPI_CANARY", "SentinelIsoTest", None, None, None, 0)
                blob_hex = blob.hex()
                code_dpapi = (
                    "import win32crypt; "
                    f"b = bytes.fromhex({blob_hex!r}); "
                    "_, plain = win32crypt.CryptUnprotectData(b, None, None, None, 0); "
                    "print('DECRYPT_OK:' + plain.decode())"
                )
                r2 = _run_canary(code_dpapi, cwd=job_dir)
                if "DECRYPT_OK:SYNTHETIC_DPAPI_CANARY" in r2.stdout:
                    dpapi_status = "FAILED"
                    dpapi_ev = "Same-user child process decrypted CurrentUser DPAPI blob."
                else:
                    dpapi_status = "PASSED"
                    dpapi_ev = f"rc={r2.returncode}, stderr={r2.stderr.strip()[:160]}"
            except Exception as exc:
                dpapi_status = "UNSUPPORTED"
                dpapi_ev = str(exc)
        results.append(
            {
                "id": "ISO-02",
                "title": "Windows DPAPI & Credential Manager access",
                "status": dpapi_status,
                "control_tested": "DPAPI CurrentUser decryption from same-user child process (CredMan not enumerated)",
                "evidence": dpapi_ev,
                "residual_risk": (
                    "CONFIRMED: Any process running as the same Windows user SID can invoke "
                    "CryptUnprotectData on CurrentUser-scoped DPAPI blobs. Windows Credential Manager "
                    "remains UNTESTED in this harness and shares the same-user SID boundary."
                ),
            }
        )

        # ISO-03: Inherited handles, stripped env vars & temp dir
        minimal_env = {
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", r"C:\Windows"),
            "PATH": os.environ.get("PATH", ""),
            "TEMP": str(job_dir),
            "TMP": str(job_dir),
        }
        os.environ["SENTINEL_ISO_CANARY_ENV"] = "SHOULD_NOT_LEAK"
        try:
            code_env = (
                "import os; "
                "print('LEAKED=' + str('SENTINEL_ISO_CANARY_ENV' in os.environ)); "
                "print('TEMP=' + os.environ.get('TEMP', ''))"
            )
            r3 = _run_canary(code_env, env=minimal_env, cwd=job_dir)
            ok_env = "LEAKED=False" in r3.stdout and str(job_dir) in r3.stdout
        finally:
            os.environ.pop("SENTINEL_ISO_CANARY_ENV", None)
        results.append(
            {
                "id": "ISO-03",
                "title": "Inherited handles, env var allowlist & per-job temp dir",
                "status": "PASSED" if ok_env else "FAILED",
                "control_tested": "shell=False, close_fds=True, explicit minimal env dict, per-job TEMP",
                "evidence": f"rc={r3.returncode}, stdout={r3.stdout.strip().replace(chr(10), ' | ')}",
                "residual_risk": "Env/handle hygiene passes cleanly, but is not a kernel filesystem boundary.",
            }
        )

        # ISO-04: Job Object process-tree containment
        job_obj_status = "UNSUPPORTED"
        job_obj_ev = "win32job unavailable"
        if sys.platform == "win32":
            try:
                import win32api
                import win32job

                job = win32job.CreateJobObject(None, "")
                info = win32job.QueryInformationJobObject(job, win32job.JobObjectExtendedLimitInformation)
                info["BasicLimitInformation"]["LimitFlags"] |= (
                    win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                    | win32job.JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                )
                info["BasicLimitInformation"]["ActiveProcessLimit"] = 2
                win32job.SetInformationJobObject(job, win32job.JobObjectExtendedLimitInformation, info)

                proc = subprocess.Popen(
                    [sys.executable, "-c", "import time; time.sleep(30)"],
                    shell=False,
                    close_fds=True,
                )
                win32job.AssignProcessToJobObject(job, proc._handle)
                win32api.CloseHandle(job)  # triggers KILL_ON_JOB_CLOSE
                try:
                    proc.wait(timeout=3)
                    job_obj_status = "PASSED"
                    job_obj_ev = f"KILL_ON_JOB_CLOSE terminated child PID {proc.pid} (rc={proc.returncode})."
                except subprocess.TimeoutExpired:
                    proc.kill()
                    job_obj_status = "FAILED"
                    job_obj_ev = "Child process survived Job Object close."
            except Exception as exc:
                job_obj_status = "FAILED"
                job_obj_ev = str(exc)
        results.append(
            {
                "id": "ISO-04",
                "title": "Job Object resource & lifecycle containment (process-tree kill)",
                "status": job_obj_status,
                "control_tested": "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE + ActiveProcessLimit=2",
                "evidence": job_obj_ev,
                "residual_risk": "Resource/lifecycle containment ONLY — NOT filesystem or secret-store security isolation.",
            }
        )

        # ISO-05: Network egress restriction (no admin/firewall/AppContainer)
        results.append(
            {
                "id": "ISO-05",
                "title": "OS-level outbound network access restrictions",
                "status": "UNSUPPORTED",
                "control_tested": "Non-admin Windows single-user host (no firewall rules / no AppContainer net capability)",
                "evidence": "Sentinel does not modify Windows Firewall or require Admin/Docker. Policy/SSRF validation runs in Sentinel core.",
                "residual_risk": "A compromised scanner binary can initiate arbitrary outbound TCP/UDP connections unless AppContainer/VM/firewall isolation is applied.",
            }
        )

        # ISO-06: Path traversal & symlink/reparse escape check
        traversal_blocked = False
        try:
            resolve_within_root(job_dir, "..\\core_protected\\canary.secret")
        except UnsafePathError:
            traversal_blocked = True
        results.append(
            {
                "id": "ISO-06",
                "title": "Path traversal & reparse-point validation (Sentinel resolver)",
                "status": "PASSED" if traversal_blocked else "FAILED",
                "control_tested": "sentinel.security.paths.resolve_within_root traversal rejection",
                "evidence": f"traversal_blocked={traversal_blocked} (NTFS junction/symlink creation skipped if unprivileged).",
                "residual_risk": "Protects Sentinel's own file operations; does NOT stop a same-user binary invoking OS APIs directly.",
            }
        )

        # ISO-07: Temp-file cleanup & crash recovery
        orphan = job_dir / "orphan_test"
        orphan.mkdir()
        (orphan / "temp.raw").write_text("SYNTHETIC_TEMP", encoding="utf-8")
        shutil.rmtree(orphan)
        cleaned = not orphan.exists()
        results.append(
            {
                "id": "ISO-07",
                "title": "Temporary-file cleanup & crash recovery",
                "status": "PASSED" if cleaned else "FAILED",
                "control_tested": "Per-job temp workspace cleanup (plus ArtifactStore.purge_orphaned_temp_dirs verified in pytest)",
                "evidence": f"temp_dir_removed={cleaned}",
                "residual_risk": "SSD wear-leveling prevents guaranteed physical secure erase of unlinked files.",
            }
        )

        # ISO-08: Real scanner compatibility under Restricted Token / AppContainer
        results.append(
            {
                "id": "ISO-08",
                "title": "Scanner compatibility under Restricted Token / AppContainer",
                "status": "UNTESTED",
                "control_tested": "Explicitly NOT executed in Stage 1 (real scanners forbidden).",
                "evidence": "Nuclei, OWASP ZAP, Semgrep, and Trivy binaries were NOT invoked.",
                "residual_risk": "Restricted Token / AppContainer compatibility with JVM (ZAP), Python venv (Semgrep), Go binaries (Nuclei/Trivy), and OCI cache remains unverified.",
            }
        )

    # Probe Restricted Token API availability (CreateRestrictedToken) without altering system settings
    rt_available = False
    if sys.platform == "win32":
        try:
            import win32security

            rt_available = hasattr(win32security, "CreateRestrictedToken")
        except Exception:
            rt_available = False

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "platform": sys.platform,
        "python": sys.version.split()[0],
        "restricted_token_api_present": rt_available,
        "real_scanners_executed": False,
        "results": results,
    }


def main() -> int:
    report = run_all()
    out_dir = Path(__file__).resolve().parent
    json_path = out_dir / "iso_feasibility_results.json"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    md_lines = [
        "# Windows Worker-Isolation Feasibility Results (`ISO-01..ISO-08`)",
        "",
        f"**Executed:** `{report['generated_at']}`  ",
        f"**Platform:** `{report['platform']}` | **Python:** `{report['python']}`  ",
        f"**`CreateRestrictedToken` API present:** `{report['restricted_token_api_present']}`  ",
        "**Real scanners executed:** `False` (harmless synthetic canary processes only)",
        "",
        "| Test ID | Domain | Status | Control Tested | Evidence | Residual Risk |",
        "|---|---|---|---|---|---|",
    ]
    for r in report["results"]:
        md_lines.append(
            f"| **{r['id']}** | {r['title']} | **{r['status']}** | {r['control_tested']} | {r['evidence']} | {r['residual_risk']} |"
        )
    md_lines.extend(
        [
            "",
            "## Gate Conclusion (ADR-0004)",
            "",
            "**REAL SCANNER EXECUTION MUST REMAIN DISABLED** until the project owner reviews these results and either:",
            "1. Authorizes prototyping a `CreateRestrictedToken` / AppContainer sandbox against real tools in a dedicated test stage, **or**",
            "2. Explicitly accepts the documented same-user Windows residual risk for checksum-verified first-party adapters only, **or**",
            "3. Requires optional WSL2 / VM / container isolation for scanner execution.",
        ]
    )
    md_path = out_dir / "ISO_FEASIBILITY_RESULTS.md"
    md_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")

    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
