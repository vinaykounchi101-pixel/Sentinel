"""Windows Job Object helper for RESOURCE AND LIFECYCLE CONTAINMENT.

IMPORTANT (Blueprint v0.3.1 / ADR-0004):
Windows Job Objects provide process-tree termination on cancel/timeout and
active-process / basic memory limits ONLY.
They do NOT constitute filesystem, DPAPI, Credential Manager, or secret-store
security isolation. Never describe this class as a security sandbox.
"""

from __future__ import annotations

import os
import subprocess
import sys
from dataclasses import dataclass


@dataclass(frozen=True)
class ContainmentStatus:
    platform: str
    job_object_available: bool
    is_security_sandbox: bool = False
    note: str = (
        "Windows Job Objects provide resource/lifecycle containment only "
        "(process-tree kill, basic limits) — NOT filesystem or secret-store isolation."
    )


def probe_job_object_support() -> ContainmentStatus:
    if sys.platform != "win32":
        return ContainmentStatus(
            platform=sys.platform,
            job_object_available=False,
            is_security_sandbox=False,
            note="Non-Windows host; Windows Job Objects unavailable.",
        )
    try:
        import win32job  # noqa: F401

        return ContainmentStatus(
            platform="win32",
            job_object_available=True,
            is_security_sandbox=False,
        )
    except ImportError:
        return ContainmentStatus(
            platform="win32",
            job_object_available=False,
            is_security_sandbox=False,
            note="pywin32 win32job module not installed.",
        )


class WindowsJobObject:
    """Manages a Windows Job Object for deterministic process-tree termination.

    NOTE: This is lifecycle/resource containment ONLY, NOT a security sandbox.
    """

    def __init__(
        self,
        *,
        active_process_limit: int = 8,
        job_memory_limit_bytes: int | None = None,
    ) -> None:
        self._handle = None
        self.active_process_limit = active_process_limit
        self.job_memory_limit_bytes = job_memory_limit_bytes
        if sys.platform == "win32":
            self._create_job()

    @property
    def active(self) -> bool:
        return self._handle is not None

    def _create_job(self) -> None:
        import win32job

        handle = win32job.CreateJobObject(None, "")
        info = win32job.QueryInformationJobObject(handle, win32job.JobObjectExtendedLimitInformation)
        limit_flags = win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if self.active_process_limit > 0:
            limit_flags |= win32job.JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            info["BasicLimitInformation"]["ActiveProcessLimit"] = self.active_process_limit
        if self.job_memory_limit_bytes is not None and self.job_memory_limit_bytes > 0:
            limit_flags |= win32job.JOB_OBJECT_LIMIT_JOB_MEMORY
            info["JobMemoryLimit"] = int(self.job_memory_limit_bytes)
        info["BasicLimitInformation"]["LimitFlags"] = limit_flags
        win32job.SetInformationJobObject(handle, win32job.JobObjectExtendedLimitInformation, info)
        self._handle = handle

    def assign_process(self, proc: subprocess.Popen[bytes]) -> bool:
        """Assign a running Popen process to this Job Object."""
        if self._handle is None or sys.platform != "win32":
            return False
        import win32api
        import win32con
        import win32job

        proc_handle = win32api.OpenProcess(
            win32con.PROCESS_SET_QUOTA | win32con.PROCESS_TERMINATE | win32con.PROCESS_QUERY_LIMITED_INFORMATION,
            False,
            proc.pid,
        )
        try:
            win32job.AssignProcessToJobObject(self._handle, proc_handle)
            return True
        finally:
            win32api.CloseHandle(proc_handle)

    def terminate(self, exit_code: int = 137) -> bool:
        """Terminate all processes assigned to this Job Object."""
        if self._handle is None or sys.platform != "win32":
            return False
        import win32job

        try:
            win32job.TerminateJobObject(self._handle, exit_code)
            return True
        except Exception:
            return False

    def active_process_count(self) -> int | None:
        """Return number of active processes in this Job Object, if available."""
        if self._handle is None or sys.platform != "win32":
            return None
        import win32job

        try:
            accounting = win32job.QueryInformationJobObject(
                self._handle, win32job.JobObjectBasicAccountingInformation
            )
            return int(accounting.get("ActiveProcesses", 0))
        except Exception:
            return None

    def close(self) -> None:
        if self._handle is None:
            return
        try:
            import win32api

            win32api.CloseHandle(self._handle)
        except Exception:
            pass
        finally:
            self._handle = None

    def __enter__(self) -> WindowsJobObject:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()


def force_kill_process_tree(pid: int) -> None:
    """Fallback process-tree kill when a Job Object is unavailable."""
    if sys.platform == "win32":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(pid)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            shell=False,
            check=False,
            timeout=10,
        )
    else:
        import signal

        try:
            os.killpg(os.getpgid(pid), signal.SIGKILL)
        except OSError:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
