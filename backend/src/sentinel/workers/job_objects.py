"""Windows Job Object helper for RESOURCE AND LIFECYCLE CONTAINMENT.

IMPORTANT (Blueprint v0.3.1 / ADR-0004):
Windows Job Objects provide process-tree termination on cancel/timeout and
active-process / basic memory limits ONLY.
They do NOT constitute filesystem, DPAPI, Credential Manager, or secret-store
security isolation. Never describe this class as a security sandbox.
"""

from __future__ import annotations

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
