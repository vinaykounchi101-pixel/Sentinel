"""Stage 3 scanner adapter registry (Nuclei, OWASP ZAP, Semgrep CE, Trivy).

All four adapters are marked `is_mock=False` and FAIL CLOSED until every mandatory
Stage 3 security gate passes AND the isolated WSL2 worker is verified.
"""

from __future__ import annotations

import shutil
from typing import Any

from sentinel.workers.adapters.nuclei_adapter import NucleiAdapter
from sentinel.workers.adapters.semgrep_adapter import SemgrepAdapter
from sentinel.workers.adapters.trivy_adapter import TrivyAdapter
from sentinel.workers.adapters.zap_adapter import ZapAdapter
from sentinel.workers.protocol import ScannerAdapter


def get_stage3_adapters() -> list[ScannerAdapter]:
    return [
        NucleiAdapter(),
        ZapAdapter(),
        SemgrepAdapter(),
        TrivyAdapter(),
    ]


def probe_host_binary_presence() -> dict[str, dict[str, Any]]:
    """Read-only PATH inspection of scanner binaries (NEVER executes them)."""
    checks = {
        "nuclei": ["nuclei"],
        "zap": ["zap", "zap.bat", "zap.sh"],
        "semgrep": ["semgrep"],
        "trivy": ["trivy"],
    }
    out: dict[str, dict[str, Any]] = {}
    for adapter_id, candidates in checks.items():
        found_path: str | None = None
        for name in candidates:
            hit = shutil.which(name)
            if hit:
                found_path = hit
                break
        out[adapter_id] = {
            "found_on_windows_host": found_path is not None,
            "windows_host_execution_allowed": False,
            "note": (
                "Detected on Windows host PATH; execution remains forbidden outside an isolated WSL2 worker."
                if found_path
                else "Not detected on Windows host PATH."
            ),
        }
    return out
