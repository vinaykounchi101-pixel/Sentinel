"""Read-only WSL2 worker environment probe & safe command builder (Stage 3).

Never installs software, changes Windows settings, or silently downgrades to
same-user Windows execution. If WSL2 is unavailable or inaccessible
(e.g., `Wsl/E_ACCESSDENIED`), reports the exact limitation and fails closed.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class WslProbeResult:
    platform: str
    wsl_cli_present: bool
    accessible: bool
    distributions: list[str]
    worker_user_configured: bool
    automount_disabled: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _decode_wsl_output(raw: bytes) -> str:
    # wsl.exe often emits UTF-16LE on Windows
    if b"\x00" in raw:
        try:
            return raw.decode("utf-16-le", errors="replace").strip()
        except Exception:
            pass
    return raw.decode("utf-8", errors="replace").strip()


def probe_wsl2_environment(
    *,
    preferred_distro: str | None = None,
    worker_user: str = "sentinel-worker",
) -> WslProbeResult:
    """Inspect actual WSL2 availability without making any system changes."""
    if sys.platform != "win32":
        return WslProbeResult(
            platform=sys.platform,
            wsl_cli_present=False,
            accessible=False,
            distributions=[],
            worker_user_configured=False,
            automount_disabled=False,
            reason="Non-Windows host; WSL2 worker boundary not applicable.",
        )

    wsl_path = shutil.which("wsl.exe")
    if not wsl_path:
        return WslProbeResult(
            platform="win32",
            wsl_cli_present=False,
            accessible=False,
            distributions=[],
            worker_user_configured=False,
            automount_disabled=False,
            reason="wsl.exe not found on PATH.",
        )

    try:
        proc = subprocess.run(
            [wsl_path, "-l", "-q"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return WslProbeResult(
            platform="win32",
            wsl_cli_present=True,
            accessible=False,
            distributions=[],
            worker_user_configured=False,
            automount_disabled=False,
            reason=f"WSL2 probe failed: {type(exc).__name__}",
        )

    if proc.returncode != 0:
        err_text = _decode_wsl_output(proc.stderr or proc.stdout).replace("\r", " ").replace("\n", " ")
        return WslProbeResult(
            platform="win32",
            wsl_cli_present=True,
            accessible=False,
            distributions=[],
            worker_user_configured=False,
            automount_disabled=False,
            reason=f"WSL2 inaccessible (exit {proc.returncode}): {err_text[:200]}",
        )

    distros = [line.strip() for line in _decode_wsl_output(proc.stdout).splitlines() if line.strip()]
    if not distros:
        return WslProbeResult(
            platform="win32",
            wsl_cli_present=True,
            accessible=True,
            distributions=[],
            worker_user_configured=False,
            automount_disabled=False,
            reason="No WSL2 Linux distributions installed.",
        )

    distro = preferred_distro if preferred_distro in distros else distros[0]
    worker_ok = False
    automount_off = False
    notes: list[str] = []

    try:
        id_check = subprocess.run(
            [wsl_path, "-d", distro, "-u", worker_user, "--", "id", "-u"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            timeout=5,
            check=False,
        )
        if id_check.returncode == 0:
            uid = _decode_wsl_output(id_check.stdout).strip()
            worker_ok = uid.isdigit() and int(uid) > 0
            if not worker_ok:
                notes.append(f"Worker user {worker_user!r} resolved to unsafe UID {uid!r}.")
        else:
            notes.append(f"Non-root worker user {worker_user!r} not configured in {distro!r}.")

        conf_check = subprocess.run(
            [wsl_path, "-d", distro, "-u", worker_user if worker_ok else "root", "--", "cat", "/etc/wsl.conf"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            timeout=5,
            check=False,
        )
        if conf_check.returncode == 0:
            conf_text = _decode_wsl_output(conf_check.stdout).lower().replace(" ", "")
            automount_off = "enabled=false" in conf_text and "[automount]" in conf_text
            if not automount_off:
                notes.append("Windows drive automount is not explicitly disabled in /etc/wsl.conf.")
        else:
            notes.append("/etc/wsl.conf unreadable or absent.")
    except (OSError, subprocess.TimeoutExpired) as exc:
        notes.append(f"WSL2 distro verification error: {type(exc).__name__}")

    return WslProbeResult(
        platform="win32",
        wsl_cli_present=True,
        accessible=True,
        distributions=distros,
        worker_user_configured=worker_ok,
        automount_disabled=automount_off,
        reason="; ".join(notes) if notes else f"WSL2 distro {distro!r} verified.",
    )


def build_wsl_command(
    *,
    distro: str,
    worker_user: str,
    scanner_argv: list[str],
    workdir: str | None = None,
) -> list[str]:
    """Build a safe `wsl.exe` argument array (`shell=False`, non-root user enforced)."""
    if worker_user.strip().lower() in {"", "root", "0"}:
        raise ValueError("Refusing to execute scanner worker as root inside WSL2.")
    if not scanner_argv or not all(isinstance(a, str) and "\x00" not in a for a in scanner_argv):
        raise ValueError("Invalid scanner argument array.")
    cmd = ["wsl.exe", "-d", distro, "-u", worker_user]
    if workdir:
        cmd.extend(["--cd", workdir])
    cmd.append("--")
    cmd.extend(scanner_argv)
    return cmd
