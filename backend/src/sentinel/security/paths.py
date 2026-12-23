"""Safe filesystem path handling, traversal prevention, and Windows DACL helpers."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    }
)


class UnsafePathError(ValueError):
    """Raised when a path fails traversal, filename, or symlink/reparse validation."""


def validate_safe_filename(name: str) -> str:
    """Validate a single filename segment (no separators, null bytes, or reserved names)."""
    if not name or "\x00" in name:
        raise UnsafePathError("Filename is empty or contains null byte.")
    if name in {".", ".."} or "/" in name or "\\" in name or ":" in name:
        raise UnsafePathError(f"Unsafe path separators in filename: {name!r}")
    stem = name.split(".")[0].upper()
    if stem in _WINDOWS_RESERVED_NAMES:
        raise UnsafePathError(f"Reserved Windows device name not allowed: {name!r}")
    if not _SAFE_SEGMENT_RE.match(name):
        raise UnsafePathError(f"Filename contains disallowed characters: {name!r}")
    return name


def resolve_within_root(root: Path, *parts: str) -> Path:
    """Resolve child path under `root` and block traversal or symlink/reparse escapes."""
    base = root.resolve(strict=False)
    for part in parts:
        validate_safe_filename(part)
    candidate = base.joinpath(*parts)

    # Reject symlink / NTFS reparse points on any existing component below base
    current = base
    for part in parts:
        current = current / part
        if current.exists() or current.is_symlink():
            if current.is_symlink():
                raise UnsafePathError(f"Symlink escape blocked: {current}")
            if _is_windows_reparse_point(current):
                raise UnsafePathError(f"Windows reparse point blocked: {current}")

    resolved = candidate.resolve(strict=False)
    try:
        resolved.relative_to(base)
    except ValueError as exc:
        raise UnsafePathError(f"Path traversal blocked outside root {base}: {resolved}") from exc
    return resolved


def _is_windows_reparse_point(path: Path) -> bool:
    if sys.platform != "win32":
        return False
    try:
        st = os.lstat(path)
        file_attributes = getattr(st, "st_file_attributes", 0)
        return bool(file_attributes & 0x0400)  # FILE_ATTRIBUTE_REPARSE_POINT
    except OSError:
        return False


def apply_current_user_only_acl(path: Path) -> bool:
    """Restrict a Windows file or directory DACL to the current user SID only.

    Returns True if applied successfully, False on non-Windows or if pywin32 is unavailable.
    Note: Does NOT protect against malicious processes running as the SAME Windows user SID.
    """
    if sys.platform != "win32":
        try:
            os.chmod(path, 0o700 if path.is_dir() else 0o600)
            return True
        except OSError:
            return False

    try:
        import ntsecuritycon
        import win32api
        import win32security

        user_name = win32api.GetUserNameEx(win32api.NameSamCompatible)
        user_sid, _, _ = win32security.LookupAccountName(None, user_name)

        dacl = win32security.ACL()
        if path.is_dir():
            inherit = ntsecuritycon.OBJECT_INHERIT_ACE | ntsecuritycon.CONTAINER_INHERIT_ACE
            dacl.AddAccessAllowedAceEx(
                win32security.ACL_REVISION,
                inherit,
                ntsecuritycon.FILE_ALL_ACCESS,
                user_sid,
            )
        else:
            dacl.AddAccessAllowedAce(
                win32security.ACL_REVISION,
                ntsecuritycon.FILE_ALL_ACCESS,
                user_sid,
            )

        sd = win32security.GetFileSecurity(str(path), win32security.DACL_SECURITY_INFORMATION)
        sd.SetSecurityDescriptorDacl(1, dacl, 0)
        # Protected DACL (disables inheritance from parent directory)
        win32security.SetFileSecurity(
            str(path),
            win32security.DACL_SECURITY_INFORMATION | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
            sd,
        )
        return True
    except Exception:
        return False
