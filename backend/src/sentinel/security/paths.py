"""Safe filesystem path handling, traversal prevention, and fail-safe Windows DACL helpers."""

from __future__ import annotations

import os
import re
import secrets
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


class SecurityStorageError(RuntimeError):
    """Raised when required ACL/DACL or DPAPI storage protection cannot be established."""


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


def _assert_no_symlink_or_reparse(path: Path) -> None:
    """Reject symlinks and NTFS reparse points using lstat (no following)."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if os.path.islink(path):
        raise UnsafePathError(f"Symlink escape blocked: {path}")
    if sys.platform == "win32":
        file_attributes = getattr(st, "st_file_attributes", 0)
        if file_attributes & 0x0400:  # FILE_ATTRIBUTE_REPARSE_POINT
            raise UnsafePathError(f"Windows reparse point blocked: {path}")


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
        _assert_no_symlink_or_reparse(current)

    resolved = candidate.resolve(strict=False)
    try:
        resolved.relative_to(base)
    except ValueError as exc:
        raise UnsafePathError(f"Path traversal blocked outside root {base}: {resolved}") from exc

    # Re-check resolved leaf to narrow TOCTOU window
    _assert_no_symlink_or_reparse(resolved)
    return resolved


def apply_current_user_only_acl(path: Path, *, required: bool = False) -> bool:
    """Restrict a file or directory DACL to the current user SID only.

    When `required=True`, raises `SecurityStorageError` if protection cannot be applied
    (fail-closed). Never modifies ACLs outside the specified target path.
    Note: Does NOT protect against malicious processes running as the SAME Windows user SID.
    """
    if sys.platform != "win32":
        try:
            os.chmod(path, 0o700 if path.is_dir() else 0o600)
            return True
        except OSError as exc:
            if required:
                raise SecurityStorageError(f"Failed to set restrictive POSIX mode on {path.name}: {exc}") from exc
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

        # Use SetNamedSecurityInfo (properly honors PROTECTED_DACL_SECURITY_INFORMATION)
        win32security.SetNamedSecurityInfo(
            str(path),
            win32security.SE_FILE_OBJECT,
            win32security.DACL_SECURITY_INFORMATION | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            dacl,
            None,
        )
        return True
    except Exception as exc:
        if required:
            raise SecurityStorageError(
                f"Failed to apply required current-user-only DACL on {path.name}: {type(exc).__name__}: {exc}"
            ) from exc
        return False


def verify_current_user_only_acl(path: Path) -> tuple[bool, str]:
    """Verify whether `path` has a restrictive current-user-only DACL/mode."""
    if not path.exists():
        return False, "missing"
    if sys.platform != "win32":
        mode = os.lstat(path).st_mode & 0o777
        if mode & 0o077:
            return False, f"permissive_posix_mode:{oct(mode)}"
        return True, f"posix_mode:{oct(mode)}"

    try:
        import win32api
        import win32security

        user_name = win32api.GetUserNameEx(win32api.NameSamCompatible)
        user_sid, _, _ = win32security.LookupAccountName(None, user_name)
        user_sid_str = win32security.ConvertSidToStringSid(user_sid)
        sd = win32security.GetFileSecurity(
            str(path),
            win32security.DACL_SECURITY_INFORMATION | win32security.OWNER_SECURITY_INFORMATION,
        )
        owner_sid = sd.GetSecurityDescriptorOwner()
        owner_is_user = owner_sid is not None and win32security.ConvertSidToStringSid(owner_sid) == user_sid_str
        dacl = sd.GetSecurityDescriptorDacl()
        if dacl is None:
            return False, "null_dacl"
        ace_count = dacl.GetAceCount()
        if ace_count == 0:
            return False, "empty_dacl"
        broad_sids = {
            "S-1-1-0",       # Everyone
            "S-1-5-7",       # Anonymous Logon
            "S-1-5-11",      # Authenticated Users
            "S-1-5-32-545",  # BUILTIN\Users
            "S-1-5-32-546",  # BUILTIN\Guests
        }
        has_user = False
        extra_sids: list[str] = []
        for i in range(ace_count):
            ace = dacl.GetAce(i)
            ace_sid = ace[2]
            sid_str = win32security.ConvertSidToStringSid(ace_sid)
            if sid_str in broad_sids:
                return False, f"broad_sid_in_dacl:{sid_str}"
            if sid_str == user_sid_str or (sid_str == "S-1-3-4" and owner_is_user):
                has_user = True
            else:
                extra_sids.append(sid_str)
        if not has_user:
            return False, "current_user_sid_missing"
        if extra_sids:
            return True, f"user_dacl_with_system_or_host_sids:{len(extra_sids)}"
        return True, "user_only_dacl"
    except Exception as exc:
        return False, f"acl_check_error:{type(exc).__name__}"


def atomic_write_protected_bytes(
    dest: Path,
    data: bytes,
    *,
    require_acl: bool = True,
) -> bool:
    """Atomically write bytes via unpredictable sibling temp file with ACL applied first."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = dest.parent / f".{dest.name}.{secrets.token_hex(8)}.tmp"
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    acl_ok = False
    try:
        os.close(fd)
        fd = -1
        acl_ok = apply_current_user_only_acl(tmp_path, required=require_acl)
        with tmp_path.open("wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, dest)
        # Re-verify / ensure ACL on destination path
        acl_ok = apply_current_user_only_acl(dest, required=require_acl) and acl_ok
        return acl_ok
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise
