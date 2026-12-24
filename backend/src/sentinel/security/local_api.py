"""Local API bootstrap & CLI authorization (ADR-0003).

Implements:
- Option B1 (Browser): CSPRNG one-time launch code (in-memory only), atomic
  single-use exchange (race-safe), HttpOnly + SameSite=Strict session cookie,
  in-memory CSRF nonce header, expiry, revocation, and multi-instance isolation.
- Option B2 (CLI): Windows current-user-only DACL + DPAPI-encrypted runtime
  token file under `%DATA_DIR%/instances/<instance_id>/runtime.token`.
  Fail-closed: never silently downgrades DPAPI to plaintext on Windows when
  `require_dpapi=True`, and fails closed if required ACL setup fails.

Explicit Security Caveat (v0.3.1):
- B2 does NOT protect against malicious processes running under the SAME
  Windows user SID.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sentinel.security.paths import (
    SecurityStorageError,
    apply_current_user_only_acl,
    atomic_write_protected_bytes,
    verify_current_user_only_acl,
)


def _dpapi_protect(data: bytes, *, require_dpapi: bool = True) -> bytes:
    """Encrypt bytes using Windows DPAPI CurrentUser scope.

    Fail-closed on Windows when `require_dpapi=True`: raises `SecurityStorageError`
    rather than silently downgrading to plaintext.
    """
    if sys.platform != "win32":
        return b"PLAIN_NON_WIN:" + data
    try:
        import win32crypt

        blob = win32crypt.CryptProtectData(data, "SentinelLocalCliToken", None, None, None, 0)
        return b"DPAPI:" + blob
    except Exception as exc:
        if require_dpapi:
            raise SecurityStorageError(
                f"Windows DPAPI protection failed (plaintext fallback forbidden): {type(exc).__name__}: {exc}"
            ) from exc
        return b"PLAIN_FALLBACK:" + data


def _dpapi_unprotect(blob: bytes, *, require_dpapi: bool = True) -> bytes:
    if blob.startswith(b"DPAPI:") and sys.platform == "win32":
        import win32crypt

        _, decrypted = win32crypt.CryptUnprotectData(blob[len(b"DPAPI:") :], None, None, None, 0)
        return decrypted
    if blob.startswith(b"PLAIN_NON_WIN:"):
        if sys.platform == "win32" and require_dpapi:
            raise SecurityStorageError("Non-DPAPI token envelope rejected on Windows.")
        return blob[len(b"PLAIN_NON_WIN:") :]
    if blob.startswith(b"PLAIN_FALLBACK:"):
        if sys.platform == "win32" and require_dpapi:
            raise SecurityStorageError("Plaintext fallback token envelope rejected (DPAPI required).")
        return blob[len(b"PLAIN_FALLBACK:") :]
    raise ValueError("Unrecognized token file envelope format.")


@dataclass
class _LaunchCode:
    digest: bytes
    expires_at: float


@dataclass
class LocalSession:
    session_id_digest: bytes
    csrf_nonce: str
    created_at: float
    expires_at: float
    instance_id: str
    port: int


class LocalAuthManager:
    """Thread-safe local session & launch-code manager scoped to one backend instance."""

    def __init__(
        self,
        *,
        instance_id: str,
        port: int,
        token_path: Path,
        launch_code_ttl_seconds: int = 60,
        session_ttl_seconds: int = 28_800,
        token_file_enabled: bool = True,
        require_dpapi: bool = True,
        require_acl: bool = True,
    ) -> None:
        self.instance_id = instance_id
        self.port = port
        self.token_path = token_path
        self.launch_code_ttl_seconds = launch_code_ttl_seconds
        self.session_ttl_seconds = session_ttl_seconds
        self.token_file_enabled = token_file_enabled
        self.require_dpapi = require_dpapi
        self.require_acl = require_acl

        self._lock = threading.Lock()
        self._token_init_lock = threading.Lock()
        self._launch_codes: dict[str, _LaunchCode] = {}
        self._sessions: dict[str, LocalSession] = {}
        self._cli_token_digest: bytes | None = None
        self._cli_protection_mode: str = "disabled"
        self._acl_applied: bool = False
        self._dpapi_active: bool = False

    @property
    def cookie_name(self) -> str:
        return f"sentinel_session_{self.port}"

    @staticmethod
    def _hash_token(raw: str) -> bytes:
        return hashlib.sha256(raw.encode("utf-8")).digest()

    def initialize_cli_token(self) -> str:
        """Generate a >=256-bit CSPRNG CLI bearer token and persist atomically with ACL + DPAPI."""
        with self._token_init_lock:
            raw_token = secrets.token_urlsafe(32)
            with self._lock:
                self._cli_token_digest = self._hash_token(raw_token)

            if self.token_file_enabled:
                self.token_path.parent.mkdir(parents=True, exist_ok=True)
                apply_current_user_only_acl(self.token_path.parent, required=self.require_acl)
                protected = _dpapi_protect(raw_token.encode("utf-8"), require_dpapi=self.require_dpapi)
                encoded = base64.b64encode(protected)
                acl_ok = atomic_write_protected_bytes(
                    self.token_path,
                    encoded,
                    require_acl=self.require_acl,
                )
                self._acl_applied = acl_ok
                self._dpapi_active = protected.startswith(b"DPAPI:")
                if self._dpapi_active and acl_ok:
                    self._cli_protection_mode = "dpapi+user_dacl"
                elif self._dpapi_active:
                    self._cli_protection_mode = "dpapi_only"
                elif acl_ok:
                    self._cli_protection_mode = "user_dacl_only"
                else:
                    self._cli_protection_mode = "unprotected"
            return raw_token

    @property
    def cli_protection_mode(self) -> str:
        return self._cli_protection_mode

    def protection_diagnostics(self) -> dict[str, Any]:
        """Return non-secret protection posture diagnostics."""
        return {
            "mode": self._cli_protection_mode,
            "platform": sys.platform,
            "dpapi_active": self._dpapi_active,
            "acl_applied": self._acl_applied,
            "require_dpapi": self.require_dpapi,
            "require_acl": self.require_acl,
            "token_file_enabled": self.token_file_enabled,
        }

    def read_cli_token_from_file(self) -> str:
        """Read and decrypt the B2 runtime token file (verifying ACL when required)."""
        if not self.token_path.exists():
            raise FileNotFoundError(f"Runtime token file not found: {self.token_path}")
        if self.require_acl:
            ok, reason = verify_current_user_only_acl(self.token_path)
            if not ok:
                raise SecurityStorageError(
                    f"Runtime token file has unexpected permissions ({reason})."
                )
        raw_encoded = self.token_path.read_bytes()
        protected = base64.b64decode(raw_encoded)
        return _dpapi_unprotect(protected, require_dpapi=self.require_dpapi).decode("utf-8")

    def issue_launch_code(self) -> tuple[str, float]:
        """Issue an ephemeral >=256-bit one-time launch code (stored in memory only)."""
        raw_code = secrets.token_urlsafe(32)
        expires_at = time.monotonic() + self.launch_code_ttl_seconds
        digest = self._hash_token(raw_code)
        code_id = digest.hex()
        with self._lock:
            self._purge_expired_locked()
            self._launch_codes[code_id] = _LaunchCode(digest=digest, expires_at=expires_at)
        return raw_code, expires_at

    def exchange_launch_code(self, raw_code: str) -> tuple[str, str] | None:
        """Atomically redeem a one-time launch code for (session_id, csrf_nonce)."""
        if not raw_code or len(raw_code) < 16:
            return None
        candidate_digest = self._hash_token(raw_code)
        code_id = candidate_digest.hex()
        now = time.monotonic()

        with self._lock:
            self._purge_expired_locked(now)
            entry = self._launch_codes.pop(code_id, None)
            if entry is None:
                return None
            if not hmac.compare_digest(entry.digest, candidate_digest):
                return None
            if entry.expires_at <= now:
                return None

            session_id = secrets.token_urlsafe(32)
            csrf_nonce = secrets.token_urlsafe(32)
            session_digest = self._hash_token(session_id)
            session_key = session_digest.hex()
            self._sessions[session_key] = LocalSession(
                session_id_digest=session_digest,
                csrf_nonce=csrf_nonce,
                created_at=now,
                expires_at=now + self.session_ttl_seconds,
                instance_id=self.instance_id,
                port=self.port,
            )
            return session_id, csrf_nonce

    def verify_session(self, raw_session_id: str | None) -> LocalSession | None:
        if not raw_session_id:
            return None
        digest = self._hash_token(raw_session_id)
        key = digest.hex()
        now = time.monotonic()
        with self._lock:
            self._purge_expired_locked(now)
            session = self._sessions.get(key)
            if session is None:
                return None
            if not hmac.compare_digest(session.session_id_digest, digest):
                return None
            if session.instance_id != self.instance_id or session.port != self.port:
                return None
            return session

    def verify_csrf(self, session: LocalSession, csrf_header: str | None) -> bool:
        if not csrf_header:
            return False
        return hmac.compare_digest(session.csrf_nonce, csrf_header)

    def verify_cli_token(self, raw_token: str | None) -> bool:
        if not raw_token or self._cli_token_digest is None:
            return False
        candidate = self._hash_token(raw_token)
        return hmac.compare_digest(self._cli_token_digest, candidate)

    def revoke_session(self, raw_session_id: str | None) -> bool:
        if not raw_session_id:
            return False
        key = self._hash_token(raw_session_id).hex()
        with self._lock:
            return self._sessions.pop(key, None) is not None

    def revoke_all(self) -> None:
        with self._lock:
            self._launch_codes.clear()
            self._sessions.clear()
        if self.token_file_enabled and self.token_path.exists():
            try:
                self.token_path.unlink()
            except OSError:
                pass

    def _purge_expired_locked(self, now: float | None = None) -> None:
        current = now if now is not None else time.monotonic()
        expired_codes = [k for k, v in self._launch_codes.items() if v.expires_at <= current]
        for k in expired_codes:
            self._launch_codes.pop(k, None)
        expired_sessions = [k for k, v in self._sessions.items() if v.expires_at <= current]
        for k in expired_sessions:
            self._sessions.pop(k, None)
