"""Central recursive secret redaction pipeline (SRS-EVID-003, SRS-NUC-002).

Redacts secrets BEFORE persistent storage across:
- Raw/original-format scanner outputs (including nested extracted-results)
- Scan targets, asset URLs, and finding endpoints/locations
- Normalized findings
- Structured logs and audit events
- Exception messages / tracebacks
- Reports and diagnostic exports
"""

from __future__ import annotations

import re
from typing import Any

REDACTED = "[REDACTED]"

# Field names whose values must always be redacted recursively
SENSITIVE_KEY_NAMES = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api_key",
        "apikey",
        "api-key",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "bearer",
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "private_key",
        "session",
        "session_id",
        "sessionid",
        "csrf",
        "x-sentinel-csrf",
        "sentinel_session",
        "launch_code",
        "aws_secret_access_key",
        "connection_string",
    }
)

# Regex patterns scrubbed inside any string (including URLs, extracted-results, curl-command, logs)
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # HTTP header lines (Set-Cookie, Cookie, Authorization, X-API-Key)
    (
        re.compile(
            r"(?im)\b(Set-Cookie|Cookie|Authorization|Proxy-Authorization|X-API-Key|X-Sentinel-CSRF)\s*:\s*[^\r\n]+"
        ),
        rf"\1: {REDACTED}",
    ),
    # Bearer tokens
    (
        re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9\-._~+/]+=*"),
        rf"\1{REDACTED}",
    ),
    # Connection strings / URLs with embedded user:pass@host (including URL-encoded colon %3A)
    (
        re.compile(r"(?i)\b([a-z][a-z0-9+.\-]*://[^:/\s]+(?::|%3a))([^@\s]+)(@)"),
        rf"\1{REDACTED}\3",
    ),
    # Secret URL query / fragment parameters (preserves non-sensitive params like page=2&sort=asc)
    (
        re.compile(
            r"(?i)([?&#](?:session(?:_?id)?|sid|phpsessid|jsessionid|connect\.sid|csrftoken|csrf|"
            r"auth(?:_?token)?|access_?token|refresh_?token|id_?token|api_?key|client_?secret|"
            r"secret|password|passwd|pwd|token|launch(?:_?code)?|sig|signature|"
            r"x-amz-signature|x-amz-credential|x-amz-security-token|jwt|key)=)([^&#\s\"')]+)"
        ),
        rf"\1{REDACTED}",
    ),
    # Common key=value or cookie name=value strings (handles Nuclei extracted-results!)
    (
        re.compile(
            r"(?i)\b(session(?:_?id)?|phpsessid|jsessionid|connect\.sid|csrftoken|auth_token|"
            r"access_token|refresh_token|id_token|api_?key|client_?secret|secret|password|passwd|pwd|token)"
            r"\s*=\s*['\"]?([^'\"\s;&,)]+)"
        ),
        rf"\1={REDACTED}",
    ),
    # PEM private keys
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        REDACTED,
    ),
    # AWS access keys / GitHub / OpenAI / generic sk- style tokens
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), REDACTED),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), REDACTED),
    (re.compile(r"\bsk-[A-Za-z0-9\-_]{16,}\b"), REDACTED),
    # JWTs (three base64url segments)
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        REDACTED,
    ),
)

_MAX_RECURSION_DEPTH = 32


def redact_text(value: str) -> str:
    """Apply conservative secret-scrubbing patterns to a string."""
    if not value:
        return value
    result = value
    for pattern, replacement in _SECRET_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def redact_value(value: Any, *, key_name: str | None = None, _depth: int = 0) -> Any:
    """Recursively redact sensitive keys and string patterns across nested structures.

    Covers dicts, lists, tuples, sets, exceptions, and arbitrary objects converted safely.
    Explicitly inspects Nuclei-style `extracted-results` lists and embedded HTTP headers.
    """
    if _depth > _MAX_RECURSION_DEPTH:
        return "[TRUNCATED_DEPTH]"

    if key_name is not None:
        normalized_key = key_name.strip().lower()
        if normalized_key in SENSITIVE_KEY_NAMES:
            if isinstance(value, (dict, list, tuple)):
                return [REDACTED] if isinstance(value, (list, tuple)) else {k: REDACTED for k in value}
            return REDACTED

    if value is None or isinstance(value, (bool, int, float)):
        return value

    if isinstance(value, str):
        return redact_text(value)

    if isinstance(value, bytes):
        return redact_text(value.decode("utf-8", errors="replace"))

    if isinstance(value, dict):
        return {
            str(k): redact_value(v, key_name=str(k), _depth=_depth + 1)
            for k, v in value.items()
        }

    if isinstance(value, list):
        return [redact_value(item, _depth=_depth + 1) for item in value]

    if isinstance(value, tuple):
        return [redact_value(item, _depth=_depth + 1) for item in value]

    if isinstance(value, BaseException):
        return redact_text(f"{type(value).__name__}: {value}")

    return redact_text(str(value))


def redact_exception_message(exc: BaseException) -> str:
    """Return a secret-scrubbed single-line exception description safe for logs/API errors."""
    return redact_text(f"{type(exc).__name__}: {exc}")
