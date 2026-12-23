"""Redaction tests covering cookies, Bearer, API keys, extracted-results, logs & exceptions."""

from __future__ import annotations

import json
import logging

from sentinel.observability.logging import RedactingJsonFormatter
from sentinel.security.redaction import REDACTED, redact_exception_message, redact_text, redact_value


def test_redact_text_headers_tokens_and_keys() -> None:
    sample = (
        "Set-Cookie: session_id=abc123SECRET; HttpOnly\n"
        "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.SIGVALUE123\n"
        "api_key=sk-1234567890abcdefghijklmnop\n"
        "postgres://admin:SuperPass!@db.internal:5432/sentinel"
    )
    scrubbed = redact_text(sample)
    assert "abc123SECRET" not in scrubbed
    assert "SIGVALUE123" not in scrubbed
    assert "sk-1234567890abcdefghijklmnop" not in scrubbed
    assert "SuperPass!" not in scrubbed
    assert REDACTED in scrubbed


def test_redact_nuclei_extracted_results_nested_leak() -> None:
    payload = {
        "template-id": "mock-cookie",
        "response": "HTTP/1.1 200 OK\r\nSet-Cookie: session_id=TOP_SECRET_COOKIE_1",
        "extracted-results": [
            "session_id=TOP_SECRET_COOKIE_1",
            "Authorization: Bearer MY_BEARER_TOKEN_XYZ",
            "token=MY_SECRET_TOKEN_999",
        ],
        "nested": {"api_key": "RAW_API_KEY_SHOULD_VANISH", "safe_note": "ok"},
    }
    redacted = redact_value(payload)
    serialized = json.dumps(redacted)
    for secret in (
        "TOP_SECRET_COOKIE_1",
        "MY_BEARER_TOKEN_XYZ",
        "MY_SECRET_TOKEN_999",
        "RAW_API_KEY_SHOULD_VANISH",
    ):
        assert secret not in serialized
    assert redacted["nested"]["safe_note"] == "ok"


def test_redact_logging_formatter_and_exception() -> None:
    formatter = RedactingJsonFormatter()
    record = logging.LogRecord(
        name="sentinel.test",
        level=logging.ERROR,
        pathname=__file__,
        lineno=1,
        msg="Failure sending Authorization: Bearer LOG_SECRET_TOKEN_42",
        args=(),
        exc_info=None,
    )
    record.structured = {"cookie": "sid=VERY_SECRET_SID", "job_id": "job-1"}
    out = formatter.format(record)
    assert "LOG_SECRET_TOKEN_42" not in out
    assert "VERY_SECRET_SID" not in out
    assert "job-1" in out

    exc_msg = redact_exception_message(RuntimeError("DB error postgres://u:MySecretPwd@host/db"))
    assert "MySecretPwd" not in exc_msg
    assert REDACTED in exc_msg
