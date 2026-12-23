"""Structured JSON logging with mandatory recursive secret redaction."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any

from sentinel.security.redaction import redact_exception_message, redact_text, redact_value


class RedactingJsonFormatter(logging.Formatter):
    """Formats log records as JSON after scrubbing sensitive keys and values."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_text(record.getMessage()),
        }
        extra_data = getattr(record, "structured", None)
        if isinstance(extra_data, dict):
            payload["data"] = redact_value(extra_data)
        if record.exc_info and record.exc_info[1] is not None:
            payload["exception"] = redact_exception_message(record.exc_info[1])
        return json.dumps(payload, default=str)


def configure_logging(level: str = "INFO") -> None:
    root = logging.getLogger("sentinel")
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    root.handlers.clear()
    handler = logging.StreamHandler()
    handler.setFormatter(RedactingJsonFormatter())
    root.addHandler(handler)
    root.propagate = False


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(f"sentinel.{name}")
