"""Structured logging and separate audit logging with secret redaction."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SENSITIVE_KEYS = frozenset({
    "token",
    "access_token",
    "refresh_token",
    "passphrase",
    "passphrase_hash",
    "code",
    "code_verifier",
    "authorization",
})


def redact_dict(data: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of data with sensitive keys redacted."""
    out: dict[str, Any] = {}
    for k, v in data.items():
        if k.lower() in SENSITIVE_KEYS:
            out[k] = "[REDACTED]"
        elif isinstance(v, dict):
            out[k] = redact_dict(v)
        else:
            out[k] = v
    return out


class JsonFormatter(logging.Formatter):
    """Format log records as single-line JSON."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        extra = getattr(record, "extra_data", None)
        if isinstance(extra, dict):
            payload["data"] = redact_dict(extra)
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)


def setup_logging(level: str = "INFO", audit_log_path: str = "logs/audit.log") -> logging.Logger:
    """Configure root structured logger and separate audit logger."""
    root = logging.getLogger("mac_gemini_mcp")
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    root.handlers.clear()

    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(JsonFormatter())
    root.addHandler(stream_handler)

    audit_path = Path(audit_log_path)
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    audit_logger = logging.getLogger("mac_gemini_mcp.audit")
    audit_logger.setLevel(logging.INFO)
    audit_logger.propagate = False
    audit_logger.handlers.clear()

    file_handler = logging.FileHandler(audit_path, encoding="utf-8")
    file_handler.setFormatter(JsonFormatter())
    audit_logger.addHandler(file_handler)

    return root


def log_audit(event: str, **details: Any) -> None:
    """Write an entry to the audit log."""
    audit_logger = logging.getLogger("mac_gemini_mcp.audit")
    audit_logger.info(event, extra={"extra_data": details})
