"""Structured JSON logging with a strict allowlist of safe metadata."""

from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone

_SAFE_FIELDS = ("attempt", "completed", "reason", "requests_per_second", "status_code")


class JsonLogFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        event = getattr(record, "event", "application_event")
        payload: dict[str, object] = {
            "timestamp": datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
            "level": record.levelname.lower(),
            "event": str(event),
        }
        for name in _SAFE_FIELDS:
            value = getattr(record, name, None)
            if value is not None:
                payload[name] = value
        return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def configure_logging(level: str) -> logging.Logger:
    """Configure the application's JSON logger without printing secret values."""
    logger = logging.getLogger("http_status_mapper")
    logger.handlers.clear()
    logger.propagate = False
    if level == "off":
        logger.setLevel(logging.CRITICAL + 1)
        return logger

    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(JsonLogFormatter())
    logger.addHandler(handler)
    logger.setLevel(getattr(logging, level.upper()))
    return logger
