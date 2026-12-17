"""Structured JSON logging. Messages are redacted because they may carry collected text."""

import json
import logging
from datetime import UTC, datetime

from .redaction import redact

FIELDS = ("correlation_id", "job_id", "event", "outcome", "status", "duration_ms")


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "at": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname,
            "service": record.name,
            "message": redact(record.getMessage())[0],
        }
        entry |= {f: getattr(record, f) for f in FIELDS if hasattr(record, f)}
        if record.exc_info:
            entry["exception"] = redact(self.formatException(record.exc_info))[0]
        return json.dumps(entry)


def configure(level: str) -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger("kavachsetu")
    root.handlers = [handler]
    root.setLevel(level)
    root.propagate = False
