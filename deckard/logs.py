"""Structured JSON logs to stdout (one object per line), for CloudWatch Logs via Docker awslogs.

Usage: log.info("scan_completed", extra={"fields": {"scan_id": ..., "verdict": ...}})
The message is the event name. Callers pass only safe metadata: ids, counts, enums, timings,
exception *types*. Never email content, evidence, credentials, headers or connection strings.
"""

import json
import logging
import os
import socket
import sys
from datetime import datetime, timezone

# Only these extra keys are ever written; anything else a caller passes is dropped.
ALLOWED_FIELDS = {
    "scan_id", "duration_ms", "detection_ms", "risk_score", "verdict", "data_sufficiency", "source",
    "input_mode", "bytes", "cache", "stored", "operation", "error_type", "reason", "status", "outcome",
    "analyzer", "errors", "backend", "version", "path", "method",
}


def instance_id() -> str:
    """The EC2 instance id (passed in by the host, which reads it from IMDSv2), else the host name."""
    return os.environ.get("DECKARD_INSTANCE_ID") or socket.gethostname()


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "timestamp": datetime.fromtimestamp(record.created, timezone.utc)
                                 .isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "level": record.levelname,
            "event": record.getMessage() if record.name.startswith("deckard") else "server_message",
            "logger": record.name,
            "instance_id": INSTANCE_ID,
        }
        if not record.name.startswith("deckard"):
            # uvicorn/starlette messages: kept, but only the text, never request details.
            entry["message"] = record.getMessage()[:300]
        fields = getattr(record, "fields", None) or {}
        entry.update({k: v for k, v in fields.items() if k in ALLOWED_FIELDS})
        if record.exc_info:  # never the message or traceback text: they can echo input or secrets
            entry["error_type"] = record.exc_info[0].__name__ if record.exc_info[0] else "unknown"
        return json.dumps(entry, ensure_ascii=False, default=str)


INSTANCE_ID = instance_id()


def setup() -> None:
    """Send the deckard and uvicorn loggers to stdout as JSON, minimum level INFO.
    uvicorn's access log stays off: it would record every path and client address."""
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(logging.INFO)
    for name in ("uvicorn", "uvicorn.error"):
        logger = logging.getLogger(name)
        logger.handlers = []
        logger.propagate = True
    access = logging.getLogger("uvicorn.access")
    access.handlers = []
    access.propagate = False
    access.disabled = True
