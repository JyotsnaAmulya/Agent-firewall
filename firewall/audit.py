"""Audit logging: one JSON object per line in logs/proxy.jsonl.

Uses Python's standard logging with a small JSON formatter.
IMPORTANT: never log to stdout. In a stdio MCP server, stdout carries the protocol
itself, and any stray print would corrupt it. The log goes to a file only.

Phase 2: tool arguments are logged as-is (all demo data is fake).
Phase 3 adds secret redaction before logging; Phase 6 adds SQLite and per-step timings.
"""

import json
import logging
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LOG_PATH = ROOT / "logs" / "proxy.jsonl"


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        # The event dict is passed via `extra={"event": {...}}`.
        return json.dumps(getattr(record, "event", {"msg": record.getMessage()}), default=str)


def get_audit_logger(log_path: str | Path | None = None) -> logging.Logger:
    path = Path(log_path or os.getenv("FIREWALL_LOG_PATH") or DEFAULT_LOG_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger(f"firewall.audit.{path}")
    if not logger.handlers:  # avoid duplicate handlers if called twice
        handler = logging.FileHandler(path, encoding="utf-8")
        handler.setFormatter(JsonFormatter())
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False  # keep audit lines out of the root logger (and stdout)
    return logger


def log_event(logger: logging.Logger, event: dict) -> None:
    logger.info(event.get("event", "event"), extra={"event": event})
