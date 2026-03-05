"""
MadyDorker — Structured JSON Logging Adapter

Drop-in structured logging that wraps the existing loguru logger.
Outputs JSON-formatted log lines suitable for Grafana Loki, ELK, or CloudWatch.

Usage (optional — does NOT modify existing logging unless explicitly enabled):

    from structured_logger import enable_json_logging
    enable_json_logging()                   # Adds JSON sink alongside existing sinks
    enable_json_logging(log_file="app.log") # Also write to file
    enable_json_logging(loki_url="http://loki:3100/loki/api/v1/push")  # Push to Loki
"""

from __future__ import annotations

import json
import os
import sys
import time
import uuid
from typing import Any, Dict, Optional

# ──────────────────── Correlation ID ────────────────────

_correlation_id: str = ""


def set_correlation_id(cid: str = "") -> str:
    """Set a correlation ID for all subsequent log lines.  Returns the ID."""
    global _correlation_id
    _correlation_id = cid or uuid.uuid4().hex[:12]
    return _correlation_id


def get_correlation_id() -> str:
    return _correlation_id


# ──────────────────── JSON Formatter ────────────────────

def _json_sink(message) -> None:
    """Loguru custom sink that outputs JSON to stderr."""
    record = message.record
    entry: Dict[str, Any] = {
        "ts": record["time"].strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "level": record["level"].name,
        "msg": record["message"],
        "logger": record["name"] or "madydorker",
        "module": record["module"],
        "function": record["function"],
        "line": record["line"],
    }
    if _correlation_id:
        entry["correlation_id"] = _correlation_id
    if record["exception"]:
        entry["exception"] = str(record["exception"])
    # Extra fields bound via logger.bind()
    if record["extra"]:
        entry["extra"] = {
            k: v for k, v in record["extra"].items()
            if k not in ("_json_sink",)
        }
    sys.stderr.write(json.dumps(entry, default=str) + "\n")


def _json_file_sink(log_file: str):
    """Return a loguru sink function that writes JSON to a file."""
    def _sink(message) -> None:
        record = message.record
        entry: Dict[str, Any] = {
            "ts": record["time"].strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "level": record["level"].name,
            "msg": record["message"],
            "logger": record["name"] or "madydorker",
            "module": record["module"],
            "function": record["function"],
            "line": record["line"],
        }
        if _correlation_id:
            entry["correlation_id"] = _correlation_id
        if record["exception"]:
            entry["exception"] = str(record["exception"])
        if record["extra"]:
            entry["extra"] = {
                k: v for k, v in record["extra"].items()
                if k not in ("_json_sink",)
            }
        with open(log_file, "a") as f:
            f.write(json.dumps(entry, default=str) + "\n")
    return _sink


# ──────────────────── Loki Pusher ────────────────────

class _LokiPusher:
    """Batches log lines and pushes to Grafana Loki HTTP API."""

    def __init__(self, url: str, labels: Optional[Dict[str, str]] = None,
                 batch_size: int = 20, flush_interval: float = 5.0):
        self.url = url
        self.labels = labels or {"app": "madydorker"}
        self.batch_size = batch_size
        self.flush_interval = flush_interval
        self._buffer: list = []
        self._last_flush = time.monotonic()

    def __call__(self, message) -> None:
        record = message.record
        ts_ns = str(int(record["time"].timestamp() * 1e9))
        line = json.dumps({
            "level": record["level"].name,
            "msg": record["message"],
            "module": record["module"],
        }, default=str)
        self._buffer.append((ts_ns, line))

        now = time.monotonic()
        if len(self._buffer) >= self.batch_size or (now - self._last_flush) >= self.flush_interval:
            self._flush()

    def _flush(self) -> None:
        if not self._buffer:
            return
        entries = self._buffer[:]
        self._buffer.clear()
        self._last_flush = time.monotonic()

        payload = {
            "streams": [{
                "stream": self.labels,
                "values": [[ts, line] for ts, line in entries],
            }]
        }
        try:
            import threading, requests as _requests
            if not hasattr(self, '_pool'):
                from concurrent.futures import ThreadPoolExecutor
                self._pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="loki")
            self._pool.submit(lambda p=payload: _requests.post(self.url, json=p, timeout=5))
        except Exception:
            pass  # Best-effort — never crash the bot for logging


# ──────────────────── Public API ────────────────────

_enabled = False


def enable_json_logging(
    log_file: str = "",
    loki_url: str = "",
    loki_labels: Optional[Dict[str, str]] = None,
    level: str = "INFO",
) -> None:
    """
    Add structured JSON logging sinks to the existing loguru logger.

    This is purely additive — existing console/file sinks are untouched.
    Call this once at startup if you want JSON output.

    Args:
        log_file:     Optional path for JSON log file
        loki_url:     Optional Grafana Loki push URL
        loki_labels:  Labels for Loki streams
        level:        Minimum log level for JSON sinks
    """
    global _enabled
    if _enabled:
        return
    _enabled = True

    from loguru import logger

    # JSON to stderr
    logger.add(_json_sink, level=level, format="{message}")

    # JSON to file
    if log_file:
        logger.add(_json_file_sink(log_file), level=level, format="{message}")

    # Push to Loki
    if loki_url:
        pusher = _LokiPusher(loki_url, labels=loki_labels)
        logger.add(pusher, level=level, format="{message}")

    logger.info("Structured JSON logging enabled",
                sinks=["stderr"] + ([log_file] if log_file else []) + ([loki_url] if loki_url else []))
