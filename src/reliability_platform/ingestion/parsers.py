"""Parsers that normalize raw JSON and plain-text logs into ``LogEvent`` models."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path
from typing import Any

from reliability_platform.models import IngestionResult, LogEvent, ParseError, Severity

# Matches lines like:
#   2026-12-01T08:00:00Z ERROR auth-api Connection refused
#   2026-12-01 08:00:00,123 [WARN] billing-worker: Retrying invoice
_TEXT_LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"\[?(?P<severity>[A-Za-z]+)\]?\s+"
    r"(?P<service>[A-Za-z0-9._-]+):?\s+"
    r"(?P<message>.+)$"
)

_TIMESTAMP_KEYS = ("timestamp", "ts", "time", "@timestamp")
_SEVERITY_KEYS = ("severity", "level", "lvl")
_SERVICE_KEYS = ("service", "service_name", "app", "logger")
_MESSAGE_KEYS = ("message", "msg", "error")
_MAX_JSON_DEPTH = 64


def _extract_first(payload: dict[str, Any], keys: tuple[str, ...]) -> tuple[str | None, Any]:
    """Return the first matching key and its value from a JSON object."""
    for key in keys:
        if key in payload and payload[key] is not None:
            return key, payload[key]
    return None, None


def _require_str(value: Any, field_name: str) -> str:
    """Ensure a JSON log field is a string rather than silently coercing other types."""
    if not isinstance(value, str):
        raise ValueError(f"JSON field {field_name!r} must be a string, got {type(value).__name__}.")
    return value


def _validate_json_depth(value: Any, max_depth: int = _MAX_JSON_DEPTH) -> None:
    """Iteratively verify that a parsed JSON structure does not exceed ``max_depth``."""
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"JSON log exceeds maximum nesting depth of {max_depth}.")
        if isinstance(current, dict):
            next_depth = depth + 1
            for child in current.values():
                if isinstance(child, dict | list):
                    stack.append((child, next_depth))
        elif isinstance(current, list):
            next_depth = depth + 1
            for item in current:
                if isinstance(item, dict | list):
                    stack.append((item, next_depth))


def _parse_timestamp(raw_timestamp: str) -> datetime:
    """Parse ISO-8601 timestamps, including comma-separated milliseconds."""
    normalized = raw_timestamp.strip().replace(",", ".")
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValueError(f"Invalid timestamp: {raw_timestamp!r}") from exc


def _parse_json_line(line: str) -> LogEvent:
    """Parse a JSON-formatted log line into a ``LogEvent``."""
    try:
        payload = json.loads(line)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed JSON log line: {exc.msg}") from exc
    except RecursionError as exc:
        raise ValueError("JSON log exceeds maximum supported nesting depth.") from exc

    if not isinstance(payload, dict):
        raise ValueError("JSON log entry must be a JSON object.")

    _validate_json_depth(payload)

    ts_key, raw_ts = _extract_first(payload, _TIMESTAMP_KEYS)
    sev_key, raw_sev = _extract_first(payload, _SEVERITY_KEYS)
    svc_key, raw_svc = _extract_first(payload, _SERVICE_KEYS)
    msg_key, raw_msg = _extract_first(payload, _MESSAGE_KEYS)

    missing = [
        name
        for name, value in (
            ("timestamp", raw_ts),
            ("severity/level", raw_sev),
            ("service", raw_svc),
            ("message", raw_msg),
        )
        if value is None
    ]
    if missing:
        raise ValueError(f"JSON log missing required field(s): {', '.join(missing)}")

    timestamp_str = _require_str(raw_ts, "timestamp")
    severity_str = _require_str(raw_sev, "severity")
    service_str = _require_str(raw_svc, "service")
    message_str = _require_str(raw_msg, "message")

    consumed_keys = {k for k in (ts_key, sev_key, svc_key, msg_key) if k is not None}
    metadata = {k: v for k, v in payload.items() if k not in consumed_keys}

    return LogEvent(
        timestamp=_parse_timestamp(timestamp_str),
        severity=Severity.from_str(severity_str),
        service=service_str,
        message=message_str,
        source_format="json",
        metadata=metadata,
        raw=line,
    )


def _parse_text_line(line: str) -> LogEvent:
    """Parse a structured plain-text log line into a ``LogEvent``."""
    match = _TEXT_LOG_PATTERN.match(line)
    if match is None:
        raise ValueError(
            "Line does not match expected '<timestamp> <level> <service> <message>' format."
        )

    return LogEvent(
        timestamp=_parse_timestamp(match.group("timestamp")),
        severity=Severity.from_str(match.group("severity")),
        service=match.group("service"),
        message=match.group("message"),
        source_format="text",
        raw=line,
    )


def parse_log_line(line: str) -> LogEvent:
    """Parse a single raw log line (JSON or plain text) into a ``LogEvent``.

    Raises:
        ValueError: If the line is blank or cannot be parsed cleanly.
    """
    stripped = line.strip()
    if not stripped:
        raise ValueError("Log line is empty.")

    if stripped.startswith("{"):
        return _parse_json_line(stripped)
    return _parse_text_line(stripped)


def ingest_log_lines(lines: Iterable[str]) -> IngestionResult:
    """Ingest an iterable of raw log lines, isolating malformed entries.

    Blank lines are skipped without raising errors. Any malformed line is recorded
    in ``IngestionResult.errors`` so valid events still flow downstream.
    """
    events: list[LogEvent] = []
    errors: list[ParseError] = []

    for line_number, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            events.append(parse_log_line(stripped))
        except ValueError as exc:
            errors.append(
                ParseError(
                    line_number=line_number,
                    raw_line=stripped,
                    reason=str(exc),
                )
            )

    return IngestionResult(events=events, errors=errors)


def ingest_log_file(path: Path) -> IngestionResult:
    """Read a UTF-8 log file and return normalized events plus parse errors."""
    with path.open("r", encoding="utf-8") as handle:
        return ingest_log_lines(handle)
