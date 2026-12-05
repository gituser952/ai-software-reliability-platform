"""Core domain models shared across ingestion, detection, and reporting."""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal, Self
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator, model_validator

_SEVERITY_ALIASES: dict[str, str] = {
    "TRACE": "DEBUG",
    "DBG": "DEBUG",
    "INFORMATION": "INFO",
    "WARN": "WARNING",
    "ERR": "ERROR",
    "FATAL": "CRITICAL",
    "CRIT": "CRITICAL",
}


def _normalize_utc(value: datetime) -> datetime:
    """Ensure a datetime is timezone-aware and normalized to UTC."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _strip_non_empty(value: str) -> str:
    """Strip surrounding whitespace and reject blank strings."""
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("Field cannot be blank or whitespace-only.")
    return cleaned


class Severity(StrEnum):
    """Standard log and incident severity levels ordered from lowest to highest."""

    DEBUG = "DEBUG"
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"

    @classmethod
    def from_str(cls, value: str) -> "Severity":
        """Normalize raw severity text (including common aliases) into a ``Severity``."""
        normalized = value.strip().upper()
        normalized = _SEVERITY_ALIASES.get(normalized, normalized)
        try:
            return cls(normalized)
        except ValueError as exc:
            raise ValueError(f"Unsupported severity level: {value!r}") from exc

    @property
    def rank(self) -> int:
        """Numeric rank so severities can be compared reliably."""
        order = {
            Severity.DEBUG: 10,
            Severity.INFO: 20,
            Severity.WARNING: 30,
            Severity.ERROR: 40,
            Severity.CRITICAL: 50,
        }
        return order[self]


class LogEvent(BaseModel):
    """Normalized representation of a single application log entry."""

    event_id: str = Field(default_factory=lambda: str(uuid4()))
    timestamp: datetime
    service: str = Field(..., min_length=1)
    severity: Severity
    message: str = Field(..., min_length=1)
    source_format: Literal["json", "text"] = "text"
    metadata: dict[str, Any] = Field(default_factory=dict)
    raw: str | None = None

    @field_validator("timestamp")
    @classmethod
    def ensure_utc(cls, value: datetime) -> datetime:
        """Ensure every timestamp is timezone-aware in UTC for safe comparisons."""
        return _normalize_utc(value)

    @field_validator("service", "message")
    @classmethod
    def strip_non_empty(cls, value: str) -> str:
        """Strip surrounding whitespace and reject blank strings."""
        return _strip_non_empty(value)


class ParseError(BaseModel):
    """Captures a log line that could not be parsed without crashing the pipeline."""

    line_number: int = Field(..., ge=1)
    raw_line: str
    reason: str


class IngestionResult(BaseModel):
    """Summary returned after ingesting a batch or stream of raw log lines."""

    events: list[LogEvent] = Field(default_factory=list)
    errors: list[ParseError] = Field(default_factory=list)

    @property
    def parsed_count(self) -> int:
        return len(self.events)

    @property
    def error_count(self) -> int:
        return len(self.errors)


class IncidentStatus(StrEnum):
    """Lifecycle status of a detected incident."""

    OPEN = "OPEN"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    RESOLVED = "RESOLVED"


class Incident(BaseModel):
    """A grouped set of correlated failure events affecting a service."""

    incident_id: str = Field(default_factory=lambda: f"INC-{uuid4().hex[:8].upper()}")
    service: str = Field(..., min_length=1)
    severity: Severity
    title: str = Field(..., min_length=1)
    status: IncidentStatus = IncidentStatus.OPEN
    started_at: datetime
    last_seen_at: datetime
    event_count: int = Field(..., ge=1)
    event_ids: list[str] = Field(default_factory=list)
    sample_event_ids: list[str] = Field(default_factory=list)
    sample_messages: list[str] = Field(default_factory=list)

    @field_validator("started_at", "last_seen_at")
    @classmethod
    def ensure_utc(cls, value: datetime) -> datetime:
        """Ensure incident timestamps are timezone-aware in UTC."""
        return _normalize_utc(value)

    @field_validator("service", "title")
    @classmethod
    def strip_non_empty(cls, value: str) -> str:
        """Strip surrounding whitespace and reject blank service/title values."""
        return _strip_non_empty(value)

    @field_validator("event_ids", "sample_event_ids")
    @classmethod
    def validate_event_id_list(cls, values: list[str]) -> list[str]:
        """Strip, validate non-empty event IDs, and remove duplicates in order."""
        cleaned = [_strip_non_empty(item) for item in values]
        return list(dict.fromkeys(cleaned))

    @model_validator(mode="after")
    def validate_time_range(self) -> Self:
        """Ensure ``last_seen_at`` is not earlier than ``started_at``."""
        if self.last_seen_at < self.started_at:
            raise ValueError("last_seen_at cannot be earlier than started_at.")
        return self
