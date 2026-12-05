"""Validated, immutable schemas for incident investigation reports."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from reliability_platform.models import Severity

_MAX_EXCERPT_LENGTH = 240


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


def sanitize_log_text(text: str, max_length: int = _MAX_EXCERPT_LENGTH) -> str:
    """Sanitize untrusted log text by stripping control characters and capping length.

    Newlines, carriage returns, and tabs are replaced with spaces, all other ASCII/C1
    control characters are removed, whitespace is collapsed, and overly long excerpts
    are truncated with an ellipsis.
    """
    if max_length < 4:
        raise ValueError("max_length must be at least 4.")

    cleaned_chars: list[str] = []
    for ch in text:
        code = ord(ch)
        if ch in ("\n", "\r", "\t"):
            cleaned_chars.append(" ")
        elif code < 32 or code == 127 or 0x80 <= code <= 0x9F:
            continue
        else:
            cleaned_chars.append(ch)

    collapsed = " ".join("".join(cleaned_chars).split())
    if not collapsed:
        raise ValueError("Log text cannot be empty after sanitization.")

    if len(collapsed) > max_length:
        return collapsed[: max_length - 3].rstrip() + "..."
    return collapsed


class ConfidenceLevel(StrEnum):
    """Conservative confidence levels for incident root-cause hypotheses."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class SupportingEvidence(BaseModel):
    """A single verified log entry traceable to an observed ``LogEvent``."""

    model_config = ConfigDict(frozen=True)

    event_id: str = Field(..., min_length=1)
    timestamp: datetime
    severity: Severity
    service: str = Field(..., min_length=1)
    excerpt: str = Field(..., min_length=1)

    @field_validator("timestamp")
    @classmethod
    def ensure_utc(cls, value: datetime) -> datetime:
        """Normalize evidence timestamps to UTC."""
        return _normalize_utc(value)

    @field_validator("event_id", "service")
    @classmethod
    def validate_non_empty(cls, value: str) -> str:
        """Strip whitespace and reject blank identifiers."""
        return _strip_non_empty(value)

    @field_validator("excerpt")
    @classmethod
    def sanitize_excerpt(cls, value: str) -> str:
        """Sanitize untrusted log text in excerpts."""
        return sanitize_log_text(value)


class VerifiedIncidentFacts(BaseModel):
    """Immutable factual telemetry derived strictly from Incident and LogEvent inputs.

    Contains only directly observed metrics and sanitized messages—never speculative
    root causes or AI-generated claims.
    """

    model_config = ConfigDict(frozen=True)

    incident_id: str = Field(..., min_length=1)
    service: str = Field(..., min_length=1)
    severity: Severity
    event_count: int = Field(..., ge=1)
    started_at: datetime
    last_seen_at: datetime
    observed_messages: tuple[str, ...] = ()

    @field_validator("started_at", "last_seen_at")
    @classmethod
    def ensure_utc(cls, value: datetime) -> datetime:
        """Normalize incident boundary timestamps to UTC."""
        return _normalize_utc(value)

    @field_validator("incident_id", "service")
    @classmethod
    def validate_non_empty(cls, value: str) -> str:
        """Strip whitespace and reject blank identifiers."""
        return _strip_non_empty(value)

    @field_validator("observed_messages")
    @classmethod
    def sanitize_messages(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        """Sanitize each observed message and keep order."""
        return tuple(sanitize_log_text(msg) for msg in values)

    @model_validator(mode="after")
    def validate_time_range(self) -> Self:
        """Ensure ``last_seen_at`` is not earlier than ``started_at``."""
        if self.last_seen_at < self.started_at:
            raise ValueError("last_seen_at cannot be earlier than started_at.")
        return self


class Hypothesis(BaseModel):
    """A candidate explanation grounded in cited evidence IDs."""

    model_config = ConfigDict(frozen=True)

    description: str = Field(..., min_length=1)
    rationale: str = Field(..., min_length=1)
    confidence: ConfidenceLevel
    cited_event_ids: tuple[str, ...] = ()

    @field_validator("description", "rationale")
    @classmethod
    def validate_text(cls, value: str) -> str:
        """Strip whitespace and reject blank descriptions."""
        return _strip_non_empty(value)

    @field_validator("cited_event_ids")
    @classmethod
    def validate_cited_ids(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        """Validate non-empty event IDs and deduplicate preserving order."""
        cleaned = [_strip_non_empty(item) for item in values]
        return tuple(dict.fromkeys(cleaned))


class InvestigationReport(BaseModel):
    """Structured incident investigation report separating facts from hypotheses."""

    model_config = ConfigDict(frozen=True)

    incident_id: str = Field(..., min_length=1)
    analyzer_name: str = Field(..., min_length=1)
    is_ai_generated: bool
    verified_facts: VerifiedIncidentFacts
    summary: str = Field(..., min_length=1)
    insufficient_evidence: bool = False
    possible_root_cause: str | None = None
    supporting_evidence: tuple[SupportingEvidence, ...] = ()
    confidence_level: ConfidenceLevel
    alternative_hypotheses: tuple[Hypothesis, ...] = ()
    recommended_investigation_steps: tuple[str, ...] = Field(..., min_length=1)
    disclaimer: str = Field(..., min_length=1)

    @field_validator("incident_id", "analyzer_name", "summary", "disclaimer")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        """Strip whitespace and reject blank required strings."""
        return _strip_non_empty(value)

    @field_validator("possible_root_cause")
    @classmethod
    def validate_optional_root_cause(cls, value: str | None) -> str | None:
        """Normalize optional root cause, rejecting blank strings when provided."""
        if value is None:
            return None
        return _strip_non_empty(value)

    @field_validator("recommended_investigation_steps")
    @classmethod
    def validate_steps(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        """Ensure at least one non-empty investigation step is provided."""
        cleaned = tuple(_strip_non_empty(step) for step in values)
        if not cleaned:
            raise ValueError("recommended_investigation_steps must contain at least one step.")
        return cleaned

    @model_validator(mode="after")
    def validate_report_consistency(self) -> Self:
        """Enforce cross-field consistency, chronological evidence, and citation grounding."""
        if self.incident_id != self.verified_facts.incident_id:
            raise ValueError("incident_id must match verified_facts.incident_id.")

        if self.insufficient_evidence:
            if self.confidence_level is not ConfidenceLevel.LOW:
                raise ValueError("confidence_level must be LOW when insufficient_evidence is True.")
        elif self.possible_root_cause is None:
            raise ValueError(
                "possible_root_cause is required unless insufficient_evidence is True."
            )

        evidence_ids: set[str] = set()
        prev_ts: datetime | None = None
        for item in self.supporting_evidence:
            if item.event_id in evidence_ids:
                raise ValueError(f"Duplicate supporting_evidence event_id: {item.event_id!r}")
            evidence_ids.add(item.event_id)

            if item.service != self.verified_facts.service:
                raise ValueError(
                    f"SupportingEvidence {item.event_id!r} belongs to service "
                    f"{item.service!r}, expected {self.verified_facts.service!r}."
                )
            if (
                item.timestamp < self.verified_facts.started_at
                or item.timestamp > self.verified_facts.last_seen_at
            ):
                raise ValueError(
                    f"SupportingEvidence {item.event_id!r} timestamp falls outside incident range."
                )
            if prev_ts is not None and item.timestamp < prev_ts:
                raise ValueError("supporting_evidence must be ordered chronologically.")
            prev_ts = item.timestamp

        for hypothesis in self.alternative_hypotheses:
            unknown_ids = [eid for eid in hypothesis.cited_event_ids if eid not in evidence_ids]
            if unknown_ids:
                raise ValueError(
                    f"Hypothesis cites unknown event_id(s): {', '.join(unknown_ids)}"
                )

        return self
