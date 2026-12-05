"""Unit tests for investigation report schemas, immutability, and grounding rules."""

from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from reliability_platform.intelligence import (
    ConfidenceLevel,
    Hypothesis,
    InvestigationReport,
    SupportingEvidence,
    VerifiedIncidentFacts,
    sanitize_log_text,
)
from reliability_platform.models import Severity


def _make_facts() -> VerifiedIncidentFacts:
    return VerifiedIncidentFacts(
        incident_id="INC-1001",
        service="auth-api",
        severity=Severity.ERROR,
        event_count=2,
        started_at=datetime(2026, 12, 1, 8, 0, 0, tzinfo=UTC),
        last_seen_at=datetime(2026, 12, 1, 8, 2, 0, tzinfo=UTC),
        observed_messages=("Database connection timeout",),
    )


def _make_evidence(event_id: str, seconds_offset: int) -> SupportingEvidence:
    return SupportingEvidence(
        event_id=event_id,
        timestamp=datetime(2026, 12, 1, 8, 0, 0, tzinfo=UTC)
        + timedelta(seconds=seconds_offset),
        severity=Severity.ERROR,
        service="auth-api",
        excerpt="Database connection timeout",
    )


def test_sanitize_log_text_strips_control_chars_and_truncates() -> None:
    dirty = "Line 1\x00\x07\nLine\t2\r\n   Line 3"
    assert sanitize_log_text(dirty) == "Line 1 Line 2 Line 3"

    long_text = "x" * 300
    truncated = sanitize_log_text(long_text, max_length=50)
    assert len(truncated) == 50
    assert truncated.endswith("...")

    with pytest.raises(ValueError, match="empty after sanitization"):
        sanitize_log_text("\x00\x01\n\t")


def test_verified_facts_normalizes_utc_and_enforces_immutability() -> None:
    ist = timezone(timedelta(hours=5, minutes=30))
    facts = VerifiedIncidentFacts(
        incident_id=" INC-1002 ",
        service=" auth-api ",
        severity=Severity.CRITICAL,
        event_count=3,
        started_at=datetime(2026, 12, 1, 8, 0, 0),
        last_seen_at=datetime(2026, 12, 1, 13, 35, 0, tzinfo=ist),
        observed_messages=("Pool\x00 exhausted\nretry",),
    )

    assert facts.incident_id == "INC-1002"
    assert facts.service == "auth-api"
    assert facts.started_at.tzinfo is UTC
    assert facts.last_seen_at == datetime(2026, 12, 1, 8, 5, 0, tzinfo=UTC)
    assert facts.observed_messages == ("Pool exhausted retry",)
    assert isinstance(facts.observed_messages, tuple)

    with pytest.raises(ValidationError):
        facts.event_count = 999  # type: ignore[misc]

    with pytest.raises(AttributeError):
        facts.observed_messages.append("injected")  # type: ignore[attr-defined]


def test_verified_facts_rejects_invalid_timestamps_and_blank_ids() -> None:
    with pytest.raises(ValidationError, match="last_seen_at cannot be earlier"):
        VerifiedIncidentFacts(
            incident_id="INC-1",
            service="auth-api",
            severity=Severity.ERROR,
            event_count=1,
            started_at=datetime(2026, 12, 1, 8, 5, 0, tzinfo=UTC),
            last_seen_at=datetime(2026, 12, 1, 8, 0, 0, tzinfo=UTC),
        )

    with pytest.raises(ValidationError):
        VerifiedIncidentFacts(
            incident_id="   ",
            service="auth-api",
            severity=Severity.ERROR,
            event_count=1,
            started_at=datetime(2026, 12, 1, 8, 0, 0, tzinfo=UTC),
            last_seen_at=datetime(2026, 12, 1, 8, 1, 0, tzinfo=UTC),
        )


def test_report_validates_grounding_chronological_order_and_uncertainty() -> None:
    facts = _make_facts()
    ev1 = _make_evidence("evt-1", 0)
    ev2 = _make_evidence("evt-2", 60)

    # Rejects unknown cited_event_ids.
    with pytest.raises(ValidationError, match="unknown event_id"):
        InvestigationReport(
            incident_id="INC-1001",
            analyzer_name="mock-deterministic",
            is_ai_generated=False,
            verified_facts=facts,
            summary="Summary",
            possible_root_cause="Possible DB issue",
            supporting_evidence=(ev1, ev2),
            confidence_level=ConfidenceLevel.LOW,
            alternative_hypotheses=(
                Hypothesis(
                    description="Alt",
                    rationale="Reason",
                    confidence=ConfidenceLevel.LOW,
                    cited_event_ids=("evt-fabricated",),
                ),
            ),
            recommended_investigation_steps=("Check DB",),
            disclaimer="Offline test report.",
        )

    # Rejects non-chronological supporting_evidence.
    with pytest.raises(ValidationError, match="chronologically"):
        InvestigationReport(
            incident_id="INC-1001",
            analyzer_name="mock-deterministic",
            is_ai_generated=False,
            verified_facts=facts,
            summary="Summary",
            possible_root_cause="Possible DB issue",
            supporting_evidence=(ev2, ev1),
            confidence_level=ConfidenceLevel.LOW,
            recommended_investigation_steps=("Check DB",),
            disclaimer="Offline test report.",
        )

    # Rejects non-LOW confidence when insufficient_evidence is True.
    with pytest.raises(ValidationError, match="confidence_level must be LOW"):
        InvestigationReport(
            incident_id="INC-1001",
            analyzer_name="mock-deterministic",
            is_ai_generated=False,
            verified_facts=facts,
            summary="Insufficient evidence.",
            insufficient_evidence=True,
            possible_root_cause=None,
            supporting_evidence=(ev1,),
            confidence_level=ConfidenceLevel.MEDIUM,
            recommended_investigation_steps=("Inspect logs",),
            disclaimer="Offline test report.",
        )

    # Rejects missing possible_root_cause when insufficient_evidence is False.
    with pytest.raises(ValidationError, match="possible_root_cause is required"):
        InvestigationReport(
            incident_id="INC-1001",
            analyzer_name="mock-deterministic",
            is_ai_generated=False,
            verified_facts=facts,
            summary="Summary",
            insufficient_evidence=False,
            possible_root_cause=None,
            supporting_evidence=(ev1,),
            confidence_level=ConfidenceLevel.LOW,
            recommended_investigation_steps=("Inspect logs",),
            disclaimer="Offline test report.",
        )

    # Rejects incident_id mismatch and empty steps.
    with pytest.raises(ValidationError, match="incident_id must match"):
        InvestigationReport(
            incident_id="INC-OTHER",
            analyzer_name="mock-deterministic",
            is_ai_generated=False,
            verified_facts=facts,
            summary="Summary",
            possible_root_cause="Possible DB issue",
            supporting_evidence=(ev1,),
            confidence_level=ConfidenceLevel.LOW,
            recommended_investigation_steps=("Check DB",),
            disclaimer="Offline test report.",
        )

    with pytest.raises(ValidationError):
        InvestigationReport(
            incident_id="INC-1001",
            analyzer_name="mock-deterministic",
            is_ai_generated=False,
            verified_facts=facts,
            summary="Summary",
            possible_root_cause="Possible DB issue",
            supporting_evidence=(ev1,),
            confidence_level=ConfidenceLevel.LOW,
            recommended_investigation_steps=(),
            disclaimer="Offline test report.",
        )
