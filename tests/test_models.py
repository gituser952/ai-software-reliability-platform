"""Unit tests for configuration and core domain models."""

from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from reliability_platform.config import get_settings
from reliability_platform.models import Incident, LogEvent, Severity


def test_severity_from_str_normalizes_aliases() -> None:
    assert Severity.from_str("warn") is Severity.WARNING
    assert Severity.from_str(" FATAL ") is Severity.CRITICAL
    assert Severity.from_str("err") is Severity.ERROR
    assert Severity.from_str("info") is Severity.INFO


def test_severity_from_str_rejects_unknown_value() -> None:
    with pytest.raises(ValueError, match="Unsupported severity level"):
        Severity.from_str("VERBOSE")


def test_log_event_normalizes_timestamps_to_utc() -> None:
    naive_event = LogEvent(
        timestamp=datetime(2026, 12, 1, 8, 0, 0),
        service=" auth-api ",
        severity=Severity.INFO,
        message=" Ready ",
    )
    assert naive_event.timestamp.tzinfo is UTC
    assert naive_event.service == "auth-api"
    assert naive_event.message == "Ready"

    ist = timezone(timedelta(hours=5, minutes=30))
    aware_event = LogEvent(
        timestamp=datetime(2026, 12, 1, 13, 30, 0, tzinfo=ist),
        service="auth-api",
        severity=Severity.INFO,
        message="Ready",
    )
    assert aware_event.timestamp == datetime(2026, 12, 1, 8, 0, 0, tzinfo=UTC)


def test_log_event_rejects_blank_service_or_message() -> None:
    with pytest.raises(ValidationError):
        LogEvent(
            timestamp=datetime(2026, 12, 1, 8, 0, 0, tzinfo=UTC),
            service="auth-api",
            severity=Severity.ERROR,
            message="   ",
        )


def test_incident_normalizes_timestamps_to_utc() -> None:
    ist = timezone(timedelta(hours=5, minutes=30))
    incident = Incident(
        service=" auth-api ",
        severity=Severity.ERROR,
        title=" Auth failure spike ",
        started_at=datetime(2026, 12, 1, 8, 0, 0),
        last_seen_at=datetime(2026, 12, 1, 13, 35, 0, tzinfo=ist),
        event_count=3,
    )

    assert incident.service == "auth-api"
    assert incident.title == "Auth failure spike"
    assert incident.started_at.tzinfo is UTC
    assert incident.last_seen_at == datetime(2026, 12, 1, 8, 5, 0, tzinfo=UTC)


def test_incident_rejects_last_seen_earlier_than_started_at() -> None:
    with pytest.raises(ValidationError, match="last_seen_at cannot be earlier than started_at"):
        Incident(
            service="auth-api",
            severity=Severity.ERROR,
            title="Outage",
            started_at=datetime(2026, 12, 1, 8, 10, 0, tzinfo=UTC),
            last_seen_at=datetime(2026, 12, 1, 8, 5, 0, tzinfo=UTC),
            event_count=3,
        )


@pytest.mark.parametrize(
    ("service", "title"),
    [
        ("", "Valid title"),
        ("   ", "Valid title"),
        ("auth-api", ""),
        ("auth-api", "   "),
    ],
)
def test_incident_rejects_blank_service_or_title(service: str, title: str) -> None:
    with pytest.raises(ValidationError):
        Incident(
            service=service,
            severity=Severity.ERROR,
            title=title,
            started_at=datetime(2026, 12, 1, 8, 0, 0, tzinfo=UTC),
            last_seen_at=datetime(2026, 12, 1, 8, 1, 0, tzinfo=UTC),
            event_count=3,
        )


def test_incident_validates_and_deduplicates_event_ids() -> None:
    incident = Incident(
        service="auth-api",
        severity=Severity.ERROR,
        title="Outage",
        started_at=datetime(2026, 12, 1, 8, 0, 0, tzinfo=UTC),
        last_seen_at=datetime(2026, 12, 1, 8, 2, 0, tzinfo=UTC),
        event_count=2,
        event_ids=[" evt-1 ", "evt-2", "evt-1"],
        sample_event_ids=[" evt-1 ", "evt-2", "evt-1"],
    )
    assert incident.event_ids == ["evt-1", "evt-2"]
    assert incident.sample_event_ids == ["evt-1", "evt-2"]

    with pytest.raises(ValidationError):
        Incident(
            service="auth-api",
            severity=Severity.ERROR,
            title="Outage",
            started_at=datetime(2026, 12, 1, 8, 0, 0, tzinfo=UTC),
            last_seen_at=datetime(2026, 12, 1, 8, 2, 0, tzinfo=UTC),
            event_count=1,
            event_ids=["   "],
        )


def test_settings_loads_defaults_and_env_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RELIABILITY_ERROR_THRESHOLD", "7")
    monkeypatch.setenv("RELIABILITY_WINDOW_SECONDS", "120")

    settings = get_settings()
    assert settings.error_threshold == 7
    assert settings.window_seconds == 120
