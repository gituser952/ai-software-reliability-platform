"""Unit tests for the deterministic rule-based incident detector."""

from datetime import UTC, datetime, timedelta

import pytest

from reliability_platform.detection import IncidentDetector
from reliability_platform.models import LogEvent, Severity


def _make_event(
    seconds_offset: int,
    service: str = "auth-api",
    severity: Severity = Severity.ERROR,
    message: str = "Connection failed",
    event_id: str | None = None,
) -> LogEvent:
    base = datetime(2026, 12, 1, 8, 0, 0, tzinfo=UTC)
    kwargs: dict[str, object] = {
        "timestamp": base + timedelta(seconds=seconds_offset),
        "service": service,
        "severity": severity,
        "message": message,
    }
    if event_id is not None:
        kwargs["event_id"] = event_id
    return LogEvent(**kwargs)


def test_detector_ignores_non_error_events_and_subthreshold_bursts() -> None:
    detector = IncidentDetector(error_threshold=3, window_seconds=300)
    events = [
        _make_event(0, severity=Severity.INFO, message="Health check ok"),
        _make_event(60, severity=Severity.WARNING, message="Slow response"),
        _make_event(120, severity=Severity.ERROR, message="Err 1"),
        _make_event(180, severity=Severity.ERROR, message="Err 2"),
    ]

    assert detector.detect(events) == []


def test_detector_groups_burst_into_incident_with_peak_severity() -> None:
    detector = IncidentDetector(error_threshold=3, window_seconds=300)
    # Deliberately out of order to verify chronological sorting.
    events = [
        _make_event(240, severity=Severity.CRITICAL, message="Pool exhausted"),
        _make_event(0, severity=Severity.ERROR, message="Timeout"),
        _make_event(120, severity=Severity.ERROR, message="Timeout"),
    ]

    incidents = detector.detect(events)

    assert len(incidents) == 1
    inc = incidents[0]
    assert inc.service == "auth-api"
    assert inc.severity is Severity.CRITICAL
    assert inc.event_count == 3
    assert inc.started_at == datetime(2026, 12, 1, 8, 0, 0, tzinfo=UTC)
    assert inc.last_seen_at == datetime(2026, 12, 1, 8, 4, 0, tzinfo=UTC)
    assert inc.sample_messages == ["Timeout", "Pool exhausted"]


def test_detector_splits_windows_and_isolates_services() -> None:
    detector = IncidentDetector(error_threshold=2, window_seconds=120)
    events = [
        # Burst 1 for auth-api (0s and 60s -> within 120s)
        _make_event(0, service="auth-api", message="Err A1"),
        _make_event(60, service="auth-api", message="Err A2"),
        # Burst 2 for auth-api (600s and 660s -> separate window)
        _make_event(600, service="auth-api", message="Err A3"),
        _make_event(660, service="auth-api", message="Err A4"),
        # Single error on billing-api -> should not trigger
        _make_event(0, service="billing-api", message="Err B1"),
    ]

    incidents = detector.detect(events)
    assert len(incidents) == 2
    assert all(inc.service == "auth-api" for inc in incidents)
    assert incidents[0].started_at < incidents[1].started_at


def test_detector_validates_configuration() -> None:
    with pytest.raises(ValueError):
        IncidentDetector(error_threshold=0)
    with pytest.raises(ValueError):
        IncidentDetector(window_seconds=0)


def test_detector_handles_empty_input() -> None:
    detector = IncidentDetector(error_threshold=3, window_seconds=300)
    assert detector.detect([]) == []


def test_detector_deduplicates_events_by_event_id() -> None:
    detector = IncidentDetector(error_threshold=3, window_seconds=300)
    duplicate_events = [
        _make_event(0, event_id="evt-1", message="Timeout"),
        _make_event(10, event_id="evt-1", message="Timeout"),
        _make_event(20, event_id="evt-1", message="Timeout"),
    ]
    assert detector.detect(duplicate_events) == []

    mixed_events = [
        _make_event(0, event_id="evt-1", message="Err 1"),
        _make_event(5, event_id="evt-1", message="Err 1"),
        _make_event(10, event_id="evt-2", message="Err 2"),
        _make_event(20, event_id="evt-3", message="Err 3"),
    ]
    incidents = detector.detect(mixed_events)
    assert len(incidents) == 1
    assert incidents[0].event_count == 3


def test_detector_sliding_window_catches_straddling_burst() -> None:
    detector = IncidentDetector(error_threshold=3, window_seconds=300)
    # 0s expires before 320s, leaving [250s, 320s, 350s] inside a 100s span <= 300s.
    events = [
        _make_event(0, message="Early isolated error"),
        _make_event(250, message="Burst start"),
        _make_event(320, message="Burst mid"),
        _make_event(350, message="Burst end"),
    ]

    incidents = detector.detect(events)
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc.event_count == 3
    assert inc.started_at == datetime(2026, 12, 1, 8, 4, 10, tzinfo=UTC)
    assert inc.last_seen_at == datetime(2026, 12, 1, 8, 5, 50, tzinfo=UTC)


def test_detector_exact_window_boundary_is_inclusive() -> None:
    detector = IncidentDetector(error_threshold=3, window_seconds=300)

    inclusive_events = [
        _make_event(0, message="Err 1"),
        _make_event(150, message="Err 2"),
        _make_event(300, message="Err 3"),
    ]
    incidents = detector.detect(inclusive_events)
    assert len(incidents) == 1
    assert incidents[0].event_count == 3

    just_outside_events = [
        _make_event(0, message="Err 1"),
        _make_event(150, message="Err 2"),
        _make_event(301, message="Err 3"),
    ]
    assert detector.detect(just_outside_events) == []


def test_detector_isolates_multiple_services_in_same_window() -> None:
    detector = IncidentDetector(error_threshold=2, window_seconds=300)
    events = [
        _make_event(0, service="auth-api", message="Auth err 1"),
        _make_event(10, service="billing-api", message="Billing err 1"),
        _make_event(20, service="auth-api", message="Auth err 2"),
        _make_event(30, service="billing-api", message="Billing err 2"),
    ]

    incidents = detector.detect(events)
    assert [inc.service for inc in incidents] == ["auth-api", "billing-api"]
    assert all(inc.event_count == 2 for inc in incidents)


def test_detector_respects_custom_min_severity_thresholds() -> None:
    events = [
        _make_event(0, severity=Severity.WARNING, message="Warn 1"),
        _make_event(10, severity=Severity.WARNING, message="Warn 2"),
        _make_event(20, severity=Severity.ERROR, message="Err 1"),
        _make_event(30, severity=Severity.CRITICAL, message="Crit 1"),
    ]

    warn_detector = IncidentDetector(
        error_threshold=3, window_seconds=300, min_severity=Severity.WARNING
    )
    warn_incidents = warn_detector.detect(events)
    assert len(warn_incidents) == 1
    assert warn_incidents[0].event_count == 4
    assert warn_incidents[0].severity is Severity.CRITICAL

    crit_detector = IncidentDetector(
        error_threshold=2, window_seconds=300, min_severity=Severity.CRITICAL
    )
    assert crit_detector.detect(events) == []


def test_detector_tracks_all_event_ids_while_capping_sample_ids_at_five() -> None:
    detector = IncidentDetector(error_threshold=3, window_seconds=300)
    events = [
        _make_event(i * 10, event_id=f"evt-{i}", message=f"Err {i}") for i in range(7)
    ]

    incidents = detector.detect(events)
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc.event_count == 7
    assert inc.event_ids == [f"evt-{i}" for i in range(7)]
    assert inc.sample_event_ids == [f"evt-{i}" for i in range(5)]
    assert len(inc.sample_messages) == 5
