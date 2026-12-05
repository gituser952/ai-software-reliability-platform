"""Unit and integration tests for SQLite persistence using temporary databases."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from reliability_platform.detection import IncidentDetector
from reliability_platform.models import Incident, IncidentStatus, LogEvent, Severity
from reliability_platform.storage import (
    Database,
    IncidentRepository,
    LogEventRepository,
    StorageError,
)


def _make_event(
    event_id: str,
    seconds_offset: int,
    service: str = "auth-api",
    severity: Severity = Severity.ERROR,
    message: str = "Connection timeout",
) -> LogEvent:
    base = datetime(2026, 12, 1, 8, 0, 0, tzinfo=UTC)
    return LogEvent(
        event_id=event_id,
        timestamp=base + timedelta(seconds=seconds_offset),
        service=service,
        severity=severity,
        message=message,
        source_format="json",
        metadata={"attempt": 1},
        raw=f'{{"id": "{event_id}"}}',
    )


def test_database_initializes_idempotently_and_enforces_foreign_keys(tmp_path: Path) -> None:
    db_path = tmp_path / "nested" / "test.db"
    db = Database(db_path)

    db.initialize()
    db.initialize()

    with db.connection() as conn:
        fk_enabled = conn.execute("PRAGMA foreign_keys;").fetchone()[0]
        tables = {
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table';"
            ).fetchall()
        }

    assert fk_enabled == 1
    assert {"log_events", "incidents", "incident_events"}.issubset(tables)
    # Confirm connection closed cleanly so the file can be removed on Windows.
    db_path.unlink()
    assert not db_path.exists()


def test_event_repository_saves_queries_and_prevents_duplicates(tmp_path: Path) -> None:
    db = Database(tmp_path / "events.db")
    db.initialize()
    repo = LogEventRepository(db)

    events = [
        _make_event("evt-1", 0, service="auth-api", severity=Severity.INFO, message="Boot"),
        _make_event("evt-2", 10, service="auth-api", severity=Severity.ERROR, message="Fail 1"),
        _make_event("evt-3", 20, service="billing-api", severity=Severity.CRITICAL, message="Down"),
        _make_event("evt-2", 15, service="auth-api", severity=Severity.ERROR, message="Dup"),
    ]

    result = repo.save_many(events)
    assert result.saved_count == 3
    assert result.skipped_count == 1
    assert repo.save(events[0]) is False

    fetched = repo.get_by_id("evt-2")
    assert fetched is not None
    assert fetched.message == "Fail 1"
    assert fetched.metadata == {"attempt": 1}
    assert fetched.timestamp == datetime(2026, 12, 1, 8, 0, 10, tzinfo=UTC)
    assert repo.get_by_id("missing-id") is None

    auth_errors = repo.list_events(service="auth-api", min_severity=Severity.ERROR)
    assert [e.event_id for e in auth_errors] == ["evt-2"]

    all_errors = repo.list_events(min_severity=Severity.ERROR)
    assert [e.event_id for e in all_errors] == ["evt-2", "evt-3"]


def test_incident_repository_links_all_contributing_events_beyond_five(tmp_path: Path) -> None:
    db = Database(tmp_path / "incidents.db")
    db.initialize()
    event_repo = LogEventRepository(db)
    incident_repo = IncidentRepository(db)

    events = [_make_event(f"evt-{i}", i * 10, message=f"Err {i}") for i in range(7)]
    event_repo.save_many(events)

    detector = IncidentDetector(error_threshold=3, window_seconds=300)
    detected = detector.detect(events)
    assert len(detected) == 1

    saved = incident_repo.save(detected[0])
    assert len(saved.sample_event_ids) == 5
    assert len(saved.event_ids) == 7

    loaded = incident_repo.get_by_id(saved.incident_id)
    assert loaded is not None
    assert loaded.event_ids == [f"evt-{i}" for i in range(7)]
    assert loaded.sample_event_ids == [f"evt-{i}" for i in range(5)]

    linked_events = incident_repo.get_events_for_incident(saved.incident_id)
    assert [e.event_id for e in linked_events] == [f"evt-{i}" for i in range(7)]


def test_incident_repository_prevents_duplicate_relationships_and_validates_ids(
    tmp_path: Path,
) -> None:
    db = Database(tmp_path / "links.db")
    db.initialize()
    event_repo = LogEventRepository(db)
    incident_repo = IncidentRepository(db)

    events = [_make_event("evt-1", 0), _make_event("evt-2", 10)]
    event_repo.save_many(events)

    incident = Incident(
        incident_id="INC-DUPTEST1",
        service="auth-api",
        severity=Severity.ERROR,
        title="Auth errors",
        started_at=events[0].timestamp,
        last_seen_at=events[1].timestamp,
        event_count=2,
        event_ids=["evt-1", "evt-2"],
        sample_event_ids=["evt-1", "evt-2"],
    )

    incident_repo.save(incident, event_ids=["evt-1", "evt-1", "evt-2"])
    incident_repo.save(incident, event_ids=["evt-2", "evt-1"])

    assert incident_repo.get_event_ids_for_incident("INC-DUPTEST1") == ["evt-1", "evt-2"]

    with pytest.raises(StorageError, match="event_id cannot be blank"):
        incident_repo.save(incident, event_ids=["   "])


def test_incident_repository_rolls_back_when_foreign_key_fails(tmp_path: Path) -> None:
    db = Database(tmp_path / "rollback.db")
    db.initialize()
    event_repo = LogEventRepository(db)
    incident_repo = IncidentRepository(db)

    existing = _make_event("evt-existing", 0)
    event_repo.save(existing)

    incident = Incident(
        incident_id="INC-ROLLBACK",
        service="auth-api",
        severity=Severity.ERROR,
        title="Should roll back",
        started_at=existing.timestamp,
        last_seen_at=existing.timestamp,
        event_count=2,
        event_ids=["evt-existing", "evt-missing"],
        sample_event_ids=["evt-existing", "evt-missing"],
    )

    with pytest.raises(StorageError):
        incident_repo.save(incident)

    # Because the transaction rolled back, the incident must not remain persisted.
    assert incident_repo.get_by_id("INC-ROLLBACK") is None
    assert incident_repo.list_incidents() == []


def test_database_transaction_rolls_back_on_explicit_error(tmp_path: Path) -> None:
    db = Database(tmp_path / "tx.db")
    db.initialize()
    event_repo = LogEventRepository(db)

    with pytest.raises(RuntimeError, match="boom"):
        with db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO log_events (
                    event_id, timestamp, service, severity, message,
                    source_format, metadata_json, raw, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "evt-aborted",
                    "2026-12-01T08:00:00+00:00",
                    "api",
                    "ERROR",
                    "boom",
                    "text",
                    "{}",
                    None,
                    "2026-12-01T08:00:00+00:00",
                ),
            )
            raise RuntimeError("boom")

    assert event_repo.get_by_id("evt-aborted") is None


def test_incident_repository_filters_and_invalid_db_path_raises_storage_error(
    tmp_path: Path,
) -> None:
    db = Database(tmp_path / "filter.db")
    db.initialize()
    event_repo = LogEventRepository(db)
    incident_repo = IncidentRepository(db)

    e1 = _make_event("evt-1", 0, service="auth-api")
    e2 = _make_event("evt-2", 10, service="billing-api")
    event_repo.save_many([e1, e2])

    inc1 = Incident(
        incident_id="INC-1",
        service="auth-api",
        severity=Severity.ERROR,
        title="Auth",
        status=IncidentStatus.OPEN,
        started_at=e1.timestamp,
        last_seen_at=e1.timestamp,
        event_count=1,
        event_ids=["evt-1"],
    )
    inc2 = Incident(
        incident_id="INC-2",
        service="billing-api",
        severity=Severity.CRITICAL,
        title="Billing",
        status=IncidentStatus.RESOLVED,
        started_at=e2.timestamp,
        last_seen_at=e2.timestamp,
        event_count=1,
        event_ids=["evt-2"],
    )
    incident_repo.save_many([inc1, inc2])

    assert [i.incident_id for i in incident_repo.list_incidents()] == ["INC-2", "INC-1"]
    assert [i.incident_id for i in incident_repo.list_incidents(service="auth-api")] == ["INC-1"]
    assert [
        i.incident_id for i in incident_repo.list_incidents(status=IncidentStatus.RESOLVED)
    ] == ["INC-2"]

    bad_db = Database(tmp_path)  # Directory path cannot be opened as a SQLite file.
    with pytest.raises(StorageError):
        bad_db.initialize()
