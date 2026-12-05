"""Repository classes for persisting and querying events and incidents."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel

from reliability_platform.models import Incident, IncidentStatus, LogEvent, Severity
from reliability_platform.storage.database import Database, StorageError


class SaveEventsResult(BaseModel):
    """Counts of newly inserted events versus skipped duplicate event IDs."""

    saved_count: int
    skipped_count: int


def _utc_now_iso() -> str:
    """Return current UTC timestamp formatted as an ISO-8601 string."""
    return datetime.now(UTC).isoformat()


def _validate_non_empty_id(value: str, label: str) -> str:
    """Ensure an identifier is a non-blank string."""
    if not isinstance(value, str):
        raise StorageError(f"{label} must be a string, got {type(value).__name__}.")
    cleaned = value.strip()
    if not cleaned:
        raise StorageError(f"{label} cannot be blank.")
    return cleaned


def _row_to_log_event(row: sqlite3.Row) -> LogEvent:
    """Hydrate a ``LogEvent`` model from a SQLite row."""
    return LogEvent(
        event_id=row["event_id"],
        timestamp=datetime.fromisoformat(row["timestamp"]),
        service=row["service"],
        severity=Severity(row["severity"]),
        message=row["message"],
        source_format=row["source_format"],
        metadata=json.loads(row["metadata_json"]),
        raw=row["raw"],
    )


def _row_to_incident(row: sqlite3.Row, event_ids: list[str]) -> Incident:
    """Hydrate an ``Incident`` model from a SQLite row and linked event IDs."""
    return Incident(
        incident_id=row["incident_id"],
        service=row["service"],
        severity=Severity(row["severity"]),
        title=row["title"],
        status=IncidentStatus(row["status"]),
        started_at=datetime.fromisoformat(row["started_at"]),
        last_seen_at=datetime.fromisoformat(row["last_seen_at"]),
        event_count=row["event_count"],
        event_ids=event_ids,
        sample_event_ids=json.loads(row["sample_event_ids_json"]),
        sample_messages=json.loads(row["sample_messages_json"]),
    )


class LogEventRepository:
    """Persists and queries normalized ``LogEvent`` records in SQLite."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def save(self, event: LogEvent) -> bool:
        """Save a single event, returning ``False`` if ``event_id`` already exists."""
        result = self.save_many([event])
        return result.saved_count == 1

    def save_many(self, events: Sequence[LogEvent]) -> SaveEventsResult:
        """Atomically persist a batch of events, skipping duplicate ``event_id`` values."""
        if not events:
            return SaveEventsResult(saved_count=0, skipped_count=0)

        insert_sql = """
            INSERT INTO log_events (
                event_id,
                timestamp,
                service,
                severity,
                message,
                source_format,
                metadata_json,
                raw,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(event_id) DO NOTHING
        """
        created_at = _utc_now_iso()
        saved = 0
        skipped = 0

        with self._db.transaction() as conn:
            for event in events:
                event_id = _validate_non_empty_id(event.event_id, "event_id")
                cursor = conn.execute(
                    insert_sql,
                    (
                        event_id,
                        event.timestamp.astimezone(UTC).isoformat(),
                        event.service,
                        event.severity.value,
                        event.message,
                        event.source_format,
                        json.dumps(event.metadata),
                        event.raw,
                        created_at,
                    ),
                )
                if cursor.rowcount == 1:
                    saved += 1
                else:
                    skipped += 1

        return SaveEventsResult(saved_count=saved, skipped_count=skipped)

    def get_by_id(self, event_id: str) -> LogEvent | None:
        """Fetch one ``LogEvent`` by its ``event_id``, or ``None`` if not found."""
        cleaned_id = _validate_non_empty_id(event_id, "event_id")
        with self._db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM log_events WHERE event_id = ?",
                (cleaned_id,),
            ).fetchone()
        return _row_to_log_event(row) if row is not None else None

    def list_events(
        self,
        service: str | None = None,
        min_severity: Severity | None = None,
        limit: int = 100,
    ) -> list[LogEvent]:
        """List stored events ordered chronologically, with optional filters."""
        if limit < 1:
            raise StorageError("limit must be at least 1.")

        clauses: list[str] = []
        params: list[Any] = []

        if service is not None:
            clauses.append("service = ?")
            params.append(_validate_non_empty_id(service, "service"))

        if min_severity is not None:
            allowed = [sev.value for sev in Severity if sev.rank >= min_severity.rank]
            placeholders = ", ".join("?" for _ in allowed)
            clauses.append(f"severity IN ({placeholders})")
            params.extend(allowed)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = (
            f"SELECT * FROM log_events {where_sql} "
            "ORDER BY timestamp ASC, event_id ASC LIMIT ?"
        )
        params.append(limit)

        with self._db.connection() as conn:
            rows = conn.execute(query, params).fetchall()
        return [_row_to_log_event(row) for row in rows]


class IncidentRepository:
    """Persists and queries ``Incident`` records and their event links in SQLite."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def save(self, incident: Incident, event_ids: Sequence[str] | None = None) -> Incident:
        """Atomically persist an incident and all its contributing event relationships."""
        with self._db.transaction() as conn:
            return self._save_in_connection(conn, incident, event_ids)

    def save_many(self, incidents: Sequence[Incident]) -> list[Incident]:
        """Atomically persist multiple incidents and their event links in one transaction."""
        if not incidents:
            return []
        with self._db.transaction() as conn:
            return [self._save_in_connection(conn, incident, None) for incident in incidents]

    def _resolve_event_ids(
        self, incident: Incident, explicit_event_ids: Sequence[str] | None
    ) -> list[str]:
        """Validate and deduplicate the contributing event IDs to link."""
        raw_ids = (
            explicit_event_ids
            if explicit_event_ids is not None
            else (incident.event_ids or incident.sample_event_ids)
        )
        cleaned = [_validate_non_empty_id(eid, "event_id") for eid in raw_ids]
        return list(dict.fromkeys(cleaned))

    def _save_in_connection(
        self,
        conn: sqlite3.Connection,
        incident: Incident,
        explicit_event_ids: Sequence[str] | None,
    ) -> Incident:
        """Insert/update an incident row and insert deduplicated event links."""
        incident_id = _validate_non_empty_id(incident.incident_id, "incident_id")
        target_event_ids = self._resolve_event_ids(incident, explicit_event_ids)
        created_at = _utc_now_iso()

        conn.execute(
            """
            INSERT INTO incidents (
                incident_id,
                service,
                severity,
                title,
                status,
                started_at,
                last_seen_at,
                event_count,
                sample_event_ids_json,
                sample_messages_json,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(incident_id) DO UPDATE SET
                service = excluded.service,
                severity = excluded.severity,
                title = excluded.title,
                status = excluded.status,
                started_at = excluded.started_at,
                last_seen_at = excluded.last_seen_at,
                event_count = excluded.event_count,
                sample_event_ids_json = excluded.sample_event_ids_json,
                sample_messages_json = excluded.sample_messages_json
            """,
            (
                incident_id,
                incident.service,
                incident.severity.value,
                incident.title,
                incident.status.value,
                incident.started_at.astimezone(UTC).isoformat(),
                incident.last_seen_at.astimezone(UTC).isoformat(),
                incident.event_count,
                json.dumps(incident.sample_event_ids),
                json.dumps(incident.sample_messages),
                created_at,
            ),
        )

        # ON CONFLICT(incident_id, event_id) DO NOTHING prevents duplicate links
        # while still enforcing FOREIGN KEY checks against log_events.
        for event_id in target_event_ids:
            conn.execute(
                """
                INSERT INTO incident_events (incident_id, event_id)
                VALUES (?, ?)
                ON CONFLICT(incident_id, event_id) DO NOTHING
                """,
                (incident_id, event_id),
            )

        linked_ids = self._fetch_event_ids(conn, incident_id)
        return incident.model_copy(update={"event_ids": linked_ids})

    def _fetch_event_ids(self, conn: sqlite3.Connection, incident_id: str) -> list[str]:
        """Return all linked event IDs for an incident ordered chronologically."""
        rows = conn.execute(
            """
            SELECT ie.event_id
            FROM incident_events AS ie
            INNER JOIN log_events AS le ON le.event_id = ie.event_id
            WHERE ie.incident_id = ?
            ORDER BY le.timestamp ASC, ie.event_id ASC
            """,
            (incident_id,),
        ).fetchall()
        return [row["event_id"] for row in rows]

    def get_by_id(self, incident_id: str) -> Incident | None:
        """Fetch an incident and its linked event IDs, or ``None`` if not found."""
        cleaned_id = _validate_non_empty_id(incident_id, "incident_id")
        with self._db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM incidents WHERE incident_id = ?",
                (cleaned_id,),
            ).fetchone()
            if row is None:
                return None
            event_ids = self._fetch_event_ids(conn, cleaned_id)
        return _row_to_incident(row, event_ids)

    def list_incidents(
        self,
        service: str | None = None,
        status: IncidentStatus | None = None,
        limit: int = 100,
    ) -> list[Incident]:
        """List stored incidents ordered newest-first, with optional filters."""
        if limit < 1:
            raise StorageError("limit must be at least 1.")

        clauses: list[str] = []
        params: list[Any] = []

        if service is not None:
            clauses.append("service = ?")
            params.append(_validate_non_empty_id(service, "service"))

        if status is not None:
            clauses.append("status = ?")
            params.append(status.value)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = (
            f"SELECT * FROM incidents {where_sql} "
            "ORDER BY started_at DESC, incident_id ASC LIMIT ?"
        )
        params.append(limit)

        with self._db.connection() as conn:
            rows = conn.execute(query, params).fetchall()
            return [
                _row_to_incident(row, self._fetch_event_ids(conn, row["incident_id"]))
                for row in rows
            ]

    def get_event_ids_for_incident(self, incident_id: str) -> list[str]:
        """Return all linked ``event_id`` strings for the given incident."""
        cleaned_id = _validate_non_empty_id(incident_id, "incident_id")
        with self._db.connection() as conn:
            return self._fetch_event_ids(conn, cleaned_id)

    def get_events_for_incident(self, incident_id: str) -> list[LogEvent]:
        """Return all normalized ``LogEvent`` records linked to the given incident."""
        cleaned_id = _validate_non_empty_id(incident_id, "incident_id")
        with self._db.connection() as conn:
            rows = conn.execute(
                """
                SELECT le.*
                FROM log_events AS le
                INNER JOIN incident_events AS ie ON ie.event_id = le.event_id
                WHERE ie.incident_id = ?
                ORDER BY le.timestamp ASC, le.event_id ASC
                """,
                (cleaned_id,),
            ).fetchall()
        return [_row_to_log_event(row) for row in rows]
