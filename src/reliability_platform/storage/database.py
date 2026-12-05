"""SQLite connection management, transaction control, and schema initialization."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS log_events (
        event_id TEXT PRIMARY KEY,
        timestamp TEXT NOT NULL,
        service TEXT NOT NULL,
        severity TEXT NOT NULL,
        message TEXT NOT NULL,
        source_format TEXT NOT NULL,
        metadata_json TEXT NOT NULL,
        raw TEXT,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS incidents (
        incident_id TEXT PRIMARY KEY,
        service TEXT NOT NULL,
        severity TEXT NOT NULL,
        title TEXT NOT NULL,
        status TEXT NOT NULL,
        started_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL,
        event_count INTEGER NOT NULL CHECK (event_count >= 1),
        sample_event_ids_json TEXT NOT NULL,
        sample_messages_json TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS incident_events (
        incident_id TEXT NOT NULL,
        event_id TEXT NOT NULL,
        PRIMARY KEY (incident_id, event_id),
        FOREIGN KEY (incident_id) REFERENCES incidents (incident_id) ON DELETE CASCADE,
        FOREIGN KEY (event_id) REFERENCES log_events (event_id) ON DELETE CASCADE
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_log_events_service_ts ON log_events (service, timestamp)",
    "CREATE INDEX IF NOT EXISTS idx_log_events_severity ON log_events (severity)",
    "CREATE INDEX IF NOT EXISTS idx_incidents_started_at ON incidents (started_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_incidents_service ON incidents (service)",
    "CREATE INDEX IF NOT EXISTS idx_incident_events_event_id ON incident_events (event_id)",
)


class StorageError(Exception):
    """Raised when a SQLite persistence or validation operation fails."""


class Database:
    """Manages SQLite connections, foreign-key enforcement, and transactions."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        """Open a SQLite connection with foreign keys enabled and always close it."""
        if str(self.db_path) != ":memory:":
            try:
                self.db_path.parent.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                raise StorageError(f"Unable to prepare database directory: {exc}") from exc

        conn: sqlite3.Connection | None = None
        try:
            # isolation_level=None disables implicit Python DML commits so
            # transaction() controls BEGIN/COMMIT/ROLLBACK explicitly.
            conn = sqlite3.connect(self.db_path, isolation_level=None)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON;")
            yield conn
        except sqlite3.Error as exc:
            raise StorageError(f"Database operation failed: {exc}") from exc
        finally:
            if conn is not None:
                conn.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Execute a block inside an explicit SQLite transaction with rollback on error."""
        with self.connection() as conn:
            try:
                conn.execute("BEGIN;")
                yield conn
                conn.commit()
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise

    def initialize(self) -> None:
        """Create required tables and indexes idempotently."""
        with self.transaction() as conn:
            for statement in _SCHEMA_STATEMENTS:
                conn.execute(statement)
