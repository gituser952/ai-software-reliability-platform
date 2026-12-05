"""Command-line interface for ingesting logs and inspecting stored incidents."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from reliability_platform.config import get_settings
from reliability_platform.detection import IncidentDetector
from reliability_platform.ingestion import ingest_log_file
from reliability_platform.models import Incident, IncidentStatus, Severity
from reliability_platform.storage import (
    Database,
    IncidentRepository,
    LogEventRepository,
    StorageError,
)


def _positive_int(value: str) -> int:
    """Argparse type validator requiring an integer >= 1."""
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Expected integer, got {value!r}.") from exc
    if parsed < 1:
        raise argparse.ArgumentTypeError("Value must be at least 1.")
    return parsed


def _parse_severity(value: str) -> Severity:
    """Argparse type parser converting raw severity text into ``Severity``."""
    try:
        return Severity.from_str(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _parse_status(value: str) -> IncidentStatus:
    """Argparse type parser converting status text into ``IncidentStatus``."""
    try:
        return IncidentStatus(value.strip().upper())
    except ValueError as exc:
        allowed = ", ".join(status.value for status in IncidentStatus)
        raise argparse.ArgumentTypeError(
            f"Unsupported incident status {value!r}; expected one of: {allowed}."
        ) from exc


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level CLI argument parser with ``ingest`` and ``incidents`` commands."""
    parser = argparse.ArgumentParser(
        prog="reliability-platform",
        description="Ingest application logs, detect incidents, and query stored history.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    ingest_parser = subparsers.add_parser(
        "ingest",
        help="Parse a log file, detect incidents, and persist results to SQLite.",
    )
    ingest_parser.add_argument("log_file", type=Path, help="Path to the raw log file.")
    ingest_parser.add_argument(
        "--db",
        type=Path,
        default=None,
        help="Path to the SQLite database file (defaults to RELIABILITY_DATABASE_PATH).",
    )
    ingest_parser.add_argument(
        "--threshold",
        type=_positive_int,
        default=None,
        help="Minimum errors in a window to open an incident (default from settings).",
    )
    ingest_parser.add_argument(
        "--window",
        type=_positive_int,
        default=None,
        help="Sliding time window in seconds (default from settings).",
    )
    ingest_parser.add_argument(
        "--min-severity",
        type=_parse_severity,
        default=Severity.ERROR,
        help="Minimum severity to evaluate (DEBUG, INFO, WARNING, ERROR, CRITICAL).",
    )

    incidents_parser = subparsers.add_parser(
        "incidents",
        help="List previously stored incidents from SQLite.",
    )
    incidents_parser.add_argument(
        "--db",
        type=Path,
        default=None,
        help="Path to the SQLite database file (defaults to RELIABILITY_DATABASE_PATH).",
    )
    incidents_parser.add_argument(
        "--service",
        type=str,
        default=None,
        help="Filter incidents by service name.",
    )
    incidents_parser.add_argument(
        "--status",
        type=_parse_status,
        default=None,
        help="Filter incidents by status (OPEN, ACKNOWLEDGED, RESOLVED).",
    )
    incidents_parser.add_argument(
        "--limit",
        type=_positive_int,
        default=50,
        help="Maximum number of incidents to display (default: 50).",
    )
    incidents_parser.add_argument(
        "--show-events",
        action="store_true",
        help="Include linked event IDs for each listed incident.",
    )

    return parser


def _format_incident_line(incident: Incident, show_events: bool = False) -> str:
    """Format a single ``Incident`` for clear terminal output."""
    start = incident.started_at.isoformat()
    end = incident.last_seen_at.isoformat()
    base = (
        f"- [{incident.severity.value}] {incident.incident_id} "
        f"({incident.status.value}) | service={incident.service} | "
        f"events={incident.event_count} | {start} -> {end} | {incident.title}"
    )
    if show_events:
        linked = ", ".join(incident.event_ids) if incident.event_ids else "(none)"
        return f"{base}\n  linked_event_ids: {linked}"
    return base


def run_ingest(
    log_file: Path,
    db_path: Path,
    error_threshold: int,
    window_seconds: int,
    min_severity: Severity,
    stdout: TextIO,
    stderr: TextIO,
) -> int:
    """Execute log ingestion, incident detection, SQLite persistence, and reporting."""
    if not log_file.exists() or not log_file.is_file():
        print(f"Error: Log file not found or is not a file: {log_file}", file=stderr)
        return 2

    try:
        ingestion_result = ingest_log_file(log_file)
    except (OSError, UnicodeDecodeError) as exc:
        print(f"Error reading log file {log_file}: {exc}", file=stderr)
        return 1

    try:
        detector = IncidentDetector(
            error_threshold=error_threshold,
            window_seconds=window_seconds,
            min_severity=min_severity,
        )
    except ValueError as exc:
        print(f"Invalid detector configuration: {exc}", file=stderr)
        return 2

    incidents = detector.detect(ingestion_result.events)

    try:
        db = Database(db_path)
        db.initialize()
        event_repo = LogEventRepository(db)
        incident_repo = IncidentRepository(db)

        save_result = event_repo.save_many(ingestion_result.events)
        saved_incidents = incident_repo.save_many(incidents)
    except StorageError as exc:
        print(f"Database error: {exc}", file=stderr)
        return 1

    print(f"Ingestion & Detection Summary ({log_file})", file=stdout)
    print(f"Database: {db_path}", file=stdout)
    print(
        f"Parsed events: {ingestion_result.parsed_count} | "
        f"Parse errors: {ingestion_result.error_count}",
        file=stdout,
    )
    print(
        f"Saved events: {save_result.saved_count} | "
        f"Skipped duplicates: {save_result.skipped_count}",
        file=stdout,
    )

    if ingestion_result.errors:
        print("Parse error details (up to 5):", file=stdout)
        for err in ingestion_result.errors[:5]:
            print(f"  line {err.line_number}: {err.reason}", file=stdout)

    print(f"Incidents detected & saved: {len(saved_incidents)}", file=stdout)
    for incident in saved_incidents:
        print(_format_incident_line(incident), file=stdout)

    return 0


def run_list_incidents(
    db_path: Path,
    service: str | None,
    status: IncidentStatus | None,
    limit: int,
    show_events: bool,
    stdout: TextIO,
    stderr: TextIO,
) -> int:
    """Query and display previously stored incidents from SQLite."""
    try:
        db = Database(db_path)
        db.initialize()
        incident_repo = IncidentRepository(db)
        incidents = incident_repo.list_incidents(service=service, status=status, limit=limit)
    except StorageError as exc:
        print(f"Database error: {exc}", file=stderr)
        return 1

    if not incidents:
        print("No stored incidents found.", file=stdout)
        return 0

    print(f"Stored Incidents ({len(incidents)}):", file=stdout)
    for incident in incidents:
        print(_format_incident_line(incident, show_events=show_events), file=stdout)
    return 0


def main(
    argv: Sequence[str] | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """CLI entrypoint returning a process exit code."""
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    parser = build_parser()

    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    settings = get_settings()
    db_path = args.db if args.db is not None else settings.database_path

    if args.command == "ingest":
        threshold = args.threshold if args.threshold is not None else settings.error_threshold
        window = args.window if args.window is not None else settings.window_seconds
        return run_ingest(
            log_file=args.log_file,
            db_path=db_path,
            error_threshold=threshold,
            window_seconds=window,
            min_severity=args.min_severity,
            stdout=out,
            stderr=err,
        )

    if args.command == "incidents":
        return run_list_incidents(
            db_path=db_path,
            service=args.service,
            status=args.status,
            limit=args.limit,
            show_events=args.show_events,
            stdout=out,
            stderr=err,
        )

    print(f"Unknown command: {args.command}", file=err)
    return 2
