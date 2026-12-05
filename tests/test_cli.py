"""Integration tests for the CLI entrypoint."""

import io
import subprocess
import sys
from pathlib import Path

from reliability_platform.cli import main
from reliability_platform.storage import Database, IncidentRepository, LogEventRepository

_FIXTURE_LOG = Path(__file__).parent / "fixtures" / "sample_mixed.log"


def test_cli_ingest_persists_events_and_incidents_and_prints_summary(tmp_path: Path) -> None:
    db_path = tmp_path / "cli_test.db"
    stdout = io.StringIO()
    stderr = io.StringIO()

    exit_code = main(
        [
            "ingest",
            str(_FIXTURE_LOG),
            "--db",
            str(db_path),
            "--threshold",
            "3",
            "--window",
            "300",
        ],
        stdout=stdout,
        stderr=stderr,
    )

    output = stdout.getvalue()
    assert exit_code == 0
    assert stderr.getvalue() == ""
    assert "Parsed events: 5 | Parse errors: 1" in output
    assert "Saved events: 5 | Skipped duplicates: 0" in output
    assert "line 6:" in output
    assert "Incidents detected & saved: 1" in output
    assert "service=auth-api" in output

    db = Database(db_path)
    events = LogEventRepository(db).list_events()
    incidents = IncidentRepository(db).list_incidents()
    assert len(events) == 5
    assert len(incidents) == 1
    assert incidents[0].event_count == 3
    assert len(incidents[0].event_ids) == 3


def test_cli_incidents_lists_stored_incidents_and_supports_filters(tmp_path: Path) -> None:
    db_path = tmp_path / "list_test.db"
    assert main(["ingest", str(_FIXTURE_LOG), "--db", str(db_path)], stdout=io.StringIO()) == 0

    stdout = io.StringIO()
    stderr = io.StringIO()
    exit_code = main(
        [
            "incidents",
            "--db",
            str(db_path),
            "--service",
            "auth-api",
            "--status",
            "open",
            "--show-events",
        ],
        stdout=stdout,
        stderr=stderr,
    )

    output = stdout.getvalue()
    assert exit_code == 0
    assert stderr.getvalue() == ""
    assert "Stored Incidents (1):" in output
    assert "service=auth-api" in output
    assert "linked_event_ids:" in output

    empty_out = io.StringIO()
    empty_code = main(
        ["incidents", "--db", str(db_path), "--service", "missing-service"],
        stdout=empty_out,
        stderr=io.StringIO(),
    )
    assert empty_code == 0
    assert "No stored incidents found." in empty_out.getvalue()


def test_cli_incidents_handles_empty_database(tmp_path: Path) -> None:
    db_path = tmp_path / "empty.db"
    stdout = io.StringIO()
    stderr = io.StringIO()

    exit_code = main(["incidents", "--db", str(db_path)], stdout=stdout, stderr=stderr)
    assert exit_code == 0
    assert "No stored incidents found." in stdout.getvalue()


def test_cli_handles_invalid_arguments_and_missing_log_file(tmp_path: Path) -> None:
    missing_file = tmp_path / "does_not_exist.log"
    stderr = io.StringIO()
    code_missing = main(["ingest", str(missing_file)], stdout=io.StringIO(), stderr=stderr)
    assert code_missing == 2
    assert "Log file not found" in stderr.getvalue()

    assert (
        main(
            ["ingest", str(_FIXTURE_LOG), "--threshold", "0"],
            stdout=io.StringIO(),
            stderr=io.StringIO(),
        )
        == 2
    )
    assert (
        main(
            ["incidents", "--status", "UNKNOWN"],
            stdout=io.StringIO(),
            stderr=io.StringIO(),
        )
        == 2
    )


def test_cli_reports_database_error_cleanly(tmp_path: Path) -> None:
    stderr = io.StringIO()
    # Passing a directory instead of a file triggers StorageError -> exit code 1.
    exit_code = main(
        ["ingest", str(_FIXTURE_LOG), "--db", str(tmp_path)],
        stdout=io.StringIO(),
        stderr=stderr,
    )
    assert exit_code == 1
    assert "Database error:" in stderr.getvalue()


def test_cli_module_entrypoint_runs_end_to_end(tmp_path: Path) -> None:
    db_path = tmp_path / "subprocess.db"

    ingest_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "reliability_platform",
            "ingest",
            str(_FIXTURE_LOG),
            "--db",
            str(db_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ingest_proc.returncode == 0
    assert "Incidents detected & saved: 1" in ingest_proc.stdout

    list_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "reliability_platform",
            "incidents",
            "--db",
            str(db_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert list_proc.returncode == 0
    assert "Stored Incidents (1):" in list_proc.stdout
