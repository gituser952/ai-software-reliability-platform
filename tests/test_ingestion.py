"""Unit tests for log ingestion and normalization."""

from datetime import UTC, datetime
from pathlib import Path

import pytest

from reliability_platform.ingestion import ingest_log_file, ingest_log_lines, parse_log_line
from reliability_platform.models import Severity


def test_parse_json_log_line_with_aliases_and_metadata() -> None:
    raw = (
        '{"ts": "2026-12-01T08:05:00Z", "lvl": "warn", "app": "checkout", '
        '"msg": "Slow query", "duration_ms": 450}'
    )
    event = parse_log_line(raw)

    assert event.timestamp == datetime(2026, 12, 1, 8, 5, 0, tzinfo=UTC)
    assert event.severity is Severity.WARNING
    assert event.service == "checkout"
    assert event.message == "Slow query"
    assert event.source_format == "json"
    assert event.metadata == {"duration_ms": 450}


def test_parse_text_log_line_variants() -> None:
    event = parse_log_line("2026-12-01 08:01:30,500 [ERR] billing-worker: Payment failed")

    assert event.timestamp == datetime(2026, 12, 1, 8, 1, 30, 500000, tzinfo=UTC)
    assert event.severity is Severity.ERROR
    assert event.service == "billing-worker"
    assert event.message == "Payment failed"
    assert event.source_format == "text"


@pytest.mark.parametrize(
    "bad_line",
    [
        "",
        "   ",
        "{not valid json}",
        '{"level": "ERROR", "message": "Missing timestamp and service"}',
        "unstructured log line without timestamp",
    ],
)
def test_parse_log_line_rejects_malformed_input(bad_line: str) -> None:
    with pytest.raises(ValueError):
        parse_log_line(bad_line)


def test_ingest_log_lines_isolates_errors_and_skips_blanks() -> None:
    lines = [
        "",
        "2026-12-01T08:00:00Z INFO api Started",
        "bad line here",
        (
            '{"timestamp": "2026-12-01T08:01:00Z", "level": "ERROR", '
            '"service": "api", "message": "Boom"}'
        ),
    ]
    result = ingest_log_lines(lines)

    assert result.parsed_count == 2
    assert result.error_count == 1
    assert result.errors[0].line_number == 3
    assert result.errors[0].raw_line == "bad line here"


def test_ingest_log_file_reads_fixture() -> None:
    fixture_path = Path(__file__).parent / "fixtures" / "sample_mixed.log"
    result = ingest_log_file(fixture_path)

    assert result.parsed_count == 5
    assert result.error_count == 1
    assert result.errors[0].line_number == 6


@pytest.mark.parametrize(
    "bad_json_line",
    [
        (
            '{"timestamp": "2026-12-01T08:00:00Z", "level": "ERROR", '
            '"service": 123, "message": "Boom"}'
        ),
        (
            '{"timestamp": "2026-12-01T08:00:00Z", "level": "ERROR", '
            '"service": ["api"], "message": "Boom"}'
        ),
        (
            '{"timestamp": "2026-12-01T08:00:00Z", "level": "ERROR", '
            '"service": "api", "message": {"detail": "Boom"}}'
        ),
        (
            '{"timestamp": "2026-12-01T08:00:00Z", "level": "ERROR", '
            '"service": "api", "message": true}'
        ),
        (
            '{"timestamp": "2026-12-01T08:00:00Z", "level": 500, '
            '"service": "api", "message": "Boom"}'
        ),
        (
            '{"timestamp": 1733040000, "level": "ERROR", '
            '"service": "api", "message": "Boom"}'
        ),
    ],
)
def test_parse_json_line_rejects_invalid_field_types(bad_json_line: str) -> None:
    with pytest.raises(ValueError, match="must be a string"):
        parse_log_line(bad_json_line)


@pytest.mark.parametrize("depth", [80, 1500])
def test_parse_json_line_rejects_deeply_nested_json_safely(depth: int) -> None:
    nested = '{"a":' * depth + "1" + "}" * depth
    line = (
        '{"timestamp": "2026-12-01T08:00:00Z", "level": "ERROR", '
        f'"service": "api", "message": "Deep payload", "extra": {nested}}}'
    )

    with pytest.raises(ValueError, match="nesting depth"):
        parse_log_line(line)

    result = ingest_log_lines([line])
    assert result.parsed_count == 0
    assert result.error_count == 1

