# AI Software Reliability and Incident Intelligence Platform

A modular Python platform for ingesting application telemetry, deterministically detecting service incidents, persisting reliability history to SQLite, and (in upcoming milestones) generating AI-assisted root-cause analysis and remediation guidance.

## Current Status: Milestone 2 Complete

Implemented modules:
- **Configuration & Domain Models** (`reliability_platform.config`, `reliability_platform.models`): Typed environment settings (`RELIABILITY_*`) and Pydantic v2 models (`Severity`, `LogEvent`, `ParseError`, `IngestionResult`, `Incident`).
- **Log Ingestion & Normalization** (`reliability_platform.ingestion`): Parses JSON and structured plain-text logs into UTC-normalized `LogEvent` records while validating JSON field types/nesting depth and isolating malformed lines.
- **Deterministic Incident Detector** (`reliability_platform.detection`): Deduplicates events by `event_id` and detects per-service failure bursts via a configurable sliding time window.
- **SQLite Persistence** (`reliability_platform.storage`): Built-in `sqlite3` database manager with explicit transactions, foreign-key enforcement, duplicate `event_id` protection, and repositories for `log_events`, `incidents`, and `incident_events` relationships.
- **CLI Entrypoint** (`reliability_platform.cli`, `python -m reliability_platform`): Commands to ingest log files, detect and store incidents, and inspect previously stored incidents.

See [docs/architecture.md](docs/architecture.md) for the full system blueprint and roadmap.

## Project Structure

```text
ai-reliability-platform/
├── docs/
│   ├── architecture.md
│   └── adr/
│       └── 001-layered-pipeline-and-src-layout.md
├── src/
│   └── reliability_platform/
│       ├── __init__.py
│       ├── __main__.py
│       ├── cli.py
│       ├── config.py
│       ├── models.py
│       ├── detection/
│       │   ├── __init__.py
│       │   └── detector.py
│       ├── ingestion/
│       │   ├── __init__.py
│       │   └── parsers.py
│       └── storage/
│           ├── __init__.py
│           ├── database.py
│           └── repositories.py
├── tests/
│   ├── fixtures/
│   │   └── sample_mixed.log
│   ├── test_cli.py
│   ├── test_detector.py
│   ├── test_ingestion.py
│   ├── test_models.py
│   └── test_storage.py
├── .env.example
├── .gitignore
└── pyproject.toml
```

## Setup (Windows PowerShell)

```powershell
# 1. Create and activate a virtual environment (already created if using .venv)
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install the package in editable mode with dev tools
pip install -e ".[dev]"
```

## CLI Usage

You can run the CLI either as `reliability-platform` (when `.venv` is activated) or via `python -m reliability_platform`:

```powershell
# Ingest a log file, detect incidents, and save to SQLite (defaults to data/reliability.db)
python -m reliability_platform ingest tests/fixtures/sample_mixed.log

# Ingest with custom database path and detector settings
python -m reliability_platform ingest tests/fixtures/sample_mixed.log `
  --db data/reliability.db `
  --threshold 3 `
  --window 300 `
  --min-severity ERROR

# List stored incidents
python -m reliability_platform incidents --db data/reliability.db

# Filter stored incidents and display linked event IDs
python -m reliability_platform incidents --service auth-api --status OPEN --show-events
```

## Running Tests & Linter

```powershell
pytest -v
ruff check src tests
```

## Quick Python Usage Example

```python
from pathlib import Path

from reliability_platform.config import get_settings
from reliability_platform.detection import IncidentDetector
from reliability_platform.ingestion import ingest_log_file
from reliability_platform.storage import Database, IncidentRepository, LogEventRepository

settings = get_settings()
result = ingest_log_file(Path("tests/fixtures/sample_mixed.log"))

detector = IncidentDetector(
    error_threshold=settings.error_threshold,
    window_seconds=settings.window_seconds,
)
incidents = detector.detect(result.events)

db = Database(settings.database_path)
db.initialize()
LogEventRepository(db).save_many(result.events)
saved_incidents = IncidentRepository(db).save_many(incidents)

print(f"Parsed={result.parsed_count}, Errors={result.error_count}, SavedIncidents={len(saved_incidents)}")
```
