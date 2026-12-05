# Architecture Overview

## Layered Pipeline Design

The platform processes telemetry through five decoupled layers so each stage can be tested independently and swapped without rewriting business logic:

```text
Raw Logs / Metrics
       │
       ▼
1. Ingestion & Normalization   [Implemented - Milestone 1 / 1.1]
   └─ Converts JSON and plain-text logs into UTC-normalized LogEvent models.
   └─ Enforces JSON type/depth checks and isolates malformed lines as ParseError.
       │
       ▼
2. Detection & Correlation     [Implemented - Milestone 1 / 1.1]
   └─ Deduplicates by event_id, filters severe events, and runs sliding-window
      burst detection per service before any AI call happens.
       │
       ▼
3. Storage (Repository Layer)  [Implemented - Milestone 2 Stage 1]
   └─ Persists log_events, incidents, and incident_events relationships in SQLite
      with foreign-key enforcement and explicit transactions.
       │
       ▼
4. AI Intelligence Layer       [Planned - Milestone 3]
   └─ Uses a mockable BaseAnalyzer interface to draft root-cause hypotheses
      and remediation steps grounded in incident evidence.
       │
       ▼
5. Interface Layer (CLI / API) [CLI Implemented - Milestone 2 Stage 2 | API Planned - Milestone 4]
   └─ CLI commands for log ingestion and incident inspection; FastAPI endpoints planned.
```

## Module Responsibilities

| Module | Responsibility | Key Types / Functions |
| :--- | :--- | :--- |
| `reliability_platform.config` | Load typed runtime settings from defaults and `.env` | `Settings`, `get_settings` |
| `reliability_platform.models` | Define validated schemas shared across all layers | `Severity`, `LogEvent`, `ParseError`, `IngestionResult`, `Incident` |
| `reliability_platform.ingestion` | Parse JSON & plain-text logs safely | `parse_log_line`, `ingest_log_lines`, `ingest_log_file` |
| `reliability_platform.detection` | Deduplicate events & detect sliding-window bursts | `IncidentDetector` |
| `reliability_platform.storage` | SQLite schema, transactions, & repositories | `Database`, `StorageError`, `LogEventRepository`, `IncidentRepository` |
| `reliability_platform.cli` | Command-line entrypoint (`ingest`, `incidents`) | `build_parser`, `run_ingest`, `run_list_incidents`, `main` |

## Why Deterministic Detection Comes Before AI

1. **Cost & Latency:** Sending 10,000 raw log lines to an LLM for every spike is slow and expensive. Grouping them into 1 `Incident` reduces token usage by orders of magnitude.
2. **Reliability:** Thresholds, timestamps, and service grouping are exact math—deterministic Python code handles them with 100% repeatability.
3. **Testability:** Ingestion, detection, SQLite storage, and CLI workflows can be verified offline with `pytest` and zero API keys.
