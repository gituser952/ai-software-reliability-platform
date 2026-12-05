# ADR 001: Layered Pipeline Architecture and `src/` Package Layout

- **Status:** Accepted
- **Date:** 2026-12-01

## Context

We are building an AI Software Reliability and Incident Intelligence Platform incrementally, testing each module thoroughly before adding AI integrations, persistence, and HTTP APIs.

## Decisions

1. **Use a `src/` package layout (`src/reliability_platform/`):**
   - Prevents Python from accidentally importing local source directories from the project root instead of the installed package during `pytest` runs.
2. **Validate all boundaries with Pydantic v2 (`models.py`, `config.py`):**
   - Normalizes timestamps to UTC and severity aliases (`WARN` -> `WARNING`, `FATAL` -> `CRITICAL`) at ingestion time so downstream modules receive consistent types.
3. **Isolate malformed log lines instead of failing the whole batch:**
   - Real-world logs always contain occasional corrupted lines. Returning an `IngestionResult(events=..., errors=...)` keeps observability pipelines running while surfacing parse failures explicitly.
4. **Separate deterministic detection from AI triage:**
   - Rule-based burst detection runs first in `IncidentDetector`, producing concise `Incident` objects that later AI modules will enrich.

## Consequences

- Every layer can be unit-tested in isolation with no external services or API keys.
- Adding SQLite storage, AI provider adapters, and FastAPI endpoints in future milestones requires no breaking changes to `ingestion` or `detection`.
