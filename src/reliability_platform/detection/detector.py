"""Deterministic rule-based incident detection over normalized log events."""

from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Sequence
from datetime import timedelta

from reliability_platform.models import Incident, LogEvent, Severity


class IncidentDetector:
    """Detects per-service failure bursts using deduplication and a sliding window.

    Duplicate events sharing the same ``event_id`` are deduplicated before
    detection (the first occurrence is kept and subsequent duplicates are
    ignored) so re-ingested batches do not inflate counts or trigger false
    incidents.

    For each service independently, events at or above ``min_severity`` are
    sorted chronologically. A sliding time window of ``window_seconds``
    (inclusive at the boundary) opens an ``Incident`` once at least
    ``error_threshold`` events fall inside the window. Once open, subsequent
    failures within ``window_seconds`` of the incident's latest event extend
    that incident; a quiet gap strictly greater than ``window_seconds`` closes
    it so later bursts start a new incident.
    """

    def __init__(
        self,
        error_threshold: int = 3,
        window_seconds: int = 300,
        min_severity: Severity = Severity.ERROR,
    ) -> None:
        if error_threshold < 1:
            raise ValueError("error_threshold must be at least 1.")
        if window_seconds < 1:
            raise ValueError("window_seconds must be at least 1.")

        self.error_threshold = error_threshold
        self.window = timedelta(seconds=window_seconds)
        self.min_severity = min_severity

    @staticmethod
    def _deduplicate_events(events: Sequence[LogEvent]) -> list[LogEvent]:
        """Keep the first occurrence of each ``event_id`` and drop duplicates."""
        seen_ids: set[str] = set()
        unique_events: list[LogEvent] = []
        for event in events:
            if event.event_id in seen_ids:
                continue
            seen_ids.add(event.event_id)
            unique_events.append(event)
        return unique_events

    def detect(self, events: Sequence[LogEvent]) -> list[Incident]:
        """Inspect normalized events and return detected incidents sorted by start time.

        Duplicate events with identical ``event_id`` values are ignored prior
        to per-service grouping and sliding-window evaluation.
        """
        unique_events = self._deduplicate_events(events)

        by_service: dict[str, list[LogEvent]] = defaultdict(list)
        for event in unique_events:
            if event.severity.rank >= self.min_severity.rank:
                by_service[event.service].append(event)

        incidents: list[Incident] = []
        for service, service_events in by_service.items():
            ordered = sorted(service_events, key=lambda e: (e.timestamp, e.event_id))
            incidents.extend(self._detect_service_incidents(service, ordered))

        return sorted(incidents, key=lambda inc: (inc.started_at, inc.service))

    def _detect_service_incidents(
        self, service: str, ordered_events: Sequence[LogEvent]
    ) -> list[Incident]:
        """Run sliding-window burst detection for a single service's sorted events."""
        incidents: list[Incident] = []
        sliding: deque[LogEvent] = deque()
        active_burst: list[LogEvent] = []

        for event in ordered_events:
            if active_burst:
                if event.timestamp - active_burst[-1].timestamp <= self.window:
                    active_burst.append(event)
                    continue
                incidents.append(self._build_incident(service, active_burst))
                active_burst = []
                sliding.clear()

            sliding.append(event)
            while sliding and event.timestamp - sliding[0].timestamp > self.window:
                sliding.popleft()

            if len(sliding) >= self.error_threshold:
                active_burst = list(sliding)

        if active_burst:
            incidents.append(self._build_incident(service, active_burst))

        return incidents

    def _build_incident(self, service: str, burst: Sequence[LogEvent]) -> Incident:
        """Construct a validated ``Incident`` from a qualifying burst of events."""
        highest_severity = max(burst, key=lambda e: e.severity.rank).severity
        unique_event_ids = list(dict.fromkeys(event.event_id for event in burst))
        unique_messages = list(dict.fromkeys(event.message for event in burst))

        return Incident(
            service=service,
            severity=highest_severity,
            title=f"{service}: {len(burst)} failures detected (peak {highest_severity.value})",
            started_at=burst[0].timestamp,
            last_seen_at=burst[-1].timestamp,
            event_count=len(burst),
            event_ids=unique_event_ids,
            sample_event_ids=unique_event_ids[:5],
            sample_messages=unique_messages[:5],
        )
