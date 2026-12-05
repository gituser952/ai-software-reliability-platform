"""Abstract analyzer interface and deterministic evidence-grounding helpers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Sequence

from reliability_platform.intelligence.schemas import (
    InvestigationReport,
    SupportingEvidence,
    VerifiedIncidentFacts,
    sanitize_log_text,
)
from reliability_platform.models import Incident, LogEvent


class AnalyzerError(Exception):
    """Raised when incident analysis cannot proceed due to invalid input or failure."""


class BaseAnalyzer(ABC):
    """Abstract base class for incident intelligence analyzers."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Stable identifier for the analyzer implementation."""

    @abstractmethod
    def analyze(
        self, incident: Incident, events: Sequence[LogEvent] = ()
    ) -> InvestigationReport:
        """Analyze an ``Incident`` and optional contributing ``LogEvent`` records."""

    def build_verified_context(
        self, incident: Incident, events: Sequence[LogEvent] = ()
    ) -> tuple[VerifiedIncidentFacts, tuple[SupportingEvidence, ...]]:
        """Validate supplied events and construct immutable factual telemetry context.

        Rejects any event whose service, time range, or ``event_id`` does not belong
        to the target ``Incident``, preserves chronological order, deduplicates identical
        ``event_id`` entries, and sanitizes untrusted log messages.
        """
        expected_ids = set(incident.event_ids)
        deduped_events: dict[str, LogEvent] = {}

        for event in events:
            if event.service != incident.service:
                raise AnalyzerError(
                    f"Unrelated event {event.event_id!r} for service {event.service!r}; "
                    f"expected {incident.service!r}."
                )
            if event.timestamp < incident.started_at or event.timestamp > incident.last_seen_at:
                raise AnalyzerError(
                    f"Event {event.event_id!r} timestamp {event.timestamp.isoformat()} falls "
                    "outside the incident window."
                )
            if expected_ids and event.event_id not in expected_ids:
                raise AnalyzerError(
                    f"Event {event.event_id!r} is not listed in incident.event_ids."
                )

            existing = deduped_events.get(event.event_id)
            if existing is not None:
                if (
                    existing.timestamp != event.timestamp
                    or existing.message != event.message
                    or existing.severity is not event.severity
                ):
                    raise AnalyzerError(
                        f"Conflicting duplicate event_id {event.event_id!r} supplied."
                    )
                continue

            deduped_events[event.event_id] = event

        ordered_events = sorted(
            deduped_events.values(),
            key=lambda item: (item.timestamp, item.event_id),
        )

        supporting_evidence = tuple(
            SupportingEvidence(
                event_id=event.event_id,
                timestamp=event.timestamp,
                severity=event.severity,
                service=event.service,
                excerpt=sanitize_log_text(event.message),
            )
            for event in ordered_events
        )

        if supporting_evidence:
            observed_messages = tuple(
                dict.fromkeys(item.excerpt for item in supporting_evidence)
            )
        else:
            sanitized_samples: list[str] = []
            for msg in incident.sample_messages:
                try:
                    sanitized_samples.append(sanitize_log_text(msg))
                except ValueError:
                    continue
            observed_messages = tuple(dict.fromkeys(sanitized_samples))

        verified_facts = VerifiedIncidentFacts(
            incident_id=incident.incident_id,
            service=incident.service,
            severity=incident.severity,
            event_count=incident.event_count,
            started_at=incident.started_at,
            last_seen_at=incident.last_seen_at,
            observed_messages=observed_messages,
        )
        return verified_facts, supporting_evidence
