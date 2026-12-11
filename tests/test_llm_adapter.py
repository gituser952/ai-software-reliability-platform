
import json
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import SecretStr

from reliability_platform.intelligence import (
    AnalyzerError,
    ConfidenceLevel,
)
from reliability_platform.intelligence.llm_adapter import (
    LLMAnalyzer,
    OpenAICompatibleTransport,
)
from reliability_platform.models import Incident, LogEvent, Severity


def make_event(event_id: str, seconds: int, message: str) -> LogEvent:
    base = datetime(2026, 12, 1, 8, 0, tzinfo=UTC)
    return LogEvent(
        event_id=event_id,
        timestamp=base + timedelta(seconds=seconds),
        service="auth-api",
        severity=Severity.ERROR,
        message=message,
    )


def make_incident(events: list[LogEvent]) -> Incident:
    ordered = sorted(events, key=lambda event: event.timestamp)
    return Incident(
        incident_id="INC-LLM01",
        service="auth-api",
        severity=Severity.ERROR,
        title="auth-api: failures detected",
        started_at=ordered[0].timestamp,
        last_seen_at=ordered[-1].timestamp,
        event_count=len(ordered),
        event_ids=[event.event_id for event in ordered],
        sample_event_ids=[event.event_id for event in ordered],
        sample_messages=[event.message for event in ordered],
    )


class FakeTransport:
    def __init__(self, response: str | Exception):
        self.response = response
        self.calls = 0

    def complete_json(self, system_prompt: str, user_prompt: str) -> str:
        self.calls += 1
        if isinstance(self.response, Exception):
            raise self.response
        return self.response


def valid_response() -> str:
    return json.dumps({
        "incident_id": "INC-LLM01",
        "summary": "Database connection failures were observed.",
        "insufficient_evidence": False,
        "possible_root_cause": "Database connection pool exhaustion.",
        "confidence_level": "MEDIUM",
        "alternative_hypotheses": [
            {
                "description": "Database service may be unavailable.",
                "rationale": "Connection failures were recorded.",
                "confidence": "LOW",
                "cited_event_ids": ["evt-1"],
            }
        ],
        "recommended_investigation_steps": [
            "Check database connection pool metrics."
        ],
    })


@pytest.fixture
def incident_and_events():
    events = [
        make_event("evt-1", 0, "Database connection pool exhausted"),
        make_event("evt-2", 30, "Database connection failed"),
    ]
    return make_incident(events), events


def test_llm_analyzer_returns_valid_grounded_report(incident_and_events):
    incident, events = incident_and_events
    transport = FakeTransport(valid_response())
    analyzer = LLMAnalyzer(transport, model_name="test-model")

    report = analyzer.analyze(incident, events)

    assert report.incident_id == incident.incident_id
    assert report.analyzer_name == "llm:test-model"
    assert report.is_ai_generated is True
    assert report.confidence_level is ConfidenceLevel.MEDIUM
    assert report.verified_facts.event_count == 2
    assert [item.event_id for item in report.supporting_evidence] == [
        "evt-1", "evt-2"
    ]
    assert report.alternative_hypotheses[0].cited_event_ids == ("evt-1",)
    assert transport.calls == 1


def test_llm_analyzer_rejects_malformed_json(incident_and_events):
    incident, events = incident_and_events
    analyzer = LLMAnalyzer(FakeTransport("{invalid json"))

    with pytest.raises(AnalyzerError, match="malformed JSON"):
        analyzer.analyze(incident, events)


def test_llm_analyzer_rejects_missing_required_fields(incident_and_events):
    incident, events = incident_and_events
    analyzer = LLMAnalyzer(FakeTransport('{"incident_id": "INC-LLM01"}'))

    with pytest.raises(AnalyzerError):
        analyzer.analyze(incident, events)


def test_llm_analyzer_rejects_unknown_cited_event_id(incident_and_events):
    incident, events = incident_and_events
    response = json.loads(valid_response())
    response["alternative_hypotheses"][0]["cited_event_ids"] = ["fake-event"]

    analyzer = LLMAnalyzer(FakeTransport(json.dumps(response)))

    with pytest.raises(AnalyzerError, match="unknown event_id"):
        analyzer.analyze(incident, events)


def test_llm_analyzer_rejects_wrong_incident_id(incident_and_events):
    incident, events = incident_and_events
    response = json.loads(valid_response())
    response["incident_id"] = "INC-WRONG"

    analyzer = LLMAnalyzer(FakeTransport(json.dumps(response)))

    with pytest.raises(AnalyzerError, match="incident_id"):
        analyzer.analyze(incident, events)


def test_llm_analyzer_converts_transport_failure(incident_and_events):
    incident, events = incident_and_events
    analyzer = LLMAnalyzer(FakeTransport(TimeoutError("connection timed out")))

    with pytest.raises(AnalyzerError, match="transport"):
        analyzer.analyze(incident, events)


def test_transport_rejects_blank_model_name():
    with pytest.raises(AnalyzerError, match="model name"):
        OpenAICompatibleTransport(
            base_url="https://example.com/v1",
            model="   ",
            api_key=SecretStr("test-key"),
        )


def test_transport_rejects_blank_api_key():
    with pytest.raises(AnalyzerError, match="API key"):
        OpenAICompatibleTransport(
            base_url="https://example.com/v1",
            model="test-model",
            api_key=SecretStr("   "),
        )


def test_transport_rejects_invalid_base_url():
    with pytest.raises(AnalyzerError, match="base URL"):
        OpenAICompatibleTransport(
            base_url="not-a-valid-url",
            model="test-model",
            api_key=SecretStr("test-key"),
        )
