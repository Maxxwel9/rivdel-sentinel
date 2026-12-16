import asyncio
from datetime import UTC, datetime
from uuid import uuid4

from sentinel.correlation import CorrelationEngine
from sentinel.models import (
    EventSource,
    EventType,
    NormalizedEvent,
    TransportProtocol,
)
from sentinel.pipeline import AnalysisPipeline
from sentinel.risk import (
    RiskEngine,
    RiskFactor,
    RiskFactorInput,
    RiskFactorStatus,
)


class EmptyDetectionEngine:
    def detect(self, events):
        return []


class AvailableThreatIntelAnalyzer:
    async def analyze(self, activity):
        return RiskFactorInput(
            factor=RiskFactor.THREAT_INTELLIGENCE,
            score=45,
            status=RiskFactorStatus.AVAILABLE,
            explanation="Test provider returned a reputation score.",
            evidence={"successful_checks": 1},
        )


class FailingThreatIntelAnalyzer:
    async def analyze(self, activity):
        raise RuntimeError("Simulated provider failure")


def make_events():
    observed_at = datetime.now(UTC)
    common = {
        "observed_at": observed_at,
        "src_ip": "8.8.8.8",
        "dst_ip": "1.1.1.1",
        "src_port": 54321,
        "dst_port": 443,
        "transport_protocol": TransportProtocol.TCP,
    }

    return [
        NormalizedEvent(
            source=EventSource.SURICATA,
            event_type=EventType.ALERT,
            signature="ET TEST Alert",
            severity=2,
            **common,
        ),
        NormalizedEvent(
            source=EventSource.ZEEK,
            event_type=EventType.NETWORK_CONNECTION,
            metadata={"zeek": {"conn_state": "S0"}},
            **common,
        ),
    ]


def run(coroutine):
    return asyncio.run(coroutine)


def make_pipeline(threat_intel_analyzer=None):
    return AnalysisPipeline(
        detection_engine=EmptyDetectionEngine(),
        correlation_engine=CorrelationEngine(),
        risk_engine=RiskEngine(),
        threat_intel_analyzer=threat_intel_analyzer,
    )


def test_pipeline_runs_correlation_threat_intel_and_risk_assessment():
    result = run(
        make_pipeline(AvailableThreatIntelAnalyzer()).analyze(make_events())
    )

    assert result.input_event_count == 2
    assert result.correlated_activity_count == 1
    assert result.assessed_activity_count == 1
    assert result.unassessed_activity_count == 0

    analysis = result.activities[0]
    assert analysis.threat_intel_factor.score == 45
    assert analysis.risk_assessment is not None
    assert analysis.risk_assessment.activity_id == analysis.activity.activity_id
    assert analysis.errors == []


def test_pipeline_marks_threat_intel_unknown_when_not_configured():
    result = run(make_pipeline().analyze(make_events()))

    analysis = result.activities[0]
    assert analysis.threat_intel_factor.status == RiskFactorStatus.UNKNOWN
    assert analysis.threat_intel_factor.evidence["provider_configured"] is False
    assert analysis.risk_assessment is not None
    assert analysis.errors == []


def test_pipeline_isolates_threat_intel_failure_per_activity():
    result = run(
        make_pipeline(FailingThreatIntelAnalyzer()).analyze(make_events())
    )

    analysis = result.activities[0]
    assert analysis.threat_intel_factor.status == RiskFactorStatus.UNKNOWN
    assert analysis.risk_assessment is not None
    assert len(analysis.errors) == 1
    assert analysis.errors[0].stage == "threat_intelligence"
    assert analysis.errors[0].activity_id == analysis.activity.activity_id


def test_pipeline_preserves_all_input_events_including_uncorrelated():
    events = make_events()
    unrelated_event = events[0].model_copy(
        update={
            "event_id": uuid4(),
            "src_ip": "9.9.9.9",
        }
    )
    events.append(unrelated_event)

    result = run(make_pipeline().analyze(events))

    assert result.input_event_count == 3
    assert len(result.events) == 3
    assert result.events == events
    assert result.correlated_activity_count == 1
    assert result.uncorrelated_event_count == 1
    assert unrelated_event.event_id not in {
        event.event_id
        for analysis in result.activities
        for event in analysis.activity.events
    }


def test_pipeline_preserves_events_when_no_activities_are_correlated():
    events = [
        NormalizedEvent(
            source=EventSource.SURICATA,
            event_type=EventType.OTHER,
            observed_at=datetime.now(UTC),
            src_ip="192.0.2.10",
            dst_ip="198.51.100.20",
            transport_protocol=TransportProtocol.TCP,
        )
    ]

    result = run(make_pipeline().analyze(events))

    assert result.input_event_count == 1
    assert result.events == events
    assert result.activities == []
    assert result.uncorrelated_event_count == 1
