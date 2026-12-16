import asyncio

import pytest

from sentinel.correlation import CorrelationEngine
from sentinel.incidents import IncidentManager, IncidentStatus
from sentinel.models import (
    EventSource,
    EventType,
    NormalizedEvent,
    TransportProtocol,
)
from sentinel.pipeline import AnalysisPipeline
from sentinel.risk import RiskEngine


class EmptyDetectionEngine:
    def detect(self, events):
        return []


def make_events():
    from datetime import UTC, datetime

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


def make_analysis():
    pipeline = AnalysisPipeline(
        detection_engine=EmptyDetectionEngine(),
        correlation_engine=CorrelationEngine(),
        risk_engine=RiskEngine(),
    )

    result = asyncio.run(pipeline.analyze(make_events()))

    assert result.assessed_activity_count == 1
    return result.activities[0]


def test_incident_manager_creates_incident_from_analysis():
    analysis = make_analysis()

    incident = IncidentManager().create(analysis)

    assert incident.activity_id == analysis.activity.activity_id
    assert incident.status == IncidentStatus.NEW
    assert len(incident.event_ids) == 2
    assert incident.risk_assessment == analysis.risk_assessment
    assert len(incident.status_history) == 1
    assert incident.status_history[0].to_status == IncidentStatus.NEW


def test_incident_creation_rejects_unassessed_activity():
    analysis = make_analysis()
    analysis.risk_assessment = None

    with pytest.raises(ValueError, match="without a risk assessment"):
        IncidentManager().create(analysis)


def test_incident_creation_copies_risk_assessment():
    analysis = make_analysis()
    incident = IncidentManager().create(analysis)

    assert incident.risk_assessment is not analysis.risk_assessment
    assert incident.risk_assessment.factors is not (
        analysis.risk_assessment.factors
    )


def test_incident_status_transitions_follow_lifecycle():
    manager = IncidentManager()
    incident = manager.create(make_analysis())

    acknowledged = manager.transition(
        incident,
        IncidentStatus.ACKNOWLEDGED,
        actor="analyst",
    )
    investigating = manager.transition(
        acknowledged,
        IncidentStatus.INVESTIGATING,
        actor="analyst",
    )
    resolved = manager.transition(
        investigating,
        IncidentStatus.RESOLVED,
        actor="analyst",
        reason="Investigation completed.",
    )

    assert incident.status == IncidentStatus.NEW
    assert acknowledged.status == IncidentStatus.ACKNOWLEDGED
    assert investigating.status == IncidentStatus.INVESTIGATING
    assert resolved.status == IncidentStatus.RESOLVED
    assert len(resolved.status_history) == 4


def test_incident_rejects_skipped_status():
    incident = IncidentManager().create(make_analysis())

    with pytest.raises(ValueError, match="not allowed"):
        IncidentManager().transition(
            incident,
            IncidentStatus.RESOLVED,
            actor="analyst",
            reason="Attempt to skip workflow.",
        )


def test_incident_terminal_status_requires_reason():
    manager = IncidentManager()
    incident = manager.create(make_analysis())

    with pytest.raises(ValueError, match="reason is required"):
        manager.transition(
            incident,
            IncidentStatus.FALSE_POSITIVE,
            actor="analyst",
        )


def test_incident_terminal_status_cannot_be_reopened():
    manager = IncidentManager()
    incident = manager.create(make_analysis())

    false_positive = manager.transition(
        incident,
        IncidentStatus.FALSE_POSITIVE,
        actor="analyst",
        reason="Confirmed benign activity.",
    )

    with pytest.raises(ValueError, match="not allowed"):
        manager.transition(
            false_positive,
            IncidentStatus.INVESTIGATING,
            actor="analyst",
        )


def test_incident_rejects_empty_actor():
    manager = IncidentManager()
    incident = manager.create(make_analysis())

    with pytest.raises(ValueError, match="Actor cannot be empty"):
        manager.transition(
            incident,
            IncidentStatus.ACKNOWLEDGED,
            actor=" ",
        )
