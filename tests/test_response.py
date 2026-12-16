import asyncio

import pytest

from sentinel.correlation import CorrelationEngine
from sentinel.incidents import IncidentManager
from sentinel.models import (
    EventSource,
    EventType,
    NormalizedEvent,
    TransportProtocol,
)
from sentinel.pipeline import AnalysisPipeline
from sentinel.response import (
    ResponseAction,
    ResponseEngine,
    ResponseOutcome,
    SimulatedBlocklist,
)
from sentinel.risk import RiskEngine, RiskLevel


class EmptyDetectionEngine:
    def detect(self, events):
        return []


def make_incident(risk_level: RiskLevel):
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

    events = [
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

    pipeline = AnalysisPipeline(
        detection_engine=EmptyDetectionEngine(),
        correlation_engine=CorrelationEngine(),
        risk_engine=RiskEngine(),
    )

    result = asyncio.run(pipeline.analyze(events))
    analysis = result.activities[0]

    assert analysis.risk_assessment is not None

    assessment = analysis.risk_assessment.model_copy(
        update={"risk_level": risk_level}
    )
    analysis.risk_assessment = assessment

    return IncidentManager().create(analysis)


@pytest.mark.parametrize(
    ("level", "expected"),
    [
        (RiskLevel.LOW, [ResponseAction.LOG]),
        (RiskLevel.MEDIUM, [ResponseAction.REVIEW]),
        (RiskLevel.HIGH, [ResponseAction.NOTIFY]),
        (
            RiskLevel.CRITICAL,
            [ResponseAction.NOTIFY, ResponseAction.SIMULATED_BLOCK],
        ),
    ],
)
def test_response_policy_for_each_risk_level(level, expected):
    incident = make_incident(level)

    result = ResponseEngine().execute(incident)

    assert [entry.action for entry in result.audit_entries] == expected
    assert all(
        entry.incident_id == incident.incident_id
        for entry in result.audit_entries
    )


def test_critical_incident_requires_explicit_block_candidates():
    incident = make_incident(RiskLevel.CRITICAL)

    result = ResponseEngine().execute(incident)

    block_entry = next(
        entry
        for entry in result.audit_entries
        if entry.action == ResponseAction.SIMULATED_BLOCK
    )

    assert block_entry.outcome == ResponseOutcome.NO_CANDIDATES


def test_critical_incident_blocks_explicit_public_ip():
    incident = make_incident(RiskLevel.CRITICAL)
    engine = ResponseEngine()

    result = engine.execute(
        incident,
        block_candidates=["8.8.4.4"],
    )

    block_entry = next(
        entry
        for entry in result.audit_entries
        if entry.action == ResponseAction.SIMULATED_BLOCK
    )

    assert block_entry.outcome == ResponseOutcome.BLOCKED
    assert "8.8.4.4" in engine.blocklist.blocked_ips


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.1.1",
        "::1",
        "fc00::1",
        "fe80::1",
        "224.0.0.1",
        "255.255.255.255",
    ],
)
def test_blocklist_rejects_non_global_addresses(address):
    blocklist = SimulatedBlocklist()

    decision, _ = blocklist.block(address)

    assert decision.value == "rejected_non_public"
    assert address not in blocklist.blocked_ips


def test_allowlist_has_priority_over_blocking():
    blocklist = SimulatedBlocklist(
        allowlist=["8.8.8.0/24"],
    )

    decision, _ = blocklist.block("8.8.8.8")

    assert decision.value == "skipped_allowlist"
    assert blocklist.blocked_ips == frozenset()


def test_blocklist_is_idempotent():
    blocklist = SimulatedBlocklist()

    first, _ = blocklist.block("8.8.8.8")
    second, _ = blocklist.block("8.8.8.8")

    assert first.value == "blocked"
    assert second.value == "already_blocked"
    assert blocklist.blocked_ips == frozenset({"8.8.8.8"})


def test_blocklist_rejects_invalid_ip():
    blocklist = SimulatedBlocklist()

    decision, _ = blocklist.block("not-an-ip")

    assert decision.value == "rejected_invalid_ip"
    assert blocklist.blocked_ips == frozenset()


def test_duplicate_candidates_are_processed_once():
    incident = make_incident(RiskLevel.CRITICAL)
    engine = ResponseEngine()

    result = engine.execute(
        incident,
        block_candidates=["8.8.8.8", "8.8.8.8"],
    )

    block_entries = [
        entry
        for entry in result.audit_entries
        if entry.action == ResponseAction.SIMULATED_BLOCK
    ]

    assert len(block_entries) == 1
    assert block_entries[0].outcome == ResponseOutcome.BLOCKED


def test_response_engine_does_not_change_incident():
    incident = make_incident(RiskLevel.CRITICAL)
    original_status = incident.status
    original_history = list(incident.status_history)

    ResponseEngine().execute(
        incident,
        block_candidates=["8.8.8.8"],
    )

    assert incident.status == original_status
    assert incident.status_history == original_history


def test_response_result_rejects_audit_entry_from_another_incident():
    from uuid import uuid4

    from pydantic import ValidationError

    from sentinel.response.models import (
        ResponseAuditEntry,
        ResponseResult,
    )

    entry = ResponseAuditEntry(
        incident_id=uuid4(),
        action=ResponseAction.NOTIFY,
        outcome=ResponseOutcome.APPLIED,
        actor="system",
        reason="Test notification.",
    )

    with pytest.raises(ValidationError, match="must belong"):
        ResponseResult(
            incident_id=uuid4(),
            audit_entries=(entry,),
        )


def test_response_result_rejects_duplicate_audit_ids():
    from pydantic import ValidationError

    from sentinel.response.models import (
        ResponseAuditEntry,
        ResponseResult,
    )

    incident_id = make_incident(RiskLevel.HIGH).incident_id

    entry = ResponseAuditEntry(
        incident_id=incident_id,
        action=ResponseAction.NOTIFY,
        outcome=ResponseOutcome.APPLIED,
        actor="system",
        reason="Test notification.",
    )

    with pytest.raises(ValidationError, match="Duplicate audit IDs"):
        ResponseResult(
            incident_id=incident_id,
            audit_entries=(entry, entry),
        )
