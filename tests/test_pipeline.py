import asyncio
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from sentinel.correlation import CorrelationEngine
from sentinel.models import (
    BehavioralActivity,
    CorrelatedActivity,
    DetectionCategory,
    DetectionFinding,
    DetectionSeverity,
    EventSource,
    EventType,
    NormalizedEvent,
    TransportProtocol,
)
from sentinel.pipeline import (
    ActivityAnalysis,
    AnalysisPipeline,
    PipelineResult,
)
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
    result = run(make_pipeline(AvailableThreatIntelAnalyzer()).analyze(make_events()))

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
    result = run(make_pipeline(FailingThreatIntelAnalyzer()).analyze(make_events()))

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
        event.event_id for analysis in result.activities for event in analysis.activity.events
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


def test_pipeline_result_counts_correlated_and_behavioral_activities():
    correlated_result = run(make_pipeline().analyze(make_events()))
    correlated_analysis = correlated_result.activities[0]
    correlated_activity = correlated_analysis.activity

    behavioral_finding = DetectionFinding(
        event_id=correlated_activity.events[-1].event_id,
        event_source=EventSource.ZEEK,
        rule_id="BEHAVIOR-PORT-SCAN",
        rule_name="Possible port scan",
        category=DetectionCategory.NETWORK_BEHAVIOR,
        severity=DetectionSeverity.MEDIUM,
        title="Possible port scanning activity",
        description="Multiple destination ports were contacted.",
        confidence=0.8,
        evidence={
            "event_ids": [str(event.event_id) for event in correlated_activity.events],
            "unique_destination_ports": 10,
        },
        matched_conditions=["unique destination ports >= 10"],
    )

    behavioral_activity = BehavioralActivity(
        events=correlated_activity.events,
        findings=[behavioral_finding],
        match_reasons=["Behavioral detection: BEHAVIOR-PORT-SCAN"],
    )

    result = PipelineResult(
        input_event_count=len(correlated_result.events),
        findings=[behavioral_finding],
        activities=[
            correlated_analysis,
            ActivityAnalysis(
                activity=behavioral_activity,
                threat_intel_factor=correlated_analysis.threat_intel_factor,
            ),
        ],
        events=correlated_result.events,
    )

    assert result.activity_count == 2
    assert result.correlated_activity_count == 1
    assert result.behavioral_activity_count == 1
    assert result.assessed_activity_count == 1
    assert result.unassessed_activity_count == 1
    assert result.uncorrelated_event_count == 0


class StaticDetectionEngine:
    def __init__(self, findings):
        self.findings = findings

    def detect(self, events):
        return list(self.findings)


def make_scan_events(count=3):
    base_event = make_events()[1]
    scan_events = [base_event]

    for index in range(1, count):
        scan_events.append(
            base_event.model_copy(
                update={
                    "event_id": uuid4(),
                    "observed_at": base_event.observed_at + timedelta(seconds=index),
                    "ingested_at": base_event.ingested_at + timedelta(seconds=index),
                    "src_port": base_event.src_port + index,
                    "dst_port": base_event.dst_port + index,
                    "metadata": {
                        "zeek": {
                            "uid": f"SCAN-{index}",
                            "conn_state": "S0",
                        }
                    },
                }
            )
        )

    return scan_events


def make_pipeline_with_findings(findings, threat_intel_analyzer=None):
    return AnalysisPipeline(
        detection_engine=StaticDetectionEngine(findings),
        correlation_engine=CorrelationEngine(),
        risk_engine=RiskEngine(),
        threat_intel_analyzer=threat_intel_analyzer,
    )


def make_pipeline_behavior_finding(
    representative_event,
    represented_events,
    rule_id,
):
    return DetectionFinding(
        event_id=representative_event.event_id,
        event_source=EventSource.ZEEK,
        rule_id=rule_id,
        rule_name="Behavioral test finding",
        category=DetectionCategory.NETWORK_BEHAVIOR,
        severity=DetectionSeverity.MEDIUM,
        title="Suspicious network behavior",
        description="A test behavioral pattern was detected.",
        confidence=0.8,
        evidence={
            "event_ids": [str(event.event_id) for event in represented_events],
        },
        matched_conditions=["test condition matched"],
    )


def test_pipeline_creates_standalone_behavioral_activity():
    scan_events = make_scan_events()
    finding = make_pipeline_behavior_finding(
        scan_events[-1],
        scan_events,
        "BEHAVIOR-PORT-SCAN",
    )
    events = [make_events()[0], *scan_events]

    result = run(make_pipeline_with_findings([finding]).analyze(events))

    behavioral = [
        analysis.activity
        for analysis in result.activities
        if isinstance(analysis.activity, BehavioralActivity)
    ]

    assert len(behavioral) == 1
    assert behavioral[0].events == scan_events
    assert behavioral[0].findings == [finding]
    assert result.correlated_activity_count == 1
    assert result.behavioral_activity_count == 1
    assert result.activity_count == 2
    assert result.assessed_activity_count == 2


def test_pipeline_merges_transitively_overlapping_behavioral_findings():
    scan_events = make_scan_events(count=3)

    first_finding = make_pipeline_behavior_finding(
        scan_events[1],
        scan_events[:2],
        "BEHAVIOR-PORT-SCAN",
    )
    second_finding = make_pipeline_behavior_finding(
        scan_events[2],
        scan_events[1:],
        "BEHAVIOR-CONNECTION-FAILURES",
    )

    events = [make_events()[0], *scan_events]

    result = run(make_pipeline_with_findings([first_finding, second_finding]).analyze(events))

    behavioral = [
        analysis.activity
        for analysis in result.activities
        if isinstance(analysis.activity, BehavioralActivity)
    ]

    assert len(behavioral) == 1

    assert {event.event_id for event in behavioral[0].events} == {
        event.event_id for event in scan_events
    }

    assert {finding.finding_id for finding in behavioral[0].findings} == {
        first_finding.finding_id,
        second_finding.finding_id,
    }

    owned_finding_ids = [
        finding.finding_id
        for analysis in result.activities
        for finding in analysis.activity.findings
    ]

    assert len(owned_finding_ids) == len(set(owned_finding_ids))


def test_pipeline_does_not_create_activity_from_incomplete_behavioral_evidence():
    scan_events = make_scan_events(count=1)

    finding = make_pipeline_behavior_finding(
        scan_events[0],
        scan_events,
        "BEHAVIOR-PORT-SCAN",
    )
    finding.evidence["event_ids"].append(str(uuid4()))

    events = make_events()

    result = run(make_pipeline_with_findings([finding]).analyze(events))

    assert result.findings == [finding]
    assert result.behavioral_activity_count == 0

    assert all(
        finding.finding_id not in {item.finding_id for item in analysis.activity.findings}
        for analysis in result.activities
    )


def test_pipeline_attaches_behavioral_finding_with_incomplete_extra_evidence():
    events = make_events()
    finding = make_pipeline_behavior_finding(
        events[1],
        events,
        "BEHAVIOR-PORT-SCAN",
    )
    finding.evidence["event_ids"].append(str(uuid4()))

    result = run(make_pipeline_with_findings([finding]).analyze(events))

    assert result.correlated_activity_count == 1
    assert result.behavioral_activity_count == 0
    assert result.activity_count == 1

    activity = result.activities[0].activity
    assert isinstance(activity, CorrelatedActivity)
    assert finding in activity.findings


def test_pipeline_does_not_attach_behavioral_finding_across_correlations():
    first_pair = make_events()
    second_pair = make_events()

    second_pair = [
        event.model_copy(
            update={
                "event_id": uuid4(),
                "src_ip": "9.9.9.9",
                "dst_ip": "4.4.4.4",
            }
        )
        for event in second_pair
    ]

    events = [*first_pair, *second_pair]

    finding = make_pipeline_behavior_finding(
        first_pair[1],
        [first_pair[1], second_pair[1]],
        "BEHAVIOR-CROSS-CORRELATION",
    )

    result = run(make_pipeline_with_findings([finding]).analyze(events))

    assert result.correlated_activity_count == 2
    assert result.behavioral_activity_count == 0
    assert result.activity_count == 2

    assert all(
        finding.finding_id not in {item.finding_id for item in analysis.activity.findings}
        for analysis in result.activities
    )
