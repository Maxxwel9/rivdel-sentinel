from datetime import UTC, datetime

import pytest

from sentinel.models import CorrelatedActivity, DetectionFinding, NormalizedEvent
from sentinel.models.enums import (
    CorrelationMethod,
    DetectionCategory,
    DetectionSeverity,
    EventSource,
    EventType,
)
from sentinel.risk import (
    RiskAssessmentError,
    RiskEngine,
    RiskFactor,
    RiskFactorStatus,
    RiskLevel,
)


def make_activity(
    findings: list[DetectionFinding] | None = None,
) -> CorrelatedActivity:
    observed_at = datetime.now(UTC)

    suricata_event = NormalizedEvent(
        source=EventSource.SURICATA,
        event_type=EventType.ALERT,
        observed_at=observed_at,
        signature="ET TEST Suspicious activity",
        severity=1,
    )
    zeek_event = NormalizedEvent(
        source=EventSource.ZEEK,
        event_type=EventType.NETWORK_CONNECTION,
        observed_at=observed_at,
    )

    return CorrelatedActivity(
        events=[suricata_event, zeek_event],
        findings=findings or [],
        method=CorrelationMethod.NETWORK_TUPLE,
        match_reasons=["Test correlation"],
        time_delta_seconds=0,
        correlation_window_seconds=300,
    )


def make_finding(
    event_id,
    severity: DetectionSeverity = DetectionSeverity.HIGH,
    confidence: float = 1.0,
    event_source: EventSource = EventSource.SURICATA,
) -> DetectionFinding:
    return DetectionFinding(
        event_id=event_id,
        event_source=event_source,
        rule_id="TEST-001",
        rule_name="Test detection rule",
        category=DetectionCategory.SIGNATURE,
        severity=severity,
        title="Test finding",
        description="Finding created for Risk Engine tests.",
        confidence=confidence,
    )


def test_risk_engine_assesses_suricata_finding():
    activity = make_activity()
    finding = make_finding(activity.events[0].event_id)
    activity = activity.model_copy(update={"findings": [finding]})

    result = RiskEngine().assess(activity)

    assert result.activity_id == activity.activity_id
    assert result.risk_score == 75
    assert result.risk_level == RiskLevel.CRITICAL
    assert result.data_completeness == 0.35

    suricata_factor = next(
        factor
        for factor in result.factors
        if factor.factor == RiskFactor.SURICATA_SEVERITY
    )
    assert suricata_factor.status == RiskFactorStatus.AVAILABLE
    assert suricata_factor.score == 75
    assert suricata_factor.contribution == 75


def test_confidence_adjusts_severity_score():
    activity = make_activity()
    finding = make_finding(
        activity.events[0].event_id,
        severity=DetectionSeverity.CRITICAL,
        confidence=0.8,
    )
    activity = activity.model_copy(update={"findings": [finding]})

    result = RiskEngine().assess(activity)

    assert result.risk_score == 80
    assert result.risk_level == RiskLevel.CRITICAL


def test_highest_effective_score_is_selected_and_all_evidence_preserved():
    activity = make_activity()
    findings = [
        make_finding(
            activity.events[0].event_id,
            severity=DetectionSeverity.CRITICAL,
            confidence=0.8,
        ),
        make_finding(
            activity.events[0].event_id,
            severity=DetectionSeverity.HIGH,
            confidence=0.95,
        ),
    ]
    activity = activity.model_copy(update={"findings": findings})

    result = RiskEngine().assess(activity)

    assert result.risk_score == 80

    factor = next(
        factor
        for factor in result.factors
        if factor.factor == RiskFactor.SURICATA_SEVERITY
    )
    assert factor.evidence["suricata_findings_count"] == 2
    assert len(factor.evidence["findings"]) == 2


def test_zeek_finding_does_not_count_as_suricata_severity():
    activity = make_activity()
    finding = make_finding(
        activity.events[1].event_id,
        event_source=EventSource.ZEEK,
    )
    activity = activity.model_copy(update={"findings": [finding]})

    with pytest.raises(RiskAssessmentError, match="no Suricata findings"):
        RiskEngine().assess(activity)


def test_activity_without_findings_does_not_receive_zero_risk():
    activity = make_activity()

    with pytest.raises(RiskAssessmentError, match="no Suricata findings"):
        RiskEngine().assess(activity)
