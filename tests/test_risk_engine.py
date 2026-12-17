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
    conn_state: str | None = None,
) -> CorrelatedActivity:
    observed_at = datetime.now(UTC)

    suricata_event = NormalizedEvent(
        source=EventSource.SURICATA,
        event_type=EventType.ALERT,
        observed_at=observed_at,
        signature="ET TEST Suspicious activity",
        severity=1,
    )

    zeek_metadata = {}
    if conn_state is not None:
        zeek_metadata["zeek"] = {"conn_state": conn_state}

    zeek_event = NormalizedEvent(
        source=EventSource.ZEEK,
        event_type=EventType.NETWORK_CONNECTION,
        observed_at=observed_at,
        metadata=zeek_metadata,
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


def get_factor(result, factor_name: RiskFactor):
    return next(
        factor
        for factor in result.factors
        if factor.factor == factor_name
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

    suricata_factor = get_factor(
        result,
        RiskFactor.SURICATA_SEVERITY,
    )
    assert suricata_factor.status == RiskFactorStatus.AVAILABLE
    assert suricata_factor.score == 75
    assert suricata_factor.contribution == 75

    zeek_factor = get_factor(result, RiskFactor.ZEEK_BEHAVIOR)
    assert zeek_factor.status == RiskFactorStatus.UNKNOWN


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

    factor = get_factor(result, RiskFactor.SURICATA_SEVERITY)
    assert factor.evidence["suricata_findings_count"] == 2
    assert len(factor.evidence["findings"]) == 2


def test_zeek_finding_does_not_count_as_suricata_severity():
    activity = make_activity()
    finding = make_finding(
        activity.events[1].event_id,
        event_source=EventSource.ZEEK,
    )
    activity = activity.model_copy(update={"findings": [finding]})

    with pytest.raises(
        RiskAssessmentError,
        match="no risk factors have sufficient",
    ):
        RiskEngine().assess(activity)


def test_activity_without_available_factors_does_not_receive_zero_risk():
    activity = make_activity()

    with pytest.raises(
        RiskAssessmentError,
        match="no risk factors have sufficient",
    ):
        RiskEngine().assess(activity)


def test_risk_engine_assesses_zeek_without_suricata_finding():
    activity = make_activity(conn_state="S0")

    result = RiskEngine().assess(activity)

    assert result.risk_score == 30
    assert result.risk_level == RiskLevel.MEDIUM
    assert result.data_completeness == 0.20

    suricata_factor = get_factor(
        result,
        RiskFactor.SURICATA_SEVERITY,
    )
    assert suricata_factor.status == RiskFactorStatus.UNKNOWN

    zeek_factor = get_factor(result, RiskFactor.ZEEK_BEHAVIOR)
    assert zeek_factor.status == RiskFactorStatus.AVAILABLE
    assert zeek_factor.score == 30
    assert zeek_factor.contribution == 30


def test_risk_engine_combines_suricata_and_zeek_factors():
    activity = make_activity(conn_state="S0")
    finding = make_finding(activity.events[0].event_id)
    activity = activity.model_copy(update={"findings": [finding]})

    result = RiskEngine().assess(activity)

    assert result.risk_score == 58.64
    assert result.risk_level == RiskLevel.HIGH
    assert result.data_completeness == 0.55

    suricata_factor = get_factor(
        result,
        RiskFactor.SURICATA_SEVERITY,
    )
    zeek_factor = get_factor(result, RiskFactor.ZEEK_BEHAVIOR)

    assert suricata_factor.status == RiskFactorStatus.AVAILABLE
    assert zeek_factor.status == RiskFactorStatus.AVAILABLE


def test_normal_zeek_connection_can_produce_zero_behavioral_risk():
    activity = make_activity(conn_state="SF")

    result = RiskEngine().assess(activity)

    assert result.risk_score == 0
    assert result.risk_level == RiskLevel.LOW
    assert result.data_completeness == 0.20

    zeek_factor = get_factor(result, RiskFactor.ZEEK_BEHAVIOR)
    assert zeek_factor.status == RiskFactorStatus.AVAILABLE
    assert zeek_factor.score == 0


def test_unsupported_zeek_state_without_suricata_is_insufficient():
    activity = make_activity(conn_state="UNKNOWN")

    with pytest.raises(
        RiskAssessmentError,
        match="no risk factors have sufficient",
    ):
        RiskEngine().assess(activity)


def test_behavioral_finding_contributes_to_network_risk():
    from sentinel.models.enums import DetectionCategory

    activity = make_activity()
    zeek_event = activity.events[1]

    finding = DetectionFinding(
        event_id=zeek_event.event_id,
        event_source=EventSource.ZEEK,
        rule_id="BEHAVIOR-PORT-SCAN",
        rule_name="Port scan",
        category=DetectionCategory.NETWORK_BEHAVIOR,
        severity=DetectionSeverity.HIGH,
        title="Port scan detected",
        description="Multiple destination ports were contacted.",
        confidence=0.8,
        evidence={
            "event_ids": [str(zeek_event.event_id)],
            "unique_destination_ports": 10,
        },
    )

    activity = activity.model_copy(update={"findings": [finding]})

    result = RiskEngine().assess(activity)

    zeek_factor = get_factor(result, RiskFactor.ZEEK_BEHAVIOR)

    assert zeek_factor.status == RiskFactorStatus.AVAILABLE
    assert zeek_factor.score == 60
    assert zeek_factor.evidence["selected_rule_id"] == "BEHAVIOR-PORT-SCAN"
    assert zeek_factor.evidence["behavioral_findings_count"] == 1
    assert result.formula_version == "network-risk-v2"
