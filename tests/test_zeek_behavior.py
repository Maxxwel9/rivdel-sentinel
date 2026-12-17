from datetime import UTC, datetime

import pytest

from sentinel.models import CorrelatedActivity, NormalizedEvent
from sentinel.models.enums import (
    CorrelationMethod,
    EventSource,
    EventType,
)
from sentinel.risk import RiskFactor, RiskFactorStatus
from sentinel.risk.zeek_behavior import ZeekBehaviorAnalyzer


def make_activity(
    conn_state: str | None = "SF",
) -> CorrelatedActivity:
    observed_at = datetime.now(UTC)

    suricata_event = NormalizedEvent(
        source=EventSource.SURICATA,
        event_type=EventType.ALERT,
        observed_at=observed_at,
    )

    metadata = {}
    if conn_state is not None:
        metadata["zeek"] = {"conn_state": conn_state}

    zeek_event = NormalizedEvent(
        source=EventSource.ZEEK,
        event_type=EventType.NETWORK_CONNECTION,
        observed_at=observed_at,
        metadata=metadata,
    )

    return CorrelatedActivity(
        events=[suricata_event, zeek_event],
        method=CorrelationMethod.NETWORK_TUPLE,
        match_reasons=["Test correlation"],
        time_delta_seconds=0,
        correlation_window_seconds=300,
    )


@pytest.mark.parametrize(
    ("conn_state", "expected_score"),
    [
        ("SF", 0),
        ("S0", 30),
        ("REJ", 25),
        ("RSTO", 20),
        ("RSTR", 20),
        ("S1", 10),
        ("S2", 10),
        ("S3", 10),
    ],
)
def test_supported_connection_states_receive_expected_scores(
    conn_state: str,
    expected_score: int,
):
    result = ZeekBehaviorAnalyzer().analyze(
        make_activity(conn_state)
    )

    assert result.factor == RiskFactor.ZEEK_BEHAVIOR
    assert result.status == RiskFactorStatus.AVAILABLE
    assert result.score == expected_score


@pytest.mark.parametrize(
    "conn_state",
    [None, "", "UNKNOWN", "INVALID"],
)
def test_missing_or_unsupported_connection_state_is_unknown(
    conn_state: str | None,
):
    result = ZeekBehaviorAnalyzer().analyze(
        make_activity(conn_state)
    )

    assert result.factor == RiskFactor.ZEEK_BEHAVIOR
    assert result.status == RiskFactorStatus.UNKNOWN
    assert result.score is None


def test_analyzer_reads_flattened_metadata():
    activity = make_activity(None)
    zeek_event = activity.events[1].model_copy(
        update={"metadata": {"conn_state": "S0"}}
    )
    activity = activity.model_copy(
        update={"events": [activity.events[0], zeek_event]}
    )

    result = ZeekBehaviorAnalyzer().analyze(activity)

    assert result.status == RiskFactorStatus.AVAILABLE
    assert result.score == 30


def test_highest_connection_score_is_selected():
    activity = make_activity("SF")
    second_zeek_event = activity.events[1].model_copy(
        update={
            "metadata": {"zeek": {"conn_state": "S0"}}
        }
    )
    activity = activity.model_copy(
        update={
            "events": [
                activity.events[0],
                activity.events[1],
                second_zeek_event,
            ]
        }
    )

    result = ZeekBehaviorAnalyzer().analyze(activity)

    assert result.score == 30
    assert result.evidence["selected_conn_state"] == "S0"
    assert result.evidence["connections_analyzed"] == 2
    assert result.evidence["connections_with_supported_state"] == 2


def test_unsupported_state_does_not_hide_supported_connection():
    activity = make_activity("INVALID")
    supported_event = activity.events[1].model_copy(
        update={
            "metadata": {"zeek": {"conn_state": "REJ"}}
        }
    )
    activity = activity.model_copy(
        update={
            "events": [
                activity.events[0],
                activity.events[1],
                supported_event,
            ]
        }
    )

    result = ZeekBehaviorAnalyzer().analyze(activity)

    assert result.status == RiskFactorStatus.AVAILABLE
    assert result.score == 25
    assert result.evidence["connections_analyzed"] == 2
    assert result.evidence["connections_with_supported_state"] == 1


def test_activity_without_zeek_connection_is_unknown():
    activity = make_activity("SF")
    activity = activity.model_copy(
        update={"events": [activity.events[0]]}
    )

    result = ZeekBehaviorAnalyzer().analyze(activity)

    assert result.status == RiskFactorStatus.UNKNOWN
    assert result.score is None


def test_connection_state_is_normalized():
    result = ZeekBehaviorAnalyzer().analyze(
        make_activity("  s0  ")
    )

    assert result.status == RiskFactorStatus.AVAILABLE
    assert result.score == 30
    assert result.evidence["selected_conn_state"] == "S0"


def test_behavioral_finding_provides_available_risk_without_supported_state():
    from sentinel.models import DetectionFinding
    from sentinel.models.enums import DetectionCategory, DetectionSeverity

    activity = make_activity(None)
    event = activity.events[1]

    finding = DetectionFinding(
        event_id=event.event_id,
        event_source=EventSource.ZEEK,
        rule_id="BEHAVIOR-PORT-SCAN",
        rule_name="Port scan",
        category=DetectionCategory.NETWORK_BEHAVIOR,
        severity=DetectionSeverity.MEDIUM,
        title="Port scan detected",
        description="Multiple destination ports were contacted.",
        confidence=0.8,
        evidence={"event_ids": [str(event.event_id)]},
    )

    activity = activity.model_copy(update={"findings": [finding]})

    result = ZeekBehaviorAnalyzer().analyze(activity)

    assert result.status == RiskFactorStatus.AVAILABLE
    assert result.score == 40
    assert result.evidence["selected_signal"] == "behavioral_finding"
    assert result.evidence["selected_rule_id"] == "BEHAVIOR-PORT-SCAN"
    assert result.evidence["behavioral_findings_count"] == 1


def test_highest_of_connection_state_and_behavioral_finding_is_selected():
    from sentinel.models import DetectionFinding
    from sentinel.models.enums import DetectionCategory, DetectionSeverity

    activity = make_activity("S0")
    event = activity.events[1]

    finding = DetectionFinding(
        event_id=event.event_id,
        event_source=EventSource.ZEEK,
        rule_id="BEHAVIOR-PORT-SCAN",
        rule_name="Port scan",
        category=DetectionCategory.NETWORK_BEHAVIOR,
        severity=DetectionSeverity.HIGH,
        title="Port scan detected",
        description="Multiple destination ports were contacted.",
        confidence=0.8,
    )

    activity = activity.model_copy(update={"findings": [finding]})

    result = ZeekBehaviorAnalyzer().analyze(activity)

    assert result.score == 60
    assert result.evidence["state_score"] == 30
    assert result.evidence["behavioral_finding_score"] == 60
    assert result.evidence["selected_signal"] == "behavioral_finding"


def test_connection_state_wins_when_its_score_is_higher():
    from sentinel.models import DetectionFinding
    from sentinel.models.enums import DetectionCategory, DetectionSeverity

    activity = make_activity("S0")
    event = activity.events[1]

    finding = DetectionFinding(
        event_id=event.event_id,
        event_source=EventSource.ZEEK,
        rule_id="BEHAVIOR-PORT-SCAN",
        rule_name="Port scan",
        category=DetectionCategory.NETWORK_BEHAVIOR,
        severity=DetectionSeverity.LOW,
        title="Port scan detected",
        description="Multiple destination ports were contacted.",
        confidence=0.5,
    )

    activity = activity.model_copy(update={"findings": [finding]})

    result = ZeekBehaviorAnalyzer().analyze(activity)

    assert result.score == 30
    assert result.evidence["selected_signal"] == "connection_state"
    assert result.evidence["aggregation"] == "maximum_signal_no_addition"
