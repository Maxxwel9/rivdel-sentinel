from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from sentinel.models import (
    BehavioralActivity,
    DetectionCategory,
    DetectionFinding,
    DetectionSeverity,
    EventSource,
    EventType,
    NormalizedEvent,
)


def make_event(
    offset_seconds: int = 0,
    base_time: datetime | None = None,
) -> NormalizedEvent:
    timestamp = base_time or datetime.now(UTC)

    return NormalizedEvent(
        source=EventSource.ZEEK,
        event_type=EventType.NETWORK_CONNECTION,
        observed_at=timestamp + timedelta(seconds=offset_seconds),
        src_ip="192.0.2.10",
        dst_ip="198.51.100.20",
        metadata={"zeek": {"conn_state": "S0"}},
    )


def make_finding(event: NormalizedEvent) -> DetectionFinding:
    return DetectionFinding(
        event_id=event.event_id,
        event_source=EventSource.ZEEK,
        rule_id="BEHAVIOR-PORT-SCAN",
        rule_name="Possible port scan",
        category=DetectionCategory.NETWORK_BEHAVIOR,
        severity=DetectionSeverity.MEDIUM,
        title="Possible port scanning activity",
        description="Multiple destination ports were contacted.",
        confidence=0.8,
        evidence={
            "event_ids": [str(event.event_id)],
            "unique_destination_ports": 10,
        },
        matched_conditions=["unique destination ports >= 10"],
    )


def make_activity() -> BehavioralActivity:
    base_time = datetime.now(UTC)
    events = [
        make_event(0, base_time),
        make_event(5, base_time),
    ]

    finding = make_finding(events[-1])

    return BehavioralActivity(
        events=events,
        findings=[finding],
        match_reasons=[
            "Behavioral detection: BEHAVIOR-PORT-SCAN",
        ],
    )


def test_creates_behavioral_activity():
    activity = make_activity()

    assert activity.activity_type == "behavioral"
    assert len(activity.events) == 2
    assert len(activity.findings) == 1
    assert activity.pattern_ids == ["BEHAVIOR-PORT-SCAN"]


def test_calculates_activity_time_span():
    activity = make_activity()

    assert activity.time_delta_seconds == pytest.approx(5.0)


def test_rejects_activity_with_fewer_than_two_events():
    event = make_event()

    with pytest.raises(ValidationError):
        BehavioralActivity(
            events=[event],
            findings=[make_finding(event)],
            match_reasons=["Behavioral detection"],
        )


def test_rejects_finding_outside_activity():
    events = [
        make_event(0),
        make_event(5),
    ]
    unrelated_event = make_event(10)

    with pytest.raises(ValidationError):
        BehavioralActivity(
            events=events,
            findings=[make_finding(unrelated_event)],
            match_reasons=["Behavioral detection"],
        )


def test_rejects_duplicate_events():
    event = make_event()

    with pytest.raises(ValidationError):
        BehavioralActivity(
            events=[event, event],
            findings=[make_finding(event)],
            match_reasons=["Behavioral detection"],
        )


def test_rejects_empty_match_reason():
    events = [
        make_event(0),
        make_event(5),
    ]

    with pytest.raises(ValidationError):
        BehavioralActivity(
            events=events,
            findings=[make_finding(events[-1])],
            match_reasons=["  "],
        )


def test_requires_timezone_aware_created_at():
    events = [
        make_event(0),
        make_event(5),
    ]

    with pytest.raises(ValidationError):
        BehavioralActivity(
            events=events,
            findings=[make_finding(events[-1])],
            match_reasons=["Behavioral detection"],
            created_at=datetime(2026, 1, 1),
        )
