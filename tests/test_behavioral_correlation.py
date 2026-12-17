from datetime import UTC, datetime, timedelta

from sentinel.correlation import attach_findings
from sentinel.models import (
    CorrelatedActivity,
    CorrelationMethod,
    DetectionCategory,
    DetectionFinding,
    DetectionSeverity,
    EventSource,
    EventType,
    NormalizedEvent,
    TransportProtocol,
)


def make_event(offset: int = 0) -> NormalizedEvent:
    observed_at = datetime(2026, 12, 17, 12, 0, tzinfo=UTC) + timedelta(
        seconds=offset
    )

    return NormalizedEvent(
        source=EventSource.ZEEK,
        event_type=EventType.NETWORK_CONNECTION,
        observed_at=observed_at,
        ingested_at=observed_at,
        sensor="test-zeek",
        src_ip="192.0.2.10",
        dst_ip="198.51.100.20",
        src_port=40000 + offset,
        dst_port=1000 + offset,
        transport_protocol=TransportProtocol.TCP,
    )


def make_activity(
    first: NormalizedEvent,
    second: NormalizedEvent,
) -> CorrelatedActivity:
    return CorrelatedActivity(
        events=[first, second],
        method=CorrelationMethod.NETWORK_TUPLE,
        match_reasons=["Test activity"],
        time_delta_seconds=1,
        correlation_window_seconds=300,
    )


def make_behavioral_finding(
    representative_event: NormalizedEvent,
    represented_events: list[NormalizedEvent],
) -> DetectionFinding:
    return DetectionFinding(
        event_id=representative_event.event_id,
        event_source=EventSource.ZEEK,
        rule_id="BEHAVIOR-PORT-SCAN",
        rule_name="Possible port scan",
        category=DetectionCategory.NETWORK_BEHAVIOR,
        severity=DetectionSeverity.MEDIUM,
        title="Possible port scanning activity",
        description="Multiple destination ports were contacted.",
        confidence=0.8,
        evidence={
            "event_ids": [
                str(event.event_id) for event in represented_events
            ],
            "unique_destination_ports": len(represented_events),
        },
        matched_conditions=["unique destination ports >= 3"],
    )


def test_behavioral_finding_attaches_by_any_represented_event():
    first = make_event(0)
    second = make_event(1)
    representative = make_event(2)

    activity = make_activity(first, second)
    finding = make_behavioral_finding(
        representative,
        [first, second, representative],
    )

    enriched = attach_findings([activity], [finding])

    assert len(enriched) == 1
    assert len(enriched[0].findings) == 1
    assert enriched[0].findings[0].finding_id == finding.finding_id


def test_behavioral_finding_does_not_attach_to_unrelated_activity():
    first = make_event(0)
    second = make_event(1)
    representative = make_event(2)

    unrelated_first = make_event(10)
    unrelated_second = make_event(11)

    activity = make_activity(unrelated_first, unrelated_second)
    finding = make_behavioral_finding(
        representative,
        [first, second, representative],
    )

    enriched = attach_findings([activity], [finding])

    assert enriched[0].findings == []


def test_behavioral_finding_is_not_duplicated_when_multiple_events_match():
    first = make_event(0)
    second = make_event(1)
    representative = make_event(2)

    activity = make_activity(first, second)
    finding = make_behavioral_finding(
        representative,
        [first, second, representative],
    )

    enriched = attach_findings([activity], [finding, finding])

    assert len(enriched[0].findings) == 1


def test_invalid_event_ids_in_finding_evidence_are_ignored():
    first = make_event(0)
    second = make_event(1)
    representative = make_event(2)

    activity = make_activity(first, second)
    finding = make_behavioral_finding(
        representative,
        [first, second, representative],
    )
    finding.evidence["event_ids"].append("not-a-uuid")

    enriched = attach_findings([activity], [finding])

    assert len(enriched[0].findings) == 1
    assert enriched[0].findings[0].finding_id == finding.finding_id
