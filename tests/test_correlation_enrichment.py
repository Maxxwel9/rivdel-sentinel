from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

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


def make_event(
    source: EventSource,
    event_type: EventType,
) -> NormalizedEvent:
    return NormalizedEvent(
        source=source,
        event_type=event_type,
        observed_at=datetime.now(UTC),
        src_ip="192.0.2.10",
        dst_ip="198.51.100.20",
        src_port=54321,
        dst_port=443,
        transport_protocol=TransportProtocol.TCP,
    )


def make_activity() -> CorrelatedActivity:
    alert = make_event(EventSource.SURICATA, EventType.ALERT)
    connection = make_event(
        EventSource.ZEEK,
        EventType.NETWORK_CONNECTION,
    )

    return CorrelatedActivity(
        events=[alert, connection],
        method=CorrelationMethod.NETWORK_TUPLE,
        match_reasons=["Exact directional network tuple matched"],
        time_delta_seconds=1.5,
        correlation_window_seconds=300,
    )


def make_finding(event: NormalizedEvent) -> DetectionFinding:
    return DetectionFinding(
        event_id=event.event_id,
        event_source=event.source,
        rule_id="SURICATA-001",
        rule_name="Test detection rule",
        category=DetectionCategory.SIGNATURE,
        severity=DetectionSeverity.HIGH,
        title="Test alert",
        description="Test detection finding",
    )


def test_attach_findings_links_finding_to_matching_event():
    activity = make_activity()
    finding = make_finding(activity.events[0])

    enriched = attach_findings([activity], [finding])

    assert len(enriched) == 1
    assert enriched[0].findings == [finding]
    assert enriched[0].events == activity.events


def test_attach_findings_supports_multiple_findings_per_event():
    activity = make_activity()
    first = make_finding(activity.events[0])
    second = make_finding(activity.events[0])

    enriched = attach_findings([activity], [first, second])

    assert len(enriched[0].findings) == 2


def test_attach_findings_supports_findings_for_different_events():
    activity = make_activity()
    first = make_finding(activity.events[0])
    second = make_finding(activity.events[1])

    enriched = attach_findings([activity], [first, second])

    assert len(enriched[0].findings) == 2


def test_attach_findings_preserves_activities_without_findings():
    activity = make_activity()

    enriched = attach_findings([activity], [])

    assert len(enriched) == 1
    assert enriched[0].findings == []


def test_attach_findings_ignores_unrelated_findings():
    activity = make_activity()
    unrelated_event = make_event(
        EventSource.SURICATA,
        EventType.ALERT,
    )
    finding = make_finding(unrelated_event)

    enriched = attach_findings([activity], [finding])

    assert enriched[0].findings == []


def test_attach_findings_does_not_duplicate_existing_findings():
    activity = make_activity()
    finding = make_finding(activity.events[0])
    activity = activity.model_copy(update={"findings": [finding]})

    enriched = attach_findings([activity], [finding])

    assert len(enriched[0].findings) == 1


def test_attach_findings_does_not_mutate_original_activity():
    activity = make_activity()
    finding = make_finding(activity.events[0])

    enriched = attach_findings([activity], [finding])

    assert activity.findings == []
    assert enriched[0].findings == [finding]


def test_activity_rejects_finding_for_unknown_event():
    activity = make_activity()
    unrelated_event = make_event(
        EventSource.SURICATA,
        EventType.ALERT,
    )
    finding = make_finding(unrelated_event)

    with pytest.raises(
        ValidationError,
        match="outside this activity",
    ):
        CorrelatedActivity(
            events=activity.events,
            findings=[finding],
            method=activity.method,
            match_reasons=activity.match_reasons,
            time_delta_seconds=activity.time_delta_seconds,
            correlation_window_seconds=activity.correlation_window_seconds,
        )


def test_activity_rejects_duplicate_finding_ids():
    activity = make_activity()
    finding = make_finding(activity.events[0])

    with pytest.raises(ValidationError, match="duplicate findings"):
        CorrelatedActivity(
            events=activity.events,
            findings=[finding, finding],
            method=activity.method,
            match_reasons=activity.match_reasons,
            time_delta_seconds=activity.time_delta_seconds,
            correlation_window_seconds=activity.correlation_window_seconds,
        )
