from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from sentinel.correlation import CorrelationEngine
from sentinel.models import (
    CorrelatedActivity,
    CorrelationMethod,
    EventSource,
    EventType,
    NormalizedEvent,
    TransportProtocol,
)


def make_event() -> NormalizedEvent:
    return NormalizedEvent(
        source=EventSource.ZEEK,
        event_type=EventType.NETWORK_CONNECTION,
        observed_at=datetime.now(UTC),
        src_ip="192.0.2.10",
        dst_ip="198.51.100.20",
        src_port=54321,
        dst_port=443,
    )


def make_activity() -> CorrelatedActivity:
    return CorrelatedActivity(
        events=[make_event(), make_event()],
        method=CorrelationMethod.NETWORK_TUPLE,
        match_reasons=[
            "Source and destination IP addresses match",
            "Transport protocol and ports match",
        ],
        time_delta_seconds=12.5,
        correlation_window_seconds=300,
    )


def test_create_correlated_activity():
    activity = make_activity()

    assert len(activity.events) == 2
    assert activity.method == CorrelationMethod.NETWORK_TUPLE
    assert activity.time_delta_seconds == 12.5
    assert activity.correlation_window_seconds == 300


def test_correlated_activity_generates_unique_ids():
    first = make_activity()
    second = make_activity()

    assert first.activity_id != second.activity_id


def test_correlated_activity_rejects_duplicate_events():
    event = make_event()

    with pytest.raises(ValidationError, match="duplicate events"):
        CorrelatedActivity(
            events=[event, event],
            method=CorrelationMethod.NETWORK_TUPLE,
            match_reasons=["Network tuple matches"],
            time_delta_seconds=1,
            correlation_window_seconds=300,
        )


def test_correlated_activity_rejects_single_event():
    with pytest.raises(ValidationError):
        CorrelatedActivity(
            events=[make_event()],
            method=CorrelationMethod.NETWORK_TUPLE,
            match_reasons=["Network tuple matches"],
            time_delta_seconds=1,
            correlation_window_seconds=300,
        )


def test_correlated_activity_rejects_invalid_time_window():
    with pytest.raises(ValidationError):
        CorrelatedActivity(
            events=[make_event(), make_event()],
            method=CorrelationMethod.NETWORK_TUPLE,
            match_reasons=["Network tuple matches"],
            time_delta_seconds=1,
            correlation_window_seconds=0,
        )


def test_correlated_activity_rejects_naive_datetime():
    with pytest.raises(ValidationError, match="timezone"):
        CorrelatedActivity(
            events=[make_event(), make_event()],
            method=CorrelationMethod.NETWORK_TUPLE,
            match_reasons=["Network tuple matches"],
            time_delta_seconds=1,
            correlation_window_seconds=300,
            created_at=datetime(2026, 12, 15),
        )


def test_correlated_activity_rejects_empty_match_reason():
    with pytest.raises(ValidationError, match="empty strings"):
        CorrelatedActivity(
            events=[make_event(), make_event()],
            method=CorrelationMethod.NETWORK_TUPLE,
            match_reasons=[""],
            time_delta_seconds=1,
            correlation_window_seconds=300,
        )
def make_suricata_alert(
    *,
    observed_at: datetime | None = None,
    community_id: str | None = None,
    src_ip: str = "192.0.2.10",
    dst_ip: str = "198.51.100.20",
    src_port: int = 54321,
    dst_port: int = 443,
) -> NormalizedEvent:
    return NormalizedEvent(
        source=EventSource.SURICATA,
        event_type=EventType.ALERT,
        observed_at=observed_at or datetime.now(UTC),
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        transport_protocol=TransportProtocol.TCP,
        community_id=community_id,
        signature="ET TEST Alert",
        severity=2,
    )


def make_zeek_connection(
    *,
    observed_at: datetime | None = None,
    community_id: str | None = None,
    src_ip: str = "192.0.2.10",
    dst_ip: str = "198.51.100.20",
    src_port: int = 54321,
    dst_port: int = 443,
) -> NormalizedEvent:
    return NormalizedEvent(
        source=EventSource.ZEEK,
        event_type=EventType.NETWORK_CONNECTION,
        observed_at=observed_at or datetime.now(UTC),
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        transport_protocol=TransportProtocol.TCP,
        community_id=community_id,
    )


def test_correlation_engine_matches_exact_network_tuple():
    alert = make_suricata_alert()
    connection = make_zeek_connection()

    activities = CorrelationEngine().correlate([alert, connection])

    assert len(activities) == 1
    assert activities[0].events == [alert, connection]
    assert activities[0].method == CorrelationMethod.NETWORK_TUPLE
    assert activities[0].time_delta_seconds < 1


def test_correlation_engine_matches_community_id():
    alert = make_suricata_alert(community_id="1:ABC123")
    connection = make_zeek_connection(community_id="1:ABC123")

    activities = CorrelationEngine().correlate([alert, connection])

    assert len(activities) == 1
    assert activities[0].method == CorrelationMethod.COMMUNITY_ID
    assert any("Community ID matched" in reason for reason in activities[0].match_reasons)


def test_correlation_engine_rejects_different_community_ids():
    alert = make_suricata_alert(community_id="1:ABC123")
    connection = make_zeek_connection(community_id="1:XYZ789")

    activities = CorrelationEngine().correlate([alert, connection])

    assert activities == []


def test_correlation_engine_rejects_different_network_tuples():
    alert = make_suricata_alert(dst_port=443)
    connection = make_zeek_connection(dst_port=80)

    activities = CorrelationEngine().correlate([alert, connection])

    assert activities == []


def test_correlation_engine_rejects_events_outside_time_window():
    now = datetime.now(UTC)

    alert = make_suricata_alert(observed_at=now)
    connection = make_zeek_connection(
        observed_at=now + __import__("datetime").timedelta(seconds=301)
    )

    activities = CorrelationEngine(
        correlation_window_seconds=300
    ).correlate([alert, connection])

    assert activities == []

def test_correlation_engine_rejects_incomplete_network_tuple():
    alert = make_suricata_alert()
    connection = make_zeek_connection()

    connection.src_port = None

    activities = CorrelationEngine().correlate([alert, connection])

    assert activities == []


def test_correlation_engine_supports_reversed_input_order():
    alert = make_suricata_alert()
    connection = make_zeek_connection()

    activities = CorrelationEngine().correlate([connection, alert])

    assert len(activities) == 1
    assert activities[0].events == [alert, connection]


def test_correlation_engine_ignores_unsupported_event_pairs():
    first = make_event()
    second = make_event()

    activities = CorrelationEngine().correlate([first, second])

    assert activities == []


def test_correlation_engine_ignores_duplicate_event_ids():
    alert = make_suricata_alert()
    connection = make_zeek_connection()

    activities = CorrelationEngine().correlate(
        [alert, connection, alert]
    )

    assert len(activities) == 1


def test_correlation_engine_accepts_exact_time_window_boundary():
    now = datetime.now(UTC)

    alert = make_suricata_alert(observed_at=now)
    connection = make_zeek_connection(
        observed_at=now + timedelta(seconds=300)
    )

    activities = CorrelationEngine(
        correlation_window_seconds=300
    ).correlate([alert, connection])

    assert len(activities) == 1
    assert activities[0].time_delta_seconds == 300


def test_correlation_engine_rejects_different_transport_protocol():
    alert = make_suricata_alert()
    connection = make_zeek_connection()

    connection.transport_protocol = TransportProtocol.UDP

    activities = CorrelationEngine().correlate([alert, connection])

    assert activities == []


def test_correlation_engine_rejects_zero_time_window():
    with pytest.raises(ValueError, match="at least 1 second"):
        CorrelationEngine(correlation_window_seconds=0)


def test_correlation_engine_finds_multiple_independent_pairs():
    alert_one = make_suricata_alert(
        src_ip="192.0.2.10",
        dst_ip="198.51.100.20",
        src_port=54321,
    )
    connection_one = make_zeek_connection(
        src_ip="192.0.2.10",
        dst_ip="198.51.100.20",
        src_port=54321,
    )

    alert_two = make_suricata_alert(
        src_ip="192.0.2.11",
        dst_ip="198.51.100.21",
        src_port=54322,
    )
    connection_two = make_zeek_connection(
        src_ip="192.0.2.11",
        dst_ip="198.51.100.21",
        src_port=54322,
    )

    activities = CorrelationEngine().correlate(
        [alert_one, connection_one, alert_two, connection_two]
    )

    assert len(activities) == 2

    correlated_ids = {
        frozenset(event.event_id for event in activity.events)
        for activity in activities
    }

    assert frozenset(
        [alert_one.event_id, connection_one.event_id]
    ) in correlated_ids

    assert frozenset(
        [alert_two.event_id, connection_two.event_id]
    ) in correlated_ids


def test_correlation_engine_rejects_different_source_ip():
    alert = make_suricata_alert(src_ip="192.0.2.10")
    connection = make_zeek_connection(src_ip="192.0.2.11")

    assert CorrelationEngine().correlate([alert, connection]) == []


def test_correlation_engine_rejects_different_destination_ip():
    alert = make_suricata_alert(dst_ip="198.51.100.20")
    connection = make_zeek_connection(dst_ip="198.51.100.21")

    assert CorrelationEngine().correlate([alert, connection]) == []


def test_correlation_engine_rejects_match_on_only_one_ip():
    alert = make_suricata_alert(
        src_ip="192.0.2.10",
        dst_ip="198.51.100.20",
        src_port=54321,
        dst_port=443,
    )
    connection = make_zeek_connection(
        src_ip="192.0.2.10",
        dst_ip="203.0.113.50",
        src_port=54322,
        dst_port=80,
    )

    assert CorrelationEngine().correlate([alert, connection]) == []


def test_correlation_engine_returns_all_matching_pairs_for_same_tuple():
    alert = make_suricata_alert()
    first_connection = make_zeek_connection()
    second_connection = make_zeek_connection(
        observed_at=first_connection.observed_at + timedelta(seconds=2)
    )

    activities = CorrelationEngine().correlate(
        [alert, first_connection, second_connection]
    )

    assert len(activities) == 2

    correlated_pairs = {
        frozenset(event.event_id for event in activity.events)
        for activity in activities
    }

    assert frozenset([alert.event_id, first_connection.event_id]) in correlated_pairs
    assert frozenset([alert.event_id, second_connection.event_id]) in correlated_pairs


def test_correlation_engine_keeps_distinct_alerts_with_same_tuple():
    first_alert = make_suricata_alert()
    second_alert = make_suricata_alert(
        observed_at=first_alert.observed_at + timedelta(seconds=1)
    )
    connection = make_zeek_connection()

    activities = CorrelationEngine().correlate(
        [first_alert, second_alert, connection]
    )

    assert len(activities) == 2

    correlated_pairs = {
        frozenset(event.event_id for event in activity.events)
        for activity in activities
    }

    assert frozenset([first_alert.event_id, connection.event_id]) in correlated_pairs
    assert frozenset([second_alert.event_id, connection.event_id]) in correlated_pairs
