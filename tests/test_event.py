
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from sentinel.models import (
    EventDirection,
    EventSource,
    EventType,
    NormalizedEvent,
    TransportProtocol,
)


def test_create_normalized_event():
    event = NormalizedEvent(
        source=EventSource.ZEEK,
        event_type=EventType.NETWORK_CONNECTION,
        observed_at=datetime.now(UTC),
        src_ip="192.168.1.10",
        dst_ip="8.8.8.8",
        src_port=54321,
        dst_port=53,
        transport_protocol=TransportProtocol.UDP,
    )

    assert event.source == EventSource.ZEEK
    assert event.src_port == 54321
    assert event.dst_port == 53
    assert event.direction == EventDirection.UNKNOWN


def test_event_rejects_invalid_port():
    with pytest.raises(ValidationError):
        NormalizedEvent(
            source=EventSource.SURICATA,
            event_type=EventType.ALERT,
            observed_at=datetime.now(UTC),
            src_port=70000,
        )


def test_event_rejects_naive_datetime():
    with pytest.raises(ValidationError):
        NormalizedEvent(
            source=EventSource.ZEEK,
            event_type=EventType.NETWORK_CONNECTION,
            observed_at=datetime(2026, 12, 15, 20, 0, 0),
        )


def test_event_generates_unique_ids():
    first = NormalizedEvent(
        source=EventSource.DEMO,
        event_type=EventType.ALERT,
        observed_at=datetime.now(UTC),
    )

    second = NormalizedEvent(
        source=EventSource.DEMO,
        event_type=EventType.ALERT,
        observed_at=datetime.now(UTC),
    )

    assert first.event_id != second.event_id

