from datetime import UTC, datetime, timedelta

import pytest

from sentinel.detection import (
    BehavioralDetectionConfig,
    BehavioralDetector,
    DetectionEngine,
    RuleRegistry,
)
from sentinel.models import (
    DetectionSeverity,
    EventSource,
    EventType,
    NormalizedEvent,
    TransportProtocol,
)

BASE_TIME = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)


def make_connection(
    *,
    index: int,
    src_ip: str = "192.0.2.10",
    dst_ip: str = "198.51.100.20",
    dst_port: int = 443,
    conn_state: str = "SF",
    source: EventSource = EventSource.ZEEK,
    event_type: EventType = EventType.NETWORK_CONNECTION,
    seconds: int | None = None,
) -> NormalizedEvent:
    observed_at = BASE_TIME + timedelta(
        seconds=index if seconds is None else seconds
    )

    return NormalizedEvent(
        source=source,
        event_type=event_type,
        observed_at=observed_at,
        ingested_at=observed_at,
        sensor="test-zeek",
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=40000 + index,
        dst_port=dst_port,
        transport_protocol=TransportProtocol.TCP,
        metadata={
            "zeek": {
                "uid": f"C{index}",
                "conn_state": conn_state,
            }
        },
    )


def make_detector(**kwargs) -> BehavioralDetector:
    return BehavioralDetector(BehavioralDetectionConfig(**kwargs))


def test_detects_port_scan():
    detector = make_detector(port_scan_threshold=5)
    events = [
        make_connection(index=index, dst_port=1000 + index)
        for index in range(5)
    ]

    findings = detector.detect(events)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "BEHAVIOR-PORT-SCAN"
    assert finding.category == "network_behavior"
    assert finding.severity == DetectionSeverity.MEDIUM
    assert finding.evidence["unique_destination_ports"] == 5
    assert len(finding.evidence["event_ids"]) == 5


def test_port_scan_becomes_high_at_configured_multiplier():
    detector = make_detector(
        port_scan_threshold=5,
        high_severity_multiplier=2,
    )
    events = [
        make_connection(index=index, dst_port=1000 + index)
        for index in range(10)
    ]

    findings = detector.detect(events)

    assert len(findings) == 1
    assert findings[0].severity == DetectionSeverity.HIGH


def test_does_not_detect_port_scan_below_threshold():
    detector = make_detector(port_scan_threshold=5)
    events = [
        make_connection(index=index, dst_port=1000 + index)
        for index in range(4)
    ]

    assert detector.detect(events) == []


def test_detects_host_scan():
    detector = make_detector(host_scan_threshold=5)
    events = [
        make_connection(
            index=index,
            dst_ip=f"198.51.100.{index + 1}",
            dst_port=22,
        )
        for index in range(5)
    ]

    findings = detector.detect(events)

    assert len(findings) == 1
    assert findings[0].rule_id == "BEHAVIOR-HOST-SCAN"
    assert findings[0].evidence["unique_destination_hosts"] == 5
    assert findings[0].evidence["destination_port"] == 22


def test_host_scan_requires_same_destination_port():
    detector = make_detector(host_scan_threshold=5)
    events = [
        make_connection(
            index=index,
            dst_ip=f"198.51.100.{index + 1}",
            dst_port=1000 + index,
        )
        for index in range(5)
    ]

    assert detector.detect(events) == []


def test_detects_repeated_connection_failures():
    detector = make_detector(connection_failure_threshold=5)
    events = [
        make_connection(
            index=index,
            conn_state=["S0", "REJ", "RSTO", "RSTR", "S0"][index],
        )
        for index in range(5)
    ]

    findings = detector.detect(events)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "BEHAVIOR-CONNECTION-FAILURES"
    assert finding.evidence["failed_connections"] == 5
    assert set(finding.evidence["failed_states"]) == {
        "S0",
        "REJ",
        "RSTO",
        "RSTR",
    }


def test_successful_connections_do_not_trigger_failure_detection():
    detector = make_detector(connection_failure_threshold=3)
    events = [
        make_connection(index=index, conn_state="SF")
        for index in range(5)
    ]

    assert detector.detect(events) == []


def test_events_outside_time_window_do_not_form_one_detection():
    detector = make_detector(
        port_scan_threshold=5,
        window_seconds=10,
    )
    events = [
        make_connection(
            index=index,
            dst_port=1000 + index,
            seconds=index * 20,
        )
        for index in range(5)
    ]

    assert detector.detect(events) == []


def test_different_sources_do_not_form_one_port_scan():
    detector = make_detector(port_scan_threshold=5)
    events = [
        make_connection(
            index=index,
            src_ip=f"192.0.2.{index + 1}",
            dst_port=1000 + index,
        )
        for index in range(5)
    ]

    assert detector.detect(events) == []


def test_suricata_events_are_not_counted_by_zeek_behavioral_detector():
    detector = make_detector(port_scan_threshold=3)
    events = [
        make_connection(
            index=index,
            dst_port=1000 + index,
            source=EventSource.SURICATA,
        )
        for index in range(3)
    ]

    assert detector.detect(events) == []


def test_non_connection_events_are_ignored():
    detector = make_detector(port_scan_threshold=3)
    events = [
        make_connection(
            index=index,
            dst_port=1000 + index,
            event_type=EventType.ALERT,
        )
        for index in range(3)
    ]

    assert detector.detect(events) == []


def test_detector_validates_configuration():
    with pytest.raises(ValueError, match="window_seconds"):
        BehavioralDetectionConfig(window_seconds=0)

    with pytest.raises(ValueError, match="port_scan_threshold"):
        BehavioralDetectionConfig(port_scan_threshold=1)


def test_detection_engine_includes_behavioral_findings():
    registry = RuleRegistry([])
    engine = DetectionEngine(
        registry,
        behavioral_detector=make_detector(port_scan_threshold=3),
    )
    events = [
        make_connection(index=index, dst_port=1000 + index)
        for index in range(3)
    ]

    findings = engine.detect(events)

    assert len(findings) == 1
    assert findings[0].rule_id == "BEHAVIOR-PORT-SCAN"


def test_sliding_window_detects_pattern_across_old_window_boundary():
    detector = make_detector(
        port_scan_threshold=4,
        window_seconds=10,
    )
    events = [
        make_connection(index=0, dst_port=1000, seconds=0),
        make_connection(index=1, dst_port=1001, seconds=9),
        make_connection(index=2, dst_port=1002, seconds=11),
        make_connection(index=3, dst_port=1003, seconds=12),
        make_connection(index=4, dst_port=1004, seconds=13),
    ]

    findings = detector.detect(events)

    assert len(findings) == 1
    assert findings[0].rule_id == "BEHAVIOR-PORT-SCAN"
    assert findings[0].evidence["unique_destination_ports"] == 4
    assert findings[0].evidence["event_ids"] == [
        str(event.event_id) for event in events[1:]
    ]


def test_overlapping_qualifying_windows_do_not_duplicate_one_burst():
    detector = make_detector(
        port_scan_threshold=5,
        window_seconds=10,
    )
    events = [
        make_connection(
            index=index,
            dst_port=1000 + index,
            seconds=index,
        )
        for index in range(10)
    ]

    findings = detector.detect(events)

    assert len(findings) == 1
    assert findings[0].evidence["unique_destination_ports"] == 10
    assert findings[0].evidence["event_count"] == 10


def test_sliding_window_also_detects_host_scan_across_boundary():
    detector = make_detector(
        host_scan_threshold=4,
        window_seconds=10,
    )
    events = [
        make_connection(
            index=index,
            dst_ip=f"198.51.100.{index + 1}",
            dst_port=22,
            seconds=seconds,
        )
        for index, seconds in enumerate([0, 9, 11, 12, 13])
    ]

    findings = detector.detect(events)

    assert len(findings) == 1
    assert findings[0].rule_id == "BEHAVIOR-HOST-SCAN"
    assert findings[0].evidence["unique_destination_hosts"] == 4
    assert findings[0].evidence["event_count"] == 4


def test_sliding_window_detects_connection_failures_across_boundary():
    detector = make_detector(
        connection_failure_threshold=4,
        window_seconds=10,
    )
    events = [
        make_connection(
            index=index,
            conn_state="S0",
            seconds=seconds,
        )
        for index, seconds in enumerate([0, 9, 11, 12, 13])
    ]

    findings = detector.detect(events)

    assert len(findings) == 1
    assert findings[0].rule_id == "BEHAVIOR-CONNECTION-FAILURES"
    assert findings[0].evidence["failed_connections"] == 4
    assert findings[0].evidence["event_count"] == 4


def test_connection_state_reads_nested_zeek_metadata():
    event = make_connection(index=0, conn_state=" s0 ")

    assert BehavioralDetector._connection_state(event) == "S0"


def test_connection_state_reads_flat_metadata_fallback():
    event = make_connection(index=0).model_copy(
        update={"metadata": {"conn_state": " rej "}}
    )

    assert BehavioralDetector._connection_state(event) == "REJ"


def test_connection_state_returns_none_for_invalid_metadata():
    event = make_connection(index=0).model_copy(
        update={"metadata": {"zeek": "invalid", "conn_state": 123}}
    )

    assert BehavioralDetector._connection_state(event) is None
