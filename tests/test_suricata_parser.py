
import json

import pytest

from sentinel.models import EventType, TransportProtocol
from sentinel.parsers.suricata import (
    EventParseError,
    parse_suricata_file,
    parse_suricata_line,
)


def make_event(**overrides):
    event = {
        "timestamp": "2026-12-15T20:00:00.123456+0000",
        "event_type": "alert",
        "src_ip": "192.168.1.10",
        "src_port": 54321,
        "dest_ip": "8.8.8.8",
        "dest_port": 443,
        "proto": "TCP",
        "flow_id": 123456789,
        "alert": {
            "signature": "ET TEST Suspicious Connection",
            "category": "Potentially Bad Traffic",
            "severity": 2,
        },
    }
    event.update(overrides)
    return json.dumps(event)


def test_parse_suricata_alert():
    event = parse_suricata_line(make_event())

    assert event is not None
    assert event.event_type == EventType.ALERT
    assert str(event.src_ip) == "192.168.1.10"
    assert str(event.dst_ip) == "8.8.8.8"
    assert event.src_port == 54321
    assert event.dst_port == 443
    assert event.transport_protocol == TransportProtocol.TCP
    assert event.severity == 2
    assert event.signature == "ET TEST Suspicious Connection"
    assert event.source_flow_id == "123456789"


def test_parse_suricata_flow_statistics():
    event = parse_suricata_line(
        make_event(
            event_type="flow",
            alert=None,
            flow={
                "age": 12,
                "bytes_toserver": 1000,
                "bytes_toclient": 2000,
                "pkts_toserver": 10,
                "pkts_toclient": 20,
            },
        )
    )

    assert event is not None
    assert event.event_type == EventType.NETWORK_CONNECTION
    assert event.bytes_total == 3000
    assert event.packets_total == 30
    assert event.duration_seconds == 12


def test_parse_suricata_dns_event():
    event = parse_suricata_line(
        make_event(
            event_type="dns",
            alert=None,
            dns={"rrname": "example.com", "rrtype": "A"},
            app_proto="dns",
        )
    )

    assert event is not None
    assert event.event_type == EventType.DNS
    assert event.app_protocol == "dns"
    assert event.metadata["dns"]["rrname"] == "example.com"


def test_unsupported_event_type_returns_none():
    event = parse_suricata_line(
        make_event(event_type="stats", alert=None)
    )

    assert event is None


def test_invalid_json_raises_parse_error():
    with pytest.raises(EventParseError, match="Invalid JSON"):
        parse_suricata_line("{invalid json")


def test_missing_timestamp_raises_parse_error():
    event = json.loads(make_event())
    event.pop("timestamp")

    with pytest.raises(EventParseError, match="timestamp"):
        parse_suricata_line(json.dumps(event))


def test_invalid_ip_raises_parse_error():
    with pytest.raises(EventParseError, match="Invalid Suricata event"):
        parse_suricata_line(
            make_event(src_ip="not-an-ip")
        )


def test_invalid_severity_raises_parse_error():
    event = json.loads(make_event())
    event["alert"]["severity"] = 5

    with pytest.raises(EventParseError, match="Invalid Suricata event"):
        parse_suricata_line(json.dumps(event))




def test_parse_suricata_file(tmp_path):
    file_path = tmp_path / "eve.json"

    records = [
        make_event(),
        make_event(event_type="dns", alert=None, dns={"rrname": "example.com"}),
        make_event(event_type="http", alert=None, http={"hostname": "example.com"}),
    ]

    file_path.write_text("\n".join(records), encoding="utf-8")

    events = list(parse_suricata_file(file_path))

    assert len(events) == 3
    assert events[0].event_type == EventType.ALERT
    assert events[1].event_type == EventType.DNS
    assert events[2].event_type == EventType.HTTP


def test_parse_suricata_file_skips_empty_lines(tmp_path):
    file_path = tmp_path / "eve.json"

    file_path.write_text(
        f"\n{make_event()}\n\n",
        encoding="utf-8",
    )

    events = list(parse_suricata_file(file_path))

    assert len(events) == 1


def test_parse_suricata_file_skips_malformed_lines(tmp_path, caplog):
    file_path = tmp_path / "eve.json"

    file_path.write_text(
        f"{make_event()}\n{{broken json}}\n{make_event()}",
        encoding="utf-8",
    )

    events = list(parse_suricata_file(file_path))

    assert len(events) == 2
    assert "Invalid JSON" in caplog.text


def test_parse_suricata_file_strict_mode(tmp_path):
    file_path = tmp_path / "eve.json"

    file_path.write_text(
        f"{make_event()}\n{{broken json}}\n{make_event()}",
        encoding="utf-8",
    )

    with pytest.raises(EventParseError, match="Invalid JSON"):
        list(parse_suricata_file(file_path, strict=True))


def test_parse_suricata_file_missing_file(tmp_path):
    file_path = tmp_path / "missing.json"

    with pytest.raises(EventParseError, match="Cannot open EVE file"):
        list(parse_suricata_file(file_path))


