import json

import pytest

from sentinel.models import EventSource, EventType, TransportProtocol
from sentinel.parsers.zeek import (
    EventParseError,
    parse_zeek_json_file,
    parse_zeek_json_line,
    parse_zeek_tsv_file,
)


def make_zeek_event(**overrides):
    event = {
        "ts": 1797364800.123,
        "uid": "Cabcdefgh123",
        "id.orig_h": "192.168.1.10",
        "id.orig_p": 54321,
        "id.resp_h": "8.8.8.8",
        "id.resp_p": 443,
        "proto": "tcp",
        "service": "ssl",
        "duration": 12.5,
        "orig_bytes": 1000,
        "resp_bytes": 2000,
        "orig_pkts": 10,
        "resp_pkts": 20,
        "conn_state": "SF",
        "history": "ShADadFf",
        "community_id": "1:example",
    }
    event.update(overrides)
    return json.dumps(event)


def make_zeek_tsv():
    fields = [
        "ts",
        "uid",
        "id.orig_h",
        "id.orig_p",
        "id.resp_h",
        "id.resp_p",
        "proto",
        "service",
        "duration",
        "orig_bytes",
        "resp_bytes",
        "conn_state",
        "orig_pkts",
        "resp_pkts",
        "history",
    ]

    values = [
        "1797364800.123",
        "Cabcdefgh123",
        "192.168.1.10",
        "54321",
        "8.8.8.8",
        "443",
        "tcp",
        "ssl",
        "12.5",
        "1000",
        "2000",
        "SF",
        "10",
        "20",
        "ShADadFf",
    ]

    return "\n".join(
        [
            r"#separator \x09",
            "#set_separator\t,",
            "#empty_field\t(empty)",
            "#unset_field\t-",
            "#path\tconn",
            "#open\t2026-12-15-20-00-00",
            "#fields\t" + "\t".join(fields),
            "#types\t" + "\t".join(["time"] + ["string"] * (len(fields) - 1)),
            "\t".join(values),
            "#close\t2026-12-15-20-01-00",
        ]
    )


def test_parse_zeek_json_connection():
    event = parse_zeek_json_line(make_zeek_event())

    assert event.source == EventSource.ZEEK
    assert event.event_type == EventType.NETWORK_CONNECTION
    assert event.observed_at.tzinfo is not None
    assert str(event.src_ip) == "192.168.1.10"
    assert str(event.dst_ip) == "8.8.8.8"
    assert event.src_port == 54321
    assert event.dst_port == 443
    assert event.transport_protocol == TransportProtocol.TCP
    assert event.app_protocol == "ssl"
    assert event.duration_seconds == 12.5
    assert event.bytes_total == 3000
    assert event.packets_total == 30
    assert event.source_flow_id == "Cabcdefgh123"


def test_parse_zeek_preserves_connection_metadata():
    event = parse_zeek_json_line(make_zeek_event())

    assert event.metadata["conn_state"] == "SF"
    assert event.metadata["history"] == "ShADadFf"
    assert event.metadata["orig_bytes"] == 1000
    assert event.metadata["resp_bytes"] == 2000
    assert event.metadata["orig_pkts"] == 10
    assert event.metadata["resp_pkts"] == 20


def test_parse_zeek_nested_id_fields():
    record = {
        "ts": 1797364800.123,
        "uid": "Cabcdefgh123",
        "id": {
            "orig_h": "192.168.1.10",
            "orig_p": 54321,
            "resp_h": "8.8.8.8",
            "resp_p": 443,
        },
        "proto": "tcp",
    }

    event = parse_zeek_json_line(json.dumps(record))

    assert str(event.src_ip) == "192.168.1.10"
    assert str(event.dst_ip) == "8.8.8.8"
    assert event.src_port == 54321
    assert event.dst_port == 443


def test_parse_zeek_invalid_json():
    with pytest.raises(EventParseError, match="Invalid JSON"):
        parse_zeek_json_line("{broken json")


def test_parse_zeek_missing_timestamp():
    record = json.loads(make_zeek_event())
    record.pop("ts")

    with pytest.raises(EventParseError, match="timestamp"):
        parse_zeek_json_line(json.dumps(record))


def test_parse_zeek_json_file(tmp_path):
    file_path = tmp_path / "conn.json"
    file_path.write_text(
        "\n".join([make_zeek_event(), make_zeek_event()]),
        encoding="utf-8",
    )

    events = list(parse_zeek_json_file(file_path))

    assert len(events) == 2
    assert all(event.source == EventSource.ZEEK for event in events)


def test_parse_zeek_json_file_skips_malformed_lines(tmp_path, caplog):
    file_path = tmp_path / "conn.json"
    file_path.write_text(
        f"{make_zeek_event()}\n{{broken json}}\n{make_zeek_event()}",
        encoding="utf-8",
    )

    events = list(parse_zeek_json_file(file_path))

    assert len(events) == 2
    assert "Invalid JSON" in caplog.text


def test_parse_zeek_json_file_strict_mode(tmp_path):
    file_path = tmp_path / "conn.json"
    file_path.write_text(
        f"{make_zeek_event()}\n{{broken json}}",
        encoding="utf-8",
    )

    with pytest.raises(EventParseError, match="Invalid JSON"):
        list(parse_zeek_json_file(file_path, strict=True))


def test_parse_zeek_tsv_file(tmp_path):
    file_path = tmp_path / "conn.log"
    file_path.write_text(make_zeek_tsv(), encoding="utf-8")

    events = list(parse_zeek_tsv_file(file_path))

    assert len(events) == 1

    event = events[0]
    assert event.source == EventSource.ZEEK
    assert event.event_type == EventType.NETWORK_CONNECTION
    assert str(event.src_ip) == "192.168.1.10"
    assert str(event.dst_ip) == "8.8.8.8"
    assert event.src_port == 54321
    assert event.dst_port == 443
    assert event.bytes_total == 3000
    assert event.packets_total == 30
    assert event.metadata["conn_state"] == "SF"


def test_parse_zeek_tsv_unset_fields(tmp_path):
    content = make_zeek_tsv().replace(
        "1000\t2000\tSF",
        "-\t-\tSF",
    )
    file_path = tmp_path / "conn.log"
    file_path.write_text(content, encoding="utf-8")

    events = list(parse_zeek_tsv_file(file_path))

    assert len(events) == 1
    assert events[0].bytes_total is None
    assert events[0].metadata["orig_bytes"] is None
    assert events[0].metadata["resp_bytes"] is None


def test_parse_zeek_tsv_strict_mode_rejects_invalid_record(tmp_path):
    content = make_zeek_tsv() + "\ninvalid\trecord"
    file_path = tmp_path / "conn.log"
    file_path.write_text(content, encoding="utf-8")

    with pytest.raises(EventParseError, match="Expected"):
        list(parse_zeek_tsv_file(file_path, strict=True))


def test_parse_zeek_tsv_skips_invalid_record(tmp_path, caplog):
    content = make_zeek_tsv() + "\ninvalid\trecord"
    file_path = tmp_path / "conn.log"
    file_path.write_text(content, encoding="utf-8")

    events = list(parse_zeek_tsv_file(file_path))

    assert len(events) == 1
    assert "Expected" in caplog.text


def test_parse_zeek_json_file_missing(tmp_path):
    with pytest.raises(EventParseError, match="Cannot open Zeek JSON file"):
        list(parse_zeek_json_file(tmp_path / "missing.json"))


def test_parse_zeek_tsv_file_missing(tmp_path):
    with pytest.raises(EventParseError, match="Cannot open Zeek TSV file"):
        list(parse_zeek_tsv_file(tmp_path / "missing.log"))
