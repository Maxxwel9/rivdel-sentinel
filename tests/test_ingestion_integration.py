
import json

from sentinel.ingestion import ingest_files
from sentinel.models import EventSource, EventType


def make_suricata_record() -> str:
    return json.dumps(
        {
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
    )


def make_zeek_json_record() -> str:
    return json.dumps(
        {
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
    )


def make_zeek_tsv_record() -> str:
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
        "Cabcdefgh456",
        "10.0.0.5",
        "40000",
        "1.1.1.1",
        "443",
        "tcp",
        "ssl",
        "5.5",
        "500",
        "1500",
        "SF",
        "5",
        "15",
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
            "#types\t" + "\t".join(
                ["time"] + ["string"] * (len(fields) - 1)
            ),
            "\t".join(values),
            "#close\t2026-12-15-20-01-00",
        ]
    )


def test_ingestion_integration_all_sources(tmp_path):
    suricata_file = tmp_path / "eve.json"
    zeek_json_file = tmp_path / "conn.json"
    zeek_tsv_file = tmp_path / "conn.log"

    suricata_file.write_text(
        make_suricata_record() + "\n",
        encoding="utf-8",
    )
    zeek_json_file.write_text(
        make_zeek_json_record() + "\n",
        encoding="utf-8",
    )
    zeek_tsv_file.write_text(
        make_zeek_tsv_record() + "\n",
        encoding="utf-8",
    )

    result = ingest_files(
        suricata_files=[suricata_file],
        zeek_json_files=[zeek_json_file],
        zeek_tsv_files=[zeek_tsv_file],
    )

    assert len(result.events) == 3
    assert result.files_attempted == 3
    assert result.files_processed == 3
    assert result.files_failed == 0
    assert result.events_collected == 3

    sources = [event.source for event in result.events]

    assert sources.count(EventSource.SURICATA) == 1
    assert sources.count(EventSource.ZEEK) == 2

    assert result.events[0].event_type == EventType.ALERT
    assert result.events[1].event_type == EventType.NETWORK_CONNECTION
    assert result.events[2].event_type == EventType.NETWORK_CONNECTION

    assert result.source_stats["suricata"].events_collected == 1
    assert result.source_stats["zeek_json"].events_collected == 1
    assert result.source_stats["zeek_tsv"].events_collected == 1


def test_ingestion_integration_continues_after_missing_file(tmp_path):
    missing_file = tmp_path / "missing.json"
    zeek_file = tmp_path / "conn.json"

    zeek_file.write_text(
        make_zeek_json_record() + "\n",
        encoding="utf-8",
    )

    result = ingest_files(
        suricata_files=[missing_file],
        zeek_json_files=[zeek_file],
    )

    assert len(result.events) == 1
    assert result.events[0].source == EventSource.ZEEK

    assert result.files_attempted == 2
    assert result.files_processed == 1
    assert result.files_failed == 1

    assert len(result.errors) == 1
    assert result.errors[0].source == "suricata"
    assert str(missing_file) == result.errors[0].path


def test_ingestion_integration_skips_malformed_records(tmp_path, caplog):
    suricata_file = tmp_path / "eve.json"

    suricata_file.write_text(
        "\n".join(
            [
                make_suricata_record(),
                "{broken json}",
                make_suricata_record(),
            ]
        ),
        encoding="utf-8",
    )

    result = ingest_files(
        suricata_files=[suricata_file],
    )

    assert len(result.events) == 2
    assert result.files_attempted == 1
    assert result.files_processed == 1
    assert result.files_failed == 0

    assert "Invalid JSON" in caplog.text
