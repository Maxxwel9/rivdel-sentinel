import json
import sys
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

import sentinel.cli as cli


def make_settings(tmp_path):
    data_dir = tmp_path / "data"
    reports_dir = tmp_path / "reports"

    def prepare_directories():
        data_dir.mkdir(parents=True, exist_ok=True)
        reports_dir.mkdir(parents=True, exist_ok=True)

    return SimpleNamespace(
        log_level="WARNING",
        correlation_window_seconds=300,
        abuseipdb_enabled=False,
        data_dir=data_dir,
        reports_dir=reports_dir,
        prepare_directories=prepare_directories,
    )


def write_correlated_logs(tmp_path):
    timestamp = datetime.now(UTC)
    unix_timestamp = timestamp.timestamp()

    suricata_record = {
        "timestamp": timestamp.isoformat(),
        "event_type": "alert",
        "src_ip": "8.8.8.8",
        "src_port": 54321,
        "dest_ip": "1.1.1.1",
        "dest_port": 443,
        "proto": "TCP",
        "alert": {
            "signature": "ET TEST Alert",
            "category": "Attempted Information Leak",
            "severity": 2,
        },
    }

    zeek_record = {
        "ts": unix_timestamp,
        "uid": "Ctest123",
        "id.orig_h": "8.8.8.8",
        "id.orig_p": 54321,
        "id.resp_h": "1.1.1.1",
        "id.resp_p": 443,
        "proto": "tcp",
        "conn_state": "S0",
    }

    suricata_path = tmp_path / "eve.json"
    zeek_path = tmp_path / "conn.json"

    suricata_path.write_text(
        json.dumps(suricata_record) + "\n",
        encoding="utf-8",
    )
    zeek_path.write_text(
        json.dumps(zeek_record) + "\n",
        encoding="utf-8",
    )

    return suricata_path, zeek_path


def test_parser_accepts_multiple_input_files():
    parser = cli.create_parser()

    args = parser.parse_args(
        [
            "analyze",
            "--suricata", "eve-1.json",
            "--suricata", "eve-2.json",
            "--zeek-json", "conn-1.json",
            "--zeek-tsv", "dns.log",
        ]
    )

    assert args.command == "analyze"
    assert [path.name for path in args.suricata] == [
        "eve-1.json",
        "eve-2.json",
    ]
    assert [path.name for path in args.zeek_json] == ["conn-1.json"]
    assert [path.name for path in args.zeek_tsv] == ["dns.log"]


def test_analyze_requires_at_least_one_input_file(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["sentinel", "analyze"])

    with pytest.raises(SystemExit) as exc_info:
        cli.main()

    assert exc_info.value.code == 2


def test_analyze_runs_full_pipeline_and_generates_reports(
    tmp_path,
    monkeypatch,
    capsys,
):
    suricata_path, zeek_path = write_correlated_logs(tmp_path)
    output_dir = tmp_path / "custom-reports"

    settings = make_settings(tmp_path)
    monkeypatch.setattr(cli, "get_settings", lambda: settings)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "sentinel",
            "analyze",
            "--suricata", str(suricata_path),
            "--zeek-json", str(zeek_path),
            "--output-dir", str(output_dir),
            "--output-prefix", "integration-test",
            "--actor", "pytest",
        ],
    )

    exit_code = cli.main()

    assert exit_code == 0

    json_path = output_dir / "integration-test.json"
    csv_path = output_dir / "integration-test.csv"
    png_path = output_dir / "integration-test-risk.png"

    assert json_path.is_file()
    assert csv_path.is_file()
    assert png_path.is_file()
    assert png_path.read_bytes().startswith(b"\x89PNG\r\n\x1a\n")

    payload = json.loads(json_path.read_text(encoding="utf-8"))

    assert payload["summary"]["input_event_count"] == 2
    assert payload["summary"]["correlated_activity_count"] == 1
    assert len(payload["activities"]) == 1
    assert payload["activities"][0]["risk_assessment"] is not None
    assert len(payload["incidents"]) == 1
    assert len(payload["responses"]) == 1

    output = capsys.readouterr().out
    assert "Events collected: 2" in output
    assert "Correlated activities: 1" in output
    assert "Incidents created:     1" in output
    assert str(json_path) in output


def test_analyze_returns_error_when_no_events_were_collected(
    tmp_path,
    monkeypatch,
    capsys,
    caplog,
):
    broken_path = tmp_path / "missing-eve.json"
    settings = make_settings(tmp_path)

    monkeypatch.setattr(cli, "get_settings", lambda: settings)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "sentinel",
            "analyze",
            "--suricata", str(broken_path),
        ],
    )

    exit_code = cli.main()

    assert exit_code == 1
    assert not settings.reports_dir.joinpath("sentinel-report.json").exists()

    capsys.readouterr()
    assert "No events were collected" in caplog.text
