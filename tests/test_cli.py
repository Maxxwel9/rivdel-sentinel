import asyncio
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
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
            "--suricata",
            "eve-1.json",
            "--suricata",
            "eve-2.json",
            "--zeek-json",
            "conn-1.json",
            "--zeek-tsv",
            "dns.log",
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
            "--suricata",
            str(suricata_path),
            "--zeek-json",
            str(zeek_path),
            "--output-dir",
            str(output_dir),
            "--output-prefix",
            "integration-test",
            "--actor",
            "pytest",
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
            "--suricata",
            str(broken_path),
        ],
    )

    exit_code = cli.main()

    assert exit_code == 1
    assert not settings.reports_dir.joinpath("sentinel-report.json").exists()

    capsys.readouterr()
    assert "No events were collected" in caplog.text


@pytest.mark.parametrize(
    ("abuseipdb_enabled", "virustotal_enabled", "expected_providers"),
    [
        (False, False, []),
        (True, False, ["abuseipdb"]),
        (False, True, ["virustotal"]),
        (True, True, ["abuseipdb", "virustotal"]),
    ],
)
def test_build_pipeline_configures_enabled_threat_intel_providers(
    monkeypatch,
    abuseipdb_enabled,
    virustotal_enabled,
    expected_providers,
):
    class FakeProvider:
        def __init__(self, name):
            self.name = name

    monkeypatch.setattr(
        cli,
        "AbuseIPDBClient",
        lambda settings: FakeProvider("abuseipdb"),
    )
    monkeypatch.setattr(
        cli,
        "VirusTotalClient",
        lambda settings: FakeProvider("virustotal"),
    )

    settings = SimpleNamespace(
        correlation_window_seconds=300,
        abuseipdb_enabled=abuseipdb_enabled,
        virustotal_enabled=virustotal_enabled,
    )

    rules_path = Path(cli.__file__).resolve().parent / "detection" / "default_rules.toml"

    pipeline = cli._build_pipeline(settings, rules_path)

    if not expected_providers:
        assert pipeline.threat_intel_analyzer is None
        return

    assert pipeline.threat_intel_analyzer is not None
    assert [
        provider.name for provider in pipeline.threat_intel_analyzer.providers
    ] == expected_providers


def test_analyze_and_close_closes_all_providers():
    class FakeProvider:
        def __init__(self, name):
            self.name = name
            self.closed = False

        async def aclose(self):
            self.closed = True

    class FakePipeline:
        def __init__(self, providers):
            self.threat_intel_analyzer = SimpleNamespace(providers=providers)

        async def analyze(self, events):
            return "analysis-result"

    first = FakeProvider("abuseipdb")
    second = FakeProvider("virustotal")
    pipeline = FakePipeline([first, second])

    result = asyncio.run(cli._analyze_and_close(pipeline, []))

    assert result == "analysis-result"
    assert first.closed
    assert second.closed


def test_analyze_and_close_closes_providers_after_analysis_error():
    class FakeProvider:
        def __init__(self, name):
            self.name = name
            self.closed = False

        async def aclose(self):
            self.closed = True

    class FakePipeline:
        def __init__(self, providers):
            self.threat_intel_analyzer = SimpleNamespace(providers=providers)

        async def analyze(self, events):
            raise RuntimeError("analysis failed")

    first = FakeProvider("abuseipdb")
    second = FakeProvider("virustotal")
    pipeline = FakePipeline([first, second])

    with pytest.raises(RuntimeError, match="analysis failed"):
        asyncio.run(cli._analyze_and_close(pipeline, []))

    assert first.closed
    assert second.closed


def test_analyze_and_close_continues_when_provider_close_fails(caplog):
    class FakeProvider:
        def __init__(self, name, should_fail=False):
            self.name = name
            self.should_fail = should_fail
            self.closed = False

        async def aclose(self):
            self.closed = True
            if self.should_fail:
                raise RuntimeError("close failed")

    class FakePipeline:
        def __init__(self, providers):
            self.threat_intel_analyzer = SimpleNamespace(providers=providers)

        async def analyze(self, events):
            return "analysis-result"

    first = FakeProvider("abuseipdb", should_fail=True)
    second = FakeProvider("virustotal")
    pipeline = FakePipeline([first, second])

    result = asyncio.run(cli._analyze_and_close(pipeline, []))

    assert result == "analysis-result"
    assert first.closed
    assert second.closed
    assert "Failed to close threat intelligence provider abuseipdb" in caplog.text


def test_analyze_and_close_ignores_provider_without_aclose():
    class FakeProvider:
        name = "legacy-provider"

    class FakePipeline:
        def __init__(self):
            self.threat_intel_analyzer = SimpleNamespace(
                providers=[FakeProvider()],
            )

        async def analyze(self, events):
            return "analysis-result"

    result = asyncio.run(cli._analyze_and_close(FakePipeline(), []))

    assert result == "analysis-result"


def test_parser_accepts_cvss_threshold_and_report_format():
    parser = cli.create_parser()

    args = parser.parse_args(
        [
            "analyze",
            "--suricata",
            "eve.json",
            "--min-cvss",
            "7.5",
            "--report-format",
            "csv",
        ]
    )

    assert args.min_cvss == 7.5
    assert args.report_format == "csv"


def test_parser_rejects_unsupported_report_format():
    parser = cli.create_parser()

    with pytest.raises(SystemExit) as exc_info:
        parser.parse_args(
            [
                "analyze",
                "--suricata",
                "eve.json",
                "--report-format",
                "xml",
            ]
        )

    assert exc_info.value.code == 2


# Tests for the external API check command.


def test_api_check_parser_accepts_required_arguments():
    parser = cli.create_parser()
    args = parser.parse_args(
        [
            "api-check",
            "--ip", "8.8.8.8",
            "--software-name", "Apache httpd",
            "--software-version", "2.4.49",
        ]
    )

    assert args.command == "api-check"
    assert args.ip == "8.8.8.8"
    assert args.software_name == "Apache httpd"
    assert args.software_version == "2.4.49"


def test_api_check_reports_success_skipped_and_closes_clients(
    monkeypatch,
    capsys,
):
    instances = []

    class FakeThreatClient:
        def __init__(self, settings):
            self.closed = False
            instances.append(self)

        async def check_ip(self, ip):
            assert ip == "8.8.8.8"
            return SimpleNamespace(
                status=cli.ThreatIntelStatus.CHECKED,
                confidence_score=0,
                total_reports=12,
            )

        async def aclose(self):
            self.closed = True

    class FakeVulnersClient:
        def __init__(self, settings):
            self.closed = False
            instances.append(self)

        async def audit_software(self, observation):
            assert str(observation.host) == "8.8.8.8"
            assert observation.name == "Apache httpd"
            assert observation.version == "2.4.49"
            return SimpleNamespace(
                status=cli.VulnerabilityAuditStatus.NO_MATCH,
                cpe=None,
                match_confidence=None,
            )

        async def aclose(self):
            self.closed = True

    monkeypatch.setattr(cli, "AbuseIPDBClient", FakeThreatClient)
    monkeypatch.setattr(cli, "VirusTotalClient", FakeThreatClient)
    monkeypatch.setattr(cli, "VulnersClient", FakeVulnersClient)

    settings = SimpleNamespace(
        log_level="WARNING",
        abuseipdb_enabled=True,
        virustotal_enabled=False,
        vulners_enabled=True,
    )
    args = SimpleNamespace(
        ip="8.8.8.8",
        software_name="Apache httpd",
        software_version="2.4.49",
    )

    result = asyncio.run(cli._check_external_apis(args, settings))
    output = capsys.readouterr().out

    assert result == 0, output
    assert "abuseipdb: CHECKED" in output
    assert "virustotal: SKIPPED (disabled)" in output
    assert "vulners: NO_MATCH" in output
    assert "API check summary: 2 passed, 0 failed" in output
    assert len(instances) == 2
    assert all(client.closed for client in instances)


def test_api_check_returns_failure_for_unknown_provider_and_closes_clients(
    monkeypatch,
    capsys,
):
    instances = []

    class FakeThreatClient:
        def __init__(self, settings):
            self.closed = False
            instances.append(self)

        async def check_ip(self, ip):
            return SimpleNamespace(
                status=cli.ThreatIntelStatus.UNKNOWN,
                confidence_score=None,
                total_reports=None,
                error_code="provider_error",
                error_message="Request failed",
            )

        async def aclose(self):
            self.closed = True

    class FakeVulnersClient:
        def __init__(self, settings):
            self.closed = False
            instances.append(self)

        async def audit_software(self, observation):
            return SimpleNamespace(
                status=cli.VulnerabilityAuditStatus.UNKNOWN,
                cpe=None,
                match_confidence=None,
                error_code="provider_error",
                error_message="Request failed",
            )

        async def aclose(self):
            self.closed = True

    monkeypatch.setattr(cli, "AbuseIPDBClient", FakeThreatClient)
    monkeypatch.setattr(cli, "VirusTotalClient", FakeThreatClient)
    monkeypatch.setattr(cli, "VulnersClient", FakeVulnersClient)

    settings = SimpleNamespace(
        abuseipdb_enabled=True,
        virustotal_enabled=False,
        vulners_enabled=True,
    )
    args = SimpleNamespace(
        ip="8.8.8.8",
        software_name="Apache httpd",
        software_version="2.4.49",
    )

    result = asyncio.run(cli._check_external_apis(args, settings))
    output = capsys.readouterr().out

    assert result == 1
    assert "abuseipdb: UNKNOWN" in output
    assert "vulners: UNKNOWN" in output
    assert "API check summary: 0 passed, 2 failed" in output
    assert len(instances) == 2
    assert all(client.closed for client in instances)


def test_api_check_fails_when_all_providers_are_disabled(capsys):
    settings = SimpleNamespace(
        abuseipdb_enabled=False,
        virustotal_enabled=False,
        vulners_enabled=False,
    )
    args = SimpleNamespace(
        ip="8.8.8.8",
        software_name="Apache httpd",
        software_version="2.4.49",
    )

    result = asyncio.run(cli._check_external_apis(args, settings))

    assert result == 1
    assert "No external API providers are enabled" in capsys.readouterr().out
