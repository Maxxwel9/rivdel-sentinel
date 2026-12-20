import csv
import json
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from sentinel.incidents import IncidentManager, IncidentStatus
from sentinel.models.correlation import CorrelatedActivity
from sentinel.models.enums import (
    CorrelationMethod,
    EventSource,
    EventType,
    TransportProtocol,
)
from sentinel.models.event import NormalizedEvent
from sentinel.models.software import SoftwareObservation
from sentinel.pipeline.models import ActivityAnalysis, PipelineResult
from sentinel.reporting import ReportingEngine
from sentinel.response import ResponseEngine
from sentinel.risk import (
    RiskFactor,
    RiskFactorInput,
    RiskFactorStatus,
    calculate_risk,
)
from sentinel.risk.models import RiskLevel
from sentinel.vulnerability_intel.assessment import (
    VulnerabilityAssessmentStatus,
    VulnerabilityRiskAssessment,
)
from sentinel.vulnerability_intel.models import (
    SoftwareVulnerability,
    VulnerabilityAuditResult,
    VulnerabilityAuditStatus,
)


def make_activity_analysis():
    now = datetime.now(UTC)

    suricata_event = NormalizedEvent(
        source=EventSource.SURICATA,
        event_type=EventType.ALERT,
        observed_at=now,
        sensor="test-sensor",
        src_ip="8.8.8.8",
        dst_ip="192.168.1.10",
        src_port=443,
        dst_port=50000,
        transport_protocol=TransportProtocol.TCP,
    )

    zeek_event = NormalizedEvent(
        source=EventSource.ZEEK,
        event_type=EventType.NETWORK_CONNECTION,
        observed_at=now + timedelta(seconds=2),
        sensor="test-sensor",
        src_ip="8.8.8.8",
        dst_ip="192.168.1.10",
        src_port=443,
        dst_port=50000,
        transport_protocol=TransportProtocol.TCP,
    )

    activity = CorrelatedActivity(
        events=[suricata_event, zeek_event],
        method=CorrelationMethod.NETWORK_TUPLE,
        match_reasons=["Matching network tuple"],
        time_delta_seconds=2,
        correlation_window_seconds=300,
    )

    factors = []

    for factor in RiskFactor:
        if factor == RiskFactor.SURICATA_SEVERITY:
            factors.append(
                RiskFactorInput(
                    factor=factor,
                    score=80,
                    status=RiskFactorStatus.AVAILABLE,
                    explanation="High severity Suricata alert",
                    evidence={"severity": "high"},
                )
            )
        else:
            factors.append(
                RiskFactorInput(
                    factor=factor,
                    score=None,
                    status=RiskFactorStatus.UNKNOWN,
                    explanation="No test data available",
                )
            )

    risk_assessment = calculate_risk(
        activity_id=activity.activity_id,
        factors=factors,
    )

    threat_intel_factor = next(
        factor for factor in factors if factor.factor == RiskFactor.THREAT_INTELLIGENCE
    )

    return ActivityAnalysis(
        activity=activity,
        threat_intel_factor=threat_intel_factor,
        risk_assessment=risk_assessment,
    )


def test_generate_full_report_with_incident_and_response(tmp_path):
    analysis = make_activity_analysis()

    pipeline_result = PipelineResult(
        input_event_count=2,
        findings=[],
        activities=[analysis],
        events=list(analysis.activity.events),
    )

    incident = IncidentManager().create(analysis)

    response = ResponseEngine().execute(
        incident,
        block_candidates=["8.8.8.8"],
    )

    reporting = ReportingEngine(tmp_path)

    artifacts = reporting.generate(
        pipeline_result,
        incidents=[incident],
        responses=[response],
    )

    assert artifacts.json_path.is_file()
    assert artifacts.csv_path.is_file()
    assert artifacts.chart_path.is_file()

    # JSON: проверяем сохранение связей между этапами.
    payload = json.loads(artifacts.json_path.read_text(encoding="utf-8"))

    assert payload["summary"]["input_event_count"] == 2
    assert payload["summary"]["uncorrelated_event_count"] == 0
    assert payload["summary"]["correlated_activity_count"] == 1
    assert len(payload["events"]) == 2

    activity_data = payload["activities"][0]

    assert activity_data["activity"]["activity_id"] == str(analysis.activity.activity_id)
    assert activity_data["risk_assessment"]["risk_level"] == "critical"
    assert len(activity_data["incidents"]) == 1
    assert len(activity_data["responses"]) == 1

    assert payload["incidents"][0]["status"] == "new"
    assert any(
        entry["action"] == "simulated_block" for entry in payload["responses"][0]["audit_entries"]
    )

    # CSV: проверяем наличие строки и ключевых данных.
    with artifacts.csv_path.open(
        encoding="utf-8-sig",
        newline="",
    ) as csv_file:
        rows = list(csv.DictReader(csv_file))

    assert len(rows) == 1
    assert rows[0]["risk_level"] == "critical"
    assert "simulated_block" in rows[0]["response_actions"]

    # CSV: проверяем полноту аудита реагирования.
    audit_entries = json.loads(rows[0]["response_audit_entries"])

    assert len(audit_entries) == len(response.audit_entries)

    block_entry = next(entry for entry in audit_entries if entry["action"] == "simulated_block")

    assert block_entry["audit_id"] == str(
        next(
            entry.audit_id
            for entry in response.audit_entries
            if entry.action.value == "simulated_block"
        )
    )
    assert block_entry["incident_id"] == str(incident.incident_id)
    assert block_entry["target"] == "8.8.8.8"
    assert block_entry["actor"] == "system"
    assert block_entry["reason"]
    assert block_entry["created_at"]

    # PNG: проверяем сигнатуру настоящего PNG-файла.
    assert artifacts.chart_path.read_bytes().startswith(b"\x89PNG\r\n\x1a\n")


def test_generate_report_without_activities(tmp_path):
    pipeline_result = PipelineResult(
        input_event_count=0,
        findings=[],
        activities=[],
    )

    artifacts = ReportingEngine(tmp_path).generate(pipeline_result)

    assert artifacts.json_path.is_file()
    assert artifacts.csv_path.is_file()
    assert artifacts.chart_path.is_file()

    payload = json.loads(artifacts.json_path.read_text(encoding="utf-8"))

    assert payload["summary"]["input_event_count"] == 0
    assert payload["activities"] == []

    with artifacts.csv_path.open(
        encoding="utf-8-sig",
        newline="",
    ) as csv_file:
        rows = list(csv.DictReader(csv_file))

    assert rows == []

    assert artifacts.chart_path.read_bytes().startswith(b"\x89PNG\r\n\x1a\n")


def test_generate_rejects_path_traversal_in_filename_prefix(tmp_path):
    reporting = ReportingEngine(tmp_path)

    pipeline_result = PipelineResult(
        input_event_count=0,
        findings=[],
        activities=[],
    )

    with pytest.raises(ValueError):
        reporting.generate(
            pipeline_result,
            filename_prefix="../outside",
        )


def test_generate_report_preserves_uncorrelated_input_events(tmp_path):
    analysis = make_activity_analysis()
    unrelated_event = analysis.activity.events[0].model_copy(
        update={
            "event_id": uuid4(),
            "src_ip": "9.9.9.9",
        }
    )

    pipeline_result = PipelineResult(
        input_event_count=3,
        findings=[],
        activities=[analysis],
        events=[
            *analysis.activity.events,
            unrelated_event,
        ],
    )

    artifacts = ReportingEngine(tmp_path).generate(pipeline_result)

    payload = json.loads(artifacts.json_path.read_text(encoding="utf-8"))

    assert payload["summary"]["input_event_count"] == 3
    assert payload["summary"]["uncorrelated_event_count"] == 1
    assert len(payload["events"]) == 3

    reported_event_ids = {event["event_id"] for event in payload["events"]}
    assert str(unrelated_event.event_id) in reported_event_ids

    correlated_event_ids = {
        event["event_id"] for event in payload["activities"][0]["activity"]["events"]
    }
    assert str(unrelated_event.event_id) not in correlated_event_ids


def test_csv_preserves_incident_status_history(tmp_path):
    analysis = make_activity_analysis()
    pipeline_result = PipelineResult(
        input_event_count=2,
        findings=[],
        activities=[analysis],
        events=list(analysis.activity.events),
    )

    manager = IncidentManager()
    incident = manager.create(analysis, actor="initial-analyst")

    incident = manager.transition(
        incident,
        IncidentStatus.ACKNOWLEDGED,
        actor="analyst-1",
        reason="Incident accepted for review.",
    )
    incident = manager.transition(
        incident,
        IncidentStatus.INVESTIGATING,
        actor="analyst-2",
        reason="Investigation started.",
    )

    artifacts = ReportingEngine(tmp_path).generate(
        pipeline_result,
        incidents=[incident],
    )

    with artifacts.csv_path.open(
        encoding="utf-8-sig",
        newline="",
    ) as csv_file:
        rows = list(csv.DictReader(csv_file))

    assert len(rows) == 1

    history_groups = json.loads(rows[0]["incident_status_history"])

    assert len(history_groups) == 1
    assert history_groups[0]["incident_id"] == str(incident.incident_id)

    history = history_groups[0]["history"]

    assert [entry["to_status"] for entry in history] == [
        "new",
        "acknowledged",
        "investigating",
    ]

    assert [entry["actor"] for entry in history] == [
        "initial-analyst",
        "analyst-1",
        "analyst-2",
    ]

    assert history[1]["reason"] == "Incident accepted for review."
    assert history[2]["reason"] == "Investigation started."
    assert all(entry["changed_at"] for entry in history)


def test_reports_preserve_multiple_threat_intel_providers(tmp_path):
    analysis = make_activity_analysis()

    provider_evidence = {
        "abuseipdb": {
            "successful_checks": 1,
            "failed_checks": 0,
            "results": [
                {
                    "ip_address": "8.8.8.8",
                    "provider": "abuseipdb",
                    "status": "checked",
                    "confidence_score": 75,
                    "evidence": {
                        "abuse_confidence_score": 75,
                        "total_reports": 12,
                    },
                }
            ],
        },
        "virustotal": {
            "successful_checks": 1,
            "failed_checks": 0,
            "results": [
                {
                    "ip_address": "8.8.8.8",
                    "provider": "virustotal",
                    "status": "checked",
                    "confidence_score": 60,
                    "evidence": {
                        "malicious": 6,
                        "suspicious": 2,
                        "harmless": 2,
                        "undetected": 0,
                    },
                }
            ],
        },
    }

    analysis.threat_intel_factor.evidence = {
        "provider": ["abuseipdb", "virustotal"],
        "providers": provider_evidence,
        "checked_ips": ["8.8.8.8"],
        "successful_checks": 2,
        "failed_checks": 0,
    }

    pipeline_result = PipelineResult(
        input_event_count=2,
        findings=[],
        activities=[analysis],
        events=list(analysis.activity.events),
    )

    artifacts = ReportingEngine(tmp_path).generate(pipeline_result)

    # JSON: оба провайдера и их доказательства сохранены.
    payload = json.loads(artifacts.json_path.read_text(encoding="utf-8"))

    json_evidence = payload["activities"][0]["threat_intel_factor"]["evidence"]

    assert set(json_evidence["providers"]) == {
        "abuseipdb",
        "virustotal",
    }

    assert (
        json_evidence["providers"]["abuseipdb"]["results"][0]["evidence"]["abuse_confidence_score"]
        == 75
    )

    assert json_evidence["providers"]["virustotal"]["results"][0]["evidence"]["malicious"] == 6

    # CSV: вложенная структура должна восстановиться без потерь.
    with artifacts.csv_path.open(
        encoding="utf-8-sig",
        newline="",
    ) as csv_file:
        rows = list(csv.DictReader(csv_file))

    assert len(rows) == 1

    csv_evidence = json.loads(rows[0]["threat_intel_evidence"])

    assert set(csv_evidence["providers"]) == {
        "abuseipdb",
        "virustotal",
    }

    assert csv_evidence["providers"]["abuseipdb"]["results"][0]["evidence"]["total_reports"] == 12

    assert csv_evidence["providers"]["virustotal"]["results"][0]["evidence"]["undetected"] == 0


def test_report_preserves_vulnerability_intelligence(tmp_path):
    now = datetime.now(UTC)

    observation = SoftwareObservation(
        observed_at=now,
        host="192.168.1.10",
        software_type="web_server",
        name="nginx",
        version="1.24.0",
    )

    vulnerability = SoftwareVulnerability(
        vulnerability_id="CVE-2025-12345",
        title="Example vulnerability",
        description="Example vulnerability description.",
        cvss_score=8.1,
        severity="high",
        href="https://nvd.nist.gov/vuln/detail/CVE-2025-12345",
        evidence={"source": "vulners"},
    )

    audit = VulnerabilityAuditResult(
        observation_id=observation.observation_id,
        host=observation.host,
        software_name=observation.name,
        software_version=observation.version,
        software_type=observation.software_type,
        status=VulnerabilityAuditStatus.CHECKED,
        vulnerabilities=[vulnerability],
        cpe="cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*",
        match_confidence=95,
        checked_at=now,
        evidence={"provider": "vulners"},
    )

    assessment = VulnerabilityRiskAssessment(
        host=observation.host,
        risk_score=81.0,
        risk_level=RiskLevel.CRITICAL,
        status=VulnerabilityAssessmentStatus.COMPLETE,
        data_completeness=1.0,
        software_observations_count=1,
        checked_software_count=1,
        skipped_software_count=0,
        unknown_software_count=0,
        no_match_software_count=0,
        vulnerability_count=1,
        unique_vulnerability_count=1,
        max_cvss_score=8.1,
        vulnerability_ids=["CVE-2025-12345"],
    )

    pipeline_result = PipelineResult(
        input_event_count=0,
        findings=[],
        activities=[],
        software_observations=[observation],
        vulnerability_audits=[audit],
        vulnerability_assessments=[assessment],
    )

    artifacts = ReportingEngine(tmp_path).generate(pipeline_result)

    # JSON report
    payload = json.loads(artifacts.json_path.read_text(encoding="utf-8"))

    assert payload["summary"]["software_observation_count"] == 1
    assert payload["summary"]["vulnerability_audit_count"] == 1
    assert payload["summary"]["vulnerability_assessment_count"] == 1
    assert payload["summary"]["vulnerability_count"] == 1

    assert payload["software_inventory"][0]["name"] == "nginx"
    assert (
        payload["vulnerability_audits"][0]["vulnerabilities"][0]["vulnerability_id"]
        == "CVE-2025-12345"
    )
    assert payload["vulnerability_assessments"][0]["risk_level"] == "critical"

    # CSV report
    with artifacts.csv_path.open(
        encoding="utf-8-sig",
        newline="",
    ) as file:
        rows = list(csv.DictReader(file))

    assert len(rows) == 1

    row = rows[0]

    assert row["record_type"] == "software_audit"
    assert row["host"] == "192.168.1.10"
    assert row["software_name"] == "nginx"
    assert row["software_version"] == "1.24.0"
    assert row["audit_status"] == "checked"
    assert row["match_confidence"] == "95"
    assert row["vulnerability_count"] == "1"
    assert row["vulnerability_risk_score"] == "81.0"
    assert row["vulnerability_risk_level"] == "critical"

    csv_vulnerabilities = json.loads(row["vulnerabilities"])
    assert csv_vulnerabilities[0]["vulnerability_id"] == "CVE-2025-12345"


@pytest.mark.parametrize(
    ("report_format", "expect_json", "expect_csv"),
    [
        ("json", True, False),
        ("csv", False, True),
        ("both", True, True),
    ],
)
def test_report_format_selects_structured_files_and_always_generates_png(
    tmp_path,
    report_format,
    expect_json,
    expect_csv,
):
    pipeline_result = PipelineResult(
        input_event_count=0,
        findings=[],
        activities=[],
    )

    artifacts = ReportingEngine(tmp_path).generate(
        pipeline_result,
        filename_prefix=f"format-{report_format}",
        report_format=report_format,
    )

    assert (artifacts.json_path is not None) is expect_json
    assert (artifacts.csv_path is not None) is expect_csv
    assert artifacts.chart_path.is_file()

    if expect_json:
        assert artifacts.json_path.is_file()
    else:
        assert not (tmp_path / f"format-{report_format}.json").exists()

    if expect_csv:
        assert artifacts.csv_path.is_file()
    else:
        assert not (tmp_path / f"format-{report_format}.csv").exists()


def test_report_format_rejects_unknown_value(tmp_path):
    pipeline_result = PipelineResult(
        input_event_count=0,
        findings=[],
        activities=[],
    )

    with pytest.raises(ValueError, match="Report format"):
        ReportingEngine(tmp_path).generate(
            pipeline_result,
            report_format="xml",
        )
