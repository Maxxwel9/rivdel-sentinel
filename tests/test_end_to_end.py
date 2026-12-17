import asyncio
import csv
import json
from datetime import UTC, datetime, timedelta

from sentinel.correlation import CorrelationEngine
from sentinel.detection import (
    BehavioralDetectionConfig,
    BehavioralDetector,
    DetectionEngine,
    RuleRegistry,
)
from sentinel.incidents import IncidentManager
from sentinel.models import (
    EventSource,
    EventType,
    NormalizedEvent,
    TransportProtocol,
)
from sentinel.pipeline import AnalysisPipeline
from sentinel.reporting import ReportingEngine
from sentinel.response import ResponseAction, ResponseEngine
from sentinel.risk import RiskEngine, RiskLevel


def make_scan_events():
    observed_at = datetime.now(UTC)

    return [
        NormalizedEvent(
            source=EventSource.ZEEK,
            event_type=EventType.NETWORK_CONNECTION,
            observed_at=observed_at + timedelta(seconds=index),
            sensor="integration-test-sensor",
            src_ip="8.8.8.8",
            dst_ip="1.1.1.1",
            src_port=50000 + index,
            dst_port=port,
            transport_protocol=TransportProtocol.TCP,
            metadata={
                "zeek": {
                    "uid": f"INTEGRATION-{index}",
                    "conn_state": "S0",
                }
            },
        )
        for index, port in enumerate((22, 80, 443))
    ]


def test_behavioral_activity_flows_through_incident_response_and_reports(
    tmp_path,
):
    detection_engine = DetectionEngine(
        registry=RuleRegistry([]),
        behavioral_detector=BehavioralDetector(
            BehavioralDetectionConfig(
                port_scan_threshold=3,
                host_scan_threshold=10,
                connection_failure_threshold=5,
            )
        ),
    )

    pipeline = AnalysisPipeline(
        detection_engine=detection_engine,
        correlation_engine=CorrelationEngine(),
        risk_engine=RiskEngine(),
    )

    events = make_scan_events()
    pipeline_result = asyncio.run(pipeline.analyze(events))

    # Detection and pipeline.
    assert pipeline_result.input_event_count == 3
    assert len(pipeline_result.findings) == 1
    assert pipeline_result.findings[0].rule_id == "BEHAVIOR-PORT-SCAN"

    assert pipeline_result.correlated_activity_count == 0
    assert pipeline_result.behavioral_activity_count == 1
    assert pipeline_result.activity_count == 1
    assert pipeline_result.assessed_activity_count == 1

    analysis = pipeline_result.activities[0]
    activity = analysis.activity

    assert activity.activity_type == "behavioral"
    assert activity.events == events
    assert analysis.risk_assessment is not None
    assert analysis.risk_assessment.risk_level == RiskLevel.MEDIUM

    # Incident management.
    incident = IncidentManager().create(analysis)

    assert incident.activity_id == activity.activity_id
    assert set(incident.event_ids) == {event.event_id for event in events}

    # Response policy.
    response = ResponseEngine().execute(incident)

    assert response.incident_id == incident.incident_id
    assert [entry.action for entry in response.audit_entries] == [ResponseAction.REVIEW]

    # JSON, CSV and PNG reporting.
    artifacts = ReportingEngine(tmp_path).generate(
        pipeline_result,
        incidents=[incident],
        responses=[response],
        filename_prefix="behavioral-e2e",
    )

    assert artifacts.json_path.is_file()
    assert artifacts.csv_path.is_file()
    assert artifacts.chart_path.is_file()

    # JSON: all pipeline stages must remain connected.
    payload = json.loads(artifacts.json_path.read_text(encoding="utf-8"))

    assert payload["summary"]["input_event_count"] == 3
    assert payload["summary"]["finding_count"] == 1
    assert payload["summary"]["activity_count"] == 1
    assert payload["summary"]["correlated_activity_count"] == 0
    assert payload["summary"]["behavioral_activity_count"] == 1
    assert payload["summary"]["assessed_activity_count"] == 1
    assert payload["summary"]["incident_count"] == 1
    assert payload["summary"]["response_count"] == 1

    activity_data = payload["activities"][0]

    assert activity_data["activity"]["activity_type"] == "behavioral"
    assert activity_data["activity"]["activity_id"] == str(activity.activity_id)
    assert [finding["rule_id"] for finding in activity_data["activity"]["findings"]] == [
        "BEHAVIOR-PORT-SCAN"
    ]
    assert activity_data["risk_assessment"]["risk_level"] == "medium"

    assert len(activity_data["incidents"]) == 1
    assert activity_data["incidents"][0]["incident_id"] == str(incident.incident_id)

    assert len(activity_data["responses"]) == 1
    assert activity_data["responses"][0]["incident_id"] == str(incident.incident_id)
    assert activity_data["responses"][0]["audit_entries"][0]["action"] == ("review")

    # CSV: behavioral-specific fields must be populated.
    with artifacts.csv_path.open(
        encoding="utf-8-sig",
        newline="",
    ) as csv_file:
        rows = list(csv.DictReader(csv_file))

    assert len(rows) == 1
    assert rows[0]["activity_type"] == "behavioral"
    assert rows[0]["correlation_method"] == ""
    assert json.loads(rows[0]["pattern_ids"]) == ["BEHAVIOR-PORT-SCAN"]
    assert rows[0]["risk_level"] == "medium"

    # PNG: verify that a real chart was generated.
    assert artifacts.chart_path.read_bytes().startswith(b"\x89PNG\r\n\x1a\n")
