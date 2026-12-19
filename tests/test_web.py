import json

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from sentinel.web.app import _get_report_name, create_app


@pytest.fixture
def reports_dir(tmp_path):
    return tmp_path / "reports"


@pytest.fixture
def client(reports_dir):
    return TestClient(create_app(reports_dir))


def make_report():
    return {
        "schema_version": "1.0",
        "generated_at": "2026-12-19T12:00:00+00:00",
        "summary": {
            "input_event_count": 2,
            "uncorrelated_event_count": 0,
            "finding_count": 1,
            "activity_count": 1,
            "correlated_activity_count": 1,
            "behavioral_activity_count": 0,
            "assessed_activity_count": 1,
            "unassessed_activity_count": 0,
            "incident_count": 1,
            "response_count": 1,
        },
        "events": [],
        "findings": [],
        "activities": [
            {
                "activity": {
                    "activity_id": "test-activity-001",
                    "events": [
                        {"source": "suricata"},
                        {"source": "zeek"},
                    ],
                },
                "threat_intel_factor": {
                    "status": "unknown",
                    "score": None,
                },
                "risk_assessment": {
                    "risk_level": "high",
                    "risk_score": 75.0,
                },
                "errors": [],
                "incidents": [{"incident_id": "test-incident-001"}],
                "responses": [{"status": "simulated"}],
            }
        ],
        "incidents": [],
        "responses": [],
    }


def write_report(reports_dir, name="sample"):
    reports_dir.mkdir(parents=True, exist_ok=True)
    path = reports_dir / f"{name}.json"
    path.write_text(json.dumps(make_report()), encoding="utf-8")
    return path


def test_dashboard_empty_directory(client):
    response = client.get("/")

    assert response.status_code == 200
    assert "No reports found" in response.text
    assert "Valid JSON reports" in response.text


def test_dashboard_lists_valid_report(client, reports_dir):
    write_report(reports_dir)

    response = client.get("/")

    assert response.status_code == 200
    assert "sample" in response.text
    assert "2026-12-19T12:00:00+00:00" in response.text
    assert "2" in response.text


def test_dashboard_marks_invalid_json(client, reports_dir):
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "broken.json").write_text("{invalid", encoding="utf-8")

    response = client.get("/")

    assert response.status_code == 200
    assert "broken" in response.text
    assert "INVALID" in response.text


def test_report_detail_renders_activities(client, reports_dir):
    write_report(reports_dir)

    response = client.get("/reports/sample")

    assert response.status_code == 200
    assert "Analysis report" in response.text
    assert "test-activity-001" in response.text
    assert "HIGH" in response.text
    assert "Risk distribution" in response.text
    assert "Threat intelligence" in response.text


def test_report_detail_returns_404_for_missing_report(client):
    response = client.get("/reports/missing")

    assert response.status_code == 404


def test_report_detail_returns_422_for_invalid_report(client, reports_dir):
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "broken.json").write_text("{invalid", encoding="utf-8")

    response = client.get("/reports/broken")

    assert response.status_code == 422
    assert "Unable to read report" in response.json()["detail"]


def test_api_reports_returns_valid_reports_only(client, reports_dir):
    write_report(reports_dir)
    (reports_dir / "broken.json").write_text("{invalid", encoding="utf-8")

    response = client.get("/api/reports")

    assert response.status_code == 200

    payload = response.json()
    assert len(payload["reports"]) == 1
    assert payload["reports"][0]["name"] == "sample"
    assert payload["reports"][0]["summary"]["incident_count"] == 1


@pytest.mark.parametrize(
    ("kind", "content", "media_type"),
    [
        ("json", b'{"test": true}', "application/json"),
        ("csv", b"activity_id,risk_level\n1,high\n", "text/csv; charset=utf-8"),
        ("chart", b"\x89PNG\r\n\x1a\n", "image/png"),
    ],
)
def test_report_file_download(client, reports_dir, kind, content, media_type):
    reports_dir.mkdir(parents=True, exist_ok=True)
    filenames = {
        "json": "sample.json",
        "csv": "sample.csv",
        "chart": "sample-risk.png",
    }
    (reports_dir / filenames[kind]).write_bytes(content)

    response = client.get(f"/reports/sample/files/{kind}")

    assert response.status_code == 200
    assert response.content == content
    assert response.headers["content-type"] == media_type
    assert "attachment" in response.headers["content-disposition"]


def test_report_file_returns_404_when_missing(client):
    response = client.get("/reports/sample/files/csv")

    assert response.status_code == 404


def test_report_file_rejects_unknown_kind(client):
    response = client.get("/reports/sample/files/executable")

    assert response.status_code == 404


@pytest.mark.parametrize("name", ["../outside", "..", ".", "a/b", "a\\b", ""])
def test_report_name_validation_rejects_unsafe_names(name):
    with pytest.raises(HTTPException) as exc_info:
        _get_report_name(name)

    assert exc_info.value.status_code == 404


@pytest.mark.parametrize("name", ["sample", "report-2026", "report_01", "Report.v2"])
def test_report_name_validation_accepts_safe_names(name):
    assert _get_report_name(name) == name


def test_static_css_is_available(client):
    response = client.get("/static/dashboard.css")

    assert response.status_code == 200
    assert "app-shell" in response.text
