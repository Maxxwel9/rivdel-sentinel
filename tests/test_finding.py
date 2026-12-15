from datetime import datetime
from uuid import uuid4

import pytest
from pydantic import ValidationError

from sentinel.models.enums import (
    DetectionCategory,
    DetectionSeverity,
    EventSource,
)
from sentinel.models.finding import DetectionFinding


def test_create_detection_finding() -> None:
    finding = DetectionFinding(
        event_id=uuid4(),
        event_source=EventSource.SURICATA,
        rule_id="SURICATA-001",
        rule_name="Suricata alert detected",
        category=DetectionCategory.SIGNATURE,
        severity=DetectionSeverity.HIGH,
        title="Suspicious network activity",
        description="Suricata generated a high-severity alert.",
        confidence=0.95,
        evidence={"src_ip": "192.168.1.10"},
        matched_conditions=["event_type == alert"],
    )

    assert finding.severity == DetectionSeverity.HIGH
    assert finding.event_source == EventSource.SURICATA
    assert finding.confidence == 0.95
    assert finding.evidence["src_ip"] == "192.168.1.10"


def test_detection_finding_generates_unique_ids() -> None:
    common = {
        "event_id": uuid4(),
        "event_source": EventSource.ZEEK,
        "rule_id": "ZEEK-001",
        "rule_name": "Test rule",
        "category": DetectionCategory.NETWORK_BEHAVIOR,
        "severity": DetectionSeverity.MEDIUM,
        "title": "Test finding",
        "description": "Test description",
    }

    first = DetectionFinding(**common)
    second = DetectionFinding(**common)

    assert first.finding_id != second.finding_id


def test_detection_finding_rejects_invalid_confidence() -> None:
    with pytest.raises(ValidationError):
        DetectionFinding(
            event_id=uuid4(),
            event_source=EventSource.SURICATA,
            rule_id="TEST-001",
            rule_name="Test rule",
            category=DetectionCategory.SIGNATURE,
            severity=DetectionSeverity.HIGH,
            title="Test",
            description="Test",
            confidence=1.5,
        )


def test_detection_finding_rejects_naive_datetime() -> None:
    with pytest.raises(ValidationError, match="timezone"):
        DetectionFinding(
            event_id=uuid4(),
            event_source=EventSource.SURICATA,
            rule_id="TEST-001",
            rule_name="Test rule",
            category=DetectionCategory.SIGNATURE,
            severity=DetectionSeverity.HIGH,
            title="Test",
            description="Test",
            detected_at=datetime(2026, 12, 15),
        )


def test_detection_finding_rejects_empty_rule_id() -> None:
    with pytest.raises(ValidationError):
        DetectionFinding(
            event_id=uuid4(),
            event_source=EventSource.SURICATA,
            rule_id=" ",
            rule_name="Test rule",
            category=DetectionCategory.SIGNATURE,
            severity=DetectionSeverity.HIGH,
            title="Test",
            description="Test",
        )
