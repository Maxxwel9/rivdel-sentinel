
from datetime import UTC, datetime

import pytest

from sentinel.detection import (
    DetectionEngine,
    RuleConfigError,
    RuleRegistry,
)
from sentinel.models import (
    DetectionSeverity,
    EventSource,
    EventType,
    NormalizedEvent,
)

RULES_TOML = """
[[rules]]
rule_id = "SURICATA-001"
name = "Suricata signature alert"
description = "A Suricata signature was triggered."
source = "suricata"
event_type = "alert"
category = "signature"
enabled = true
require_signature = true

[rules.severity_map]
"1" = "high"
"2" = "medium"
"3" = "low"
"""


def make_alert(
    *,
    severity: int = 1,
    signature: str | None = "ET SCAN Test Signature",
    source: EventSource = EventSource.SURICATA,
    event_type: EventType = EventType.ALERT,
) -> NormalizedEvent:
    return NormalizedEvent(
        source=source,
        event_type=event_type,
        observed_at=datetime.now(UTC),
        severity=severity,
        signature=signature,
        category="Attempted Information Leak",
        src_ip="198.51.100.10",
        dst_ip="192.0.2.10",
        metadata={
            "alert": {
                "signature": signature,
                "severity": severity,
            }
        },
    )


def make_registry(tmp_path) -> RuleRegistry:
    rules_file = tmp_path / "rules.toml"
    rules_file.write_text(RULES_TOML, encoding="utf-8")
    return RuleRegistry.from_file(rules_file)


def test_rule_registry_loads_rules(tmp_path):
    registry = make_registry(tmp_path)

    assert len(registry.rules) == 1
    assert registry.rules[0].rule_id == "SURICATA-001"


def test_detection_engine_detects_suricata_alert(tmp_path):
    engine = DetectionEngine(make_registry(tmp_path))

    findings = engine.detect([make_alert(severity=1)])

    assert len(findings) == 1
    assert findings[0].severity == DetectionSeverity.HIGH
    assert findings[0].rule_id == "SURICATA-001"
    assert findings[0].evidence["source_severity"] == 1
    assert findings[0].evidence["alert"]["signature"] == (
        "ET SCAN Test Signature"
    )


@pytest.mark.parametrize(
    ("source_severity", "expected_severity"),
    [
        (1, DetectionSeverity.HIGH),
        (2, DetectionSeverity.MEDIUM),
        (3, DetectionSeverity.LOW),
    ],
)
def test_detection_engine_maps_suricata_severity(
    tmp_path,
    source_severity,
    expected_severity,
):
    engine = DetectionEngine(make_registry(tmp_path))

    findings = engine.detect([make_alert(severity=source_severity)])

    assert len(findings) == 1
    assert findings[0].severity == expected_severity


def test_detection_engine_ignores_non_alert_events(tmp_path):
    engine = DetectionEngine(make_registry(tmp_path))

    event = make_alert(event_type=EventType.NETWORK_CONNECTION)

    assert engine.detect([event]) == []


def test_detection_engine_ignores_other_sources(tmp_path):
    engine = DetectionEngine(make_registry(tmp_path))

    event = make_alert(source=EventSource.ZEEK)

    assert engine.detect([event]) == []


def test_detection_engine_ignores_alert_without_signature(tmp_path):
    engine = DetectionEngine(make_registry(tmp_path))

    event = make_alert(signature=None)

    assert engine.detect([event]) == []


def test_detection_engine_ignores_unmapped_severity(tmp_path):
    rules_file = tmp_path / "rules.toml"
    rules_file.write_text(
        RULES_TOML.replace('"3" = "low"\n', ""),
        encoding="utf-8",
    )
    engine = DetectionEngine(RuleRegistry.from_file(rules_file))

    assert engine.detect([make_alert(severity=3)]) == []

def test_rule_registry_rejects_duplicate_ids(tmp_path):
    rules_file = tmp_path / "rules.toml"
    rules_file.write_text(
        RULES_TOML + RULES_TOML,
        encoding="utf-8",
    )

    with pytest.raises(RuleConfigError, match="Duplicate"):
        RuleRegistry.from_file(rules_file)


def test_rule_registry_rejects_missing_file(tmp_path):
    with pytest.raises(RuleConfigError, match="Cannot open"):
        RuleRegistry.from_file(tmp_path / "missing.toml")
