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


def make_event(
    *,
    event_type: EventType = EventType.DNS,
    metadata: dict | None = None,
    severity: int | None = None,
) -> NormalizedEvent:
    return NormalizedEvent(
        source=EventSource.SURICATA,
        event_type=event_type,
        observed_at=datetime.now(UTC),
        severity=severity,
        src_ip="192.0.2.10",
        dst_ip="8.8.8.8",
        src_port=53000,
        dst_port=53,
        metadata=metadata or {},
    )


def make_engine(tmp_path, rule_body: str) -> DetectionEngine:
    rules_file = tmp_path / "conditions.toml"
    rules_file.write_text(rule_body, encoding="utf-8")
    return DetectionEngine(RuleRegistry.from_file(rules_file))


def rule_with_conditions(conditions: str) -> str:
    return f'''
[[rules]]
rule_id = "TEST-001"
name = "Test conditional rule"
description = "Test rule using event conditions."
source = "suricata"
event_type = "dns"
category = "policy_violation"
enabled = true
finding_severity = "high"

{conditions}
'''


def test_rule_matches_nested_metadata_condition(tmp_path):
    engine = make_engine(
        tmp_path,
        rule_with_conditions(
            '''
[[rules.conditions]]
field = "metadata.dns.rrname"
operator = "endswith"
value = ".example.test"
'''
        ),
    )
    event = make_event(
        metadata={"dns": {"rrname": "malware.example.test"}}
    )

    findings = engine.detect([event])

    assert len(findings) == 1
    assert findings[0].severity == DetectionSeverity.HIGH
    assert findings[0].evidence["conditions"] == [
        {
            "field": "metadata.dns.rrname",
            "operator": "endswith",
            "expected": ".example.test",
            "actual": "malware.example.test",
        }
    ]


def test_rule_rejects_event_when_condition_does_not_match(tmp_path):
    engine = make_engine(
        tmp_path,
        rule_with_conditions(
            '''
[[rules.conditions]]
field = "metadata.dns.rrname"
operator = "contains"
value = "malware"
'''
        ),
    )
    event = make_event(
        metadata={"dns": {"rrname": "www.example.test"}}
    )

    assert engine.detect([event]) == []


def test_all_conditions_must_match(tmp_path):
    engine = make_engine(
        tmp_path,
        rule_with_conditions(
            '''
[[rules.conditions]]
field = "metadata.dns.rrname"
operator = "contains"
value = "example"

[[rules.conditions]]
field = "dst_port"
operator = "equals"
value = 443
'''
        ),
    )
    event = make_event(
        metadata={"dns": {"rrname": "www.example.test"}}
    )

    assert engine.detect([event]) == []


@pytest.mark.parametrize(
    ("operator", "value", "metadata", "expected"),
    [
        ("equals", "bad.test", {"dns": {"rrname": "bad.test"}}, True),
        ("not_equals", "good.test", {"dns": {"rrname": "bad.test"}}, True),
        ("contains", "bad", {"dns": {"rrname": "bad.test"}}, True),
        ("in", ["bad.test", "evil.test"], {"dns": {"rrname": "bad.test"}}, True),
        ("gt", 10, {"dns": {"answers_count": 12}}, True),
        ("gte", 12, {"dns": {"answers_count": 12}}, True),
        ("lt", 13, {"dns": {"answers_count": 12}}, True),
        ("lte", 12, {"dns": {"answers_count": 12}}, True),
        ("startswith", "bad", {"dns": {"rrname": "bad.test"}}, True),
        ("endswith", ".test", {"dns": {"rrname": "bad.test"}}, True),
        ("exists", None, {"dns": {"rrname": "bad.test"}}, True),
        ("not_exists", None, {"dns": {}}, True),
    ],
)
def test_supported_condition_operators(
    tmp_path,
    operator,
    value,
    metadata,
    expected,
):
    value_line = ""
    if operator not in {"exists", "not_exists"}:
        value_line = f"value = {value!r}\n"
        if isinstance(value, list):
            value_line = 'value = ["bad.test", "evil.test"]\n'
        elif isinstance(value, str):
            value_line = f'value = "{value}"\n'

    condition = (
        '[[rules.conditions]]\n'
        'field = "metadata.dns.rrname"\n'
        f'operator = "{operator}"\n'
        f'{value_line}'
    )

    if operator in {"gt", "gte", "lt", "lte"}:
        condition = (
            '[[rules.conditions]]\n'
            'field = "metadata.dns.answers_count"\n'
            f'operator = "{operator}"\n'
            f'value = {value}\n'
        )

    engine = make_engine(
        tmp_path,
        rule_with_conditions(condition),
    )
    findings = engine.detect([make_event(metadata=metadata)])

    assert bool(findings) is expected


def test_fixed_finding_severity_does_not_require_event_severity(tmp_path):
    engine = make_engine(
        tmp_path,
        rule_with_conditions(
            '''
[[rules.conditions]]
field = "metadata.dns.rrname"
operator = "exists"
'''
        ),
    )
    event = make_event(metadata={"dns": {"rrname": "example.test"}})

    findings = engine.detect([event])

    assert len(findings) == 1
    assert findings[0].severity == DetectionSeverity.HIGH


def test_condition_can_match_normalized_ip_field(tmp_path):
    engine = make_engine(
        tmp_path,
        rule_with_conditions(
            '''
[[rules.conditions]]
field = "dst_ip"
operator = "equals"
value = "8.8.8.8"
'''
        ),
    )

    assert len(engine.detect([make_event()])) == 1


def test_rule_without_severity_configuration_is_rejected(tmp_path):
    rules_file = tmp_path / "invalid.toml"
    rules_file.write_text(
        '''
[[rules]]
rule_id = "INVALID-001"
name = "Invalid rule"
description = "Missing severity configuration."
source = "suricata"
event_type = "dns"
category = "policy_violation"
''',
        encoding="utf-8",
    )

    with pytest.raises(RuleConfigError, match="severity_map or finding_severity"):
        RuleRegistry.from_file(rules_file)


def test_condition_with_invalid_operator_is_rejected(tmp_path):
    rules_file = tmp_path / "invalid-condition.toml"
    rules_file.write_text(
        rule_with_conditions(
            '''
[[rules.conditions]]
field = "metadata.dns.rrname"
operator = "regex"
value = ".*"
'''
        ),
        encoding="utf-8",
    )

    with pytest.raises(RuleConfigError, match="Invalid detection rule"):
        RuleRegistry.from_file(rules_file)
