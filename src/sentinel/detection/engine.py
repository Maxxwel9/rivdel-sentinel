from collections.abc import Iterable

from sentinel.detection.behavioral import BehavioralDetector
from sentinel.detection.conditions import (
    condition_evidence,
    evaluate_condition,
)
from sentinel.detection.rules import RuleRegistry
from sentinel.models import (
    DetectionFinding,
    NormalizedEvent,
)


class DetectionEngine:
    """Executes registered detection rules against normalized events."""

    def __init__(
        self,
        registry: RuleRegistry,
        behavioral_detector: BehavioralDetector | None = None,
    ) -> None:
        self.registry = registry
        self.behavioral_detector = (
            behavioral_detector or BehavioralDetector()
        )

    def detect(
        self,
        events: Iterable[NormalizedEvent],
    ) -> list[DetectionFinding]:
        event_list = list(events)
        findings: list[DetectionFinding] = []

        for event in event_list:
            for rule in self.registry.rules:
                if not rule.enabled:
                    continue

                if event.source != rule.source:
                    continue

                if event.event_type != rule.event_type:
                    continue

                if rule.require_signature and not event.signature:
                    continue

                if rule.finding_severity is not None:
                    finding_severity = rule.finding_severity
                else:
                    if event.severity is None:
                        continue

                    finding_severity = rule.severity_map.get(
                        event.severity
                    )

                    if finding_severity is None:
                        continue

                evaluated_conditions = [
                    (
                        condition,
                        *evaluate_condition(event, condition),
                    )
                    for condition in rule.conditions
                ]

                if any(
                    not matched
                    for _, matched, _ in evaluated_conditions
                ):
                    continue

                matched_conditions = [
                    f"source == {rule.source}",
                    f"event_type == {rule.event_type}",
                ]

                if event.severity is not None:
                    matched_conditions.append(
                        f"severity == {event.severity}"
                    )

                if rule.require_signature:
                    matched_conditions.append("signature is present")

                matched_conditions.extend(
                    (
                        f"{condition.field} "
                        f"{condition.operator.value} "
                        f"{condition.value!r}"
                    )
                    for condition, _, _ in evaluated_conditions
                )

                findings.append(
                    DetectionFinding(
                        event_id=event.event_id,
                        event_source=event.source,
                        rule_id=rule.rule_id,
                        rule_name=rule.name,
                        category=rule.category,
                        severity=finding_severity,
                        title=event.signature or rule.name,
                        description=rule.description,
                        confidence=1.0,
                        evidence={
                            "source_severity": event.severity,
                            "signature": event.signature,
                            "category": event.category,
                            "src_ip": (
                                str(event.src_ip) if event.src_ip else None
                            ),
                            "dst_ip": (
                                str(event.dst_ip) if event.dst_ip else None
                            ),
                            "src_port": event.src_port,
                            "dst_port": event.dst_port,
                            "transport_protocol": (
                                str(event.transport_protocol)
                                if event.transport_protocol
                                else None
                            ),
                            "alert": event.metadata.get("alert"),
                            "conditions": [
                                condition_evidence(condition, actual)
                                for condition, _, actual
                                in evaluated_conditions
                            ],
                        },
                        matched_conditions=matched_conditions,
                    )
                )

        findings.extend(self.behavioral_detector.detect(event_list))
        return findings
