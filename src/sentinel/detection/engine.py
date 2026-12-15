
from collections.abc import Iterable

from sentinel.detection.rules import RuleRegistry
from sentinel.models import (
    DetectionFinding,
    NormalizedEvent,
)


class DetectionEngine:
    """Executes registered detection rules against normalized events."""

    def __init__(self, registry: RuleRegistry) -> None:
        self.registry = registry

    def detect(
        self,
        events: Iterable[NormalizedEvent],
    ) -> list[DetectionFinding]:
        findings: list[DetectionFinding] = []

        for event in events:
            for rule in self.registry.rules:
                if not rule.enabled:
                    continue

                if event.source != rule.source:
                    continue

                if event.event_type != rule.event_type:
                    continue

                if rule.require_signature and not event.signature:
                    continue

                if event.severity is None:
                    continue

                finding_severity = rule.severity_map.get(event.severity)

                if finding_severity is None:
                    continue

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
                            "src_ip": str(event.src_ip) if event.src_ip else None,
                            "dst_ip": str(event.dst_ip) if event.dst_ip else None,
                            "src_port": event.src_port,
                            "dst_port": event.dst_port,
                            "transport_protocol": (
                                str(event.transport_protocol)
                                if event.transport_protocol
                                else None
                            ),
                            "alert": event.metadata.get("alert"),
                        },
                        matched_conditions=[
                            f"source == {rule.source}",
                            f"event_type == {rule.event_type}",
                            f"severity == {event.severity}",
                            *(
                                ["signature is present"]
                                if rule.require_signature
                                else []
                            ),
                        ],
                    )
                )

        return findings
