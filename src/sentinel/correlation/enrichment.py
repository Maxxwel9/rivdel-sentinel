from collections.abc import Iterable
from uuid import UUID

from sentinel.models import CorrelatedActivity, DetectionFinding


def _finding_event_ids(finding: DetectionFinding) -> set[UUID]:
    """Return all source event IDs represented by a finding."""
    event_ids = {finding.event_id}
    evidence_event_ids = finding.evidence.get("event_ids", [])

    if isinstance(evidence_event_ids, list):
        for value in evidence_event_ids:
            try:
                event_ids.add(UUID(str(value)))
            except (TypeError, ValueError):
                continue

    return event_ids


def attach_findings(
    activities: Iterable[CorrelatedActivity],
    findings: Iterable[DetectionFinding],
) -> list[CorrelatedActivity]:
    """Attach findings to activities containing any represented source event."""
    findings_by_event: dict[UUID, list[DetectionFinding]] = {}

    for finding in findings:
        for event_id in _finding_event_ids(finding):
            findings_by_event.setdefault(event_id, []).append(finding)

    enriched_activities: list[CorrelatedActivity] = []

    for activity in activities:
        event_ids = {event.event_id for event in activity.events}

        attached_findings = {
            finding.finding_id: finding
            for finding in activity.findings
        }

        for event_id in event_ids:
            for finding in findings_by_event.get(event_id, []):
                attached_findings.setdefault(finding.finding_id, finding)

        enriched_activities.append(
            activity.model_copy(
                update={"findings": list(attached_findings.values())}
            )
        )

    return enriched_activities
