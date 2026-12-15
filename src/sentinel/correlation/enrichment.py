from collections.abc import Iterable

from sentinel.models import CorrelatedActivity, DetectionFinding


def attach_findings(
    activities: Iterable[CorrelatedActivity],
    findings: Iterable[DetectionFinding],
) -> list[CorrelatedActivity]:
    """Attach detection findings to activities using event IDs."""
    findings_by_event: dict = {}

    for finding in findings:
        findings_by_event.setdefault(finding.event_id, []).append(finding)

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
