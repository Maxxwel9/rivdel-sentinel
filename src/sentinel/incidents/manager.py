from datetime import UTC, datetime

from sentinel.incidents.models import (
    Incident,
    IncidentStatus,
    IncidentStatusChange,
)
from sentinel.pipeline.models import ActivityAnalysis


class IncidentManager:
    """Creates incidents and validates their lifecycle transitions.

    Persistence and duplicate prevention belong to the repository layer.
    """

    ALLOWED_TRANSITIONS = {
        IncidentStatus.NEW: {
            IncidentStatus.ACKNOWLEDGED,
            IncidentStatus.FALSE_POSITIVE,
        },
        IncidentStatus.ACKNOWLEDGED: {
            IncidentStatus.INVESTIGATING,
            IncidentStatus.FALSE_POSITIVE,
        },
        IncidentStatus.INVESTIGATING: {
            IncidentStatus.RESOLVED,
            IncidentStatus.FALSE_POSITIVE,
        },
        IncidentStatus.RESOLVED: set(),
        IncidentStatus.FALSE_POSITIVE: set(),
    }

    TERMINAL_STATUSES = {
        IncidentStatus.RESOLVED,
        IncidentStatus.FALSE_POSITIVE,
    }

    def create(
        self,
        analysis: ActivityAnalysis,
        actor: str = "system",
    ) -> Incident:
        """Create an incident from a successfully assessed activity."""

        assessment = analysis.risk_assessment

        if assessment is None:
            raise ValueError(
                "Cannot create incident without a risk assessment"
            )

        if assessment.activity_id != analysis.activity.activity_id:
            raise ValueError(
                "Risk assessment does not belong to the analyzed activity"
            )

        now = datetime.now(UTC)

        initial_change = IncidentStatusChange(
            from_status=None,
            to_status=IncidentStatus.NEW,
            changed_at=now,
            actor=actor,
            reason="Incident created from analyzed activity.",
        )

        return Incident(
            activity_id=analysis.activity.activity_id,
            event_ids=[
                event.event_id for event in analysis.activity.events
            ],
            finding_ids=[
                finding.finding_id for finding in analysis.activity.findings
            ],
            risk_assessment=assessment.model_copy(deep=True),
            status=IncidentStatus.NEW,
            status_history=[initial_change],
            created_at=now,
            updated_at=now,
        )

    def transition(
        self,
        incident: Incident,
        new_status: IncidentStatus,
        actor: str,
        reason: str | None = None,
    ) -> Incident:
        """Return a new incident with a validated status transition."""

        if new_status not in self.ALLOWED_TRANSITIONS[incident.status]:
            raise ValueError(
                f"Transition from '{incident.status}' "
                f"to '{new_status}' is not allowed"
            )

        if new_status in self.TERMINAL_STATUSES and not (
            reason and reason.strip()
        ):
            raise ValueError(
                "A non-empty reason is required for terminal statuses"
            )

        now = datetime.now(UTC)

        change = IncidentStatusChange(
            from_status=incident.status,
            to_status=new_status,
            changed_at=now,
            actor=actor,
            reason=reason,
        )

        return incident.model_copy(
            deep=True,
            update={
                "status": new_status,
                "status_history": [
                    *incident.status_history,
                    change,
                ],
                "updated_at": now,
            },
        )
