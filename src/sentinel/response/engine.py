from collections.abc import Iterable

from sentinel.incidents.models import Incident
from sentinel.response.blocklist import BlockDecision, SimulatedBlocklist
from sentinel.response.models import (
    ResponseAction,
    ResponseAuditEntry,
    ResponseOutcome,
    ResponseResult,
)
from sentinel.response.policy import ResponsePolicy


class ResponseEngine:
    """Executes policy-driven simulated responses and records an audit trail."""

    def __init__(
        self,
        policy: ResponsePolicy | None = None,
        blocklist: SimulatedBlocklist | None = None,
    ) -> None:
        self.policy = policy or ResponsePolicy()
        self.blocklist = blocklist or SimulatedBlocklist()

    def execute(
        self,
        incident: Incident,
        block_candidates: Iterable[str] = (),
        actor: str = "system",
    ) -> ResponseResult:
        entries: list[ResponseAuditEntry] = []

        actions = self.policy.get_actions(
            incident.risk_assessment.risk_level
        )

        for action in actions:
            if action == ResponseAction.LOG:
                entries.append(
                    self._entry(
                        incident,
                        action,
                        ResponseOutcome.APPLIED,
                        actor,
                        "Low-risk incident recorded.",
                    )
                )

            elif action == ResponseAction.REVIEW:
                entries.append(
                    self._entry(
                        incident,
                        action,
                        ResponseOutcome.APPLIED,
                        actor,
                        "Incident marked for analyst review.",
                    )
                )

            elif action == ResponseAction.NOTIFY:
                entries.append(
                    self._entry(
                        incident,
                        action,
                        ResponseOutcome.APPLIED,
                        actor,
                        "Notification event recorded; no external message sent.",
                    )
                )

            elif action == ResponseAction.SIMULATED_BLOCK:
                candidates = list(dict.fromkeys(block_candidates))

                if not candidates:
                    entries.append(
                        self._entry(
                            incident,
                            action,
                            ResponseOutcome.NO_CANDIDATES,
                            actor,
                            "No explicit block candidates were supplied.",
                        )
                    )
                    continue

                for candidate in candidates:
                    decision, reason = self.blocklist.block(candidate)
                    entries.append(
                        self._entry(
                            incident,
                            action,
                            self._map_outcome(decision),
                            actor,
                            reason,
                            target=candidate,
                        )
                    )

        return ResponseResult(
            incident_id=incident.incident_id,
            audit_entries=tuple(entries),
        )

    @staticmethod
    def _map_outcome(decision: BlockDecision) -> ResponseOutcome:
        return ResponseOutcome(decision.value)

    @staticmethod
    def _entry(
        incident: Incident,
        action: ResponseAction,
        outcome: ResponseOutcome,
        actor: str,
        reason: str,
        target: str | None = None,
    ) -> ResponseAuditEntry:
        return ResponseAuditEntry(
            incident_id=incident.incident_id,
            action=action,
            outcome=outcome,
            actor=actor,
            reason=reason,
            target=target,
        )
