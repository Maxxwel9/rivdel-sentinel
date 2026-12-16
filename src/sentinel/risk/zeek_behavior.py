from typing import Any

from sentinel.models import CorrelatedActivity
from sentinel.models.enums import EventSource, EventType
from sentinel.risk.models import (
    RiskFactor,
    RiskFactorInput,
    RiskFactorStatus,
)


class ZeekBehaviorAnalyzer:
    """Conservative behavioral analysis of Zeek connection states."""

    STATE_SCORES = {
        "SF": 0,
        "S0": 30,
        "REJ": 25,
        "RSTO": 20,
        "RSTR": 20,
        "S1": 10,
        "S2": 10,
        "S3": 10,
    }

    def analyze(self, activity: CorrelatedActivity) -> RiskFactorInput:
        connections = [
            event
            for event in activity.events
            if event.source == EventSource.ZEEK
            and event.event_type == EventType.NETWORK_CONNECTION
        ]

        observations = [
            self._inspect_connection(event)
            for event in connections
        ]

        available = [
            item for item in observations
            if item["status"] == RiskFactorStatus.AVAILABLE
        ]

        if not available:
            return RiskFactorInput(
                factor=RiskFactor.ZEEK_BEHAVIOR,
                status=RiskFactorStatus.UNKNOWN,
                score=None,
                explanation=(
                    "Zeek connection-state data is missing or contains "
                    "only unsupported values. Behavioral risk cannot "
                    "be assessed."
                ),
                evidence={"connections": observations},
            )

        selected = max(available, key=lambda item: item["score"])
        score = selected["score"]
        state = selected["conn_state"]

        if score == 0:
            explanation = (
                f"Zeek reported connection state {state}. "
                "No elevated risk indicator was assigned by the "
                "current state-based heuristic. This does not prove "
                "the connection is safe."
            )
        else:
            explanation = (
                f"Zeek reported connection state {state}. "
                f"The current conservative heuristic assigned "
                f"a behavioral risk score of {score}/100. "
                "This state alone does not establish malicious activity."
            )

        return RiskFactorInput(
            factor=RiskFactor.ZEEK_BEHAVIOR,
            status=RiskFactorStatus.AVAILABLE,
            score=score,
            explanation=explanation,
            evidence={
                "selected_conn_state": state,
                "connections_analyzed": len(connections),
                "connections_with_supported_state": len(available),
                "connections": observations,
                "scoring_method": "zeek-conn-state-v1",
            },
        )

    def _inspect_connection(self, event: Any) -> dict[str, Any]:
        metadata = event.metadata
        zeek_record = metadata.get("zeek", {})

        if not isinstance(zeek_record, dict):
            zeek_record = {}

        conn_state = zeek_record.get(
            "conn_state",
            metadata.get("conn_state"),
        )

        if isinstance(conn_state, str):
            conn_state = conn_state.strip().upper()
        else:
            conn_state = None

        observation = {
            "event_id": str(event.event_id),
            "conn_state": conn_state,
            "uid": zeek_record.get("uid", event.source_event_id),
            "duration_seconds": event.duration_seconds,
            "bytes_total": event.bytes_total,
            "packets_total": event.packets_total,
            "history": zeek_record.get(
                "history",
                metadata.get("history"),
            ),
            "missed_bytes": zeek_record.get(
                "missed_bytes",
                metadata.get("missed_bytes"),
            ),
        }

        if conn_state not in self.STATE_SCORES:
            observation["status"] = RiskFactorStatus.UNKNOWN
            observation["score"] = None
            return observation

        observation["status"] = RiskFactorStatus.AVAILABLE
        observation["score"] = self.STATE_SCORES[conn_state]
        return observation
