from typing import Any

from sentinel.models import ActivityLike
from sentinel.models.enums import (
    DetectionCategory,
    DetectionSeverity,
    EventSource,
    EventType,
)
from sentinel.risk.models import (
    RiskFactor,
    RiskFactorInput,
    RiskFactorStatus,
)


class ZeekBehaviorAnalyzer:
    """Analyze Zeek connection states and behavioral detection findings."""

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

    SEVERITY_SCORES = {
        DetectionSeverity.LOW: 25.0,
        DetectionSeverity.MEDIUM: 50.0,
        DetectionSeverity.HIGH: 75.0,
        DetectionSeverity.CRITICAL: 100.0,
    }

    def analyze(self, activity: ActivityLike) -> RiskFactorInput:
        """Combine connection-state and behavioral-finding evidence."""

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

        available_states = [
            item
            for item in observations
            if item["status"] == RiskFactorStatus.AVAILABLE
        ]

        selected_state = (
            max(available_states, key=lambda item: item["score"])
            if available_states
            else None
        )

        behavioral_findings = [
            finding
            for finding in activity.findings
            if EventSource(finding.event_source) == EventSource.ZEEK
            and DetectionCategory(finding.category)
            == DetectionCategory.NETWORK_BEHAVIOR
        ]

        scored_findings = [
            {
                "finding_id": str(finding.finding_id),
                "event_id": str(finding.event_id),
                "rule_id": finding.rule_id,
                "severity": str(finding.severity),
                "confidence": finding.confidence,
                "effective_score": self._score_finding(finding),
                "evidence": finding.evidence,
            }
            for finding in behavioral_findings
        ]

        selected_finding = (
            max(
                scored_findings,
                key=lambda item: item["effective_score"],
            )
            if scored_findings
            else None
        )

        state_score = (
            float(selected_state["score"])
            if selected_state is not None
            else None
        )
        finding_score = (
            float(selected_finding["effective_score"])
            if selected_finding is not None
            else None
        )

        available_scores = [
            score
            for score in (state_score, finding_score)
            if score is not None
        ]

        if not available_scores:
            return RiskFactorInput(
                factor=RiskFactor.ZEEK_BEHAVIOR,
                status=RiskFactorStatus.UNKNOWN,
                score=None,
                explanation=(
                    "Zeek connection-state data is missing or unsupported, "
                    "and no Zeek behavioral findings are attached. "
                    "Behavioral risk cannot be assessed."
                ),
                evidence={
                    "connections_analyzed": len(connections),
                    "connections_with_supported_state": 0,
                    "connections": observations,
                    "behavioral_findings_count": 0,
                    "behavioral_findings": [],
                    "scoring_method": "zeek-behavior-v2",
                },
            )

        score = max(available_scores)

        if (
            finding_score is not None
            and finding_score > (state_score if state_score is not None else -1)
        ):
            selected_signal = "behavioral_finding"
        elif state_score is not None:
            selected_signal = "connection_state"
        else:
            selected_signal = "behavioral_finding"

        selected_state_name = (
            selected_state["conn_state"]
            if selected_state is not None
            else None
        )

        if selected_signal == "behavioral_finding":
            explanation = (
                f"{len(behavioral_findings)} Zeek behavioral finding(s) "
                f"available. Highest effective score: {score:.2f}/100, "
                f"based on {selected_finding['rule_id']}, "
                f"{selected_finding['severity']} severity and "
                f"{selected_finding['confidence']:.2f} confidence. "
                "This is a detection signal, not proof of malicious activity."
            )
        elif score == 0:
            explanation = (
                f"Zeek reported connection state {selected_state_name}. "
                "No elevated risk indicator was assigned by the "
                "current state-based heuristic. This does not prove "
                "the connection is safe."
            )
        else:
            explanation = (
                f"Zeek reported connection state {selected_state_name}. "
                f"The current conservative heuristic assigned "
                f"a behavioral risk score of {score:.2f}/100. "
                "This state alone does not establish malicious activity."
            )

        return RiskFactorInput(
            factor=RiskFactor.ZEEK_BEHAVIOR,
            status=RiskFactorStatus.AVAILABLE,
            score=score,
            explanation=explanation,
            evidence={
                "selected_signal": selected_signal,
                "selected_conn_state": selected_state_name,
                "selected_finding_id": (
                    selected_finding["finding_id"]
                    if selected_finding is not None
                    else None
                ),
                "selected_rule_id": (
                    selected_finding["rule_id"]
                    if selected_finding is not None
                    else None
                ),
                "state_score": state_score,
                "behavioral_finding_score": finding_score,
                "connections_analyzed": len(connections),
                "connections_with_supported_state": len(available_states),
                "connections": observations,
                "behavioral_findings_count": len(behavioral_findings),
                "behavioral_findings": scored_findings,
                "aggregation": "maximum_signal_no_addition",
                "scoring_method": "zeek-behavior-v2",
            },
        )

    @classmethod
    def _score_finding(cls, finding: Any) -> float:
        severity = DetectionSeverity(finding.severity)
        base_score = cls.SEVERITY_SCORES[severity]
        return round(base_score * finding.confidence, 2)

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
