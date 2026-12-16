from sentinel.models import CorrelatedActivity, DetectionFinding
from sentinel.models.enums import DetectionSeverity, EventSource
from sentinel.risk.models import (
    RiskAssessment,
    RiskFactor,
    RiskFactorInput,
    RiskFactorStatus,
)
from sentinel.risk.scoring import RiskScoringConfig, calculate_risk
from sentinel.risk.zeek_behavior import ZeekBehaviorAnalyzer


class RiskAssessmentError(ValueError):
    """Raised when available evidence is insufficient for risk assessment."""


class RiskEngine:
    """Builds explainable network risk assessments from correlated activity."""

    SEVERITY_SCORES = {
        DetectionSeverity.LOW: 25.0,
        DetectionSeverity.MEDIUM: 50.0,
        DetectionSeverity.HIGH: 75.0,
        DetectionSeverity.CRITICAL: 100.0,
    }

    def __init__(
        self,
        config: RiskScoringConfig | None = None,
        zeek_analyzer: ZeekBehaviorAnalyzer | None = None,
    ) -> None:
        self.config = config or RiskScoringConfig()
        self.zeek_analyzer = zeek_analyzer or ZeekBehaviorAnalyzer()

    def assess(
        self,
        activity: CorrelatedActivity,
        threat_intel_factor: RiskFactorInput | None = None,
    ) -> RiskAssessment:
        """Assess activity using local evidence and optional TI enrichment."""

        if threat_intel_factor is None:
            threat_intel_factor = RiskFactorInput(
                factor=RiskFactor.THREAT_INTELLIGENCE,
                status=RiskFactorStatus.UNKNOWN,
                explanation=(
                    "Threat Intelligence enrichment was not provided."
                ),
            )
        elif threat_intel_factor.factor != RiskFactor.THREAT_INTELLIGENCE:
            raise ValueError(
                "threat_intel_factor must contain the "
                "THREAT_INTELLIGENCE risk factor"
            )

        suricata_findings = [
            finding
            for finding in activity.findings
            if finding.event_source == EventSource.SURICATA
        ]

        factors = [
            self._build_suricata_factor(suricata_findings),
            threat_intel_factor,
            self.zeek_analyzer.analyze(activity),
            RiskFactorInput(
                factor=RiskFactor.REPEAT_EVENTS,
                status=RiskFactorStatus.UNKNOWN,
                explanation=(
                    "Historical repeat-event analysis is not implemented yet."
                ),
            ),
        ]

        try:
            return calculate_risk(
                activity_id=activity.activity_id,
                factors=factors,
                config=self.config,
            )
        except ValueError as exc:
            raise RiskAssessmentError(
                "Cannot assess activity: no risk factors have sufficient "
                "available evidence"
            ) from exc

    @classmethod
    def _build_suricata_factor(
        cls,
        findings: list[DetectionFinding],
    ) -> RiskFactorInput:
        if not findings:
            return RiskFactorInput(
                factor=RiskFactor.SURICATA_SEVERITY,
                status=RiskFactorStatus.UNKNOWN,
                explanation=(
                    "No Suricata findings are attached to this activity."
                ),
            )

        scored_findings = [
            (cls._score_finding(finding), finding)
            for finding in findings
        ]

        highest_score, highest_finding = max(
            scored_findings,
            key=lambda item: item[0],
        )

        evidence = {
            "selected_finding_id": str(highest_finding.finding_id),
            "selected_rule_id": highest_finding.rule_id,
            "selected_severity": str(highest_finding.severity),
            "selected_confidence": highest_finding.confidence,
            "suricata_findings_count": len(findings),
            "findings": [
                {
                    "finding_id": str(finding.finding_id),
                    "event_id": str(finding.event_id),
                    "rule_id": finding.rule_id,
                    "severity": str(finding.severity),
                    "confidence": finding.confidence,
                    "effective_score": score,
                }
                for score, finding in scored_findings
            ],
        }

        return RiskFactorInput(
            factor=RiskFactor.SURICATA_SEVERITY,
            score=highest_score,
            status=RiskFactorStatus.AVAILABLE,
            explanation=(
                f"{len(findings)} Suricata finding(s) available. "
                f"Highest effective score: {highest_score:.2f}, based on "
                f"{highest_finding.severity} severity and "
                f"{highest_finding.confidence:.2f} confidence."
            ),
            evidence=evidence,
        )

    @classmethod
    def _score_finding(cls, finding: DetectionFinding) -> float:
        severity = DetectionSeverity(finding.severity)
        base_score = cls.SEVERITY_SCORES[severity]

        return round(base_score * finding.confidence, 2)
