from collections.abc import Iterable

from sentinel.correlation import CorrelationEngine, attach_findings
from sentinel.detection import DetectionEngine
from sentinel.models import NormalizedEvent
from sentinel.pipeline.models import (
    ActivityAnalysis,
    PipelineError,
    PipelineResult,
)
from sentinel.risk import (
    RiskAssessmentError,
    RiskEngine,
    RiskFactor,
    RiskFactorInput,
    RiskFactorStatus,
    ThreatIntelAnalyzer,
)


class AnalysisPipeline:
    def __init__(
        self,
        detection_engine: DetectionEngine,
        correlation_engine: CorrelationEngine,
        risk_engine: RiskEngine,
        threat_intel_analyzer: ThreatIntelAnalyzer | None = None,
    ) -> None:
        self.detection_engine = detection_engine
        self.correlation_engine = correlation_engine
        self.risk_engine = risk_engine
        self.threat_intel_analyzer = threat_intel_analyzer

    async def analyze(
        self,
        events: Iterable[NormalizedEvent],
    ) -> PipelineResult:
        event_list = list(events)

        findings = self.detection_engine.detect(event_list)
        activities = self.correlation_engine.correlate(event_list)
        activities = attach_findings(activities, findings)

        analyses: list[ActivityAnalysis] = []

        for activity in activities:
            errors: list[PipelineError] = []

            if self.threat_intel_analyzer is None:
                threat_intel_factor = RiskFactorInput(
                    factor=RiskFactor.THREAT_INTELLIGENCE,
                    score=None,
                    status=RiskFactorStatus.UNKNOWN,
                    explanation=(
                        "Threat intelligence provider is not configured; "
                        "no external reputation checks were performed."
                    ),
                    evidence={"provider_configured": False},
                )
            else:
                try:
                    threat_intel_factor = (
                        await self.threat_intel_analyzer.analyze(activity)
                    )
                except Exception:
                    threat_intel_factor = RiskFactorInput(
                        factor=RiskFactor.THREAT_INTELLIGENCE,
                        score=None,
                        status=RiskFactorStatus.UNKNOWN,
                        explanation=(
                            "Threat intelligence analysis failed; "
                            "the factor is marked UNKNOWN."
                        ),
                        evidence={"provider_configured": True},
                    )
                    errors.append(
                        PipelineError(
                            stage="threat_intelligence",
                            message=(
                                "Threat intelligence analysis failed; "
                                "the factor was marked UNKNOWN."
                            ),
                            activity_id=activity.activity_id,
                        )
                    )

            try:
                risk_assessment = self.risk_engine.assess(
                    activity,
                    threat_intel_factor=threat_intel_factor,
                )
            except RiskAssessmentError as exc:
                risk_assessment = None
                errors.append(
                    PipelineError(
                        stage="risk_assessment",
                        message=str(exc),
                        activity_id=activity.activity_id,
                    )
                )

            analyses.append(
                ActivityAnalysis(
                    activity=activity,
                    threat_intel_factor=threat_intel_factor,
                    risk_assessment=risk_assessment,
                    errors=errors,
                )
            )

        return PipelineResult(
            input_event_count=len(event_list),
            findings=findings,
            activities=analyses,
            events=event_list,
        )
