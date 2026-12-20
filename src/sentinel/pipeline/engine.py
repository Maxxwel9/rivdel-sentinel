import asyncio
from collections.abc import Iterable
from uuid import UUID

from sentinel.correlation import CorrelationEngine, attach_findings
from sentinel.detection import DetectionEngine
from sentinel.models import (
    BehavioralActivity,
    CorrelatedActivity,
    DetectionCategory,
    DetectionFinding,
    EventSource,
    NormalizedEvent,
)
from sentinel.models.software import SoftwareObservation
from sentinel.pipeline.models import (
    ActivityAnalysis,
    AnalyzableActivity,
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
from sentinel.vulnerability_intel.analyzer import VulnerabilityAnalyzer
from sentinel.vulnerability_intel.vulners import VulnersClient


def _finding_event_ids(finding: DetectionFinding) -> set[UUID]:
    """Return all event IDs represented by a finding."""
    event_ids = {finding.event_id}
    evidence_ids = finding.evidence.get("event_ids", [])

    if isinstance(evidence_ids, (list, tuple, set)):
        for value in evidence_ids:
            try:
                event_ids.add(UUID(str(value)))
            except (TypeError, ValueError, AttributeError):
                continue

    return event_ids


def _is_behavioral_finding(finding: DetectionFinding) -> bool:
    return (
        finding.event_source == EventSource.ZEEK
        and finding.category == DetectionCategory.NETWORK_BEHAVIOR
    )


def _group_behavioral_findings(
    findings: Iterable[DetectionFinding],
) -> list[list[DetectionFinding]]:
    """Build connected components using overlapping event ID sets."""
    components: list[tuple[set[UUID], list[DetectionFinding]]] = []

    seen_finding_ids: set[UUID] = set()

    for finding in findings:
        if finding.finding_id in seen_finding_ids:
            continue

        seen_finding_ids.add(finding.finding_id)
        event_ids = _finding_event_ids(finding)

        matching_indexes = [
            index
            for index, (component_ids, _) in enumerate(components)
            if component_ids.intersection(event_ids)
        ]

        if not matching_indexes:
            components.append((event_ids, [finding]))
            continue

        first_index = matching_indexes[0]
        merged_ids = set(event_ids)
        merged_findings = [finding]

        for index in reversed(matching_indexes):
            component_ids, component_findings = components.pop(index)
            merged_ids.update(component_ids)
            merged_findings.extend(component_findings)

        components.insert(
            min(first_index, len(components)),
            (merged_ids, merged_findings),
        )

    return [component_findings for _, component_findings in components]


def _build_activity_set(
    events: list[NormalizedEvent],
    findings: list[DetectionFinding],
    correlated_activities: list[CorrelatedActivity],
) -> list[AnalyzableActivity]:
    """Assign each behavioral finding to one activity at most."""
    event_by_id = {event.event_id: event for event in events}

    correlated_event_ids = [
        {event.event_id for event in activity.events} for activity in correlated_activities
    ]

    ordinary_findings = [finding for finding in findings if not _is_behavioral_finding(finding)]

    enriched_correlations = attach_findings(
        correlated_activities,
        ordinary_findings,
    )

    findings_by_correlation: dict[int, dict[UUID, DetectionFinding]] = {
        index: {finding.finding_id: finding for finding in activity.findings}
        for index, activity in enumerate(enriched_correlations)
    }

    behavioral_activities: list[BehavioralActivity] = []

    for group in _group_behavioral_findings(
        finding for finding in findings if _is_behavioral_finding(finding)
    ):
        group_event_ids = set().union(*(_finding_event_ids(finding) for finding in group))

        available_event_ids = group_event_ids.intersection(event_by_id)

        # A standalone behavioral activity needs at least two actual events.
        # Every finding's primary event must also be present.
        # Events from multiple correlations must not be merged into a
        # separate behavioral activity.
        overlapping_correlations = [
            activity_event_ids.intersection(available_event_ids)
            for activity_event_ids in correlated_event_ids
            if activity_event_ids.intersection(available_event_ids)
        ]

        can_build_standalone = (
            len(available_event_ids) >= 2
            and all(finding.event_id in available_event_ids for finding in group)
            and len(overlapping_correlations) <= 1
        )

        owners = [
            index
            for index, activity_event_ids in enumerate(correlated_event_ids)
            if available_event_ids and available_event_ids.issubset(activity_event_ids)
        ]

        if len(owners) == 1:
            owner_index = owners[0]

            for finding in group:
                findings_by_correlation[owner_index].setdefault(
                    finding.finding_id,
                    finding,
                )

            continue

        if not can_build_standalone:
            # Keep the findings in PipelineResult.findings, but do not
            # manufacture an incomplete activity or attach them ambiguously.
            continue

        activity_events = sorted(
            (event_by_id[event_id] for event_id in available_event_ids),
            key=lambda event: (event.observed_at, str(event.event_id)),
        )

        match_reasons = sorted({f"Behavioral detection: {finding.rule_id}" for finding in group})

        behavioral_activities.append(
            BehavioralActivity(
                events=activity_events,
                findings=group,
                match_reasons=match_reasons,
            )
        )

    result: list[AnalyzableActivity] = []

    for index, activity in enumerate(enriched_correlations):
        result.append(
            activity.model_copy(update={"findings": list(findings_by_correlation[index].values())})
        )

    result.extend(behavioral_activities)
    return result


class AnalysisPipeline:
    def __init__(
        self,
        detection_engine: DetectionEngine,
        correlation_engine: CorrelationEngine,
        risk_engine: RiskEngine,
        threat_intel_analyzer: ThreatIntelAnalyzer | None = None,
        vulners_client: VulnersClient | None = None,
        vulnerability_analyzer: VulnerabilityAnalyzer | None = None,
    ) -> None:
        self.detection_engine = detection_engine
        self.correlation_engine = correlation_engine
        self.risk_engine = risk_engine
        self.threat_intel_analyzer = threat_intel_analyzer
        self.vulners_client = vulners_client
        self.vulnerability_analyzer = vulnerability_analyzer or VulnerabilityAnalyzer()

    async def analyze(
        self,
        events: Iterable[NormalizedEvent],
        software_observations: Iterable[SoftwareObservation] = (),
    ) -> PipelineResult:
        event_list = list(events)
        software_list = list(software_observations)
        vulnerability_audits = []

        if self.vulners_client is not None and software_list:
            vulnerability_audits = await asyncio.gather(
                *(self.vulners_client.audit_software(observation) for observation in software_list)
            )

        vulnerability_assessments = self.vulnerability_analyzer.analyze(
            software_list,
            vulnerability_audits,
        )

        findings = self.detection_engine.detect(event_list)

        correlated_activities = self.correlation_engine.correlate(event_list)

        activities = _build_activity_set(
            events=event_list,
            findings=findings,
            correlated_activities=correlated_activities,
        )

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
                    threat_intel_factor = await self.threat_intel_analyzer.analyze(activity)
                except Exception:
                    threat_intel_factor = RiskFactorInput(
                        factor=RiskFactor.THREAT_INTELLIGENCE,
                        score=None,
                        status=RiskFactorStatus.UNKNOWN,
                        explanation=(
                            "Threat intelligence analysis failed; the factor is marked UNKNOWN."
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
            software_observations=software_list,
            vulnerability_audits=list(vulnerability_audits),
            vulnerability_assessments=vulnerability_assessments,
        )
