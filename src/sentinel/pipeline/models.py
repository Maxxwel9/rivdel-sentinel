from dataclasses import dataclass, field
from uuid import UUID

from sentinel.models.behavioral import BehavioralActivity
from sentinel.models.correlation import CorrelatedActivity
from sentinel.models.event import NormalizedEvent
from sentinel.models.finding import DetectionFinding
from sentinel.models.software import SoftwareObservation
from sentinel.risk.models import RiskAssessment, RiskFactorInput
from sentinel.vulnerability_intel.assessment import VulnerabilityRiskAssessment
from sentinel.vulnerability_intel.models import VulnerabilityAuditResult

AnalyzableActivity = CorrelatedActivity | BehavioralActivity


@dataclass(slots=True)
class PipelineError:
    stage: str
    message: str
    activity_id: UUID | None = None


@dataclass(slots=True)
class ActivityAnalysis:
    activity: AnalyzableActivity
    threat_intel_factor: RiskFactorInput
    risk_assessment: RiskAssessment | None = None
    errors: list[PipelineError] = field(default_factory=list)


@dataclass(slots=True)
class PipelineResult:
    input_event_count: int
    findings: list[DetectionFinding]
    activities: list[ActivityAnalysis]
    events: list[NormalizedEvent] = field(default_factory=list)
    software_observations: list[SoftwareObservation] = field(default_factory=list)
    vulnerability_audits: list[VulnerabilityAuditResult] = field(default_factory=list)
    vulnerability_assessments: list[VulnerabilityRiskAssessment] = field(default_factory=list)

    @property
    def activity_count(self) -> int:
        return len(self.activities)

    @property
    def correlated_activity_count(self) -> int:
        return sum(isinstance(item.activity, CorrelatedActivity) for item in self.activities)

    @property
    def behavioral_activity_count(self) -> int:
        return sum(isinstance(item.activity, BehavioralActivity) for item in self.activities)

    @property
    def assessed_activity_count(self) -> int:
        return sum(item.risk_assessment is not None for item in self.activities)

    @property
    def unassessed_activity_count(self) -> int:
        return self.activity_count - self.assessed_activity_count

    @property
    def uncorrelated_event_count(self) -> int:
        analyzed_event_ids = {
            event.event_id for analysis in self.activities for event in analysis.activity.events
        }
        return sum(event.event_id not in analyzed_event_ids for event in self.events)
