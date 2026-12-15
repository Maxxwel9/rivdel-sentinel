from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from sentinel.risk.models import (
    RiskAssessment,
    RiskFactor,
    RiskFactorInput,
    RiskFactorResult,
    RiskFactorStatus,
    RiskLevel,
)


class RiskScoringConfig(BaseModel):
    """Configurable weights and thresholds for network risk scoring."""

    model_config = ConfigDict(extra="forbid")

    weights: dict[RiskFactor, float] = Field(
        default_factory=lambda: {
            RiskFactor.SURICATA_SEVERITY: 0.35,
            RiskFactor.THREAT_INTELLIGENCE: 0.35,
            RiskFactor.ZEEK_BEHAVIOR: 0.20,
            RiskFactor.REPEAT_EVENTS: 0.10,
        }
    )

    medium_min: int = Field(default=25, ge=1, le=100)
    high_min: int = Field(default=50, ge=1, le=100)
    critical_min: int = Field(default=75, ge=1, le=100)

    @model_validator(mode="after")
    def validate_configuration(self) -> "RiskScoringConfig":
        expected = set(RiskFactor)
        actual = set(self.weights)

        if actual != expected:
            raise ValueError(
                "Weights must define every risk factor exactly once"
            )

        if any(weight <= 0 for weight in self.weights.values()):
            raise ValueError("Risk factor weights must be positive")

        if not self.medium_min < self.high_min < self.critical_min:
            raise ValueError(
                "Risk thresholds must satisfy medium < high < critical"
            )

        return self

    def get_level(self, score: float) -> RiskLevel:
        if score >= self.critical_min:
            return RiskLevel.CRITICAL
        if score >= self.high_min:
            return RiskLevel.HIGH
        if score >= self.medium_min:
            return RiskLevel.MEDIUM
        return RiskLevel.LOW


def calculate_risk(
    activity_id: UUID,
    factors: list[RiskFactorInput],
    config: RiskScoringConfig | None = None,
) -> RiskAssessment:
    """Calculate an explainable risk score from available factor inputs."""

    scoring_config = config or RiskScoringConfig()

    factor_names = [factor.factor for factor in factors]

    if len(factor_names) != len(set(factor_names)):
        raise ValueError("Duplicate risk factors are not allowed")

    if set(factor_names) != set(RiskFactor):
        raise ValueError(
            "Every risk factor must be supplied, including unknown factors"
        )

    total_weight = sum(scoring_config.weights.values())

    available = [
        factor
        for factor in factors
        if factor.status == RiskFactorStatus.AVAILABLE
    ]

    available_weight = sum(
        scoring_config.weights[factor.factor]
        for factor in available
    )

    if available_weight <= 0:
        raise ValueError("Cannot calculate risk without available factors")

    results: list[RiskFactorResult] = []
    weighted_score = 0.0

    for factor in factors:
        configured_weight = scoring_config.weights[factor.factor]

        if factor.status == RiskFactorStatus.AVAILABLE:
            normalized_weight = configured_weight / available_weight
            contribution = factor.score * normalized_weight
            weighted_score += contribution
        else:
            normalized_weight = 0.0
            contribution = 0.0

        results.append(
            RiskFactorResult(
                factor=factor.factor,
                score=factor.score,
                status=factor.status,
                weight=configured_weight,
                normalized_weight=round(normalized_weight, 6),
                contribution=round(contribution, 2),
                explanation=factor.explanation,
                evidence=factor.evidence,
            )
        )

    risk_score = round(weighted_score, 2)
    completeness = round(available_weight / total_weight, 4)

    return RiskAssessment(
        activity_id=activity_id,
        risk_score=risk_score,
        risk_level=scoring_config.get_level(risk_score),
        factors=results,
        data_completeness=completeness,
    )
