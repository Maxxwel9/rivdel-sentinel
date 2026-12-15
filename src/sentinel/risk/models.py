from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator


class RiskFactor(StrEnum):
    SURICATA_SEVERITY = "suricata_severity"
    THREAT_INTELLIGENCE = "threat_intelligence"
    ZEEK_BEHAVIOR = "zeek_behavior"
    REPEAT_EVENTS = "repeat_events"


class RiskLevel(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RiskFactorStatus(StrEnum):
    AVAILABLE = "available"
    UNKNOWN = "unknown"


class RiskFactorInput(BaseModel):
    """Raw input for one risk factor."""

    model_config = ConfigDict(extra="forbid")

    factor: RiskFactor
    score: float | None = Field(default=None, ge=0, le=100)
    status: RiskFactorStatus
    explanation: str
    evidence: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_score_status(self) -> "RiskFactorInput":
        if self.status == RiskFactorStatus.AVAILABLE and self.score is None:
            raise ValueError("Available factor must have a score")

        if self.status == RiskFactorStatus.UNKNOWN and self.score is not None:
            raise ValueError("Unknown factor cannot have a score")

        if not self.explanation.strip():
            raise ValueError("Factor explanation cannot be empty")

        return self


class RiskFactorResult(BaseModel):
    """Risk factor with its configured weight and calculated contribution."""

    model_config = ConfigDict(extra="forbid")

    factor: RiskFactor
    score: float | None = Field(default=None, ge=0, le=100)
    status: RiskFactorStatus
    weight: float = Field(ge=0, le=1)
    normalized_weight: float = Field(ge=0, le=1)
    contribution: float = Field(ge=0, le=100)
    explanation: str
    evidence: dict[str, Any] = Field(default_factory=dict)


class RiskAssessment(BaseModel):
    """Explainable network/IOC risk assessment for a correlated activity."""

    model_config = ConfigDict(extra="forbid")

    activity_id: UUID
    risk_score: float = Field(ge=0, le=100)
    risk_level: RiskLevel
    factors: list[RiskFactorResult] = Field(min_length=1)
    data_completeness: float = Field(ge=0, le=1)
    formula_version: str = "network-risk-v1"
    assessed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @model_validator(mode="after")
    def validate_assessment(self) -> "RiskAssessment":
        factor_names = [factor.factor for factor in self.factors]

        if len(factor_names) != len(set(factor_names)):
            raise ValueError("Risk assessment cannot contain duplicate factors")

        if self.assessed_at.tzinfo is None or self.assessed_at.utcoffset() is None:
            raise ValueError("Assessment datetime must include timezone information")

        if not self.formula_version.strip():
            raise ValueError("Formula version cannot be empty")

        return self
