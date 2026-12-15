from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from sentinel.models.enums import (
    DetectionCategory,
    DetectionSeverity,
    EventSource,
)


class DetectionFinding(BaseModel):
    """A single explainable detection result linked to a source event."""

    model_config = ConfigDict(
        extra="forbid",
        validate_assignment=True,
        use_enum_values=True,
    )

    finding_id: UUID = Field(default_factory=uuid4)

    event_id: UUID
    event_source: EventSource

    rule_id: str
    rule_name: str

    category: DetectionCategory
    severity: DetectionSeverity

    title: str
    description: str

    confidence: float = Field(default=1.0, ge=0.0, le=1.0)

    evidence: dict[str, Any] = Field(default_factory=dict)
    matched_conditions: list[str] = Field(default_factory=list)

    detected_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC)
    )

    @field_validator("detected_at")
    @classmethod
    def validate_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Datetime must include timezone information")

        return value

    @field_validator("rule_id", "rule_name", "title", "description")
    @classmethod
    def validate_non_empty_strings(cls, value: str) -> str:
        value = value.strip()

        if not value:
            raise ValueError("Field cannot be empty")

        return value
