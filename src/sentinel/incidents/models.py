from datetime import UTC, datetime
from enum import StrEnum
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from sentinel.risk.models import RiskAssessment


class IncidentStatus(StrEnum):
    NEW = "new"
    ACKNOWLEDGED = "acknowledged"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class IncidentStatusChange(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    from_status: IncidentStatus | None = None
    to_status: IncidentStatus
    changed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    actor: str
    reason: str | None = None

    @field_validator("actor")
    @classmethod
    def validate_actor(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Actor cannot be empty")
        return value

    @field_validator("reason")
    @classmethod
    def validate_reason(cls, value: str | None) -> str | None:
        if value is not None:
            value = value.strip()
            if not value:
                raise ValueError("Reason cannot be empty")
        return value

    @field_validator("changed_at")
    @classmethod
    def validate_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Datetime must include timezone information")
        return value


class Incident(BaseModel):
    """Incident with an immutable-in-time risk assessment snapshot."""

    model_config = ConfigDict(
        extra="forbid",
        validate_assignment=True,
    )

    incident_id: UUID = Field(default_factory=uuid4)
    activity_id: UUID
    event_ids: list[UUID] = Field(min_length=2)
    finding_ids: list[UUID] = Field(default_factory=list)

    risk_assessment: RiskAssessment

    status: IncidentStatus = IncidentStatus.NEW
    status_history: list[IncidentStatusChange] = Field(min_length=1)

    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @model_validator(mode="after")
    def validate_incident(self) -> "Incident":
        if len(self.event_ids) != len(set(self.event_ids)):
            raise ValueError("Incident cannot contain duplicate event IDs")

        if len(self.finding_ids) != len(set(self.finding_ids)):
            raise ValueError("Incident cannot contain duplicate finding IDs")

        if self.risk_assessment.activity_id != self.activity_id:
            raise ValueError(
                "Risk assessment activity ID must match incident activity ID"
            )

        if self.status_history[-1].to_status != self.status:
            raise ValueError(
                "Last status history entry must match current incident status"
            )

        for value in (self.created_at, self.updated_at):
            if value.tzinfo is None or value.utcoffset() is None:
                raise ValueError(
                    "Incident datetimes must include timezone information"
                )

        if self.updated_at < self.created_at:
            raise ValueError("Updated time cannot precede creation time")

        return self
