from datetime import UTC, datetime
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from sentinel.models.enums import CorrelationMethod
from sentinel.models.event import NormalizedEvent
from sentinel.models.finding import DetectionFinding


class CorrelatedActivity(BaseModel):
    """A group of network events linked by explicit correlation evidence."""

    model_config = ConfigDict(
        extra="forbid",
        validate_assignment=True,
        use_enum_values=True,
    )

    activity_id: UUID = Field(default_factory=uuid4)

    events: list[NormalizedEvent] = Field(min_length=2)
    findings: list[DetectionFinding] = Field(default_factory=list)

    method: CorrelationMethod
    match_reasons: list[str] = Field(min_length=1)

    time_delta_seconds: float = Field(ge=0)
    correlation_window_seconds: int = Field(ge=1)

    created_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC)
    )

    @field_validator("events")
    @classmethod
    def validate_unique_events(
        cls,
        value: list[NormalizedEvent],
    ) -> list[NormalizedEvent]:
        event_ids = [event.event_id for event in value]

        if len(event_ids) != len(set(event_ids)):
            raise ValueError("Correlated activity cannot contain duplicate events")

        return value

    @field_validator("findings")
    @classmethod
    def validate_unique_findings(
        cls,
        value: list[DetectionFinding],
    ) -> list[DetectionFinding]:
        finding_ids = [finding.finding_id for finding in value]

        if len(finding_ids) != len(set(finding_ids)):
            raise ValueError("Correlated activity cannot contain duplicate findings")

        return value

    @model_validator(mode="after")
    def validate_finding_event_references(self) -> "CorrelatedActivity":
        event_ids = {event.event_id for event in self.events}

        for finding in self.findings:
            if finding.event_id not in event_ids:
                raise ValueError(
                    "Finding references an event outside this activity"
                )

        return self

    @field_validator("match_reasons")
    @classmethod
    def validate_match_reasons(
        cls,
        value: list[str],
    ) -> list[str]:
        normalized = [reason.strip() for reason in value]

        if any(not reason for reason in normalized):
            raise ValueError("Match reasons cannot contain empty strings")

        return normalized

    @field_validator("created_at")
    @classmethod
    def validate_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Datetime must include timezone information")

        return value
