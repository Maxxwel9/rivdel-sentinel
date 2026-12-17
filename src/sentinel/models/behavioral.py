from datetime import UTC, datetime
from typing import Literal
from uuid import UUID, uuid4

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

from sentinel.models.event import NormalizedEvent
from sentinel.models.finding import DetectionFinding


class BehavioralActivity(BaseModel):
    """A group of events associated with a detected behavioral pattern."""

    model_config = ConfigDict(
        extra="forbid",
        validate_assignment=True,
        use_enum_values=True,
    )

    activity_id: UUID = Field(default_factory=uuid4)
    activity_type: Literal["behavioral"] = "behavioral"

    events: list[NormalizedEvent] = Field(min_length=2)
    findings: list[DetectionFinding] = Field(min_length=1)

    match_reasons: list[str] = Field(min_length=1)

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
            raise ValueError(
                "Behavioral activity cannot contain duplicate events"
            )

        return value

    @field_validator("findings")
    @classmethod
    def validate_unique_findings(
        cls,
        value: list[DetectionFinding],
    ) -> list[DetectionFinding]:
        finding_ids = [finding.finding_id for finding in value]

        if len(finding_ids) != len(set(finding_ids)):
            raise ValueError(
                "Behavioral activity cannot contain duplicate findings"
            )

        return value

    @field_validator("match_reasons")
    @classmethod
    def validate_match_reasons(
        cls,
        value: list[str],
    ) -> list[str]:
        normalized = [reason.strip() for reason in value]

        if any(not reason for reason in normalized):
            raise ValueError(
                "Match reasons cannot contain empty strings"
            )

        return normalized

    @field_validator("created_at")
    @classmethod
    def validate_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError(
                "Datetime must include timezone information"
            )

        return value

    @model_validator(mode="after")
    def validate_finding_event_references(self) -> "BehavioralActivity":
        event_ids = {event.event_id for event in self.events}

        for finding in self.findings:
            if finding.event_id not in event_ids:
                raise ValueError(
                    "Finding references an event outside this activity"
                )

        return self

    @property
    def time_delta_seconds(self) -> float:
        """Return the time span covered by this behavioral activity."""

        timestamps = [
            event.observed_at
            for event in self.events
        ]

        return (
            max(timestamps) - min(timestamps)
        ).total_seconds()

    @property
    def pattern_ids(self) -> list[str]:
        """Return unique detection rule identifiers."""

        return sorted({
            finding.rule_id
            for finding in self.findings
        })
