from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    field_validator,
)


class SoftwareObservation(BaseModel):
    """Software inventory observation collected by a network sensor."""

    model_config = ConfigDict(
        extra="forbid",
        validate_assignment=True,
    )

    observation_id: UUID = Field(default_factory=uuid4)

    observed_at: datetime
    host: IPvAnyAddress
    host_port: int | None = Field(default=None, ge=0, le=65535)

    software_type: str
    name: str

    version: str | None = None
    unparsed_version: str | None = None

    sensor: str = "zeek"
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("observed_at")
    @classmethod
    def validate_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Datetime must include timezone information")

        return value.astimezone(UTC)

    @field_validator("software_type", "name", "sensor")
    @classmethod
    def validate_non_empty_strings(cls, value: str) -> str:
        value = value.strip()

        if not value:
            raise ValueError("Value cannot be empty")

        return value

    @field_validator("version", "unparsed_version")
    @classmethod
    def normalize_optional_version(cls, value: str | None) -> str | None:
        if value is None:
            return None

        value = value.strip()
        return value or None
