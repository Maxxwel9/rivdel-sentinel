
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

from sentinel.models.enums import (
    EventDirection,
    EventSource,
    EventType,
    TransportProtocol,
)


class NormalizedEvent(BaseModel):
    """Unified event representation for all supported data sources."""

    model_config = ConfigDict(
        extra="forbid",
        validate_assignment=True,
        use_enum_values=True,
    )

    event_id: UUID = Field(default_factory=uuid4)

    source: EventSource
    event_type: EventType

    observed_at: datetime
    ingested_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC)
    )

    sensor: str = "unknown"
    source_event_id: str | None = None
    source_flow_id: str | None = None
    community_id: str | None = None

    direction: EventDirection = EventDirection.UNKNOWN

    src_ip: IPvAnyAddress | None = None
    dst_ip: IPvAnyAddress | None = None

    src_port: int | None = Field(default=None, ge=0, le=65535)
    dst_port: int | None = Field(default=None, ge=0, le=65535)

    transport_protocol: TransportProtocol | None = None
    app_protocol: str | None = None

    signature: str | None = None
    category: str | None = None
    severity: int | None = Field(default=None, ge=1, le=3)

    duration_seconds: float | None = Field(default=None, ge=0)
    bytes_total: int | None = Field(default=None, ge=0)
    packets_total: int | None = Field(default=None, ge=0)

    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("observed_at", "ingested_at")
    @classmethod
    def validate_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Datetime must include timezone information")

        return value

    @field_validator("sensor")
    @classmethod
    def validate_sensor(cls, value: str) -> str:
        value = value.strip()

        if not value:
            raise ValueError("Sensor name cannot be empty")

        return value

