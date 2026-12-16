import ipaddress
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ThreatIntelStatus(StrEnum):
    """Outcome of a threat intelligence lookup."""

    CHECKED = "checked"
    NO_DATA = "no_data"
    UNKNOWN = "unknown"


class ThreatIntelResult(BaseModel):
    """Provider-independent result of checking an IP address."""

    model_config = ConfigDict(extra="forbid")

    ip_address: str
    provider: str = Field(min_length=1)

    status: ThreatIntelStatus

    confidence_score: int | None = Field(default=None, ge=0, le=100)
    total_reports: int | None = Field(default=None, ge=0)
    distinct_users: int | None = Field(default=None, ge=0)

    last_reported_at: datetime | None = None
    checked_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    max_age_days: int | None = Field(default=None, ge=1, le=365)

    evidence: dict[str, Any] = Field(default_factory=dict)

    error_code: str | None = None
    error_message: str | None = None

    @field_validator("ip_address")
    @classmethod
    def normalize_ip_address(cls, value: str) -> str:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError as exc:
            raise ValueError("Invalid IP address") from exc

    @field_validator("provider", "error_code", "error_message")
    @classmethod
    def validate_nonempty_strings(cls, value: str | None) -> str | None:
        if value is not None and not value.strip():
            raise ValueError("String value cannot be empty")
        return value

    @field_validator("checked_at", "last_reported_at")
    @classmethod
    def validate_timezone(
        cls,
        value: datetime | None,
    ) -> datetime | None:
        if value is not None and (
            value.tzinfo is None or value.utcoffset() is None
        ):
            raise ValueError("Datetime must include timezone information")
        return value

    def model_post_init(self, __context: Any) -> None:
        if self.status == ThreatIntelStatus.CHECKED:
            if self.confidence_score is None:
                raise ValueError(
                    "Checked result must include a confidence score"
                )

        elif self.confidence_score is not None:
            raise ValueError(
                "Only checked results may include a confidence score"
            )

        if self.status != ThreatIntelStatus.UNKNOWN:
            if self.error_code is not None or self.error_message is not None:
                raise ValueError(
                    "Error details are only valid for unknown results"
                )
