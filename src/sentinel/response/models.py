from datetime import UTC, datetime
from enum import StrEnum
from uuid import UUID, uuid4

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)


class ResponseAction(StrEnum):
    LOG = "log"
    REVIEW = "review"
    NOTIFY = "notify"
    SIMULATED_BLOCK = "simulated_block"


class ResponseOutcome(StrEnum):
    APPLIED = "applied"
    BLOCKED = "blocked"
    ALREADY_BLOCKED = "already_blocked"
    SKIPPED_ALLOWLIST = "skipped_allowlist"
    NO_CANDIDATES = "no_candidates"
    REJECTED_INVALID_IP = "rejected_invalid_ip"
    REJECTED_NON_PUBLIC = "rejected_non_public"


class ResponseAuditEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    audit_id: UUID = Field(default_factory=uuid4)
    incident_id: UUID
    action: ResponseAction
    outcome: ResponseOutcome
    target: str | None = None
    actor: str
    reason: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("actor", "reason")
    @classmethod
    def validate_non_empty(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Field cannot be empty")
        return value

    @field_validator("target")
    @classmethod
    def validate_target(cls, value: str | None) -> str | None:
        if value is not None:
            value = value.strip()
            if not value:
                raise ValueError("Target cannot be empty")
        return value

    @field_validator("created_at")
    @classmethod
    def validate_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Datetime must include timezone information")
        return value


class ResponseResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    incident_id: UUID
    audit_entries: tuple[ResponseAuditEntry, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def validate_audit_entries(self) -> "ResponseResult":
        if any(
            entry.incident_id != self.incident_id
            for entry in self.audit_entries
        ):
            raise ValueError(
                "Every audit entry must belong to the response incident"
            )

        audit_ids = [entry.audit_id for entry in self.audit_entries]

        if len(audit_ids) != len(set(audit_ids)):
            raise ValueError("Duplicate audit IDs are not allowed")

        return self
