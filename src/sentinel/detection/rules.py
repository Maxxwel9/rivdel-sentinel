
import tomllib
from pathlib import Path

from pydantic import BaseModel, ConfigDict, ValidationError, field_validator

from sentinel.models import (
    DetectionCategory,
    DetectionSeverity,
    EventSource,
    EventType,
)


class RuleConfigError(ValueError):
    """Raised when detection rules cannot be loaded or validated."""


class DetectionRule(BaseModel):
    """Declarative detection rule supported by the Detection Engine."""

    model_config = ConfigDict(
        extra="forbid",
        use_enum_values=True,
    )

    rule_id: str
    name: str
    description: str

    source: EventSource
    event_type: EventType

    category: DetectionCategory
    enabled: bool = True

    # Maps source event severity to finding severity.
    severity_map: dict[int, DetectionSeverity]

    require_signature: bool = False

    @field_validator("rule_id", "name", "description")
    @classmethod
    def validate_non_empty_strings(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Rule fields cannot be empty")
        return value

    @field_validator("severity_map")
    @classmethod
    def validate_severity_map(
        cls,
        value: dict[int, DetectionSeverity],
    ) -> dict[int, DetectionSeverity]:
        if not value:
            raise ValueError("severity_map cannot be empty")

        if any(key < 1 for key in value):
            raise ValueError("Severity mapping keys must be positive")

        return value


class RuleRegistry:
    """Stores and loads validated detection rules."""

    def __init__(self, rules: list[DetectionRule]) -> None:
        rule_ids = [rule.rule_id for rule in rules]

        if len(rule_ids) != len(set(rule_ids)):
            raise RuleConfigError("Duplicate detection rule IDs")

        self._rules = tuple(rules)

    @property
    def rules(self) -> tuple[DetectionRule, ...]:
        return self._rules

    @classmethod
    def from_file(cls, path: str | Path) -> "RuleRegistry":
        file_path = Path(path)

        try:
            with file_path.open("rb") as file:
                data = tomllib.load(file)
        except OSError as exc:
            raise RuleConfigError(
                f"Cannot open rules file: {file_path}"
            ) from exc
        except tomllib.TOMLDecodeError as exc:
            raise RuleConfigError(
                f"Invalid TOML in rules file: {file_path}"
            ) from exc

        raw_rules = data.get("rules")

        if not isinstance(raw_rules, list):
            raise RuleConfigError(
                "Rules file must contain an array of [[rules]] sections"
            )

        try:
            rules = [
                DetectionRule.model_validate(raw_rule)
                for raw_rule in raw_rules
            ]
        except ValidationError as exc:
            raise RuleConfigError(
                f"Invalid detection rule configuration: {exc}"
            ) from exc

        try:
            return cls(rules)
        except RuleConfigError:
            raise
