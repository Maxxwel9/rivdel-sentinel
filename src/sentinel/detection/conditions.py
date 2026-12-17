from collections.abc import Mapping
from datetime import datetime
from enum import Enum, StrEnum
from ipaddress import IPv4Address, IPv6Address
from typing import Any

from pydantic import BaseModel, ConfigDict, field_validator

from sentinel.models import NormalizedEvent

_MISSING = object()


class ConditionOperator(StrEnum):
    EQUALS = "equals"
    NOT_EQUALS = "not_equals"
    CONTAINS = "contains"
    IN = "in"
    GT = "gt"
    GTE = "gte"
    LT = "lt"
    LTE = "lte"
    STARTSWITH = "startswith"
    ENDSWITH = "endswith"
    EXISTS = "exists"
    NOT_EXISTS = "not_exists"


class RuleCondition(BaseModel):
    """One declarative condition evaluated against an event."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    field: str
    operator: ConditionOperator
    value: Any = None

    @field_validator("field")
    @classmethod
    def validate_field(cls, value: str) -> str:
        value = value.strip()

        if not value:
            raise ValueError("Condition field cannot be empty")

        if any(not part for part in value.split(".")):
            raise ValueError("Condition field contains an empty path segment")

        return value


def _resolve_field(event: NormalizedEvent, field: str) -> Any:
    """Resolve an event attribute or a nested metadata field."""
    parts = field.split(".")

    if parts[0] == "metadata":
        current: Any = event.metadata
        parts = parts[1:]
    else:
        current = event

    if not parts:
        return current

    for part in parts:
        if isinstance(current, Mapping):
            if part not in current:
                return _MISSING
            current = current[part]
        elif isinstance(current, NormalizedEvent):
            if not hasattr(current, part):
                return _MISSING
            current = getattr(current, part)
        else:
            return _MISSING

    return current


def _normalize(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value

    if isinstance(value, (IPv4Address, IPv6Address)):
        return str(value)

    return value


def _serialize(value: Any) -> Any:
    """Convert condition values into JSON-friendly evidence."""
    if value is _MISSING:
        return None

    value = _normalize(value)

    if isinstance(value, datetime):
        return value.isoformat()

    if isinstance(value, Mapping):
        return {
            str(key): _serialize(item)
            for key, item in value.items()
        }

    if isinstance(value, (list, tuple, set)):
        return [_serialize(item) for item in value]

    if value is None or isinstance(value, (str, int, float, bool)):
        return value

    return str(value)


def evaluate_condition(
    event: NormalizedEvent,
    condition: RuleCondition,
) -> tuple[bool, Any]:
    """Evaluate one condition and return its result and actual value."""
    actual = _resolve_field(event, condition.field)
    operator = condition.operator
    expected = condition.value

    if operator == ConditionOperator.EXISTS:
        return actual is not _MISSING and actual is not None, actual

    if operator == ConditionOperator.NOT_EXISTS:
        return actual is _MISSING or actual is None, actual

    if actual is _MISSING or actual is None:
        return False, actual

    actual = _normalize(actual)
    expected = _normalize(expected)

    try:
        if operator == ConditionOperator.EQUALS:
            matched = actual == expected
        elif operator == ConditionOperator.NOT_EQUALS:
            matched = actual != expected
        elif operator == ConditionOperator.CONTAINS:
            if isinstance(actual, (str, list, tuple, set, dict)):
                matched = expected in actual
            else:
                matched = False
        elif operator == ConditionOperator.IN:
            if isinstance(expected, (list, tuple, set)):
                matched = actual in expected
            else:
                matched = False
        elif operator == ConditionOperator.GT:
            matched = actual > expected
        elif operator == ConditionOperator.GTE:
            matched = actual >= expected
        elif operator == ConditionOperator.LT:
            matched = actual < expected
        elif operator == ConditionOperator.LTE:
            matched = actual <= expected
        elif operator == ConditionOperator.STARTSWITH:
            matched = (
                isinstance(actual, str)
                and isinstance(expected, str)
                and actual.startswith(expected)
            )
        elif operator == ConditionOperator.ENDSWITH:
            matched = (
                isinstance(actual, str)
                and isinstance(expected, str)
                and actual.endswith(expected)
            )
        else:
            matched = False
    except (TypeError, ValueError):
        matched = False

    return matched, actual


def condition_evidence(
    condition: RuleCondition,
    actual: Any,
) -> dict[str, Any]:
    return {
        "field": condition.field,
        "operator": condition.operator.value,
        "expected": _serialize(condition.value),
        "actual": _serialize(actual),
    }
