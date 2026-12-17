from typing import Protocol
from uuid import UUID

from sentinel.models.event import NormalizedEvent
from sentinel.models.finding import DetectionFinding


class ActivityLike(Protocol):
    """Common structural contract for analyzable network activities."""

    activity_id: UUID
    events: list[NormalizedEvent]
    findings: list[DetectionFinding]
