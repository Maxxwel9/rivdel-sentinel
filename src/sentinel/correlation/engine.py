from collections.abc import Iterable

from sentinel.models import (
    CorrelatedActivity,
    CorrelationMethod,
    EventSource,
    EventType,
    NormalizedEvent,
)


class CorrelationEngine:
    """Correlate Suricata alerts with Zeek network connections."""

    def __init__(self, correlation_window_seconds: int = 300) -> None:
        if correlation_window_seconds < 1:
            raise ValueError("Correlation window must be at least 1 second")

        self.correlation_window_seconds = correlation_window_seconds

    @staticmethod
    def _network_tuple(event: NormalizedEvent) -> tuple | None:
        """Return the exact directional network tuple if it is complete."""
        values = (
            event.src_ip,
            event.dst_ip,
            event.src_port,
            event.dst_port,
            event.transport_protocol,
        )

        if any(value is None for value in values):
            return None

        return values

    def _is_supported_pair(
        self,
        first: NormalizedEvent,
        second: NormalizedEvent,
    ) -> tuple[NormalizedEvent, NormalizedEvent] | None:
        """Return (Suricata alert, Zeek connection) for a supported pair."""
        if (
            first.source == EventSource.SURICATA
            and first.event_type == EventType.ALERT
            and second.source == EventSource.ZEEK
            and second.event_type == EventType.NETWORK_CONNECTION
        ):
            return first, second

        if (
            second.source == EventSource.SURICATA
            and second.event_type == EventType.ALERT
            and first.source == EventSource.ZEEK
            and first.event_type == EventType.NETWORK_CONNECTION
        ):
            return second, first

        return None

    def correlate(
        self,
        events: Iterable[NormalizedEvent],
    ) -> list[CorrelatedActivity]:
        """Find supported event pairs using tuple and timestamp evidence."""
        event_list: list[NormalizedEvent] = []
        seen_event_ids = set()

        for event in events:
            if event.event_id in seen_event_ids:
                continue

            seen_event_ids.add(event.event_id)
            event_list.append(event)

        activities: list[CorrelatedActivity] = []

        for index, first in enumerate(event_list):
            for second in event_list[index + 1:]:
                pair = self._is_supported_pair(first, second)

                if pair is None:
                    continue

                alert, connection = pair

                alert_tuple = self._network_tuple(alert)
                connection_tuple = self._network_tuple(connection)

                if alert_tuple is None or connection_tuple is None:
                    continue

                if alert_tuple != connection_tuple:
                    continue

                if (
                    alert.community_id is not None
                    and connection.community_id is not None
                    and alert.community_id != connection.community_id
                ):
                    continue

                time_delta = abs(
                    (alert.observed_at - connection.observed_at).total_seconds()
                )

                if time_delta > self.correlation_window_seconds:
                    continue

                reasons = [
                    "Exact directional network tuple matched "
                    "(source/destination IP, ports and protocol)"
                ]

                if (
                    alert.community_id is not None
                    and connection.community_id is not None
                ):
                    method = CorrelationMethod.COMMUNITY_ID
                    reasons.append("Community ID matched across both sensors")
                else:
                    method = CorrelationMethod.NETWORK_TUPLE

                reasons.append(
                    f"Event timestamps differ by {time_delta:.3f} seconds"
                )

                activities.append(
                    CorrelatedActivity(
                        events=[alert, connection],
                        method=method,
                        match_reasons=reasons,
                        time_delta_seconds=time_delta,
                        correlation_window_seconds=self.correlation_window_seconds,
                    )
                )

        return activities
