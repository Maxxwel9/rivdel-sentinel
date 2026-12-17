from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sentinel.models import (
    DetectionCategory,
    DetectionFinding,
    DetectionSeverity,
    EventSource,
    EventType,
    NormalizedEvent,
)


@dataclass(frozen=True)
class BehavioralDetectionConfig:
    """Thresholds for multi-event behavioral detection."""

    window_seconds: int = 60
    port_scan_threshold: int = 10
    host_scan_threshold: int = 10
    connection_failure_threshold: int = 5
    high_severity_multiplier: int = 2

    def __post_init__(self) -> None:
        if self.window_seconds <= 0:
            raise ValueError("window_seconds must be positive")

        if self.high_severity_multiplier < 2:
            raise ValueError("high_severity_multiplier must be at least 2")

        for name in (
            "port_scan_threshold",
            "host_scan_threshold",
            "connection_failure_threshold",
        ):
            if getattr(self, name) < 2:
                raise ValueError(f"{name} must be at least 2")


class BehavioralDetector:
    """Detects suspicious patterns across multiple Zeek connections."""

    FAILED_CONNECTION_STATES = frozenset(
        {"S0", "REJ", "RSTO", "RSTR"}
    )

    def __init__(
        self,
        config: BehavioralDetectionConfig | None = None,
    ) -> None:
        self.config = config or BehavioralDetectionConfig()

    def detect(
        self,
        events: Iterable[NormalizedEvent],
    ) -> list[DetectionFinding]:
        connections = [
            event
            for event in events
            if event.source == EventSource.ZEEK
            and event.event_type == EventType.NETWORK_CONNECTION
            and event.src_ip is not None
            and event.dst_ip is not None
        ]

        if not connections:
            return []

        findings: list[DetectionFinding] = []
        findings.extend(self._detect_port_scans(connections))
        findings.extend(self._detect_host_scans(connections))
        findings.extend(self._detect_connection_failures(connections))

        return findings

    def _detect_port_scans(
        self,
        events: list[NormalizedEvent],
    ) -> list[DetectionFinding]:
        groups: dict[tuple[str, str], list[NormalizedEvent]] = defaultdict(list)

        for event in events:
            if event.dst_port is None:
                continue

            key = (str(event.src_ip), str(event.dst_ip))
            groups[key].append(event)

        findings: list[DetectionFinding] = []

        for (source_ip, target_ip), group in groups.items():
            for window in self._qualifying_windows(
                group,
                threshold=self.config.port_scan_threshold,
                measure=lambda candidate: len({
                    event.dst_port
                    for event in candidate
                    if event.dst_port is not None
                }),
            ):
                ports = sorted(
                    {
                        event.dst_port
                        for event in window
                        if event.dst_port is not None
                    }
                )

                if len(ports) < self.config.port_scan_threshold:
                    continue

                findings.append(
                    self._build_finding(
                        rule_id="BEHAVIOR-PORT-SCAN",
                        rule_name="Possible port scan",
                        title="Possible port scanning activity",
                        description=(
                            "One source contacted multiple destination ports "
                            "on the same host within a short time window."
                        ),
                        events=window,
                        severity=self._severity(
                            len(ports),
                            self.config.port_scan_threshold,
                        ),
                        confidence=self._confidence(
                            len(ports),
                            self.config.port_scan_threshold,
                        ),
                        matched_conditions=[
                            "source IP is consistent",
                            "destination IP is consistent",
                            (
                                "unique destination ports >= "
                                f"{self.config.port_scan_threshold}"
                            ),
                            (
                                f"time window <= "
                                f"{self.config.window_seconds} seconds"
                            ),
                        ],
                        evidence={
                            "source_ip": source_ip,
                            "target_ip": target_ip,
                            "unique_destination_ports": len(ports),
                            "destination_ports": ports,
                        },
                    )
                )

        return findings

    def _detect_host_scans(
        self,
        events: list[NormalizedEvent],
    ) -> list[DetectionFinding]:
        groups: dict[tuple[str, int], list[NormalizedEvent]] = defaultdict(list)

        for event in events:
            if event.dst_port is None:
                continue

            key = (str(event.src_ip), event.dst_port)
            groups[key].append(event)

        findings: list[DetectionFinding] = []

        for (source_ip, destination_port), group in groups.items():
            for window in self._qualifying_windows(
                group,
                threshold=self.config.host_scan_threshold,
                measure=lambda candidate: len({
                    str(event.dst_ip)
                    for event in candidate
                    if event.dst_ip is not None
                }),
            ):
                hosts = sorted(
                    {
                        str(event.dst_ip)
                        for event in window
                        if event.dst_ip is not None
                    }
                )

                if len(hosts) < self.config.host_scan_threshold:
                    continue

                findings.append(
                    self._build_finding(
                        rule_id="BEHAVIOR-HOST-SCAN",
                        rule_name="Possible host scan",
                        title="Possible host scanning activity",
                        description=(
                            "One source contacted multiple destination hosts "
                            "on the same port within a short time window."
                        ),
                        events=window,
                        severity=self._severity(
                            len(hosts),
                            self.config.host_scan_threshold,
                        ),
                        confidence=self._confidence(
                            len(hosts),
                            self.config.host_scan_threshold,
                        ),
                        matched_conditions=[
                            "source IP is consistent",
                            "destination port is consistent",
                            (
                                "unique destination hosts >= "
                                f"{self.config.host_scan_threshold}"
                            ),
                            (
                                f"time window <= "
                                f"{self.config.window_seconds} seconds"
                            ),
                        ],
                        evidence={
                            "source_ip": source_ip,
                            "destination_port": destination_port,
                            "unique_destination_hosts": len(hosts),
                            "destination_hosts": hosts,
                        },
                    )
                )

        return findings

    def _detect_connection_failures(
        self,
        events: list[NormalizedEvent],
    ) -> list[DetectionFinding]:
        groups: dict[tuple[str, str], list[NormalizedEvent]] = defaultdict(list)

        for event in events:
            state = self._connection_state(event)

            if state not in self.FAILED_CONNECTION_STATES:
                continue

            key = (str(event.src_ip), str(event.dst_ip))
            groups[key].append(event)

        findings: list[DetectionFinding] = []

        for (source_ip, target_ip), group in groups.items():
            for window in self._qualifying_windows(
                group,
                threshold=self.config.connection_failure_threshold,
                measure=len,
            ):
                states = [
                    self._connection_state(event)
                    for event in window
                ]

                findings.append(
                    self._build_finding(
                        rule_id="BEHAVIOR-CONNECTION-FAILURES",
                        rule_name="Repeated connection failures",
                        title="Repeated failed connection attempts",
                        description=(
                            "Multiple unsuccessful connection attempts "
                            "were observed between the same source and target."
                        ),
                        events=window,
                        severity=self._severity(
                            len(window),
                            self.config.connection_failure_threshold,
                        ),
                        confidence=self._confidence(
                            len(window),
                            self.config.connection_failure_threshold,
                        ),
                        matched_conditions=[
                            "source IP is consistent",
                            "destination IP is consistent",
                            (
                                "failed connections >= "
                                f"{self.config.connection_failure_threshold}"
                            ),
                            (
                                f"time window <= "
                                f"{self.config.window_seconds} seconds"
                            ),
                        ],
                        evidence={
                            "source_ip": source_ip,
                            "target_ip": target_ip,
                            "failed_connections": len(window),
                            "connection_states": states,
                            "failed_states": sorted(set(states)),
                        },
                    )
                )

        return findings

    def _qualifying_windows(
        self,
        events: list[NormalizedEvent],
        threshold: int,
        measure: Callable[[list[NormalizedEvent]], int],
    ) -> list[list[NormalizedEvent]]:
        """Find qualifying windows while suppressing overlapping detections."""
        ordered = sorted(events, key=lambda event: event.observed_at)
        windows: list[list[NormalizedEvent]] = []
        delta = timedelta(seconds=self.config.window_seconds)
        start_index = 0

        while start_index < len(ordered):
            start_time = ordered[start_index].observed_at
            end_index = start_index + 1

            while (
                end_index < len(ordered)
                and ordered[end_index].observed_at - start_time <= delta
            ):
                end_index += 1

            candidate = ordered[start_index:end_index]

            if measure(candidate) >= threshold:
                windows.append(candidate)
                # The next search starts after this qualifying burst.
                start_index = end_index
            else:
                # Move the start forward to catch patterns crossing a boundary.
                start_index += 1

        return windows

    @staticmethod
    def _connection_state(event: NormalizedEvent) -> str | None:
        zeek_metadata = event.metadata.get("zeek", {})

        if not isinstance(zeek_metadata, dict):
            zeek_metadata = {}

        state: Any = zeek_metadata.get(
            "conn_state",
            event.metadata.get("conn_state"),
        )

        if not isinstance(state, str):
            return None

        return state.strip().upper()

    def _severity(
        self,
        count: int,
        threshold: int,
    ) -> DetectionSeverity:
        if count >= threshold * self.config.high_severity_multiplier:
            return DetectionSeverity.HIGH

        return DetectionSeverity.MEDIUM

    @staticmethod
    def _confidence(count: int, threshold: int) -> float:
        return round(min(0.95, 0.5 + count / (threshold * 2)), 2)

    @staticmethod
    def _build_finding(
        *,
        rule_id: str,
        rule_name: str,
        title: str,
        description: str,
        events: list[NormalizedEvent],
        severity: DetectionSeverity,
        confidence: float,
        matched_conditions: list[str],
        evidence: dict[str, Any],
    ) -> DetectionFinding:
        ordered = sorted(events, key=lambda event: event.observed_at)
        first_event = ordered[0]
        last_event = ordered[-1]

        complete_evidence = {
            **evidence,
            "event_count": len(ordered),
            "event_ids": [str(event.event_id) for event in ordered],
            "first_seen": first_event.observed_at.isoformat(),
            "last_seen": last_event.observed_at.isoformat(),
            "duration_seconds": round(
                (last_event.observed_at - first_event.observed_at).total_seconds(),
                3,
            ),
            "window_seconds": (
                last_event.observed_at - first_event.observed_at
            ).total_seconds(),
        }

        return DetectionFinding(
            event_id=last_event.event_id,
            event_source=last_event.source,
            rule_id=rule_id,
            rule_name=rule_name,
            category=DetectionCategory.NETWORK_BEHAVIOR,
            severity=severity,
            title=title,
            description=description,
            confidence=confidence,
            evidence=complete_evidence,
            matched_conditions=matched_conditions,
            detected_at=datetime.now(UTC),
        )
