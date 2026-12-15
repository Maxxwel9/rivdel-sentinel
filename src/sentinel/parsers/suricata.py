
import json
import logging
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from sentinel.models import (
    EventSource,
    EventType,
    NormalizedEvent,
    TransportProtocol,
)
from sentinel.parsers.exceptions import EventParseError

logger = logging.getLogger(__name__)





EVENT_TYPE_MAP = {
    "alert": EventType.ALERT,
    "flow": EventType.NETWORK_CONNECTION,
    "dns": EventType.DNS,
    "http": EventType.HTTP,
    "tls": EventType.TLS,
}

TRANSPORT_PROTOCOL_MAP = {
    "tcp": TransportProtocol.TCP,
    "udp": TransportProtocol.UDP,
    "icmp": TransportProtocol.ICMP,
    "icmpv6": TransportProtocol.ICMPV6,
}


def _parse_timestamp(value: Any) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise EventParseError("Missing or invalid timestamp")

    try:
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise EventParseError(f"Invalid timestamp: {value}") from exc

    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise EventParseError("Timestamp must include timezone information")

    return timestamp.astimezone(UTC)


def _optional_int(value: Any, field_name: str) -> int | None:
    if value is None:
        return None

    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise EventParseError(f"Invalid integer field: {field_name}") from exc


def _optional_float(value: Any, field_name: str) -> float | None:
    if value is None:
        return None

    try:
        return float(value)
    except (TypeError, ValueError) as exc:
        raise EventParseError(f"Invalid numeric field: {field_name}") from exc


def parse_suricata_line(line: str) -> NormalizedEvent | None:
    """Parse one Suricata EVE JSON line.

    Returns None for unsupported event types.
    Raises EventParseError for malformed or invalid supported events.
    """
    try:
        raw = json.loads(line)
    except (json.JSONDecodeError, TypeError) as exc:
        raise EventParseError("Invalid JSON") from exc

    if not isinstance(raw, dict):
        raise EventParseError("EVE record must be a JSON object")

    raw_event_type = raw.get("event_type")

    if not isinstance(raw_event_type, str):
        raise EventParseError("Missing or invalid event_type")

    event_type = EVENT_TYPE_MAP.get(raw_event_type)

    if event_type is None:
        return None

    observed_at = _parse_timestamp(raw.get("timestamp"))

    alert = raw.get("alert") or {}
    flow = raw.get("flow") or {}

    if not isinstance(alert, dict) or not isinstance(flow, dict):
        raise EventParseError("Invalid alert or flow object")

    protocol_name = raw.get("proto")
    transport_protocol = None

    if isinstance(protocol_name, str):
        transport_protocol = TRANSPORT_PROTOCOL_MAP.get(
            protocol_name.lower(),
            TransportProtocol.OTHER,
        )

    severity = None
    if raw_event_type == "alert":
        severity = _optional_int(alert.get("severity"), "alert.severity")

    bytes_total = None
    packets_total = None
    duration_seconds = None

    if raw_event_type == "flow":
        bytes_to_server = _optional_int(
            flow.get("bytes_toserver"), "flow.bytes_toserver"
        )
        bytes_to_client = _optional_int(
            flow.get("bytes_toclient"), "flow.bytes_toclient"
        )
        packets_to_server = _optional_int(
            flow.get("pkts_toserver"), "flow.pkts_toserver"
        )
        packets_to_client = _optional_int(
            flow.get("pkts_toclient"), "flow.pkts_toclient"
        )

        if bytes_to_server is not None or bytes_to_client is not None:
            bytes_total = (bytes_to_server or 0) + (bytes_to_client or 0)

        if packets_to_server is not None or packets_to_client is not None:
            packets_total = (packets_to_server or 0) + (packets_to_client or 0)

        duration_seconds = _optional_float(
            flow.get("age"), "flow.age"
        )

    metadata: dict[str, Any] = {
        "suricata_event_type": raw_event_type,
    }

    for key in ("alert", "dns", "http", "tls", "flow"):
        value = raw.get(key)
        if isinstance(value, dict):
            metadata[key] = value

    if "app_proto" in raw:
        metadata["app_proto"] = raw["app_proto"]

    try:
        return NormalizedEvent(
            source=EventSource.SURICATA,
            event_type=event_type,
            observed_at=observed_at,
            sensor=str(raw.get("host") or "unknown"),
            source_event_id=str(raw["event_id"]) if raw.get("event_id") is not None else None,
            source_flow_id=str(raw["flow_id"]) if raw.get("flow_id") is not None else None,
            community_id=raw.get("community_id"),
            src_ip=raw.get("src_ip"),
            dst_ip=raw.get("dest_ip"),
            src_port=raw.get("src_port"),
            dst_port=raw.get("dest_port"),
            transport_protocol=transport_protocol,
            app_protocol=raw.get("app_proto"),
            signature=alert.get("signature"),
            category=alert.get("category"),
            severity=severity,
            duration_seconds=duration_seconds,
            bytes_total=bytes_total,
            packets_total=packets_total,
            metadata=metadata,
        )
    except ValidationError as exc:
        raise EventParseError(f"Invalid Suricata event: {exc}") from exc


def parse_suricata_file(
    path: str | Path,
    *,
    strict: bool = False,
) -> Iterator[NormalizedEvent]:
    """Read an EVE JSON file and yield successfully parsed events.

    In non-strict mode malformed records are logged and skipped.
    In strict mode the first malformed record raises EventParseError.
    """
    file_path = Path(path)

    try:
        file_handle = file_path.open("r", encoding="utf-8")
    except OSError as exc:
        raise EventParseError(f"Cannot open EVE file: {file_path}") from exc

    with file_handle:
        for line_number, line in enumerate(file_handle, start=1):
            if not line.strip():
                continue

            try:
                event = parse_suricata_line(line)
            except EventParseError as exc:
                message = f"{file_path}:{line_number}: {exc}"

                if strict:
                    raise EventParseError(message) from exc

                logger.warning(message)
                continue

            if event is not None:
                yield event

