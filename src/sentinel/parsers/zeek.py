import json
import logging
import math
import re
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


TRANSPORT_PROTOCOL_MAP = {
    "tcp": TransportProtocol.TCP,
    "udp": TransportProtocol.UDP,
    "icmp": TransportProtocol.ICMP,
    "icmp6": TransportProtocol.ICMPV6,
    "icmpv6": TransportProtocol.ICMPV6,
}


def _decode_zeek_escapes(value: str) -> str:
    """Decode common escape sequences used in Zeek log headers."""
    value = re.sub(
        r"\\x([0-9a-fA-F]{2})",
        lambda match: chr(int(match.group(1), 16)),
        value,
    )

    replacements = {
        r"\t": "\t",
        r"\n": "\n",
        r"\r": "\r",
        r"\\": "\\",
    }

    for escaped, decoded in replacements.items():
        value = value.replace(escaped, decoded)

    return value


def _parse_timestamp(value: Any) -> datetime:
    if isinstance(value, bool):
        raise EventParseError("Invalid timestamp")

    if isinstance(value, (int, float)):
        if not math.isfinite(value):
            raise EventParseError("Invalid timestamp")
        try:
            return datetime.fromtimestamp(value, tz=UTC)
        except (OverflowError, OSError, ValueError) as exc:
            raise EventParseError("Timestamp is out of range") from exc

    if isinstance(value, str) and value.strip():
        normalized = value.strip()

        # Zeek TSV stores timestamps as strings, even when they
        # represent Unix timestamps.
        try:
            unix_timestamp = float(normalized)
        except ValueError:
            unix_timestamp = None

        if unix_timestamp is not None:
            if not math.isfinite(unix_timestamp):
                raise EventParseError("Invalid timestamp")
            try:
                return datetime.fromtimestamp(unix_timestamp, tz=UTC)
            except (OverflowError, OSError, ValueError) as exc:
                raise EventParseError("Timestamp is out of range") from exc

        try:
            timestamp = datetime.fromisoformat(normalized.replace("Z", "+00:00"))
        except ValueError as exc:
            raise EventParseError(f"Invalid timestamp: {value}") from exc

        if timestamp.tzinfo is None or timestamp.utcoffset() is None:
            raise EventParseError("Timestamp must include timezone information")

        return timestamp.astimezone(UTC)

    raise EventParseError("Missing or invalid timestamp")


def _optional_int(value: Any, field_name: str) -> int | None:
    if value is None:
        return None

    if isinstance(value, bool):
        raise EventParseError(f"Invalid integer field: {field_name}")

    if isinstance(value, int):
        result = value
    elif isinstance(value, str):
        try:
            result = int(value)
        except ValueError as exc:
            raise EventParseError(f"Invalid integer field: {field_name}") from exc
    else:
        raise EventParseError(f"Invalid integer field: {field_name}")

    if result < 0:
        raise EventParseError(f"Negative value in field: {field_name}")

    return result


def _optional_float(value: Any, field_name: str) -> float | None:
    if value is None:
        return None

    if isinstance(value, bool):
        raise EventParseError(f"Invalid numeric field: {field_name}")

    try:
        result = float(value)
    except (TypeError, ValueError) as exc:
        raise EventParseError(f"Invalid numeric field: {field_name}") from exc

    if not math.isfinite(result):
        raise EventParseError(f"Invalid numeric field: {field_name}")

    if result < 0:
        raise EventParseError(f"Negative value in field: {field_name}")

    return result


def _get_field(record: dict[str, Any], name: str) -> Any:
    """Read a flattened Zeek field or its nested JSON equivalent."""
    if name in record:
        return record[name]

    if name.startswith("id."):
        nested_id = record.get("id")
        if isinstance(nested_id, dict):
            return nested_id.get(name[3:])

    return None


def _normalize_zeek_record(record: dict[str, Any]) -> NormalizedEvent:
    timestamp = _parse_timestamp(_get_field(record, "ts"))

    uid = _get_field(record, "uid")
    community_id = _get_field(record, "community_id")

    src_ip = _get_field(record, "id.orig_h")
    dst_ip = _get_field(record, "id.resp_h")

    src_port = _optional_int(
        _get_field(record, "id.orig_p"),
        "id.orig_p",
    )
    dst_port = _optional_int(
        _get_field(record, "id.resp_p"),
        "id.resp_p",
    )

    protocol_name = _get_field(record, "proto")
    transport_protocol = None

    if isinstance(protocol_name, str):
        transport_protocol = TRANSPORT_PROTOCOL_MAP.get(
            protocol_name.lower(),
            TransportProtocol.OTHER,
        )

    duration = _optional_float(
        _get_field(record, "duration"),
        "duration",
    )

    orig_bytes = _optional_int(
        _get_field(record, "orig_bytes"),
        "orig_bytes",
    )
    resp_bytes = _optional_int(
        _get_field(record, "resp_bytes"),
        "resp_bytes",
    )
    orig_pkts = _optional_int(
        _get_field(record, "orig_pkts"),
        "orig_pkts",
    )
    resp_pkts = _optional_int(
        _get_field(record, "resp_pkts"),
        "resp_pkts",
    )

    bytes_total = None
    if orig_bytes is not None or resp_bytes is not None:
        bytes_total = (orig_bytes or 0) + (resp_bytes or 0)

    packets_total = None
    if orig_pkts is not None or resp_pkts is not None:
        packets_total = (orig_pkts or 0) + (resp_pkts or 0)

    metadata = {
        "zeek": {key: value for key, value in record.items() if value is not None},
        "orig_bytes": orig_bytes,
        "resp_bytes": resp_bytes,
        "orig_pkts": orig_pkts,
        "resp_pkts": resp_pkts,
        "conn_state": _get_field(record, "conn_state"),
        "history": _get_field(record, "history"),
        "local_orig": _get_field(record, "local_orig"),
        "local_resp": _get_field(record, "local_resp"),
        "missed_bytes": _get_field(record, "missed_bytes"),
    }

    try:
        return NormalizedEvent(
            source=EventSource.ZEEK,
            event_type=EventType.NETWORK_CONNECTION,
            observed_at=timestamp,
            sensor="zeek",
            source_event_id=str(uid) if uid is not None else None,
            source_flow_id=str(uid) if uid is not None else None,
            community_id=community_id,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            transport_protocol=transport_protocol,
            app_protocol=_get_field(record, "service"),
            duration_seconds=duration,
            bytes_total=bytes_total,
            packets_total=packets_total,
            metadata=metadata,
        )
    except ValidationError as exc:
        raise EventParseError(f"Invalid Zeek event: {exc}") from exc


def parse_zeek_json_line(line: str) -> NormalizedEvent:
    try:
        record = json.loads(line)
    except (json.JSONDecodeError, TypeError) as exc:
        raise EventParseError("Invalid JSON") from exc

    if not isinstance(record, dict):
        raise EventParseError("Zeek JSON record must be an object")

    return _normalize_zeek_record(record)


def parse_zeek_json_file(
    path: str | Path,
    *,
    strict: bool = False,
) -> Iterator[NormalizedEvent]:
    file_path = Path(path)

    try:
        file_handle = file_path.open("r", encoding="utf-8")
    except OSError as exc:
        raise EventParseError(f"Cannot open Zeek JSON file: {file_path}") from exc

    with file_handle:
        for line_number, line in enumerate(file_handle, start=1):
            if not line.strip():
                continue

            try:
                event = parse_zeek_json_line(line)
            except EventParseError as exc:
                message = f"{file_path}:{line_number}: {exc}"

                if strict:
                    raise EventParseError(message) from exc

                logger.warning(message)
                continue

            yield event


def _iter_zeek_tsv_records(
    path: str | Path,
    *,
    strict: bool = False,
) -> Iterator[tuple[int, dict[str, Any]]]:
    """Read generic records from a Zeek TSV log."""
    file_path = Path(path)

    try:
        file_handle = file_path.open("r", encoding="utf-8")
    except OSError as exc:
        raise EventParseError(f"Cannot open Zeek TSV file: {file_path}") from exc

    separator = "\t"
    unset_field = "-"
    empty_field = "(empty)"
    fields: list[str] | None = None

    with file_handle:
        for line_number, line in enumerate(file_handle, start=1):
            line = line.rstrip("\r\n")

            if not line:
                continue

            if line.startswith("#separator"):
                raw_separator = line[len("#separator") :].strip()
                separator = _decode_zeek_escapes(raw_separator)

                if not separator:
                    raise EventParseError(f"{file_path}:{line_number}: empty separator")

                continue

            if line.startswith("#"):
                parts = line.split(separator)
                directive = parts[0]

                if directive == "#fields":
                    fields = parts[1:]
                elif directive == "#unset_field" and len(parts) > 1:
                    unset_field = _decode_zeek_escapes(parts[1])
                elif directive == "#empty_field" and len(parts) > 1:
                    empty_field = _decode_zeek_escapes(parts[1])

                continue

            if fields is None:
                message = f"{file_path}:{line_number}: data encountered before #fields header"

                if strict:
                    raise EventParseError(message)

                logger.warning(message)
                continue

            try:
                values = line.split(separator)

                if len(values) != len(fields):
                    raise EventParseError(f"Expected {len(fields)} fields, got {len(values)}")

                record: dict[str, Any] = {}

                for field_name, raw_value in zip(
                    fields,
                    values,
                    strict=True,
                ):
                    value = _decode_zeek_escapes(raw_value)

                    if value in (unset_field, empty_field):
                        record[field_name] = None
                    else:
                        record[field_name] = value

            except (EventParseError, ValueError) as exc:
                message = f"{file_path}:{line_number}: {exc}"

                if strict:
                    raise EventParseError(message) from exc

                logger.warning(message)
                continue

            yield line_number, record


def parse_zeek_tsv_file(
    path: str | Path,
    *,
    strict: bool = False,
) -> Iterator[NormalizedEvent]:
    """Parse Zeek TSV connection records."""
    file_path = Path(path)

    for line_number, record in _iter_zeek_tsv_records(
        file_path,
        strict=strict,
    ):
        try:
            event = _normalize_zeek_record(record)

        except (EventParseError, ValueError) as exc:
            message = f"{file_path}:{line_number}: {exc}"

            if strict:
                raise EventParseError(message) from exc

            logger.warning(message)
            continue

        yield event
