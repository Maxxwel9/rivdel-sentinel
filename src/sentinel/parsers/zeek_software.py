import json
import logging
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from sentinel.models import SoftwareObservation
from sentinel.parsers.exceptions import EventParseError
from sentinel.parsers.zeek import (
    _iter_zeek_tsv_records,
    _optional_int,
    _parse_timestamp,
)

logger = logging.getLogger(__name__)


VERSION_COMPONENTS = ("major", "minor", "minor2", "minor3", "addl")


def _normalize_version(value: Any) -> str | None:
    """Build a readable version from Zeek's structured version record."""
    if value is None:
        return None

    if isinstance(value, str):
        return value.strip() or None

    if not isinstance(value, dict):
        raise EventParseError("Invalid Zeek software version")

    components = []

    for field in VERSION_COMPONENTS:
        component = value.get(field)

        if component is None or component == "":
            continue

        if isinstance(component, bool):
            raise EventParseError(f"Invalid software version component: {field}")

        components.append(str(component))

    return ".".join(components) or None


def parse_zeek_software_json_line(line: str) -> SoftwareObservation:
    try:
        record = json.loads(line)
    except (json.JSONDecodeError, TypeError) as exc:
        raise EventParseError("Invalid JSON") from exc

    if not isinstance(record, dict):
        raise EventParseError("Zeek software JSON record must be an object")

    try:
        timestamp = _parse_timestamp(record.get("ts"))

        version = _normalize_version(record.get("version"))
        unparsed_version = record.get("unparsed_version")

        if unparsed_version is not None and not isinstance(unparsed_version, str):
            raise EventParseError("Invalid unparsed software version")

        host_port = _optional_int(record.get("host_p"), "host_p")

        return SoftwareObservation(
            observed_at=timestamp,
            host=record.get("host"),
            host_port=host_port,
            software_type=record.get("software_type"),
            name=record.get("name"),
            version=version,
            unparsed_version=unparsed_version,
            sensor="zeek",
            metadata={
                "uid": record.get("uid"),
                "software": record.get("software"),
                "raw_version": record.get("version"),
            },
        )

    except ValidationError as exc:
        raise EventParseError(f"Invalid Zeek software observation: {exc}") from exc


def parse_zeek_software_json_file(
    path: str | Path,
    *,
    strict: bool = False,
) -> Iterator[SoftwareObservation]:
    file_path = Path(path)

    try:
        file_handle = file_path.open("r", encoding="utf-8")
    except OSError as exc:
        raise EventParseError(f"Cannot open Zeek software JSON file: {file_path}") from exc

    with file_handle:
        for line_number, line in enumerate(file_handle, start=1):
            if not line.strip():
                continue

            try:
                observation = parse_zeek_software_json_line(line)
            except EventParseError as exc:
                message = f"{file_path}:{line_number}: {exc}"

                if strict:
                    raise EventParseError(message) from exc

                logger.warning(message)
                continue

            yield observation


def _normalize_zeek_software_record(
    record: dict[str, Any],
) -> SoftwareObservation:
    """Convert a generic Zeek software record into a software observation."""
    try:
        timestamp = _parse_timestamp(record.get("ts"))

        raw_version = record.get("version")

        # Zeek TSV stores version components in separate columns.
        if raw_version is None:
            version_fields = {
                component: record.get(f"version.{component}")
                for component in VERSION_COMPONENTS
                if record.get(f"version.{component}") is not None
            }

            raw_version = version_fields or None

        version = _normalize_version(raw_version)

        unparsed_version = record.get("unparsed_version")

        if unparsed_version is not None and not isinstance(
            unparsed_version,
            str,
        ):
            raise EventParseError("Invalid unparsed software version")

        host_port = _optional_int(record.get("host_p"), "host_p")

        return SoftwareObservation(
            observed_at=timestamp,
            host=record.get("host"),
            host_port=host_port,
            software_type=record.get("software_type"),
            name=record.get("name"),
            version=version,
            unparsed_version=unparsed_version,
            sensor="zeek",
            metadata={
                "uid": record.get("uid"),
                "software": record.get("software"),
                "raw_version": raw_version,
            },
        )

    except ValidationError as exc:
        raise EventParseError(f"Invalid Zeek software observation: {exc}") from exc


def parse_zeek_software_tsv_file(
    path: str | Path,
    *,
    strict: bool = False,
) -> Iterator[SoftwareObservation]:
    """Parse Zeek software.log TSV records."""
    file_path = Path(path)

    for line_number, record in _iter_zeek_tsv_records(
        file_path,
        strict=strict,
    ):
        try:
            observation = _normalize_zeek_software_record(record)

        except (EventParseError, ValueError) as exc:
            message = f"{file_path}:{line_number}: {exc}"

            if strict:
                raise EventParseError(message) from exc

            logger.warning(message)
            continue

        yield observation
