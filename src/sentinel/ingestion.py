from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from sentinel.models import NormalizedEvent, SoftwareObservation
from sentinel.parsers.exceptions import EventParseError
from sentinel.parsers.suricata import parse_suricata_file
from sentinel.parsers.zeek import (
    parse_zeek_json_file,
    parse_zeek_tsv_file,
)
from sentinel.parsers.zeek_software import (
    parse_zeek_software_json_file,
    parse_zeek_software_tsv_file,
)

EventParser = Callable[[str | Path], Iterator[NormalizedEvent]]
SoftwareParser = Callable[
    [str | Path],
    Iterator[SoftwareObservation],
]


@dataclass
class FileIngestionError:
    source: str
    path: str
    message: str


@dataclass
class SourceIngestionStats:
    files_attempted: int = 0
    files_processed: int = 0
    files_failed: int = 0
    events_collected: int = 0
    observations_collected: int = 0


@dataclass
class IngestionResult:
    events: list[NormalizedEvent] = field(default_factory=list)
    software_observations: list[SoftwareObservation] = field(default_factory=list)
    errors: list[FileIngestionError] = field(default_factory=list)
    source_stats: dict[str, SourceIngestionStats] = field(default_factory=dict)

    @property
    def files_attempted(self) -> int:
        return sum(stats.files_attempted for stats in self.source_stats.values())

    @property
    def files_processed(self) -> int:
        return sum(stats.files_processed for stats in self.source_stats.values())

    @property
    def files_failed(self) -> int:
        return sum(stats.files_failed for stats in self.source_stats.values())

    @property
    def events_collected(self) -> int:
        return len(self.events)

    @property
    def software_observations_collected(self) -> int:
        return len(self.software_observations)


def _ingest_file(
    path: str | Path,
    *,
    source: str,
    parser: EventParser,
    result: IngestionResult,
) -> None:
    stats = result.source_stats.setdefault(source, SourceIngestionStats())
    stats.files_attempted += 1

    try:
        for event in parser(path):
            result.events.append(event)
            stats.events_collected += 1

    except EventParseError as exc:
        stats.files_failed += 1
        result.errors.append(
            FileIngestionError(
                source=source,
                path=str(path),
                message=str(exc),
            )
        )
        return

    stats.files_processed += 1


def _ingest_software_file(
    path: str | Path,
    *,
    source: str,
    parser: SoftwareParser,
    result: IngestionResult,
) -> None:
    stats = result.source_stats.setdefault(source, SourceIngestionStats())
    stats.files_attempted += 1

    try:
        for observation in parser(path):
            result.software_observations.append(observation)
            stats.observations_collected += 1

    except EventParseError as exc:
        stats.files_failed += 1
        result.errors.append(
            FileIngestionError(
                source=source,
                path=str(path),
                message=str(exc),
            )
        )
        return

    stats.files_processed += 1


def ingest_files(
    *,
    suricata_files: Iterable[str | Path] = (),
    zeek_json_files: Iterable[str | Path] = (),
    zeek_tsv_files: Iterable[str | Path] = (),
    zeek_software_json_files: Iterable[str | Path] = (),
    zeek_software_tsv_files: Iterable[str | Path] = (),
) -> IngestionResult:
    """Load network events and software observations from input files.

    Network events and software inventory are collected independently.
    File-level failures do not stop ingestion of other files.
    Malformed individual records are handled by the parsers.
    """
    result = IngestionResult()

    event_sources: tuple[tuple[str, Iterable[str | Path], EventParser], ...] = (
        ("suricata", suricata_files, parse_suricata_file),
        ("zeek_json", zeek_json_files, parse_zeek_json_file),
        ("zeek_tsv", zeek_tsv_files, parse_zeek_tsv_file),
    )

    software_sources: tuple[tuple[str, Iterable[str | Path], SoftwareParser], ...] = (
        (
            "zeek_software_json",
            zeek_software_json_files,
            parse_zeek_software_json_file,
        ),
        (
            "zeek_software_tsv",
            zeek_software_tsv_files,
            parse_zeek_software_tsv_file,
        ),
    )

    for source, paths, parser in event_sources:
        for path in paths:
            _ingest_file(
                path,
                source=source,
                parser=parser,
                result=result,
            )

    for source, paths, parser in software_sources:
        for path in paths:
            _ingest_software_file(
                path,
                source=source,
                parser=parser,
                result=result,
            )

    return result
