from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from sentinel.models import NormalizedEvent
from sentinel.parsers.exceptions import EventParseError
from sentinel.parsers.suricata import parse_suricata_file
from sentinel.parsers.zeek import (
    parse_zeek_json_file,
    parse_zeek_tsv_file,
)

EventParser = Callable[[str | Path], Iterator[NormalizedEvent]]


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


@dataclass
class IngestionResult:
    events: list[NormalizedEvent] = field(default_factory=list)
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


def ingest_files(
    *,
    suricata_files: Iterable[str | Path] = (),
    zeek_json_files: Iterable[str | Path] = (),
    zeek_tsv_files: Iterable[str | Path] = (),
) -> IngestionResult:
    """Load and combine normalized events from Suricata and Zeek files.

    File-level failures are collected without stopping ingestion of
    other files. Malformed individual records are handled by the parsers.
    """
    result = IngestionResult()

    sources: tuple[tuple[str, Iterable[str | Path], EventParser], ...] = (
        ("suricata", suricata_files, parse_suricata_file),
        ("zeek_json", zeek_json_files, parse_zeek_json_file),
        ("zeek_tsv", zeek_tsv_files, parse_zeek_tsv_file),
    )

    for source, paths, parser in sources:
        for path in paths:
            _ingest_file(
                path,
                source=source,
                parser=parser,
                result=result,
            )

    return result
