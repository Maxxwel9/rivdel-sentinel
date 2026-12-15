from datetime import UTC, datetime

import pytest

from sentinel.ingestion import ingest_files
from sentinel.models import EventSource, EventType, NormalizedEvent
from sentinel.parsers.exceptions import EventParseError


@pytest.fixture
def sample_event() -> NormalizedEvent:
    return NormalizedEvent(
        source=EventSource.DEMO,
        event_type=EventType.NETWORK_CONNECTION,
        observed_at=datetime.now(UTC),
    )


def test_ingest_files_collects_events_from_all_sources(
    monkeypatch: pytest.MonkeyPatch,
    sample_event: NormalizedEvent,
) -> None:
    def fake_parser(path):
        yield sample_event

    monkeypatch.setattr(
        "sentinel.ingestion.parse_suricata_file",
        fake_parser,
    )
    monkeypatch.setattr(
        "sentinel.ingestion.parse_zeek_json_file",
        fake_parser,
    )
    monkeypatch.setattr(
        "sentinel.ingestion.parse_zeek_tsv_file",
        fake_parser,
    )

    result = ingest_files(
        suricata_files=["suricata.json"],
        zeek_json_files=["zeek.json"],
        zeek_tsv_files=["conn.log"],
    )

    assert len(result.events) == 3
    assert result.files_attempted == 3
    assert result.files_processed == 3
    assert result.files_failed == 0
    assert result.events_collected == 3


def test_ingestion_continues_after_file_failure(
    monkeypatch: pytest.MonkeyPatch,
    sample_event: NormalizedEvent,
) -> None:
    def broken_parser(path):
        raise EventParseError("Cannot open file")

    def working_parser(path):
        yield sample_event

    monkeypatch.setattr(
        "sentinel.ingestion.parse_suricata_file",
        broken_parser,
    )
    monkeypatch.setattr(
        "sentinel.ingestion.parse_zeek_json_file",
        working_parser,
    )

    result = ingest_files(
        suricata_files=["broken.json"],
        zeek_json_files=["working.json"],
    )

    assert len(result.events) == 1
    assert result.files_attempted == 2
    assert result.files_processed == 1
    assert result.files_failed == 1

    assert len(result.errors) == 1
    assert result.errors[0].source == "suricata"
    assert result.errors[0].path == "broken.json"


def test_ingest_files_handles_empty_input() -> None:
    result = ingest_files()

    assert result.events == []
    assert result.errors == []
    assert result.files_attempted == 0
    assert result.files_processed == 0
    assert result.files_failed == 0


def test_ingestion_tracks_statistics_per_source(
    monkeypatch: pytest.MonkeyPatch,
    sample_event: NormalizedEvent,
) -> None:
    def fake_parser(path):
        yield sample_event

    monkeypatch.setattr(
        "sentinel.ingestion.parse_suricata_file",
        fake_parser,
    )

    result = ingest_files(
        suricata_files=["one.json", "two.json"],
    )

    stats = result.source_stats["suricata"]

    assert stats.files_attempted == 2
    assert stats.files_processed == 2
    assert stats.files_failed == 0
    assert stats.events_collected == 2
