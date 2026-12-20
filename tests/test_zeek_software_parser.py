import json
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from sentinel.models import SoftwareObservation
from sentinel.parsers.exceptions import EventParseError
from sentinel.parsers.zeek_software import (
    parse_zeek_software_json_file,
    parse_zeek_software_json_line,
    parse_zeek_software_tsv_file,
)


def make_software_record(**overrides):
    record = {
        "ts": 1797364800.123,
        "host": "192.168.1.10",
        "host_p": 443,
        "software_type": "BROWSER",
        "name": "OpenSSL",
        "version": {
            "major": 3,
            "minor": 2,
            "minor2": 1,
            "minor3": 0,
            "addl": "stable",
        },
        "unparsed_version": None,
        "software": "test-software-id",
        "uid": "Cabcdefgh123",
    }
    record.update(overrides)
    return json.dumps(record)


def test_parse_zeek_software_json_line():
    observation = parse_zeek_software_json_line(make_software_record())

    assert isinstance(observation, SoftwareObservation)
    assert str(observation.host) == "192.168.1.10"
    assert observation.host_port == 443
    assert observation.software_type == "BROWSER"
    assert observation.name == "OpenSSL"
    assert observation.version == "3.2.1.0.stable"
    assert observation.unparsed_version is None


def test_parse_zeek_software_unparsed_version():
    observation = parse_zeek_software_json_line(
        make_software_record(
            version={},
            unparsed_version="OpenSSL custom build",
        )
    )

    assert observation.version is None
    assert observation.unparsed_version == "OpenSSL custom build"


def test_parse_zeek_software_without_version():
    observation = parse_zeek_software_json_line(
        make_software_record(version=None, unparsed_version=None)
    )

    assert observation.version is None
    assert observation.unparsed_version is None


def test_parse_zeek_software_partial_version():
    observation = parse_zeek_software_json_line(
        make_software_record(version={"major": 3, "minor": 2})
    )

    assert observation.version == "3.2"


def test_parse_zeek_software_invalid_json():
    with pytest.raises(EventParseError, match="Invalid JSON"):
        parse_zeek_software_json_line("{broken json")


def test_parse_zeek_software_rejects_non_object():
    with pytest.raises(EventParseError, match="must be an object"):
        parse_zeek_software_json_line("[]")


@pytest.mark.parametrize(
    "overrides",
    [
        {"host": "not-an-ip"},
        {"name": ""},
        {"software_type": ""},
        {"host_p": 70000},
    ],
)
def test_parse_zeek_software_rejects_invalid_fields(overrides):
    with pytest.raises(EventParseError):
        parse_zeek_software_json_line(make_software_record(**overrides))


def test_parse_zeek_software_rejects_invalid_version_component():
    with pytest.raises(EventParseError, match="version component"):
        parse_zeek_software_json_line(make_software_record(version={"major": True}))


def test_parse_zeek_software_json_file(tmp_path):
    file_path = tmp_path / "software.json"
    file_path.write_text(
        "\n".join(
            [
                make_software_record(),
                make_software_record(host="10.0.0.5", name="nginx"),
            ]
        ),
        encoding="utf-8",
    )

    observations = list(parse_zeek_software_json_file(file_path))

    assert len(observations) == 2
    assert observations[0].name == "OpenSSL"
    assert observations[1].name == "nginx"


def test_parse_zeek_software_json_file_skips_malformed_lines(
    tmp_path,
    caplog,
):
    file_path = tmp_path / "software.json"
    file_path.write_text(
        f"{make_software_record()}\n{{broken json}}\n{make_software_record(name='nginx')}",
        encoding="utf-8",
    )

    observations = list(parse_zeek_software_json_file(file_path))

    assert len(observations) == 2
    assert "Invalid JSON" in caplog.text


def test_parse_zeek_software_json_file_strict_mode(tmp_path):
    file_path = tmp_path / "software.json"
    file_path.write_text(
        f"{make_software_record()}\n{{broken json}}",
        encoding="utf-8",
    )

    with pytest.raises(EventParseError, match="Invalid JSON"):
        list(parse_zeek_software_json_file(file_path, strict=True))


def test_parse_zeek_software_json_file_missing(tmp_path):
    with pytest.raises(
        EventParseError,
        match="Cannot open Zeek software JSON file",
    ):
        list(parse_zeek_software_json_file(tmp_path / "missing.json"))


def test_software_observation_rejects_naive_datetime():
    with pytest.raises(ValidationError):
        SoftwareObservation(
            observed_at=datetime(2026, 12, 15, 20, 0, 0),
            host="192.168.1.10",
            software_type="BROWSER",
            name="OpenSSL",
        )


def test_software_observation_normalizes_timezone():
    observation = SoftwareObservation(
        observed_at=datetime(2026, 12, 15, 20, 0, 0, tzinfo=UTC),
        host="192.168.1.10",
        software_type="BROWSER",
        name="OpenSSL",
    )

    assert observation.observed_at.tzinfo == UTC


def make_zeek_software_tsv():
    fields = [
        "ts",
        "uid",
        "host",
        "host_p",
        "software_type",
        "name",
        "version.major",
        "version.minor",
        "version.minor2",
        "version.minor3",
        "version.addl",
        "unparsed_version",
        "software",
    ]

    values = [
        "1797364800.123",
        "Cabcdefgh123",
        "192.168.1.10",
        "443",
        "BROWSER",
        "OpenSSL",
        "3",
        "2",
        "1",
        "0",
        "stable",
        "-",
        "test-software-id",
    ]

    return "\n".join(
        [
            r"#separator \x09",
            "#set_separator\t,",
            "#empty_field\t(empty)",
            "#unset_field\t-",
            "#path\tsoftware",
            "#fields\t" + "\t".join(fields),
            "#types\t" + "\t".join(["string"] * len(fields)),
            "\t".join(values),
        ]
    )


def test_parse_zeek_software_tsv_file(tmp_path):
    file_path = tmp_path / "software.log"
    file_path.write_text(make_zeek_software_tsv(), encoding="utf-8")

    observations = list(parse_zeek_software_tsv_file(file_path))

    assert len(observations) == 1

    observation = observations[0]

    assert str(observation.host) == "192.168.1.10"
    assert observation.host_port == 443
    assert observation.software_type == "BROWSER"
    assert observation.name == "OpenSSL"
    assert observation.version == "3.2.1.0.stable"
    assert observation.unparsed_version is None


def test_parse_zeek_software_tsv_skips_invalid_record(tmp_path, caplog):
    valid_record = make_zeek_software_tsv().splitlines()[-1]
    invalid_record = valid_record.replace(
        "192.168.1.10",
        "invalid-ip",
    )

    file_path = tmp_path / "software.log"
    file_path.write_text(
        make_zeek_software_tsv() + "\n" + invalid_record,
        encoding="utf-8",
    )

    observations = list(parse_zeek_software_tsv_file(file_path))

    assert len(observations) == 1
    assert "Invalid Zeek software observation" in caplog.text


def test_parse_zeek_software_tsv_strict_mode(tmp_path):
    valid_record = make_zeek_software_tsv().splitlines()[-1]
    invalid_record = valid_record.replace(
        "192.168.1.10",
        "invalid-ip",
    )

    file_path = tmp_path / "software.log"
    file_path.write_text(
        make_zeek_software_tsv() + "\n" + invalid_record,
        encoding="utf-8",
    )

    with pytest.raises(EventParseError, match="Invalid Zeek software"):
        list(parse_zeek_software_tsv_file(file_path, strict=True))


def test_parse_zeek_software_tsv_missing_file(tmp_path):
    with pytest.raises(
        EventParseError,
        match="Cannot open Zeek TSV file",
    ):
        list(parse_zeek_software_tsv_file(tmp_path / "missing.log"))
