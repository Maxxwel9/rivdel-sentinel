from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from sentinel.threat_intel import (
    ThreatIntelResult,
    ThreatIntelStatus,
)


def test_checked_result_accepts_zero_confidence_score():
    result = ThreatIntelResult(
        ip_address="8.8.8.8",
        provider="abuseipdb",
        status=ThreatIntelStatus.CHECKED,
        confidence_score=0,
        total_reports=0,
        distinct_users=0,
    )

    assert result.confidence_score == 0
    assert result.status == ThreatIntelStatus.CHECKED


def test_ip_address_is_normalized():
    result = ThreatIntelResult(
        ip_address="2001:4860:4860::8888",
        provider="abuseipdb",
        status=ThreatIntelStatus.CHECKED,
        confidence_score=10,
    )

    assert result.ip_address == "2001:4860:4860::8888"


def test_invalid_ip_address_is_rejected():
    with pytest.raises(ValidationError, match="Invalid IP address"):
        ThreatIntelResult(
            ip_address="not-an-ip",
            provider="abuseipdb",
            status=ThreatIntelStatus.UNKNOWN,
        )


def test_checked_result_requires_confidence_score():
    with pytest.raises(ValueError, match="must include a confidence score"):
        ThreatIntelResult(
            ip_address="8.8.8.8",
            provider="abuseipdb",
            status=ThreatIntelStatus.CHECKED,
        )


def test_unknown_result_cannot_have_confidence_score():
    with pytest.raises(
        ValueError,
        match="Only checked results may include a confidence score",
    ):
        ThreatIntelResult(
            ip_address="8.8.8.8",
            provider="abuseipdb",
            status=ThreatIntelStatus.UNKNOWN,
            confidence_score=0,
        )


def test_no_data_result_has_no_confidence_score():
    result = ThreatIntelResult(
        ip_address="8.8.8.8",
        provider="abuseipdb",
        status=ThreatIntelStatus.NO_DATA,
    )

    assert result.confidence_score is None


def test_unknown_result_can_preserve_error_details():
    result = ThreatIntelResult(
        ip_address="8.8.8.8",
        provider="abuseipdb",
        status=ThreatIntelStatus.UNKNOWN,
        error_code="rate_limited",
        error_message="Provider request limit exceeded",
    )

    assert result.error_code == "rate_limited"


def test_error_details_are_rejected_for_checked_result():
    with pytest.raises(ValueError, match="only valid for unknown results"):
        ThreatIntelResult(
            ip_address="8.8.8.8",
            provider="abuseipdb",
            status=ThreatIntelStatus.CHECKED,
            confidence_score=0,
            error_code="unexpected_error",
        )


def test_checked_at_must_be_timezone_aware():
    with pytest.raises(ValidationError, match="timezone information"):
        ThreatIntelResult(
            ip_address="8.8.8.8",
            provider="abuseipdb",
            status=ThreatIntelStatus.CHECKED,
            confidence_score=0,
            checked_at=datetime(2026, 12, 16),
        )


def test_checked_result_uses_utc_timestamp_by_default():
    result = ThreatIntelResult(
        ip_address="8.8.8.8",
        provider="abuseipdb",
        status=ThreatIntelStatus.CHECKED,
        confidence_score=0,
    )

    assert result.checked_at.tzinfo == UTC
