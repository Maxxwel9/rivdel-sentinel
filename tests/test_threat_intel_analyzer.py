import asyncio
from datetime import UTC, datetime

from sentinel.models import CorrelatedActivity, NormalizedEvent
from sentinel.models.enums import (
    CorrelationMethod,
    EventSource,
    EventType,
)
from sentinel.risk import (
    RiskEngine,
    RiskFactor,
    RiskFactorStatus,
)
from sentinel.risk.threat_intel import ThreatIntelAnalyzer
from sentinel.threat_intel.models import (
    ThreatIntelResult,
    ThreatIntelStatus,
)


def make_activity(
    src_ip: str | None = "8.8.8.8",
    dst_ip: str | None = "1.1.1.1",
) -> CorrelatedActivity:
    observed_at = datetime.now(UTC)

    suricata_event = NormalizedEvent(
        source=EventSource.SURICATA,
        event_type=EventType.ALERT,
        observed_at=observed_at,
        src_ip=src_ip,
        dst_ip=dst_ip,
    )

    zeek_event = NormalizedEvent(
        source=EventSource.ZEEK,
        event_type=EventType.NETWORK_CONNECTION,
        observed_at=observed_at,
        src_ip=src_ip,
        dst_ip=dst_ip,
    )

    return CorrelatedActivity(
        events=[suricata_event, zeek_event],
        method=CorrelationMethod.NETWORK_TUPLE,
        match_reasons=["Test correlation"],
        time_delta_seconds=0,
        correlation_window_seconds=300,
    )


class FakeProvider:
    name = "fake-provider"

    def __init__(
        self,
        scores: dict[str, int | None],
        failures: set[str] | None = None,
    ) -> None:
        self.scores = scores
        self.failures = failures or set()
        self.calls: list[str] = []

    async def check_ip(self, ip_address: str) -> ThreatIntelResult:
        self.calls.append(ip_address)

        if ip_address in self.failures:
            raise RuntimeError("Simulated provider failure")

        score = self.scores[ip_address]

        if score is None:
            return ThreatIntelResult(
                ip_address=ip_address,
                provider=self.name,
                status=ThreatIntelStatus.UNKNOWN,
                error_code="not_available",
                error_message="No usable provider data.",
            )

        return ThreatIntelResult(
            ip_address=ip_address,
            provider=self.name,
            status=ThreatIntelStatus.CHECKED,
            confidence_score=score,
            total_reports=0,
        )


def run(coroutine):
    return asyncio.run(coroutine)


def test_analyzer_checks_unique_public_ips():
    activity = make_activity()
    provider = FakeProvider(
        {
            "8.8.8.8": 20,
            "1.1.1.1": 40,
        }
    )

    factor = run(ThreatIntelAnalyzer(provider).analyze(activity))

    assert sorted(provider.calls) == ["1.1.1.1", "8.8.8.8"]
    assert factor.factor == RiskFactor.THREAT_INTELLIGENCE
    assert factor.status == RiskFactorStatus.AVAILABLE
    assert factor.score == 40
    assert factor.evidence["successful_checks"] == 2


def test_analyzer_uses_highest_score_not_average():
    activity = make_activity()
    provider = FakeProvider(
        {
            "8.8.8.8": 100,
            "1.1.1.1": 0,
        }
    )

    factor = run(ThreatIntelAnalyzer(provider).analyze(activity))

    assert factor.score == 100


def test_analyzer_preserves_partial_failures():
    activity = make_activity()
    provider = FakeProvider(
        scores={"8.8.8.8": 65},
        failures={"1.1.1.1"},
    )

    factor = run(ThreatIntelAnalyzer(provider).analyze(activity))

    assert factor.status == RiskFactorStatus.AVAILABLE
    assert factor.score == 65
    assert factor.evidence["successful_checks"] == 1
    assert factor.evidence["failed_checks"] == 1


def test_analyzer_returns_unknown_when_all_checks_fail():
    activity = make_activity()
    provider = FakeProvider(
        scores={},
        failures={"8.8.8.8", "1.1.1.1"},
    )

    factor = run(ThreatIntelAnalyzer(provider).analyze(activity))

    assert factor.status == RiskFactorStatus.UNKNOWN
    assert factor.score is None
    assert factor.evidence["failed_checks"] == 2


def test_analyzer_returns_unknown_without_public_ips():
    activity = make_activity("192.168.1.10", "10.0.0.1")
    provider = FakeProvider(scores={})

    factor = run(ThreatIntelAnalyzer(provider).analyze(activity))

    assert factor.status == RiskFactorStatus.UNKNOWN
    assert provider.calls == []
    assert factor.evidence["checked_ips"] == []


def test_analyzer_deduplicates_same_ip_across_events():
    activity = make_activity("8.8.8.8", "8.8.8.8")
    provider = FakeProvider({"8.8.8.8": 30})

    factor = run(ThreatIntelAnalyzer(provider).analyze(activity))

    assert provider.calls == ["8.8.8.8"]
    assert factor.score == 30


def test_risk_engine_accepts_threat_intel_factor():
    activity = make_activity()
    provider = FakeProvider(
        {
            "8.8.8.8": 80,
            "1.1.1.1": 20,
        }
    )

    factor = run(ThreatIntelAnalyzer(provider).analyze(activity))
    result = RiskEngine().assess(
        activity,
        threat_intel_factor=factor,
    )

    ti_factor = next(
        item for item in result.factors if item.factor == RiskFactor.THREAT_INTELLIGENCE
    )

    assert ti_factor.status == RiskFactorStatus.AVAILABLE
    assert ti_factor.score == 80
    assert ti_factor.evidence["successful_checks"] == 2
    assert result.data_completeness == 0.35


def test_risk_engine_rejects_wrong_factor_type():
    from sentinel.risk.models import RiskFactorInput

    activity = make_activity()
    wrong_factor = RiskFactorInput(
        factor=RiskFactor.SURICATA_SEVERITY,
        score=50,
        status=RiskFactorStatus.AVAILABLE,
        explanation="Wrong factor for this argument.",
    )

    try:
        RiskEngine().assess(
            activity,
            threat_intel_factor=wrong_factor,
        )
    except ValueError as exc:
        assert "THREAT_INTELLIGENCE" in str(exc)
    else:
        raise AssertionError("Expected ValueError")


def test_analyzer_uses_multiple_providers_and_highest_score():
    activity = make_activity()

    abuseipdb = FakeProvider(
        {
            "8.8.8.8": 90,
            "1.1.1.1": 10,
        }
    )
    abuseipdb.name = "abuseipdb"

    virustotal = FakeProvider(
        {
            "8.8.8.8": 20,
            "1.1.1.1": 75,
        }
    )
    virustotal.name = "virustotal"

    factor = run(ThreatIntelAnalyzer([abuseipdb, virustotal]).analyze(activity))

    assert factor.status == RiskFactorStatus.AVAILABLE
    assert factor.score == 90

    assert len(abuseipdb.calls) == 2
    assert len(virustotal.calls) == 2

    assert factor.evidence["successful_checks"] == 4
    assert factor.evidence["failed_checks"] == 0

    assert factor.evidence["providers"]["abuseipdb"]["successful_checks"] == 2
    assert factor.evidence["providers"]["virustotal"]["successful_checks"] == 2


def test_analyzer_keeps_working_when_one_provider_fails():
    activity = make_activity()

    failing_provider = FakeProvider(
        scores={},
        failures={"8.8.8.8", "1.1.1.1"},
    )
    failing_provider.name = "abuseipdb"

    working_provider = FakeProvider(
        {
            "8.8.8.8": 65,
            "1.1.1.1": 25,
        }
    )
    working_provider.name = "virustotal"

    factor = run(ThreatIntelAnalyzer([failing_provider, working_provider]).analyze(activity))

    assert factor.status == RiskFactorStatus.AVAILABLE
    assert factor.score == 65

    assert factor.evidence["providers"]["abuseipdb"]["successful_checks"] == 0
    assert factor.evidence["providers"]["abuseipdb"]["failed_checks"] == 2

    assert factor.evidence["providers"]["virustotal"]["successful_checks"] == 2
    assert factor.evidence["providers"]["virustotal"]["failed_checks"] == 0


def test_analyzer_returns_unknown_when_all_providers_fail():
    activity = make_activity()

    abuseipdb = FakeProvider(
        {},
        failures={"8.8.8.8", "1.1.1.1"},
    )
    abuseipdb.name = "abuseipdb"

    virustotal = FakeProvider(
        {},
        failures={"8.8.8.8", "1.1.1.1"},
    )
    virustotal.name = "virustotal"

    factor = run(ThreatIntelAnalyzer([abuseipdb, virustotal]).analyze(activity))

    assert factor.status == RiskFactorStatus.UNKNOWN
    assert factor.score is None
    assert factor.evidence["successful_checks"] == 0
    assert factor.evidence["failed_checks"] == 4
