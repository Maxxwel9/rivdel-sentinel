import asyncio
import ipaddress

from sentinel.models import CorrelatedActivity
from sentinel.risk.models import (
    RiskFactor,
    RiskFactorInput,
    RiskFactorStatus,
)
from sentinel.threat_intel.models import (
    ThreatIntelResult,
    ThreatIntelStatus,
)
from sentinel.threat_intel.provider import ThreatIntelProvider


class ThreatIntelAnalyzer:
    """Enrich correlated activity with threat intelligence."""

    def __init__(self, provider: ThreatIntelProvider) -> None:
        self.provider = provider

    async def analyze(
        self,
        activity: CorrelatedActivity,
    ) -> RiskFactorInput:
        """Check unique public IP addresses and build a risk factor."""

        ip_addresses = self._extract_public_ips(activity)

        if not ip_addresses:
            return self._unknown_factor(
                "No public IP addresses were found in this activity.",
                {
                    "provider": self.provider.name,
                    "checked_ips": [],
                    "results": [],
                },
            )

        results = await asyncio.gather(
            *(self._check_ip(ip_address) for ip_address in ip_addresses)
        )

        checked_results = [
            result
            for result in results
            if result.status == ThreatIntelStatus.CHECKED
            and result.confidence_score is not None
        ]

        evidence = {
            "provider": self.provider.name,
            "checked_ips": ip_addresses,
            "results": [
                result.model_dump(mode="json")
                for result in results
            ],
            "successful_checks": len(checked_results),
            "failed_checks": len(results) - len(checked_results),
        }

        if not checked_results:
            return self._unknown_factor(
                "Threat intelligence checks did not return usable results.",
                evidence,
            )

        highest_result = max(
            checked_results,
            key=lambda result: result.confidence_score,
        )
        score = float(highest_result.confidence_score)

        explanation = (
            f"{len(checked_results)} of {len(results)} public IP "
            f"address(es) successfully checked by {self.provider.name}. "
            f"Highest reported abuse confidence score: {score:.0f}/100 "
            f"for {highest_result.ip_address}. "
            "This score is a provider signal, not a probability of maliciousness."
        )

        if len(checked_results) < len(results):
            explanation += (
                f" {len(results) - len(checked_results)} check(s) "
                "did not return usable data."
            )

        return RiskFactorInput(
            factor=RiskFactor.THREAT_INTELLIGENCE,
            score=score,
            status=RiskFactorStatus.AVAILABLE,
            explanation=explanation,
            evidence=evidence,
        )

    async def _check_ip(self, ip_address: str) -> ThreatIntelResult:
        """Run one provider lookup and normalize unexpected failures."""

        try:
            return await self.provider.check_ip(ip_address)
        except Exception:
            return ThreatIntelResult(
                ip_address=ip_address,
                provider=self.provider.name,
                status=ThreatIntelStatus.UNKNOWN,
                error_code="provider_error",
                error_message="Threat intelligence provider check failed.",
            )

    @staticmethod
    def _extract_public_ips(
        activity: CorrelatedActivity,
    ) -> list[str]:
        """Return sorted unique globally routable IP addresses."""

        addresses: set[str] = set()

        for event in activity.events:
            for address in (event.src_ip, event.dst_ip):
                if address is None:
                    continue

                parsed = ipaddress.ip_address(str(address))
                if parsed.is_global:
                    addresses.add(str(parsed))

        return sorted(addresses)

    @staticmethod
    def _unknown_factor(
        explanation: str,
        evidence: dict,
    ) -> RiskFactorInput:
        return RiskFactorInput(
            factor=RiskFactor.THREAT_INTELLIGENCE,
            status=RiskFactorStatus.UNKNOWN,
            explanation=explanation,
            evidence=evidence,
        )
