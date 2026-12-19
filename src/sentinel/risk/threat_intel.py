import asyncio
import ipaddress

from sentinel.models import ActivityLike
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
    """Enrich correlated activity with multiple threat intelligence providers."""

    def __init__(
        self,
        provider: ThreatIntelProvider | list[ThreatIntelProvider] | tuple[ThreatIntelProvider, ...],
    ) -> None:
        if isinstance(provider, (list, tuple)):
            providers = tuple(provider)
        else:
            providers = (provider,)

        if not providers:
            raise ValueError("At least one threat intelligence provider is required.")

        self.providers = providers

    async def analyze(
        self,
        activity: ActivityLike,
    ) -> RiskFactorInput:
        """Check unique public IP addresses using all configured providers."""

        ip_addresses = self._extract_public_ips(activity)
        provider_names = [provider.name for provider in self.providers]

        if not ip_addresses:
            return self._unknown_factor(
                "No public IP addresses were found in this activity.",
                {
                    "provider": (provider_names[0] if len(provider_names) == 1 else provider_names),
                    "providers": {},
                    "checked_ips": [],
                    "results": [],
                    "successful_checks": 0,
                    "failed_checks": 0,
                },
            )

        provider_results = await asyncio.gather(
            *(
                self._check_ip(provider, ip_address)
                for provider in self.providers
                for ip_address in ip_addresses
            )
        )

        checked_results = [
            result
            for result in provider_results
            if result.status == ThreatIntelStatus.CHECKED and result.confidence_score is not None
        ]

        results_by_provider = {
            provider.name: [
                result for result in provider_results if result.provider == provider.name
            ]
            for provider in self.providers
        }

        provider_evidence = {}

        for provider in self.providers:
            results = results_by_provider[provider.name]
            successful = [
                result
                for result in results
                if result.status == ThreatIntelStatus.CHECKED
                and result.confidence_score is not None
            ]

            provider_evidence[provider.name] = {
                "successful_checks": len(successful),
                "failed_checks": len(results) - len(successful),
                "results": [result.model_dump(mode="json") for result in results],
            }

        evidence = {
            "provider": (provider_names[0] if len(provider_names) == 1 else provider_names),
            "providers": provider_evidence,
            "checked_ips": ip_addresses,
            "results": [result.model_dump(mode="json") for result in provider_results],
            "successful_checks": len(checked_results),
            "failed_checks": len(provider_results) - len(checked_results),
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
            f"{len(checked_results)} of {len(provider_results)} "
            "provider/IP check(s) returned usable results. "
            f"Highest reported score: {score:.0f}/100 "
            f"from {highest_result.provider} for {highest_result.ip_address}. "
            "This score is a provider signal, not a probability of maliciousness."
        )

        if len(checked_results) < len(provider_results):
            explanation += (
                f" {len(provider_results) - len(checked_results)} check(s) "
                "did not return usable data."
            )

        return RiskFactorInput(
            factor=RiskFactor.THREAT_INTELLIGENCE,
            score=score,
            status=RiskFactorStatus.AVAILABLE,
            explanation=explanation,
            evidence=evidence,
        )

    async def _check_ip(
        self,
        provider: ThreatIntelProvider,
        ip_address: str,
    ) -> ThreatIntelResult:
        """Run one provider lookup and normalize unexpected failures."""

        try:
            return await provider.check_ip(ip_address)
        except Exception:
            return ThreatIntelResult(
                ip_address=ip_address,
                provider=provider.name,
                status=ThreatIntelStatus.UNKNOWN,
                error_code="provider_error",
                error_message="Threat intelligence provider check failed.",
            )

    @staticmethod
    def _extract_public_ips(
        activity: ActivityLike,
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
