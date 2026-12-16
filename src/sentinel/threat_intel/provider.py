from typing import Protocol

from sentinel.threat_intel.models import ThreatIntelResult


class ThreatIntelProvider(Protocol):
    """Common interface for threat intelligence providers."""

    @property
    def name(self) -> str:
        """Return the provider identifier."""

    async def check_ip(self, ip_address: str) -> ThreatIntelResult:
        """Check an IP address and return a normalized result."""
