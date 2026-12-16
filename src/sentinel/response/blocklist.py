import ipaddress
from collections.abc import Iterable
from enum import StrEnum
from ipaddress import IPv4Network, IPv6Network


class BlockDecision(StrEnum):
    BLOCKED = "blocked"
    ALREADY_BLOCKED = "already_blocked"
    SKIPPED_ALLOWLIST = "skipped_allowlist"
    REJECTED_INVALID_IP = "rejected_invalid_ip"
    REJECTED_NON_PUBLIC = "rejected_non_public"


class SimulatedBlocklist:
    """In-memory blocklist. Never modifies the host firewall."""

    def __init__(
        self,
        allowlist: Iterable[str] = (),
    ) -> None:
        self._allowlist: tuple[IPv4Network | IPv6Network, ...] = tuple(
            ipaddress.ip_network(item, strict=False)
            for item in allowlist
        )
        self._blocked: set[str] = set()

    @property
    def blocked_ips(self) -> frozenset[str]:
        return frozenset(self._blocked)

    def is_allowed(
        self,
        address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    ) -> bool:
        return any(
            address.version == network.version and address in network
            for network in self._allowlist
        )

    def block(self, value: str) -> tuple[BlockDecision, str]:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return (
                BlockDecision.REJECTED_INVALID_IP,
                "Target is not a valid IP address.",
            )

        normalized = str(address)

        if self.is_allowed(address):
            return (
                BlockDecision.SKIPPED_ALLOWLIST,
                "Target belongs to the configured allowlist.",
            )

        if (
            not address.is_global
            or address.is_multicast
            or address.is_unspecified
            or address.is_reserved
            or address.is_loopback
            or address.is_link_local
        ):
            return (
                BlockDecision.REJECTED_NON_PUBLIC,
                "Target is not an eligible globally routable unicast IP.",
            )

        if normalized in self._blocked:
            return (
                BlockDecision.ALREADY_BLOCKED,
                "Target is already present in the simulated blocklist.",
            )

        self._blocked.add(normalized)

        return (
            BlockDecision.BLOCKED,
            "Target added to the simulated blocklist; host firewall unchanged.",
        )
