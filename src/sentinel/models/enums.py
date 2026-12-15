
from enum import StrEnum


class EventSource(StrEnum):
    SURICATA = "suricata"
    ZEEK = "zeek"
    DEMO = "demo"


class EventType(StrEnum):
    NETWORK_CONNECTION = "network_connection"
    ALERT = "alert"
    DNS = "dns"
    HTTP = "http"
    TLS = "tls"
    OTHER = "other"


class EventDirection(StrEnum):
    INBOUND = "inbound"
    OUTBOUND = "outbound"
    INTERNAL = "internal"
    EXTERNAL = "external"
    UNKNOWN = "unknown"


class TransportProtocol(StrEnum):
    TCP = "tcp"
    UDP = "udp"
    ICMP = "icmp"
    ICMPV6 = "icmpv6"
    OTHER = "other"

