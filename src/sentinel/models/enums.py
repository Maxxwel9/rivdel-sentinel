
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


class DetectionSeverity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class DetectionCategory(StrEnum):
    SIGNATURE = "signature"
    NETWORK_BEHAVIOR = "network_behavior"
    THREAT_INTELLIGENCE = "threat_intelligence"
    POLICY_VIOLATION = "policy_violation"

class CorrelationMethod(StrEnum):
    COMMUNITY_ID = "community_id"
    NETWORK_TUPLE = "network_tuple"
