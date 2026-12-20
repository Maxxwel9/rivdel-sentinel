import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

OUT = Path(__file__).parent
BASE = datetime(2026, 12, 20, 12, 0, 0, tzinfo=UTC)


def epoch(dt):
    return dt.timestamp()


def write_jsonl(filename, records):
    path = OUT / filename
    path.write_text(
        "".join(json.dumps(record, ensure_ascii=False) + "\n" for record in records),
        encoding="utf-8",
    )
    print(f"Created {path}: {len(records)} records")


def make_zeek_connection(
    *,
    offset,
    uid,
    src,
    src_port,
    dst,
    dst_port,
    conn_state="SF",
    proto="tcp",
    service=None,
):
    observed = BASE + timedelta(seconds=offset)

    return {
        "ts": epoch(observed),
        "uid": uid,
        "id.orig_h": src,
        "id.orig_p": src_port,
        "id.resp_h": dst,
        "id.resp_p": dst_port,
        "proto": proto,
        "service": service,
        "duration": 2.5,
        "orig_bytes": 300,
        "resp_bytes": 500,
        "orig_pkts": 3,
        "resp_pkts": 4,
        "conn_state": conn_state,
        "history": "ShADadFf" if conn_state == "SF" else "S",
    }


# Four original correlated scenarios.
scenarios = [
    {
        "offset": 0,
        "src": "192.0.2.10",
        "src_port": 51514,
        "dst": "198.51.100.10",
        "dst_port": 443,
        "proto": "TCP",
        "severity": 3,
        "signature": "ET DEMO Informational External HTTPS Connection",
        "category": "Misc activity",
        "conn_state": "SF",
        "service": "ssl",
        "uid": "CDEMO000000001",
    },
    {
        "offset": 60,
        "src": "192.0.2.10",
        "src_port": 51515,
        "dst": "203.0.113.20",
        "dst_port": 22,
        "proto": "TCP",
        "severity": 2,
        "signature": "ET DEMO Suspicious SSH Connection",
        "category": "Potentially Bad Traffic",
        "conn_state": "REJ",
        "service": "ssh",
        "uid": "CDEMO000000002",
    },
    {
        "offset": 120,
        "src": "192.0.2.30",
        "src_port": 51516,
        "dst": "198.51.100.30",
        "dst_port": 443,
        "proto": "TCP",
        "severity": 1,
        "signature": "ET DEMO High Severity Unsuccessful Connection",
        "category": "Attempted Information Leak",
        "conn_state": "S0",
        "service": "ssl",
        "uid": "CDEMO000000003",
    },
    {
        "offset": 180,
        "src": "192.0.2.30",
        "src_port": 51517,
        "dst": "203.0.113.53",
        "dst_port": 53,
        "proto": "UDP",
        "severity": 2,
        "signature": "ET DEMO Suspicious DNS Activity",
        "category": "Potentially Bad Traffic",
        "conn_state": "S0",
        "service": "dns",
        "uid": "CDEMO000000004",
    },
]

suricata = []
zeek = []

for index, item in enumerate(scenarios, start=1):
    observed = BASE + timedelta(seconds=item["offset"])

    suricata.append(
        {
            "timestamp": observed.strftime("%Y-%m-%dT%H:%M:%S.%f%z"),
            "event_type": "alert",
            "src_ip": item["src"],
            "src_port": item["src_port"],
            "dest_ip": item["dst"],
            "dest_port": item["dst_port"],
            "proto": item["proto"],
            "flow_id": 900000 + index,
            "alert": {
                "signature": item["signature"],
                "category": item["category"],
                "severity": item["severity"],
            },
        }
    )

    zeek.append(
        make_zeek_connection(
            offset=item["offset"] + 2,
            uid=item["uid"],
            src=item["src"],
            src_port=item["src_port"],
            dst=item["dst"],
            dst_port=item["dst_port"],
            conn_state=item["conn_state"],
            proto=item["proto"].lower(),
            service=item["service"],
        )
    )

# CRITICAL response scenario:
# HIGH Suricata finding (score 75) + unsupported Zeek state.
# Only the Suricata risk factor is available, so completeness is intentionally low.
critical = {
    "offset": 240,
    "src": "192.0.2.50",
    "src_port": 51518,
    "dst": "203.0.113.90",
    "dst_port": 8443,
    "proto": "TCP",
    "severity": 1,
    "signature": "ET DEMO Critical Response Simulation Scenario",
    "category": "Potentially Bad Traffic",
    "uid": "CDEMO000000005",
}

critical_time = BASE + timedelta(seconds=critical["offset"])

suricata.append(
    {
        "timestamp": critical_time.strftime("%Y-%m-%dT%H:%M:%S.%f%z"),
        "event_type": "alert",
        "src_ip": critical["src"],
        "src_port": critical["src_port"],
        "dest_ip": critical["dst"],
        "dest_port": critical["dst_port"],
        "proto": critical["proto"],
        "flow_id": 900005,
        "alert": {
            "signature": critical["signature"],
            "category": critical["category"],
            "severity": critical["severity"],
        },
    }
)

zeek.append(
    make_zeek_connection(
        offset=critical["offset"] + 2,
        uid=critical["uid"],
        src=critical["src"],
        src_port=critical["src_port"],
        dst=critical["dst"],
        dst_port=critical["dst_port"],
        conn_state="OTH",
        proto="tcp",
    )
)

# Port scan: 22 distinct destination ports in a short time window.
# No matching Suricata alerts: the events form a standalone behavioral activity.
for index in range(22):
    zeek.append(
        make_zeek_connection(
            offset=300 + index,
            uid=f"CDEMOPORT{index:04d}",
            src="192.0.2.60",
            src_port=52000 + index,
            dst="203.0.113.100",
            dst_port=1000 + index,
            conn_state="SF",
        )
    )

# Connection failures: 10 failed attempts to the same destination.
for index in range(10):
    zeek.append(
        make_zeek_connection(
            offset=400 + index,
            uid=f"CDEMOFAIL{index:04d}",
            src="192.0.2.70",
            src_port=53000 + index,
            dst="203.0.113.110",
            dst_port=22,
            conn_state="REJ",
            service="ssh",
        )
    )

# Background traffic: independent successful connections.
# These add volume without artificially triggering behavioral thresholds.
for index in range(70):
    src_octet = 100 + index
    dst_octet = 120 + index

    zeek.append(
        make_zeek_connection(
            offset=500 + index * 2,
            uid=f"CDEMOBG{index:04d}",
            src=f"192.0.2.{src_octet}",
            src_port=54000 + index,
            dst=f"203.0.113.{dst_octet}",
            dst_port=443,
            conn_state="SF",
            service="ssl",
        )
    )

# An additional uncorrelated connection.
zeek.append(
    make_zeek_connection(
        offset=700,
        uid="CDEMO000000006",
        src="192.0.2.40",
        src_port=53000,
        dst="203.0.113.80",
        dst_port=443,
        conn_state="S0",
        service="ssl",
    )
)

write_jsonl("suricata-eve.json", suricata)
write_jsonl("zeek-conn.json", zeek)

# Software inventory observations on three internal hosts.
software_records = [
    {
        "host": "192.0.2.20",
        "host_p": 443,
        "software_type": "SERVER",
        "name": "nginx",
        "version": {"major": 1, "minor": 24, "minor2": 0},
    },
    {
        "host": "192.0.2.20",
        "host_p": 443,
        "software_type": "SERVER",
        "name": "OpenSSL",
        "version": {"major": 3, "minor": 0, "minor2": 13},
    },
    {
        "host": "192.0.2.30",
        "host_p": 443,
        "software_type": "SERVER",
        "name": "Apache httpd",
        "version": {"major": 2, "minor": 4, "minor2": 49},
    },
    {
        "host": "192.0.2.30",
        "host_p": 22,
        "software_type": "SERVER",
        "name": "OpenSSH",
        "version": {"major": 9, "minor": 6},
    },
    {
        "host": "192.0.2.40",
        "host_p": 5432,
        "software_type": "SERVER",
        "name": "PostgreSQL",
        "version": {"major": 16, "minor": 1},
    },
]

software = []
for index, item in enumerate(software_records, start=1):
    software.append(
        {
            "ts": epoch(BASE + timedelta(minutes=5, seconds=index)),
            "host": item["host"],
            "host_p": item["host_p"],
            "software_type": item["software_type"],
            "name": item["name"],
            "version": item["version"],
            "unparsed_version": None,
            "uid": f"CDEMOSOFTWARE{index:03d}",
        }
    )

write_jsonl("zeek-software.json", software)
