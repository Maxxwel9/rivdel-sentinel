import asyncio

import httpx
import pytest

from sentinel.config import Settings
from sentinel.threat_intel.models import ThreatIntelStatus
from sentinel.threat_intel.virustotal import VirusTotalClient

TEST_IP = "8.8.8.8"


def make_settings(**overrides) -> Settings:
    values = {
        "virustotal_enabled": True,
        "virustotal_api_key": "test-api-key",
        "virustotal_timeout_seconds": 5,
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)


def make_payload(
    ip_address: str = TEST_IP,
    malicious: int = 2,
    suspicious: int = 2,
    harmless: int = 4,
    undetected: int = 2,
) -> dict:
    return {
        "data": {
            "id": ip_address,
            "type": "ip_address",
            "attributes": {
                "last_analysis_stats": {
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "harmless": harmless,
                    "undetected": undetected,
                    "timeout": 1,
                },
                "last_analysis_date": 1797500000,
                "reputation": -5,
            },
        }
    }


def run(coroutine):
    return asyncio.run(coroutine)


def test_successful_lookup_and_score_calculation():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == f"/api/v3/ip_addresses/{TEST_IP}"
        assert request.headers["x-apikey"] == "test-api-key"
        assert request.headers["Accept"] == "application/json"
        return httpx.Response(200, json=make_payload())

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = VirusTotalClient(make_settings(), http_client)
            result = await client.check_ip(TEST_IP)

        assert result.status == ThreatIntelStatus.CHECKED
        assert result.provider == "virustotal"
        assert result.ip_address == TEST_IP
        # (2 + 0.5 * 2) / 10 * 100 = 30
        assert result.confidence_score == 30
        assert result.evidence["source"] == "VirusTotal API v3"
        assert result.evidence["total_engines"] == 10
        assert result.evidence["last_analysis_stats"]["timeout"] == 1
        assert result.evidence["reputation"] == -5
        assert result.evidence["last_analysis_date"] == 1797500000

    run(scenario())


def test_score_uses_half_weight_for_suspicious_detections():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=make_payload(
                malicious=1,
                suspicious=1,
                harmless=0,
                undetected=0,
            ),
        )

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = VirusTotalClient(make_settings(), http_client)
            result = await client.check_ip(TEST_IP)

        # (1 + 0.5 * 1) / 2 * 100 = 75
        assert result.confidence_score == 75

    run(scenario())


def test_non_public_ip_is_not_sent_to_provider():
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=make_payload())

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = VirusTotalClient(make_settings(), http_client)
            result = await client.check_ip("192.168.1.10")

        assert result.status == ThreatIntelStatus.UNKNOWN
        assert result.error_code == "non_public_ip"
        assert requests == []

    run(scenario())


def test_invalid_ip_raises_value_error():
    async def scenario():
        client = VirusTotalClient(make_settings())

        with pytest.raises(ValueError, match="Invalid IP address"):
            await client.check_ip("not-an-ip")

    run(scenario())


def test_disabled_provider_does_not_send_request():
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=make_payload())

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = VirusTotalClient(
                make_settings(virustotal_enabled=False),
                http_client,
            )
            result = await client.check_ip(TEST_IP)

        assert result.status == ThreatIntelStatus.UNKNOWN
        assert result.error_code == "provider_disabled"
        assert requests == []

    run(scenario())


def test_not_found_returns_no_data():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"error": {"code": "NotFoundError"}})

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = VirusTotalClient(make_settings(), http_client)
            result = await client.check_ip(TEST_IP)

        assert result.status == ThreatIntelStatus.NO_DATA
        assert result.confidence_score is None

    run(scenario())


def test_rate_limit_returns_unknown_without_retry():
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(429, headers={"Retry-After": "60"})

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = VirusTotalClient(make_settings(), http_client)
            result = await client.check_ip(TEST_IP)

        assert result.status == ThreatIntelStatus.UNKNOWN
        assert result.error_code == "rate_limited"
        assert result.evidence["retry_after"] == "60"
        assert len(requests) == 1

    run(scenario())


def test_rate_limit_cooldown_blocks_other_ips():
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(429, headers={"Retry-After": "60"})

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = VirusTotalClient(make_settings(), http_client)
            first = await client.check_ip(TEST_IP)
            second = await client.check_ip("1.1.1.1")

        assert first.error_code == "rate_limited"
        assert second.error_code == "rate_limited"
        assert second.evidence["cooldown_remaining_seconds"] > 0
        assert len(requests) == 1

    run(scenario())


def test_http_error_returns_unknown():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="Internal Server Error")

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = VirusTotalClient(make_settings(), http_client)
            result = await client.check_ip(TEST_IP)

        assert result.status == ThreatIntelStatus.UNKNOWN
        assert result.error_code == "http_500"

    run(scenario())


def test_invalid_json_returns_unknown():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            content=b"this is not json",
            headers={"Content-Type": "application/json"},
        )

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = VirusTotalClient(make_settings(), http_client)
            result = await client.check_ip(TEST_IP)

        assert result.status == ThreatIntelStatus.UNKNOWN
        assert result.error_code == "invalid_json"

    run(scenario())


def test_mismatched_response_ip_returns_unknown():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=make_payload("1.1.1.1"))

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = VirusTotalClient(make_settings(), http_client)
            result = await client.check_ip(TEST_IP)

        assert result.status == ThreatIntelStatus.UNKNOWN
        assert result.error_code == "ip_mismatch"

    run(scenario())


def test_invalid_analysis_statistics_returns_unknown():
    payload = make_payload()
    payload["data"]["attributes"]["last_analysis_stats"]["malicious"] = -1

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=payload)

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = VirusTotalClient(make_settings(), http_client)
            result = await client.check_ip(TEST_IP)

        assert result.status == ThreatIntelStatus.UNKNOWN
        assert result.error_code == "invalid_response"

    run(scenario())


def test_zero_total_engines_returns_unknown():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=make_payload(
                malicious=0,
                suspicious=0,
                harmless=0,
                undetected=0,
            ),
        )

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = VirusTotalClient(make_settings(), http_client)
            result = await client.check_ip(TEST_IP)

        assert result.status == ThreatIntelStatus.UNKNOWN
        assert result.error_code == "invalid_response"

    run(scenario())


def test_timeout_returns_unknown():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("simulated timeout")

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = VirusTotalClient(make_settings(), http_client)
            result = await client.check_ip(TEST_IP)

        assert result.status == ThreatIntelStatus.UNKNOWN
        assert result.error_code == "timeout"

    run(scenario())


def test_connection_error_returns_unknown():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("simulated connection error")

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = VirusTotalClient(make_settings(), http_client)
            result = await client.check_ip(TEST_IP)

        assert result.status == ThreatIntelStatus.UNKNOWN
        assert result.error_code == "connection_error"

    run(scenario())


def test_api_key_is_not_in_result_or_error_message():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, text="Forbidden")

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = VirusTotalClient(make_settings(), http_client)
            result = await client.check_ip(TEST_IP)

        serialized = result.model_dump_json()
        assert "test-api-key" not in serialized
        assert "test-api-key" not in (result.error_message or "")

    run(scenario())


def test_successful_result_is_cached():
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=make_payload())

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = VirusTotalClient(make_settings(), http_client)
            first = await client.check_ip(TEST_IP)
            second = await client.check_ip(TEST_IP)

        assert first.status == ThreatIntelStatus.CHECKED
        assert second.status == ThreatIntelStatus.CHECKED
        assert first.confidence_score == second.confidence_score
        assert len(requests) == 1

    run(scenario())


def test_unknown_result_is_not_cached():
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if len(requests) == 1:
            return httpx.Response(500)
        return httpx.Response(200, json=make_payload())

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = VirusTotalClient(make_settings(), http_client)
            first = await client.check_ip(TEST_IP)
            second = await client.check_ip(TEST_IP)

        assert first.status == ThreatIntelStatus.UNKNOWN
        assert second.status == ThreatIntelStatus.CHECKED
        assert len(requests) == 2

    run(scenario())


def test_zero_cache_ttl_disables_caching():
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=make_payload())

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = VirusTotalClient(
                make_settings(virustotal_cache_ttl_seconds=0),
                http_client,
            )
            await client.check_ip(TEST_IP)
            await client.check_ip(TEST_IP)

        assert len(requests) == 2

    run(scenario())


def test_owned_http_client_is_reused_and_closed(monkeypatch):
    original_async_client = httpx.AsyncClient
    created_clients = []

    def factory(*args, **kwargs):
        client = original_async_client(*args, **kwargs)
        created_clients.append(client)
        return client

    monkeypatch.setattr(
        "sentinel.threat_intel.virustotal.httpx.AsyncClient",
        factory,
    )

    async def scenario():
        client = VirusTotalClient(make_settings())

        first = await client._get_http_client()
        second = await client._get_http_client()

        assert first is second
        assert len(created_clients) == 1
        assert not first.is_closed

        await client.aclose()

        assert first.is_closed
        assert client.http_client is None

    run(scenario())


def test_aclose_does_not_close_injected_http_client():
    async def scenario():
        async with httpx.AsyncClient() as http_client:
            client = VirusTotalClient(make_settings(), http_client)

            await client.aclose()

            assert not http_client.is_closed
            assert client.http_client is http_client

    run(scenario())
