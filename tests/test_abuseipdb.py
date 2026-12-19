import asyncio
from datetime import UTC

import httpx
import pytest

from sentinel.config import Settings
from sentinel.threat_intel.abuseipdb import AbuseIPDBClient
from sentinel.threat_intel.models import ThreatIntelStatus

TEST_IP = "8.8.8.8"


def make_settings(**overrides) -> Settings:
    values = {
        "abuseipdb_enabled": True,
        "abuseipdb_api_key": "test-api-key",
        "abuseipdb_max_age_days": 30,
        "abuseipdb_timeout_seconds": 5,
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)


def make_payload(
    ip_address: str = TEST_IP,
    confidence_score: int = 75,
    total_reports: int = 12,
) -> dict:
    return {
        "data": {
            "ipAddress": ip_address,
            "isPublic": True,
            "ipVersion": 4,
            "abuseConfidenceScore": confidence_score,
            "countryCode": "US",
            "usageType": "Data Center/Web Hosting/Transit",
            "isp": "Example ISP",
            "domain": "example.com",
            "isWhitelisted": False,
            "isTor": False,
            "totalReports": total_reports,
            "numDistinctUsers": 8,
            "lastReportedAt": "2026-12-15T12:30:00+00:00",
        }
    }


def run(coroutine):
    return asyncio.run(coroutine)


def test_successful_lookup():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.params["ipAddress"] == TEST_IP
        assert request.url.params["maxAgeInDays"] == "30"
        assert request.headers["Key"] == "test-api-key"
        assert request.headers["Accept"] == "application/json"

        return httpx.Response(200, json=make_payload())

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = AbuseIPDBClient(make_settings(), http_client)
            result = await client.check_ip(TEST_IP)

        assert result.status == ThreatIntelStatus.CHECKED
        assert result.provider == "abuseipdb"
        assert result.ip_address == TEST_IP
        assert result.confidence_score == 75
        assert result.total_reports == 12
        assert result.distinct_users == 8
        assert result.max_age_days == 30
        assert result.last_reported_at is not None
        assert result.evidence["source"] == "AbuseIPDB API v2"

    run(scenario())


def test_zero_confidence_score_is_a_successful_lookup():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=make_payload(confidence_score=0, total_reports=0),
        )

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = AbuseIPDBClient(make_settings(), http_client)
            result = await client.check_ip(TEST_IP)

        assert result.status == ThreatIntelStatus.CHECKED
        assert result.confidence_score == 0
        assert result.total_reports == 0
        assert "zero_score_note" in result.evidence

    run(scenario())


def test_non_public_ip_is_not_sent_to_provider():
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=make_payload())

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = AbuseIPDBClient(make_settings(), http_client)
            result = await client.check_ip("192.168.1.10")

        assert result.status == ThreatIntelStatus.UNKNOWN
        assert result.error_code == "non_public_ip"
        assert requests == []

    run(scenario())


def test_invalid_ip_raises_value_error():
    async def scenario():
        client = AbuseIPDBClient(make_settings())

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
            client = AbuseIPDBClient(
                make_settings(abuseipdb_enabled=False),
                http_client,
            )
            result = await client.check_ip(TEST_IP)

        assert result.status == ThreatIntelStatus.UNKNOWN
        assert result.error_code == "provider_disabled"
        assert requests == []

    run(scenario())


def test_rate_limit_returns_unknown_without_retry():
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(
            429,
            headers={"Retry-After": "60"},
            json={"errors": [{"detail": "Rate limit exceeded"}]},
        )

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = AbuseIPDBClient(make_settings(), http_client)
            result = await client.check_ip(TEST_IP)

        assert result.status == ThreatIntelStatus.UNKNOWN
        assert result.error_code == "rate_limited"
        assert result.evidence["retry_after"] == "60"
        assert len(requests) == 1

    run(scenario())


def test_http_error_returns_unknown():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="Internal Server Error")

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = AbuseIPDBClient(make_settings(), http_client)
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
            client = AbuseIPDBClient(make_settings(), http_client)
            result = await client.check_ip(TEST_IP)

        assert result.status == ThreatIntelStatus.UNKNOWN
        assert result.error_code == "invalid_json"

    run(scenario())


def test_mismatched_response_ip_returns_unknown():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=make_payload(ip_address="1.1.1.1"),
        )

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = AbuseIPDBClient(make_settings(), http_client)
            result = await client.check_ip(TEST_IP)

        assert result.status == ThreatIntelStatus.UNKNOWN
        assert result.error_code == "ip_mismatch"

    run(scenario())


def test_timeout_returns_unknown():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("simulated timeout")

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = AbuseIPDBClient(make_settings(), http_client)
            result = await client.check_ip(TEST_IP)

        assert result.status == ThreatIntelStatus.UNKNOWN
        assert result.error_code == "timeout"

    run(scenario())


def test_connection_error_returns_unknown():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("simulated connection error")

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = AbuseIPDBClient(make_settings(), http_client)
            result = await client.check_ip(TEST_IP)

        assert result.status == ThreatIntelStatus.UNKNOWN
        assert result.error_code == "connection_error"

    run(scenario())


def test_api_key_is_not_in_result_or_error_message():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, text="Forbidden")

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = AbuseIPDBClient(make_settings(), http_client)
            result = await client.check_ip(TEST_IP)

        serialized = result.model_dump_json()

        assert "test-api-key" not in serialized
        assert "test-api-key" not in (result.error_message or "")

    run(scenario())


def test_invalid_numeric_response_returns_unknown():
    payload = make_payload()
    payload["data"]["abuseConfidenceScore"] = 150

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=payload)

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = AbuseIPDBClient(make_settings(), http_client)
            result = await client.check_ip(TEST_IP)

        assert result.status == ThreatIntelStatus.UNKNOWN
        assert result.error_code == "invalid_response"

    run(scenario())


def test_successful_result_is_cached():
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=make_payload())

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = AbuseIPDBClient(make_settings(), http_client)

            first = await client.check_ip(TEST_IP)
            second = await client.check_ip(TEST_IP)

        assert first.status == ThreatIntelStatus.CHECKED
        assert second.status == ThreatIntelStatus.CHECKED
        assert first.confidence_score == second.confidence_score == 75
        assert len(requests) == 1

    run(scenario())


def test_unknown_result_is_not_cached():
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if len(requests) == 1:
            return httpx.Response(500, text="Internal Server Error")
        return httpx.Response(200, json=make_payload())

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = AbuseIPDBClient(make_settings(), http_client)

            first = await client.check_ip(TEST_IP)
            second = await client.check_ip(TEST_IP)

        assert first.status == ThreatIntelStatus.UNKNOWN
        assert first.error_code == "http_500"
        assert second.status == ThreatIntelStatus.CHECKED
        assert len(requests) == 2

    run(scenario())


def test_expired_cache_entry_triggers_new_request(monkeypatch):
    import sentinel.threat_intel.abuseipdb as abuseipdb_module

    requests = []
    current_time = [100.0]

    monkeypatch.setattr(
        abuseipdb_module.time,
        "monotonic",
        lambda: current_time[0],
    )

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(
            200,
            json=make_payload(confidence_score=len(requests) * 10),
        )

    async def scenario():
        settings = make_settings(abuseipdb_cache_ttl_seconds=60)

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = AbuseIPDBClient(settings, http_client)

            first = await client.check_ip(TEST_IP)
            current_time[0] += 61
            second = await client.check_ip(TEST_IP)

        assert first.confidence_score == 10
        assert second.confidence_score == 20
        assert len(requests) == 2

    run(scenario())


def test_zero_cache_ttl_disables_caching():
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=make_payload())

    async def scenario():
        settings = make_settings(abuseipdb_cache_ttl_seconds=0)

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = AbuseIPDBClient(settings, http_client)

            await client.check_ip(TEST_IP)
            await client.check_ip(TEST_IP)

        assert len(requests) == 2

    run(scenario())


def test_max_concurrent_requests_is_respected():
    class TrackingTransport(httpx.AsyncBaseTransport):
        def __init__(self):
            self.active_requests = 0
            self.max_active_requests = 0

        async def handle_async_request(
            self,
            request: httpx.Request,
        ) -> httpx.Response:
            self.active_requests += 1
            self.max_active_requests = max(
                self.max_active_requests,
                self.active_requests,
            )

            try:
                await asyncio.sleep(0.02)
                ip_address = request.url.params["ipAddress"]
                return httpx.Response(
                    200,
                    json=make_payload(ip_address=ip_address),
                    request=request,
                )
            finally:
                self.active_requests -= 1

    async def scenario():
        transport = TrackingTransport()
        settings = make_settings(
            abuseipdb_max_concurrent_requests=2,
        )

        async with httpx.AsyncClient(transport=transport) as http_client:
            client = AbuseIPDBClient(settings, http_client)

            results = await asyncio.gather(
                client.check_ip("8.8.8.8"),
                client.check_ip("1.1.1.1"),
                client.check_ip("9.9.9.9"),
                client.check_ip("208.67.222.222"),
            )

        assert len(results) == 4
        assert all(result.status == ThreatIntelStatus.CHECKED for result in results)
        assert transport.max_active_requests == 2

    run(scenario())


def test_rate_limit_cooldown_blocks_requests_for_other_ips():
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(
            429,
            headers={"Retry-After": "60"},
        )

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = AbuseIPDBClient(make_settings(), http_client)

            first = await client.check_ip("8.8.8.8")
            second = await client.check_ip("1.1.1.1")

        assert first.error_code == "rate_limited"
        assert second.error_code == "rate_limited"
        assert second.evidence["cooldown_remaining_seconds"] > 0
        assert len(requests) == 1

    run(scenario())


def test_rate_limit_cooldown_expires(monkeypatch):
    import sentinel.threat_intel.abuseipdb as abuseipdb_module

    current_time = [100.0]
    requests = []

    monkeypatch.setattr(
        abuseipdb_module.time,
        "monotonic",
        lambda: current_time[0],
    )

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if len(requests) == 1:
            return httpx.Response(429, headers={"Retry-After": "30"})
        return httpx.Response(
            200,
            json=make_payload(
                ip_address=request.url.params["ipAddress"],
            ),
        )

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = AbuseIPDBClient(make_settings(), http_client)

            first = await client.check_ip(TEST_IP)
            blocked = await client.check_ip("1.1.1.1")

            current_time[0] += 31
            recovered = await client.check_ip("1.1.1.1")

        assert first.error_code == "rate_limited"
        assert blocked.error_code == "rate_limited"
        assert recovered.status == ThreatIntelStatus.CHECKED
        assert len(requests) == 2

    run(scenario())


def test_rate_limit_invalid_retry_after_uses_fallback():
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(
            429,
            headers={"Retry-After": "not-a-date"},
        )

    async def scenario():
        settings = make_settings(
            abuseipdb_rate_limit_fallback_seconds=45,
        )

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = AbuseIPDBClient(settings, http_client)

            first = await client.check_ip(TEST_IP)
            second = await client.check_ip("1.1.1.1")

        assert first.evidence["cooldown_seconds"] == 45
        assert second.error_code == "rate_limited"
        assert len(requests) == 1

    run(scenario())


def test_rate_limit_http_date_is_supported(monkeypatch):
    from datetime import datetime, timedelta
    from email.utils import format_datetime

    import sentinel.threat_intel.abuseipdb as abuseipdb_module

    fixed_now = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
    retry_at = fixed_now + timedelta(seconds=120)
    retry_after = format_datetime(retry_at, usegmt=True)

    monkeypatch.setattr(
        abuseipdb_module,
        "datetime",
        type(
            "FixedDateTime",
            (),
            {"now": staticmethod(lambda tz=None: fixed_now)},
        ),
    )

    client = AbuseIPDBClient(make_settings())

    assert client._parse_retry_after(retry_after) == 120


def test_waiting_requests_respect_newly_activated_cooldown():
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(
            429,
            headers={"Retry-After": "60"},
        )

    async def scenario():
        settings = make_settings(
            abuseipdb_max_concurrent_requests=1,
        )

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = AbuseIPDBClient(settings, http_client)

            results = await asyncio.gather(
                client.check_ip("8.8.8.8"),
                client.check_ip("1.1.1.1"),
                client.check_ip("9.9.9.9"),
            )

        assert all(result.error_code == "rate_limited" for result in results)
        assert len(requests) == 1

    run(scenario())


def test_owned_http_client_is_reused_and_closed(monkeypatch):
    original_async_client = httpx.AsyncClient
    created_clients = []

    def factory(*args, **kwargs):
        client = original_async_client(*args, **kwargs)
        created_clients.append(client)
        return client

    monkeypatch.setattr(
        "sentinel.threat_intel.abuseipdb.httpx.AsyncClient",
        factory,
    )

    async def scenario():
        client = AbuseIPDBClient(make_settings())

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
            client = AbuseIPDBClient(make_settings(), http_client)

            await client.aclose()

            assert not http_client.is_closed
            assert client.http_client is http_client

    run(scenario())
