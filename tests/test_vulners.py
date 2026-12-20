import asyncio
from datetime import UTC, datetime

import httpx
import pytest

from sentinel.config import Settings
from sentinel.models.software import SoftwareObservation
from sentinel.vulnerability_intel.models import VulnerabilityAuditStatus
from sentinel.vulnerability_intel.vulners import VulnersClient


def run_async(coro):
    return asyncio.run(coro)


def make_settings(**overrides):
    values = {
        "vulners_enabled": True,
        "vulners_api_key": "test-api-key",
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)


def make_observation(**overrides):
    values = {
        "observed_at": datetime(2026, 12, 20, tzinfo=UTC),
        "host": "192.168.1.10",
        "host_port": 443,
        "software_type": "web-server",
        "name": "nginx",
        "version": "1.24.0",
    }
    values.update(overrides)
    return SoftwareObservation(**values)


def make_vulners_response(
    *,
    software_input="nginx 1.24.0",
    cpe="cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*",
    confidence=0.95,
    vulnerabilities=None,
):
    if vulnerabilities is None:
        vulnerabilities = [
            {
                "id": "CVE-2025-12345",
                "title": "Example nginx vulnerability",
                "short_description": "Example vulnerability description.",
                "href": "https://vulners.com/cve/CVE-2025-12345",
                "published": "2025-01-15T10:00:00Z",
                "modified": "2025-02-01T10:00:00Z",
                "metrics": {
                    "cvss": {
                        "score": 8.1,
                        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                        "severity": "HIGH",
                    }
                },
                "exploitation": {"available": False},
                "cvelistMetrics": {},
            }
        ]

    return {
        "result": [
            {
                "input": software_input,
                "cpe": cpe,
                "confidence": confidence,
                "purls": [],
                "fixedVersion": "1.24.1",
                "vulnerabilities": vulnerabilities,
            }
        ]
    }


def make_http_client(handler):
    return httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
    )


def test_successful_vulnerability_audit():
    requested = []

    def handler(request):
        requested.append(request)

        assert request.method == "POST"
        assert str(request.url) == VulnersClient.API_URL
        assert request.headers["X-Api-Key"] == "test-api-key"

        payload = __import__("json").loads(request.content)

        assert payload["software"] == ["nginx 1.24.0"]
        assert "metrics" in payload["fields"]
        assert "cvelistMetrics" in payload["fields"]

        return httpx.Response(
            200,
            json=make_vulners_response(),
        )

    async def scenario():
        client = make_http_client(handler)
        provider = VulnersClient(make_settings(), client)

        try:
            result = await provider.audit_software(make_observation())
        finally:
            await client.aclose()

        return result

    result = run_async(scenario())

    assert len(requested) == 1
    assert result.status == VulnerabilityAuditStatus.CHECKED
    assert result.provider == "vulners"
    assert result.cpe.startswith("cpe:2.3:")
    assert result.match_confidence == 95
    assert len(result.vulnerabilities) == 1

    vulnerability = result.vulnerabilities[0]

    assert vulnerability.vulnerability_id == "CVE-2025-12345"
    assert vulnerability.cvss_score == 8.1
    assert vulnerability.severity == "HIGH"
    assert vulnerability.fixed_version == "1.24.1"


def test_successful_audit_without_vulnerabilities():
    def handler(request):
        return httpx.Response(
            200,
            json=make_vulners_response(vulnerabilities=[]),
        )

    async def scenario():
        client = make_http_client(handler)
        provider = VulnersClient(make_settings(), client)

        try:
            return await provider.audit_software(make_observation())
        finally:
            await client.aclose()

    result = run_async(scenario())

    assert result.status == VulnerabilityAuditStatus.CHECKED
    assert result.vulnerabilities == []
    assert result.match_confidence == 95


def test_no_software_match():
    def handler(request):
        return httpx.Response(
            200,
            json=make_vulners_response(
                cpe="",
                confidence=0,
                vulnerabilities=[],
            ),
        )

    async def scenario():
        client = make_http_client(handler)
        provider = VulnersClient(make_settings(), client)

        try:
            return await provider.audit_software(make_observation())
        finally:
            await client.aclose()

    result = run_async(scenario())

    assert result.status == VulnerabilityAuditStatus.NO_MATCH
    assert result.vulnerabilities == []
    assert result.cpe is None


def test_missing_software_version_is_skipped_without_request():
    requested = []

    def handler(request):
        requested.append(request)
        return httpx.Response(200, json={})

    async def scenario():
        client = make_http_client(handler)
        provider = VulnersClient(make_settings(), client)

        try:
            return await provider.audit_software(make_observation(version=None))
        finally:
            await client.aclose()

    result = run_async(scenario())

    assert result.status == VulnerabilityAuditStatus.SKIPPED
    assert result.software_version is None
    assert requested == []


def test_provider_disabled():
    async def scenario():
        client = httpx.AsyncClient(
            transport=httpx.MockTransport(lambda request: httpx.Response(200, json={}))
        )
        provider = VulnersClient(
            make_settings(vulners_enabled=False),
            client,
        )

        try:
            return await provider.audit_software(make_observation())
        finally:
            await client.aclose()

    result = run_async(scenario())

    assert result.status == VulnerabilityAuditStatus.UNKNOWN
    assert result.error_code == "provider_disabled"


def test_enabled_provider_requires_api_key():
    from pydantic import ValidationError

    with pytest.raises(
        ValidationError,
        match="VULNERS_ENABLED is true but VULNERS_API_KEY is not set",
    ):
        make_settings(
            vulners_enabled=True,
            vulners_api_key=None,
        )


@pytest.mark.parametrize(
    ("payload", "expected_error"),
    [
        ([], "invalid_response"),
        ({}, "invalid_response"),
        ({"result": []}, "invalid_response"),
        (
            {"result": [{"input": "different software", "cpe": ""}]},
            "input_mismatch",
        ),
        (
            {"result": [{"input": "nginx 1.24.0", "cpe": None}]},
            "invalid_response",
        ),
        (
            {
                "result": [
                    {
                        "input": "nginx 1.24.0",
                        "cpe": "cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*",
                        "confidence": 5,
                        "vulnerabilities": [],
                    }
                ]
            },
            "invalid_response",
        ),
        (
            {
                "result": [
                    {
                        "input": "nginx 1.24.0",
                        "cpe": "cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*",
                        "confidence": 0.9,
                        "vulnerabilities": [None],
                    }
                ]
            },
            "invalid_response",
        ),
    ],
)
def test_malformed_api_responses(payload, expected_error):
    def handler(request):
        return httpx.Response(200, json=payload)

    async def scenario():
        client = make_http_client(handler)
        provider = VulnersClient(make_settings(), client)

        try:
            return await provider.audit_software(make_observation())
        finally:
            await client.aclose()

    result = run_async(scenario())

    assert result.status == VulnerabilityAuditStatus.UNKNOWN
    assert result.error_code == expected_error


@pytest.mark.parametrize(
    ("status_code", "expected_error"),
    [
        (400, "http_400"),
        (401, "http_401"),
        (402, "http_402"),
        (500, "http_500"),
    ],
)
def test_http_errors(status_code, expected_error):
    def handler(request):
        return httpx.Response(status_code)

    async def scenario():
        client = make_http_client(handler)
        provider = VulnersClient(make_settings(), client)

        try:
            return await provider.audit_software(make_observation())
        finally:
            await client.aclose()

    result = run_async(scenario())

    assert result.status == VulnerabilityAuditStatus.UNKNOWN
    assert result.error_code == expected_error


def test_invalid_json_response():
    def handler(request):
        return httpx.Response(
            200,
            content=b"not-json",
            headers={"Content-Type": "application/json"},
        )

    async def scenario():
        client = make_http_client(handler)
        provider = VulnersClient(make_settings(), client)

        try:
            return await provider.audit_software(make_observation())
        finally:
            await client.aclose()

    result = run_async(scenario())

    assert result.status == VulnerabilityAuditStatus.UNKNOWN
    assert result.error_code == "invalid_json"


def test_timeout_is_handled():
    def handler(request):
        raise httpx.ReadTimeout("simulated timeout")

    async def scenario():
        client = make_http_client(handler)
        provider = VulnersClient(make_settings(), client)

        try:
            return await provider.audit_software(make_observation())
        finally:
            await client.aclose()

    result = run_async(scenario())

    assert result.status == VulnerabilityAuditStatus.UNKNOWN
    assert result.error_code == "timeout"


def test_connection_error_is_handled():
    def handler(request):
        raise httpx.ConnectError("simulated connection failure")

    async def scenario():
        client = make_http_client(handler)
        provider = VulnersClient(make_settings(), client)

        try:
            return await provider.audit_software(make_observation())
        finally:
            await client.aclose()

    result = run_async(scenario())

    assert result.status == VulnerabilityAuditStatus.UNKNOWN
    assert result.error_code == "connection_error"


def test_rate_limit_activates_cooldown_without_retry():
    requested = []

    def handler(request):
        requested.append(request)
        return httpx.Response(
            429,
            headers={"Retry-After": "60"},
        )

    async def scenario():
        client = make_http_client(handler)
        provider = VulnersClient(make_settings(), client)

        try:
            first = await provider.audit_software(make_observation())
            second = await provider.audit_software(make_observation(name="apache"))
        finally:
            await client.aclose()

        return first, second

    first, second = run_async(scenario())

    assert first.status == VulnerabilityAuditStatus.UNKNOWN
    assert first.error_code == "rate_limited"
    assert second.error_code == "rate_limited"
    assert len(requested) == 1


def test_successful_result_is_cached():
    requested = []

    def handler(request):
        requested.append(request)
        return httpx.Response(200, json=make_vulners_response())

    async def scenario():
        client = make_http_client(handler)
        provider = VulnersClient(make_settings(), client)

        try:
            first = await provider.audit_software(make_observation())
            second = await provider.audit_software(make_observation(host="192.168.1.20"))
        finally:
            await client.aclose()

        return first, second

    first, second = run_async(scenario())

    assert len(requested) == 1
    assert first.status == VulnerabilityAuditStatus.CHECKED
    assert second.status == VulnerabilityAuditStatus.CHECKED
    assert str(second.host) == "192.168.1.20"
    assert first.observation_id != second.observation_id


def test_injected_http_client_is_not_closed_by_provider():
    async def scenario():
        client = make_http_client(
            lambda request: httpx.Response(
                200,
                json=make_vulners_response(),
            )
        )
        provider = VulnersClient(make_settings(), client)

        await provider.aclose()

        return client.is_closed

    assert run_async(scenario()) is False
