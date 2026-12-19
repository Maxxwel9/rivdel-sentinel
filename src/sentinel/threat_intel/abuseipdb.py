import asyncio
import ipaddress
import math
import time
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any

import httpx

from sentinel.config import Settings
from sentinel.threat_intel.models import (
    ThreatIntelResult,
    ThreatIntelStatus,
)


class AbuseIPDBClient:
    """Asynchronous client for the AbuseIPDB API v2."""

    API_URL = "https://api.abuseipdb.com/api/v2/check"
    PROVIDER_NAME = "abuseipdb"

    def __init__(
        self,
        settings: Settings,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.settings = settings
        self.http_client = http_client
        self._owns_http_client = http_client is None
        self._http_client_lock = asyncio.Lock()
        self._cache: dict[str, tuple[float, ThreatIntelResult]] = {}
        self._cache_lock = asyncio.Lock()
        self._request_semaphore = asyncio.Semaphore(settings.abuseipdb_max_concurrent_requests)
        self._cooldown_lock = asyncio.Lock()
        self._rate_limit_until: float | None = None
        self._rate_limit_retry_after: str | None = None

    @property
    def name(self) -> str:
        return self.PROVIDER_NAME

    async def check_ip(self, ip_address: str) -> ThreatIntelResult:
        """Check an IP address, using cache and bounded concurrency."""

        try:
            normalized_ip = str(ipaddress.ip_address(ip_address))
        except ValueError as exc:
            raise ValueError("Invalid IP address") from exc

        cached_result = await self._get_cached_result(normalized_ip)
        if cached_result is not None:
            return cached_result

        cooldown_result = await self._get_cooldown_result(normalized_ip)
        if cooldown_result is not None:
            return cooldown_result

        async with self._request_semaphore:
            # Recheck shared state after waiting for a request slot.
            cached_result = await self._get_cached_result(normalized_ip)
            if cached_result is not None:
                return cached_result

            cooldown_result = await self._get_cooldown_result(normalized_ip)
            if cooldown_result is not None:
                return cooldown_result

            result = await self._check_ip_uncached(normalized_ip)

            if result.status == ThreatIntelStatus.CHECKED:
                await self._store_cached_result(normalized_ip, result)

            return result

    async def _get_cached_result(
        self,
        ip_address: str,
    ) -> ThreatIntelResult | None:
        """Return a non-expired cached result, if available."""

        ttl = self.settings.abuseipdb_cache_ttl_seconds
        if ttl == 0:
            return None

        async with self._cache_lock:
            entry = self._cache.get(ip_address)
            if entry is None:
                return None

            expires_at, result = entry
            if time.monotonic() >= expires_at:
                del self._cache[ip_address]
                return None

            return result.model_copy(deep=True)

    async def _store_cached_result(
        self,
        ip_address: str,
        result: ThreatIntelResult,
    ) -> None:
        """Cache successful provider results for the configured TTL."""

        ttl = self.settings.abuseipdb_cache_ttl_seconds
        if ttl == 0:
            return

        async with self._cache_lock:
            self._cache[ip_address] = (
                time.monotonic() + ttl,
                result.model_copy(deep=True),
            )

    async def _activate_rate_limit_cooldown(
        self,
        retry_after: str | None,
    ) -> int:
        """Activate a shared cooldown after an HTTP 429 response."""

        cooldown_seconds = self._parse_retry_after(retry_after)

        async with self._cooldown_lock:
            self._rate_limit_until = time.monotonic() + cooldown_seconds
            self._rate_limit_retry_after = retry_after

        return cooldown_seconds

    def _parse_retry_after(self, value: str | None) -> int:
        """Parse Retry-After as delta-seconds or an HTTP date."""

        if value is not None:
            try:
                seconds = int(value.strip())
                if seconds >= 0:
                    return seconds
            except ValueError:
                pass

            try:
                retry_at = parsedate_to_datetime(value)
                if retry_at.tzinfo is None:
                    retry_at = retry_at.replace(tzinfo=UTC)

                remaining = (retry_at - datetime.now(UTC)).total_seconds()

                if remaining >= 0:
                    return math.ceil(remaining)
            except (TypeError, ValueError, OverflowError):
                pass

        return self.settings.abuseipdb_rate_limit_fallback_seconds

    async def _get_cooldown_result(
        self,
        ip_address: str,
    ) -> ThreatIntelResult | None:
        """Return a rate-limited result while the shared cooldown is active."""

        async with self._cooldown_lock:
            if self._rate_limit_until is None:
                return None

            remaining = self._rate_limit_until - time.monotonic()
            if remaining <= 0:
                self._rate_limit_until = None
                self._rate_limit_retry_after = None
                return None

            evidence: dict[str, Any] = {
                "cooldown_remaining_seconds": int(remaining) + 1,
            }
            if self._rate_limit_retry_after is not None:
                evidence["retry_after"] = self._rate_limit_retry_after

        return self._unknown(
            ip_address,
            "rate_limited",
            "AbuseIPDB requests are temporarily paused after HTTP 429.",
            evidence=evidence,
        )

    async def _get_http_client(self) -> httpx.AsyncClient:
        """Return the shared HTTP client, creating it lazily when needed."""

        if self.http_client is not None:
            return self.http_client

        async with self._http_client_lock:
            if self.http_client is None:
                timeout = self.settings.abuseipdb_timeout_seconds
                self.http_client = httpx.AsyncClient(timeout=timeout)

            return self.http_client

    async def aclose(self) -> None:
        """Close the HTTP client only when owned by this provider."""

        if not self._owns_http_client:
            return

        async with self._http_client_lock:
            if self.http_client is not None:
                await self.http_client.aclose()
                self.http_client = None

    async def _check_ip_uncached(
        self,
        ip_address: str,
    ) -> ThreatIntelResult:
        """Perform the actual provider lookup without cache handling."""

        try:
            parsed_ip = ipaddress.ip_address(ip_address)
        except ValueError as exc:
            raise ValueError("Invalid IP address") from exc

        normalized_ip = str(parsed_ip)

        if not parsed_ip.is_global:
            return self._unknown(
                normalized_ip,
                "non_public_ip",
                "Threat intelligence lookup is restricted to public IP addresses.",
            )

        if not self.settings.abuseipdb_enabled:
            return self._unknown(
                normalized_ip,
                "provider_disabled",
                "AbuseIPDB provider is disabled in application settings.",
            )

        api_key = self.settings.abuseipdb_api_key
        if api_key is None:
            return self._unknown(
                normalized_ip,
                "missing_api_key",
                "AbuseIPDB API key is not configured.",
            )

        headers = {
            "Key": api_key.get_secret_value(),
            "Accept": "application/json",
        }
        params = {
            "ipAddress": normalized_ip,
            "maxAgeInDays": self.settings.abuseipdb_max_age_days,
        }

        try:
            client = await self._get_http_client()
            response = await client.get(
                self.API_URL,
                headers=headers,
                params=params,
                timeout=self.settings.abuseipdb_timeout_seconds,
            )

        except httpx.TimeoutException:
            return self._unknown(
                normalized_ip,
                "timeout",
                "AbuseIPDB request timed out.",
            )
        except httpx.RequestError:
            return self._unknown(
                normalized_ip,
                "connection_error",
                "Could not connect to AbuseIPDB.",
            )

        if response.status_code == 429:
            retry_after = response.headers.get("Retry-After")
            cooldown_seconds = await self._activate_rate_limit_cooldown(retry_after)

            evidence: dict[str, Any] = {
                "cooldown_seconds": cooldown_seconds,
                "cooldown_source": ("retry_after" if retry_after is not None else "fallback"),
            }
            if retry_after is not None:
                evidence["retry_after"] = retry_after

            return self._unknown(
                normalized_ip,
                "rate_limited",
                "AbuseIPDB request limit has been reached.",
                evidence=evidence,
            )

        if response.is_error:
            return self._unknown(
                normalized_ip,
                f"http_{response.status_code}",
                f"AbuseIPDB returned HTTP {response.status_code}.",
            )

        try:
            payload = response.json()
        except ValueError:
            return self._unknown(
                normalized_ip,
                "invalid_json",
                "AbuseIPDB returned an invalid JSON response.",
            )

        return self._parse_response(normalized_ip, payload)

    def _parse_response(
        self,
        requested_ip: str,
        payload: Any,
    ) -> ThreatIntelResult:
        """Validate and normalize an AbuseIPDB response."""

        if not isinstance(payload, dict):
            return self._unknown(
                requested_ip,
                "invalid_response",
                "AbuseIPDB response must be a JSON object.",
            )

        data = payload.get("data")
        if not isinstance(data, dict):
            return self._unknown(
                requested_ip,
                "invalid_response",
                "AbuseIPDB response does not contain a valid data object.",
            )

        try:
            response_ip = ipaddress.ip_address(data["ipAddress"])
        except (KeyError, ValueError, TypeError):
            return self._unknown(
                requested_ip,
                "invalid_response",
                "AbuseIPDB response contains an invalid IP address.",
            )

        if str(response_ip) != requested_ip:
            return self._unknown(
                requested_ip,
                "ip_mismatch",
                "AbuseIPDB response IP does not match the requested address.",
            )

        if data.get("isPublic") is not True:
            return self._unknown(
                requested_ip,
                "provider_non_public_ip",
                "AbuseIPDB did not confirm that the address is public.",
            )

        confidence_score = data.get("abuseConfidenceScore")
        total_reports = data.get("totalReports")
        distinct_users = data.get("numDistinctUsers")

        if (
            not self._is_integer(confidence_score)
            or not 0 <= confidence_score <= 100
            or not self._is_integer(total_reports)
            or total_reports < 0
            or (
                distinct_users is not None
                and (not self._is_integer(distinct_users) or distinct_users < 0)
            )
        ):
            return self._unknown(
                requested_ip,
                "invalid_response",
                "AbuseIPDB response contains invalid numeric fields.",
            )

        try:
            last_reported_at = self._parse_datetime(data.get("lastReportedAt"))
        except ValueError:
            return self._unknown(
                requested_ip,
                "invalid_response",
                "AbuseIPDB response contains an invalid report timestamp.",
            )

        evidence_fields = (
            "isWhitelisted",
            "countryCode",
            "usageType",
            "isp",
            "domain",
            "isTor",
        )
        evidence = {field: data[field] for field in evidence_fields if field in data}

        evidence["source"] = "AbuseIPDB API v2"
        evidence["interpretation"] = (
            "Abuse confidence score is a provider-reported signal, "
            "not a probability that the IP address is malicious."
        )

        if confidence_score == 0:
            evidence["zero_score_note"] = (
                "No abuse confidence was reported for the selected period. "
                "This does not prove that the IP address is safe."
            )

        return ThreatIntelResult(
            ip_address=requested_ip,
            provider=self.PROVIDER_NAME,
            status=ThreatIntelStatus.CHECKED,
            confidence_score=confidence_score,
            total_reports=total_reports,
            distinct_users=distinct_users,
            last_reported_at=last_reported_at,
            max_age_days=self.settings.abuseipdb_max_age_days,
            evidence=evidence,
        )

    @staticmethod
    def _is_integer(value: Any) -> bool:
        return isinstance(value, int) and not isinstance(value, bool)

    @staticmethod
    def _parse_datetime(value: Any) -> datetime | None:
        if value is None:
            return None

        if not isinstance(value, str):
            raise ValueError("Timestamp must be a string")

        normalized = value.replace("Z", "+00:00")
        parsed = datetime.fromisoformat(normalized)

        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError("Timestamp must include timezone information")

        return parsed

    def _unknown(
        self,
        ip_address: str,
        error_code: str,
        error_message: str,
        evidence: dict[str, Any] | None = None,
    ) -> ThreatIntelResult:
        return ThreatIntelResult(
            ip_address=ip_address,
            provider=self.PROVIDER_NAME,
            status=ThreatIntelStatus.UNKNOWN,
            max_age_days=self.settings.abuseipdb_max_age_days,
            error_code=error_code,
            error_message=error_message,
            evidence=evidence or {},
        )
