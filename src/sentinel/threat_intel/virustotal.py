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


class VirusTotalClient:
    """Asynchronous client for the VirusTotal API v3."""

    API_URL = "https://www.virustotal.com/api/v3/ip_addresses"
    PROVIDER_NAME = "virustotal"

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
        self._request_semaphore = asyncio.Semaphore(settings.virustotal_max_concurrent_requests)
        self._cooldown_lock = asyncio.Lock()
        self._rate_limit_until: float | None = None
        self._rate_limit_retry_after: str | None = None

    @property
    def name(self) -> str:
        return self.PROVIDER_NAME

    async def check_ip(self, ip_address: str) -> ThreatIntelResult:
        """Check a public IP address using cache and bounded concurrency."""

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
        ttl = self.settings.virustotal_cache_ttl_seconds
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
        ttl = self.settings.virustotal_cache_ttl_seconds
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
        cooldown_seconds = self._parse_retry_after(retry_after)

        async with self._cooldown_lock:
            self._rate_limit_until = time.monotonic() + cooldown_seconds
            self._rate_limit_retry_after = retry_after

        return cooldown_seconds

    def _parse_retry_after(self, value: str | None) -> int:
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

        return self.settings.virustotal_rate_limit_fallback_seconds

    async def _get_cooldown_result(
        self,
        ip_address: str,
    ) -> ThreatIntelResult | None:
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
            "VirusTotal requests are temporarily paused after HTTP 429.",
            evidence=evidence,
        )

    async def _get_http_client(self) -> httpx.AsyncClient:
        """Return the shared HTTP client, creating it lazily when needed."""

        if self.http_client is not None:
            return self.http_client

        async with self._http_client_lock:
            if self.http_client is None:
                timeout = self.settings.virustotal_timeout_seconds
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
        parsed_ip = ipaddress.ip_address(ip_address)
        normalized_ip = str(parsed_ip)

        if not parsed_ip.is_global:
            return self._unknown(
                normalized_ip,
                "non_public_ip",
                "Threat intelligence lookup is restricted to public IP addresses.",
            )

        if not self.settings.virustotal_enabled:
            return self._unknown(
                normalized_ip,
                "provider_disabled",
                "VirusTotal provider is disabled in application settings.",
            )

        api_key = self.settings.virustotal_api_key
        if api_key is None:
            return self._unknown(
                normalized_ip,
                "missing_api_key",
                "VirusTotal API key is not configured.",
            )

        headers = {
            "x-apikey": api_key.get_secret_value(),
            "Accept": "application/json",
        }
        url = f"{self.API_URL}/{normalized_ip}"

        try:
            client = await self._get_http_client()
            response = await client.get(
                url,
                headers=headers,
                timeout=self.settings.virustotal_timeout_seconds,
            )

        except httpx.TimeoutException:
            return self._unknown(
                normalized_ip,
                "timeout",
                "VirusTotal request timed out.",
            )
        except httpx.RequestError:
            return self._unknown(
                normalized_ip,
                "connection_error",
                "Could not connect to VirusTotal.",
            )

        if response.status_code == 404:
            return ThreatIntelResult(
                ip_address=normalized_ip,
                provider=self.PROVIDER_NAME,
                status=ThreatIntelStatus.NO_DATA,
                evidence={
                    "source": "VirusTotal API v3",
                    "reason": "No IP address report was found.",
                },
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
                "VirusTotal request limit has been reached.",
                evidence=evidence,
            )

        if response.is_error:
            return self._unknown(
                normalized_ip,
                f"http_{response.status_code}",
                f"VirusTotal returned HTTP {response.status_code}.",
            )

        try:
            payload = response.json()
        except ValueError:
            return self._unknown(
                normalized_ip,
                "invalid_json",
                "VirusTotal returned an invalid JSON response.",
            )

        return self._parse_response(normalized_ip, payload)

    def _parse_response(
        self,
        requested_ip: str,
        payload: Any,
    ) -> ThreatIntelResult:
        if not isinstance(payload, dict):
            return self._unknown(
                requested_ip,
                "invalid_response",
                "VirusTotal response must be a JSON object.",
            )

        data = payload.get("data")
        if not isinstance(data, dict):
            return self._unknown(
                requested_ip,
                "invalid_response",
                "VirusTotal response does not contain a valid data object.",
            )

        response_id = data.get("id")
        if not isinstance(response_id, str):
            return self._unknown(
                requested_ip,
                "invalid_response",
                "VirusTotal response does not contain a valid IP identifier.",
            )

        try:
            normalized_response_ip = str(ipaddress.ip_address(response_id))
        except ValueError:
            return self._unknown(
                requested_ip,
                "invalid_response",
                "VirusTotal response contains an invalid IP identifier.",
            )

        if normalized_response_ip != requested_ip:
            return self._unknown(
                requested_ip,
                "ip_mismatch",
                "VirusTotal response IP does not match the requested address.",
            )

        attributes = data.get("attributes")
        if not isinstance(attributes, dict):
            return self._unknown(
                requested_ip,
                "invalid_response",
                "VirusTotal response does not contain valid attributes.",
            )

        stats = attributes.get("last_analysis_stats")
        if not isinstance(stats, dict):
            return self._unknown(
                requested_ip,
                "invalid_response",
                "VirusTotal response does not contain analysis statistics.",
            )

        stat_names = (
            "malicious",
            "suspicious",
            "harmless",
            "undetected",
        )

        normalized_stats: dict[str, int] = {}
        for name in stat_names:
            value = stats.get(name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                return self._unknown(
                    requested_ip,
                    "invalid_response",
                    "VirusTotal response contains invalid analysis statistics.",
                )
            normalized_stats[name] = value

        total_engines = sum(normalized_stats.values())
        if total_engines == 0:
            return self._unknown(
                requested_ip,
                "invalid_response",
                "VirusTotal returned no usable analysis results.",
            )

        weighted_detections = normalized_stats["malicious"] + 0.5 * normalized_stats["suspicious"]
        last_analysis_date = attributes.get("last_analysis_date")
        if last_analysis_date is not None and (
            not isinstance(last_analysis_date, int)
            or isinstance(last_analysis_date, bool)
            or last_analysis_date < 0
        ):
            return self._unknown(
                requested_ip,
                "invalid_response",
                "VirusTotal response contains an invalid analysis timestamp.",
            )

        reputation = attributes.get("reputation")
        if reputation is not None and (
            not isinstance(reputation, int) or isinstance(reputation, bool)
        ):
            return self._unknown(
                requested_ip,
                "invalid_response",
                "VirusTotal response contains an invalid reputation value.",
            )

        confidence_score = int(weighted_detections / total_engines * 100 + 0.5)

        evidence: dict[str, Any] = {
            "source": "VirusTotal API v3",
            "last_analysis_stats": dict(stats),
            "total_engines": total_engines,
            "weighted_detections": weighted_detections,
            "score_formula": (
                "(malicious + 0.5 * suspicious) / "
                "(malicious + suspicious + harmless + undetected) * 100"
            ),
            "interpretation": (
                "Normalized share of weighted engine detections. "
                "This is a threat intelligence signal, not a probability "
                "that the IP address is malicious."
            ),
        }

        if reputation is not None:
            evidence["reputation"] = reputation

        if last_analysis_date is not None:
            evidence["last_analysis_date"] = last_analysis_date

        return ThreatIntelResult(
            ip_address=requested_ip,
            provider=self.PROVIDER_NAME,
            status=ThreatIntelStatus.CHECKED,
            confidence_score=confidence_score,
            evidence=evidence,
        )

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
            error_code=error_code,
            error_message=error_message,
            evidence=evidence or {},
        )
