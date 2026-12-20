import pytest
from pydantic import SecretStr, ValidationError

from sentinel.config import Settings


def test_default_settings():
    settings = Settings(_env_file=None)

    assert settings.app_name == "RivDel Sentinel"
    assert settings.app_env == "development"
    assert settings.log_level == "INFO"


def test_correlation_window_default():
    settings = Settings(_env_file=None)

    assert settings.correlation_window_seconds == 300


def test_custom_correlation_window():
    settings = Settings(
        _env_file=None,
        correlation_window_seconds=600,
    )

    assert settings.correlation_window_seconds == 600


def test_abuseipdb_is_disabled_by_default():
    settings = Settings(_env_file=None)

    assert settings.abuseipdb_enabled is False
    assert settings.abuseipdb_api_key is None
    assert settings.abuseipdb_max_age_days == 30
    assert settings.abuseipdb_timeout_seconds == 10.0


def test_abuseipdb_accepts_valid_configuration():
    settings = Settings(
        _env_file=None,
        abuseipdb_enabled=True,
        abuseipdb_api_key="test-api-key",
        abuseipdb_max_age_days=90,
        abuseipdb_timeout_seconds=15,
    )

    assert settings.abuseipdb_enabled is True
    assert isinstance(settings.abuseipdb_api_key, SecretStr)
    assert settings.abuseipdb_api_key.get_secret_value() == "test-api-key"
    assert settings.abuseipdb_max_age_days == 90
    assert settings.abuseipdb_timeout_seconds == 15


def test_abuseipdb_enabled_requires_api_key():
    with pytest.raises(
        ValidationError,
        match="ABUSEIPDB_API_KEY is not set",
    ):
        Settings(
            _env_file=None,
            abuseipdb_enabled=True,
        )


def test_empty_abuseipdb_api_key_is_treated_as_missing():
    settings = Settings(
        _env_file=None,
        abuseipdb_api_key="   ",
    )

    assert settings.abuseipdb_api_key is None


@pytest.mark.parametrize("max_age_days", [0, 366])
def test_abuseipdb_rejects_invalid_max_age(max_age_days):
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            abuseipdb_max_age_days=max_age_days,
        )


@pytest.mark.parametrize("timeout", [0, -1, 121])
def test_abuseipdb_rejects_invalid_timeout(timeout):
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            abuseipdb_timeout_seconds=timeout,
        )


def test_virustotal_is_disabled_by_default():
    settings = Settings(_env_file=None)

    assert settings.virustotal_enabled is False
    assert settings.virustotal_api_key is None
    assert settings.virustotal_timeout_seconds == 10.0
    assert settings.virustotal_cache_ttl_seconds == 3600
    assert settings.virustotal_max_concurrent_requests == 5


def test_virustotal_accepts_valid_configuration():
    settings = Settings(
        _env_file=None,
        virustotal_enabled=True,
        virustotal_api_key="test-virustotal-key",
        virustotal_timeout_seconds=15,
        virustotal_cache_ttl_seconds=1800,
        virustotal_max_concurrent_requests=3,
    )

    assert settings.virustotal_enabled is True
    assert isinstance(settings.virustotal_api_key, SecretStr)
    assert settings.virustotal_api_key.get_secret_value() == "test-virustotal-key"
    assert settings.virustotal_timeout_seconds == 15
    assert settings.virustotal_cache_ttl_seconds == 1800
    assert settings.virustotal_max_concurrent_requests == 3


def test_virustotal_enabled_requires_api_key():
    with pytest.raises(
        ValidationError,
        match="VIRUSTOTAL_API_KEY is not set",
    ):
        Settings(
            _env_file=None,
            virustotal_enabled=True,
        )


def test_empty_virustotal_api_key_is_treated_as_missing():
    settings = Settings(
        _env_file=None,
        virustotal_api_key="   ",
    )

    assert settings.virustotal_api_key is None


@pytest.mark.parametrize("timeout", [0, -1, 121])
def test_virustotal_rejects_invalid_timeout(timeout):
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            virustotal_timeout_seconds=timeout,
        )


@pytest.mark.parametrize("ttl", [-1, 604801])
def test_virustotal_rejects_invalid_cache_ttl(ttl):
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            virustotal_cache_ttl_seconds=ttl,
        )


@pytest.mark.parametrize("concurrency", [0, 101])
def test_virustotal_rejects_invalid_concurrency(concurrency):
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            virustotal_max_concurrent_requests=concurrency,
        )


def test_vulners_is_disabled_by_default():
    settings = Settings(_env_file=None)

    assert settings.vulners_enabled is False
    assert settings.vulners_api_key is None
    assert settings.vulners_timeout_seconds == 15.0
    assert settings.vulners_cache_ttl_seconds == 86400
    assert settings.vulners_max_concurrent_requests == 2


def test_vulners_accepts_valid_configuration():
    settings = Settings(
        _env_file=None,
        vulners_enabled=True,
        vulners_api_key="test-vulners-key",
        vulners_timeout_seconds=20,
        vulners_cache_ttl_seconds=3600,
        vulners_max_concurrent_requests=3,
    )

    assert settings.vulners_enabled is True
    assert settings.vulners_api_key.get_secret_value() == "test-vulners-key"
    assert settings.vulners_timeout_seconds == 20
    assert settings.vulners_cache_ttl_seconds == 3600
    assert settings.vulners_max_concurrent_requests == 3


def test_vulners_enabled_requires_api_key():
    with pytest.raises(
        ValidationError,
        match="VULNERS_API_KEY is not set",
    ):
        Settings(
            _env_file=None,
            vulners_enabled=True,
        )


def test_empty_vulners_api_key_is_treated_as_missing():
    settings = Settings(
        _env_file=None,
        vulners_api_key="   ",
    )

    assert settings.vulners_api_key is None


@pytest.mark.parametrize("timeout", [0, -1, 121])
def test_vulners_rejects_invalid_timeout(timeout):
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            vulners_timeout_seconds=timeout,
        )


@pytest.mark.parametrize("ttl", [-1, 604801])
def test_vulners_rejects_invalid_cache_ttl(ttl):
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            vulners_cache_ttl_seconds=ttl,
        )


@pytest.mark.parametrize("concurrency", [0, 101])
def test_vulners_rejects_invalid_concurrency(concurrency):
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            vulners_max_concurrent_requests=concurrency,
        )


def test_vulners_min_match_confidence_defaults_to_70():
    settings = Settings(_env_file=None)

    assert settings.vulners_min_match_confidence == 70


@pytest.mark.parametrize("value", [0, 50, 70, 100])
def test_vulners_min_match_confidence_accepts_valid_values(value):
    settings = Settings(
        _env_file=None,
        vulners_min_match_confidence=value,
    )

    assert settings.vulners_min_match_confidence == value


@pytest.mark.parametrize("value", [-1, 101])
def test_vulners_min_match_confidence_rejects_invalid_values(value):
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            vulners_min_match_confidence=value,
        )
