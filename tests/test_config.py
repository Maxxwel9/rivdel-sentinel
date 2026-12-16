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
