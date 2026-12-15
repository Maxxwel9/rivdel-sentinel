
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

