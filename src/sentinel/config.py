from functools import lru_cache
from pathlib import Path

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Application configuration loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=PROJECT_ROOT / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "RivDel Sentinel"
    app_env: str = "development"
    log_level: str = "INFO"

    data_dir: Path = PROJECT_ROOT / "data"
    reports_dir: Path = PROJECT_ROOT / "reports"

    correlation_window_seconds: int = Field(default=300, ge=1)

    abuseipdb_enabled: bool = False
    abuseipdb_api_key: SecretStr | None = Field(default=None, repr=False)
    abuseipdb_max_age_days: int = Field(default=30, ge=1, le=365)
    abuseipdb_timeout_seconds: float = Field(default=10.0, gt=0, le=120)
    abuseipdb_cache_ttl_seconds: int = Field(default=3600, ge=0, le=604800)
    abuseipdb_max_concurrent_requests: int = Field(default=5, ge=1, le=100)
    abuseipdb_rate_limit_fallback_seconds: int = Field(default=60, ge=1, le=86400)

    virustotal_enabled: bool = False
    virustotal_api_key: SecretStr | None = Field(default=None, repr=False)
    virustotal_timeout_seconds: float = Field(default=10.0, gt=0, le=120)
    virustotal_cache_ttl_seconds: int = Field(default=3600, ge=0, le=604800)
    virustotal_max_concurrent_requests: int = Field(default=5, ge=1, le=100)
    virustotal_rate_limit_fallback_seconds: int = Field(default=60, ge=1, le=86400)

    vulners_enabled: bool = False
    vulners_api_key: SecretStr | None = Field(default=None, repr=False)
    vulners_timeout_seconds: float = Field(default=15.0, gt=0, le=120)
    vulners_cache_ttl_seconds: int = Field(default=86400, ge=0, le=604800)
    vulners_max_concurrent_requests: int = Field(default=2, ge=1, le=100)
    vulners_rate_limit_fallback_seconds: int = Field(default=60, ge=1, le=86400)
    vulners_min_match_confidence: int = Field(default=70, ge=0, le=100)

    @field_validator("abuseipdb_api_key", mode="before")
    @classmethod
    def normalize_abuseipdb_api_key(cls, value):
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("virustotal_api_key", mode="before")
    @classmethod
    def normalize_virustotal_api_key(cls, value):
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("vulners_api_key", mode="before")
    @classmethod
    def normalize_vulners_api_key(cls, value):
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @model_validator(mode="after")
    def validate_abuseipdb_configuration(self) -> "Settings":
        if self.abuseipdb_enabled and self.abuseipdb_api_key is None:
            raise ValueError("ABUSEIPDB_ENABLED is true but ABUSEIPDB_API_KEY is not set")
        if self.virustotal_enabled and self.virustotal_api_key is None:
            raise ValueError("VIRUSTOTAL_ENABLED is true but VIRUSTOTAL_API_KEY is not set")
        if self.vulners_enabled and self.vulners_api_key is None:
            raise ValueError("VULNERS_ENABLED is true but VULNERS_API_KEY is not set")
        return self

    def prepare_directories(self) -> None:
        """Create application directories if they do not exist."""
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()
