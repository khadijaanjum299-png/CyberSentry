from functools import lru_cache
from pathlib import Path
from typing import List, Optional

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Application settings loaded from environment variables and .env file."""

    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "CyberSentry"
    APP_VERSION: str = "1.0.0"
    ENVIRONMENT: str = "development"
    LOG_LEVEL: str = "INFO"

    ALLOWED_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"
    API_ACCESS_KEY: Optional[str] = None

    # MongoDB configuration
    MONGODB_URI: str = "mongodb://localhost:27017"
    MONGODB_DB_NAME: str = "cybersentry"
    MONGODB_ALLOW_IN_MEMORY_FALLBACK: bool = True

    # OpenAI configuration (never hardcoded; fallback used if empty)
    OPENAI_API_KEY: Optional[str] = None
    OPENAI_MODEL: str = "gpt-4o-mini"
    OPENAI_TIMEOUT_SECONDS: int = 20
    OPENAI_BASE_URL: Optional[str] = None

    # Automated Log Monitoring configuration
    MONITOR_AUTO_START: bool = True
    MONITOR_INTERVAL_SECONDS: int = Field(default=15, ge=5, le=3600)
    MONITOR_SOURCE_MODE: str = "auto"  # auto | windows | linux | file | none
    WINDOWS_EVENT_CHANNEL: str = "Security"
    LINUX_AUTH_LOG_PATH: str = "/var/log/auth.log"
    WATCHED_LOG_FILE: Optional[str] = None

    # Detection rule thresholds
    FAILED_LOGIN_THRESHOLD: int = Field(default=5, ge=2, le=100)
    FAILED_LOGIN_WINDOW_MINUTES: int = Field(default=10, ge=1, le=1440)
    SUSPICIOUS_IP_LIST: str = (
        "185.220.101.42,45.155.205.91,194.26.135.77,103.145.13.50,91.240.118.168"
    )

    # File upload & report paths
    MAX_UPLOAD_SIZE_MB: int = Field(default=5, ge=1, le=25)
    REPORTS_DIR: str = str(BASE_DIR / "reports")

    @property
    def cors_origins(self) -> List[str]:
        return [o.strip() for o in self.ALLOWED_ORIGINS.split(",") if o.strip()]

    @property
    def suspicious_ips(self) -> set[str]:
        return {ip.strip() for ip in self.SUSPICIOUS_IP_LIST.split(",") if ip.strip()}

    @property
    def openai_configured(self) -> bool:
        key = (self.OPENAI_API_KEY or "").strip()
        return bool(key) and not key.startswith("your_") and "placeholder" not in key.lower()


@lru_cache()
def get_settings() -> Settings:
    return Settings()
