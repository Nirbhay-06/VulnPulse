"""Application configuration loaded strictly from environment variables."""

from __future__ import annotations

import secrets
from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parents[3]  # repo root


class Settings(BaseSettings):
    """Runtime settings validated via Pydantic v2."""

    model_config = SettingsConfigDict(
        env_file=(".env", str(BASE_DIR / ".env")),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "VulnPulse"
    app_env: str = "development"
    log_level: str = "INFO"

    # Security — never hardcoded in production; generated ephemerally only for local dev/test
    secret_key: str = Field(default_factory=lambda: secrets.token_urlsafe(48))
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 480
    cookie_name: str = "vulnpulse_session"
    cookie_secure: bool = False
    cookie_samesite: str = "lax"

    # Database
    database_url: str = "sqlite:///./data/vulnpulse.db"

    # CORS
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:8080"

    # Scanning & Upload Guardrails
    scan_allowed_root: str = "./data/scan_root"
    max_upload_mb: int = 15
    cli_scan_timeout_seconds: int = 120

    # Threat Intelligence Feeds
    cisa_kev_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    first_epss_url: str = "https://api.first.org/data/v1/epss"
    osv_api_base_url: str = "https://api.osv.dev/v1"
    http_timeout_seconds: float = 20.0
    http_max_retries: int = 3

    # Rate Limiting
    rate_limit_auth: str = "10/minute"
    rate_limit_scan: str = "20/minute"
    rate_limit_default: str = "120/minute"

    @field_validator("cookie_samesite")
    @classmethod
    def validate_samesite(cls, value: str) -> str:
        lowered = value.lower()
        if lowered not in {"lax", "strict", "none"}:
            raise ValueError("COOKIE_SAMESITE must be one of: lax, strict, none")
        return lowered

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def is_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")

    @property
    def resolved_scan_root(self) -> Path:
        root = Path(self.scan_allowed_root)
        return root.resolve()

    def ensure_runtime_dirs(self) -> None:
        """Create local runtime directories for SQLite and allowed scan root."""
        if self.is_sqlite and self.database_url.startswith("sqlite:///"):
            raw_path = self.database_url.removeprefix("sqlite:///")
            if raw_path and raw_path != ":memory:":
                db_path = Path(raw_path)
                db_path.parent.mkdir(parents=True, exist_ok=True)
        self.resolved_scan_root.mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    """Return cached settings singleton."""
    settings = Settings()
    if settings.app_env.lower() == "production" and len(settings.secret_key) < 32:
        raise ValueError("SECRET_KEY must be at least 32 characters in production.")
    return settings
