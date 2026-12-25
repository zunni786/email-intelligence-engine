"""Typed application settings loaded from the local .env file."""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ENV_FILE = PROJECT_ROOT / ".env"

_MONGO_DB_NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$")
_SMTP_FROM_PATTERN = re.compile(r"^[^@\s<>]+@[^@\s<>]+$")
_ALLOWED_LOG_LEVELS = {"critical", "error", "warning", "info", "debug", "trace"}


class Settings(BaseSettings):
    """Runtime configuration for the local email intelligence engine.

    Every field maps to an environment variable of the same name (case
    insensitive). Values are read from ``.env`` in the project root and can be
    overridden by real environment variables.
    """

    model_config = SettingsConfigDict(
        env_file=str(ENV_FILE),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
        validate_default=True,
    )

    # Application
    app_name: str = Field(
        default="Email Intelligence Engine", min_length=1, max_length=100
    )
    app_version: str = Field(default="1.0.0", min_length=1, max_length=32)
    app_host: str = Field(default="127.0.0.1", min_length=1, max_length=255)
    app_port: int = Field(default=8000, ge=1, le=65535)
    app_reload: bool = False
    log_level: str = Field(default="info", min_length=1, max_length=20)

    # Local MongoDB
    mongo_uri: str = Field(
        default="mongodb://localhost:27017", min_length=10, max_length=2048
    )
    mongo_db_name: str = Field(
        default="email_extractor_db", min_length=1, max_length=63
    )
    mongo_connect_timeout_ms: int = Field(default=5000, ge=500, le=60000)
    mongo_server_selection_timeout_ms: int = Field(default=5000, ge=500, le=60000)

    # Google Gemini Free API
    gemini_api_key: SecretStr | None = None
    gemini_model: str = Field(
        default="gemini-3.5-flash-lite", min_length=1, max_length=100
    )
    gemini_fallback_model: str = Field(
        default="gemini-3.5-flash", min_length=1, max_length=100
    )
    gemini_timeout_seconds: float = Field(default=60.0, ge=5.0, le=300.0)
    gemini_max_retries: int = Field(default=4, ge=1, le=10)

    # Layer 1: Crawling and PDF extraction
    crawl_page_timeout_ms: int = Field(default=15000, ge=3000, le=120000)
    crawl_max_pages: int = Field(default=25, ge=1, le=100)
    crawl_max_pdfs: int = Field(default=5, ge=0, le=20)
    crawl_pdf_max_mb: float = Field(default=5.0, gt=0.0, le=50.0)

    # Quick scan mode: lighter crawl (fewer pages/PDFs) and GitHub-only OSINT
    quick_scan_max_pages: int = Field(default=6, ge=1, le=100)
    quick_scan_max_pdfs: int = Field(default=1, ge=0, le=20)

    # Layer 2: OSINT and controlled aggressive search dorking
    osint_timeout_seconds: float = Field(default=30.0, ge=3.0, le=120.0)
    osint_wayback_snapshot_limit: int = Field(default=5, ge=1, le=10)
    osint_dork_result_fetch_limit: int = Field(default=5, ge=0, le=20)
    # Optional free GitHub token. Basic commit and issue search work without it.
    github_token: SecretStr | None = None
    dork_min_delay_seconds: float = Field(default=3.5, ge=0.0, le=30.0)
    dork_max_delay_seconds: float = Field(default=7.5, ge=0.0, le=60.0)

    # Layer 5: Live Port 25 SMTP verification
    smtp_port: int = Field(default=25, ge=1, le=65535)
    smtp_timeout_seconds: float = Field(default=10.0, ge=2.0, le=60.0)
    smtp_mail_from: str = Field(
        default="verify@localhost", min_length=3, max_length=254
    )
    smtp_delay_min_seconds: float = Field(default=0.5, ge=0.0, le=10.0)
    smtp_delay_max_seconds: float = Field(default=1.2, ge=0.0, le=20.0)

    # Bulk queue
    bulk_max_domains: int = Field(default=100, ge=1, le=100)

    @field_validator(
        "app_name", "app_version", "app_host", "gemini_model", "gemini_fallback_model"
    )
    @classmethod
    def _strip_required_text(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Value must not be blank.")
        return stripped

    @field_validator("log_level")
    @classmethod
    def _normalise_log_level(cls, value: str) -> str:
        level = value.strip().lower()
        if level not in _ALLOWED_LOG_LEVELS:
            allowed = ", ".join(sorted(_ALLOWED_LOG_LEVELS))
            raise ValueError(f"LOG_LEVEL must be one of: {allowed}.")
        return level

    @field_validator("mongo_uri")
    @classmethod
    def _validate_mongo_uri(cls, value: str) -> str:
        uri = value.strip()
        if not uri.startswith(("mongodb://", "mongodb+srv://")):
            raise ValueError("MONGO_URI must start with mongodb:// or mongodb+srv://.")
        return uri

    @field_validator("mongo_db_name")
    @classmethod
    def _validate_mongo_db_name(cls, value: str) -> str:
        name = value.strip()
        if not _MONGO_DB_NAME_PATTERN.fullmatch(name):
            raise ValueError(
                "MONGO_DB_NAME may contain only letters, digits, underscores, and hyphens "
                "and must start with a letter or digit."
            )
        return name

    @field_validator("gemini_api_key", "github_token", mode="before")
    @classmethod
    def _normalise_optional_secret(cls, value: object) -> object:
        if value is None:
            return None
        if isinstance(value, SecretStr):
            raw_value = value.get_secret_value().strip()
        else:
            raw_value = str(value).strip()
        return raw_value or None

    @field_validator("smtp_mail_from")
    @classmethod
    def _validate_smtp_mail_from(cls, value: str) -> str:
        address = value.strip()
        if not _SMTP_FROM_PATTERN.fullmatch(address):
            raise ValueError(
                "SMTP_MAIL_FROM must be a simple email address such as verify@localhost."
            )
        return address

    @model_validator(mode="after")
    def _validate_delay_ranges(self) -> "Settings":
        if self.smtp_delay_max_seconds < self.smtp_delay_min_seconds:
            raise ValueError(
                "SMTP_DELAY_MAX_SECONDS must be greater than or equal to SMTP_DELAY_MIN_SECONDS."
            )
        if self.dork_max_delay_seconds < self.dork_min_delay_seconds:
            raise ValueError(
                "DORK_MAX_DELAY_SECONDS must be greater than or equal to DORK_MIN_DELAY_SECONDS."
            )
        return self

    @property
    def static_dir(self) -> Path:
        """Absolute path to the static dashboard assets."""
        return PROJECT_ROOT / "static"

    @property
    def gemini_api_key_value(self) -> str | None:
        """Return the raw Gemini API key, or ``None`` when it is not configured."""
        if self.gemini_api_key is None:
            return None
        value = self.gemini_api_key.get_secret_value().strip()
        return value or None

    @property
    def gemini_key_configured(self) -> bool:
        """Whether a non-empty Gemini API key is available."""
        return self.gemini_api_key_value is not None

    @property
    def github_token_value(self) -> str | None:
        """Return the optional GitHub token, or ``None`` when not configured."""
        if self.github_token is None:
            return None
        value = self.github_token.get_secret_value().strip()
        return value or None


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the cached application settings instance."""
    return Settings()
