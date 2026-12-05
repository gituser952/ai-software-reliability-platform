"""Application configuration loaded from environment variables and defaults."""

from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for the reliability platform.

    Environment variables use the ``RELIABILITY_`` prefix, for example
    ``RELIABILITY_ERROR_THRESHOLD=5``.
    """

    model_config = SettingsConfigDict(
        env_prefix="RELIABILITY_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = Field(default="AI Reliability Platform")
    log_level: str = Field(default="INFO")
    database_path: Path = Field(
        default=Path("data/reliability.db"),
        description="Filesystem path to the SQLite database file.",
    )
    error_threshold: int = Field(
        default=3,
        ge=1,
        description="Minimum matching error events in a window to open an incident.",
    )
    window_seconds: int = Field(
        default=300,
        ge=1,
        description="Time window (in seconds) for grouping related error events.",
    )

    # Optional LLM adapter settings (never required for core offline operation)
    llm_base_url: str | None = Field(
        default=None,
        description="Base URL for an OpenAI-compatible chat completions API.",
    )
    llm_model: str | None = Field(
        default=None,
        description="Model identifier passed to the optional LLM provider.",
    )
    llm_api_key: SecretStr | None = Field(
        default=None,
        description="Optional API key stored as SecretStr so it is never printed in logs.",
    )
    llm_timeout_seconds: float = Field(
        default=30.0,
        gt=0,
        description="HTTP timeout in seconds for optional LLM requests.",
    )


def get_settings() -> Settings:
    """Return a fresh ``Settings`` instance loaded from the environment."""
    return Settings()
