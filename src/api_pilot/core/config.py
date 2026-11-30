"""Application settings loaded from environment variables and .env."""

from functools import lru_cache
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for ApiPilot."""

    app_name: str = "ApiPilot"
    app_env: str = "dev"
    database_url: str = "sqlite:///./api_pilot.db"
    runs_dir: str = "./runs"
    cases_dir: str = "./cases"
    frontend_dist_dir: str = "./frontend/dist"

    llm_mode: Literal["mock", "openai_compatible"] = "mock"
    llm_provider: str = "deepseek"
    llm_base_url: str = "https://api.deepseek.com/v1"
    llm_api_key: str = "sk-mock-replace-me"
    llm_model: str = "deepseek-chat"
    llm_timeout_seconds: int = 60
    webhook_secret: str = ""

    max_concurrent_runs: int = 4
    max_upload_bytes: int = 20 * 1024 * 1024
    allow_private_network_urls: bool = True
    mask_request_headers: bool = True
    enable_scheduler: bool = False

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
