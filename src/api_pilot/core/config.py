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
    backups_dir: str = "./backups"
    frontend_dist_dir: str = "./frontend/dist"

    llm_mode: Literal["mock", "openai_compatible"] = "mock"
    llm_provider: str = "deepseek"
    llm_base_url: str = "https://api.deepseek.com/v1"
    llm_api_key: str = "sk-mock-replace-me"
    llm_model: str = "deepseek-chat"
    llm_timeout_seconds: int = 60
    llm_max_retries: int = 2
    llm_retry_backoff_ms: int = 300
    llm_daily_token_quota: int = 0
    webhook_secret: str = ""

    max_concurrent_runs: int = 4
    max_upload_bytes: int = 20 * 1024 * 1024
    max_executor_response_bytes: int = 10 * 1024 * 1024
    allow_private_network_urls: bool = True
    allowed_target_hosts: str = ""
    mask_request_headers: bool = True
    enable_scheduler: bool = False

    # Phase 6: Production Auth, RBAC, Encryption & Retention
    auth_enabled: bool = False
    apipilot_secret_key: str = "apipilot-dev-secret-key-change-in-production-32bytes"
    apipilot_encryption_key: str = ""
    access_token_expire_minutes: int = 720
    initial_admin_username: str = "admin"
    initial_admin_password: str = "Admin@123456"
    initial_admin_email: str = "admin@example.com"

    # Phase 7: Production Hardening, Proxy Trust, Observability & Automated Maintenance
    trusted_proxy_ips: str = ""
    cors_allowed_origins: str = ""
    enable_security_headers: bool = True
    disable_docs_in_prod: bool = True
    metrics_auth_token: str = ""

    rate_limit_login_per_minute: int = 20
    rate_limit_llm_per_minute: int = 60
    max_load_concurrency_limit: int = 200
    max_load_requests_limit: int = 5000

    retention_max_days: int = 30
    retention_max_runs_per_suite: int = 200
    audit_retention_days: int = 180
    llm_usage_retention_days: int = 90
    auto_backup_cron: str = ""
    auto_retention_cron: str = ""
    backup_keep_count: int = 10
    graceful_shutdown_timeout_seconds: float = 10.0

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
