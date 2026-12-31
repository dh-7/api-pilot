"""Application settings loaded from environment variables and .env."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_ALLOWED_APP_ENVS = frozenset(
    {"dev", "development", "test", "testing", "staging", "prod", "production"}
)


class Settings(BaseSettings):
    """Runtime settings for ApiPilot."""

    app_name: str = "ApiPilot"
    app_env: str = "dev"
    database_url: str = "sqlite:///./api_pilot.db"
    auto_migrate_on_startup: bool = True
    db_pool_size: int = 10
    db_max_overflow: int = 20
    db_pool_timeout_seconds: int = Field(default=30, ge=1, le=300)
    db_connect_timeout_seconds: int = Field(default=10, ge=1, le=120)
    db_statement_timeout_ms: int = Field(default=30000, ge=0, le=600000)
    db_idle_in_transaction_timeout_ms: int = Field(default=60000, ge=0, le=600000)
    runs_dir: str = "./runs"
    cases_dir: str = "./cases"
    yaml_mirror_enabled: bool = True
    backups_dir: str = "./backups"
    backup_storage_shared: bool = True
    frontend_dist_dir: str = "./frontend/dist"

    llm_mode: Literal["mock", "openai_compatible"] = "mock"
    llm_provider: str = "deepseek"
    llm_base_url: str = "https://api.deepseek.com/v1"
    llm_api_key: str = "sk-mock-replace-me"
    llm_model: str = "deepseek-chat"
    llm_timeout_seconds: int = 180
    llm_max_retries: int = 2
    llm_retry_backoff_ms: int = 300
    llm_daily_token_quota: int = 0
    llm_circuit_breaker_threshold: int = 5
    llm_circuit_breaker_cooldown_seconds: float = 30.0
    webhook_secret: str = ""

    max_concurrent_runs: int = 4
    run_dispatch_mode: Literal["embedded", "worker"] = "embedded"
    max_run_timeout_seconds: int = 7200
    subprocess_cpu_limit_seconds: int = Field(default=0, ge=0)
    subprocess_max_memory_mb: int = Field(default=0, ge=0)
    subprocess_max_nofile: int = Field(default=0, ge=0)
    worker_lease_seconds: int = 45
    worker_heartbeat_interval_seconds: float = 10.0
    worker_health_file: str = ""
    max_concurrent_ai_jobs: int = 2
    ai_batch_endpoint_concurrency: int = 2
    ai_batch_max_endpoints: int = 20
    ai_project_max_active_jobs: int = 10
    ai_job_lease_seconds: int = 90
    ai_job_heartbeat_interval_seconds: float = 15.0
    ai_giant_schema_chars: int = Field(default=24000, ge=2000)
    ai_giant_schema_max_cases: int = Field(default=12, ge=1, le=100)
    redis_url: str = ""
    max_upload_bytes: int = 20 * 1024 * 1024
    max_executor_response_bytes: int = 10 * 1024 * 1024
    allow_private_network_urls: bool = False
    allowed_target_hosts: str = ""
    data_source_sqlite_root: str = ""
    mask_request_headers: bool = True
    enable_scheduler: bool = False

    # Phase 6: Production Auth, RBAC, Encryption & Retention (Secure-by-Default)
    auth_enabled: bool = True
    apipilot_secret_key: str = "apipilot-dev-secret-key-change-in-production-32bytes"
    apipilot_encryption_key: str = ""
    access_token_expire_minutes: int = 720
    initial_admin_username: str = "admin"
    initial_admin_password: str = "Admin@123456"
    initial_admin_email: str = "admin@example.com"

    # Enterprise OIDC / OAuth2 SSO (optional)
    oidc_enabled: bool = False
    oidc_provider_name: str = "Enterprise SSO"
    oidc_discovery_url: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: str = ""
    oidc_redirect_uri: str = ""
    oidc_scopes: str = "openid profile email"
    oidc_auto_create_user: bool = True

    # Phase 7: Production Hardening, Proxy Trust, Observability & Automated Maintenance
    trusted_proxy_ips: str = ""
    cors_allowed_origins: str = ""
    public_base_url: str = ""
    enable_security_headers: bool = True
    disable_docs_in_prod: bool = True
    metrics_auth_token: str = ""
    mock_gateway_allow_anonymous: bool = False

    rate_limit_login_per_minute: int = 20
    rate_limit_llm_per_minute: int = 60
    rate_limit_debug_per_minute: int = Field(default=60, ge=1, le=600)
    rate_limit_notify_test_per_minute: int = Field(default=10, ge=1, le=120)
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

    @field_validator("app_env", mode="before")
    @classmethod
    def _validate_app_env(cls, value: object) -> str:
        """规范化 APP_ENV 大小写/空白并拒绝未知拼写，避免生产判定被静默绕过。"""
        if not isinstance(value, str):
            raise ValueError("APP_ENV must be a string")
        normalized = value.strip().lower()
        if normalized not in _ALLOWED_APP_ENVS:
            allowed = ", ".join(sorted(_ALLOWED_APP_ENVS))
            raise ValueError(f"APP_ENV must be one of: {allowed}")
        return normalized

    @property
    def is_production_env(self) -> bool:
        """单一生产环境判定入口，供启动基线、文档隐藏与安全响应头共用。"""
        return self.app_env in {"prod", "production"}


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
