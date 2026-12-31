"""Pydantic schemas for multi-user authentication, project RBAC, API tokens, audit & ops."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from api_pilot.schemas.test_case import MAX_DB_INT32_ID

ProjectRole = Literal["admin", "maintainer", "viewer"]


class AuthStatusResponse(BaseModel):
    """Public authentication configuration status for frontend bootstrap."""

    auth_enabled: bool
    authenticated: bool
    oidc_enabled: bool = False
    oidc_provider_name: str = "Enterprise SSO"
    user: "UserRead | None" = None


class LoginRequest(BaseModel):
    """Credentials payload for POST /api/v1/auth/login."""

    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=200)


class OidcExchangeRequest(BaseModel):
    """One-time OIDC code exchange payload for POST /api/v1/auth/oidc/exchange."""

    code: str = Field(min_length=8, max_length=256)


class UserRead(BaseModel):
    """Serialized user account representation."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    email: str | None = None
    is_superadmin: bool
    is_active: bool
    must_change_password: bool = False
    last_login_at: datetime | None = None
    created_at: datetime


class LoginResponse(BaseModel):
    """JWT access token and user profile returned upon login."""

    access_token: str
    token_type: str = "bearer"
    expires_in_seconds: int
    user: UserRead


def _validate_password_strength(value: str) -> str:
    """校验密码强度：至少 8 位且同时包含至少 1 个字母与 1 个数字。"""
    if len(value) < 8:
        raise ValueError("Password must be at least 8 characters long")
    has_alpha = any(ch.isascii() and ch.isalpha() for ch in value)
    has_digit = any(ch.isdigit() for ch in value)
    if not (has_alpha and has_digit):
        raise ValueError("Password must contain at least one letter and one digit")
    return value


class ChangePasswordRequest(BaseModel):
    """Payload for a user changing their own password."""

    current_password: str = Field(min_length=1, max_length=200)
    new_password: str = Field(min_length=8, max_length=200)

    @field_validator("new_password")
    @classmethod
    def _check_new_password(cls, value: str) -> str:
        return _validate_password_strength(value)


class UserCreate(BaseModel):
    """Superadmin payload to create a new user account."""

    username: str = Field(min_length=2, max_length=100)
    email: str | None = Field(default=None, max_length=255)
    password: str = Field(min_length=8, max_length=200)
    is_superadmin: bool = False
    is_active: bool = True

    @field_validator("password")
    @classmethod
    def _check_create_password(cls, value: str) -> str:
        return _validate_password_strength(value)


class UserUpdate(BaseModel):
    """Superadmin payload to update user attributes or reset password."""

    email: str | None = Field(default=None, max_length=255)
    password: str | None = Field(default=None, min_length=8, max_length=200)
    is_superadmin: bool | None = None
    is_active: bool | None = None

    @field_validator("password")
    @classmethod
    def _check_update_password(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_password_strength(value)

    @model_validator(mode="after")
    def _reject_explicit_null_non_nullable(self) -> "UserUpdate":
        """拒绝将数据库 NOT NULL 列显式更新为 None；email/password 允许显式 null。"""
        for field_name in ("is_superadmin", "is_active"):
            if field_name in self.model_fields_set and getattr(self, field_name) is None:
                raise ValueError(f"Field '{field_name}' cannot be null")
        return self


class ProjectMemberCreate(BaseModel):
    """Payload to add or update a project RBAC member."""

    user_id: int | None = Field(default=None, ge=1, le=MAX_DB_INT32_ID)
    username: str | None = Field(default=None, max_length=100)
    role: ProjectRole = "maintainer"


class ProjectMemberUpdate(BaseModel):
    """Payload to update an existing project member's role."""

    role: ProjectRole


class ProjectMemberRead(BaseModel):
    """Serialized project member entry enriched with user metadata."""

    id: int
    project_id: int
    user_id: int
    username: str
    email: str | None = None
    is_superadmin: bool = False
    role: ProjectRole
    created_at: datetime


class ApiTokenCreate(BaseModel):
    """Payload to issue a project or global CI/CD API token."""

    name: str = Field(min_length=1, max_length=200)
    role: ProjectRole = "maintainer"
    expires_in_days: int | None = Field(default=90, ge=1, le=3650)


class ApiTokenRead(BaseModel):
    """Serialized API token metadata (never includes raw token after creation)."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    project_id: int | None
    user_id: int
    name: str
    token_prefix: str
    role: ProjectRole
    expires_at: datetime | None = None
    last_used_at: datetime | None = None
    created_at: datetime


class ApiTokenIssuedResponse(ApiTokenRead):
    """One-time response containing the plaintext API token upon creation."""

    raw_token: str


class AuditLogRead(BaseModel):
    """Serialized audit log entry."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    project_id: int | None = None
    actor_user_id: int | None = None
    actor_username: str
    action: str
    resource_type: str
    resource_id: str | None = None
    detail: dict[str, Any]
    ip_address: str | None = None
    request_id: str | None = None
    created_at: datetime


class LLMUsageLogRead(BaseModel):
    """Serialized single LLM token usage log record."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    project_id: int | None = None
    user_id: int | None = None
    llm_config_id: int | None = None
    provider: str
    model: str
    operation_type: str
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    latency_ms: int
    status: str
    error_msg: str | None = None
    created_at: datetime


class LLMUsageOperationBreakdown(BaseModel):
    """Aggregated token usage per operation type (generate, flow, diagnose, repair)."""

    operation_type: str
    call_count: int
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    avg_latency_ms: float


class ProjectLLMUsageSummary(BaseModel):
    """Project or platform LLM token consumption and daily quota status."""

    project_id: int | None = None
    total_calls: int
    success_calls: int
    error_calls: int
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    today_tokens: int
    daily_token_quota: int
    quota_remaining: int | None = None
    avg_latency_ms: float
    by_operation: list[LLMUsageOperationBreakdown]
    recent_logs: list[LLMUsageLogRead]


class BackupRecordRead(BaseModel):
    """Metadata of an online hot-backup archive file."""

    filename: str
    size_bytes: int
    created_at: str


class RetentionCleanupRequest(BaseModel):
    """Optional overrides for manual retention cleanup trigger."""

    max_days: int | None = Field(default=None, ge=0, le=3650)
    max_runs_per_suite: int | None = Field(default=None, ge=1, le=10000)


class RetentionCleanupResponse(BaseModel):
    """Result summary returned after running retention cleanup."""

    deleted_runs: int
    deleted_run_dirs: int
    deleted_audit_logs: int = 0
    deleted_llm_usage_logs: int = 0
    deleted_ai_jobs: int = 0
    max_days: int
    max_runs_per_suite: int
