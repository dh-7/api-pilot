"""Pydantic schemas for dynamic LLM configuration resources."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from api_pilot.schemas.test_case import MAX_DB_INT32_ID

ReasoningEffort = Literal["none", "low", "medium", "high"]
LLMTaskType = Literal[
    "generate_fast",
    "generate_standard",
    "generate_flow",
    "diagnose",
    "repair",
]
LLM_TASK_TYPES: tuple[LLMTaskType, ...] = (
    "generate_fast",
    "generate_standard",
    "generate_flow",
    "diagnose",
    "repair",
)
LLM_TASK_LABELS: dict[LLMTaskType, str] = {
    "generate_fast": "精简生成（fast）",
    "generate_standard": "标准/全维度生成",
    "generate_flow": "多接口串联流生成",
    "diagnose": "AI 根因诊断",
    "repair": "AI 受控自愈提案",
}

# enc:v2 密文长度 = 7 + ceil((utf8_bytes + 28) / 3) * 4；
# 340 字节明文加密后最多 499 字符，确保不会超出数据库列宽。
_MAX_API_KEY_UTF8_BYTES = 340


def _validate_api_key_utf8_bytes(value: str) -> str:
    """限制明文 api_key 的 UTF-8 字节数，避免加密后密文超出数据库列宽。"""
    encoded_len = len(value.encode("utf-8"))
    if encoded_len > _MAX_API_KEY_UTF8_BYTES:
        raise ValueError(
            f"api_key UTF-8 byte length ({encoded_len}) exceeds "
            f"{_MAX_API_KEY_UTF8_BYTES} bytes"
        )
    return value


class LLMConfigCreate(BaseModel):
    """Payload to register a new LLM provider configuration."""

    name: str = Field(min_length=1, max_length=200)
    provider: str = Field(min_length=1, max_length=100)
    base_url: str = Field(min_length=1, max_length=500)
    api_key: str = Field(min_length=1, max_length=_MAX_API_KEY_UTF8_BYTES)
    model: str = Field(min_length=1, max_length=200)
    is_default: bool = False
    timeout_seconds: int | None = Field(default=None, ge=10, le=600)
    reasoning_effort: ReasoningEffort | None = None
    max_tokens: int | None = Field(default=None, ge=256, le=65536)
    temperature: float | None = Field(default=None, ge=0.0, le=2.0)

    @field_validator("api_key")
    @classmethod
    def _check_api_key_bytes(cls, value: str) -> str:
        return _validate_api_key_utf8_bytes(value)


class LLMConfigUpdate(BaseModel):
    """Payload to update an LLM provider configuration (blank api_key keeps existing)."""

    name: str | None = Field(default=None, min_length=1, max_length=200)
    provider: str | None = Field(default=None, min_length=1, max_length=100)
    base_url: str | None = Field(default=None, min_length=1, max_length=500)
    api_key: str | None = Field(default=None, max_length=_MAX_API_KEY_UTF8_BYTES)
    model: str | None = Field(default=None, min_length=1, max_length=200)
    is_default: bool | None = None
    timeout_seconds: int | None = Field(default=None, ge=10, le=600)
    reasoning_effort: ReasoningEffort | None = None
    max_tokens: int | None = Field(default=None, ge=256, le=65536)
    temperature: float | None = Field(default=None, ge=0.0, le=2.0)

    @field_validator("api_key")
    @classmethod
    def _check_api_key_bytes(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_api_key_utf8_bytes(value)

    @model_validator(mode="after")
    def _reject_explicit_null_non_nullable(self) -> "LLMConfigUpdate":
        """拒绝将数据库 NOT NULL 列显式更新为 None；api_key 等可空列保留清空语义。"""
        non_nullable = ("name", "provider", "base_url", "model", "is_default")
        for field_name in non_nullable:
            if field_name in self.model_fields_set and getattr(self, field_name) is None:
                raise ValueError(f"Field '{field_name}' cannot be null")
        return self


class LLMConfigRead(BaseModel):
    """Serialized LLM configuration with masked API key only."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    provider: str
    base_url: str
    api_key_masked: str
    model: str
    is_default: bool
    timeout_seconds: int | None = None
    reasoning_effort: ReasoningEffort | None = None
    max_tokens: int | None = None
    temperature: float | None = None
    created_at: datetime


class LLMConfigTestResult(BaseModel):
    """Connectivity check result for an LLM configuration."""

    ok: bool
    mode: str
    provider: str
    model: str
    message: str


class LLMTaskRouteItemUpdate(BaseModel):
    """单条任务级模型分层路由更新项（llm_config_id=null 表示平滑回退全局默认）。"""

    model_config = ConfigDict(extra="forbid")

    task_type: LLMTaskType
    llm_config_id: int | None = Field(default=None, ge=1, le=MAX_DB_INT32_ID)
    timeout_seconds: int | None = Field(default=None, ge=10, le=600)
    reasoning_effort: ReasoningEffort | None = None
    max_tokens: int | None = Field(default=None, ge=256, le=65536)
    temperature: float | None = Field(default=None, ge=0.0, le=2.0)


class LLMTaskRoutesUpdateRequest(BaseModel):
    """批量更新任务级 LLM 分层路由请求载荷。"""

    model_config = ConfigDict(extra="forbid")

    routes: list[LLMTaskRouteItemUpdate] = Field(min_length=1, max_length=10)


class LLMTaskRouteRead(BaseModel):
    """任务级 LLM 分层路由读模型（含有效回退解析信息）。"""

    task_type: LLMTaskType
    label: str
    llm_config_id: int | None = None
    timeout_seconds: int | None = None
    reasoning_effort: ReasoningEffort | None = None
    max_tokens: int | None = None
    temperature: float | None = None
    effective_config_id: int | None = None
    effective_config_name: str
    effective_provider: str
    effective_model: str
    effective_source: Literal["task_route", "db_default", "env_fallback"]
    effective_timeout_seconds: int
    effective_reasoning_effort: ReasoningEffort | None = None
    effective_max_tokens: int | None = None
    effective_temperature: float | None = None
    updated_at: datetime | None = None
