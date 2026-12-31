"""项目级契约与规则 Mock 桩 Pydantic 模型定义。"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from api_pilot.schemas.test_case import MAX_DB_INT32_ID

ALLOWED_HTTP_METHODS: tuple[str, ...] = (
    "GET",
    "POST",
    "PUT",
    "PATCH",
    "DELETE",
    "HEAD",
    "OPTIONS",
)


def _normalize_http_method(value: str) -> str:
    upper = value.strip().upper()
    if upper not in ALLOWED_HTTP_METHODS:
        raise ValueError(
            f"Unsupported HTTP method {value!r}; allowed: {', '.join(ALLOWED_HTTP_METHODS)}"
        )
    return upper


def _normalize_path_pattern(value: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("path_pattern 不能为空")
    if not cleaned.startswith("/"):
        cleaned = "/" + cleaned
    return cleaned


class MockStubBase(BaseModel):
    """Mock 规则公共字段与校验逻辑。"""

    endpoint_id: int | None = Field(default=None, ge=1, le=MAX_DB_INT32_ID)
    name: str = Field(min_length=1, max_length=200)
    method: str = Field(default="GET", max_length=16)
    path_pattern: str = Field(min_length=1, max_length=1000)
    status_code: int = Field(default=200, ge=100, le=599)
    delay_ms: int = Field(default=0, ge=0, le=5000)
    enabled: bool = True
    match_query: dict[str, str] = Field(default_factory=dict)
    match_headers: dict[str, str] = Field(default_factory=dict)
    response_headers: dict[str, str] = Field(default_factory=dict)
    response_body: Any = None

    @field_validator("method")
    @classmethod
    def validate_method(cls, value: str) -> str:
        return _normalize_http_method(value)

    @field_validator("path_pattern", mode="before")
    @classmethod
    def validate_path_pattern(cls, value: Any) -> Any:
        # 先补前导 "/" 再执行 max_length=1000 校验，防止规范化后超长放行进数据库。
        if not isinstance(value, str):
            return value
        return _normalize_path_pattern(value)


class MockStubCreate(MockStubBase):
    """创建项目 Mock Stub 请求体。"""


class MockStubUpdate(BaseModel):
    """更新项目 Mock Stub 请求体。"""

    endpoint_id: int | None = Field(default=None, ge=1, le=MAX_DB_INT32_ID)
    name: str | None = Field(default=None, min_length=1, max_length=200)
    method: str | None = Field(default=None, max_length=16)
    path_pattern: str | None = Field(default=None, min_length=1, max_length=1000)
    status_code: int | None = Field(default=None, ge=100, le=599)
    delay_ms: int | None = Field(default=None, ge=0, le=5000)
    enabled: bool | None = None
    match_query: dict[str, str] | None = None
    match_headers: dict[str, str] | None = None
    response_headers: dict[str, str] | None = None
    response_body: Any = None

    @field_validator("method")
    @classmethod
    def validate_optional_method(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _normalize_http_method(value)

    @field_validator("path_pattern", mode="before")
    @classmethod
    def validate_optional_path_pattern(cls, value: Any) -> Any:
        # 先补前导 "/" 再执行 max_length=1000 校验，防止规范化后超长放行进数据库。
        if not isinstance(value, str):
            return value
        return _normalize_path_pattern(value)


    @model_validator(mode="after")
    def validate_non_nullable_fields(self) -> MockStubUpdate:
        """拒绝将数据库 NOT NULL 列显式更新为 None，避免触发 IntegrityError。"""
        non_nullable = (
            "name",
            "method",
            "path_pattern",
            "status_code",
            "delay_ms",
            "enabled",
            "match_query",
            "match_headers",
            "response_headers",
        )
        for field_name in non_nullable:
            if field_name in self.model_fields_set and getattr(self, field_name) is None:
                raise ValueError(f"Field '{field_name}' cannot be null")
        return self


class MockStubRead(BaseModel):
    """Mock Stub 响应模型。"""

    model_config = ConfigDict(from_attributes=True)

    id: int
    project_id: int
    endpoint_id: int | None = Field(default=None, ge=1, le=MAX_DB_INT32_ID)
    name: str
    method: str
    path_pattern: str
    status_code: int
    delay_ms: int
    enabled: bool
    match_query: dict[str, str]
    match_headers: dict[str, str]
    response_headers: dict[str, str]
    response_body: Any = None
    hit_count: int
    created_at: datetime
    updated_at: datetime


class HarToMocksResponse(BaseModel):
    """HAR 1.2 录制流量转换为项目 Mock 桩的结果摘要。"""

    created: int
    updated: int
    skipped: int
    stubs: list[MockStubRead]


class MockTokenRead(BaseModel):
    """项目级 Mock 网关访问令牌脱敏状态响应模型（不含明文）。"""

    project_id: int
    has_active_token: bool = False
    token_prefix: str | None = None
    created_at: datetime | None = None
    last_used_at: datetime | None = None
    header_name: str = "X-ApiPilot-Mock-Token"
    anonymous_allowed: bool


class MockTokenRotateResponse(BaseModel):
    """签发或轮转项目级 Mock 网关令牌的一次性响应模型（仅本次返回明文）。"""

    project_id: int
    mock_token: str
    token_prefix: str
    created_at: datetime
    header_name: str = "X-ApiPilot-Mock-Token"
    anonymous_allowed: bool
