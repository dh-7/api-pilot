"""异步 AI 用例生成任务的 Pydantic 请求与响应契约模型。"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from api_pilot.schemas.test_case import (
    MAX_DB_INT32_ID,
    CaseType,
    CoverageLevel,
    LoadProfile,
    PositiveInt32,
    _normalize_optional_text_list,
)

AiJobType = Literal["endpoint", "flow", "batch_endpoints", "diagnose_run", "repair_proposal"]
AiJobStatus = Literal[
    "pending",
    "running",
    "completed",
    "partial_completed",
    "failed",
    "cancelled",
    "interrupted",
]
AiJobStage = Literal[
    "queued",
    "probing",
    "generating",
    "validating",
    "hygiene_and_saving",
    "diagnosing",
    "repairing",
    "done",
]


class BatchGenerateEndpointsRequest(BaseModel):
    """多选接口受控并发异步批量生成请求载荷。"""

    endpoint_ids: list[PositiveInt32] = Field(min_length=1)
    strategies: list[CaseType] | None = None
    available_vars: list[str] = Field(default_factory=list)
    coverage_level: CoverageLevel = "standard"
    max_cases: int | None = Field(default=None, ge=1, le=50)
    use_ddt_matrix: bool = True
    load_profile: LoadProfile | None = None
    business_rules: list[str] = Field(default_factory=list)
    role_matrix: list[str] = Field(default_factory=list)
    env_id: int | None = Field(default=None, ge=1, le=MAX_DB_INT32_ID)
    default_auth_profile: str | None = Field(default=None, max_length=64)
    probe: bool = True
    probe_unsafe_methods: bool = False
    llm_config_id: int | None = Field(default=None, ge=1, le=MAX_DB_INT32_ID)
    save: bool = True
    concurrency: int | None = Field(default=None, ge=1, le=10)
    create_suite: bool = False
    suite_name: str | None = Field(default=None, min_length=1, max_length=200)

    @field_validator("default_auth_profile")
    @classmethod
    def _normalize_default_auth_profile(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None

    @field_validator("strategies")
    @classmethod
    def _deduplicate_strategies(cls, value: list[CaseType] | None) -> list[CaseType] | None:
        if value is None:
            return None
        deduped = list(dict.fromkeys(value))
        if not deduped:
            raise ValueError("strategies must not be empty when explicitly provided")
        return deduped

    @field_validator("business_rules", "role_matrix", mode="before")
    @classmethod
    def _normalize_rules(cls, value: Any) -> list[str]:
        return _normalize_optional_text_list(value)


class AiGenerationJobItemSummary(BaseModel):
    """批量任务中单个接口的生成明细摘要。"""

    endpoint_id: int = Field(ge=1, le=MAX_DB_INT32_ID)
    method: str
    path: str
    status: Literal["completed", "failed", "cancelled"]
    cases_count: int = 0
    saved_case_ids: list[PositiveInt32] = Field(default_factory=list)
    dropped_count: int = 0
    warnings_count: int = 0
    error_msg: str | None = None


class AiGenerationJobRead(BaseModel):
    """持久化异步 AI 生成任务完整响应模型。"""

    model_config = ConfigDict(from_attributes=True)

    id: int = Field(ge=1, le=MAX_DB_INT32_ID)
    project_id: int = Field(ge=1, le=MAX_DB_INT32_ID)
    created_by: int | None = Field(default=None, ge=1, le=MAX_DB_INT32_ID)
    job_type: AiJobType
    title: str
    status: AiJobStatus
    current_stage: AiJobStage
    stage_message: str
    progress_completed: int
    progress_total: int
    request_payload: dict[str, Any]
    result_summary: dict[str, Any]
    error_msg: str | None = None
    worker_id: str | None = None
    claimed_at: datetime | None = None
    heartbeat_at: datetime | None = None
    lease_expires_at: datetime | None = None
    cancel_requested_at: datetime | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    created_at: datetime
    updated_at: datetime
