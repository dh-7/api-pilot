"""安全草稿批量试跑分流审核（Draft Triage）Pydantic Schema。"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

TriageBucket = Literal["ready_to_approve", "needs_review", "high_risk_manual"]
TriageTrialStatus = Literal["passed", "failed", "error", "skipped", "not_run"]
TriageWarningSeverity = Literal["severe", "info"]


class DraftTriageRequest(BaseModel):
    """安全草稿批量试跑分流请求载荷（默认严格跳过 R1~R3 高危用例）。"""

    model_config = ConfigDict(extra="forbid")

    env_id: int = Field(ge=1)
    case_ids: list[int] | None = Field(default=None, min_length=1, max_length=50)
    endpoint_id: int | None = Field(default=None, ge=1)
    module: str | None = Field(default=None, max_length=100)
    include_non_draft: bool = False
    persist_cookies: bool = False
    max_ddt_rows: int = Field(default=3, ge=1, le=10)
    timeout_seconds: int = Field(default=60, ge=10, le=120)


class TriageQualityWarning(BaseModel):
    """分流静态卫生复检告警明细。"""

    rule: str
    severity: TriageWarningSeverity
    message: str


class DraftTriageItem(BaseModel):
    """单条草稿试跑分流结果。"""

    case_id: int
    case_code: str = ""
    name: str
    module: str = "default"
    case_type: str = "positive"
    review_status: str = "draft"
    bucket: TriageBucket
    risk_level: Literal["none", "high"] = "none"
    risk_reasons: list[str] = Field(default_factory=list)
    trial_status: TriageTrialStatus = "not_run"
    duration_ms: int = 0
    http_status: int | None = None
    error_msg: str | None = None
    failed_assertions: list[dict[str, Any]] = Field(default_factory=list)
    quality_warnings: list[TriageQualityWarning] = Field(default_factory=list)
    triage_reasons: list[str] = Field(default_factory=list)


class DraftTriageSummary(BaseModel):
    """三类分流计数汇总。"""

    ready_to_approve: int = 0
    needs_review: int = 0
    high_risk_manual: int = 0


class DraftTriageResponse(BaseModel):
    """安全草稿批量试跑分流响应（三类分流视图）。"""

    project_id: int
    env_id: int
    env_name: str
    total_evaluated: int
    executed_count: int
    skipped_high_risk_count: int
    duration_ms: int
    summary: DraftTriageSummary
    ready_to_approve_ids: list[int] = Field(default_factory=list)
    needs_review_ids: list[int] = Field(default_factory=list)
    high_risk_manual_ids: list[int] = Field(default_factory=list)
    items: list[DraftTriageItem] = Field(default_factory=list)
