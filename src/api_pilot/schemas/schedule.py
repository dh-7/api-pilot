"""Pydantic schemas for regression schedules and execution trend / flaky analytics."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, model_validator

from api_pilot.schemas.test_case import MAX_DB_INT32_ID


class ScheduleCreate(BaseModel):
    """创建定时回归任务的请求体。"""

    name: str = Field(min_length=1, max_length=200)
    suite_id: int = Field(ge=1, le=MAX_DB_INT32_ID)
    env_id: int = Field(ge=1, le=MAX_DB_INT32_ID)
    cron_expr: str = Field(min_length=9, max_length=100)
    timezone: str = Field(default="UTC", min_length=1, max_length=64)
    enabled: bool = True
    notify_webhook_url: str | None = Field(default=None, max_length=1000)


class ScheduleUpdate(BaseModel):
    """更新定时回归任务的请求体。"""

    name: str | None = Field(default=None, min_length=1, max_length=200)
    suite_id: int | None = Field(default=None, ge=1, le=MAX_DB_INT32_ID)
    env_id: int | None = Field(default=None, ge=1, le=MAX_DB_INT32_ID)
    cron_expr: str | None = Field(default=None, min_length=9, max_length=100)
    timezone: str | None = Field(default=None, min_length=1, max_length=64)
    enabled: bool | None = None
    notify_webhook_url: str | None = Field(default=None, max_length=1000)


class ScheduleRead(BaseModel):
    """序列化后的定时回归任务详情。"""

    model_config = ConfigDict(from_attributes=True)

    id: int = Field(ge=1, le=MAX_DB_INT32_ID)
    project_id: int = Field(ge=1, le=MAX_DB_INT32_ID)
    suite_id: int = Field(ge=1, le=MAX_DB_INT32_ID)
    env_id: int = Field(ge=1, le=MAX_DB_INT32_ID)
    name: str
    cron_expr: str
    timezone: str = "UTC"
    enabled: bool
    notify_webhook_url: str | None
    last_run_id: int | None
    last_triggered_at: datetime | None
    next_run_at: datetime | None
    created_at: datetime


class ScheduleNotifyTestRequest(BaseModel):
    """发送测试通知卡片请求体（仅接受目标 URL 或已存任务 ID，禁止自定义正文防开放代理）。"""

    webhook_url: str | None = Field(default=None, max_length=2000)
    schedule_id: int | None = Field(default=None, ge=1, le=MAX_DB_INT32_ID)

    @model_validator(mode="after")
    def _check_exclusive(self) -> "ScheduleNotifyTestRequest":
        has_url = bool(self.webhook_url and self.webhook_url.strip())
        has_id = self.schedule_id is not None
        if has_url == has_id:
            raise ValueError("Provide exactly one of webhook_url or schedule_id")
        return self


class ScheduleNotifyTestResponse(BaseModel):
    """测试通知发送结果（严格脱敏，不回显上游原始响应体、头或内网 IP）。"""

    ok: bool
    channel: str
    http_status: int | None = None
    provider_code: str | None = None
    error_summary: str | None = None


class TrendPointRead(BaseModel):
    """单批次或单日聚合的执行趋势点。"""

    run_id: int
    suite_id: int
    suite_name: str
    status: str
    trigger_source: str = "manual"
    total: int
    passed: int
    failed: int
    skipped: int = 0
    pass_rate: float
    duration_ms: int
    started_at: datetime | None = None


class DailyTrendBucket(BaseModel):
    """按日期汇总的执行趋势桶。"""

    date: str
    run_count: int
    total_cases: int
    passed_cases: int
    failed_cases: int
    skipped_cases: int
    pass_rate: float
    avg_duration_ms: int


class ProjectTrendsReport(BaseModel):
    """项目历史执行趋势报告。"""

    project_id: int
    days: int
    total_runs: int
    overall_pass_rate: float
    avg_duration_ms: int
    daily: list[DailyTrendBucket] = Field(default_factory=list)
    recent_runs: list[TrendPointRead] = Field(default_factory=list)


class FlakyCaseItem(BaseModel):
    """单条用例的稳定性与 Flaky 评估指标。"""

    case_id: int | None = None
    case_name: str
    executions: int
    passed: int
    failed: int
    skipped: int = 0
    transitions: int
    flip_rate: float
    fail_rate: float
    retry_recovered_count: int = 0
    retry_recovered_rate: float = 0.0
    flaky_score: float
    stability: str  # stable | watch | flaky
    recent_statuses: list[str] = Field(default_factory=list)


class ProjectFlakyReport(BaseModel):
    """项目 Flaky 不稳定用例排行榜。"""

    project_id: int
    analyzed_cases: int
    flaky_count: int
    watch_count: int
    cases: list[FlakyCaseItem] = Field(default_factory=list)
