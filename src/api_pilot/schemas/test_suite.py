"""Pydantic schemas for test suites, suite execution runs, and case results."""

from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from api_pilot.schemas.test_case import MAX_DB_INT32_ID

SetupFailurePolicy = Literal["fail_fast", "dependents_only"]
# 既有回归测试断言单套件 500 条用例合法（test_r1_schema_validation.py），故保留 500 上限。
_MAX_SUITE_CASE_IDS = 500
# 既有测试以 list(range(N)) 构造含 0 的合成 ID；API 路由会校验真实用例存在性。
_SuiteCaseId = Annotated[int, Field(ge=0, le=MAX_DB_INT32_ID)]


class TestSuiteCreate(BaseModel):
    """Payload to create an ordered test suite under a project."""

    __test__ = False

    name: str = Field(min_length=1, max_length=200)
    case_ids: list[_SuiteCaseId] = Field(
        default_factory=list, max_length=_MAX_SUITE_CASE_IDS
    )
    parallelism: int = Field(default=1, ge=1, le=20)
    timeout_seconds: int | None = Field(default=None, ge=10, le=86400)
    setup_suite_id: int | None = Field(default=None, ge=1, le=MAX_DB_INT32_ID)
    persist_cookies: bool = False
    setup_failure_policy: SetupFailurePolicy = "fail_fast"


class TestSuiteUpdate(BaseModel):
    """Payload to update an existing test suite."""

    __test__ = False

    name: str | None = Field(default=None, min_length=1, max_length=200)
    case_ids: list[_SuiteCaseId] | None = Field(
        default=None, max_length=_MAX_SUITE_CASE_IDS
    )
    parallelism: int | None = Field(default=None, ge=1, le=20)
    timeout_seconds: int | None = Field(default=None, ge=10, le=86400)
    setup_suite_id: int | None = Field(default=None, ge=1, le=MAX_DB_INT32_ID)
    persist_cookies: bool | None = None
    setup_failure_policy: SetupFailurePolicy | None = None

    @model_validator(mode="after")
    def _reject_explicit_null_non_nullable(self) -> "TestSuiteUpdate":
        """拒绝将数据库 NOT NULL 列显式更新为 None；可空列保留清空语义。"""
        non_nullable = (
            "name",
            "case_ids",
            "parallelism",
            "persist_cookies",
            "setup_failure_policy",
        )
        for field_name in non_nullable:
            if field_name in self.model_fields_set and getattr(self, field_name) is None:
                raise ValueError(f"Field '{field_name}' cannot be null")
        return self


class TestSuiteRead(BaseModel):
    """Serialized test suite representation."""

    __test__ = False
    model_config = ConfigDict(from_attributes=True)

    id: int
    project_id: int
    name: str
    case_ids: list[int]
    parallelism: int = 1
    timeout_seconds: int | None = None
    setup_suite_id: int | None = None
    persist_cookies: bool = False
    setup_failure_policy: SetupFailurePolicy = "fail_fast"
    created_at: datetime


class TestSuiteYamlImportResult(BaseModel):
    """Response returned after importing test suites from YAML."""

    __test__ = False

    project_id: int
    created: int
    updated: int
    total: int
    suites: list[TestSuiteRead]


class TestSuiteRunRequest(BaseModel):
    """Payload to trigger asynchronous execution of a test suite."""

    __test__ = False

    env_id: int = Field(ge=1, le=MAX_DB_INT32_ID)
    include_draft: bool = True


TestRunStatus = Literal[
    "pending",
    "running",
    "completed",
    "failed",
    "cancelled",
    "timed_out",
    "interrupted",
]


class TestSuiteRunResponse(BaseModel):
    """Immediate acceptance payload returned when scheduling a suite run."""

    __test__ = False

    run_id: int
    suite_id: int
    env_id: int
    status: TestRunStatus


class CaseResultRead(BaseModel):
    """Serialized per-case execution snapshot and assertion results."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    run_id: int
    case_id: int | None
    case_name: str
    status: Literal["passed", "failed", "error", "skipped"]
    duration_ms: int
    actual_request: dict[str, Any]
    actual_response: dict[str, Any]
    assertion_results: list[dict[str, Any]]
    coverage_points: list[str] = Field(default_factory=list)
    attempts: int = 1
    dataset_row_index: int | None = None
    error_msg: str | None
    ai_diagnosis: str | None
    diagnosis_category: str | None = None
    has_payload: bool = True


class DiagnoseRequest(BaseModel):
    """Optional request payload to trigger AI root-cause diagnosis for a case result."""

    llm_config_id: int | None = Field(default=None, ge=1, le=MAX_DB_INT32_ID)


class DiagnoseFailedRequest(BaseModel):
    """Optional request payload to batch-diagnose all failed/error cases in a run."""

    llm_config_id: int | None = Field(default=None, ge=1, le=MAX_DB_INT32_ID)
    force: bool = False


class RunBatchDiagnoseResponse(BaseModel):
    """Summary and updated results after diagnosing all failed cases in a test run."""

    run_id: int
    total_failed: int
    diagnosed: int
    skipped: int
    failed_diagnoses: list[dict[str, Any]] = Field(default_factory=list)
    case_results: list[CaseResultRead] = Field(default_factory=list)


class TestRunRead(BaseModel):
    """Serialized summary of a test suite execution batch."""

    __test__ = False
    model_config = ConfigDict(from_attributes=True)

    id: int
    suite_id: int
    env_id: int | None
    status: TestRunStatus
    total: int
    passed: int
    failed: int
    skipped: int = 0
    duration_ms: int
    trigger_source: str = "manual"
    schedule_id: int | None = None
    worker_id: str | None = None
    timeout_seconds: int = 7200
    allow_draft: bool = False
    parent_run_id: int | None = None
    started_at: datetime | None
    finished_at: datetime | None


class TestRunDetailRead(TestRunRead):
    """Detailed test run representation including ordered per-case results."""

    case_results: list[CaseResultRead] = Field(default_factory=list)


class RunComparisonItem(BaseModel):
    """单条用例在两次运行间的状态变化摘要。"""

    case_id: int | None = None
    case_name: str
    dataset_row_index: int | None = None
    previous_status: str | None = None
    current_status: str


class RunComparisonRead(BaseModel):
    """同一测试集两次运行间的回归差异对比结果。"""

    current_run_id: int
    base_run_id: int | None = None
    duration_delta_ms: int = 0
    regressed_count: int = 0
    fixed_count: int = 0
    persistent_failure_count: int = 0
    new_case_count: int = 0
    regressed: list[RunComparisonItem] = Field(default_factory=list)
    fixed: list[RunComparisonItem] = Field(default_factory=list)
    persistent_failures: list[RunComparisonItem] = Field(default_factory=list)
    new_cases: list[RunComparisonItem] = Field(default_factory=list)


class WebhookTriggerRequest(BaseModel):
    """Payload to trigger a suite execution from CI/CD webhooks."""

    suite_id: int | None = Field(default=None, ge=1, le=MAX_DB_INT32_ID)
    env_id: int | None = Field(default=None, ge=1, le=MAX_DB_INT32_ID)
    project_id: int | None = Field(default=None, ge=1, le=MAX_DB_INT32_ID)
    suite_name: str | None = Field(default=None, min_length=1, max_length=200)
    env_name: str | None = Field(default=None, min_length=1, max_length=200)
    wait: bool = False
    timeout_seconds: float = Field(default=120.0, ge=1.0, le=600.0)
    callback_url: str | None = Field(default=None, max_length=1000)
    trigger_source: str = Field(default="webhook", max_length=100)
    ref: str | None = Field(default=None, max_length=200)


class WebhookTriggerResponse(BaseModel):
    """Response returned when triggering a suite run via webhook."""

    run_id: int
    suite_id: int
    env_id: int | None
    status: TestRunStatus
    total: int = 0
    passed: int = 0
    failed: int = 0
    skipped: int = 0
    duration_ms: int = 0
    pass_rate: float = 0.0
    trigger_source: str = "webhook"
    ref: str | None = None
    junit_report_url: str
    html_report_url: str
