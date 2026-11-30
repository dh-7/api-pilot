"""Pydantic schemas for test suites, suite execution runs, and case results."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class TestSuiteCreate(BaseModel):
    """Payload to create an ordered test suite under a project."""

    __test__ = False

    name: str = Field(min_length=1, max_length=200)
    case_ids: list[int] = Field(default_factory=list)


class TestSuiteUpdate(BaseModel):
    """Payload to update an existing test suite."""

    __test__ = False

    name: str | None = Field(default=None, min_length=1, max_length=200)
    case_ids: list[int] | None = None


class TestSuiteRead(BaseModel):
    """Serialized test suite representation."""

    __test__ = False
    model_config = ConfigDict(from_attributes=True)

    id: int
    project_id: int
    name: str
    case_ids: list[int]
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

    env_id: int


TestRunStatus = Literal["pending", "running", "completed", "failed", "cancelled"]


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


class DiagnoseRequest(BaseModel):
    """Optional request payload to trigger AI root-cause diagnosis for a case result."""

    llm_config_id: int | None = None


class DiagnoseFailedRequest(BaseModel):
    """Optional request payload to batch-diagnose all failed/error cases in a run."""

    llm_config_id: int | None = None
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
    started_at: datetime | None
    finished_at: datetime | None


class TestRunDetailRead(TestRunRead):
    """Detailed test run representation including ordered per-case results."""

    case_results: list[CaseResultRead] = Field(default_factory=list)


class WebhookTriggerRequest(BaseModel):
    """Payload to trigger a suite execution from CI/CD webhooks."""

    suite_id: int | None = None
    env_id: int | None = None
    project_id: int | None = None
    suite_name: str | None = Field(default=None, min_length=1, max_length=200)
    env_name: str | None = Field(default=None, min_length=1, max_length=120)
    wait: bool = False
    timeout_seconds: float = Field(default=120.0, ge=1.0, le=600.0)
    callback_url: str | None = Field(default=None, max_length=2000)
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
