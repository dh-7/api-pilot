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


class TestSuiteRunResponse(BaseModel):
    """Immediate acceptance payload returned when scheduling a suite run."""

    __test__ = False

    run_id: int
    suite_id: int
    env_id: int
    status: Literal["pending", "running", "completed", "failed"]


class CaseResultRead(BaseModel):
    """Serialized per-case execution snapshot and assertion results."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    run_id: int
    case_id: int | None
    case_name: str
    status: Literal["passed", "failed", "error"]
    duration_ms: int
    actual_request: dict[str, Any]
    actual_response: dict[str, Any]
    assertion_results: list[dict[str, Any]]
    error_msg: str | None
    ai_diagnosis: str | None


class DiagnoseRequest(BaseModel):
    """Optional request payload to trigger AI root-cause diagnosis for a case result."""

    llm_config_id: int | None = None


class TestRunRead(BaseModel):
    """Serialized summary of a test suite execution batch."""

    __test__ = False
    model_config = ConfigDict(from_attributes=True)

    id: int
    suite_id: int
    env_id: int | None
    status: Literal["pending", "running", "completed", "failed"]
    total: int
    passed: int
    failed: int
    duration_ms: int
    started_at: datetime | None
    finished_at: datetime | None


class TestRunDetailRead(TestRunRead):
    """Detailed test run representation including ordered per-case results."""

    case_results: list[CaseResultRead] = Field(default_factory=list)
