"""Pydantic schemas for standardized TestCaseSpec and test case CRUD resources."""

from datetime import datetime
from typing import Any, Literal

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, field_validator

CaseType = Literal["positive", "boundary", "negative", "security"]
AssertionType = Literal[
    "status_code",
    "jsonpath_eq",
    "jsonpath_contains",
    "jsonpath_exists",
    "response_time_lt",
]
ALLOWED_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"})


class RequestSpec(BaseModel):
    """Standardized HTTP request specification within TestCaseSpec."""

    method: str = Field(min_length=1, max_length=16)
    path: str = Field(min_length=1, max_length=1000)
    headers: dict[str, Any] = Field(default_factory=dict)
    query: dict[str, Any] = Field(default_factory=dict)
    json_body: Any = None

    @field_validator("method")
    @classmethod
    def _normalize_method(cls, value: str) -> str:
        normalized = value.strip().upper()
        if normalized not in ALLOWED_HTTP_METHODS:
            raise ValueError(f"Unsupported HTTP method: {value}")
        return normalized


class ExtractRule(BaseModel):
    """JSONPath variable extraction rule applied to a JSON response."""

    var_name: str = Field(min_length=1, max_length=100)
    jsonpath: str = Field(min_length=1, max_length=500)


class AssertionRule(BaseModel):
    """Structured response assertion rule."""

    type: AssertionType
    target: str = ""
    expected: Any


class TestCaseSpec(BaseModel):
    """Canonical intermediate protocol for AI generation, persistence, and execution."""

    __test__ = False

    name: str = Field(min_length=1, max_length=255)
    case_type: CaseType
    request: RequestSpec
    extract: list[ExtractRule] = Field(default_factory=list)
    assertions: list[AssertionRule] = Field(default_factory=list)


class TestCaseCreate(TestCaseSpec):
    """Payload to create a persisted test case under a project."""

    endpoint_id: int | None = None
    is_ai_generated: bool = False


class TestCaseUpdate(BaseModel):
    """Payload to partially update an existing test case."""

    __test__ = False

    endpoint_id: int | None = None
    name: str | None = Field(default=None, min_length=1, max_length=255)
    case_type: CaseType | None = None
    request: RequestSpec | None = None
    extract: list[ExtractRule] | None = None
    assertions: list[AssertionRule] | None = None
    is_ai_generated: bool | None = None


class TestCaseRead(BaseModel):
    """Serialized test case resource adhering to TestCaseSpec."""

    __test__ = False
    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    id: int
    project_id: int
    endpoint_id: int | None
    name: str
    case_type: CaseType
    request: RequestSpec = Field(validation_alias=AliasChoices("request", "request_data"))
    extract: list[ExtractRule] = Field(validation_alias=AliasChoices("extract", "extract_rules"))
    assertions: list[AssertionRule]
    is_ai_generated: bool
    updated_at: datetime


DEFAULT_CASE_STRATEGIES: tuple[CaseType, ...] = (
    "positive",
    "boundary",
    "negative",
    "security",
)


class GenerateCasesRequest(BaseModel):
    """Request payload for AI-assisted test case generation on an endpoint."""

    strategies: list[CaseType] = Field(
        default_factory=lambda: list(DEFAULT_CASE_STRATEGIES),
        min_length=1,
    )
    available_vars: list[str] = Field(default_factory=list)
    llm_config_id: int | None = None
    save: bool = True

    @field_validator("strategies")
    @classmethod
    def _deduplicate_strategies(cls, value: list[CaseType]) -> list[CaseType]:
        return list(dict.fromkeys(value))


class GenerateCasesResponse(BaseModel):
    """Response payload returned after AI test case generation and validation."""

    endpoint_id: int
    project_id: int
    saved: bool
    total: int
    retries: int
    llm_mode: str
    llm_provider: str
    llm_model: str
    cases: list[TestCaseRead | TestCaseSpec]


class GenerateFlowRequest(BaseModel):
    """Request payload for AI-assisted chained multi-endpoint flow generation."""

    endpoint_ids: list[int] = Field(min_length=1)
    scenario: str | None = Field(default=None, max_length=1000)
    include_defect_probes: bool = False
    llm_config_id: int | None = None
    save: bool = True
    create_suite: bool = True
    suite_name: str | None = Field(default=None, min_length=1, max_length=200)


class GenerateFlowResponse(BaseModel):
    """Response payload returned after chained multi-endpoint flow generation."""

    project_id: int
    saved: bool
    suite_id: int | None = None
    total: int
    retries: int
    llm_mode: str
    llm_provider: str
    llm_model: str
    cases: list[TestCaseRead | TestCaseSpec]
