"""Pydantic schemas for OpenAPI/cURL/Postman endpoint assets, diff sync, and import responses."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from api_pilot.schemas.test_case import TestCaseRead
from api_pilot.schemas.test_suite import TestSuiteRead


class EndpointRead(BaseModel):
    """Serialized normalized API endpoint resource."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    project_id: int
    method: str
    path: str
    summary: str | None
    description: str | None = None
    tags: list[str]
    request_schema: dict[str, Any]
    response_schema: dict[str, Any]
    is_deprecated: bool = False
    is_spec_deprecated: bool = False
    contract_hash: str | None = None
    contract_version: str | None = None
    domain_context: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime

    @field_validator("domain_context", mode="before")
    @classmethod
    def _default_domain_context(cls, value: Any) -> dict[str, Any]:
        return dict(value) if isinstance(value, dict) else {}


class OpenAPIImportResult(BaseModel):
    """Summary and endpoint list returned after importing an OpenAPI/Swagger spec."""

    project_id: int
    total: int
    created: int
    updated: int
    deprecated: int = 0
    removed: int = 0
    endpoints: list[EndpointRead]


class OpenAPIUrlImportRequest(BaseModel):
    """Payload to import an OpenAPI/Swagger document from a remote HTTP(S) URL."""

    url: str = Field(min_length=1, max_length=2000)
    headers: dict[str, str] = Field(default_factory=dict)
    timeout_seconds: float = Field(default=15.0, ge=1.0, le=60.0)
    sync_deprecated: bool = False
    remove_deprecated: bool = False


class OpenAPIUrlDiffRequest(BaseModel):
    """Payload to preview endpoint diff against a remote OpenAPI/Swagger URL."""

    url: str = Field(min_length=1, max_length=2000)
    headers: dict[str, str] = Field(default_factory=dict)
    timeout_seconds: float = Field(default=15.0, ge=1.0, le=60.0)


class GraphQLTextImportRequest(BaseModel):
    """通过粘贴 Introspection JSON 或 SDL 文本导入 GraphQL 契约。"""

    schema_text: str = Field(min_length=1, max_length=10_000_000)
    endpoint_path: str = Field(default="/graphql", min_length=1, max_length=300)
    sync_deprecated: bool = False
    remove_deprecated: bool = False


class GraphQLTextDiffRequest(BaseModel):
    """通过粘贴 Introspection JSON 或 SDL 文本预览 GraphQL 契约变更。"""

    schema_text: str = Field(min_length=1, max_length=10_000_000)
    endpoint_path: str = Field(default="/graphql", min_length=1, max_length=300)


class GraphQLUrlImportRequest(BaseModel):
    """向远端 GraphQL 端点发送标准 Introspection 查询拉取并导入契约。"""

    url: str = Field(min_length=1, max_length=2000)
    endpoint_path: str | None = Field(default=None, max_length=300)
    headers: dict[str, str] = Field(default_factory=dict)
    timeout_seconds: float = Field(default=15.0, ge=1.0, le=60.0)
    sync_deprecated: bool = False
    remove_deprecated: bool = False


class EndpointDiffItem(BaseModel):
    """Single endpoint diff entry (added, changed, or deprecated)."""

    method: str
    path: str
    summary: str | None = None
    tags: list[str] = Field(default_factory=list)
    endpoint_id: int | None = None
    changed_fields: list[str] = Field(default_factory=list)
    linked_case_count: int = 0


class ContractChangeDetail(BaseModel):
    """单个字段/状态码/鉴权维度的契约变更明细。"""

    change_type: str
    location: str
    field_path: str
    before: Any = None
    after: Any = None
    breaking: bool = False
    summary: str = ""


class ImpactedCaseItem(BaseModel):
    """受契约变更影响的用例及其原因清单。"""

    case_id: int
    case_code: str = ""
    case_name: str
    endpoint_id: int | None = None
    impact_reasons: list[str] = Field(default_factory=list)
    breaking: bool = False


class EndpointImpactReport(BaseModel):
    """单接口字段级变更明细与受影响用例分析。"""

    endpoint_id: int | None = None
    method: str
    path: str
    breaking_changes: int = 0
    changes: list[ContractChangeDetail] = Field(default_factory=list)
    impacted_cases: list[ImpactedCaseItem] = Field(default_factory=list)


class ContractImpactSummary(BaseModel):
    """项目级 OpenAPI 变更影响分析汇总。"""

    total_changes: int = 0
    breaking_changes: int = 0
    impacted_case_count: int = 0
    endpoints: list[EndpointImpactReport] = Field(default_factory=list)


class OpenAPIDiffResult(BaseModel):
    """Diff preview comparing an incoming OpenAPI/Swagger spec with stored endpoints."""

    project_id: int
    total_incoming: int
    added: list[EndpointDiffItem] = Field(default_factory=list)
    changed: list[EndpointDiffItem] = Field(default_factory=list)
    deprecated: list[EndpointDiffItem] = Field(default_factory=list)
    unchanged_count: int
    impact_analysis: ContractImpactSummary | None = None


class CurlImportRequest(BaseModel):
    """Payload to parse a cURL command into a standardized TestCase (and optional Endpoint)."""

    command: str = Field(min_length=1, max_length=20_000)
    case_name: str | None = Field(default=None, max_length=255)
    module: str | None = Field(default=None, max_length=100)
    create_endpoint: bool = True


class CurlImportResponse(BaseModel):
    """Response returned after importing a cURL command."""

    project_id: int
    endpoint: EndpointRead | None = None
    case: TestCaseRead


class PostmanImportResponse(BaseModel):
    """Summary returned after importing a Postman Collection v2.0/v2.1 JSON file."""

    project_id: int
    collection_name: str
    endpoints_created: int
    endpoints_updated: int
    cases_created: int
    suite: TestSuiteRead | None = None
    cases: list[TestCaseRead]


class HarImportResponse(BaseModel):
    """HAR 1.2 浏览器录制流量导入摘要与生成的用例列表。"""

    project_id: int
    archive_title: str
    endpoints_created: int
    endpoints_updated: int
    cases_created: int
    suite: TestSuiteRead | None = None
    cases: list[TestCaseRead]


CoveragePointSource = Literal["contract", "heuristic", "advisory"]
CoveragePointStatus = Literal[
    "planned",
    "generated",
    "passed",
    "failed",
    "uncovered",
    "indeterminate",
]


class CoveragePointRead(BaseModel):
    """Single expected test point derived from an endpoint's OpenAPI contract."""

    key: str
    category: str
    title: str
    description: str
    source: CoveragePointSource = "contract"
    expected_statuses: list[int] = Field(default_factory=list)
    covered: bool = False
    executed: bool = False
    status: CoveragePointStatus = "uncovered"
    matched_cases: list[str] = Field(default_factory=list)
    passed_cases: list[str] = Field(default_factory=list)
    failed_cases: list[str] = Field(default_factory=list)
    indeterminate_reason: str | None = None


class CategoryCoverageRead(BaseModel):
    """Coverage summary for one QA dimension (e.g. positive, boundary, error_code)."""

    category: str
    total: int
    covered: int
    rate: float
    executed: int = 0
    passed: int = 0
    failed: int = 0
    indeterminate: int = 0
    verified_pass_rate: float = 0.0


class EndpointCoverageReport(BaseModel):
    """Coverage evaluation report for a single API endpoint."""

    endpoint_id: int
    method: str
    path: str
    total_points: int
    covered_points: int
    coverage_rate: float
    design_coverage_rate: float = 0.0
    verified_pass_rate: float = 0.0
    executed_points: int = 0
    passed_points: int = 0
    failed_points: int = 0
    indeterminate_points: int = 0
    status_counts: dict[str, int] = Field(default_factory=dict)
    linked_case_count: int
    categories: list[CategoryCoverageRead] = Field(default_factory=list)
    points: list[CoveragePointRead] = Field(default_factory=list)
    missing_points: list[CoveragePointRead] = Field(default_factory=list)
    advisory_points: list[CoveragePointRead] = Field(default_factory=list)


class ProjectCoverageReport(BaseModel):
    """Aggregated multi-dimensional coverage report across all endpoints in a project."""

    project_id: int
    endpoint_count: int
    total_cases: int
    total_points: int
    covered_points: int
    coverage_rate: float
    design_coverage_rate: float = 0.0
    verified_pass_rate: float = 0.0
    executed_points: int = 0
    passed_points: int = 0
    failed_points: int = 0
    indeterminate_points: int = 0
    status_counts: dict[str, int] = Field(default_factory=dict)
    categories: list[CategoryCoverageRead] = Field(default_factory=list)
    endpoints: list[EndpointCoverageReport] = Field(default_factory=list)
