"""Pydantic schemas for OpenAPI/cURL/Postman endpoint assets, diff sync, and import responses."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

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
    tags: list[str]
    request_schema: dict[str, Any]
    response_schema: dict[str, Any]
    is_deprecated: bool = False
    created_at: datetime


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


class EndpointDiffItem(BaseModel):
    """Single endpoint diff entry (added, changed, or deprecated)."""

    method: str
    path: str
    summary: str | None = None
    tags: list[str] = Field(default_factory=list)
    endpoint_id: int | None = None
    changed_fields: list[str] = Field(default_factory=list)
    linked_case_count: int = 0


class OpenAPIDiffResult(BaseModel):
    """Diff preview comparing an incoming OpenAPI/Swagger spec with stored endpoints."""

    project_id: int
    total_incoming: int
    added: list[EndpointDiffItem] = Field(default_factory=list)
    changed: list[EndpointDiffItem] = Field(default_factory=list)
    deprecated: list[EndpointDiffItem] = Field(default_factory=list)
    unchanged_count: int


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
