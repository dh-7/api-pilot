"""Pydantic schemas for OpenAPI endpoint assets and import responses."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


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
    created_at: datetime


class OpenAPIImportResult(BaseModel):
    """Summary and endpoint list returned after importing an OpenAPI 3.x spec."""

    project_id: int
    total: int
    created: int
    updated: int
    endpoints: list[EndpointRead]
