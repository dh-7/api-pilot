"""Pydantic schemas for environment resources."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class EnvironmentCreate(BaseModel):
    """Payload to create a test environment under a project."""

    name: str = Field(min_length=1, max_length=200)
    base_url: str = Field(min_length=1, max_length=500)
    global_vars: dict[str, Any] = Field(default_factory=dict)
    secret_vars: dict[str, str] = Field(default_factory=dict)


class EnvironmentUpdate(BaseModel):
    """Payload to update an existing test environment."""

    name: str | None = Field(default=None, min_length=1, max_length=200)
    base_url: str | None = Field(default=None, min_length=1, max_length=500)
    global_vars: dict[str, Any] | None = None
    secret_vars: dict[str, str] | None = None


class EnvironmentRead(BaseModel):
    """Serialized test environment representation."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    project_id: int
    name: str
    base_url: str
    global_vars: dict[str, Any]
    secret_vars_masked: dict[str, str] = Field(default_factory=dict)
    secret_keys: list[str] = Field(default_factory=list)
    created_at: datetime


class EnvironmentYamlImportResult(BaseModel):
    """Response returned after importing environments from YAML."""

    project_id: int
    created: int
    updated: int
    total: int
    environments: list[EnvironmentRead]
