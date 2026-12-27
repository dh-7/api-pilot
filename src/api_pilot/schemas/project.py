"""Pydantic schemas for project resources."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from api_pilot.schemas.domain_context import DomainContextSpec


class ProjectCreate(BaseModel):
    """Payload to create a new project."""

    name: str = Field(min_length=1, max_length=200)
    description: str | None = None
    auto_approve_on_trial_pass: bool = False
    domain_context: DomainContextSpec | None = None


class ProjectUpdate(BaseModel):
    """Payload to update an existing project."""

    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = None
    auto_approve_on_trial_pass: bool | None = None
    domain_context: DomainContextSpec | None = None


class ProjectRead(BaseModel):
    """Serialized project representation."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    description: str | None
    auto_approve_on_trial_pass: bool = False
    domain_context: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime

    @field_validator("domain_context", mode="before")
    @classmethod
    def _default_domain_context(cls, value: Any) -> dict[str, Any]:
        return dict(value) if isinstance(value, dict) else {}


class ProjectBundleImportResult(BaseModel):
    """Summary returned after importing a portable project YAML bundle."""

    project_id: int
    project_name: str
    contracts_imported: int = 0
    environments_imported: int
    data_files_imported: int
    cases_imported: int
    suites_imported: int
