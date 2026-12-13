"""Pydantic schemas for project resources."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class ProjectCreate(BaseModel):
    """Payload to create a new project."""

    name: str = Field(min_length=1, max_length=200)
    description: str | None = None
    auto_approve_on_trial_pass: bool = False


class ProjectUpdate(BaseModel):
    """Payload to update an existing project."""

    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = None
    auto_approve_on_trial_pass: bool | None = None


class ProjectRead(BaseModel):
    """Serialized project representation."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    description: str | None
    auto_approve_on_trial_pass: bool = False
    created_at: datetime


class ProjectBundleImportResult(BaseModel):
    """Summary returned after importing a portable project YAML bundle."""

    project_id: int
    project_name: str
    contracts_imported: int = 0
    environments_imported: int
    data_files_imported: int
    cases_imported: int
    suites_imported: int
