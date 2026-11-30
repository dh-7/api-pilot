"""REST API endpoints for managing projects."""

from typing import Annotated

from fastapi import APIRouter, Depends, File, HTTPException, Query, Response, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.api.deps import get_project_or_404
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db
from api_pilot.core.security import read_upload_bytes_limited
from api_pilot.models import Project
from api_pilot.schemas import (
    DeleteResponse,
    ProjectBundleImportResult,
    ProjectCreate,
    ProjectRead,
    ProjectUpdate,
)
from api_pilot.services import (
    PortableYamlError,
    delete_project_cases_dir,
    export_project_bundle_yaml,
    import_project_bundle_yaml,
    resolve_cases_dir,
)

router = APIRouter(prefix="/projects", tags=["projects"])


@router.get("", response_model=list[ProjectRead])
def list_projects(db: Annotated[Session, Depends(get_db)]) -> list[Project]:
    """List all projects ordered by ID."""
    return list(db.scalars(select(Project).order_by(Project.id)).all())


@router.post("", response_model=ProjectRead, status_code=status.HTTP_201_CREATED)
def create_project(
    payload: ProjectCreate,
    db: Annotated[Session, Depends(get_db)],
) -> Project:
    """Create a new project."""
    project = Project(name=payload.name, description=payload.description)
    db.add(project)
    db.commit()
    db.refresh(project)
    return project


@router.post(
    "/import-bundle",
    response_model=ProjectBundleImportResult,
    status_code=status.HTTP_201_CREATED,
)
def import_bundle(
    file: Annotated[UploadFile, File(...)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> ProjectBundleImportResult:
    """Import a complete portable project YAML bundle into a new project."""
    raw_bytes = read_upload_bytes_limited(file, max_bytes=settings.max_upload_bytes)
    try:
        summary = import_project_bundle_yaml(
            db,
            raw_bytes,
            cases_dir=resolve_cases_dir(settings),
        )
    except PortableYamlError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    return ProjectBundleImportResult.model_validate(summary)


@router.get("/{pid}", response_model=ProjectRead)
def get_project(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
) -> Project:
    """Get a single project by ID."""
    return get_project_or_404(db, pid)


@router.put("/{pid}", response_model=ProjectRead)
def update_project(
    pid: int,
    payload: ProjectUpdate,
    db: Annotated[Session, Depends(get_db)],
) -> Project:
    """Update an existing project's name or description."""
    project = get_project_or_404(db, pid)
    updates = payload.model_dump(exclude_unset=True)
    if "name" in updates and payload.name is not None:
        project.name = payload.name
    if "description" in updates:
        project.description = payload.description
    db.commit()
    db.refresh(project)
    return project


@router.get("/{pid}/export-bundle")
def export_bundle(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    mask_secrets: Annotated[
        bool,
        Query(description="Mask sensitive global_vars keys in exported environments"),
    ] = False,
) -> Response:
    """Export an entire project (environments, data files, cases, suites) as YAML."""
    project = get_project_or_404(db, pid)
    content = export_project_bundle_yaml(
        db,
        project,
        cases_dir=resolve_cases_dir(settings),
        mask_secrets=mask_secrets,
    )
    return Response(
        content=content,
        media_type="text/yaml; charset=utf-8",
    )


@router.delete("/{pid}", response_model=DeleteResponse)
def delete_project(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> DeleteResponse:
    """Delete a project, its cascade-owned resources, and its YAML cases directory."""
    project = get_project_or_404(db, pid)
    db.delete(project)
    db.commit()
    delete_project_cases_dir(pid, cases_dir=resolve_cases_dir(settings))
    return DeleteResponse(id=pid)
