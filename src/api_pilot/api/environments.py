"""REST API endpoints for managing project test environments."""

from typing import Annotated

from fastapi import APIRouter, Depends, File, HTTPException, Query, Response, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.api.deps import get_project_or_404
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db
from api_pilot.core.security import read_upload_bytes_limited
from api_pilot.models import Environment
from api_pilot.schemas import (
    DeleteResponse,
    EnvironmentCreate,
    EnvironmentRead,
    EnvironmentUpdate,
    EnvironmentYamlImportResult,
)
from api_pilot.services import (
    PortableYamlError,
    export_environments_yaml,
    import_environments_yaml,
    resolve_cases_dir,
    sync_project_environments_yaml,
)

router = APIRouter(prefix="/projects/{pid}/environments", tags=["environments"])


def _get_environment_or_404(db: Session, project_id: int, env_id: int) -> Environment:
    """Fetch an environment ensuring it exists and belongs to the given project."""
    get_project_or_404(db, project_id)
    env = db.get(Environment, env_id)
    if env is None or env.project_id != project_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Environment {env_id} not found in project {project_id}",
        )
    return env


@router.get("", response_model=list[EnvironmentRead])
def list_environments(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
) -> list[Environment]:
    """List all environments belonging to a project."""
    get_project_or_404(db, pid)
    stmt = (
        select(Environment)
        .where(Environment.project_id == pid)
        .order_by(Environment.id)
    )
    return list(db.scalars(stmt).all())


@router.post("", response_model=EnvironmentRead, status_code=status.HTTP_201_CREATED)
def create_environment(
    pid: int,
    payload: EnvironmentCreate,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> Environment:
    """Create a new test environment under a project and sync environments.yaml."""
    get_project_or_404(db, pid)
    env = Environment(
        project_id=pid,
        name=payload.name,
        base_url=payload.base_url,
        global_vars=payload.global_vars,
    )
    db.add(env)
    db.commit()
    db.refresh(env)
    sync_project_environments_yaml(db, pid, cases_dir=resolve_cases_dir(settings))
    return env


@router.get("/export-yaml")
def export_project_environments_yaml(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    mask_secrets: Annotated[
        bool,
        Query(description="Mask sensitive global_vars keys such as token/secret/password/key"),
    ] = False,
) -> Response:
    """Export all environments of a project as portable UTF-8 YAML."""
    get_project_or_404(db, pid)
    return Response(
        content=export_environments_yaml(db, pid, mask_secrets=mask_secrets),
        media_type="text/yaml; charset=utf-8",
    )


@router.post(
    "/import-yaml",
    response_model=EnvironmentYamlImportResult,
    status_code=status.HTTP_201_CREATED,
)
def import_project_environments_yaml(
    pid: int,
    file: Annotated[UploadFile, File(...)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> EnvironmentYamlImportResult:
    """Import environments from an uploaded YAML file (upserting by name)."""
    get_project_or_404(db, pid)
    raw_bytes = read_upload_bytes_limited(file, max_bytes=settings.max_upload_bytes)
    try:
        created, updated, envs = import_environments_yaml(
            db,
            pid,
            raw_bytes,
            cases_dir=resolve_cases_dir(settings),
        )
    except PortableYamlError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    return EnvironmentYamlImportResult(
        project_id=pid,
        created=created,
        updated=updated,
        total=len(envs),
        environments=[EnvironmentRead.model_validate(item) for item in envs],
    )


@router.put("/{eid}", response_model=EnvironmentRead)
def update_environment(
    pid: int,
    eid: int,
    payload: EnvironmentUpdate,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> Environment:
    """Update an existing test environment and sync environments.yaml."""
    env = _get_environment_or_404(db, pid, eid)
    updates = payload.model_dump(exclude_unset=True)
    for field, value in updates.items():
        setattr(env, field, value)
    db.commit()
    db.refresh(env)
    sync_project_environments_yaml(db, pid, cases_dir=resolve_cases_dir(settings))
    return env


@router.delete("/{eid}", response_model=DeleteResponse)
def delete_environment(
    pid: int,
    eid: int,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> DeleteResponse:
    """Delete a test environment and sync environments.yaml."""
    env = _get_environment_or_404(db, pid, eid)
    db.delete(env)
    db.commit()
    sync_project_environments_yaml(db, pid, cases_dir=resolve_cases_dir(settings))
    return DeleteResponse(id=eid)
