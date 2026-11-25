"""REST API endpoints for managing project test environments."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.api.deps import get_project_or_404
from api_pilot.core.db import get_db
from api_pilot.models import Environment
from api_pilot.schemas import (
    DeleteResponse,
    EnvironmentCreate,
    EnvironmentRead,
    EnvironmentUpdate,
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
) -> Environment:
    """Create a new test environment under a project."""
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
    return env


@router.put("/{eid}", response_model=EnvironmentRead)
def update_environment(
    pid: int,
    eid: int,
    payload: EnvironmentUpdate,
    db: Annotated[Session, Depends(get_db)],
) -> Environment:
    """Update an existing test environment belonging to a project."""
    env = _get_environment_or_404(db, pid, eid)
    updates = payload.model_dump(exclude_unset=True)
    for field, value in updates.items():
        setattr(env, field, value)
    db.commit()
    db.refresh(env)
    return env


@router.delete("/{eid}", response_model=DeleteResponse)
def delete_environment(
    pid: int,
    eid: int,
    db: Annotated[Session, Depends(get_db)],
) -> DeleteResponse:
    """Delete a test environment belonging to a project."""
    env = _get_environment_or_404(db, pid, eid)
    db.delete(env)
    db.commit()
    return DeleteResponse(id=eid)
