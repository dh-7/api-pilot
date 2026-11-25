"""REST API endpoints for managing projects."""

from typing import Annotated

from fastapi import APIRouter, Depends, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.api.deps import get_project_or_404
from api_pilot.core.db import get_db
from api_pilot.models import Project
from api_pilot.schemas import DeleteResponse, ProjectCreate, ProjectRead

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


@router.get("/{pid}", response_model=ProjectRead)
def get_project(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
) -> Project:
    """Get a single project by ID."""
    return get_project_or_404(db, pid)


@router.delete("/{pid}", response_model=DeleteResponse)
def delete_project(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
) -> DeleteResponse:
    """Delete a project and its cascade-owned resources."""
    project = get_project_or_404(db, pid)
    db.delete(project)
    db.commit()
    return DeleteResponse(id=pid)
