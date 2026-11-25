"""Shared FastAPI route dependencies and lookup helpers."""

from typing import Annotated

from fastapi import Depends, HTTPException, status
from sqlalchemy.orm import Session

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.llm_client import LLMClient
from api_pilot.models import Project


def get_project_or_404(db: Session, project_id: int) -> Project:
    """Fetch a Project by primary key or raise HTTP 404."""
    project = db.get(Project, project_id)
    if project is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Project {project_id} not found",
        )
    return project


def get_llm_client(settings: Annotated[Settings, Depends(get_settings)]) -> LLMClient:
    """FastAPI dependency returning an LLMClient bound to active application settings."""
    return LLMClient(settings=settings)
