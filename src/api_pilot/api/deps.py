"""Shared FastAPI route dependencies, RBAC guards, and lookup helpers."""

from __future__ import annotations

from typing import Annotated

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy.orm import Session

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db
from api_pilot.core.llm_client import LLMClient
from api_pilot.core.redis_coord import get_coordinator
from api_pilot.core.security import parse_csv_list
from api_pilot.models import Project
from api_pilot.schemas.auth import ProjectRole
from api_pilot.services.auth_service import (
    AuthPrincipal,
    assert_project_role,
    get_client_ip,
    resolve_bearer_principal,
)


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


def get_current_principal(
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
) -> AuthPrincipal:
    """Resolve active caller identity.

    - Whenever an Authorization: Bearer header is sent, always validate JWT/API token strictly.
    - When absent and AUTH_ENABLED=true, reject with HTTP 401.
    - When absent and AUTH_ENABLED=false, fall back to built-in anonymous system superadmin.
    """
    if authorization is not None and authorization.strip():
        parts = authorization.strip().split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authorization header must use Bearer scheme",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return resolve_bearer_principal(db, parts[1], settings=settings)

    if settings.auth_enabled:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return AuthPrincipal(
        user_id=None,
        username="system",
        is_superadmin=True,
        auth_method="anonymous_disabled",
    )


def require_superadmin(
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> AuthPrincipal:
    """Ensure the authenticated caller holds platform superadmin privileges."""
    if not principal.is_superadmin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: superadmin privilege required",
        )
    return principal


def require_project_access(
    db: Session,
    principal: AuthPrincipal,
    project_id: int,
    *,
    min_role: ProjectRole = "viewer",
) -> Project:
    """Verify project exists and principal satisfies the minimum required project role."""
    return assert_project_role(db, principal, project_id, min_role=min_role)


def enforce_llm_rate_limit(
    request: Request,
    principal: AuthPrincipal,
    settings: Settings,
) -> None:
    """Apply per-user/IP sliding-window rate limit on LLM endpoints."""
    proxies = parse_csv_list(settings.trusted_proxy_ips)
    key = f"{principal.username}:{get_client_ip(request, trusted_proxies=proxies) or 'local'}"
    get_coordinator(settings).check_rate_limit(
        "llm",
        key,
        limit_per_minute=settings.rate_limit_llm_per_minute,
    )