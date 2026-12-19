"""Shared FastAPI route dependencies, RBAC guards, and lookup helpers."""

from __future__ import annotations

import asyncio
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


_MUST_CHANGE_PASSWORD_ALLOWLIST = frozenset(
    {
        "/api/v1/auth/me",
        "/api/v1/auth/change-password",
        "/api/v1/auth/logout",
        "/api/v1/auth/status",
    }
)


def get_current_principal(
    request: Request,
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
        principal = resolve_bearer_principal(db, parts[1], settings=settings)
        if (
            principal.auth_method == "jwt"
            and principal.must_change_password
            and request.url.path not in _MUST_CHANGE_PASSWORD_ALLOWLIST
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Password change required before accessing platform APIs",
            )
        return principal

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
    """双维度（操作主体 + 客户端 IP）限流 LLM 接口，防换出口 IP 放大配额。"""
    proxies = parse_csv_list(settings.trusted_proxy_ips)
    client_ip = get_client_ip(request, trusted_proxies=proxies) or "local"
    limit = int(settings.rate_limit_llm_per_minute)
    coord = get_coordinator(settings)
    actor_id = principal.user_id if principal.user_id is not None else principal.username
    actor_key = f"actor:{actor_id}"
    coord.check_rate_limit("llm", actor_key, limit_per_minute=limit)
    coord.check_rate_limit("llm_ip", f"ip:{client_ip}", limit_per_minute=max(limit * 2, limit))


async def enforce_llm_rate_limit_async(
    request: Request,
    principal: AuthPrincipal,
    settings: Settings,
) -> None:
    """在异步路由中通过工作线程执行同步限流检查，避免阻塞 FastAPI 事件循环。"""
    await asyncio.to_thread(enforce_llm_rate_limit, request, principal, settings)


def enforce_debug_rate_limit(
    request: Request,
    principal: AuthPrincipal,
    settings: Settings,
) -> None:
    """双维度（操作主体 + 客户端 IP）限流即时调试与鉴权自检接口，防止子进程风暴。"""
    proxies = parse_csv_list(settings.trusted_proxy_ips)
    client_ip = get_client_ip(request, trusted_proxies=proxies) or "local"
    limit = int(settings.rate_limit_debug_per_minute)
    coord = get_coordinator(settings)
    actor_id = principal.user_id if principal.user_id is not None else principal.username
    actor_key = f"actor:{actor_id}"
    coord.check_rate_limit("debug_exec", actor_key, limit_per_minute=limit)
    coord.check_rate_limit(
        "debug_exec_ip",
        f"ip:{client_ip}",
        limit_per_minute=max(limit * 2, limit),
    )


async def enforce_debug_rate_limit_async(
    request: Request,
    principal: AuthPrincipal,
    settings: Settings,
) -> None:
    """在异步调试路由中通过工作线程执行同步限流检查，避免阻塞事件循环。"""
    await asyncio.to_thread(enforce_debug_rate_limit, request, principal, settings)


def enforce_notify_test_rate_limit(
    request: Request,
    principal: AuthPrincipal,
    settings: Settings,
) -> None:
    """独立低频限流测试通知接口（默认 10 次/分），防机器人刷群与官方限流封禁。"""
    proxies = parse_csv_list(settings.trusted_proxy_ips)
    client_ip = get_client_ip(request, trusted_proxies=proxies) or "local"
    limit = int(settings.rate_limit_notify_test_per_minute)
    coord = get_coordinator(settings)
    actor_id = principal.user_id if principal.user_id is not None else principal.username
    coord.check_rate_limit("notify_test", f"actor:{actor_id}", limit_per_minute=limit)
    coord.check_rate_limit(
        "notify_test_ip",
        f"ip:{client_ip}",
        limit_per_minute=max(limit * 2, limit),
    )


async def enforce_notify_test_rate_limit_async(
    request: Request,
    principal: AuthPrincipal,
    settings: Settings,
) -> None:
    """在异步路由中执行独立测试通知限流检查，避免阻塞事件循环。"""
    await asyncio.to_thread(enforce_notify_test_rate_limit, request, principal, settings)