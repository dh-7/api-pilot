"""Shared FastAPI route dependencies, RBAC guards, and lookup helpers."""

from __future__ import annotations

import asyncio
import inspect
import logging
from collections.abc import AsyncIterator, Iterator, Mapping
from contextlib import contextmanager, suppress
from typing import Annotated, Any

from fastapi import Depends, Header, HTTPException, Request, Response, status
from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db, run_in_db_thread
from api_pilot.core.llm_client import LLMClient, LLMClientError
from api_pilot.core.redis_coord import get_coordinator
from api_pilot.core.sec.redact import redact_inline_secret_text
from api_pilot.core.security import parse_csv_list
from api_pilot.models import Project
from api_pilot.schemas.auth import ProjectRole
from api_pilot.schemas.test_case import MAX_DB_INT32_ID
from api_pilot.services.auth_service import (
    AuthPrincipal,
    assert_project_role,
    get_client_ip,
    resolve_bearer_principal,
)

logger = logging.getLogger(__name__)

_DEFAULT_SERVER_ERROR_DETAIL = "Internal server error"
_SENSITIVE_5XX_ERROR_MARKERS = ("traceback", "stderr", "stdout")


def escape_like(value: str) -> str:
    """转义 LIKE 通配符，防止用户输入触发意外模糊匹配。"""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _is_valid_db_id(obj_id: Any) -> bool:
    """校验主键位于 DB Integer 主键正数范围内，防止超大整数绑定溢出触发 500。"""
    return (
        isinstance(obj_id, int)
        and not isinstance(obj_id, bool)
        and 1 <= obj_id <= MAX_DB_INT32_ID
    )


def _should_redact_5xx_detail(exc: Exception) -> bool:
    """仅对含子进程 stderr/stdout/traceback 的 5xx 异常隐藏原始消息，兼容既有 502/503 文案。"""
    if isinstance(exc, RuntimeError) and not isinstance(exc, LLMClientError):
        return True
    lowered = str(exc).lower()
    return any(marker in lowered for marker in _SENSITIVE_5XX_ERROR_MARKERS)


def get_or_404[T](db: Session, model: type[T], obj_id: int, label: str) -> T:
    """按主键读取 ORM 对象，越界或不存在时抛出标准 HTTP 404。"""
    if not _is_valid_db_id(obj_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )
    obj = db.get(model, obj_id)
    if obj is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"{label} {obj_id} not found",
        )
    return obj


def get_opaque_or_404[T](db: Session, model: type[T], obj_id: int) -> T:
    """按主键读取资源；越界或不存在时统一返回防枚举 404（绝不回显资源 ID）。"""
    if not _is_valid_db_id(obj_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )
    obj = db.get(model, obj_id)
    if obj is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )
    return obj


def get_project_resource_or_404[T](
    db: Session,
    model: type[T],
    obj_id: int,
    principal: AuthPrincipal,
    *,
    min_role: ProjectRole = "viewer",
) -> T:
    """读取项目归属资源并校验项目角色，不存在与非成员统一返回相同 404。"""
    obj = get_opaque_or_404(db, model, obj_id)
    project_id = getattr(obj, "project_id", None)
    if project_id is not None:
        require_project_access(db, principal, int(project_id), min_role=min_role)
    return obj


def paginate_scalars[T](
    db: Session,
    stmt: Select[tuple[T]] | Any,
    response: Response,
    *,
    limit: int,
    offset: int,
) -> list[T]:
    """统一执行 count + 分页查询并写入 X-Total-Count 响应头。"""
    total = int(db.scalar(select(func.count()).select_from(stmt.order_by(None).subquery())) or 0)
    response.headers["X-Total-Count"] = str(total)
    if offset < 0 or offset > MAX_DB_INT32_ID or limit < 0 or limit > MAX_DB_INT32_ID:
        return []
    return list(db.scalars(stmt.limit(limit).offset(offset)).all())


@contextmanager
def map_domain_errors(
    mapping: Mapping[type[BaseException], int | tuple[int, str]],
    *,
    dynamic_status_types: tuple[type[BaseException], ...] = (),
    default_status: int = status.HTTP_502_BAD_GATEWAY,
) -> Iterator[None]:
    """将领域异常统一映射为 HTTPException；5xx 默认脱敏并记录服务端日志。"""
    try:
        yield
    except HTTPException:
        raise
    except Exception as exc:
        mro = type(exc).__mro__
        # 按 MRO 最具体子类优先匹配（同类同时存在时显式 mapping 优先于 dynamic_status_types）
        best_rank: int | None = None
        best_code: int | None = None
        best_detail: str | None = None
        for exc_cls, spec in mapping.items():
            if isinstance(exc, exc_cls):
                rank = mro.index(exc_cls)
                if best_rank is None or rank < best_rank:
                    best_rank = rank
                    if isinstance(spec, tuple):
                        best_code, best_detail = spec
                    else:
                        best_code = spec
                        best_detail = None
        for exc_cls in dynamic_status_types:
            if isinstance(exc, exc_cls):
                rank = mro.index(exc_cls)
                if best_rank is None or rank < best_rank:
                    best_rank = rank
                    best_code = getattr(exc, "status_code", default_status)
                    best_detail = None
        if best_code is None:
            raise
        if best_code >= 500:
            logger.error(
                "Domain error %s mapped to HTTP %d: %s",
                type(exc).__name__,
                best_code,
                redact_inline_secret_text(str(exc))[:1000],
            )
            if best_detail is not None:
                detail = best_detail
            elif best_code == status.HTTP_500_INTERNAL_SERVER_ERROR:
                detail = _DEFAULT_SERVER_ERROR_DETAIL
            elif _should_redact_5xx_detail(exc):
                detail = _DEFAULT_SERVER_ERROR_DETAIL
            else:
                detail = str(exc)
            raise HTTPException(status_code=best_code, detail=detail) from exc
        raise HTTPException(status_code=best_code, detail=str(exc)) from exc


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
            principal.auth_method in {"jwt", "api_token"}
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
    if principal.auth_method == "api_token":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="API tokens are not allowed for superadmin governance endpoints",
        )
    if not principal.is_superadmin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: superadmin privilege required",
        )
    return principal


def _can_invoke_override_without_args(override: Any) -> bool:
    """判断依赖覆写函数是否可在无必填位置参数下直接调用（兼容 0 参及纯默认参覆写）。"""
    if not callable(override):
        return False
    try:
        sig = inspect.signature(override)
    except (TypeError, ValueError):
        return False
    return all(
        p.default is not inspect.Parameter.empty
        or p.kind in {inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD}
        for p in sig.parameters.values()
    )


async def _call_principal_override(override: Any) -> AuthPrincipal:
    res = override()
    if isinstance(res, AsyncIterator):
        try:
            principal = await anext(res)
            with suppress(StopAsyncIteration):
                await anext(res)
            return principal  # type: ignore[no-any-return]
        finally:
            aclose_fn = getattr(res, "aclose", None)
            if callable(aclose_fn):
                await aclose_fn()
    if isinstance(res, Iterator):
        try:
            principal = next(res)
            with suppress(StopIteration):
                next(res)
            return principal  # type: ignore[no-any-return]
        finally:
            close_fn = getattr(res, "close", None)
            if callable(close_fn):
                close_fn()
    if inspect.isawaitable(res):
        res = await res
    return res  # type: ignore[no-any-return]


async def get_current_principal_detached(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
) -> AuthPrincipal:
    """短生命周期异步鉴权依赖：解析完成后立即释放 DB Session，兼容旧覆写。"""
    overrides = getattr(getattr(request, "app", None), "dependency_overrides", None)
    if isinstance(overrides, dict):
        override = overrides.get(get_current_principal)
        if _can_invoke_override_without_args(override):
            return await _call_principal_override(override)

    if authorization is not None and authorization.strip():
        parts = authorization.strip().split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authorization header must use Bearer scheme",
                headers={"WWW-Authenticate": "Bearer"},
            )
        raw_token = parts[1]
        principal = await run_in_db_thread(
            request,
            lambda db: resolve_bearer_principal(db, raw_token, settings=settings),
        )
        if (
            principal.auth_method in {"jwt", "api_token"}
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


async def require_superadmin_detached(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
) -> AuthPrincipal:
    """短生命周期超管鉴权依赖（优先兼容旧 require_superadmin 覆写，再解析 Bearer 身份）。"""
    overrides = getattr(getattr(request, "app", None), "dependency_overrides", None)
    if isinstance(overrides, dict):
        override = overrides.get(require_superadmin)
        if _can_invoke_override_without_args(override):
            return await _call_principal_override(override)
    principal = await get_current_principal_detached(
        request=request,
        settings=settings,
        authorization=authorization,
    )
    if principal.auth_method == "api_token":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="API tokens are not allowed for superadmin governance endpoints",
        )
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


def _enforce_dual_rate_limit(
    request: Request,
    principal: AuthPrincipal,
    settings: Settings,
    *,
    bucket: str,
    limit: int,
) -> None:
    """双维度（操作主体 + 客户端 IP）限流，防换出口 IP 放大配额。"""
    client_ip = (
        get_client_ip(request, trusted_proxies=parse_csv_list(settings.trusted_proxy_ips))
        or "local"
    )
    coord = get_coordinator(settings)
    actor_id = principal.user_id if principal.user_id is not None else principal.username
    coord.check_rate_limit(bucket, f"actor:{actor_id}", limit_per_minute=limit)
    coord.check_rate_limit(
        f"{bucket}_ip", f"ip:{client_ip}", limit_per_minute=max(limit * 2, limit)
    )


def enforce_llm_rate_limit(request: Request, principal: AuthPrincipal, settings: Settings) -> None:
    _enforce_dual_rate_limit(
        request, principal, settings, bucket="llm", limit=int(settings.rate_limit_llm_per_minute)
    )


async def enforce_llm_rate_limit_async(
    request: Request, principal: AuthPrincipal, settings: Settings
) -> None:
    await asyncio.to_thread(enforce_llm_rate_limit, request, principal, settings)


def enforce_debug_rate_limit(
    request: Request, principal: AuthPrincipal, settings: Settings
) -> None:
    _enforce_dual_rate_limit(
        request, principal, settings,
        bucket="debug_exec", limit=int(settings.rate_limit_debug_per_minute),
    )


async def enforce_debug_rate_limit_async(
    request: Request, principal: AuthPrincipal, settings: Settings
) -> None:
    await asyncio.to_thread(enforce_debug_rate_limit, request, principal, settings)


def enforce_notify_test_rate_limit(
    request: Request, principal: AuthPrincipal, settings: Settings
) -> None:
    _enforce_dual_rate_limit(
        request, principal, settings,
        bucket="notify_test", limit=int(settings.rate_limit_notify_test_per_minute),
    )


async def enforce_notify_test_rate_limit_async(
    request: Request, principal: AuthPrincipal, settings: Settings
) -> None:
    await asyncio.to_thread(enforce_notify_test_rate_limit, request, principal, settings)