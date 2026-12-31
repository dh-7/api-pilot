"""REST API endpoints for authentication, user management, project RBAC, tokens & audit logs."""

from __future__ import annotations

import asyncio
import hashlib
import secrets
from typing import Annotated, Any
from urllib.parse import quote

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from api_pilot.api.deps import (
    get_current_principal,
    get_or_404,
    require_project_access,
    require_superadmin,
)
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db
from api_pilot.core.redis_coord import get_coordinator
from api_pilot.core.security import hash_password, parse_csv_list, verify_password
from api_pilot.models import ApiToken, AuditLog, ProjectMember, User
from api_pilot.schemas import (
    ApiTokenCreate,
    ApiTokenIssuedResponse,
    ApiTokenRead,
    AuditLogRead,
    AuthStatusResponse,
    ChangePasswordRequest,
    DeleteResponse,
    LoginRequest,
    LoginResponse,
    OidcExchangeRequest,
    ProjectMemberCreate,
    ProjectMemberRead,
    ProjectMemberUpdate,
    UserCreate,
    UserRead,
    UserUpdate,
)
from api_pilot.schemas.test_case import MAX_DB_INT32_ID
from api_pilot.services.auth_service import (
    ROLE_LEVELS,
    AuthPrincipal,
    authenticate_user,
    bump_user_token_version,
    count_active_superadmins,
    create_access_token,
    ensure_initial_admin,
    forbid_api_token,
    get_client_ip,
    issue_project_api_token,
    lock_active_superadmins,
    record_audit_log,
    resolve_bearer_principal,
)
from api_pilot.services.oidc_service import (
    OIDCAuthError,
    build_oidc_authorization_url,
    complete_oidc_callback,
    consume_oidc_exchange_code,
    create_oidc_exchange_code,
)

router = APIRouter(tags=["auth"])
_OIDC_BIND_COOKIE = "apipilot_oidc_bind"
_OIDC_COOKIE_PATH = "/api/v1/auth/oidc"


def _is_valid_db_id(value: object) -> bool:
    """校验主键位于 DB Integer 正数范围内，防止越界值进入 SQLite/PostgreSQL 绑定。"""
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and 1 <= value <= MAX_DB_INT32_ID
    )


def _ensure_valid_db_id(value: int) -> None:
    """越界主键直接返回防枚举 404。"""
    if value < 1 or value > MAX_DB_INT32_ID:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )


def _resolve_actor_user(
    db: Session,
    principal: AuthPrincipal,
    settings: Settings,
) -> User:
    if _is_valid_db_id(principal.user_id):
        user = db.get(User, principal.user_id)
        if user is not None:
            return user
    return ensure_initial_admin(db, settings=settings)


@router.get("/auth/status", response_model=AuthStatusResponse)
def get_auth_status(
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
) -> AuthStatusResponse:
    """Return whether authentication is enforced and the current caller profile if authenticated."""
    if authorization and authorization.strip().lower().startswith("bearer "):
        raw_token = authorization.strip().split(None, 1)[1]
        try:
            principal = resolve_bearer_principal(db, raw_token, settings=settings)
        except HTTPException:
            return AuthStatusResponse(
                auth_enabled=settings.auth_enabled,
                authenticated=False,
                oidc_enabled=settings.oidc_enabled,
                oidc_provider_name=settings.oidc_provider_name,
                user=None,
            )
        if principal.auth_method == "api_token":
            return AuthStatusResponse(
                auth_enabled=settings.auth_enabled,
                authenticated=False,
                oidc_enabled=settings.oidc_enabled,
                oidc_provider_name=settings.oidc_provider_name,
                user=None,
            )
        user = db.get(User, principal.user_id) if _is_valid_db_id(principal.user_id) else None
        return AuthStatusResponse(
            auth_enabled=settings.auth_enabled,
            authenticated=True,
            oidc_enabled=settings.oidc_enabled,
            oidc_provider_name=settings.oidc_provider_name,
            user=UserRead.model_validate(user) if user is not None else None,
        )

    if not settings.auth_enabled:
        admin = ensure_initial_admin(db, settings=settings)
        return AuthStatusResponse(
            auth_enabled=False,
            authenticated=True,
            oidc_enabled=settings.oidc_enabled,
            oidc_provider_name=settings.oidc_provider_name,
            user=UserRead.model_validate(admin),
        )

    return AuthStatusResponse(
        auth_enabled=True,
        authenticated=False,
        oidc_enabled=settings.oidc_enabled,
        oidc_provider_name=settings.oidc_provider_name,
        user=None,
    )


@router.get("/auth/oidc/authorize", response_model=None)
async def oidc_authorize(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    redirect_uri: Annotated[str | None, Query()] = None,
    redirect: Annotated[bool, Query()] = False,
) -> Response:
    """生成企业 OIDC 单点登录授权跳转 URL 与一次性 state（含 IP 限流与 HttpOnly Cookie）。"""
    client_ip = (
        get_client_ip(request, trusted_proxies=parse_csv_list(settings.trusted_proxy_ips))
        or "local"
    )
    coord = get_coordinator(settings)
    oidc_limit = max(int(settings.rate_limit_login_per_minute) * 2, 30)
    await asyncio.to_thread(
        coord.check_rate_limit,
        "oidc_authorize_ip",
        client_ip,
        limit_per_minute=oidc_limit,
    )
    binding_token = secrets.token_urlsafe(24)
    binding_hash = hashlib.sha256(binding_token.encode("utf-8")).hexdigest()
    try:
        payload = await build_oidc_authorization_url(
            settings,
            redirect_uri=redirect_uri,
            binding_hash=binding_hash,
        )
    except OIDCAuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    resp: Response = (
        RedirectResponse(url=payload["authorize_url"], status_code=status.HTTP_302_FOUND)
        if redirect
        else JSONResponse(content=payload)
    )
    is_prod = settings.app_env.lower() in {"prod", "production"}
    resp.set_cookie(
        key=_OIDC_BIND_COOKIE,
        value=binding_token,
        max_age=300,
        path=_OIDC_COOKIE_PATH,
        httponly=True,
        samesite="lax",
        secure=is_prod,
    )
    resp.headers["Cache-Control"] = "no-store"
    return resp


@router.get("/auth/oidc/callback", response_model=None)
async def oidc_callback(
    code: Annotated[str, Query(min_length=1)],
    state: Annotated[str, Query(min_length=1)],
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    format: Annotated[str | None, Query()] = None,
) -> Response | LoginResponse:
    """处理 OIDC 回调：校验绑定 Cookie 与 PKCE 并签发短期一次性交换码（不通过 URL 暴露 JWT）。"""
    binding_cookie = request.cookies.get(_OIDC_BIND_COOKIE)
    if db.in_transaction():
        db.rollback()
    try:
        user, token, ttl_seconds = await complete_oidc_callback(
            db,
            code=code,
            state=state,
            binding_cookie=binding_cookie,
            settings=settings,
        )
    except OIDCAuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    principal = AuthPrincipal(
        user_id=user.id,
        username=user.username,
        is_superadmin=bool(user.is_superadmin),
        auth_method="jwt",
    )
    record_audit_log(
        db,
        action="auth.oidc_login",
        resource_type="user",
        resource_id=user.id,
        principal=principal,
        detail={"username": user.username, "provider": user.auth_provider},
        request=request,
    )

    accept = request.headers.get("accept", "")
    if format == "json" or "application/json" in accept:
        body = LoginResponse(
            access_token=token,
            expires_in_seconds=ttl_seconds,
            user=UserRead.model_validate(user),
        )
        json_resp = JSONResponse(content=body.model_dump(mode="json"))
        json_resp.delete_cookie(key=_OIDC_BIND_COOKIE, path=_OIDC_COOKIE_PATH)
        json_resp.headers["Cache-Control"] = "no-store"
        return json_resp

    user_id = user.id
    if db.in_transaction():
        db.rollback()
    exchange_code = await asyncio.to_thread(
        create_oidc_exchange_code,
        settings,
        user_id=user_id,
        access_token=token,
        expires_in_seconds=ttl_seconds,
        ttl_seconds=30,
    )
    redir_resp = RedirectResponse(
        url=f"/login?oidc_code={quote(exchange_code)}",
        status_code=status.HTTP_302_FOUND,
    )
    redir_resp.delete_cookie(key=_OIDC_BIND_COOKIE, path=_OIDC_COOKIE_PATH)
    redir_resp.headers["Cache-Control"] = "no-store"
    return redir_resp


@router.post("/auth/oidc/exchange", response_model=LoginResponse)
def oidc_exchange(
    payload: OidcExchangeRequest,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> LoginResponse:
    """原子消费一次性 OIDC 交换码换取平台会话 JWT（禁止重放）。"""
    try:
        user, token, ttl_seconds = consume_oidc_exchange_code(
            db,
            exchange_code=payload.code,
            settings=settings,
        )
    except OIDCAuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    response.headers["Cache-Control"] = "no-store"
    return LoginResponse(
        access_token=token,
        expires_in_seconds=ttl_seconds,
        user=UserRead.model_validate(user),
    )


@router.post("/auth/login", response_model=LoginResponse)
def login(
    payload: LoginRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> LoginResponse:
    """Authenticate username + password and issue an HS256 JWT access token."""
    client_ip = (
        get_client_ip(request, trusted_proxies=parse_csv_list(settings.trusted_proxy_ips))
        or "local"
    )
    norm_user = payload.username.strip().lower()
    coord = get_coordinator(settings)
    login_limit = int(settings.rate_limit_login_per_minute)
    coord.check_rate_limit(
        "login_ip",
        client_ip,
        limit_per_minute=max(login_limit * 3, 60) if login_limit > 0 else 0,
    )
    coord.check_rate_limit(
        "login",
        f"{client_ip}:{norm_user}",
        limit_per_minute=login_limit,
    )
    user_fail_limit = max(login_limit, 5) if login_limit > 0 else 0
    coord.ensure_not_rate_limited(
        "login_user_fail",
        norm_user,
        limit_per_minute=user_fail_limit,
    )
    ensure_initial_admin(db, settings=settings)
    user = authenticate_user(db, payload.username, payload.password)
    if user is None:
        coord.check_rate_limit(
            "login_user_fail",
            norm_user,
            limit_per_minute=user_fail_limit,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token, ttl_seconds = create_access_token(user, settings=settings)
    principal = AuthPrincipal(
        user_id=user.id,
        username=user.username,
        is_superadmin=bool(user.is_superadmin),
        auth_method="jwt",
    )
    record_audit_log(
        db,
        action="auth.login",
        resource_type="user",
        resource_id=user.id,
        principal=principal,
        detail={"username": user.username},
        request=request,
    )
    return LoginResponse(
        access_token=token,
        expires_in_seconds=ttl_seconds,
        user=UserRead.model_validate(user),
    )


@router.get("/auth/me", response_model=UserRead)
def get_me(
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> User:
    """Return the authenticated caller's user profile."""
    if principal.auth_method == "api_token" and principal.token_project_id is not None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Project-scoped API token cannot access personal /auth/me endpoint",
        )
    return _resolve_actor_user(db, principal, settings)


@router.post("/auth/change-password")
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> dict[str, Any]:
    """Update the authenticated user's password, revoke prior JWTs, and return a fresh token."""
    if principal.auth_method != "jwt":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="JWT authentication required for changing password",
        )
    user = _resolve_actor_user(db, principal, settings)
    if not verify_password(payload.current_password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect",
        )
    user.password_hash = hash_password(payload.new_password)
    user.must_change_password = False
    db.flush()
    bump_user_token_version(db, user.id)
    db.commit()
    db.refresh(user)
    new_token, ttl_seconds = create_access_token(user, settings=settings)
    record_audit_log(
        db,
        action="auth.change_password",
        resource_type="user",
        resource_id=user.id,
        principal=principal,
        detail={"username": user.username},
        request=request,
    )
    return {
        "updated": True,
        "username": user.username,
        "access_token": new_token,
        "expires_in_seconds": ttl_seconds,
    }


@router.post("/auth/logout")
def logout(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> dict[str, Any]:
    """Revoke all active JWT sessions for the current user by incrementing token_version."""
    if principal.auth_method != "jwt":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="JWT authentication required for logout",
        )
    if principal.user_id is not None:
        bump_user_token_version(db, principal.user_id)
        db.commit()
    record_audit_log(
        db,
        action="auth.logout",
        resource_type="user",
        resource_id=principal.user_id,
        principal=principal,
        detail={"username": principal.username, "auth_method": principal.auth_method},
        request=request,
    )
    return {"logged_out": True}


# ---------------------------------------------------------------------------
# Superadmin User Management (/api/v1/users)
# ---------------------------------------------------------------------------


@router.get("/users", response_model=list[UserRead])
def list_users(
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    _principal: Annotated[AuthPrincipal, Depends(require_superadmin)],
    limit: Annotated[int | None, Query(ge=1, le=500, description="Page size")] = None,
    offset: Annotated[
        int, Query(ge=0, le=MAX_DB_INT32_ID, description="Pagination offset")
    ] = 0,
) -> list[User]:
    """List all platform user accounts with optional pagination (superadmin only)."""
    total_count = int(db.scalar(select(func.count(User.id))) or 0)
    response.headers["X-Total-Count"] = str(total_count)

    stmt = select(User).order_by(User.id.asc())
    if offset > 0:
        stmt = stmt.offset(offset)
    if limit is not None:
        stmt = stmt.limit(limit)
    return list(db.scalars(stmt).all())


@router.post("/users", response_model=UserRead, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: UserCreate,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(require_superadmin)],
) -> User:
    """Create a new platform user account (superadmin only)."""
    username = payload.username.strip()
    existing = db.scalars(select(User).where(User.username == username)).first()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Username '{username}' already exists",
        )
    user = User(
        username=username,
        email=payload.email,
        password_hash=hash_password(payload.password),
        is_superadmin=payload.is_superadmin,
        is_active=payload.is_active,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    record_audit_log(
        db,
        action="user.create",
        resource_type="user",
        resource_id=user.id,
        principal=principal,
        detail={"username": user.username, "is_superadmin": user.is_superadmin},
        request=request,
    )
    return user


@router.put("/users/{uid}", response_model=UserRead)
def update_user(
    uid: int,
    payload: UserUpdate,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(require_superadmin)],
) -> User:
    """Update a user's attributes or reset password (superadmin only)."""
    user = get_or_404(db, User, uid, "User")

    updates = payload.model_dump(exclude_unset=True)
    will_lose_superadmin = (
        user.is_superadmin
        and user.is_active
        and (
            updates.get("is_superadmin") is False
            or updates.get("is_active") is False
        )
    )
    if will_lose_superadmin:
        active_superadmins = lock_active_superadmins(db, target_user_id=uid)
        refreshed = db.scalars(
            select(User).where(User.id == uid).execution_options(populate_existing=True)
        ).first()
        if refreshed is None:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"User {uid} not found",
            )
        user = refreshed
        if user.is_superadmin and user.is_active and len(active_superadmins) <= 1:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot demote or disable the last active superadmin",
            )

    revoke_tokens = False
    if "password" in updates:
        raw_pw = updates.pop("password")
        if raw_pw:
            user.password_hash = hash_password(str(raw_pw))
            revoke_tokens = True
    if updates.get("is_active") is False or updates.get("is_superadmin") is False:
        revoke_tokens = True
    for field, val in updates.items():
        setattr(user, field, val)
    db.flush()
    if will_lose_superadmin and count_active_superadmins(db) < 1:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot demote or disable the last active superadmin",
        )
    if revoke_tokens:
        bump_user_token_version(db, user.id)

    db.commit()
    db.refresh(user)
    record_audit_log(
        db,
        action="user.update",
        resource_type="user",
        resource_id=user.id,
        principal=principal,
        detail={"username": user.username, "fields": sorted(payload.model_fields_set)},
        request=request,
    )
    return user


@router.delete("/users/{uid}", response_model=DeleteResponse)
def delete_user(
    uid: int,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(require_superadmin)],
) -> DeleteResponse:
    """Delete a user account (superadmin only; protects self and last active superadmin)."""
    user = get_or_404(db, User, uid, "User")
    if principal.user_id is not None and principal.user_id == uid:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot delete your own currently logged-in account",
        )
    is_active_superadmin = bool(user.is_superadmin and user.is_active)
    if is_active_superadmin:
        active_superadmins = lock_active_superadmins(db, target_user_id=uid)
        refreshed = db.scalars(
            select(User).where(User.id == uid).execution_options(populate_existing=True)
        ).first()
        if refreshed is None:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"User {uid} not found",
            )
        user = refreshed
        is_active_superadmin = bool(user.is_superadmin and user.is_active)
        if is_active_superadmin and len(active_superadmins) <= 1:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot delete the last active superadmin",
            )
    username = user.username
    db.delete(user)
    db.flush()
    if is_active_superadmin and count_active_superadmins(db) < 1:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot delete the last active superadmin",
        )
    db.commit()
    record_audit_log(
        db,
        action="user.delete",
        resource_type="user",
        resource_id=uid,
        principal=principal,
        detail={"username": username},
        request=request,
    )
    return DeleteResponse(id=uid)


# ---------------------------------------------------------------------------
# Project RBAC Membership (/api/v1/projects/{pid}/members)
# ---------------------------------------------------------------------------


def _serialize_member(member: ProjectMember, user: User) -> ProjectMemberRead:
    role_val = member.role if member.role in {"admin", "maintainer", "viewer"} else "viewer"
    return ProjectMemberRead(
        id=member.id,
        project_id=member.project_id,
        user_id=member.user_id,
        username=user.username,
        email=user.email,
        is_superadmin=bool(user.is_superadmin),
        role=role_val,  # type: ignore[arg-type]
        created_at=member.created_at,
    )


def _lock_active_project_admin_ids(db: Session, project_id: int) -> list[int]:
    """读取项目显式活跃 admin 成员 ID，PostgreSQL 下加行锁防并发互删/降级。"""
    stmt = (
        select(ProjectMember.id)
        .join(User, User.id == ProjectMember.user_id)
        .where(
            ProjectMember.project_id == project_id,
            ProjectMember.role == "admin",
            User.is_active.is_(True),
        )
        .order_by(ProjectMember.id.asc())
    )
    if db.get_bind().dialect.name == "postgresql":
        stmt = stmt.with_for_update()
    return [int(row[0]) for row in db.execute(stmt).all()]


def _ensure_not_last_active_project_admin(
    db: Session,
    *,
    principal: AuthPrincipal,
    project_id: int,
    target_member_id: int,
) -> None:
    """阻止非超管移除或降级项目最后一名显式活跃 admin，避免项目管理员入口被锁死。"""
    if principal.is_superadmin:
        return
    active_admin_ids = _lock_active_project_admin_ids(db, project_id)
    if target_member_id not in active_admin_ids or len(active_admin_ids) > 1:
        return
    # 平台存在活跃超管时项目不会失去管理员入口（超管隐式具备全项目 admin 权限）
    if count_active_superadmins(db) > 0:
        return
    db.rollback()
    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="Cannot remove or demote the last active project admin",
    )


@router.get("/projects/{pid}/members", response_model=list[ProjectMemberRead])
def list_project_members(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> list[ProjectMemberRead]:
    """List all RBAC members of a project (viewer+)."""
    require_project_access(db, principal, pid, min_role="viewer")
    rows = db.execute(
        select(ProjectMember, User)
        .join(User, User.id == ProjectMember.user_id)
        .where(ProjectMember.project_id == pid)
        .order_by(ProjectMember.id.asc())
    ).all()
    return [_serialize_member(m, u) for m, u in rows]


@router.post(
    "/projects/{pid}/members",
    response_model=ProjectMemberRead,
    status_code=status.HTTP_201_CREATED,
)
def add_project_member(
    pid: int,
    payload: ProjectMemberCreate,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> ProjectMemberRead:
    """Add or upsert a user's project RBAC role (project admin only)."""
    forbid_api_token(principal, "project member management")
    require_project_access(db, principal, pid, min_role="admin")
    target_user: User | None = None
    if payload.user_id is not None:
        _ensure_valid_db_id(payload.user_id)
        target_user = db.get(User, payload.user_id)
    elif payload.username:
        target_user = db.scalars(
            select(User).where(User.username == payload.username.strip())
        ).first()
    else:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Provide user_id or username",
        )
    if target_user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Target user not found",
        )

    existing = db.scalars(
        select(ProjectMember).where(
            ProjectMember.project_id == pid,
            ProjectMember.user_id == target_user.id,
        )
    ).first()
    downgraded_tokens = 0
    if existing is not None:
        if existing.role == "admin" and payload.role != "admin":
            _ensure_not_last_active_project_admin(
                db,
                principal=principal,
                project_id=pid,
                target_member_id=existing.id,
            )
        existing.role = payload.role
        member = existing
        # 已有成员角色变更时同步收紧其项目关联 ApiToken 权限，防止高权令牌残留
        role_levels_str: dict[str, int] = {str(k): v for k, v in ROLE_LEVELS.items()}
        new_level = role_levels_str.get(payload.role, 1)
        project_tokens = list(
            db.scalars(
                select(ApiToken).where(
                    ApiToken.project_id == pid,
                    ApiToken.user_id == target_user.id,
                )
            ).all()
        )
        for tok in project_tokens:
            if role_levels_str.get(tok.role, 1) > new_level:
                tok.role = payload.role
                downgraded_tokens += 1
    else:
        member = ProjectMember(project_id=pid, user_id=target_user.id, role=payload.role)
        db.add(member)
    db.commit()
    db.refresh(member)
    record_audit_log(
        db,
        action="project.member.upsert",
        resource_type="project_member",
        resource_id=member.id,
        project_id=pid,
        principal=principal,
        detail={
            "target_username": target_user.username,
            "role": member.role,
            "downgraded_tokens": downgraded_tokens,
        },
        request=request,
    )
    return _serialize_member(member, target_user)


def _get_member_or_404(db: Session, project_id: int, user_id: int) -> ProjectMember:
    _ensure_valid_db_id(project_id)
    _ensure_valid_db_id(user_id)
    member = db.scalars(
        select(ProjectMember).where(
            ProjectMember.project_id == project_id,
            ProjectMember.user_id == user_id,
        )
    ).first()
    if member is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"User {user_id} is not a member of project {project_id}",
        )
    return member


@router.put("/projects/{pid}/members/{uid}", response_model=ProjectMemberRead)
def update_project_member(
    pid: int,
    uid: int,
    payload: ProjectMemberUpdate,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> ProjectMemberRead:
    """Update an existing project member's role (project admin only)."""
    forbid_api_token(principal, "project member management")
    require_project_access(db, principal, pid, min_role="admin")
    member = _get_member_or_404(db, pid, uid)
    target_user = get_or_404(db, User, uid, "User")
    if member.role == "admin" and payload.role != "admin":
        _ensure_not_last_active_project_admin(
            db,
            principal=principal,
            project_id=pid,
            target_member_id=member.id,
        )
    member.role = payload.role
    role_levels_str: dict[str, int] = {str(k): v for k, v in ROLE_LEVELS.items()}
    new_level = role_levels_str.get(payload.role, 1)
    downgraded_tokens = 0
    project_tokens = list(
        db.scalars(
            select(ApiToken).where(
                ApiToken.project_id == pid,
                ApiToken.user_id == uid,
            )
        ).all()
    )
    for tok in project_tokens:
        tok_level = role_levels_str.get(tok.role, 1)
        if tok_level > new_level:
            tok.role = payload.role
            downgraded_tokens += 1
    db.commit()
    db.refresh(member)
    record_audit_log(
        db,
        action="project.member.update",
        resource_type="project_member",
        resource_id=member.id,
        project_id=pid,
        principal=principal,
        detail={
            "target_username": target_user.username,
            "role": member.role,
            "downgraded_tokens": downgraded_tokens,
        },
        request=request,
    )
    return _serialize_member(member, target_user)


@router.delete("/projects/{pid}/members/{uid}", response_model=DeleteResponse)
def remove_project_member(
    pid: int,
    uid: int,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> DeleteResponse:
    """Remove a user from a project (project admin only)."""
    forbid_api_token(principal, "project member management")
    require_project_access(db, principal, pid, min_role="admin")
    member = _get_member_or_404(db, pid, uid)
    if member.role == "admin":
        _ensure_not_last_active_project_admin(
            db,
            principal=principal,
            project_id=pid,
            target_member_id=member.id,
        )
    member_id = member.id
    del_tokens_res = db.execute(
        delete(ApiToken).where(
            ApiToken.project_id == pid,
            ApiToken.user_id == uid,
        )
    )
    revoked_tokens = int(getattr(del_tokens_res, "rowcount", 0) or 0)
    db.delete(member)
    db.commit()
    record_audit_log(
        db,
        action="project.member.remove",
        resource_type="project_member",
        resource_id=member_id,
        project_id=pid,
        principal=principal,
        detail={"target_user_id": uid, "revoked_tokens": revoked_tokens},
        request=request,
    )
    return DeleteResponse(id=uid)


# ---------------------------------------------------------------------------
# Project CI API Tokens (/api/v1/projects/{pid}/tokens)
# ---------------------------------------------------------------------------


@router.get("/projects/{pid}/tokens", response_model=list[ApiTokenRead])
def list_project_tokens(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> list[ApiToken]:
    """List all CI/CD API tokens scoped to a project (project admin only)."""
    forbid_api_token(principal, "project token management")
    require_project_access(db, principal, pid, min_role="admin")
    return list(
        db.scalars(
            select(ApiToken)
            .where(ApiToken.project_id == pid)
            .order_by(ApiToken.id.desc())
        ).all()
    )


@router.post(
    "/projects/{pid}/tokens",
    response_model=ApiTokenIssuedResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_project_token(
    pid: int,
    payload: ApiTokenCreate,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> ApiTokenIssuedResponse:
    """Issue a new project-scoped CI/CD API token (plaintext returned once)."""
    forbid_api_token(principal, "project token management")
    require_project_access(db, principal, pid, min_role="admin")
    if settings.app_env.strip().lower() in {"prod", "production"} and (
        payload.expires_in_days is None
        or payload.expires_in_days < 1
        or payload.expires_in_days > 365
    ):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Production API tokens must specify expires_in_days between 1 and 365",
        )
    owner = _resolve_actor_user(db, principal, settings)
    token_row, raw_token = issue_project_api_token(
        db,
        project_id=pid,
        user_id=owner.id,
        name=payload.name,
        role=payload.role,
        expires_in_days=payload.expires_in_days,
    )
    record_audit_log(
        db,
        action="api_token.create",
        resource_type="api_token",
        resource_id=token_row.id,
        project_id=pid,
        principal=principal,
        detail={"name": token_row.name, "role": token_row.role, "prefix": token_row.token_prefix},
        request=request,
    )
    return ApiTokenIssuedResponse(
        id=token_row.id,
        project_id=token_row.project_id,
        user_id=token_row.user_id,
        name=token_row.name,
        token_prefix=token_row.token_prefix,
        role=token_row.role,  # type: ignore[arg-type]
        expires_at=token_row.expires_at,
        last_used_at=token_row.last_used_at,
        created_at=token_row.created_at,
        raw_token=raw_token,
    )


@router.delete("/projects/{pid}/tokens/{tid}", response_model=DeleteResponse)
def revoke_project_token(
    pid: int,
    tid: int,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> DeleteResponse:
    """Revoke a project-scoped API token immediately (project admin only)."""
    forbid_api_token(principal, "project token management")
    require_project_access(db, principal, pid, min_role="admin")
    _ensure_valid_db_id(pid)
    _ensure_valid_db_id(tid)
    token_row = db.get(ApiToken, tid)
    if token_row is None or token_row.project_id != pid:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"API token {tid} not found in project {pid}",
        )
    token_name = token_row.name
    db.delete(token_row)
    db.commit()
    record_audit_log(
        db,
        action="api_token.revoke",
        resource_type="api_token",
        resource_id=tid,
        project_id=pid,
        principal=principal,
        detail={"name": token_name},
        request=request,
    )
    return DeleteResponse(id=tid)


# ---------------------------------------------------------------------------
# Project Audit Logs (/api/v1/projects/{pid}/audit-logs)
# ---------------------------------------------------------------------------


@router.get("/projects/{pid}/audit-logs", response_model=list[AuditLogRead])
def list_project_audit_logs(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    action: Annotated[str | None, Query(max_length=100)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> list[AuditLog]:
    """Query recent audit logs for a project (viewer+)."""
    require_project_access(db, principal, pid, min_role="viewer")
    stmt = (
        select(AuditLog)
        .where(AuditLog.project_id == pid)
        .order_by(AuditLog.id.desc())
        .limit(limit)
    )
    if action:
        stmt = stmt.where(AuditLog.action == action.strip())
    return list(db.scalars(stmt).all())