"""Authentication, project-level RBAC, CI API token verification, and audit logging."""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import jwt
from fastapi import HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.observability import get_current_request_id
from api_pilot.core.security import (
    generate_api_token,
    hash_api_token,
    hash_password,
    parse_csv_list,
    verify_password,
)
from api_pilot.models import ApiToken, AuditLog, Project, ProjectMember, User
from api_pilot.models.base import utc_now
from api_pilot.schemas.auth import ProjectRole

AuthMethod = Literal["jwt", "api_token", "anonymous_disabled"]

ROLE_LEVELS: dict[ProjectRole, int] = {
    "viewer": 1,
    "maintainer": 2,
    "admin": 3,
}

_JWT_ALGORITHM = "HS256"


@dataclass(slots=True, frozen=True)
class AuthPrincipal:
    """Authenticated caller identity resolved from JWT, API token, or disabled-auth fallback."""

    user_id: int | None
    username: str
    is_superadmin: bool
    auth_method: AuthMethod
    token_project_id: int | None = None
    token_role: ProjectRole | None = None


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def ensure_initial_admin(
    db: Session,
    *,
    settings: Settings | None = None,
) -> User:
    """Idempotently ensure an initial superadmin account exists on startup."""
    active_settings = settings or get_settings()
    existing_superadmin = db.scalars(
        select(User).where(User.is_superadmin.is_(True)).order_by(User.id.asc())
    ).first()
    if existing_superadmin is not None:
        return existing_superadmin

    existing_by_name = db.scalars(
        select(User).where(User.username == active_settings.initial_admin_username)
    ).first()
    if existing_by_name is not None:
        existing_by_name.is_superadmin = True
        existing_by_name.is_active = True
        db.commit()
        db.refresh(existing_by_name)
        return existing_by_name

    must_change = (
        active_settings.app_env.lower() in {"prod", "production"}
        and active_settings.initial_admin_password == "Admin@123456"
    )
    admin = User(
        username=active_settings.initial_admin_username,
        email=active_settings.initial_admin_email,
        password_hash=hash_password(active_settings.initial_admin_password),
        is_superadmin=True,
        is_active=True,
        token_version=1,
        must_change_password=must_change,
    )
    db.add(admin)
    db.commit()
    db.refresh(admin)
    return admin


def create_access_token(
    user: User,
    *,
    settings: Settings | None = None,
) -> tuple[str, int]:
    """Sign a short-lived HS256 JWT access token bound to user's token_version."""
    active_settings = settings or get_settings()
    ttl_seconds = max(60, int(active_settings.access_token_expire_minutes) * 60)
    now = datetime.now(UTC)
    payload = {
        "sub": str(user.id),
        "username": user.username,
        "is_superadmin": bool(user.is_superadmin),
        "tv": int(getattr(user, "token_version", 1) or 1),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl_seconds)).timestamp()),
        "type": "access",
    }
    token = jwt.encode(payload, active_settings.apipilot_secret_key, algorithm=_JWT_ALGORITHM)
    return str(token), ttl_seconds


def authenticate_user(db: Session, username: str, password: str) -> User | None:
    """Verify username/password and return active User, updating last_login_at."""
    user = db.scalars(select(User).where(User.username == username.strip())).first()
    if user is None or not user.is_active:
        return None
    if not verify_password(password, user.password_hash):
        return None
    user.last_login_at = utc_now()
    db.commit()
    db.refresh(user)
    return user


def resolve_bearer_principal(
    db: Session,
    raw_token: str,
    *,
    settings: Settings | None = None,
) -> AuthPrincipal:
    """Resolve a Bearer credential (either ap_live_ API token or HS256 JWT) to an AuthPrincipal."""
    active_settings = settings or get_settings()
    token_str = raw_token.strip()
    if not token_str:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Empty bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if token_str.startswith("ap_live_"):
        token_hash = hash_api_token(token_str)
        token_row = db.scalars(
            select(ApiToken).where(ApiToken.token_hash == token_hash)
        ).first()
        if token_row is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid API token",
                headers={"WWW-Authenticate": "Bearer"},
            )
        expires_utc = _as_utc(token_row.expires_at)
        if expires_utc is not None and expires_utc <= datetime.now(UTC):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="API token has expired",
                headers={"WWW-Authenticate": "Bearer"},
            )
        owner = db.get(User, token_row.user_id)
        if owner is None or not owner.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="API token owner is inactive",
                headers={"WWW-Authenticate": "Bearer"},
            )
        token_row.last_used_at = utc_now()
        db.commit()
        token_role: ProjectRole = (
            token_row.role if token_row.role in ROLE_LEVELS else "viewer"
        )  # type: ignore[assignment]
        is_super = (
            bool(owner.is_superadmin)
            and token_row.project_id is None
            and token_role == "admin"
        )
        return AuthPrincipal(
            user_id=owner.id,
            username=owner.username,
            is_superadmin=is_super,
            auth_method="api_token",
            token_project_id=token_row.project_id,
            token_role=token_role,
        )

    try:
        decoded = jwt.decode(
            token_str,
            active_settings.apipilot_secret_key,
            algorithms=[_JWT_ALGORITHM],
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid or expired access token: {exc}",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    sub = decoded.get("sub")
    if sub is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed access token subject",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        user_id = int(sub)
    except (TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed access token user id",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account not found or disabled",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token_ver = decoded.get("tv")
    current_ver = int(getattr(user, "token_version", 1) or 1)
    if not isinstance(token_ver, int) or token_ver != current_ver:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Access token has been revoked",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return AuthPrincipal(
        user_id=user.id,
        username=user.username,
        is_superadmin=bool(user.is_superadmin),
        auth_method="jwt",
    )


def get_effective_project_role(
    db: Session,
    principal: AuthPrincipal,
    project_id: int,
) -> ProjectRole | None:
    """Compute effective project role for principal, or None if not authorized."""
    if principal.is_superadmin:
        return "admin"

    if principal.auth_method == "api_token":
        token_role = principal.token_role or "viewer"
        if principal.token_project_id is not None:
            return token_role if principal.token_project_id == project_id else None
        if principal.user_id is None:
            return None
        member = db.scalars(
            select(ProjectMember).where(
                ProjectMember.project_id == project_id,
                ProjectMember.user_id == principal.user_id,
            )
        ).first()
        if member is None:
            owner = db.get(User, principal.user_id)
            if owner is not None and owner.is_superadmin:
                return token_role
            return None
        member_role: ProjectRole = (
            member.role if member.role in ROLE_LEVELS else "viewer"
        )  # type: ignore[assignment]
        return member_role if ROLE_LEVELS[member_role] <= ROLE_LEVELS[token_role] else token_role

    if principal.user_id is None:
        return None
    member = db.scalars(
        select(ProjectMember).where(
            ProjectMember.project_id == project_id,
            ProjectMember.user_id == principal.user_id,
        )
    ).first()
    if member is None:
        return None
    return member.role if member.role in ROLE_LEVELS else "viewer"  # type: ignore[return-value]


def assert_project_role(
    db: Session,
    principal: AuthPrincipal,
    project_id: int,
    *,
    min_role: ProjectRole = "viewer",
) -> Project:
    """Ensure the project exists and the principal has at least min_role on it."""
    project = db.get(Project, project_id)
    if project is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Project {project_id} not found",
        )
    role = get_effective_project_role(db, principal, project_id)
    if role is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Forbidden: no access to project {project_id}",
        )
    if ROLE_LEVELS[role] < ROLE_LEVELS[min_role]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Forbidden: requires project role '{min_role}' (current: '{role}')",
        )
    return project


def list_accessible_project_ids(
    db: Session,
    principal: AuthPrincipal,
) -> set[int] | None:
    """Return set of accessible project IDs, or None when caller has unrestricted visibility."""
    if principal.is_superadmin:
        return None
    if principal.auth_method == "api_token" and principal.token_project_id is not None:
        return {principal.token_project_id}
    if principal.user_id is None:
        return set()
    if principal.auth_method == "api_token":
        owner = db.get(User, principal.user_id)
        if owner is not None and owner.is_superadmin:
            return None
    rows = db.scalars(
        select(ProjectMember.project_id).where(ProjectMember.user_id == principal.user_id)
    ).all()
    return set(rows)


def grant_project_creator_admin(
    db: Session,
    *,
    project_id: int,
    principal: AuthPrincipal,
) -> None:
    """Automatically assign project admin role to the authenticated user creating a project."""
    if principal.user_id is None:
        return
    existing = db.scalars(
        select(ProjectMember).where(
            ProjectMember.project_id == project_id,
            ProjectMember.user_id == principal.user_id,
        )
    ).first()
    if existing is None:
        db.add(ProjectMember(project_id=project_id, user_id=principal.user_id, role="admin"))
        db.commit()


def issue_project_api_token(
    db: Session,
    *,
    project_id: int | None,
    user_id: int,
    name: str,
    role: ProjectRole = "maintainer",
    expires_in_days: int | None = 90,
) -> tuple[ApiToken, str]:
    """Create a hashed ApiToken record and return (model, raw_token_once)."""
    raw_token, prefix, token_hash = generate_api_token()
    expires_at = (
        utc_now() + timedelta(days=int(expires_in_days))
        if expires_in_days is not None
        else None
    )
    token_row = ApiToken(
        project_id=project_id,
        user_id=user_id,
        name=name.strip(),
        token_prefix=prefix,
        token_hash=token_hash,
        role=role,
        expires_at=expires_at,
    )
    db.add(token_row)
    db.commit()
    db.refresh(token_row)
    return token_row, raw_token


def count_active_superadmins(db: Session) -> int:
    """Count active superadmin accounts to protect against self-lockout."""
    return int(
        db.scalar(
            select(func.count(User.id)).where(
                User.is_superadmin.is_(True),
                User.is_active.is_(True),
            )
        )
        or 0
    )


def _ip_matches_trusted_proxies(raw_ip: str | None, trusted_proxies: Sequence[str]) -> bool:
    if not raw_ip or not trusted_proxies:
        return False
    try:
        peer_ip = ipaddress.ip_address(raw_ip.strip())
    except ValueError:
        return False
    for entry in trusted_proxies:
        cleaned = str(entry).strip()
        if not cleaned:
            continue
        try:
            net = ipaddress.ip_network(cleaned, strict=False)
            if peer_ip in net:
                return True
        except ValueError:
            continue
    return False


def get_client_ip(
    request: Request | None,
    *,
    trusted_proxies: Sequence[str] | None = None,
) -> str | None:
    """提取客户端真实 IP：仅当直连对端命中受信代理白名单时才解析 X-Forwarded-For。"""
    if request is None:
        return None
    peer_host = str(request.client.host)[:64] if request.client and request.client.host else None
    proxies = (
        tuple(trusted_proxies)
        if trusted_proxies is not None
        else parse_csv_list(get_settings().trusted_proxy_ips)
    )
    if _ip_matches_trusted_proxies(peer_host, proxies):
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            candidates = [part.strip() for part in forwarded.split(",") if part.strip()]
            for candidate in reversed(candidates):
                if not _ip_matches_trusted_proxies(candidate, proxies):
                    return candidate[:64]
            if candidates:
                return candidates[0][:64]
    return peer_host


def record_audit_log(
    db: Session,
    *,
    action: str,
    resource_type: str,
    resource_id: str | int | None = None,
    project_id: int | None = None,
    principal: AuthPrincipal | None = None,
    detail: dict[str, Any] | None = None,
    request: Request | None = None,
) -> AuditLog:
    """Persist an immutable audit log entry for security-sensitive mutations."""
    entry = AuditLog(
        project_id=project_id,
        actor_user_id=principal.user_id if principal is not None else None,
        actor_username=principal.username if principal is not None else "system",
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id) if resource_id is not None else None,
        detail=dict(detail or {}),
        ip_address=get_client_ip(request),
        request_id=get_current_request_id(),
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry