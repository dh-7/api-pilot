"""Authentication, project-level RBAC, CI API token verification, and audit logging."""

from __future__ import annotations

import ipaddress
import logging
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import jwt
from fastapi import HTTPException, Request, status
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import db_utc_datetime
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
from api_pilot.schemas.test_case import MAX_DB_INT32_ID

AuthMethod = Literal["jwt", "api_token", "anonymous_disabled"]

logger = logging.getLogger(__name__)

ROLE_LEVELS: dict[ProjectRole, int] = {
    "viewer": 1,
    "maintainer": 2,
    "admin": 3,
}

_JWT_ALGORITHM = "HS256"
_DUMMY_PASSWORD_HASH = hash_password("ApiPilotDummyTimingGuard123!")
_API_TOKEN_TOUCH_INTERVAL_SECONDS = 60.0
_api_token_touch_lock = threading.Lock()
_api_token_touch_cache: dict[str, float] = {}
_SUPERADMIN_ADVISORY_LOCK_KEY = 7109001


def reset_api_token_touch_cache() -> None:
    """清空 API Token last_used_at 内存节流缓存（供测试隔离夹具使用）。"""
    with _api_token_touch_lock:
        _api_token_touch_cache.clear()


@dataclass(slots=True, frozen=True)
class AuthPrincipal:
    """Authenticated caller identity resolved from JWT, API token, or disabled-auth fallback."""

    user_id: int | None
    username: str
    is_superadmin: bool
    auth_method: AuthMethod
    token_project_id: int | None = None
    token_role: ProjectRole | None = None
    must_change_password: bool = False


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _is_valid_db_id(value: object) -> bool:
    """校验主键位于 DB Integer 正数范围内，防止越界值进入 SQLite/PostgreSQL 绑定。"""
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and 1 <= value <= MAX_DB_INT32_ID
    )


def ensure_initial_admin(
    db: Session,
    *,
    settings: Settings | None = None,
) -> User:
    """Idempotently ensure an initial superadmin account exists on startup."""
    active_settings = settings or get_settings()
    existing_superadmin = db.scalars(
        select(User)
        .where(User.is_superadmin.is_(True), User.is_active.is_(True))
        .order_by(User.id.asc())
    ).first()
    if existing_superadmin is not None:
        return existing_superadmin

    existing_by_name = db.scalars(
        select(User).where(User.username == active_settings.initial_admin_username)
    ).first()
    if existing_by_name is not None:
        if not existing_by_name.is_superadmin:
            # 严禁静默提升既有普通用户为超管，避免权限升级与凭据被意外沿用
            raise RuntimeError(
                "Cannot promote existing non-superadmin user to initial admin: "
                f"username={existing_by_name.username!r}"
            )
        logger.warning(
            "Initial admin username %r matches a disabled superadmin and no active "
            "superadmin exists; refusing to silently re-activate or return it",
            existing_by_name.username,
        )
        raise RuntimeError(
            "Initial admin account is a disabled superadmin; re-enable it explicitly "
            "or configure a different INITIAL_ADMIN_USERNAME"
        )

    must_change = (
        active_settings.is_production_env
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
        # 执行固定成本哑哈希校验，消除用户名存在性与停用状态的计时侧信道
        verify_password(password, _DUMMY_PASSWORD_HASH)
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
        owner_id_raw = token_row.user_id
        owner = db.get(User, owner_id_raw) if _is_valid_db_id(owner_id_raw) else None
        if owner is None or not owner.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="API token owner is inactive",
                headers={"WWW-Authenticate": "Bearer"},
            )
        # 提前提取纯 Python 标量，防止 rollback() 后触发懒加载二次 SELECT 500
        token_id = token_row.id
        token_project_id = token_row.project_id
        raw_token_role = token_row.role
        owner_id = owner.id
        owner_username = owner.username
        owner_must_change_password = bool(getattr(owner, "must_change_password", False))

        now_mono = time.monotonic()
        with _api_token_touch_lock:
            prev_mono = _api_token_touch_cache.get(token_hash)
            should_touch = (
                prev_mono is None
                or (now_mono - prev_mono) >= _API_TOKEN_TOUCH_INTERVAL_SECONDS
            )
            if should_touch:
                if len(_api_token_touch_cache) >= 2000:
                    _api_token_touch_cache.clear()
                _api_token_touch_cache[token_hash] = now_mono
        if should_touch:
            now_dt = utc_now()
            db_now = db_utc_datetime(db, now_dt)
            db_cutoff = db_utc_datetime(
                db,
                now_dt - timedelta(seconds=_API_TOKEN_TOUCH_INTERVAL_SECONDS),
            )
            try:
                db.execute(
                    update(ApiToken)
                    .where(
                        ApiToken.id == token_id,
                        (ApiToken.last_used_at.is_(None))
                        | (ApiToken.last_used_at < db_cutoff),
                    )
                    .values(last_used_at=db_now)
                    .execution_options(synchronize_session=False)
                )
                db.commit()
            except SQLAlchemyError:
                # 高并发压测下的热路径时间戳更新竞争或短暂抖动不阻断正常业务鉴权
                db.rollback()
        token_role: ProjectRole = (
            raw_token_role if raw_token_role in ROLE_LEVELS else "viewer"
        )  # type: ignore[assignment]
        # 治理红线：API Token 永不获得 superadmin 权限，即使 owner 为超管且为全局 admin Token
        return AuthPrincipal(
            user_id=owner_id,
            username=owner_username,
            is_superadmin=False,
            auth_method="api_token",
            token_project_id=token_project_id,
            token_role=token_role,
            must_change_password=owner_must_change_password,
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

    user = db.get(User, user_id) if _is_valid_db_id(user_id) else None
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
        must_change_password=bool(getattr(user, "must_change_password", False)),
    )


def get_effective_project_role(
    db: Session,
    principal: AuthPrincipal,
    project_id: int,
) -> ProjectRole | None:
    """Compute effective project role for principal, or None if not authorized."""
    if not _is_valid_db_id(project_id):
        return None
    if principal.user_id is not None and not _is_valid_db_id(principal.user_id):
        return None
    if principal.is_superadmin:
        return "admin"

    if principal.auth_method == "api_token":
        token_role = principal.token_role or "viewer"
        if principal.token_project_id is not None:
            if principal.token_project_id != project_id or principal.user_id is None:
                return None
            member = db.scalars(
                select(ProjectMember).where(
                    ProjectMember.project_id == project_id,
                    ProjectMember.user_id == principal.user_id,
                )
            ).first()
            if member is None:
                owner = db.get(User, principal.user_id)
                if owner is not None and owner.is_superadmin and owner.is_active:
                    return token_role
                return None
            scoped_member_role: ProjectRole = (
                member.role if member.role in ROLE_LEVELS else "viewer"
            )  # type: ignore[assignment]
            return (
                scoped_member_role
                if ROLE_LEVELS[scoped_member_role] <= ROLE_LEVELS[token_role]
                else token_role
            )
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


def forbid_api_token(
    principal: AuthPrincipal,
    action: str = "this operation",
) -> None:
    """禁止项目级 CI API Token 执行高危治理操作（令牌/成员管理与项目修改删除）。"""
    if principal.auth_method == "api_token":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"API tokens are not allowed to perform {action}",
        )


def assert_project_role(
    db: Session,
    principal: AuthPrincipal,
    project_id: int,
    *,
    min_role: ProjectRole = "viewer",
) -> Project:
    """Ensure the project exists and the principal has at least min_role on it.

    项目不存在与非项目成员统一返回防枚举 404；项目内角色不足仍返回 403。
    """
    if not _is_valid_db_id(project_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )
    project = db.get(Project, project_id)
    if project is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )
    role = get_effective_project_role(db, principal, project_id)
    if role is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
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
        role = get_effective_project_role(db, principal, principal.token_project_id)
        return {principal.token_project_id} if role is not None else set()
    if not _is_valid_db_id(principal.user_id):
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
    if principal.user_id is None or not _is_valid_db_id(principal.user_id):
        return
    if not _is_valid_db_id(project_id):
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


def bump_user_token_version(db: Session, user_id: int) -> int | None:
    """使用 SQL 原子自增 token_version，避免并发读改写丢失更新。"""
    if not _is_valid_db_id(user_id):
        return None
    stmt = (
        update(User)
        .where(User.id == user_id)
        .values(token_version=func.coalesce(User.token_version, 1) + 1)
        .returning(User.token_version)
        .execution_options(synchronize_session=False)
    )
    new_version = db.execute(stmt).scalar_one_or_none()
    return int(new_version) if new_version is not None else None


def lock_active_superadmins(
    db: Session,
    *,
    target_user_id: int | None = None,
) -> list[User]:
    """在当前事务内获取超管互斥锁并读取最新活跃超管集合。

    PostgreSQL 使用事务级咨询锁 + FOR UPDATE；SQLite 以无副作用 UPDATE 升级为写锁
    串行化并发事务；事务提交或回滚后锁自动释放。
    """
    dialect_name = db.get_bind().dialect.name
    stmt = (
        select(User)
        .where(User.is_superadmin.is_(True), User.is_active.is_(True))
        .order_by(User.id.asc())
    )
    if dialect_name == "postgresql":
        db.execute(text(f"SELECT pg_advisory_xact_lock({_SUPERADMIN_ADVISORY_LOCK_KEY})"))
        stmt = stmt.with_for_update()
    elif dialect_name == "sqlite":
        target = target_user_id
        if target is not None and not _is_valid_db_id(target):
            target = None
        if target is None:
            target = db.scalar(
                select(User.id)
                .where(User.is_superadmin.is_(True), User.is_active.is_(True))
                .order_by(User.id.asc())
                .limit(1)
            )
        if target is not None:
            db.execute(
                text("UPDATE users SET id = id WHERE id = :target_id"),
                {"target_id": int(target)},
            )
    return list(
        db.scalars(stmt.execution_options(populate_existing=True)).all()
    )


def count_active_superadmins_locked(
    db: Session,
    *,
    target_user_id: int | None = None,
) -> int:
    """获取事务级超管互斥锁后统计活跃超管数量。"""
    return len(lock_active_superadmins(db, target_user_id=target_user_id))


def _parse_normalized_ip(
    raw_ip: str | None,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if not raw_ip:
        return None
    try:
        parsed = ipaddress.ip_address(raw_ip.strip())
    except ValueError:
        return None
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        return parsed.ipv4_mapped
    return parsed


def _ip_matches_trusted_proxies(raw_ip: str | None, trusted_proxies: Sequence[str]) -> bool:
    if not raw_ip or not trusted_proxies:
        return False
    try:
        peer_ip = ipaddress.ip_address(raw_ip.strip())
    except ValueError:
        return False
    candidates: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [peer_ip]
    if isinstance(peer_ip, ipaddress.IPv6Address) and peer_ip.ipv4_mapped is not None:
        candidates.append(peer_ip.ipv4_mapped)
    for entry in trusted_proxies:
        cleaned = str(entry).strip()
        if not cleaned:
            continue
        try:
            net = ipaddress.ip_network(cleaned, strict=False)
            if any(cand.version == net.version and cand in net for cand in candidates):
                return True
        except ValueError:
            continue
    return False


def get_client_ip(
    request: Request | None,
    *,
    trusted_proxies: Sequence[str] | None = None,
) -> str | None:
    """提取客户端真实 IP：仅当直连对端命中受信代理白名单时才解析合法 X-Forwarded-For IP。"""
    if request is None:
        return None
    raw_peer = str(request.client.host).strip() if request.client and request.client.host else None
    parsed_peer = _parse_normalized_ip(raw_peer)
    peer_host = (
        str(parsed_peer)
        if parsed_peer is not None
        else (raw_peer[:64] if raw_peer else None)
    )
    proxies = (
        tuple(trusted_proxies)
        if trusted_proxies is not None
        else parse_csv_list(get_settings().trusted_proxy_ips)
    )
    if _ip_matches_trusted_proxies(raw_peer, proxies):
        if hasattr(request.headers, "getlist"):
            raw_xff_list = request.headers.getlist("x-forwarded-for")
        else:
            single_xff = request.headers.get("x-forwarded-for")
            raw_xff_list = [single_xff] if single_xff else []
        forwarded = ",".join(item for item in raw_xff_list if item)
        if forwarded:
            valid_ips: list[str] = []
            for part in forwarded.split(","):
                parsed = _parse_normalized_ip(part)
                if parsed is not None:
                    valid_ips.append(str(parsed))
            for candidate in reversed(valid_ips):
                if not _ip_matches_trusted_proxies(candidate, proxies):
                    return candidate[:64]
            if valid_ips:
                return valid_ips[0][:64]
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
    # 写前按列宽安全截断，防止超长主键/路径触发 PostgreSQL 截断异常
    resource_id_text = str(resource_id) if resource_id is not None else None
    ip_address = get_client_ip(request)
    request_id = get_current_request_id()
    entry = AuditLog(
        project_id=project_id,
        actor_user_id=principal.user_id if principal is not None else None,
        actor_username=(principal.username if principal is not None else "system")[:100],
        action=action[:100],
        resource_type=resource_type[:100],
        resource_id=resource_id_text[:512] if resource_id_text is not None else None,
        detail=dict(detail or {}),
        ip_address=ip_address[:64] if ip_address is not None else None,
        request_id=request_id[:64] if request_id is not None else None,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry