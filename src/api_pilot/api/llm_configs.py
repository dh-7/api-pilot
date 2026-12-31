"""REST API endpoints for managing dynamic encrypted LLM configurations."""

import asyncio
import inspect
import threading
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select, text, update
from sqlalchemy.orm import Session

from api_pilot.api.deps import (
    get_current_principal,
    require_superadmin,
    require_superadmin_detached,
)
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db, run_in_db_thread
from api_pilot.core.llm_client import (
    create_async_openai_client,
    list_resolved_task_routes,
    sanitize_llm_error_message,
)
from api_pilot.core.sec.crypto import encrypt_secret_value
from api_pilot.core.security import (
    SSRFBlockedError,
    parse_csv_list,
    validate_outbound_url,
    validate_outbound_url_async,
)
from api_pilot.models import LLMConfig, LLMTaskRoute
from api_pilot.models.base import utc_now
from api_pilot.schemas import (
    DeleteResponse,
    LLMConfigCreate,
    LLMConfigRead,
    LLMConfigTestResult,
    LLMConfigUpdate,
    LLMTaskRouteRead,
    LLMTaskRoutesUpdateRequest,
)
from api_pilot.schemas.test_case import MAX_DB_INT32_ID
from api_pilot.services.auth_service import AuthPrincipal, record_audit_log

router = APIRouter(prefix="/llm-configs", tags=["llm-configs"])

_DEFAULT_LLM_CONFIG_ADVISORY_LOCK_KEY = 741852963
_default_llm_config_thread_lock = threading.Lock()


@contextmanager
def _acquire_default_llm_config_lock(db: Session) -> Iterator[None]:
    """串行化默认 LLM 配置切换：PG 事务级咨询锁 + 进程内互斥锁，提交或回滚后释放。"""
    with _default_llm_config_thread_lock:
        bind = db.get_bind()
        dialect_name = getattr(getattr(bind, "dialect", None), "name", "")
        if dialect_name == "postgresql":
            db.execute(
                text("SELECT pg_advisory_xact_lock(:lock_key)"),
                {"lock_key": _DEFAULT_LLM_CONFIG_ADVISORY_LOCK_KEY},
            )
        yield


def _ensure_valid_db_id(value: int) -> None:
    """越界主键直接返回防枚举 404，杜绝超大整型进入 SQLite/PostgreSQL 绑定。"""
    if value < 1 or value > MAX_DB_INT32_ID:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )


def _get_llm_config_or_404(db: Session, cid: int) -> LLMConfig:
    """Fetch an LLM configuration by ID or raise HTTP 404."""
    _ensure_valid_db_id(cid)
    cfg = db.get(LLMConfig, cid)
    if cfg is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"LLM config {cid} not found",
        )
    return cfg


@router.get("", response_model=list[LLMConfigRead])
def list_llm_configs(
    db: Annotated[Session, Depends(get_db)],
    _principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> list[LLMConfig]:
    """List all LLM configurations with masked API keys."""
    return list(db.scalars(select(LLMConfig).order_by(LLMConfig.id)).all())


@router.post("", response_model=LLMConfigRead, status_code=status.HTTP_201_CREATED)
def create_llm_config(
    payload: LLMConfigCreate,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(require_superadmin)],
) -> LLMConfig:
    """Create a new LLM configuration (encrypted at rest; superadmin only)."""
    try:
        validated_base_url = validate_outbound_url(
            payload.base_url,
            allow_private_networks=settings.allow_private_network_urls,
            allowed_hosts=parse_csv_list(settings.allowed_target_hosts),
        )
    except SSRFBlockedError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    cfg = LLMConfig(
        name=payload.name,
        provider=payload.provider,
        base_url=validated_base_url,
        api_key=encrypt_secret_value(payload.api_key, force=True),
        model=payload.model,
        is_default=payload.is_default,
        timeout_seconds=payload.timeout_seconds,
        reasoning_effort=payload.reasoning_effort,
        max_tokens=payload.max_tokens,
        temperature=payload.temperature,
    )
    if payload.is_default:
        with _acquire_default_llm_config_lock(db):
            db.execute(update(LLMConfig).values(is_default=False))
            db.add(cfg)
            db.commit()
    else:
        db.add(cfg)
        db.commit()
    db.refresh(cfg)
    record_audit_log(
        db,
        action="llm_config.create",
        resource_type="llm_config",
        resource_id=cfg.id,
        principal=principal,
        detail={"name": cfg.name, "provider": cfg.provider, "model": cfg.model},
        request=request,
    )
    return cfg


@router.get("/task-routes", response_model=list[LLMTaskRouteRead])
def get_llm_task_routes(
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    _principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> list[LLMTaskRouteRead]:
    """查询全部任务级 LLM 分层路由配置及当前有效回退模型。"""
    return [
        LLMTaskRouteRead.model_validate(item)
        for item in list_resolved_task_routes(db, settings=settings)
    ]


@router.put("/task-routes", response_model=list[LLMTaskRouteRead])
def update_llm_task_routes(
    payload: LLMTaskRoutesUpdateRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(require_superadmin)],
) -> list[LLMTaskRouteRead]:
    """批量配置任务级 LLM 路由与单任务精细控量参数（superadmin only）。"""
    seen_types: set[str] = set()
    for item in payload.routes:
        if item.task_type in seen_types:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Duplicate task_type in request: {item.task_type}",
            )
        seen_types.add(item.task_type)
        if item.llm_config_id is not None:
            _get_llm_config_or_404(db, item.llm_config_id)

    existing_by_type = {
        str(row.task_type): row
        for row in db.scalars(select(LLMTaskRoute)).all()
    }
    audit_changes: list[dict[str, object]] = []
    now = utc_now()
    for item in payload.routes:
        row = existing_by_type.get(item.task_type)
        is_empty_route = (
            item.llm_config_id is None
            and item.timeout_seconds is None
            and item.reasoning_effort is None
            and item.max_tokens is None
            and item.temperature is None
        )
        if is_empty_route:
            if row is not None:
                db.delete(row)
        else:
            if row is None:
                row = LLMTaskRoute(
                    task_type=item.task_type,
                    llm_config_id=item.llm_config_id,
                    timeout_seconds=item.timeout_seconds,
                    reasoning_effort=item.reasoning_effort,
                    max_tokens=item.max_tokens,
                    temperature=item.temperature,
                    updated_at=now,
                )
                db.add(row)
            else:
                row.llm_config_id = item.llm_config_id
                row.timeout_seconds = item.timeout_seconds
                row.reasoning_effort = item.reasoning_effort
                row.max_tokens = item.max_tokens
                row.temperature = item.temperature
                row.updated_at = now
        audit_changes.append(
            {
                "task_type": item.task_type,
                "llm_config_id": item.llm_config_id,
                "max_tokens": item.max_tokens,
                "reasoning_effort": item.reasoning_effort,
            }
        )

    db.commit()
    record_audit_log(
        db,
        action="llm_task_routes.update",
        resource_type="llm_task_route",
        resource_id=",".join(sorted(seen_types)),
        principal=principal,
        detail={"routes": audit_changes},
        request=request,
    )
    return [
        LLMTaskRouteRead.model_validate(item)
        for item in list_resolved_task_routes(db, settings=settings)
    ]


@router.get("/{cid}", response_model=LLMConfigRead)
def get_llm_config(
    cid: int,
    db: Annotated[Session, Depends(get_db)],
    _principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> LLMConfig:
    """Get a single LLM configuration with masked API key."""
    return _get_llm_config_or_404(db, cid)


@router.put("/{cid}", response_model=LLMConfigRead)
def update_llm_config(
    cid: int,
    payload: LLMConfigUpdate,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(require_superadmin)],
) -> LLMConfig:
    """Update an LLM configuration while preserving existing encrypted key when blank."""
    cfg = _get_llm_config_or_404(db, cid)
    updates = payload.model_dump(exclude_unset=True)
    for non_nullable_field in ("name", "provider", "base_url", "model", "is_default"):
        if non_nullable_field in updates and updates[non_nullable_field] is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Field '{non_nullable_field}' cannot be null",
            )
    if "base_url" in updates and updates["base_url"] is not None:
        try:
            updates["base_url"] = validate_outbound_url(
                str(updates["base_url"]),
                allow_private_networks=settings.allow_private_network_urls,
                allowed_hosts=parse_csv_list(settings.allowed_target_hosts),
            )
        except SSRFBlockedError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc

    if "api_key" in updates:
        raw_key = updates["api_key"]
        cleaned_key = str(raw_key).strip() if raw_key is not None else ""
        # 空串或脱敏掩码占位符均视为“未修改密钥”，防止原样回传覆盖加密凭据
        if (
            not cleaned_key
            or cleaned_key == cfg.api_key_masked
            or (len(cleaned_key) >= 3 and set(cleaned_key) == {"*"})
        ):
            updates.pop("api_key")
        else:
            updates["api_key"] = encrypt_secret_value(str(raw_key), force=True)

    if updates.get("is_default") is True:
        with _acquire_default_llm_config_lock(db):
            db.execute(
                update(LLMConfig).where(LLMConfig.id != cid).values(is_default=False)
            )
            for field, value in updates.items():
                setattr(cfg, field, value)
            db.commit()
    else:
        for field, value in updates.items():
            setattr(cfg, field, value)
        db.commit()
    db.refresh(cfg)
    record_audit_log(
        db,
        action="llm_config.update",
        resource_type="llm_config",
        resource_id=cfg.id,
        principal=principal,
        detail={"name": cfg.name, "model": cfg.model},
        request=request,
    )
    return cfg


@router.delete("/{cid}", response_model=DeleteResponse)
def delete_llm_config(
    cid: int,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(require_superadmin)],
) -> DeleteResponse:
    """Delete an LLM configuration by ID (superadmin only)."""
    cfg = _get_llm_config_or_404(db, cid)
    cfg_name = cfg.name
    db.delete(cfg)
    db.commit()
    record_audit_log(
        db,
        action="llm_config.delete",
        resource_type="llm_config",
        resource_id=cid,
        principal=principal,
        detail={"name": cfg_name},
        request=request,
    )
    return DeleteResponse(id=cid)


@router.post("/{cid}/test", response_model=LLMConfigTestResult)
async def test_llm_config(
    cid: int,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    _principal: Annotated[AuthPrincipal, Depends(require_superadmin_detached)],
) -> LLMConfigTestResult:
    """Check connectivity for an LLM configuration (decrypting stored key in memory)."""
    def _load_cfg_scalars(db: Session) -> tuple[str, str, str, str, int]:
        cfg = _get_llm_config_or_404(db, cid)
        return (
            cfg.base_url,
            cfg.provider,
            cfg.model,
            cfg.decrypted_api_key,
            cfg.timeout_seconds or settings.llm_timeout_seconds,
        )

    base_url, provider, model, api_key, timeout_seconds = await run_in_db_thread(
        request,
        _load_cfg_scalars,
    )

    allowed_hosts = parse_csv_list(settings.allowed_target_hosts)
    try:
        validated_url = await validate_outbound_url_async(
            base_url,
            allow_private_networks=settings.allow_private_network_urls,
            allowed_hosts=allowed_hosts,
        )
    except SSRFBlockedError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    if settings.llm_mode == "mock":
        return LLMConfigTestResult(
            ok=True,
            mode="mock",
            provider=provider,
            model=model,
            message="Mock connectivity check passed",
        )

    client = create_async_openai_client(
        api_key=api_key,
        base_url=validated_url,
        timeout=timeout_seconds,
        provider=provider,
        allow_private_networks=settings.allow_private_network_urls,
        allowed_hosts=allowed_hosts,
    )
    try:
        await client.chat.completions.create(
            model=model,
            messages=[{"role": "user", "content": "ping"}],
            max_tokens=32,
        )
    except Exception as exc:
        safe_msg = sanitize_llm_error_message(exc, api_key=api_key)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"LLM connectivity check failed: {safe_msg}",
        ) from exc
    finally:
        if hasattr(client, "close") and callable(client.close):
            close_res = client.close()
            if inspect.isawaitable(close_res):
                close_task = asyncio.ensure_future(close_res)
                try:
                    await asyncio.shield(close_task)
                except asyncio.CancelledError:
                    with suppress(BaseException):
                        await close_task
                    raise
                except Exception:
                    pass

    return LLMConfigTestResult(
        ok=True,
        mode="openai_compatible",
        provider=provider,
        model=model,
        message="Connectivity check passed",
    )