"""REST API endpoints for managing dynamic encrypted LLM configurations."""

import asyncio
import inspect
from contextlib import suppress
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from api_pilot.api.deps import get_current_principal, require_superadmin
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db
from api_pilot.core.llm_client import create_async_openai_client, sanitize_llm_error_message
from api_pilot.core.sec.crypto import encrypt_secret_value
from api_pilot.core.security import (
    SSRFBlockedError,
    parse_csv_list,
    validate_outbound_url,
    validate_outbound_url_async,
)
from api_pilot.models import LLMConfig
from api_pilot.schemas import (
    DeleteResponse,
    LLMConfigCreate,
    LLMConfigRead,
    LLMConfigTestResult,
    LLMConfigUpdate,
)
from api_pilot.services.auth_service import AuthPrincipal, record_audit_log

router = APIRouter(prefix="/llm-configs", tags=["llm-configs"])


def _get_llm_config_or_404(db: Session, cid: int) -> LLMConfig:
    """Fetch an LLM configuration by ID or raise HTTP 404."""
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

    if payload.is_default:
        db.execute(update(LLMConfig).values(is_default=False))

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
        db.execute(update(LLMConfig).where(LLMConfig.id != cid).values(is_default=False))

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
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    _principal: Annotated[AuthPrincipal, Depends(require_superadmin)],
) -> LLMConfigTestResult:
    """Check connectivity for an LLM configuration (decrypting stored key in memory)."""
    cfg = _get_llm_config_or_404(db, cid)
    base_url = cfg.base_url
    provider = cfg.provider
    model = cfg.model
    api_key = cfg.decrypted_api_key
    timeout_seconds = cfg.timeout_seconds or settings.llm_timeout_seconds
    # 读取标量配置后立即释放只读事务，避免远端探测期间占着连接池连接
    if db.in_transaction():
        db.rollback()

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