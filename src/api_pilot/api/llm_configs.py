"""REST API endpoints for managing dynamic LLM configurations."""

import inspect
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from openai import AsyncOpenAI
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db
from api_pilot.models import LLMConfig
from api_pilot.schemas import (
    DeleteResponse,
    LLMConfigCreate,
    LLMConfigRead,
    LLMConfigTestResult,
    LLMConfigUpdate,
)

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
def list_llm_configs(db: Annotated[Session, Depends(get_db)]) -> list[LLMConfig]:
    """List all LLM configurations with masked API keys."""
    return list(db.scalars(select(LLMConfig).order_by(LLMConfig.id)).all())


@router.post("", response_model=LLMConfigRead, status_code=status.HTTP_201_CREATED)
def create_llm_config(
    payload: LLMConfigCreate,
    db: Annotated[Session, Depends(get_db)],
) -> LLMConfig:
    """Create a new LLM configuration, enforcing single-default exclusivity."""
    if payload.is_default:
        db.execute(update(LLMConfig).values(is_default=False))

    cfg = LLMConfig(
        name=payload.name,
        provider=payload.provider,
        base_url=payload.base_url,
        api_key=payload.api_key,
        model=payload.model,
        is_default=payload.is_default,
    )
    db.add(cfg)
    db.commit()
    db.refresh(cfg)
    return cfg


@router.get("/{cid}", response_model=LLMConfigRead)
def get_llm_config(
    cid: int,
    db: Annotated[Session, Depends(get_db)],
) -> LLMConfig:
    """Get a single LLM configuration with masked API key."""
    return _get_llm_config_or_404(db, cid)


@router.put("/{cid}", response_model=LLMConfigRead)
def update_llm_config(
    cid: int,
    payload: LLMConfigUpdate,
    db: Annotated[Session, Depends(get_db)],
) -> LLMConfig:
    """Update an LLM configuration while preserving existing key when blank/omitted."""
    cfg = _get_llm_config_or_404(db, cid)
    updates = payload.model_dump(exclude_unset=True)

    if "api_key" in updates and not updates["api_key"]:
        updates.pop("api_key")

    if updates.get("is_default") is True:
        db.execute(update(LLMConfig).where(LLMConfig.id != cid).values(is_default=False))

    for field, value in updates.items():
        setattr(cfg, field, value)

    db.commit()
    db.refresh(cfg)
    return cfg


@router.delete("/{cid}", response_model=DeleteResponse)
def delete_llm_config(
    cid: int,
    db: Annotated[Session, Depends(get_db)],
) -> DeleteResponse:
    """Delete an LLM configuration by ID."""
    cfg = _get_llm_config_or_404(db, cid)
    db.delete(cfg)
    db.commit()
    return DeleteResponse(id=cid)


@router.post("/{cid}/test", response_model=LLMConfigTestResult)
async def test_llm_config(
    cid: int,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> LLMConfigTestResult:
    """Check connectivity for an LLM configuration (offline deterministic in mock mode)."""
    cfg = _get_llm_config_or_404(db, cid)

    if settings.llm_mode == "mock":
        return LLMConfigTestResult(
            ok=True,
            mode="mock",
            provider=cfg.provider,
            model=cfg.model,
            message="Mock connectivity check passed",
        )

    client = AsyncOpenAI(
        api_key=cfg.api_key,
        base_url=cfg.base_url,
        timeout=settings.llm_timeout_seconds,
    )
    try:
        await client.chat.completions.create(
            model=cfg.model,
            messages=[{"role": "user", "content": "ping"}],
            max_tokens=5,
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"LLM connectivity check failed: {exc}",
        ) from exc
    finally:
        if hasattr(client, "close") and callable(client.close):
            close_res = client.close()
            if inspect.isawaitable(close_res):
                await close_res

    return LLMConfigTestResult(
        ok=True,
        mode="openai_compatible",
        provider=cfg.provider,
        model=cfg.model,
        message="Connectivity check passed",
    )
