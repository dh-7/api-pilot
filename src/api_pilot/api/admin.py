"""Superadmin operational APIs: migrations, online SQLite backups, retention cleanup & audit."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.api.deps import require_superadmin
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db
from api_pilot.core.migrations import get_migration_status
from api_pilot.core.redis_coord import get_coordinator
from api_pilot.models import AuditLog
from api_pilot.schemas import (
    AuditLogRead,
    BackupRecordRead,
    ProjectLLMUsageSummary,
    RetentionCleanupRequest,
    RetentionCleanupResponse,
)
from api_pilot.services.auth_service import AuthPrincipal, record_audit_log
from api_pilot.services.llm_usage_service import get_llm_usage_summary
from api_pilot.services.maintenance_service import (
    cleanup_expired_runs,
    create_online_backup,
    list_backups,
    resolve_backup_file_path,
)
from api_pilot.services.scheduler_service import run_with_renewed_lock

router = APIRouter(prefix="/admin", tags=["admin"])


def _ensure_shared_backup_storage(settings: Settings) -> None:
    """多副本无共享存储时显式阻断本地备份 API，杜绝跨 Pod 404 状态分裂。"""
    if settings.run_dispatch_mode == "worker" and not settings.backup_storage_shared:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "Local backup API is disabled when RUN_DISPATCH_MODE=worker and "
                "BACKUP_STORAGE_SHARED=false; mount a shared RWX volume or run the "
                "standalone backup CronJob (`api-pilot backup`)."
            ),
        )


@router.get("/migrations")
def get_schema_migrations(
    db: Annotated[Session, Depends(get_db)],
    _principal: Annotated[AuthPrincipal, Depends(require_superadmin)],
) -> dict[str, Any]:
    """Return current schema migration status and applied version history."""
    return get_migration_status(db.get_bind())


@router.get("/backups", response_model=list[BackupRecordRead])
def get_backups_list(
    settings: Annotated[Settings, Depends(get_settings)],
    _principal: Annotated[AuthPrincipal, Depends(require_superadmin)],
) -> list[BackupRecordRead]:
    """List existing online hot-backup archives."""
    _ensure_shared_backup_storage(settings)
    return list_backups(settings=settings)


@router.post("/backups", response_model=BackupRecordRead, status_code=status.HTTP_201_CREATED)
def trigger_online_backup(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(require_superadmin)],
) -> BackupRecordRead:
    """Trigger a zero-downtime SQLite/PostgreSQL online hot backup + cases/ archive."""
    _ensure_shared_backup_storage(settings)
    # 释放鉴权开启的只读事务，避免 pg_dump 长耗时触发 PG 60s idle_in_transaction 超时
    if db.in_transaction():
        db.rollback()
    coord = get_coordinator(settings)
    holder: dict[str, BackupRecordRead] = {}
    err_holder: list[Exception] = []

    def _do_backup() -> None:
        try:
            holder["record"] = create_online_backup(db=db, settings=settings)
        except Exception as exc:
            err_holder.append(exc)

    acquired = run_with_renewed_lock(
        coord,
        "maintenance:backup:exec",
        ttl_seconds=120,
        fn=_do_backup,
    )
    if not acquired:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Another backup is currently in progress",
        )
    if err_holder:
        exc = err_holder[0]
        if isinstance(exc, (ValueError, FileNotFoundError)):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc
        raise exc
    record = holder["record"]

    record_audit_log(
        db,
        action="admin.backup.create",
        resource_type="backup",
        resource_id=record.filename,
        principal=principal,
        detail={"filename": record.filename, "size_bytes": record.size_bytes},
        request=request,
    )
    return record


@router.get("/backups/{filename}")
def download_backup(
    filename: str,
    settings: Annotated[Settings, Depends(get_settings)],
    _principal: Annotated[AuthPrincipal, Depends(require_superadmin)],
) -> FileResponse:
    """Download an existing hot-backup archive file."""
    _ensure_shared_backup_storage(settings)
    try:
        path = resolve_backup_file_path(filename, settings=settings)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return FileResponse(
        path=path,
        media_type="application/gzip",
        filename=path.name,
    )


@router.post("/retention/cleanup", response_model=RetentionCleanupResponse)
def trigger_retention_cleanup(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(require_superadmin)],
    payload: RetentionCleanupRequest | None = None,
) -> RetentionCleanupResponse:
    """Execute retention pruning for expired TestRun records and runs/{rid} directories."""
    result = cleanup_expired_runs(
        db,
        max_days=payload.max_days if payload is not None else None,
        max_runs_per_suite=payload.max_runs_per_suite if payload is not None else None,
        settings=settings,
    )
    record_audit_log(
        db,
        action="admin.retention.cleanup",
        resource_type="retention",
        principal=principal,
        detail=result.model_dump(),
        request=request,
    )
    return result


@router.get("/audit-logs", response_model=list[AuditLogRead])
def list_platform_audit_logs(
    db: Annotated[Session, Depends(get_db)],
    _principal: Annotated[AuthPrincipal, Depends(require_superadmin)],
    action: Annotated[str | None, Query(max_length=100)] = None,
    project_id: Annotated[int | None, Query(ge=1, le=2_147_483_647)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> list[AuditLog]:
    """Query platform-wide audit logs (superadmin only)."""
    stmt = select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)
    if action:
        stmt = stmt.where(AuditLog.action == action.strip())
    if project_id is not None:
        stmt = stmt.where(AuditLog.project_id == project_id)
    return list(db.scalars(stmt).all())


@router.get("/llm-usage", response_model=ProjectLLMUsageSummary)
def get_platform_llm_usage(
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    _principal: Annotated[AuthPrincipal, Depends(require_superadmin)],
    days: Annotated[int, Query(ge=1, le=365)] = 30,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> ProjectLLMUsageSummary:
    """Return platform-wide LLM token consumption and daily quota summary."""
    return get_llm_usage_summary(db, project_id=None, days=days, limit=limit, settings=settings)