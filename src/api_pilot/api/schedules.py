"""REST API endpoints for lightweight Cron regression schedules."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.api.deps import get_project_or_404
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db
from api_pilot.models import RegressionSchedule
from api_pilot.schemas.common import DeleteResponse
from api_pilot.schemas.schedule import ScheduleCreate, ScheduleRead, ScheduleUpdate
from api_pilot.schemas.test_suite import TestSuiteRunResponse
from api_pilot.services.runner_service import SuiteRunValidationError
from api_pilot.services.scheduler_service import (
    ScheduleNotFoundError,
    ScheduleValidationError,
    create_schedule,
    trigger_schedule_now,
    update_schedule,
)

router = APIRouter(tags=["schedules"])


@router.get("/projects/{pid}/schedules", response_model=list[ScheduleRead])
def list_project_schedules(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
) -> list[RegressionSchedule]:
    """列出项目的全部定时回归任务。"""
    get_project_or_404(db, pid)
    return list(
        db.scalars(
            select(RegressionSchedule)
            .where(RegressionSchedule.project_id == pid)
            .order_by(RegressionSchedule.id.desc())
        ).all()
    )


@router.post(
    "/projects/{pid}/schedules",
    response_model=ScheduleRead,
    status_code=status.HTTP_201_CREATED,
)
def create_project_schedule(
    pid: int,
    payload: ScheduleCreate,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> RegressionSchedule:
    """创建项目下的定时回归任务（前置校验 5 段 Cron 与 Webhook SSRF 安全性）。"""
    get_project_or_404(db, pid)
    try:
        return create_schedule(
            db,
            project_id=pid,
            name=payload.name,
            suite_id=payload.suite_id,
            env_id=payload.env_id,
            cron_expr=payload.cron_expr,
            enabled=payload.enabled,
            notify_webhook_url=payload.notify_webhook_url,
            settings=settings,
        )
    except ScheduleValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.put("/schedules/{sid}", response_model=ScheduleRead)
def update_project_schedule(
    sid: int,
    payload: ScheduleUpdate,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> RegressionSchedule:
    """更新定时回归配置（支持启停、修改 Cron 与通知 Webhook）。"""
    fields_set = payload.model_fields_set
    try:
        return update_schedule(
            db,
            sid,
            name=payload.name,
            suite_id=payload.suite_id,
            env_id=payload.env_id,
            cron_expr=payload.cron_expr,
            enabled=payload.enabled,
            notify_webhook_url=payload.notify_webhook_url,
            update_webhook="notify_webhook_url" in fields_set,
            settings=settings,
        )
    except ScheduleNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ScheduleValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.delete("/schedules/{sid}", response_model=DeleteResponse)
def delete_project_schedule(
    sid: int,
    db: Annotated[Session, Depends(get_db)],
) -> DeleteResponse:
    """删除定时回归任务。"""
    sched = db.get(RegressionSchedule, sid)
    if sched is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Regression schedule {sid} not found",
        )
    db.delete(sched)
    db.commit()
    return DeleteResponse(deleted=True, id=sid)


@router.post(
    "/schedules/{sid}/trigger-now",
    response_model=TestSuiteRunResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def trigger_schedule_immediately(
    sid: int,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> TestSuiteRunResponse:
    """立即手工触发一次定时回归任务。"""
    try:
        run = trigger_schedule_now(db, sid, settings=settings)
    except ScheduleNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except (ScheduleValidationError, SuiteRunValidationError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    return TestSuiteRunResponse(
        run_id=run.id,
        suite_id=run.suite_id,
        env_id=run.env_id or 0,
        status="pending",
    )
