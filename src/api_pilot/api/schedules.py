"""REST API endpoints for lightweight Cron regression schedules."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.api.deps import get_current_principal, require_project_access
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db
from api_pilot.models import RegressionSchedule
from api_pilot.schemas.common import DeleteResponse
from api_pilot.schemas.schedule import ScheduleCreate, ScheduleRead, ScheduleUpdate
from api_pilot.schemas.test_suite import TestSuiteRunResponse
from api_pilot.services.auth_service import AuthPrincipal, record_audit_log
from api_pilot.services.runner_service import SuiteRunValidationError
from api_pilot.services.scheduler_service import (
    ScheduleNotFoundError,
    ScheduleValidationError,
    create_schedule,
    trigger_schedule_now_async,
    update_schedule,
)

router = APIRouter(tags=["schedules"])


@router.get("/projects/{pid}/schedules", response_model=list[ScheduleRead])
def list_project_schedules(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> list[RegressionSchedule]:
    """列出项目的全部定时回归任务（viewer+）。"""
    require_project_access(db, principal, pid, min_role="viewer")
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
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> RegressionSchedule:
    """创建项目下的定时回归任务（maintainer+）。"""
    require_project_access(db, principal, pid, min_role="maintainer")
    try:
        sched = create_schedule(
            db,
            project_id=pid,
            name=payload.name,
            suite_id=payload.suite_id,
            env_id=payload.env_id,
            cron_expr=payload.cron_expr,
            timezone=payload.timezone,
            enabled=payload.enabled,
            notify_webhook_url=payload.notify_webhook_url,
            settings=settings,
        )
    except ScheduleValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    record_audit_log(
        db,
        action="schedule.create",
        resource_type="regression_schedule",
        resource_id=sched.id,
        project_id=pid,
        principal=principal,
        detail={"name": sched.name, "cron_expr": sched.cron_expr},
        request=request,
    )
    return sched


@router.put("/schedules/{sid}", response_model=ScheduleRead)
def update_project_schedule(
    sid: int,
    payload: ScheduleUpdate,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> RegressionSchedule:
    """更新定时回归配置（maintainer+）。"""
    existing = db.get(RegressionSchedule, sid)
    if existing is not None:
        require_project_access(db, principal, existing.project_id, min_role="maintainer")
    fields_set = payload.model_fields_set
    try:
        return update_schedule(
            db,
            sid,
            name=payload.name,
            suite_id=payload.suite_id,
            env_id=payload.env_id,
            cron_expr=payload.cron_expr,
            timezone=payload.timezone,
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
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> DeleteResponse:
    """删除定时回归任务（maintainer+）。"""
    sched = db.get(RegressionSchedule, sid)
    if sched is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Regression schedule {sid} not found",
        )
    require_project_access(db, principal, sched.project_id, min_role="maintainer")
    project_id = sched.project_id
    sched_name = sched.name
    db.delete(sched)
    db.commit()
    record_audit_log(
        db,
        action="schedule.delete",
        resource_type="regression_schedule",
        resource_id=sid,
        project_id=project_id,
        principal=principal,
        detail={"name": sched_name},
        request=request,
    )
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
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> TestSuiteRunResponse:
    """立即手工触发一次定时回归任务（maintainer+）。"""
    sched = db.get(RegressionSchedule, sid)
    if sched is not None:
        require_project_access(db, principal, sched.project_id, min_role="maintainer")
    try:
        run = await trigger_schedule_now_async(db, sid, settings=settings)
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