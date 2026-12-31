"""REST API endpoints for lightweight Cron regression schedules."""

from collections.abc import Callable
from typing import Annotated

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.api.deps import (
    enforce_notify_test_rate_limit_async,
    get_current_principal,
    get_current_principal_detached,
    get_opaque_or_404,
    map_domain_errors,
    require_project_access,
)
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db, run_in_db_thread
from api_pilot.core.security import (
    SSRFBlockedError,
    mask_webhook_url,
    parse_csv_list,
    post_json_with_safe_redirects,
)
from api_pilot.models import RegressionSchedule
from api_pilot.schemas.common import DeleteResponse
from api_pilot.schemas.schedule import (
    ScheduleCreate,
    ScheduleNotifyTestRequest,
    ScheduleNotifyTestResponse,
    ScheduleRead,
    ScheduleUpdate,
)
from api_pilot.schemas.test_case import MAX_DB_INT32_ID
from api_pilot.schemas.test_suite import TestSuiteRunResponse
from api_pilot.services.auth_service import (
    AuthPrincipal,
    get_effective_project_role,
    record_audit_log,
)
from api_pilot.services.notification_service import (
    build_notification_payload,
    evaluate_provider_response,
    parse_and_validate_webhook_url_async,
)
from api_pilot.services.runner_service import SuiteRunValidationError
from api_pilot.services.scheduler_service import (
    ScheduleNotFoundError,
    ScheduleValidationError,
    create_schedule,
    prepare_schedule_trigger_for_dispatch,
    update_schedule,
)

router = APIRouter(tags=["schedules"])


def _ensure_valid_db_id(value: int) -> None:
    """越界主键直接返回防枚举 404，杜绝超大整型进入 SQLite/PostgreSQL 绑定。"""
    if value < 1 or value > MAX_DB_INT32_ID:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )


@router.get("/projects/{pid}/schedules", response_model=list[ScheduleRead])
def list_project_schedules(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> list[ScheduleRead]:
    """列出项目的全部定时回归任务（viewer+；对只读成员脱敏 Webhook 凭证）。"""
    require_project_access(db, principal, pid, min_role="viewer")
    role = get_effective_project_role(db, principal, pid)
    rows = list(
        db.scalars(
            select(RegressionSchedule)
            .where(RegressionSchedule.project_id == pid)
            .order_by(RegressionSchedule.id.desc())
        ).all()
    )
    items = [ScheduleRead.model_validate(row) for row in rows]
    if role == "viewer":
        for item in items:
            if item.notify_webhook_url:
                item.notify_webhook_url = mask_webhook_url(item.notify_webhook_url)
    return items


@router.post(
    "/projects/{pid}/schedules/test-notify",
    response_model=ScheduleNotifyTestResponse,
)
async def test_project_schedule_notify(
    pid: int,
    payload: ScheduleNotifyTestRequest,
    request: Request,
    response: Response,
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal_detached)],
) -> ScheduleNotifyTestResponse:
    """发送硬编码脱敏测试通知卡片以验证 Webhook/机器人连通性（maintainer+，10 次/分）。"""
    def _authorize_and_resolve_url(db: Session) -> str:
        require_project_access(db, principal, pid, min_role="maintainer")
        if payload.schedule_id is not None:
            _ensure_valid_db_id(payload.schedule_id)
            sched = db.get(RegressionSchedule, payload.schedule_id)
            if sched is None or sched.project_id != pid:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Regression schedule {payload.schedule_id} not found in project {pid}",
                )
            if not sched.notify_webhook_url or not sched.notify_webhook_url.strip():
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Schedule has no notify_webhook_url configured",
                )
            return sched.notify_webhook_url.strip()
        return str(payload.webhook_url or "").strip()

    raw_url = await run_in_db_thread(request, _authorize_and_resolve_url)
    response.headers["Cache-Control"] = "no-store"
    await enforce_notify_test_rate_limit_async(request, principal, settings)

    try:
        target = await parse_and_validate_webhook_url_async(
            raw_url,
            allow_private_networks=settings.allow_private_network_urls,
            allowed_hosts=parse_csv_list(settings.allowed_target_hosts),
        )
    except SSRFBlockedError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    sample_summary = {
        "event": "apipilot.notify_test",
        "project_id": pid,
        "run_id": 0,
        "suite_id": 0,
        "suite_name": "通知通道连通性测试",
        "env_name": "ApiPilot",
        "status": "completed",
        "total": 1,
        "passed": 1,
        "failed": 0,
        "skipped": 0,
        "pass_rate": 100.0,
        "duration_ms": 0,
        "top_failed_cases": [],
    }
    body_payload = build_notification_payload(
        target.channel,
        sample_summary,
        public_base_url=settings.public_base_url,
    )

    ok = False
    http_status: int | None = None
    provider_code: str | None = None
    err_summary: str | None = None
    try:
        upstream = await post_json_with_safe_redirects(
            target.send_url,
            payload=body_payload,
            timeout_seconds=10.0,
            allow_private_networks=settings.allow_private_network_urls,
            allowed_hosts=parse_csv_list(settings.allowed_target_hosts),
            max_redirects=0,
            max_response_bytes=64 * 1024,
        )
        http_status = upstream.status_code
        ok, provider_code, err_summary = evaluate_provider_response(
            target.channel,
            upstream.status_code,
            upstream.content,
        )
    except SSRFBlockedError as exc:
        err_summary = str(exc)
    except httpx.TimeoutException:
        err_summary = "目标服务响应超时（10s）"
    except httpx.HTTPError:
        err_summary = "无法连接目标通知服务，请检查网络或 URL 是否正确"

    await run_in_db_thread(
        request,
        lambda db: record_audit_log(
            db,
            action="schedule.test_notify",
            resource_type="regression_schedule",
            resource_id=payload.schedule_id or "draft",
            project_id=pid,
            principal=principal,
            detail={
                "channel": target.channel,
                "masked_url": target.masked_url,
                "ok": ok,
                "http_status": http_status,
            },
            request=request,
        ),
    )
    return ScheduleNotifyTestResponse(
        ok=ok,
        channel=target.channel,
        http_status=http_status,
        provider_code=provider_code,
        error_summary=err_summary,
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
    with map_domain_errors({
        ScheduleNotFoundError: status.HTTP_404_NOT_FOUND,
        ScheduleValidationError: status.HTTP_400_BAD_REQUEST,
    }):
        sched = create_schedule(
            db, project_id=pid, name=payload.name, suite_id=payload.suite_id,
            env_id=payload.env_id, cron_expr=payload.cron_expr, timezone=payload.timezone,
            enabled=payload.enabled, notify_webhook_url=payload.notify_webhook_url,
            settings=settings,
        )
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


@router.get("/schedules/{sid}", response_model=ScheduleRead)
def get_project_schedule(
    sid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> ScheduleRead:
    """查询单个定时回归任务详情（viewer+；只读成员脱敏 Webhook 凭证）。"""
    sched = get_opaque_or_404(db, RegressionSchedule, sid)
    require_project_access(db, principal, sched.project_id, min_role="viewer")
    item = ScheduleRead.model_validate(sched)
    role = get_effective_project_role(db, principal, sched.project_id)
    if role == "viewer" and item.notify_webhook_url:
        item.notify_webhook_url = mask_webhook_url(item.notify_webhook_url)
    return item


@router.put("/schedules/{sid}", response_model=ScheduleRead)
def update_project_schedule(
    sid: int,
    payload: ScheduleUpdate,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> RegressionSchedule:
    """更新定时回归配置（maintainer+）。"""
    existing = get_opaque_or_404(db, RegressionSchedule, sid)
    require_project_access(db, principal, existing.project_id, min_role="maintainer")
    fields_set = payload.model_fields_set
    with map_domain_errors({
        ScheduleNotFoundError: status.HTTP_404_NOT_FOUND,
        ScheduleValidationError: status.HTTP_400_BAD_REQUEST,
    }):
        return update_schedule(
            db, sid, name=payload.name, suite_id=payload.suite_id, env_id=payload.env_id,
            cron_expr=payload.cron_expr, timezone=payload.timezone, enabled=payload.enabled,
            notify_webhook_url=payload.notify_webhook_url,
            update_webhook="notify_webhook_url" in fields_set, settings=settings,
        )


@router.delete("/schedules/{sid}", response_model=DeleteResponse)
def delete_project_schedule(
    sid: int,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> DeleteResponse:
    """删除定时回归任务（maintainer+）。"""
    sched = get_opaque_or_404(db, RegressionSchedule, sid)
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
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal_detached)],
) -> TestSuiteRunResponse:
    """立即手工触发一次定时回归任务（maintainer+）。"""
    def _prepare(db: Session) -> tuple[TestSuiteRunResponse, Callable[[], None] | None]:
        sched = get_opaque_or_404(db, RegressionSchedule, sid)
        require_project_access(db, principal, sched.project_id, min_role="maintainer")
        with map_domain_errors({
            ScheduleNotFoundError: status.HTTP_404_NOT_FOUND,
            ScheduleValidationError: status.HTTP_400_BAD_REQUEST,
            SuiteRunValidationError: status.HTTP_400_BAD_REQUEST,
        }):
            run, schedule_fn = prepare_schedule_trigger_for_dispatch(db, sid, settings=settings)
        return (
            TestSuiteRunResponse(
                run_id=run.id,
                suite_id=run.suite_id,
                env_id=run.env_id or 0,
                status="pending",
            ),
            schedule_fn,
        )

    resp, schedule_fn = await run_in_db_thread(request, _prepare)
    if schedule_fn is not None:
        schedule_fn()
    return resp