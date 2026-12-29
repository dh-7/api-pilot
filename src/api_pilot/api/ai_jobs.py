"""持久化异步 AI 用例生成任务 REST API 路由。"""

from __future__ import annotations

from collections.abc import Callable
from typing import Annotated

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.api.deps import (
    enforce_llm_rate_limit_async,
    get_current_principal,
    get_current_principal_detached,
    get_llm_client,
    get_or_404,
    map_domain_errors,
    paginate_scalars,
    require_project_access,
)
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db, run_in_db_thread
from api_pilot.core.llm_client import LLMClient, LLMConfigNotFoundError, LLMQuotaExceededError
from api_pilot.models import AiGenerationJob, ApiEndpoint
from api_pilot.schemas.ai_job import (
    AiGenerationJobRead,
    AiJobStatus,
    AiJobType,
    BatchGenerateEndpointsRequest,
)
from api_pilot.schemas.test_case import GenerateCasesRequest, GenerateFlowRequest
from api_pilot.services.ai_job_service import (
    AiJobActiveLimitError,
    AiJobAuthProfileError,
    AiJobCancelConflictError,
    AiJobNotFoundError,
    AiJobResourceNotFoundError,
    AiJobValidationError,
    submit_batch_endpoints_generation_job,
    submit_endpoint_generation_job,
    submit_flow_generation_job,
)
from api_pilot.services.ai_jobs.lifecycle import (
    dispatch_ai_job_cancel_signal,
    mark_ai_job_cancel_requested_db,
)
from api_pilot.services.ai_jobs.submitters import build_embedded_ai_job_scheduler
from api_pilot.services.auth_service import (
    ROLE_LEVELS,
    AuthPrincipal,
    get_effective_project_role,
    record_audit_log,
)

router = APIRouter(tags=["ai-jobs"])

_BASE_SUBMIT_ERRORS: dict[type[BaseException], int] = {
    LLMQuotaExceededError: status.HTTP_429_TOO_MANY_REQUESTS,
    AiJobActiveLimitError: status.HTTP_429_TOO_MANY_REQUESTS,
    LLMConfigNotFoundError: status.HTTP_404_NOT_FOUND,
    AiJobResourceNotFoundError: status.HTTP_404_NOT_FOUND,
    AiJobValidationError: status.HTTP_400_BAD_REQUEST,
    AiJobAuthProfileError: status.HTTP_400_BAD_REQUEST,
}
_BATCH_SUBMIT_ERRORS = {
    **_BASE_SUBMIT_ERRORS,
    AiJobValidationError: status.HTTP_422_UNPROCESSABLE_CONTENT,
}
_CANCEL_ERRORS: dict[type[BaseException], int] = {
    AiJobNotFoundError: status.HTTP_404_NOT_FOUND,
    AiJobCancelConflictError: status.HTTP_400_BAD_REQUEST,
}


def _assert_ai_job_access(
    db: Session, principal: AuthPrincipal, job: AiGenerationJob, *, min_role: str = "viewer"
) -> None:
    """校验 AI 任务归属访问权限：非项目成员返回 404 防枚举，角色不足返回 403。"""
    role = get_effective_project_role(db, principal, job.project_id)
    if role is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"AI generation job {job.id} not found",
        )
    if ROLE_LEVELS[role] < ROLE_LEVELS[min_role]:  # type: ignore[index]
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Forbidden: requires project role '{min_role}' (current: '{role}')",
        )


def _audit_job(
    db: Session,
    principal: AuthPrincipal,
    request: Request,
    job: AiGenerationJob,
    action: str,
    detail: dict[str, object],
) -> AiGenerationJob:
    record_audit_log(
        db, action=action, resource_type="ai_generation_job",
        resource_id=job.id, project_id=job.project_id,
        principal=principal, detail=detail, request=request,
    )
    return job


@router.post(
    "/endpoints/{eid}/generate-cases/async",
    response_model=AiGenerationJobRead,
    status_code=status.HTTP_202_ACCEPTED,
)
async def submit_endpoint_cases_async(
    eid: int,
    request: Request,
    llm_client: Annotated[LLMClient, Depends(get_llm_client)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal_detached)],
    payload: Annotated[GenerateCasesRequest | None, Body()] = None,
) -> AiGenerationJobRead:
    """异步提交单接口 AI 用例生成任务，立即返回 202 与任务记录（maintainer+）。"""
    def _authorize(db: Session) -> None:
        endpoint = get_or_404(db, ApiEndpoint, eid, "Endpoint")
        require_project_access(db, principal, endpoint.project_id, min_role="maintainer")

    await run_in_db_thread(request, _authorize)
    await enforce_llm_rate_limit_async(request, principal, settings)
    req = payload or GenerateCasesRequest()

    def _submit(db: Session) -> tuple[AiGenerationJobRead, Callable[[], None] | None]:
        endpoint = get_or_404(db, ApiEndpoint, eid, "Endpoint")
        with map_domain_errors(_BASE_SUBMIT_ERRORS):
            job = submit_endpoint_generation_job(
                db, endpoint, req, created_by=principal.user_id,
                settings=settings, llm_client=llm_client, auto_schedule=False,
            )
        _audit_job(
            db, principal, request, job, "ai_job.submit",
            {"job_type": job.job_type, "endpoint_id": eid, "coverage_level": req.coverage_level},
        )
        return (
            AiGenerationJobRead.model_validate(job),
            build_embedded_ai_job_scheduler(
                db, job.id, settings=settings, llm_client=llm_client
            ),
        )

    job_read, schedule_fn = await run_in_db_thread(request, _submit)
    if schedule_fn is not None:
        schedule_fn()
    return job_read


@router.post(
    "/projects/{pid}/generate-flow/async",
    response_model=AiGenerationJobRead,
    status_code=status.HTTP_202_ACCEPTED,
)
async def submit_flow_async(
    pid: int,
    payload: GenerateFlowRequest,
    request: Request,
    llm_client: Annotated[LLMClient, Depends(get_llm_client)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal_detached)],
) -> AiGenerationJobRead:
    """异步提交多接口串联场景流生成任务，立即返回 202（maintainer+）。"""
    await run_in_db_thread(
        request,
        lambda db: require_project_access(db, principal, pid, min_role="maintainer"),
    )
    await enforce_llm_rate_limit_async(request, principal, settings)

    def _submit(db: Session) -> tuple[AiGenerationJobRead, Callable[[], None] | None]:
        with map_domain_errors(_BASE_SUBMIT_ERRORS):
            job = submit_flow_generation_job(
                db, pid, payload, created_by=principal.user_id,
                settings=settings, llm_client=llm_client, auto_schedule=False,
            )
        _audit_job(
            db, principal, request, job, "ai_job.submit",
            {
                "job_type": job.job_type,
                "endpoint_ids": payload.endpoint_ids,
                "flow_mode": payload.flow_mode,
            },
        )
        return (
            AiGenerationJobRead.model_validate(job),
            build_embedded_ai_job_scheduler(
                db, job.id, settings=settings, llm_client=llm_client
            ),
        )

    job_read, schedule_fn = await run_in_db_thread(request, _submit)
    if schedule_fn is not None:
        schedule_fn()
    return job_read


@router.post(
    "/projects/{pid}/ai-jobs/batch-generate",
    response_model=AiGenerationJobRead,
    status_code=status.HTTP_202_ACCEPTED,
)
async def submit_batch_generate_async(
    pid: int,
    payload: BatchGenerateEndpointsRequest,
    request: Request,
    llm_client: Annotated[LLMClient, Depends(get_llm_client)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal_detached)],
) -> AiGenerationJobRead:
    """异步提交多选接口受控并发批量 AI 生成任务，立即返回 202（maintainer+）。"""
    await run_in_db_thread(
        request,
        lambda db: require_project_access(db, principal, pid, min_role="maintainer"),
    )
    await enforce_llm_rate_limit_async(request, principal, settings)

    def _submit(db: Session) -> tuple[AiGenerationJobRead, Callable[[], None] | None]:
        with map_domain_errors(_BATCH_SUBMIT_ERRORS):
            job = submit_batch_endpoints_generation_job(
                db, pid, payload, created_by=principal.user_id,
                settings=settings, llm_client=llm_client, auto_schedule=False,
            )
        _audit_job(
            db, principal, request, job, "ai_job.submit",
            {
                "job_type": job.job_type,
                "endpoint_count": len(dict.fromkeys(payload.endpoint_ids)),
                "coverage_level": payload.coverage_level,
            },
        )
        return (
            AiGenerationJobRead.model_validate(job),
            build_embedded_ai_job_scheduler(
                db, job.id, settings=settings, llm_client=llm_client
            ),
        )

    job_read, schedule_fn = await run_in_db_thread(request, _submit)
    if schedule_fn is not None:
        schedule_fn()
    return job_read


@router.get("/projects/{pid}/ai-jobs", response_model=list[AiGenerationJobRead])
def list_project_ai_jobs(
    pid: int,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    status_filter: Annotated[AiJobStatus | None, Query(alias="status")] = None,
    job_type: Annotated[AiJobType | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[AiGenerationJob]:
    """分页查询项目 AI 生成任务列表（viewer+）。"""
    require_project_access(db, principal, pid, min_role="viewer")
    filters = [AiGenerationJob.project_id == pid]
    if status_filter is not None:
        filters.append(AiGenerationJob.status == status_filter)
    if job_type is not None:
        filters.append(AiGenerationJob.job_type == job_type)
    stmt = select(AiGenerationJob).where(*filters).order_by(AiGenerationJob.id.desc())
    return list(paginate_scalars(db, stmt, response, limit=limit, offset=offset))


@router.get("/ai-jobs/{jid}", response_model=AiGenerationJobRead)
def get_ai_job_detail(
    jid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> AiGenerationJob:
    """查询单个异步 AI 生成任务实时状态、阶段进度与结果摘要（viewer+）。"""
    job = get_or_404(db, AiGenerationJob, jid, "AI generation job")
    _assert_ai_job_access(db, principal, job, min_role="viewer")
    return job


@router.post("/ai-jobs/{jid}/cancel", response_model=AiGenerationJobRead)
async def cancel_ai_job(
    jid: int,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal_detached)],
) -> AiGenerationJobRead:
    """取消排队中或运行中的异步 AI 生成任务（maintainer+）。"""
    def _mark_cancel(db: Session) -> bool:
        job = get_or_404(db, AiGenerationJob, jid, "AI generation job")
        _assert_ai_job_access(db, principal, job, min_role="maintainer")
        with map_domain_errors(_CANCEL_ERRORS):
            wait_running, _marked = mark_ai_job_cancel_requested_db(db, jid)
        return wait_running

    wait_running = await run_in_db_thread(request, _mark_cancel)
    await dispatch_ai_job_cancel_signal(jid, wait_running_task=wait_running, settings=settings)

    def _reload_and_audit(db: Session) -> AiGenerationJobRead:
        refreshed = get_or_404(db, AiGenerationJob, jid, "AI generation job")
        _audit_job(
            db, principal, request, refreshed, "ai_job.cancel", {"status": refreshed.status}
        )
        return AiGenerationJobRead.model_validate(refreshed)

    return await run_in_db_thread(request, _reload_and_audit)
