"""持久化异步 AI 用例生成任务 REST API 路由。"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from api_pilot.api.deps import (
    enforce_llm_rate_limit_async,
    get_current_principal,
    get_llm_client,
    require_project_access,
)
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db
from api_pilot.core.llm_client import (
    LLMClient,
    LLMConfigNotFoundError,
    LLMQuotaExceededError,
)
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
    AiJobCancelConflictError,
    AiJobNotFoundError,
    AiJobResourceNotFoundError,
    AiJobValidationError,
    cancel_ai_generation_job,
    submit_batch_endpoints_generation_job,
    submit_endpoint_generation_job,
    submit_flow_generation_job,
)
from api_pilot.services.auth_service import (
    ROLE_LEVELS,
    AuthPrincipal,
    get_effective_project_role,
    record_audit_log,
)

router = APIRouter(tags=["ai-jobs"])


def _assert_ai_job_access(
    db: Session,
    principal: AuthPrincipal,
    job: AiGenerationJob,
    *,
    min_role: str = "viewer",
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


@router.post(
    "/endpoints/{eid}/generate-cases/async",
    response_model=AiGenerationJobRead,
    status_code=status.HTTP_202_ACCEPTED,
)
async def submit_endpoint_cases_async(
    eid: int,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    llm_client: Annotated[LLMClient, Depends(get_llm_client)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    payload: Annotated[GenerateCasesRequest | None, Body()] = None,
) -> AiGenerationJob:
    """异步提交单接口 AI 用例生成任务，立即返回 202 与任务记录（maintainer+）。"""
    endpoint = db.get(ApiEndpoint, eid)
    if endpoint is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Endpoint {eid} not found",
        )
    require_project_access(db, principal, endpoint.project_id, min_role="maintainer")
    await enforce_llm_rate_limit_async(request, principal, settings)

    req = payload or GenerateCasesRequest()
    try:
        job = submit_endpoint_generation_job(
            db,
            endpoint,
            req,
            created_by=principal.user_id,
            settings=settings,
            llm_client=llm_client,
        )
    except (LLMQuotaExceededError, AiJobActiveLimitError) as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=str(exc),
        ) from exc
    except (LLMConfigNotFoundError, AiJobResourceNotFoundError) as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except AiJobValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    record_audit_log(
        db,
        action="ai_job.submit",
        resource_type="ai_generation_job",
        resource_id=job.id,
        project_id=job.project_id,
        principal=principal,
        detail={"job_type": job.job_type, "endpoint_id": eid, "coverage_level": req.coverage_level},
        request=request,
    )
    return job


@router.post(
    "/projects/{pid}/generate-flow/async",
    response_model=AiGenerationJobRead,
    status_code=status.HTTP_202_ACCEPTED,
)
async def submit_flow_async(
    pid: int,
    payload: GenerateFlowRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    llm_client: Annotated[LLMClient, Depends(get_llm_client)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> AiGenerationJob:
    """异步提交多接口串联场景流生成任务，立即返回 202（maintainer+）。"""
    require_project_access(db, principal, pid, min_role="maintainer")
    await enforce_llm_rate_limit_async(request, principal, settings)

    try:
        job = submit_flow_generation_job(
            db,
            pid,
            payload,
            created_by=principal.user_id,
            settings=settings,
            llm_client=llm_client,
        )
    except (LLMQuotaExceededError, AiJobActiveLimitError) as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=str(exc),
        ) from exc
    except (LLMConfigNotFoundError, AiJobResourceNotFoundError) as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except AiJobValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    record_audit_log(
        db,
        action="ai_job.submit",
        resource_type="ai_generation_job",
        resource_id=job.id,
        project_id=job.project_id,
        principal=principal,
        detail={
            "job_type": job.job_type,
            "endpoint_ids": payload.endpoint_ids,
            "flow_mode": payload.flow_mode,
        },
        request=request,
    )
    return job


@router.post(
    "/projects/{pid}/ai-jobs/batch-generate",
    response_model=AiGenerationJobRead,
    status_code=status.HTTP_202_ACCEPTED,
)
async def submit_batch_generate_async(
    pid: int,
    payload: BatchGenerateEndpointsRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    llm_client: Annotated[LLMClient, Depends(get_llm_client)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> AiGenerationJob:
    """异步提交多选接口受控并发批量 AI 生成任务，立即返回 202（maintainer+）。"""
    require_project_access(db, principal, pid, min_role="maintainer")
    await enforce_llm_rate_limit_async(request, principal, settings)

    try:
        job = submit_batch_endpoints_generation_job(
            db,
            pid,
            payload,
            created_by=principal.user_id,
            settings=settings,
            llm_client=llm_client,
        )
    except (LLMQuotaExceededError, AiJobActiveLimitError) as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=str(exc),
        ) from exc
    except (LLMConfigNotFoundError, AiJobResourceNotFoundError) as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except AiJobValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    record_audit_log(
        db,
        action="ai_job.submit",
        resource_type="ai_generation_job",
        resource_id=job.id,
        project_id=job.project_id,
        principal=principal,
        detail={
            "job_type": job.job_type,
            "endpoint_count": len(dict.fromkeys(payload.endpoint_ids)),
            "coverage_level": payload.coverage_level,
        },
        request=request,
    )
    return job


@router.get(
    "/projects/{pid}/ai-jobs",
    response_model=list[AiGenerationJobRead],
)
def list_project_ai_jobs(
    pid: int,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    status_filter: Annotated[AiJobStatus | None, Query(alias="status")] = None,
    job_type: Annotated[AiJobType | None, Query()] = None,
    limit: Annotated[int | None, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[AiGenerationJob]:
    """分页查询项目 AI 生成任务列表（viewer+）。"""
    require_project_access(db, principal, pid, min_role="viewer")

    filters = [AiGenerationJob.project_id == pid]
    if status_filter is not None:
        filters.append(AiGenerationJob.status == status_filter)
    if job_type is not None:
        filters.append(AiGenerationJob.job_type == job_type)

    total_count = int(
        db.scalar(select(func.count(AiGenerationJob.id)).where(*filters)) or 0
    )
    response.headers["X-Total-Count"] = str(total_count)

    stmt = (
        select(AiGenerationJob)
        .where(*filters)
        .order_by(AiGenerationJob.id.desc())
    )
    if offset > 0:
        stmt = stmt.offset(offset)
    if limit is not None:
        stmt = stmt.limit(limit)
    return list(db.scalars(stmt).all())


@router.get("/ai-jobs/{jid}", response_model=AiGenerationJobRead)
def get_ai_job_detail(
    jid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> AiGenerationJob:
    """查询单个异步 AI 生成任务实时状态、阶段进度与结果摘要（viewer+）。"""
    job = db.get(AiGenerationJob, jid)
    if job is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"AI generation job {jid} not found",
        )
    _assert_ai_job_access(db, principal, job, min_role="viewer")
    return job


@router.post("/ai-jobs/{jid}/cancel", response_model=AiGenerationJobRead)
async def cancel_ai_job(
    jid: int,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> AiGenerationJob:
    """取消排队中或运行中的异步 AI 生成任务（maintainer+）。"""
    job = db.get(AiGenerationJob, jid)
    if job is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"AI generation job {jid} not found",
        )
    _assert_ai_job_access(db, principal, job, min_role="maintainer")

    try:
        cancelled = await cancel_ai_generation_job(db, jid, settings=settings)
    except AiJobNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except AiJobCancelConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    record_audit_log(
        db,
        action="ai_job.cancel",
        resource_type="ai_generation_job",
        resource_id=jid,
        project_id=cancelled.project_id,
        principal=principal,
        detail={"status": cancelled.status},
        request=request,
    )
    return cancelled
