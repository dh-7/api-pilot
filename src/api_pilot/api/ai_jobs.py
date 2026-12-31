"""持久化异步 AI 用例生成任务 REST API 路由。"""

from __future__ import annotations

from collections.abc import Callable
from typing import Annotated, Any

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, Response, status
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.api.deps import (
    enforce_llm_rate_limit_async,
    get_current_principal,
    get_current_principal_detached,
    get_llm_client,
    get_opaque_or_404,
    map_domain_errors,
    paginate_scalars,
    require_project_access,
)
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db, run_in_db_thread
from api_pilot.core.llm_client import LLMClient, LLMConfigNotFoundError, LLMQuotaExceededError
from api_pilot.core.observability import get_current_request_id
from api_pilot.models import AiGenerationJob, ApiEndpoint, AuditLog, TestCase
from api_pilot.schemas.ai_job import (
    AiGenerationJobRead,
    AiJobStatus,
    AiJobType,
    BatchGenerateEndpointsRequest,
)
from api_pilot.schemas.test_case import (
    MAX_DB_INT32_ID,
    GenerateCasesRequest,
    GenerateFlowRequest,
    TestCaseSpec,
)
from api_pilot.services.ai_job_service import (
    AiJobActiveLimitError,
    AiJobAuthProfileError,
    AiJobCancelConflictError,
    AiJobConflictError,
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
from api_pilot.services.ai_jobs.locks import (
    ProjectPersistLockError,
    _DistributedProjectPersistLock,
    acquire_pg_project_persist_advisory_lock,
    assert_persist_lock_held,
)
from api_pilot.services.ai_jobs.submitters import build_embedded_ai_job_scheduler
from api_pilot.services.auth_service import (
    ROLE_LEVELS,
    AuthPrincipal,
    get_client_ip,
    get_effective_project_role,
    record_audit_log,
)
from api_pilot.services.case_storage import (
    apply_spec_to_case,
    prepare_cases_yaml_batch,
    resolve_cases_dir,
    write_yaml_mirrors_sync,
)

router = APIRouter(tags=["ai-jobs"])

_BASE_SUBMIT_ERRORS: dict[type[BaseException], int] = {
    LLMQuotaExceededError: status.HTTP_429_TOO_MANY_REQUESTS,
    AiJobActiveLimitError: status.HTTP_429_TOO_MANY_REQUESTS,
    LLMConfigNotFoundError: status.HTTP_404_NOT_FOUND,
    AiJobResourceNotFoundError: status.HTTP_404_NOT_FOUND,
    AiJobValidationError: status.HTTP_400_BAD_REQUEST,
    AiJobAuthProfileError: status.HTTP_400_BAD_REQUEST,
    AiJobConflictError: status.HTTP_409_CONFLICT,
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
            detail="Not found",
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


def _build_preview_audit_entry(
    *,
    job_id: int,
    project_id: int,
    principal: AuthPrincipal,
    saved_case_ids: list[int],
    request: Request,
) -> AuditLog:
    """构造与 record_audit_log 同构的审计实体，由调用方随业务变更同事务提交。"""
    ip_address = get_client_ip(request)
    request_id = get_current_request_id()
    return AuditLog(
        project_id=project_id,
        actor_user_id=principal.user_id,
        actor_username=(principal.username or "system")[:100],
        action="ai_job.save_preview",
        resource_type="ai_generation_job",
        resource_id=str(job_id)[:512],
        detail={
            "job_id": int(job_id),
            "saved_count": len(saved_case_ids),
            "saved_case_ids": saved_case_ids,
        },
        ip_address=ip_address[:64] if ip_address is not None else None,
        request_id=request_id[:64] if request_id is not None else None,
    )


def _assert_job_preview_saveable(job: AiGenerationJob) -> None:
    """校验任务已终态完成且存在待保存的预览用例，否则返回 400。"""
    if job.status not in {"completed", "partial_completed"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only completed or partial_completed AI jobs can save preview cases",
        )
    summary = job.result_summary or {}
    preview_specs = summary.get("preview_specs")
    if not isinstance(preview_specs, list) or not preview_specs:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="AI job has no preview cases to save",
        )


def _resolve_preview_endpoint_id(db: Session, job: AiGenerationJob) -> int | None:
    """解析并校验预览用例归属的接口 ID，越权或不存在时安全回退为 None。"""
    payload = job.request_payload or {}
    raw_ep_id = payload.get("endpoint_id")
    if isinstance(raw_ep_id, bool) or not isinstance(raw_ep_id, int):
        return None
    if raw_ep_id < 1 or raw_ep_id > MAX_DB_INT32_ID:
        return None
    endpoint = db.get(ApiEndpoint, raw_ep_id)
    if endpoint is None or endpoint.project_id != job.project_id:
        return None
    return int(endpoint.id)


def _coerce_saved_case_ids(raw: object) -> list[int]:
    """将 result_summary 中已保存用例 ID 列表规范化为整数列表。"""
    if not isinstance(raw, list):
        return []
    ids: list[int] = []
    for item in raw:
        if isinstance(item, bool):
            continue
        if isinstance(item, int):
            ids.append(item)
        elif isinstance(item, str) and item.strip().isdigit():
            ids.append(int(item.strip()))
    return ids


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
        endpoint = get_opaque_or_404(db, ApiEndpoint, eid)
        require_project_access(db, principal, endpoint.project_id, min_role="maintainer")

    await run_in_db_thread(request, _authorize)
    await enforce_llm_rate_limit_async(request, principal, settings)
    req = payload or GenerateCasesRequest()

    def _submit(db: Session) -> tuple[AiGenerationJobRead, Callable[[], None] | None]:
        endpoint = get_opaque_or_404(db, ApiEndpoint, eid)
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
    offset: Annotated[int, Query(ge=0, le=MAX_DB_INT32_ID)] = 0,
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
    job = get_opaque_or_404(db, AiGenerationJob, jid)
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
        job = get_opaque_or_404(db, AiGenerationJob, jid)
        _assert_ai_job_access(db, principal, job, min_role="maintainer")
        with map_domain_errors(_CANCEL_ERRORS):
            wait_running, _marked = mark_ai_job_cancel_requested_db(db, jid)
        return wait_running

    wait_running = await run_in_db_thread(request, _mark_cancel)
    await dispatch_ai_job_cancel_signal(jid, wait_running_task=wait_running, settings=settings)

    def _reload_and_audit(db: Session) -> AiGenerationJobRead:
        refreshed = get_opaque_or_404(db, AiGenerationJob, jid)
        _audit_job(
            db, principal, request, refreshed, "ai_job.cancel", {"status": refreshed.status}
        )
        return AiGenerationJobRead.model_validate(refreshed)

    return await run_in_db_thread(request, _reload_and_audit)


@router.post("/ai-jobs/{jid}/save-preview")
async def save_ai_job_preview_cases(
    jid: int,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal_detached)],
) -> dict[str, Any]:
    """将 completed/partial_completed 任务中的 preview_specs 原子幂等入库为草稿用例。"""
    def _preload(db: Session) -> int:
        job = get_opaque_or_404(db, AiGenerationJob, jid)
        _assert_ai_job_access(db, principal, job, min_role="maintainer")
        _assert_job_preview_saveable(job)
        return int(job.project_id)

    project_id = await run_in_db_thread(request, _preload)

    def _persist(db: Session, persist_lock: _DistributedProjectPersistLock) -> dict[str, Any]:
        job = get_opaque_or_404(db, AiGenerationJob, jid)
        _assert_ai_job_access(db, principal, job, min_role="maintainer")
        summary = dict(job.result_summary or {})
        if summary.get("preview_saved") is True:
            saved_ids = _coerce_saved_case_ids(summary.get("saved_case_ids"))
            return {
                "job_id": int(job.id),
                "already_saved": True,
                "saved_count": len(saved_ids),
                "saved_case_ids": saved_ids,
            }
        _assert_job_preview_saveable(job)
        raw_specs = summary.get("preview_specs")
        if not isinstance(raw_specs, list) or not raw_specs:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="AI job has no preview cases to save",
            )
        try:
            specs = [TestCaseSpec.model_validate(item) for item in raw_specs]
        except ValidationError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="AI job preview_specs is invalid",
            ) from exc

        endpoint_id = _resolve_preview_endpoint_id(db, job)
        rows: list[TestCase] = []
        for spec in specs:
            row = TestCase(project_id=job.project_id, endpoint_id=endpoint_id)
            apply_spec_to_case(row, spec, is_ai_generated=True)
            # 预览入库一律草稿，高危写操作用例不自动批准
            row.review_status = "draft"
            rows.append(row)

        try:
            assert_persist_lock_held(persist_lock)
            acquire_pg_project_persist_advisory_lock(db, job.project_id)
            _paths, pending_writes = prepare_cases_yaml_batch(
                db,
                rows,
                cases_dir=resolve_cases_dir(settings),
                write_yaml_mirror=settings.yaml_mirror_enabled,
                commit=False,
            )
            new_ids = [int(row.id) for row in rows]
            updated_summary: dict[str, Any] = {
                **summary,
                "preview_saved": True,
                "saved_case_ids": new_ids,
                "saved_count": len(new_ids),
            }
            job.result_summary = updated_summary
            db.add(job)
            # 审计日志与用例、摘要同事务落库，避免二次 commit 提前释放 PG 咨询锁
            db.add(
                _build_preview_audit_entry(
                    job_id=int(job.id),
                    project_id=int(job.project_id),
                    principal=principal,
                    saved_case_ids=new_ids,
                    request=request,
                )
            )
            assert_persist_lock_held(persist_lock)
            db.commit()
        except ProjectPersistLockError:
            db.rollback()
            raise
        if pending_writes:
            write_yaml_mirrors_sync(pending_writes)
        return {
            "job_id": int(job.id),
            "already_saved": False,
            "saved_count": len(new_ids),
            "saved_case_ids": new_ids,
        }

    persist_lock = _DistributedProjectPersistLock(project_id, settings=settings)
    try:
        async with persist_lock:
            return await run_in_db_thread(
                request, lambda db: _persist(db, persist_lock)
            )
    except ProjectPersistLockError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Project persist lock unavailable; please retry later",
        ) from exc
