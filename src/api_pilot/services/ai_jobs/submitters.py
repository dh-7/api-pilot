"""AI 异步任务提交器：前置校验、持久化调度与五类提交函数。"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable, Sequence
from contextlib import suppress
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import session_factory_from_db
from api_pilot.core.llm_client import (
    LLMClient,
    LLMConfigNotFoundError,
    check_daily_token_quota,
)
from api_pilot.core.redis_coord import get_coordinator
from api_pilot.models import (
    AiGenerationJob,
    ApiEndpoint,
    CaseResult,
    Environment,
    LLMConfig,
    TestCase,
    TestRun,
)
from api_pilot.schemas.ai_job import BatchGenerateEndpointsRequest
from api_pilot.schemas.test_case import (
    ALL_CASE_STRATEGIES,
    DEFAULT_CASE_STRATEGIES,
    GenerateCasesRequest,
    GenerateFlowRequest,
)
from api_pilot.services.ai_diagnoser import (
    NON_REPAIRABLE_CATEGORIES,
    REPAIRABLE_CATEGORIES,
)
from api_pilot.services.ai_jobs.exceptions import (
    AiJobActiveLimitError,
    AiJobAuthProfileError,
    AiJobConflictError,
    AiJobResourceNotFoundError,
    AiJobValidationError,
)
from api_pilot.services.ai_jobs.executors import execute_ai_generation_job
from api_pilot.services.ai_jobs.lifecycle import _ACTIVE_AI_JOB_STATUSES
from api_pilot.services.ai_jobs.locks import (
    _active_ai_jobs,
    _ActiveAiJobHandle,
    _background_ai_tasks,
)
from api_pilot.services.ai_repairer import (
    RepairNotAllowedError,
    RepairNotFoundError,
)
from api_pilot.services.case_storage import resolve_cases_dir

_LEVEL_LABELS: dict[str, str] = {
    "fast": "精简生成",
    "standard": "标准生成",
    "exhaustive": "全维度生成",
}


def _validate_common_submit_preconditions(
    db: Session,
    *,
    project_id: int,
    env_id: int | None,
    llm_config_id: int | None,
    settings: Settings,
    default_auth_profile: str | None = None,
) -> None:
    env_row: Environment | None = None
    if env_id is not None:
        env_row = db.get(Environment, env_id)
        if env_row is None or env_row.project_id != project_id:
            raise AiJobResourceNotFoundError(
                f"Environment {env_id} not found in project {project_id}"
            )
    if default_auth_profile is not None:
        from api_pilot.services.ai_gen.auth_posture import validate_explicit_auth_profile

        try:
            validate_explicit_auth_profile(env_row, default_auth_profile)
        except ValueError as exc:
            raise AiJobAuthProfileError(str(exc)) from exc
    if llm_config_id is not None:
        cfg_row = db.get(LLMConfig, llm_config_id)
        if cfg_row is None:
            raise LLMConfigNotFoundError(f"LLM config {llm_config_id} not found")

    active_count = int(
        db.scalar(
            select(func.count(AiGenerationJob.id)).where(
                AiGenerationJob.project_id == project_id,
                AiGenerationJob.status.in_(_ACTIVE_AI_JOB_STATUSES),
            )
        )
        or 0
    )
    max_active = max(1, int(settings.ai_project_max_active_jobs))
    if active_count >= max_active:
        raise AiJobActiveLimitError(
            f"Project {project_id} already has {active_count} active AI generation job(s) "
            f"(limit={max_active}); please wait or cancel existing jobs"
        )

    check_daily_token_quota(db, project_id=project_id, settings=settings)


def build_embedded_ai_job_scheduler(
    db: Session,
    job_id: int,
    *,
    settings: Settings,
    llm_client: LLMClient | None,
) -> Callable[[], None] | None:
    """构造待主事件循环执行的 embedded AI 任务派发回调（安全捕获独立 session_factory）。"""
    if settings.run_dispatch_mode == "worker":
        return None
    session_factory = session_factory_from_db(db)

    def _schedule() -> None:
        handle = _ActiveAiJobHandle(job_id=job_id, cancel_event=asyncio.Event())
        _active_ai_jobs[job_id] = handle
        task = asyncio.create_task(
            execute_ai_generation_job(
                session_factory,
                job_id,
                worker_id="embedded",
                settings=settings,
                llm_client=llm_client,
                cases_dir=resolve_cases_dir(settings),
                handle=handle,
            )
        )
        handle.outer_task = task
        _background_ai_tasks.add(task)
        task.add_done_callback(_background_ai_tasks.discard)

    return _schedule


def _schedule_embedded_job(
    db: Session,
    job: AiGenerationJob,
    *,
    settings: Settings,
    llm_client: LLMClient | None,
) -> None:
    schedule_fn = build_embedded_ai_job_scheduler(
        db,
        job.id,
        settings=settings,
        llm_client=llm_client,
    )
    if schedule_fn is not None:
        schedule_fn()


def _resolve_job_strategies(req: Any) -> list[Any]:
    if req.strategies is not None:
        return list(dict.fromkeys(req.strategies))
    return (
        list(ALL_CASE_STRATEGIES)
        if req.coverage_level == "exhaustive"
        else list(DEFAULT_CASE_STRATEGIES)
    )


def _assert_project_endpoints(db: Session, project_id: int, endpoint_ids: Sequence[int]) -> None:
    rows = list(db.scalars(select(ApiEndpoint).where(ApiEndpoint.id.in_(set(endpoint_ids)))).all())
    by_id = {ep.id: ep for ep in rows}
    for eid in endpoint_ids:
        ep = by_id.get(eid)
        if ep is None or ep.project_id != project_id:
            raise AiJobResourceNotFoundError(f"Endpoint {eid} not found in project {project_id}")


def _persist_and_schedule_job(
    db: Session,
    *,
    project_id: int,
    created_by: int | None,
    job_type: str,
    title: str,
    request_payload: dict[str, Any],
    settings: Settings,
    llm_client: LLMClient | None,
    stage_message: str = "排队等待执行",
    progress_total: int = 1,
    result_summary: dict[str, Any] | None = None,
    auto_schedule: bool = True,
) -> AiGenerationJob:
    job = AiGenerationJob(
        project_id=project_id,
        created_by=created_by,
        job_type=job_type,
        title=title[:255],
        status="pending",
        current_stage="queued",
        stage_message=stage_message,
        progress_completed=0,
        progress_total=progress_total,
        request_payload=request_payload,
        result_summary={} if result_summary is None else result_summary,
    )
    db.add(job)
    db.commit()
    db.refresh(job)
    if auto_schedule:
        _schedule_embedded_job(db, job, settings=settings, llm_client=llm_client)
    return job


def submit_endpoint_generation_job(
    db: Session,
    endpoint: ApiEndpoint,
    req: GenerateCasesRequest,
    *,
    created_by: int | None = None,
    settings: Settings | None = None,
    llm_client: LLMClient | None = None,
    auto_schedule: bool = True,
) -> AiGenerationJob:
    """提交单接口异步 AI 用例生成任务，立即持久化并返回 pending 状态记录。"""
    active_settings = settings or get_settings()
    _validate_common_submit_preconditions(
        db, project_id=endpoint.project_id, env_id=req.env_id,
        llm_config_id=req.llm_config_id, settings=active_settings,
        default_auth_profile=req.default_auth_profile,
    )
    level_label = _LEVEL_LABELS.get(req.coverage_level, req.coverage_level)
    return _persist_and_schedule_job(
        db,
        project_id=endpoint.project_id,
        created_by=created_by,
        job_type="endpoint",
        title=f"{endpoint.method.upper()} {endpoint.path}（{level_label}）",
        request_payload={
            "endpoint_id": endpoint.id,
            "strategies": _resolve_job_strategies(req),
            "available_vars": list(req.available_vars),
            "coverage_level": req.coverage_level,
            "max_cases": req.max_cases,
            "use_ddt_matrix": req.use_ddt_matrix,
            "load_profile": req.load_profile.model_dump() if req.load_profile else None,
            "business_rules": list(req.business_rules),
            "role_matrix": list(req.role_matrix),
            "env_id": req.env_id,
            "default_auth_profile": req.default_auth_profile,
            "probe": req.probe,
            "probe_unsafe_methods": req.probe_unsafe_methods,
            "llm_config_id": req.llm_config_id,
            "save": req.save,
        },
        settings=active_settings,
        llm_client=llm_client,
        auto_schedule=auto_schedule,
    )


def submit_flow_generation_job(
    db: Session,
    project_id: int,
    req: GenerateFlowRequest,
    *,
    created_by: int | None = None,
    settings: Settings | None = None,
    llm_client: LLMClient | None = None,
    auto_schedule: bool = True,
) -> AiGenerationJob:
    """提交多接口串联场景流异步 AI 生成任务。"""
    active_settings = settings or get_settings()
    _validate_common_submit_preconditions(
        db, project_id=project_id, env_id=req.env_id,
        llm_config_id=req.llm_config_id, settings=active_settings,
    )
    _assert_project_endpoints(db, project_id, req.endpoint_ids)
    return _persist_and_schedule_job(
        db,
        project_id=project_id,
        created_by=created_by,
        job_type="flow",
        title=f"串联流生成（{req.flow_mode} · {len(req.endpoint_ids)} 个步骤）",
        request_payload={
            "endpoint_ids": list(req.endpoint_ids),
            "scenario": req.scenario,
            "flow_mode": req.flow_mode,
            "auto_order": req.auto_order,
            "include_defect_probes": req.include_defect_probes,
            "max_cases": req.max_cases,
            "business_rules": list(req.business_rules),
            "role_matrix": list(req.role_matrix),
            "env_id": req.env_id,
            "probe": req.probe,
            "probe_unsafe_methods": req.probe_unsafe_methods,
            "llm_config_id": req.llm_config_id,
            "save": req.save,
            "create_suite": req.create_suite,
            "suite_name": req.suite_name,
        },
        settings=active_settings,
        llm_client=llm_client,
        auto_schedule=auto_schedule,
    )


def submit_batch_endpoints_generation_job(
    db: Session,
    project_id: int,
    req: BatchGenerateEndpointsRequest,
    *,
    created_by: int | None = None,
    settings: Settings | None = None,
    llm_client: LLMClient | None = None,
    auto_schedule: bool = True,
) -> AiGenerationJob:
    """提交多选接口受控并发异步批量生成任务。"""
    active_settings = settings or get_settings()
    deduped_ids = list(dict.fromkeys(req.endpoint_ids))
    max_eps = max(1, int(active_settings.ai_batch_max_endpoints))
    if not deduped_ids:
        raise AiJobValidationError("endpoint_ids must not be empty")
    if len(deduped_ids) > max_eps:
        raise AiJobValidationError(
            f"Batch size {len(deduped_ids)} exceeds max allowed endpoints ({max_eps})"
        )
    _validate_common_submit_preconditions(
        db, project_id=project_id, env_id=req.env_id,
        llm_config_id=req.llm_config_id, settings=active_settings,
        default_auth_profile=req.default_auth_profile,
    )
    _assert_project_endpoints(db, project_id, deduped_ids)
    cap_conc = max(1, int(active_settings.ai_batch_endpoint_concurrency))
    effective_concurrency = min(req.concurrency or cap_conc, cap_conc)
    level_label = _LEVEL_LABELS.get(req.coverage_level, req.coverage_level)
    return _persist_and_schedule_job(
        db,
        project_id=project_id,
        created_by=created_by,
        job_type="batch_endpoints",
        title=f"批量生成 {len(deduped_ids)} 个接口（{level_label}）",
        stage_message=(
            f"排队等待执行（共 {len(deduped_ids)} 个接口，并发上限 {effective_concurrency}）"
        ),
        progress_total=len(deduped_ids),
        request_payload={
            "endpoint_ids": deduped_ids,
            "strategies": _resolve_job_strategies(req),
            "available_vars": list(req.available_vars),
            "coverage_level": req.coverage_level,
            "max_cases": req.max_cases,
            "use_ddt_matrix": req.use_ddt_matrix,
            "load_profile": req.load_profile.model_dump() if req.load_profile else None,
            "business_rules": list(req.business_rules),
            "role_matrix": list(req.role_matrix),
            "env_id": req.env_id,
            "default_auth_profile": req.default_auth_profile,
            "probe": req.probe,
            "probe_unsafe_methods": req.probe_unsafe_methods,
            "llm_config_id": req.llm_config_id,
            "save": req.save,
            "concurrency": effective_concurrency,
            "create_suite": req.create_suite,
            "suite_name": req.suite_name,
        },
        settings=active_settings,
        llm_client=llm_client,
        auto_schedule=auto_schedule,
    )


def submit_repair_proposal_job(
    db: Session,
    *,
    case_result_id: int,
    project_id: int,
    llm_config_id: int | None = None,
    created_by: int | None = None,
    settings: Settings | None = None,
    llm_client: LLMClient | None = None,
    auto_schedule: bool = True,
) -> AiGenerationJob:
    """异步提交单条失败用例结果的受控自愈提案生成任务（前置拦截 real_bug 并按 crid 去重防并发）。"""
    active_settings = settings or get_settings()
    case_result = db.get(CaseResult, case_result_id)
    if case_result is None:
        raise RepairNotFoundError(f"Case result {case_result_id} not found")
    if case_result.status not in {"failed", "error"}:
        raise RepairNotAllowedError(
            f"Case result {case_result_id} status is '{case_result.status}'; "
            "only failed/error can be repaired"
        )
    if case_result.case_id is None:
        raise RepairNotAllowedError(
            f"Case result {case_result_id} is not linked to a persisted TestCase"
        )
    test_case = db.get(TestCase, case_result.case_id)
    if test_case is None:
        raise RepairNotFoundError(f"Linked test case {case_result.case_id} not found")

    category = (case_result.diagnosis_category or "").strip()
    if not category and case_result.ai_diagnosis:
        try:
            parsed_diag = json.loads(case_result.ai_diagnosis)
            if isinstance(parsed_diag, dict) and isinstance(parsed_diag.get("category"), str):
                category = parsed_diag["category"].strip()
        except json.JSONDecodeError:
            category = ""
    if not category:
        raise RepairNotAllowedError(
            f"Case result {case_result_id} has not been diagnosed yet; run AI diagnosis first"
        )
    if category in NON_REPAIRABLE_CATEGORIES or category not in REPAIRABLE_CATEGORIES:
        raise RepairNotAllowedError(
            f"Auto-repair is forbidden for diagnosis category '{category}'. "
            "Only outdated_case, contract_change, or invalid_test_data may generate repair patches."
        )

    _validate_common_submit_preconditions(
        db,
        project_id=project_id,
        env_id=None,
        llm_config_id=llm_config_id,
        settings=active_settings,
    )

    coord = get_coordinator(active_settings)
    dedup_lock_key = f"ai_job:submit:repair:{case_result_id}"
    lock_token = coord.acquire_lock(dedup_lock_key, ttl_seconds=5)
    if lock_token is None:
        raise AiJobConflictError(
            f"Case result {case_result_id} repair proposal submission is already in progress"
        )
    try:
        existing_active = db.scalars(
            select(AiGenerationJob).where(
                AiGenerationJob.project_id == project_id,
                AiGenerationJob.job_type == "repair_proposal",
                AiGenerationJob.status.in_(_ACTIVE_AI_JOB_STATUSES),
            )
        ).all()
        for active_job in existing_active:
            req_payload = active_job.request_payload or {}
            if int(req_payload.get("case_result_id") or 0) == int(case_result_id):
                raise AiJobConflictError(
                    f"Case result {case_result_id} already has an active repair_proposal "
                    f"job #{active_job.id}"
                )

        case_label = (test_case.case_code or f"#{test_case.id}").strip()
        return _persist_and_schedule_job(
            db,
            project_id=project_id,
            created_by=created_by,
            job_type="repair_proposal",
            title=f"AI 自愈提案 {case_label}（CR #{case_result_id}）",
            stage_message="排队等待生成受控修复提案",
            progress_total=1,
            request_payload={
                "case_result_id": int(case_result_id),
                "case_id": int(test_case.id),
                "diagnosis_category": category,
                "llm_config_id": llm_config_id,
                "user_id": created_by,
            },
            result_summary={
                "case_result_id": int(case_result_id),
                "case_id": int(test_case.id),
                "proposal_id": None,
                "diagnosis_category": category,
            },
            settings=active_settings,
            llm_client=llm_client,
            auto_schedule=auto_schedule,
        )
    finally:
        with suppress(Exception):
            coord.release_lock(dedup_lock_key, lock_token)


def submit_diagnose_run_job(
    db: Session,
    *,
    run_id: int,
    project_id: int,
    llm_config_id: int | None = None,
    force: bool = False,
    created_by: int | None = None,
    settings: Settings | None = None,
    llm_client: LLMClient | None = None,
    auto_schedule: bool = True,
) -> AiGenerationJob:
    """提交运行批次失败用例的异步批量 AI 根因诊断任务（同 run_id 活跃去重）。"""
    active_settings = settings or get_settings()
    test_run = db.get(TestRun, run_id)
    if test_run is None:
        raise AiJobResourceNotFoundError(f"Test run {run_id} not found")
    if test_run.status in {"pending", "running"}:
        raise AiJobValidationError(
            f"Test run {run_id} is still {test_run.status}; wait until it finishes"
        )

    _validate_common_submit_preconditions(
        db,
        project_id=project_id,
        env_id=None,
        llm_config_id=llm_config_id,
        settings=active_settings,
    )

    existing_active = db.scalars(
        select(AiGenerationJob).where(
            AiGenerationJob.project_id == project_id,
            AiGenerationJob.job_type == "diagnose_run",
            AiGenerationJob.status.in_(_ACTIVE_AI_JOB_STATUSES),
        )
    ).all()
    for active_job in existing_active:
        req_payload = active_job.request_payload or {}
        if int(req_payload.get("run_id") or 0) == int(run_id):
            raise AiJobConflictError(
                f"Run {run_id} already has an active diagnose_run job #{active_job.id}"
            )

    failed_stmt = select(CaseResult.id, CaseResult.ai_diagnosis).where(
        CaseResult.run_id == run_id,
        CaseResult.status.in_(("failed", "error")),
    )
    failed_rows = db.execute(failed_stmt).all()
    if force:
        target_ids = [int(r[0]) for r in failed_rows]
    else:
        target_ids = [int(r[0]) for r in failed_rows if not (r[1] and str(r[1]).strip())]
    if not target_ids:
        raise AiJobValidationError(
            f"Test run {run_id} has no failed/error case results pending diagnosis"
        )

    return _persist_and_schedule_job(
        db,
        project_id=project_id,
        created_by=created_by,
        job_type="diagnose_run",
        title=f"批量诊断 Run #{run_id}（{len(target_ids)} 条失败用例）",
        stage_message="排队等待执行批量根因诊断",
        progress_total=len(target_ids),
        request_payload={
            "run_id": int(run_id),
            "llm_config_id": llm_config_id,
            "force": bool(force),
            "target_case_result_ids": target_ids,
            "user_id": created_by,
        },
        result_summary={
            "run_id": int(run_id),
            "diagnosed_count": 0,
            "failed_count": 0,
            "items": [],
        },
        settings=active_settings,
        llm_client=llm_client,
        auto_schedule=auto_schedule,
    )
