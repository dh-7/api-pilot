"""AI 异步任务提交器：前置校验、持久化调度与五类提交函数。"""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from typing import Any

from sqlalchemy import func, select, text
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

_SUBMIT_LOCK_TTL_SECONDS = 35
_SUBMIT_LOCK_WAIT_SECONDS = 2.0
_SUBMIT_LOCK_BACKOFF_START_SECONDS = 0.05
_SUBMIT_LOCK_BACKOFF_MAX_SECONDS = 0.25


def _assert_project_active_job_limit(
    db: Session,
    *,
    project_id: int,
    settings: Settings,
) -> None:
    """在项目提交锁内校验活跃任务上限，防止并发提交击穿上限。"""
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


def _submit_advisory_lock_key(project_id: int) -> str:
    return f"apipilot:ai_job_submit:{project_id}"


def _acquire_pg_submit_xact_lock(db: Session, project_id: int) -> None:
    """PostgreSQL 方言下获取事务级提交咨询锁，兜底分布式锁过期后的跨节点互斥。"""
    get_bind = getattr(db, "get_bind", None)
    bind = get_bind() if callable(get_bind) else getattr(db, "bind", None)
    dialect = getattr(bind, "dialect", None)
    if getattr(dialect, "name", "") != "postgresql":
        return
    digest = hashlib.sha256(_submit_advisory_lock_key(project_id).encode("utf-8")).digest()
    lock_id = int.from_bytes(digest[:8], "big", signed=True)
    db.execute(
        text("SELECT pg_advisory_xact_lock(:lock_id)"),
        {"lock_id": lock_id},
    )


@dataclass(frozen=True, slots=True)
class _SubmitLockGuard:
    """持有中的提交锁令牌，供持久化提交前复核协调器租约仍有效。"""

    coord: Any
    lock_key: str
    token: str

    def verify(self) -> bool:
        try:
            return bool(self.coord.is_lock_held(self.lock_key, self.token))
        except Exception:
            return False


@contextmanager
def _project_submit_lock(
    project_id: int,
    settings: Settings,
    db: Session | None = None,
) -> Iterator[_SubmitLockGuard]:
    """项目级提交互斥锁：串行化活跃上限检查、去重查询与持久化提交。"""
    coord = get_coordinator(settings)
    lock_key = f"ai_job:submit:project:{project_id}"
    deadline = time.monotonic() + _SUBMIT_LOCK_WAIT_SECONDS
    backoff = _SUBMIT_LOCK_BACKOFF_START_SECONDS
    token: str | None = None
    while token is None:
        try:
            token = coord.acquire_lock(
                lock_key,
                ttl_seconds=_SUBMIT_LOCK_TTL_SECONDS,
                raise_on_error=True,
            )
        except Exception as exc:
            raise AiJobConflictError(
                f"Project {project_id} submission lock unavailable; please retry later"
            ) from exc
        if token is not None:
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise AiJobConflictError(
                f"Timed out waiting for project {project_id} submission lock"
            )
        time.sleep(min(backoff, remaining))
        backoff = min(backoff * 2, _SUBMIT_LOCK_BACKOFF_MAX_SECONDS)
    if token is None:  # pragma: no cover - 循环退出条件保证非空，供类型收窄
        raise AiJobConflictError(f"Project {project_id} submission lock unavailable")
    guard = _SubmitLockGuard(coord=coord, lock_key=lock_key, token=token)
    try:
        if db is not None:
            _acquire_pg_submit_xact_lock(db, project_id)
        yield guard
    except BaseException:
        if db is not None:
            in_tx = getattr(db, "in_transaction", None)
            if callable(in_tx):
                with suppress(Exception):
                    if in_tx():
                        db.rollback()
        raise
    finally:
        with suppress(Exception):
            coord.release_lock(lock_key, token)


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

    _assert_project_active_job_limit(db, project_id=project_id, settings=settings)

    check_daily_token_quota(db, project_id=project_id, settings=settings)


async def _clear_remote_cancel_signal(settings: Settings, job_id: int) -> None:
    """任务句柄兜底清理时非阻塞清除远端取消信号，避免残留键阻塞后续同 ID 任务。"""
    with suppress(Exception):
        coord = get_coordinator(settings)
        await asyncio.to_thread(coord.clear_ai_job_cancel_signal, job_id)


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

        def _cleanup_after_task(done: asyncio.Task[None]) -> None:
            _background_ai_tasks.discard(done)
            # 幂等保底：仅当注册表仍指向本句柄时移除，防协程未启动即取消导致句柄泄漏
            if _active_ai_jobs.get(job_id) is handle:
                _active_ai_jobs.pop(job_id, None)
            with suppress(Exception):
                cleanup_task = asyncio.get_running_loop().create_task(
                    _clear_remote_cancel_signal(settings, job_id)
                )
                _background_ai_tasks.add(cleanup_task)
                cleanup_task.add_done_callback(_background_ai_tasks.discard)

        task.add_done_callback(_cleanup_after_task)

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
    verify_lock: Callable[[], bool] | None = None,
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
    if verify_lock is not None:
        lock_valid = False
        try:
            lock_valid = bool(verify_lock())
        except Exception:
            lock_valid = False
        if not lock_valid:
            db.rollback()
            raise AiJobConflictError(
                f"Project {project_id} submission lock lost before commit; please retry"
            )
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
    with _project_submit_lock(endpoint.project_id, active_settings, db) as submit_lock:
        _assert_project_active_job_limit(
            db, project_id=endpoint.project_id, settings=active_settings
        )
        job = _persist_and_schedule_job(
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
            auto_schedule=False,
            verify_lock=submit_lock.verify,
        )
    if auto_schedule:
        _schedule_embedded_job(db, job, settings=active_settings, llm_client=llm_client)
    return job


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
    unique_ids = list(dict.fromkeys(req.endpoint_ids))
    max_eps = max(1, int(active_settings.ai_batch_max_endpoints))
    if not unique_ids:
        raise AiJobValidationError("endpoint_ids must not be empty")
    if len(unique_ids) > max_eps:
        raise AiJobValidationError(
            f"Flow step count {len(unique_ids)} exceeds max allowed endpoints ({max_eps})"
        )
    _validate_common_submit_preconditions(
        db, project_id=project_id, env_id=req.env_id,
        llm_config_id=req.llm_config_id, settings=active_settings,
    )
    _assert_project_endpoints(db, project_id, unique_ids)
    with _project_submit_lock(project_id, active_settings, db) as submit_lock:
        _assert_project_active_job_limit(
            db, project_id=project_id, settings=active_settings
        )
        job = _persist_and_schedule_job(
            db,
            project_id=project_id,
            created_by=created_by,
            job_type="flow",
            title=f"串联流生成（{req.flow_mode} · {len(unique_ids)} 个步骤）",
            request_payload={
                "endpoint_ids": unique_ids,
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
            auto_schedule=False,
            verify_lock=submit_lock.verify,
        )
    if auto_schedule:
        _schedule_embedded_job(db, job, settings=active_settings, llm_client=llm_client)
    return job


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
    with _project_submit_lock(project_id, active_settings, db) as submit_lock:
        _assert_project_active_job_limit(
            db, project_id=project_id, settings=active_settings
        )
        job = _persist_and_schedule_job(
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
            auto_schedule=False,
            verify_lock=submit_lock.verify,
        )
    if auto_schedule:
        _schedule_embedded_job(db, job, settings=active_settings, llm_client=llm_client)
    return job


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

    with _project_submit_lock(project_id, active_settings, db) as submit_lock:
        _assert_project_active_job_limit(
            db, project_id=project_id, settings=active_settings
        )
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
        job = _persist_and_schedule_job(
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
            auto_schedule=False,
            verify_lock=submit_lock.verify,
        )
    if auto_schedule:
        _schedule_embedded_job(db, job, settings=active_settings, llm_client=llm_client)
    return job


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

    with _project_submit_lock(project_id, active_settings, db) as submit_lock:
        _assert_project_active_job_limit(
            db, project_id=project_id, settings=active_settings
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

        job = _persist_and_schedule_job(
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
            auto_schedule=False,
            verify_lock=submit_lock.verify,
        )
    if auto_schedule:
        _schedule_embedded_job(db, job, settings=active_settings, llm_client=llm_client)
    return job
