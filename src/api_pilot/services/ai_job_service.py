"""持久化异步 AI 用例生成任务调度服务：Embedded/Worker 双模式、并发槽位、心跳租约与即时取消。"""

from __future__ import annotations

import asyncio
import logging
import weakref
from collections.abc import Sequence
from contextlib import AbstractAsyncContextManager, nullcontext, suppress
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import case, func, or_, select, update
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.async_utils import LoopSemaphoreCache, claim_next_pending_row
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
    TestSuite,
)
from api_pilot.models.base import utc_now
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
    diagnose_case_result,
)
from api_pilot.services.ai_generator import (
    generate_flow_for_endpoints,
    generate_test_cases_for_endpoint,
)
from api_pilot.services.ai_repairer import (
    RepairNotAllowedError,
    RepairNotFoundError,
    generate_repair_proposal,
)
from api_pilot.services.case_storage import resolve_cases_dir
from api_pilot.services.portable_yaml import sync_project_suites_yaml
from api_pilot.services.runner_service import _db_time

logger = logging.getLogger(__name__)

_TERMINAL_AI_JOB_STATUSES = frozenset(
    {"completed", "partial_completed", "failed", "cancelled", "interrupted"}
)
_ACTIVE_AI_JOB_STATUSES = ("pending", "running")
_LEVEL_LABELS: dict[str, str] = {
    "fast": "精简生成",
    "standard": "标准生成",
    "exhaustive": "全维度生成",
}


class AiJobNotFoundError(LookupError):
    """目标 AI 生成任务不存在。"""


class AiJobResourceNotFoundError(LookupError):
    """关联的接口、环境或 LLM 配置不存在或跨项目越权。"""


class AiJobValidationError(ValueError):
    """请求参数违反业务约束（如空接口列表或超出单次批量上限）。"""


class AiJobAuthProfileError(ValueError):
    """显式传入的 default_auth_profile 非法或缺少关联环境。"""


class AiJobActiveLimitError(RuntimeError):
    """单项目活跃异步任务数已达上限。"""


class AiJobConflictError(RuntimeError):
    """同一目标已存在活跃异步 AI 任务，拒绝重复提交。"""


class AiJobCancelConflictError(ValueError):
    """任务已处于终态，不允许取消。"""


@dataclass(slots=True)
class _ActiveAiJobHandle:
    """进程内异步 AI 任务句柄，支持排队取消、运行中协程即时中断与优雅停机区分。"""

    job_id: int
    cancel_requested: bool = False
    shutdown_requested: bool = False
    cancel_event: asyncio.Event | None = None
    outer_task: asyncio.Task[None] | None = None
    work_task: asyncio.Task[Any] | None = None

    def request_cancel(self) -> None:
        self.cancel_requested = True
        if self.cancel_event is not None:
            self.cancel_event.set()
        if self.work_task is not None and not self.work_task.done():
            self.work_task.cancel()
        elif self.outer_task is not None and not self.outer_task.done() and self.work_task is None:
            self.outer_task.cancel()

    def request_shutdown(self) -> None:
        # 仅标记停机中断，严禁置位 cancel_requested，避免优雅停机被误落盘为 cancelled
        self.shutdown_requested = True


_active_ai_jobs: dict[int, _ActiveAiJobHandle] = {}
_background_ai_tasks: set[asyncio.Task[None]] = set()

_ai_job_semaphores = LoopSemaphoreCache()
_loop_persist_locks: weakref.WeakKeyDictionary[
    asyncio.AbstractEventLoop,
    dict[int, asyncio.Lock],
] = weakref.WeakKeyDictionary()


def _get_ai_job_semaphore(max_concurrent_jobs: int) -> asyncio.Semaphore:
    return _ai_job_semaphores.get(max_concurrent_jobs)


class _DistributedProjectPersistLock:
    """进程内 asyncio.Lock + CoordinatorBackend 分布式锁组合互斥，防多 Worker 并发落库冲突。"""

    def __init__(self, project_id: int, settings: Settings | None = None) -> None:
        self._project_id = project_id
        self._settings = settings
        self._local_lock = _get_project_persist_lock(project_id)
        self._dist_token: str | None = None
        self._lock_key = f"ai_job:persist:project:{project_id}"

    async def __aenter__(self) -> None:
        await self._local_lock.acquire()
        coord = get_coordinator(self._settings)
        try:
            for _ in range(120):
                tok = await asyncio.to_thread(
                    coord.acquire_lock,
                    self._lock_key,
                    ttl_seconds=60,
                )
                if tok is not None:
                    self._dist_token = tok
                    return
                await asyncio.sleep(0.1)
            # 极端竞争兜底：仍保持进程内锁并记录告警，避免永久卡死
            logger.warning(
                "Timed out waiting for distributed persist lock %s; proceeding with local lock",
                self._lock_key,
            )
        except BaseException:
            self._local_lock.release()
            raise

    async def __aexit__(self, *_exc: object) -> None:
        token = self._dist_token
        self._dist_token = None
        try:
            if token is not None:
                coord = get_coordinator(self._settings)
                with suppress(Exception):
                    await asyncio.to_thread(coord.release_lock, self._lock_key, token)
        finally:
            self._local_lock.release()


def _get_project_persist_lock(project_id: int) -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    locks = _loop_persist_locks.get(loop)
    if locks is None:
        locks = {}
        _loop_persist_locks[loop] = locks
    lock = locks.get(project_id)
    if lock is None:
        lock = asyncio.Lock()
        locks[project_id] = lock
    return lock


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


def _schedule_embedded_job(
    db: Session,
    job: AiGenerationJob,
    *,
    settings: Settings,
    llm_client: LLMClient | None,
) -> None:
    if settings.run_dispatch_mode == "worker":
        return

    session_factory = session_factory_from_db(db)
    handle = _ActiveAiJobHandle(job_id=job.id, cancel_event=asyncio.Event())
    _active_ai_jobs[job.id] = handle
    task = asyncio.create_task(
        execute_ai_generation_job(
            session_factory,
            job.id,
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
    )


def submit_flow_generation_job(
    db: Session,
    project_id: int,
    req: GenerateFlowRequest,
    *,
    created_by: int | None = None,
    settings: Settings | None = None,
    llm_client: LLMClient | None = None,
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
    )


def submit_batch_endpoints_generation_job(
    db: Session,
    project_id: int,
    req: BatchGenerateEndpointsRequest,
    *,
    created_by: int | None = None,
    settings: Settings | None = None,
    llm_client: LLMClient | None = None,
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
    )


def claim_next_pending_ai_job(
    session_factory: sessionmaker[Session],
    *,
    worker_id: str,
    lease_seconds: int = 90,
) -> int | None:
    """原子抢占一条待执行 AI 生成任务（PostgreSQL SKIP LOCKED / SQLite 条件 UPDATE）。"""
    return claim_next_pending_row(
        session_factory,
        AiGenerationJob,
        worker_id=worker_id,
        lease_seconds=lease_seconds,
        min_lease_seconds=15,
        now=utc_now(),
        db_time_fn=_db_time,
        touch_updated_at=True,
    )


def _load_job_snapshot(
    session_factory: sessionmaker[Session],
    job_id: int,
) -> tuple[int, str, dict[str, Any], str] | None:
    with session_factory() as session:
        job = session.get(AiGenerationJob, job_id)
        if job is None:
            return None
        return (
            int(job.project_id),
            str(job.job_type),
            dict(job.request_payload or {}),
            str(job.status),
        )


def _mark_ai_job_running(
    session_factory: sessionmaker[Session],
    job_id: int,
    *,
    worker_id: str,
    lease_seconds: int,
) -> bool:
    """使用条件原子 UPDATE 将 AI 任务转为 running，防止覆盖并发取消/终态。"""
    now = utc_now()
    lease_exp = now + timedelta(seconds=max(15, int(lease_seconds)))
    with session_factory() as session:
        db_now = _db_time(session, now)
        db_lease = _db_time(session, lease_exp)
        upd = session.execute(
            update(AiGenerationJob)
            .where(
                AiGenerationJob.id == job_id,
                AiGenerationJob.status.notin_(tuple(_TERMINAL_AI_JOB_STATUSES)),
                AiGenerationJob.cancel_requested_at.is_(None),
                or_(
                    AiGenerationJob.worker_id.is_(None),
                    AiGenerationJob.worker_id == "",
                    AiGenerationJob.worker_id == worker_id,
                ),
            )
            .values(
                status="running",
                worker_id=case(
                    (
                        or_(
                            AiGenerationJob.worker_id.is_(None),
                            AiGenerationJob.worker_id == "",
                        ),
                        worker_id,
                    ),
                    else_=AiGenerationJob.worker_id,
                ),
                claimed_at=func.coalesce(AiGenerationJob.claimed_at, db_now),
                started_at=func.coalesce(AiGenerationJob.started_at, db_now),
                heartbeat_at=db_now,
                lease_expires_at=db_lease,
                updated_at=db_now,
            )
            .execution_options(synchronize_session=False)
        )
        session.commit()
        return int(getattr(upd, "rowcount", 0) or 0) == 1


def _renew_ai_job_lease(
    session_factory: sessionmaker[Session],
    job_id: int,
    *,
    worker_id: str | None = None,
    lease_seconds: int,
) -> bool:
    """原子条件续约 AI 任务租约，若已取消、终态或被其他 Worker 接管则返回 False。"""
    now = utc_now()
    lease_exp = now + timedelta(seconds=max(15, int(lease_seconds)))
    with session_factory() as session:
        db_now = _db_time(session, now)
        db_lease = _db_time(session, lease_exp)
        conds: list[Any] = [
            AiGenerationJob.id == job_id,
            AiGenerationJob.status.notin_(tuple(_TERMINAL_AI_JOB_STATUSES)),
            AiGenerationJob.cancel_requested_at.is_(None),
        ]
        if worker_id:
            conds.append(
                or_(
                    AiGenerationJob.worker_id.is_(None),
                    AiGenerationJob.worker_id == "",
                    AiGenerationJob.worker_id == worker_id,
                )
            )
        upd = session.execute(
            update(AiGenerationJob)
            .where(*conds)
            .values(
                heartbeat_at=db_now,
                lease_expires_at=db_lease,
                updated_at=db_now,
            )
            .execution_options(synchronize_session=False)
        )
        session.commit()
        return int(getattr(upd, "rowcount", 0) or 0) == 1


def _update_ai_job_stage(
    session_factory: sessionmaker[Session],
    job_id: int,
    *,
    stage: str,
    message: str,
) -> None:
    now = utc_now()
    with session_factory() as session:
        db_now = _db_time(session, now)
        session.execute(
            update(AiGenerationJob)
            .where(
                AiGenerationJob.id == job_id,
                AiGenerationJob.status == "running",
            )
            .values(
                current_stage=stage,
                stage_message=message[:500],
                updated_at=db_now,
            )
            .execution_options(synchronize_session=False)
        )
        session.commit()


def _finalize_ai_job(
    session_factory: sessionmaker[Session],
    job_id: int,
    *,
    status: str,
    stage: str = "done",
    stage_message: str,
    progress_completed: int | None = None,
    result_summary: dict[str, Any] | None = None,
    error_msg: str | None = None,
    expected_worker_id: str | None = None,
) -> bool:
    now = utc_now()
    with session_factory() as session:
        db_now = _db_time(session, now)
        conds: list[Any] = [
            AiGenerationJob.id == job_id,
            AiGenerationJob.status.notin_(tuple(_TERMINAL_AI_JOB_STATUSES)),
        ]
        if expected_worker_id:
            conds.append(
                or_(
                    AiGenerationJob.worker_id.is_(None),
                    AiGenerationJob.worker_id == "",
                    AiGenerationJob.worker_id == expected_worker_id,
                )
            )
        values: dict[str, Any] = {
            "started_at": func.coalesce(AiGenerationJob.started_at, db_now),
            "status": status,
            "current_stage": stage,
            "stage_message": stage_message[:500],
            "error_msg": error_msg[:2000] if isinstance(error_msg, str) else error_msg,
            "lease_expires_at": None,
            "finished_at": func.coalesce(AiGenerationJob.finished_at, db_now),
            "updated_at": db_now,
        }
        if progress_completed is not None:
            values["progress_completed"] = progress_completed
        if result_summary is not None:
            values["result_summary"] = result_summary
        upd = session.execute(
            update(AiGenerationJob)
            .where(*conds)
            .values(**values)
            .execution_options(synchronize_session=False)
        )
        session.commit()
        won = int(getattr(upd, "rowcount", 0) or 0) == 1
        if not won:
            logger.warning(
                "Skipping terminal update for AI job %s (already terminal or owned by another)",
                job_id,
            )
        return won


def submit_repair_proposal_job(
    db: Session,
    *,
    case_result_id: int,
    project_id: int,
    llm_config_id: int | None = None,
    created_by: int | None = None,
    settings: Settings | None = None,
    llm_client: LLMClient | None = None,
) -> AiGenerationJob:
    """异步提交单条失败用例结果的受控自愈提案生成任务（前置拦截 real_bug 并按 crid 去重防并发）。"""
    import json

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
    )


def _build_diagnose_summary_dict(
    *,
    run_id: int,
    items: list[dict[str, Any]],
) -> dict[str, Any]:
    diagnosed_count = sum(1 for item in items if item.get("status") == "completed")
    failed_count = sum(1 for item in items if item.get("status") == "failed")
    return {
        "run_id": int(run_id),
        "diagnosed_count": diagnosed_count,
        "failed_count": failed_count,
        "total_targets": len(items),
        "items": items,
    }


def _flush_diagnose_progress(
    session_factory: sessionmaker[Session],
    job_id: int,
    *,
    run_id: int,
    completed_items: list[dict[str, Any]],
    total: int,
    stage_message: str | None = None,
    expected_worker_id: str | None = None,
) -> None:
    now = utc_now()
    summary = _build_diagnose_summary_dict(run_id=run_id, items=completed_items)
    with session_factory() as session:
        job = session.get(AiGenerationJob, job_id)
        if job is None or job.status in _TERMINAL_AI_JOB_STATUSES:
            return
        if expected_worker_id and job.worker_id and job.worker_id != expected_worker_id:
            return
        db_now = _db_time(session, now)
        job.progress_completed = len(completed_items)
        job.progress_total = total
        job.current_stage = "diagnosing"
        job.result_summary = summary
        if stage_message:
            job.stage_message = stage_message[:500]
        job.updated_at = db_now
        session.commit()


def _flush_batch_progress(
    session_factory: sessionmaker[Session],
    job_id: int,
    completed_items: list[dict[str, Any]],
    *,
    total: int,
    stage_message: str | None = None,
    expected_worker_id: str | None = None,
) -> None:
    now = utc_now()
    saved_ids: list[int] = []
    total_cases = 0
    for item in completed_items:
        saved_ids.extend(int(x) for x in (item.get("saved_case_ids") or []))
        total_cases += int(item.get("cases_count") or 0)

    summary = {
        "total_cases": total_cases,
        "saved_case_ids": saved_ids,
        "items": completed_items,
    }
    with session_factory() as session:
        job = session.get(AiGenerationJob, job_id)
        if job is None or job.status in _TERMINAL_AI_JOB_STATUSES:
            return
        if expected_worker_id and job.worker_id and job.worker_id != expected_worker_id:
            return
        db_now = _db_time(session, now)
        job.progress_completed = len(completed_items)
        job.progress_total = total
        job.result_summary = summary
        if stage_message:
            job.stage_message = stage_message[:500]
        job.updated_at = db_now
        session.commit()


def _build_batch_summary_dict(
    items: Sequence[dict[str, Any]],
    *,
    suite_id: int | None = None,
    llm_mode: str | None = None,
    llm_provider: str | None = None,
    llm_model: str | None = None,
    dropped_cases: Sequence[dict[str, Any]] = (),
    quality_warnings: Sequence[dict[str, Any]] = (),
    probe_observations: Sequence[dict[str, Any]] = (),
    preview_specs: Sequence[dict[str, Any]] = (),
) -> dict[str, Any]:
    saved_case_ids: list[int] = []
    total_cases = 0
    for item in items:
        saved_case_ids.extend(int(x) for x in (item.get("saved_case_ids") or []))
        total_cases += int(item.get("cases_count") or 0)
    summary: dict[str, Any] = {
        "total_cases": total_cases,
        "saved_case_ids": saved_case_ids,
        "suite_id": suite_id,
        "llm_mode": llm_mode,
        "llm_provider": llm_provider,
        "llm_model": llm_model,
        "dropped_cases": list(dropped_cases),
        "quality_warnings": list(quality_warnings),
        "probe_observations": list(probe_observations),
        "items": list(items),
    }
    if preview_specs:
        summary["preview_specs"] = list(preview_specs)
    return summary


def _load_project_endpoints_ordered(
    session_factory: sessionmaker[Session],
    project_id: int,
    ep_ids: list[int],
) -> list[ApiEndpoint]:
    """按指定 ID 顺序批量读取并校验项目归属后脱离会话返回。"""
    with session_factory() as db:
        rows = list(db.scalars(select(ApiEndpoint).where(ApiEndpoint.id.in_(set(ep_ids)))).all())
        by_id = {ep.id: ep for ep in rows}
        ordered: list[ApiEndpoint] = []
        for eid in ep_ids:
            ep = by_id.get(eid)
            if ep is None or ep.project_id != project_id:
                raise AiJobResourceNotFoundError(
                    f"Endpoint {eid} not found in project {project_id}"
                )
            db.expunge(ep)
            ordered.append(ep)
        return ordered


def _build_ep_gen_kwargs(payload: dict[str, Any]) -> dict[str, Any]:
    """统一提取单接口与批量任务共享的 generate_test_cases_for_endpoint 参数。"""
    from api_pilot.schemas.test_case import LoadProfile

    raw_lp = payload.get("load_profile")
    return {
        "strategies": payload.get("strategies"),
        "available_vars": payload.get("available_vars"),
        "coverage_level": payload.get("coverage_level", "standard"),
        "max_cases": payload.get("max_cases"),
        "use_ddt_matrix": bool(payload.get("use_ddt_matrix", True)),
        "load_profile": LoadProfile.model_validate(raw_lp) if raw_lp else None,
        "business_rules": payload.get("business_rules"),
        "role_matrix": payload.get("role_matrix"),
        "env_id": payload.get("env_id"),
        "default_auth_profile": payload.get("default_auth_profile"),
        "probe": bool(payload.get("probe", True)),
        "probe_unsafe_methods": bool(payload.get("probe_unsafe_methods", False)),
        "llm_config_id": payload.get("llm_config_id"),
        "save": bool(payload.get("save", True)),
    }


def _build_ep_item_summary(
    ep_obj: ApiEndpoint,
    *,
    status: str,
    saved_ids: list[int] | None = None,
    cases_count: int = 0,
    dropped_count: int = 0,
    warnings_count: int = 0,
    error_msg: str | None = None,
) -> dict[str, Any]:
    return {
        "endpoint_id": ep_obj.id,
        "method": ep_obj.method,
        "path": ep_obj.path,
        "status": status,
        "cases_count": cases_count,
        "saved_case_ids": saved_ids or [],
        "dropped_count": dropped_count,
        "warnings_count": warnings_count,
        "error_msg": error_msg,
    }


async def execute_ai_generation_job(
    session_factory: sessionmaker[Session],
    job_id: int,
    *,
    worker_id: str = "embedded",
    use_local_semaphore: bool = True,
    settings: Settings | None = None,
    llm_client: LLMClient | None = None,
    cases_dir: Path | None = None,
    handle: _ActiveAiJobHandle | None = None,
) -> None:
    """执行单条持久化异步 AI 生成任务（支持单接口、串联流、多选批量并发与即时取消）。"""
    active_settings = settings or get_settings()
    active_cases_dir = cases_dir or resolve_cases_dir(active_settings)
    active_client = llm_client or LLMClient(settings=active_settings)
    coord = get_coordinator(active_settings)

    local_handle = handle or _ActiveAiJobHandle(job_id=job_id, cancel_event=asyncio.Event())
    if local_handle.cancel_event is None:
        local_handle.cancel_event = asyncio.Event()
    _active_ai_jobs[job_id] = local_handle

    snapshot = await asyncio.to_thread(_load_job_snapshot, session_factory, job_id)
    if snapshot is None:
        _active_ai_jobs.pop(job_id, None)
        return
    project_id, job_type, payload, initial_status = snapshot
    if initial_status in _TERMINAL_AI_JOB_STATUSES:
        _active_ai_jobs.pop(job_id, None)
        return

    sem: AbstractAsyncContextManager[Any] = (
        _get_ai_job_semaphore(active_settings.max_concurrent_ai_jobs)
        if use_local_semaphore
        else nullcontext()
    )
    persist_lock: AbstractAsyncContextManager[Any] = _DistributedProjectPersistLock(
        project_id, active_settings
    )

    def _is_cancelled() -> bool:
        return bool(local_handle.cancel_requested)

    batch_item_slots: list[dict[str, Any] | None] = []
    batch_preview_specs: list[dict[str, Any]] = []
    batch_dropped: list[dict[str, Any]] = []
    batch_warnings: list[dict[str, Any]] = []
    batch_probes: list[dict[str, Any]] = []
    diag_items_completed: list[dict[str, Any]] = []
    diag_run_id = int(payload.get("run_id") or 0)

    try:
        async with sem:
            if _is_cancelled() or await asyncio.to_thread(coord.is_ai_job_cancel_signaled, job_id):
                local_handle.request_cancel()
                raise asyncio.CancelledError("Cancelled before slot execution")

            marked = await asyncio.to_thread(
                _mark_ai_job_running,
                session_factory,
                job_id,
                worker_id=worker_id,
                lease_seconds=active_settings.ai_job_lease_seconds,
            )
            if not marked:
                raise asyncio.CancelledError("Job already cancelled or terminal")

            stop_monitor = asyncio.Event()

            async def _monitor_loop() -> None:
                hb_interval = max(2.0, float(active_settings.ai_job_heartbeat_interval_seconds))
                loop_time = asyncio.get_running_loop().time
                last_hb = loop_time()
                while not stop_monitor.is_set():
                    try:
                        if _is_cancelled() or await asyncio.to_thread(
                            coord.is_ai_job_cancel_signaled, job_id
                        ):
                            local_handle.request_cancel()
                            return
                        now_mono = loop_time()
                        if now_mono - last_hb >= hb_interval:
                            alive = await asyncio.to_thread(
                                _renew_ai_job_lease,
                                session_factory,
                                job_id,
                                worker_id=worker_id,
                                lease_seconds=active_settings.ai_job_lease_seconds,
                            )
                            last_hb = now_mono
                            if not alive:
                                local_handle.request_cancel()
                                return
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        logger.warning(
                            "Transient AI job monitor error for job %s (will retry): %s",
                            job_id,
                            exc,
                        )
                    with suppress(TimeoutError):
                        await asyncio.wait_for(stop_monitor.wait(), timeout=0.5)

            monitor_task = asyncio.create_task(_monitor_loop())

            async def _on_stage(stage: str, message: str) -> None:
                if _is_cancelled():
                    raise asyncio.CancelledError("Job cancelled during stage transition")
                await asyncio.to_thread(
                    _update_ai_job_stage,
                    session_factory,
                    job_id,
                    stage=stage,
                    message=message,
                )

            try:
                if job_type == "endpoint":
                    async def _run_endpoint() -> None:
                        ep_id = int(payload["endpoint_id"])
                        ep_obj = (
                            await asyncio.to_thread(
                                _load_project_endpoints_ordered,
                                session_factory,
                                project_id,
                                [ep_id],
                            )
                        )[0]
                        with session_factory() as ep_db:
                            res = await generate_test_cases_for_endpoint(
                                ep_db,
                                ep_obj,
                                **_build_ep_gen_kwargs(payload),
                                settings=active_settings,
                                llm_client=active_client,
                                cases_dir=active_cases_dir,
                                progress_callback=_on_stage,
                                cancel_check=_is_cancelled,
                                persist_lock=persist_lock,
                            )
                        saved_ids = [int(c.id) for c in res.saved_cases]
                        count = len(saved_ids) if res.saved else len(res.specs)
                        summary: dict[str, Any] = {
                            "total_cases": count,
                            "saved_case_ids": saved_ids,
                            "data_files_created": res.data_files_created,
                            "coverage_summary": res.coverage_summary,
                            "retries": res.retries,
                            "llm_mode": res.llm_mode,
                            "llm_provider": res.llm_provider,
                            "llm_model": res.llm_model,
                            "dropped_cases": res.dropped_cases,
                            "quality_warnings": res.quality_warnings,
                            "probe_observations": res.probe_observations,
                            "items": [
                                _build_ep_item_summary(
                                    ep_obj,
                                    status="completed",
                                    saved_ids=saved_ids,
                                    cases_count=count,
                                    dropped_count=len(res.dropped_cases),
                                    warnings_count=len(res.quality_warnings),
                                )
                            ],
                        }
                        if not res.saved and res.specs:
                            summary["preview_specs"] = [
                                s.model_dump(mode="json") for s in res.specs
                            ]
                        await asyncio.to_thread(
                            _finalize_ai_job,
                            session_factory,
                            job_id,
                            status="completed",
                            stage="done",
                            stage_message=f"生成完成（共 {count} 条用例）",
                            progress_completed=1,
                            result_summary=summary,
                            expected_worker_id=worker_id,
                        )

                    work = asyncio.create_task(_run_endpoint())
                    local_handle.work_task = work
                    await work

                elif job_type == "flow":
                    async def _run_flow() -> None:
                        ep_ids = [int(eid) for eid in (payload.get("endpoint_ids") or [])]

                        ordered_eps = await asyncio.to_thread(
                            _load_project_endpoints_ordered,
                            session_factory,
                            project_id,
                            ep_ids,
                        )
                        with session_factory() as flow_db:
                            res = await generate_flow_for_endpoints(
                                flow_db,
                                project_id,
                                ordered_eps,
                                scenario=payload.get("scenario"),
                                flow_mode=payload.get("flow_mode", "functional"),
                                auto_order=bool(payload.get("auto_order", False)),
                                include_defect_probes=bool(
                                    payload.get("include_defect_probes", False)
                                ),
                                max_cases=payload.get("max_cases"),
                                business_rules=payload.get("business_rules"),
                                role_matrix=payload.get("role_matrix"),
                                env_id=payload.get("env_id"),
                                probe=bool(payload.get("probe", True)),
                                probe_unsafe_methods=bool(
                                    payload.get("probe_unsafe_methods", False)
                                ),
                                settings=active_settings,
                                llm_config_id=payload.get("llm_config_id"),
                                save=bool(payload.get("save", True)),
                                create_suite=bool(payload.get("create_suite", True)),
                                suite_name=payload.get("suite_name"),
                                llm_client=active_client,
                                cases_dir=active_cases_dir,
                                progress_callback=_on_stage,
                                cancel_check=_is_cancelled,
                                persist_lock=persist_lock,
                            )
                        saved_ids = [int(c.id) for c in res.saved_cases]
                        count = len(saved_ids) if res.saved else len(res.specs)
                        preview_specs = (
                            [s.model_dump(mode="json") for s in res.specs]
                            if not res.saved
                            else []
                        )
                        summary: dict[str, Any] = {
                            "total_cases": count,
                            "saved_case_ids": saved_ids,
                            "suite_id": res.suite_id,
                            "ordered_endpoint_ids": res.ordered_endpoint_ids,
                            "retries": res.retries,
                            "llm_mode": res.llm_mode,
                            "llm_provider": res.llm_provider,
                            "llm_model": res.llm_model,
                            "dropped_cases": res.dropped_cases,
                            "quality_warnings": res.quality_warnings,
                            "probe_observations": res.probe_observations,
                            "items": [],
                        }
                        if preview_specs:
                            summary["preview_specs"] = preview_specs
                        await asyncio.to_thread(
                            _finalize_ai_job,
                            session_factory,
                            job_id,
                            status="completed",
                            stage="done",
                            stage_message=f"串联流生成完成（共 {count} 条用例）",
                            progress_completed=1,
                            result_summary=summary,
                            expected_worker_id=worker_id,
                        )

                    work = asyncio.create_task(_run_flow())
                    local_handle.work_task = work
                    await work

                elif job_type == "batch_endpoints":
                    ep_ids = [int(eid) for eid in (payload.get("endpoint_ids") or [])]
                    batch_item_slots = [None] * len(ep_ids)
                    cap_conc = max(1, int(active_settings.ai_batch_endpoint_concurrency))
                    req_conc = int(payload.get("concurrency") or cap_conc)
                    batch_conc = max(1, min(req_conc, cap_conc))
                    batch_sem = asyncio.Semaphore(batch_conc)
                    item_lock = asyncio.Lock()

                    indexed_eps = list(
                        enumerate(
                            await asyncio.to_thread(
                                _load_project_endpoints_ordered,
                                session_factory,
                                project_id,
                                ep_ids,
                            )
                        )
                    )
                    await _on_stage(
                        "generating",
                        f"开始批量并行生成 {len(indexed_eps)} 个接口（并发={batch_conc}）...",
                    )

                    meta_info: dict[str, str | None] = {
                        "llm_mode": None,
                        "llm_provider": None,
                        "llm_model": None,
                    }

                    async def _run_batch_one(idx: int, ep_obj: ApiEndpoint) -> None:
                        async with batch_sem:
                            if _is_cancelled():
                                raise asyncio.CancelledError("Batch item cancelled")
                            item_summary: dict[str, Any]
                            try:
                                with session_factory() as ep_db:
                                    res = await generate_test_cases_for_endpoint(
                                        ep_db,
                                        ep_obj,
                                        **_build_ep_gen_kwargs(payload),
                                        settings=active_settings,
                                        llm_client=active_client,
                                        cases_dir=active_cases_dir,
                                        cancel_check=_is_cancelled,
                                        persist_lock=persist_lock,
                                    )
                                saved_ids = [int(c.id) for c in res.saved_cases]
                                count = len(saved_ids) if res.saved else len(res.specs)
                                item_summary = _build_ep_item_summary(
                                    ep_obj,
                                    status="completed",
                                    saved_ids=saved_ids,
                                    cases_count=count,
                                    dropped_count=len(res.dropped_cases),
                                    warnings_count=len(res.quality_warnings),
                                )
                                async with item_lock:
                                    meta_info["llm_mode"] = res.llm_mode
                                    meta_info["llm_provider"] = res.llm_provider
                                    meta_info["llm_model"] = res.llm_model
                                    batch_dropped.extend(res.dropped_cases)
                                    batch_warnings.extend(res.quality_warnings)
                                    batch_probes.extend(res.probe_observations)
                                    if not res.saved:
                                        batch_preview_specs.extend(
                                            s.model_dump(mode="json") for s in res.specs
                                        )
                            except asyncio.CancelledError:
                                raise
                            except Exception as exc:
                                logger.warning(
                                    "Batch AI job %s endpoint %s (%s %s) failed: %s",
                                    job_id,
                                    ep_obj.id,
                                    ep_obj.method,
                                    ep_obj.path,
                                    exc,
                                )
                                item_summary = _build_ep_item_summary(
                                    ep_obj,
                                    status="failed",
                                    error_msg=str(exc)[:500],
                                )

                            async with item_lock:
                                batch_item_slots[idx] = item_summary
                                done_items = [x for x in batch_item_slots if x is not None]
                                await asyncio.to_thread(
                                    _flush_batch_progress,
                                    session_factory,
                                    job_id,
                                    done_items,
                                    total=len(indexed_eps),
                                    stage_message=(
                                        f"已完成 {len(done_items)}/{len(indexed_eps)} 个接口"
                                    ),
                                    expected_worker_id=worker_id,
                                )

                    async def _run_batch_coordinator() -> None:
                        sub_tasks = [
                            asyncio.create_task(_run_batch_one(idx, ep_obj))
                            for idx, ep_obj in indexed_eps
                        ]
                        try:
                            await asyncio.gather(*sub_tasks)
                        except asyncio.CancelledError:
                            for st in sub_tasks:
                                if not st.done():
                                    st.cancel()
                            await asyncio.gather(*sub_tasks, return_exceptions=True)
                            raise

                        final_items = [x for x in batch_item_slots if x is not None]
                        ok_count = sum(1 for x in final_items if x["status"] == "completed")
                        fail_count = sum(1 for x in final_items if x["status"] == "failed")
                        all_saved_ids: list[int] = []
                        for item in final_items:
                            all_saved_ids.extend(int(x) for x in (item.get("saved_case_ids") or []))

                        suite_id: int | None = None
                        if (
                            bool(payload.get("save", True))
                            and bool(payload.get("create_suite", False))
                            and all_saved_ids
                        ):
                            async with persist_lock:
                                def _create_batch_suite() -> int:
                                    with session_factory() as sdb:
                                        s_name = (
                                            payload.get("suite_name")
                                            or f"AI 批量生成套件 (#{job_id})"
                                        )
                                        suite = TestSuite(
                                            project_id=project_id,
                                            name=str(s_name)[:200],
                                            case_ids=all_saved_ids,
                                        )
                                        sdb.add(suite)
                                        sdb.commit()
                                        sdb.refresh(suite)
                                        sync_project_suites_yaml(
                                            sdb,
                                            project_id,
                                            cases_dir=active_cases_dir,
                                        )
                                        return int(suite.id)

                                suite_id = await asyncio.to_thread(_create_batch_suite)

                        summary = _build_batch_summary_dict(
                            final_items,
                            suite_id=suite_id,
                            llm_mode=meta_info["llm_mode"],
                            llm_provider=meta_info["llm_provider"],
                            llm_model=meta_info["llm_model"],
                            dropped_cases=batch_dropped,
                            quality_warnings=batch_warnings,
                            probe_observations=batch_probes,
                            preview_specs=batch_preview_specs,
                        )
                        if ok_count == len(indexed_eps):
                            term_status = "completed"
                            msg = (
                                f"批量生成全部完成（{ok_count}/{len(indexed_eps)} 接口，"
                                f"共 {summary['total_cases']} 条用例）"
                            )
                            err = None
                        elif ok_count > 0:
                            term_status = "partial_completed"
                            msg = (
                                f"批量生成部分完成（成功 {ok_count}，失败 {fail_count}，"
                                f"共 {summary['total_cases']} 条用例）"
                            )
                            err = f"{fail_count} endpoint(s) failed during batch generation"
                        else:
                            term_status = "failed"
                            msg = f"批量生成全部失败（0/{len(indexed_eps)}）"
                            err = "All endpoints failed during batch generation"

                        await asyncio.to_thread(
                            _finalize_ai_job,
                            session_factory,
                            job_id,
                            status=term_status,
                            stage="done",
                            stage_message=msg,
                            progress_completed=len(final_items),
                            result_summary=summary,
                            error_msg=err,
                            expected_worker_id=worker_id,
                        )

                    work = asyncio.create_task(_run_batch_coordinator())
                    local_handle.work_task = work
                    await work
                elif job_type == "diagnose_run":
                    async def _run_diagnose_coordinator() -> None:
                        target_ids = [
                            int(x) for x in (payload.get("target_case_result_ids") or [])
                        ]
                        diag_llm_id = payload.get("llm_config_id")
                        diag_user_id = payload.get("user_id")
                        total_targets = len(target_ids)
                        await asyncio.to_thread(
                            _update_ai_job_stage,
                            session_factory,
                            job_id,
                            stage="diagnosing",
                            message=f"正在并发诊断 {total_targets} 条失败用例...",
                        )
                        diag_sem = asyncio.Semaphore(3)
                        diag_lock = asyncio.Lock()

                        async def _diagnose_one(crid: int) -> None:
                            if _is_cancelled():
                                raise asyncio.CancelledError("Cancelled before case diagnosis")
                            async with diag_sem:
                                if _is_cancelled():
                                    raise asyncio.CancelledError("Cancelled during case diagnosis")
                                try:
                                    # 每个并发子任务独占独立 Session，严禁跨协程共享事务
                                    with session_factory() as item_db:
                                        updated_cr = await diagnose_case_result(
                                            item_db,
                                            crid,
                                            llm_config_id=diag_llm_id,
                                            llm_client=active_client,
                                            user_id=diag_user_id,
                                        )
                                        item_summary: dict[str, Any] = {
                                            "case_result_id": crid,
                                            "case_name": str(updated_cr.case_name),
                                            "status": "completed",
                                            "diagnosis_category": updated_cr.diagnosis_category,
                                            "error_msg": None,
                                        }
                                except asyncio.CancelledError:
                                    raise
                                except Exception as exc:
                                    item_summary = {
                                        "case_result_id": crid,
                                        "case_name": f"CaseResult #{crid}",
                                        "status": "failed",
                                        "diagnosis_category": None,
                                        "error_msg": str(exc)[:300],
                                    }
                                async with diag_lock:
                                    diag_items_completed.append(item_summary)
                                    snapshot_items = list(diag_items_completed)
                                await asyncio.to_thread(
                                    _flush_diagnose_progress,
                                    session_factory,
                                    job_id,
                                    run_id=diag_run_id,
                                    completed_items=snapshot_items,
                                    total=total_targets,
                                    stage_message=(
                                        f"已诊断 {len(snapshot_items)}/{total_targets} 条失败用例"
                                    ),
                                    expected_worker_id=worker_id,
                                )

                        child_tasks = [
                            asyncio.create_task(_diagnose_one(crid)) for crid in target_ids
                        ]
                        try:
                            await asyncio.gather(*child_tasks)
                        except BaseException:
                            for t in child_tasks:
                                if not t.done():
                                    t.cancel()
                            await asyncio.gather(*child_tasks, return_exceptions=True)
                            raise

                        final_summary = _build_diagnose_summary_dict(
                            run_id=diag_run_id,
                            items=diag_items_completed,
                        )
                        ok_count = int(final_summary["diagnosed_count"])
                        fail_count = int(final_summary["failed_count"])
                        if ok_count == total_targets:
                            term_status = "completed"
                            msg = f"批量诊断全部完成（{ok_count}/{total_targets}）"
                            err = None
                        elif ok_count > 0:
                            term_status = "partial_completed"
                            msg = f"批量诊断部分完成（成功 {ok_count}，失败 {fail_count}）"
                            err = f"{fail_count} case result(s) failed during diagnosis"
                        else:
                            term_status = "failed"
                            msg = f"批量诊断全部失败（0/{total_targets}）"
                            err = "All case results failed during diagnosis"

                        await asyncio.to_thread(
                            _finalize_ai_job,
                            session_factory,
                            job_id,
                            status=term_status,
                            stage="done",
                            stage_message=msg,
                            progress_completed=len(diag_items_completed),
                            result_summary=final_summary,
                            error_msg=err,
                            expected_worker_id=worker_id,
                        )

                    work = asyncio.create_task(_run_diagnose_coordinator())
                    local_handle.work_task = work
                    await work
                elif job_type == "repair_proposal":
                    async def _run_repair_proposal() -> None:
                        crid = int(payload["case_result_id"])
                        rep_llm_id = payload.get("llm_config_id")
                        rep_user_id = payload.get("user_id")
                        with session_factory() as rep_db:
                            proposal = await generate_repair_proposal(
                                rep_db,
                                crid,
                                llm_config_id=rep_llm_id,
                                llm_client=active_client,
                                cases_dir=active_cases_dir,
                                user_id=rep_user_id,
                                progress_callback=_on_stage,
                                cancel_check=_is_cancelled,
                            )
                            audit_first = (
                                proposal.audit_log[0]
                                if isinstance(proposal.audit_log, list)
                                and proposal.audit_log
                                and isinstance(proposal.audit_log[0], dict)
                                else {}
                            )
                            summary: dict[str, Any] = {
                                "case_result_id": int(proposal.case_result_id),
                                "case_id": int(proposal.case_id),
                                "proposal_id": int(proposal.id),
                                "diagnosis_category": str(proposal.diagnosis_category),
                                "target_scope": str(proposal.target_scope),
                                "summary": str(proposal.summary),
                                "llm_mode": audit_first.get("llm_mode"),
                                "llm_provider": audit_first.get("llm_provider"),
                                "llm_model": audit_first.get("llm_model"),
                            }
                        await asyncio.to_thread(
                            _finalize_ai_job,
                            session_factory,
                            job_id,
                            status="completed",
                            stage="done",
                            stage_message=(
                                f"自愈提案 #{summary['proposal_id']} 已生成，"
                                "请审阅 Diff 并执行隔离验证"
                            ),
                            progress_completed=1,
                            result_summary=summary,
                            expected_worker_id=worker_id,
                        )

                    work = asyncio.create_task(_run_repair_proposal())
                    local_handle.work_task = work
                    await work
                else:
                    raise AiJobValidationError(f"Unsupported job_type: {job_type}")
            finally:
                stop_monitor.set()
                monitor_task.cancel()
                with suppress(asyncio.CancelledError):
                    await monitor_task

    except asyncio.CancelledError:
        done_items = [x for x in batch_item_slots if x is not None]
        if job_type == "batch_endpoints":
            cancel_summary: dict[str, Any] | None = _build_batch_summary_dict(
                done_items,
                dropped_cases=batch_dropped,
                quality_warnings=batch_warnings,
                probe_observations=batch_probes,
                preview_specs=batch_preview_specs,
            )
            cancel_progress: int | None = len(done_items)
        elif job_type == "diagnose_run":
            cancel_summary = _build_diagnose_summary_dict(
                run_id=diag_run_id,
                items=diag_items_completed,
            )
            cancel_progress = len(diag_items_completed)
        else:
            cancel_summary = None
            cancel_progress = None
        is_shutdown = local_handle.shutdown_requested and not local_handle.cancel_requested
        if is_shutdown:
            final_status = "interrupted"
            final_stage_msg = "执行中断（服务优雅停机）"
            final_err_msg: str | None = "执行中断（服务优雅停机）"
        else:
            final_status = "cancelled"
            final_stage_msg = "任务已取消"
            final_err_msg = None
        await asyncio.shield(
            asyncio.to_thread(
                _finalize_ai_job,
                session_factory,
                job_id,
                status=final_status,
                stage="done",
                stage_message=final_stage_msg,
                progress_completed=cancel_progress,
                result_summary=cancel_summary,
                error_msg=final_err_msg,
                expected_worker_id=worker_id,
            )
        )
    except Exception as exc:
        logger.exception("AI generation job %s failed", job_id)
        await asyncio.to_thread(
            _finalize_ai_job,
            session_factory,
            job_id,
            status="failed",
            stage="done",
            stage_message=f"生成失败：{str(exc)[:200]}",
            error_msg=str(exc),
            expected_worker_id=worker_id,
        )
    finally:
        # 先弹出本地活跃句柄再清理远端取消信号，避免 Redis 异常导致 _active_ai_jobs 永久泄漏
        _active_ai_jobs.pop(job_id, None)
        with suppress(Exception):
            await asyncio.to_thread(coord.clear_ai_job_cancel_signal, job_id)


async def cancel_ai_generation_job(
    db: Session,
    job_id: int,
    *,
    settings: Settings | None = None,
) -> AiGenerationJob:
    """取消排队中或运行中的异步 AI 生成任务并触发即时中断信号。"""
    active_settings = settings or get_settings()
    job = db.get(AiGenerationJob, job_id)
    if job is None:
        raise AiJobNotFoundError(f"AI generation job {job_id} not found")
    if job.status in _TERMINAL_AI_JOB_STATUSES:
        raise AiJobCancelConflictError(
            f"AI generation job {job_id} is already in terminal state '{job.status}'"
        )

    coord = get_coordinator(active_settings)
    now = utc_now()
    db_now = _db_time(db, now)

    if job.status == "pending":
        res = db.execute(
            update(AiGenerationJob)
            .where(
                AiGenerationJob.id == job_id,
                AiGenerationJob.status == "pending",
            )
            .values(
                status="cancelled",
                current_stage="done",
                stage_message="任务已在排队阶段取消",
                cancel_requested_at=db_now,
                finished_at=db_now,
                lease_expires_at=None,
                updated_at=db_now,
            )
            .execution_options(synchronize_session=False)
        )
        db.commit()
        if int(getattr(res, "rowcount", 0) or 0) == 1:
            await asyncio.to_thread(coord.publish_ai_job_cancel, job_id)
            handle = _active_ai_jobs.get(job_id)
            if handle is not None:
                handle.request_cancel()
            db.expire_all()
            refreshed = db.get(AiGenerationJob, job_id)
            assert refreshed is not None
            return refreshed

    running_upd = db.execute(
        update(AiGenerationJob)
        .where(
            AiGenerationJob.id == job_id,
            AiGenerationJob.status == "running",
        )
        .values(
            cancel_requested_at=db_now,
            stage_message="正在中止运行中的生成任务...",
            updated_at=db_now,
        )
        .execution_options(synchronize_session=False)
    )
    db.commit()
    if int(getattr(running_upd, "rowcount", 0) or 0) != 1:
        db.expire_all()
        latest = db.get(AiGenerationJob, job_id)
        if latest is None:
            raise AiJobNotFoundError(f"AI generation job {job_id} not found")
        if latest.status in _TERMINAL_AI_JOB_STATUSES:
            raise AiJobCancelConflictError(
                f"AI generation job {job_id} is already in terminal state '{latest.status}'"
            )
    await asyncio.to_thread(coord.publish_ai_job_cancel, job_id)

    handle = _active_ai_jobs.get(job_id)
    if handle is not None:
        handle.request_cancel()
        if handle.outer_task is not None and not handle.outer_task.done():
            with suppress(Exception):
                await asyncio.wait({handle.outer_task}, timeout=0.35)

    db.expire_all()
    refreshed = db.get(AiGenerationJob, job_id)
    assert refreshed is not None
    return refreshed


def recover_interrupted_ai_jobs(
    session_factory: sessionmaker[Session] | None = None,
    *,
    settings: Settings | None = None,
) -> int:
    """仅在 embedded 模式下于服务启动时清理单机遗留的未完成 AI 生成任务。"""
    active_settings = settings or get_settings()
    if active_settings.run_dispatch_mode != "embedded":
        return 0

    from api_pilot.core.db import SessionLocal

    active_factory = session_factory or SessionLocal
    now = utc_now()
    with active_factory() as session:
        stale = list(
            session.scalars(
                select(AiGenerationJob).where(
                    AiGenerationJob.status.in_(_ACTIVE_AI_JOB_STATUSES)
                )
            ).all()
        )
        if not stale:
            return 0
        db_now = _db_time(session, now)
        for job in stale:
            if job.started_at is None:
                job.started_at = db_now
            if job.cancel_requested_at is not None:
                job.status = "cancelled"
                job.stage_message = "任务已取消（服务重启收尾）"
            else:
                job.status = "interrupted"
                job.stage_message = "执行中断（服务重启前未完成）"
                job.error_msg = job.error_msg or "Service restarted before AI generation finished"
            job.current_stage = "done"
            job.lease_expires_at = None
            job.finished_at = db_now
            job.updated_at = db_now
        session.commit()
        logger.warning(
            "Recovered %d interrupted AI generation job(s) on embedded startup",
            len(stale),
        )
        return len(stale)


async def reap_expired_ai_job_leases(
    session_factory: sessionmaker[Session],
    *,
    settings: Settings | None = None,
) -> int:
    """回收心跳超时的僵尸 AI 生成任务（分布式锁 + 原子条件更新防多 Worker 重复回收）。"""
    active_settings = settings or get_settings()
    coord = get_coordinator(active_settings)
    lock_token = await asyncio.to_thread(coord.acquire_lock, "reaper:ai_jobs", ttl_seconds=15)
    if lock_token is None:
        return 0
    now = utc_now()

    def _reap() -> int:
        with session_factory() as db:
            db_now = _db_time(db, now)
            expired = list(
                db.scalars(
                    select(AiGenerationJob).where(
                        AiGenerationJob.status == "running",
                        AiGenerationJob.lease_expires_at.is_not(None),
                        AiGenerationJob.lease_expires_at < db_now,
                    )
                ).all()
            )
            if not expired:
                return 0
            reaped_count = 0
            for job in expired:
                if job.cancel_requested_at is not None:
                    term_status = "cancelled"
                    stage_msg = "任务已取消（租约回收）"
                    err_msg = job.error_msg
                else:
                    term_status = "interrupted"
                    stage_msg = "执行中断（Worker 租约超时）"
                    err_msg = job.error_msg or "Worker lease expired before completion"
                upd = db.execute(
                    update(AiGenerationJob)
                    .where(
                        AiGenerationJob.id == job.id,
                        AiGenerationJob.status == "running",
                        AiGenerationJob.lease_expires_at.is_not(None),
                        AiGenerationJob.lease_expires_at < db_now,
                    )
                    .values(
                        status=term_status,
                        current_stage="done",
                        stage_message=stage_msg,
                        error_msg=err_msg,
                        lease_expires_at=None,
                        finished_at=db_now,
                        updated_at=db_now,
                    )
                    .execution_options(synchronize_session=False)
                )
                if int(getattr(upd, "rowcount", 0) or 0) == 1:
                    reaped_count += 1
            db.commit()
            return reaped_count

    try:
        reaped = await asyncio.to_thread(_reap)
        if reaped > 0:
            logger.warning("Reaped %d expired-lease AI generation job(s)", reaped)
        return reaped
    finally:
        await asyncio.to_thread(coord.release_lock, "reaper:ai_jobs", lock_token)


def get_active_ai_job_count() -> int:
    """返回当前进程中活跃或排队的 AI 生成任务数。"""
    return len(_active_ai_jobs)


async def shutdown_active_ai_jobs(*, timeout_seconds: float = 10.0) -> int:
    """停机时优雅等待在途 AI 生成协程，超时后主动取消释放资源。"""
    pending_tasks = [task for task in list(_background_ai_tasks) if not task.done()]
    active_handles = list(_active_ai_jobs.values())
    if not pending_tasks and not active_handles:
        return 0

    wait_budget = max(0.1, float(timeout_seconds))
    if pending_tasks:
        _done, still_pending = await asyncio.wait(pending_tasks, timeout=wait_budget)
    else:
        still_pending = set()

    terminated = 0
    for handle in list(_active_ai_jobs.values()):
        handle.request_shutdown()
        terminated += 1

    if still_pending:
        for task in still_pending:
            if not task.done():
                task.cancel()
        await asyncio.gather(*still_pending, return_exceptions=True)

    return terminated


__all__ = [
    "AiJobActiveLimitError",
    "AiJobCancelConflictError",
    "AiJobNotFoundError",
    "AiJobResourceNotFoundError",
    "AiJobValidationError",
    "_active_ai_jobs",
    "cancel_ai_generation_job",
    "claim_next_pending_ai_job",
    "execute_ai_generation_job",
    "get_active_ai_job_count",
    "reap_expired_ai_job_leases",
    "recover_interrupted_ai_jobs",
    "shutdown_active_ai_jobs",
    "submit_batch_endpoints_generation_job",
    "submit_endpoint_generation_job",
    "submit_flow_generation_job",
]
