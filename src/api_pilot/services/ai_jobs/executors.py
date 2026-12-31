"""AI 异步任务执行器：进度汇总辅助与按 job_type 分派的五个私有执行子函数。"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable, Coroutine, Sequence
from contextlib import AbstractAsyncContextManager, nullcontext, suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sqlalchemy import inspect, select
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.llm_client import LLMClient
from api_pilot.core.redis_coord import get_coordinator
from api_pilot.models import AiGenerationJob, ApiEndpoint, TestSuite
from api_pilot.models.base import utc_now
from api_pilot.services.ai_diagnoser import diagnose_case_result
from api_pilot.services.ai_generator import (
    generate_flow_for_endpoints,
    generate_test_cases_for_endpoint,
)
from api_pilot.services.ai_jobs.exceptions import (
    AiJobResourceNotFoundError,
    AiJobValidationError,
)
from api_pilot.services.ai_jobs.lifecycle import (
    _TERMINAL_AI_JOB_STATUSES,
    _finalize_ai_job,
    _load_job_snapshot,
    _mark_ai_job_running,
    _renew_ai_job_lease,
    _update_ai_job_stage,
)
from api_pilot.services.ai_jobs.locks import (
    ProjectPersistLockError,
    _active_ai_jobs,
    _ActiveAiJobHandle,
    _DistributedProjectPersistLock,
    _get_ai_job_semaphore,
    acquire_pg_project_persist_advisory_lock,
    assert_persist_lock_held,
)
from api_pilot.services.ai_repairer import generate_repair_proposal
from api_pilot.services.case_storage import resolve_cases_dir
from api_pilot.services.portable_yaml import sync_project_suites_yaml
from api_pilot.services.runner_service import _db_time

logger = logging.getLogger(__name__)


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
        seen_ids: set[int] = set()
        for eid in ep_ids:
            if eid in seen_ids:
                continue
            seen_ids.add(eid)
            ep = by_id.get(eid)
            if ep is None or ep.project_id != project_id:
                raise AiJobResourceNotFoundError(
                    f"Endpoint {eid} not found in project {project_id}"
                )
            if inspect(ep).session is db:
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


@dataclass(slots=True)
class _JobExecutionContext:
    """单次任务执行上下文，承载共享依赖与可用于取消收尾的中间进度集合。"""

    session_factory: sessionmaker[Session]
    job_id: int
    worker_id: str
    project_id: int
    payload: dict[str, Any]
    settings: Settings
    llm_client: LLMClient
    cases_dir: Path
    handle: _ActiveAiJobHandle
    persist_lock: AbstractAsyncContextManager[Any]
    on_stage: Callable[[str, str], Awaitable[None]]
    is_cancelled: Callable[[], bool]
    batch_item_slots: list[dict[str, Any] | None] = field(default_factory=list)
    batch_preview_specs: list[dict[str, Any]] = field(default_factory=list)
    batch_dropped: list[dict[str, Any]] = field(default_factory=list)
    batch_warnings: list[dict[str, Any]] = field(default_factory=list)
    batch_probes: list[dict[str, Any]] = field(default_factory=list)
    diag_items_completed: list[dict[str, Any]] = field(default_factory=list)
    diag_run_id: int = 0


async def _run_endpoint_job(ctx: _JobExecutionContext) -> None:
    """执行单接口异步用例生成任务。"""
    payload = ctx.payload
    ep_id = int(payload["endpoint_id"])
    ep_obj = (
        await asyncio.to_thread(
            _load_project_endpoints_ordered,
            ctx.session_factory,
            ctx.project_id,
            [ep_id],
        )
    )[0]
    with ctx.session_factory() as ep_db:
        res = await generate_test_cases_for_endpoint(
            ep_db,
            ep_obj,
            **_build_ep_gen_kwargs(payload),
            settings=ctx.settings,
            llm_client=ctx.llm_client,
            cases_dir=ctx.cases_dir,
            progress_callback=ctx.on_stage,
            cancel_check=ctx.is_cancelled,
            persist_lock=ctx.persist_lock,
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
        summary["preview_specs"] = [s.model_dump(mode="json") for s in res.specs]
    await asyncio.to_thread(
        _finalize_ai_job,
        ctx.session_factory,
        ctx.job_id,
        status="completed",
        stage="done",
        stage_message=f"生成完成（共 {count} 条用例）",
        progress_completed=1,
        result_summary=summary,
        expected_worker_id=ctx.worker_id,
    )


async def _run_flow_job(ctx: _JobExecutionContext) -> None:
    """执行多接口串联场景流异步生成任务。"""
    payload = ctx.payload
    ep_ids = [int(eid) for eid in (payload.get("endpoint_ids") or [])]

    ordered_eps = await asyncio.to_thread(
        _load_project_endpoints_ordered,
        ctx.session_factory,
        ctx.project_id,
        ep_ids,
    )
    with ctx.session_factory() as flow_db:
        res = await generate_flow_for_endpoints(
            flow_db,
            ctx.project_id,
            ordered_eps,
            scenario=payload.get("scenario"),
            flow_mode=payload.get("flow_mode", "functional"),
            auto_order=bool(payload.get("auto_order", False)),
            include_defect_probes=bool(payload.get("include_defect_probes", False)),
            max_cases=payload.get("max_cases"),
            business_rules=payload.get("business_rules"),
            role_matrix=payload.get("role_matrix"),
            env_id=payload.get("env_id"),
            probe=bool(payload.get("probe", True)),
            probe_unsafe_methods=bool(payload.get("probe_unsafe_methods", False)),
            settings=ctx.settings,
            llm_config_id=payload.get("llm_config_id"),
            save=bool(payload.get("save", True)),
            create_suite=bool(payload.get("create_suite", True)),
            suite_name=payload.get("suite_name"),
            llm_client=ctx.llm_client,
            cases_dir=ctx.cases_dir,
            progress_callback=ctx.on_stage,
            cancel_check=ctx.is_cancelled,
            persist_lock=ctx.persist_lock,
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
        ctx.session_factory,
        ctx.job_id,
        status="completed",
        stage="done",
        stage_message=f"串联流生成完成（共 {count} 条用例）",
        progress_completed=1,
        result_summary=summary,
        expected_worker_id=ctx.worker_id,
    )


async def _run_batch_one(
    ctx: _JobExecutionContext,
    idx: int,
    ep_obj: ApiEndpoint,
    *,
    indexed_eps: list[tuple[int, ApiEndpoint]],
    batch_sem: asyncio.Semaphore,
    item_lock: asyncio.Lock,
    meta_info: dict[str, str | None],
) -> None:
    """执行批量生成中单个接口的受控并发子任务并刷新进度。"""
    payload = ctx.payload
    async with batch_sem:
        if ctx.is_cancelled():
            raise asyncio.CancelledError("Batch item cancelled")
        item_summary: dict[str, Any]
        try:
            with ctx.session_factory() as ep_db:
                res = await generate_test_cases_for_endpoint(
                    ep_db,
                    ep_obj,
                    **_build_ep_gen_kwargs(payload),
                    settings=ctx.settings,
                    llm_client=ctx.llm_client,
                    cases_dir=ctx.cases_dir,
                    cancel_check=ctx.is_cancelled,
                    persist_lock=ctx.persist_lock,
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
                ctx.batch_dropped.extend(res.dropped_cases)
                ctx.batch_warnings.extend(res.quality_warnings)
                ctx.batch_probes.extend(res.probe_observations)
                if not res.saved:
                    ctx.batch_preview_specs.extend(
                        s.model_dump(mode="json") for s in res.specs
                    )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning(
                "Batch AI job %s endpoint %s (%s %s) failed: %s",
                ctx.job_id,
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

        try:
            async with item_lock:
                ctx.batch_item_slots[idx] = item_summary
                done_items = [x for x in ctx.batch_item_slots if x is not None]
                await asyncio.to_thread(
                    _flush_batch_progress,
                    ctx.session_factory,
                    ctx.job_id,
                    done_items,
                    total=len(indexed_eps),
                    stage_message=f"已完成 {len(done_items)}/{len(indexed_eps)} 个接口",
                    expected_worker_id=ctx.worker_id,
                )
        except Exception as flush_exc:
            logger.warning(
                "Batch AI job %s endpoint %s progress flush failed: %s",
                ctx.job_id,
                ep_obj.id,
                flush_exc,
            )


async def _create_batch_suite(
    ctx: _JobExecutionContext,
    all_saved_ids: list[int],
) -> int:
    """在落库互斥锁保护下创建批量生成套件并同步便携 YAML。"""
    payload = ctx.payload
    async with ctx.persist_lock as entered_lock:
        active_lock: Any = (
            entered_lock
            if callable(getattr(entered_lock, "assert_lock_held", None))
            else ctx.persist_lock
        )

        def _create() -> int:
            with ctx.session_factory() as sdb:
                # 事务起始即持 PG 事务级咨询锁，提交前再校验分布式锁未失锁
                acquire_pg_project_persist_advisory_lock(sdb, ctx.project_id)
                s_name = payload.get("suite_name") or f"AI 批量生成套件 (#{ctx.job_id})"
                suite = TestSuite(
                    project_id=ctx.project_id,
                    name=str(s_name)[:200],
                    case_ids=all_saved_ids,
                )
                sdb.add(suite)
                try:
                    assert_persist_lock_held(active_lock)
                    sdb.commit()
                except ProjectPersistLockError:
                    sdb.rollback()
                    raise
                sdb.refresh(suite)
                # 提交后、写 suites.yaml 前仍须持锁，失锁即跳过写盘防止旧锁覆盖新快照
                assert_persist_lock_held(active_lock)
                sync_project_suites_yaml(
                    sdb,
                    ctx.project_id,
                    cases_dir=ctx.cases_dir,
                )
                return int(suite.id)

        return await asyncio.to_thread(_create)


async def _run_batch_endpoints_job(ctx: _JobExecutionContext) -> None:
    """执行多选接口受控并发异步批量生成任务。"""
    payload = ctx.payload
    ep_ids = [int(eid) for eid in (payload.get("endpoint_ids") or [])]
    ctx.batch_item_slots = [None] * len(ep_ids)
    cap_conc = max(1, int(ctx.settings.ai_batch_endpoint_concurrency))
    req_conc = int(payload.get("concurrency") or cap_conc)
    batch_conc = max(1, min(req_conc, cap_conc))
    batch_sem = asyncio.Semaphore(batch_conc)
    item_lock = asyncio.Lock()

    indexed_eps = list(
        enumerate(
            await asyncio.to_thread(
                _load_project_endpoints_ordered,
                ctx.session_factory,
                ctx.project_id,
                ep_ids,
            )
        )
    )
    await ctx.on_stage(
        "generating",
        f"开始批量并行生成 {len(indexed_eps)} 个接口（并发={batch_conc}）...",
    )

    meta_info: dict[str, str | None] = {
        "llm_mode": None,
        "llm_provider": None,
        "llm_model": None,
    }

    sub_tasks = [
        asyncio.create_task(
            _run_batch_one(
                ctx,
                idx,
                ep_obj,
                indexed_eps=indexed_eps,
                batch_sem=batch_sem,
                item_lock=item_lock,
                meta_info=meta_info,
            )
        )
        for idx, ep_obj in indexed_eps
    ]
    try:
        await asyncio.gather(*sub_tasks)
    except BaseException:
        for st in sub_tasks:
            if not st.done():
                st.cancel()
        await asyncio.gather(*sub_tasks, return_exceptions=True)
        raise

    final_items = [x for x in ctx.batch_item_slots if x is not None]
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
        suite_id = await _create_batch_suite(ctx, all_saved_ids)

    summary = _build_batch_summary_dict(
        final_items,
        suite_id=suite_id,
        llm_mode=meta_info["llm_mode"],
        llm_provider=meta_info["llm_provider"],
        llm_model=meta_info["llm_model"],
        dropped_cases=ctx.batch_dropped,
        quality_warnings=ctx.batch_warnings,
        probe_observations=ctx.batch_probes,
        preview_specs=ctx.batch_preview_specs,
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
        ctx.session_factory,
        ctx.job_id,
        status=term_status,
        stage="done",
        stage_message=msg,
        progress_completed=len(final_items),
        result_summary=summary,
        error_msg=err,
        expected_worker_id=ctx.worker_id,
    )


async def _diagnose_one(
    ctx: _JobExecutionContext,
    crid: int,
    *,
    diag_sem: asyncio.Semaphore,
    diag_lock: asyncio.Lock,
    diag_llm_id: int | None,
    diag_user_id: int | None,
    total_targets: int,
) -> None:
    """诊断单条失败用例结果，并在完成后刷写批量诊断进度。"""
    if ctx.is_cancelled():
        raise asyncio.CancelledError("Cancelled before case diagnosis")
    async with diag_sem:
        if ctx.is_cancelled():
            raise asyncio.CancelledError("Cancelled during case diagnosis")
        try:
            # 每个并发子任务独占独立 Session，严禁跨协程共享事务
            with ctx.session_factory() as item_db:
                updated_cr = await diagnose_case_result(
                    item_db,
                    crid,
                    llm_config_id=diag_llm_id,
                    llm_client=ctx.llm_client,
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
            ctx.diag_items_completed.append(item_summary)
            snapshot_items = list(ctx.diag_items_completed)
        await asyncio.to_thread(
            _flush_diagnose_progress,
            ctx.session_factory,
            ctx.job_id,
            run_id=ctx.diag_run_id,
            completed_items=snapshot_items,
            total=total_targets,
            stage_message=f"已诊断 {len(snapshot_items)}/{total_targets} 条失败用例",
            expected_worker_id=ctx.worker_id,
        )


async def _run_diagnose_run_job(ctx: _JobExecutionContext) -> None:
    """执行运行批次失败用例的异步批量根因诊断任务。"""
    payload = ctx.payload
    target_ids = [int(x) for x in (payload.get("target_case_result_ids") or [])]
    diag_llm_id = payload.get("llm_config_id")
    diag_user_id = payload.get("user_id")
    total_targets = len(target_ids)
    await asyncio.to_thread(
        _update_ai_job_stage,
        ctx.session_factory,
        ctx.job_id,
        stage="diagnosing",
        message=f"正在并发诊断 {total_targets} 条失败用例...",
    )
    diag_sem = asyncio.Semaphore(3)
    diag_lock = asyncio.Lock()

    child_tasks = [
        asyncio.create_task(
            _diagnose_one(
                ctx,
                crid,
                diag_sem=diag_sem,
                diag_lock=diag_lock,
                diag_llm_id=diag_llm_id,
                diag_user_id=diag_user_id,
                total_targets=total_targets,
            )
        )
        for crid in target_ids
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
        run_id=ctx.diag_run_id,
        items=ctx.diag_items_completed,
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
        ctx.session_factory,
        ctx.job_id,
        status=term_status,
        stage="done",
        stage_message=msg,
        progress_completed=len(ctx.diag_items_completed),
        result_summary=final_summary,
        error_msg=err,
        expected_worker_id=ctx.worker_id,
    )


async def _run_repair_proposal_job(ctx: _JobExecutionContext) -> None:
    """执行单条失败用例结果的受控自愈提案生成任务。"""
    payload = ctx.payload
    crid = int(payload["case_result_id"])
    rep_llm_id = payload.get("llm_config_id")
    rep_user_id = payload.get("user_id")
    with ctx.session_factory() as rep_db:
        proposal = await generate_repair_proposal(
            rep_db,
            crid,
            llm_config_id=rep_llm_id,
            llm_client=ctx.llm_client,
            cases_dir=ctx.cases_dir,
            user_id=rep_user_id,
            progress_callback=ctx.on_stage,
            cancel_check=ctx.is_cancelled,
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
        ctx.session_factory,
        ctx.job_id,
        status="completed",
        stage="done",
        stage_message=(
            f"自愈提案 #{summary['proposal_id']} 已生成，请审阅 Diff 并执行隔离验证"
        ),
        progress_completed=1,
        result_summary=summary,
        expected_worker_id=ctx.worker_id,
    )


_JOB_RUNNERS: dict[str, Callable[[_JobExecutionContext], Coroutine[Any, Any, None]]] = {
    "endpoint": _run_endpoint_job,
    "flow": _run_flow_job,
    "batch_endpoints": _run_batch_endpoints_job,
    "diagnose_run": _run_diagnose_run_job,
    "repair_proposal": _run_repair_proposal_job,
}


async def _monitor_job_loop(
    ctx: _JobExecutionContext,
    coord: Any,
    stop_monitor: asyncio.Event,
) -> None:
    """后台轮询取消信号并周期续约任务租约。"""
    hb_interval = max(2.0, float(ctx.settings.ai_job_heartbeat_interval_seconds))
    loop_time = asyncio.get_running_loop().time
    last_hb = loop_time()
    while not stop_monitor.is_set():
        try:
            if ctx.is_cancelled() or await asyncio.to_thread(
                coord.is_ai_job_cancel_signaled, ctx.job_id
            ):
                ctx.handle.request_cancel()
                return
            now_mono = loop_time()
            if now_mono - last_hb >= hb_interval:
                alive = await asyncio.to_thread(
                    _renew_ai_job_lease,
                    ctx.session_factory,
                    ctx.job_id,
                    worker_id=ctx.worker_id,
                    lease_seconds=ctx.settings.ai_job_lease_seconds,
                )
                last_hb = now_mono
                if not alive:
                    ctx.handle.request_cancel()
                    return
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning(
                "Transient AI job monitor error for job %s (will retry): %s",
                ctx.job_id,
                exc,
            )
        with suppress(TimeoutError):
            await asyncio.wait_for(stop_monitor.wait(), timeout=0.5)


async def _finalize_cancelled_job(
    ctx: _JobExecutionContext,
    job_type: str,
) -> None:
    """任务被取消或停机中断时写入终态与已完成的中间进度。"""
    done_items = [x for x in ctx.batch_item_slots if x is not None]
    cancel_summary: dict[str, Any] | None
    cancel_progress: int | None
    if job_type == "batch_endpoints":
        cancel_summary = _build_batch_summary_dict(
            done_items,
            dropped_cases=ctx.batch_dropped,
            quality_warnings=ctx.batch_warnings,
            probe_observations=ctx.batch_probes,
            preview_specs=ctx.batch_preview_specs,
        )
        cancel_progress = len(done_items)
    elif job_type == "diagnose_run":
        cancel_summary = _build_diagnose_summary_dict(
            run_id=ctx.diag_run_id,
            items=ctx.diag_items_completed,
        )
        cancel_progress = len(ctx.diag_items_completed)
    else:
        cancel_summary = None
        cancel_progress = None
    is_shutdown = ctx.handle.shutdown_requested and not ctx.handle.cancel_requested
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
            ctx.session_factory,
            ctx.job_id,
            status=final_status,
            stage="done",
            stage_message=final_stage_msg,
            progress_completed=cancel_progress,
            result_summary=cancel_summary,
            error_msg=final_err_msg,
            expected_worker_id=ctx.worker_id,
        )
    )


async def _finalize_failed_job(
    session_factory: sessionmaker[Session],
    job_id: int,
    *,
    worker_id: str,
    exc: Exception,
) -> None:
    """将异常终止的 AI 任务标记为 failed 终态，防止任务滞留 pending/running。"""
    try:
        await asyncio.shield(
            asyncio.to_thread(
                _finalize_ai_job,
                session_factory,
                job_id,
                status="failed",
                stage="done",
                stage_message=f"生成失败：{str(exc)[:200]}",
                error_msg=str(exc),
                expected_worker_id=worker_id,
            )
        )
    except Exception as finalize_exc:
        logger.warning(
            "Failed to mark AI job %s as failed after error: %s",
            job_id,
            finalize_exc,
        )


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

    local_handle = handle or _ActiveAiJobHandle(job_id=job_id, cancel_event=asyncio.Event())
    if local_handle.cancel_event is None:
        local_handle.cancel_event = asyncio.Event()

    coord: Any = None
    job_type = ""

    def _is_cancelled() -> bool:
        return bool(local_handle.cancel_requested)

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

    # 快照尚未加载即被取消时的兜底上下文，保证仍走 _finalize_cancelled_job 写入终态
    ctx = _JobExecutionContext(
        session_factory=session_factory,
        job_id=job_id,
        worker_id=worker_id,
        project_id=0,
        payload={},
        settings=active_settings,
        llm_client=active_client,
        cases_dir=active_cases_dir,
        handle=local_handle,
        persist_lock=nullcontext(),
        on_stage=_on_stage,
        is_cancelled=_is_cancelled,
    )

    try:
        _active_ai_jobs[job_id] = local_handle
        coord = get_coordinator(active_settings)
        snapshot = await asyncio.to_thread(_load_job_snapshot, session_factory, job_id)
        if snapshot is None:
            return
        project_id, job_type, payload, initial_status = snapshot
        if initial_status in _TERMINAL_AI_JOB_STATUSES:
            return

        sem: AbstractAsyncContextManager[Any] = (
            _get_ai_job_semaphore(active_settings.max_concurrent_ai_jobs)
            if use_local_semaphore
            else nullcontext()
        )
        persist_lock: AbstractAsyncContextManager[Any] = _DistributedProjectPersistLock(
            project_id, active_settings
        )

        ctx = _JobExecutionContext(
            session_factory=session_factory,
            job_id=job_id,
            worker_id=worker_id,
            project_id=project_id,
            payload=payload,
            settings=active_settings,
            llm_client=active_client,
            cases_dir=active_cases_dir,
            handle=local_handle,
            persist_lock=persist_lock,
            on_stage=_on_stage,
            is_cancelled=_is_cancelled,
            diag_run_id=int(payload.get("run_id") or 0),
        )

        async with sem:
            if _is_cancelled() or await asyncio.to_thread(
                coord.is_ai_job_cancel_signaled, job_id
            ):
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
            monitor_task = asyncio.create_task(
                _monitor_job_loop(ctx, coord, stop_monitor)
            )
            try:
                runner = _JOB_RUNNERS.get(job_type)
                if runner is None:
                    raise AiJobValidationError(f"Unsupported job_type: {job_type}")
                work = asyncio.create_task(runner(ctx))
                local_handle.work_task = work
                await work
            finally:
                stop_monitor.set()
                monitor_task.cancel()
                with suppress(asyncio.CancelledError):
                    await monitor_task

    except asyncio.CancelledError:
        await _finalize_cancelled_job(ctx, job_type)
    except Exception as exc:
        logger.exception("AI generation job %s failed", job_id)
        await _finalize_failed_job(
            session_factory,
            job_id,
            worker_id=worker_id,
            exc=exc,
        )
    finally:
        # 先弹出本地活跃句柄再清理远端取消信号，避免 Redis 异常导致 _active_ai_jobs 永久泄漏
        if _active_ai_jobs.get(job_id) is local_handle:
            _active_ai_jobs.pop(job_id, None)
        if coord is not None:
            with suppress(Exception):
                await asyncio.to_thread(coord.clear_ai_job_cancel_signal, job_id)
