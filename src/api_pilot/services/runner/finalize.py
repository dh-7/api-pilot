"""测试运行状态流转、流式结果入库、不完整运行收口与试跑自动审批。"""

from __future__ import annotations

import logging
from collections.abc import Collection
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import case, func, or_, select, update
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.models import (
    AuditLog,
    CaseResult,
    Project,
    TestCase,
    TestRun,
    TestSuite,
)
from api_pilot.models.base import utc_now

_TERMINAL_RUN_STATUSES = frozenset(
    {"completed", "failed", "cancelled", "timed_out", "interrupted"}
)
_DEFAULT_FAILED_SKIP_REASON = "Skipped: execution failed before producing results"
logger = logging.getLogger(__name__)

class SuiteRunValidationError(ValueError):
    """Raised when a test suite cannot be scheduled due to invalid state."""


class TestRunNotFoundError(LookupError):
    """Raised when the target TestRun ID does not exist."""


class InvalidRunCancelStateError(ValueError):
    """Raised when cancellation is requested for a run already in terminal state."""

def _db_time(session: Session, dt: Any) -> Any:
    bind = session.get_bind()
    if bind is not None and bind.dialect.name == "sqlite" and getattr(dt, "tzinfo", None):
        return dt.replace(tzinfo=None)
    return dt


def _mark_run_running(
    session_factory: sessionmaker[Session],
    run_id: int,
    *,
    worker_id: str | None = None,
    lease_seconds: int = 45,
) -> bool:
    """使用条件原子 UPDATE 将 TestRun 转为 running，防止覆盖并发取消/终态。"""
    now = utc_now()
    lease_exp = now + timedelta(seconds=max(10, int(lease_seconds)))
    with session_factory() as session:
        db_now = _db_time(session, now)
        db_lease = _db_time(session, lease_exp)
        conds: list[Any] = [
            TestRun.id == run_id,
            TestRun.status.notin_(tuple(_TERMINAL_RUN_STATUSES)),
        ]
        values: dict[str, Any] = {
            "status": "running",
            "started_at": func.coalesce(TestRun.started_at, db_now),
            "claimed_at": func.coalesce(TestRun.claimed_at, db_now),
            "heartbeat_at": db_now,
            "lease_expires_at": db_lease,
        }
        if worker_id:
            conds.append(
                or_(
                    TestRun.worker_id.is_(None),
                    TestRun.worker_id == "",
                    TestRun.worker_id == worker_id,
                )
            )
            values["worker_id"] = case(
                (or_(TestRun.worker_id.is_(None), TestRun.worker_id == ""), worker_id),
                else_=TestRun.worker_id,
            )
        upd = session.execute(
            update(TestRun)
            .where(*conds)
            .values(**values)
            .execution_options(synchronize_session=False)
        )
        session.commit()
        return int(getattr(upd, "rowcount", 0) or 0) == 1


def _renew_run_lease(
    session_factory: sessionmaker[Session],
    run_id: int,
    *,
    worker_id: str | None = None,
    lease_seconds: int = 45,
) -> bool:
    """原子条件续约运行租约并校验归属权与非终态（返回 False 表示已取消或被收割）。"""
    now = utc_now()
    lease_exp = now + timedelta(seconds=max(10, int(lease_seconds)))
    with session_factory() as session:
        db_now = _db_time(session, now)
        db_lease = _db_time(session, lease_exp)
        conds: list[Any] = [
            TestRun.id == run_id,
            TestRun.status.notin_(tuple(_TERMINAL_RUN_STATUSES)),
        ]
        if worker_id:
            conds.append(
                or_(
                    TestRun.worker_id.is_(None),
                    TestRun.worker_id == "",
                    TestRun.worker_id == worker_id,
                )
            )
        upd = session.execute(
            update(TestRun)
            .where(*conds)
            .values(heartbeat_at=db_now, lease_expires_at=db_lease)
            .execution_options(synchronize_session=False)
        )
        session.commit()
        return int(getattr(upd, "rowcount", 0) or 0) == 1


def _build_failed_run_planned_items(
    session: Session,
    run: TestRun,
    *,
    cases_dir: Path | None,
) -> list[dict[str, Any]] | None:
    """在失败终态事务内零解密重建计划项，缺套件或坏数据仅告警不阻塞终态落盘。"""
    try:
        with session.begin_nested():
            from api_pilot.services.runner.context_builder import build_run_planned_items

            suite = session.get(TestSuite, run.suite_id)
            if suite is None:
                return None
            return build_run_planned_items(
                session,
                suite,
                cases_dir=cases_dir,
                allow_draft=bool(run.allow_draft),
                case_id_filter=run.case_id_filter,
            )
    except Exception as exc:
        logger.warning("Failed to build planned items for failed run %s: %s", run.id, exc)
        return None


def _mark_run_failed(
    session_factory: sessionmaker[Session],
    run_id: int,
    *,
    worker_id: str | None = None,
    planned_items: list[dict[str, Any]] | None = None,
    cases_dir: Path | None = None,
    skip_reason_msg: str | None = None,
) -> bool:
    """原子置为 failed，并在同一事务内补齐未执行计划项为 skipped 后重算计数。"""
    with session_factory() as session:
        now = _db_time(session, utc_now())
        conds: list[Any] = [
            TestRun.id == run_id,
            TestRun.status.notin_(tuple(_TERMINAL_RUN_STATUSES)),
        ]
        if worker_id:
            conds.append(
                or_(
                    TestRun.worker_id.is_(None),
                    TestRun.worker_id == "",
                    TestRun.worker_id == worker_id,
                )
            )
        res = session.execute(
            update(TestRun)
            .where(*conds)
            .values(
                status="failed",
                lease_expires_at=None,
                started_at=func.coalesce(TestRun.started_at, now),
                finished_at=func.coalesce(TestRun.finished_at, now),
            )
            .execution_options(synchronize_session=False)
        )
        rowcount = int(getattr(res, "rowcount", 0) or 0)
        if rowcount != 1:
            session.rollback()
            if worker_id:
                logger.warning(
                    "Skipping failed mark for run %s "
                    "(terminal or owned by another worker than %s)",
                    run_id,
                    worker_id,
                )
            return False

        run = session.get(TestRun, run_id)
        if run is not None:
            effective_planned = planned_items
            if effective_planned is None:
                effective_planned = _build_failed_run_planned_items(
                    session,
                    run,
                    cases_dir=cases_dir,
                )
            if effective_planned:
                _backfill_missing_skipped_and_recompute(
                    session,
                    run,
                    effective_planned,
                    skip_reason_msg=(
                        skip_reason_msg or _DEFAULT_FAILED_SKIP_REASON
                    ),
                )
        session.commit()
        return True


def _mark_run_cancelled(
    session_factory: sessionmaker[Session],
    run_id: int,
    *,
    worker_id: str | None = None,
    planned_items: list[dict[str, Any]] | None = None,
    skip_reason_msg: str = "Skipped: run cancelled",
) -> bool:
    """原子置为 cancelled 并补齐未执行计划项，校验非终态与归属权防孤儿节点误杀。"""
    with session_factory() as session:
        now = _db_time(session, utc_now())
        conds: list[Any] = [
            TestRun.id == run_id,
            TestRun.status.notin_(tuple(_TERMINAL_RUN_STATUSES)),
        ]
        if worker_id:
            conds.append(
                or_(
                    TestRun.worker_id.is_(None),
                    TestRun.worker_id == "",
                    TestRun.worker_id == worker_id,
                )
            )
        stmt = (
            update(TestRun)
            .where(*conds)
            .values(
                status="cancelled",
                lease_expires_at=None,
                started_at=func.coalesce(TestRun.started_at, now),
                finished_at=func.coalesce(TestRun.finished_at, now),
            )
            .execution_options(synchronize_session=False)
        )
        res = session.execute(stmt)
        rowcount = int(getattr(res, "rowcount", 0) or 0)
        if rowcount == 1:
            run = session.get(TestRun, run_id)
            if run is not None:
                _backfill_missing_skipped_and_recompute(
                    session,
                    run,
                    planned_items,
                    skip_reason_msg=skip_reason_msg,
                )
            session.commit()
            return True
        session.rollback()
        # API 取消可能已先行将批次置为 cancelled，此处幂等补齐剩余未落库计划项
        existing = session.get(TestRun, run_id)
        if existing is not None and existing.status == "cancelled":
            _backfill_missing_skipped_and_recompute(
                session,
                existing,
                planned_items,
                skip_reason_msg=skip_reason_msg,
            )
            session.commit()
        return False


def _build_case_result_model(
    run_id: int,
    item: dict[str, Any],
    valid_case_ids: set[int],
) -> CaseResult:
    raw_case_id = item.get("case_id")
    case_id = (
        raw_case_id
        if isinstance(raw_case_id, int) and raw_case_id in valid_case_ids
        else None
    )
    status_val = str(item.get("status", "error"))
    if status_val not in {"passed", "failed", "error", "skipped"}:
        status_val = "error"

    return CaseResult(
        run_id=run_id,
        case_id=case_id,
        case_name=str(item.get("case_name", "")),
        status=status_val,
        duration_ms=int(item.get("duration_ms", 0)),
        actual_request=dict(item.get("actual_request") or {}),
        actual_response=dict(item.get("actual_response") or {}),
        assertion_results=list(item.get("assertion_results") or []),
        coverage_points=list(item.get("coverage_points") or []),
        attempts=int(item.get("attempts", 1)),
        dataset_row_index=item.get("dataset_row_index"),
        error_msg=item.get("error_msg"),
    )


def _ingest_stream_items(
    session_factory: sessionmaker[Session],
    run_id: int,
    items: list[dict[str, Any]],
    *,
    worker_id: str | None = None,
) -> int:
    """将子进程流式刷盘的 CaseExecutionResult 增量写入数据库，通过条件原子 UPDATE 防止终态脏写。"""
    if not items:
        return 0
    with session_factory() as session:
        candidate_ids = {
            item.get("case_id")
            for item in items
            if isinstance(item, dict) and isinstance(item.get("case_id"), int)
        }
        valid_case_ids: set[int] = set()
        if candidate_ids:
            valid_case_ids = set(
                session.scalars(
                    select(TestCase.id).where(TestCase.id.in_(candidate_ids))
                ).all()
            )
        models: list[CaseResult] = []
        delta_passed = 0
        delta_skipped = 0
        delta_failed = 0
        delta_duration = 0
        for item in items:
            if not isinstance(item, dict):
                continue
            cr = _build_case_result_model(run_id, item, valid_case_ids)
            models.append(cr)
            if cr.status == "passed":
                delta_passed += 1
            elif cr.status == "skipped":
                delta_skipped += 1
            else:
                delta_failed += 1
            delta_duration += int(cr.duration_ms or 0)
        if not models:
            return 0

        # 先以条件原子 UPDATE 锁定 TestRun 行并校验 status == 'running' 与归属权，失败即回滚防脏插
        conds: list[Any] = [
            TestRun.id == run_id,
            TestRun.status == "running",
        ]
        if worker_id:
            conds.append(
                or_(
                    TestRun.worker_id.is_(None),
                    TestRun.worker_id == "",
                    TestRun.worker_id == worker_id,
                )
            )
        upd = session.execute(
            update(TestRun)
            .where(*conds)
            .values(
                passed=func.coalesce(TestRun.passed, 0) + delta_passed,
                skipped=func.coalesce(TestRun.skipped, 0) + delta_skipped,
                failed=func.coalesce(TestRun.failed, 0) + delta_failed,
                duration_ms=func.coalesce(TestRun.duration_ms, 0) + delta_duration,
            )
            .execution_options(synchronize_session=False)
        )
        if int(getattr(upd, "rowcount", 0) or 0) != 1:
            session.rollback()
            return -1

        for cr in models:
            session.add(cr)
        session.commit()
        return len(models)


def _recompute_run_counts(session: Session, run: TestRun) -> None:
    session.flush()
    rows = list(
        session.scalars(select(CaseResult).where(CaseResult.run_id == run.id)).all()
    )
    passed = sum(1 for r in rows if r.status == "passed")
    skipped = sum(1 for r in rows if r.status == "skipped")
    failed = sum(1 for r in rows if r.status in {"failed", "error"})
    run.passed = passed
    run.skipped = skipped
    run.failed = failed
    run.total = passed + skipped + failed


def _backfill_missing_skipped_and_recompute(
    session: Session,
    run: TestRun,
    planned_items: list[dict[str, Any]] | None,
    *,
    skip_reason_msg: str,
) -> None:
    """为未落库的计划项补写 skipped 结果并重算批次计数，保证 total 恒等守恒。"""
    if planned_items:
        existing = list(
            session.scalars(select(CaseResult).where(CaseResult.run_id == run.id)).all()
        )
        recorded_keys: set[tuple[int | None, int | None, str]] = {
            (r.case_id, r.dataset_row_index, r.case_name) for r in existing
        }
        candidate_ids = {
            p.get("case_id")
            for p in planned_items
            if isinstance(p.get("case_id"), int)
        }
        valid_case_ids: set[int] = set()
        if candidate_ids:
            valid_case_ids = set(
                session.scalars(
                    select(TestCase.id).where(TestCase.id.in_(candidate_ids))
                ).all()
            )
        for p in planned_items:
            key = (
                p.get("case_id"),
                p.get("dataset_row_index"),
                str(p.get("case_name", "")),
            )
            if key in recorded_keys:
                continue
            raw_cid = p.get("case_id")
            cid = raw_cid if isinstance(raw_cid, int) and raw_cid in valid_case_ids else None
            session.add(
                CaseResult(
                    run_id=run.id,
                    case_id=cid,
                    case_name=str(p.get("case_name", "")),
                    status="skipped",
                    duration_ms=0,
                    actual_request={},
                    actual_response={},
                    assertion_results=[],
                    coverage_points=list(p.get("coverage_points") or []),
                    attempts=1,
                    dataset_row_index=p.get("dataset_row_index"),
                    error_msg=skip_reason_msg,
                )
            )
            recorded_keys.add(key)
    _recompute_run_counts(session, run)


def backfill_cancelled_run_skipped(
    session_factory: sessionmaker[Session],
    run_id: int,
    *,
    planned_items: list[dict[str, Any]] | None = None,
    skip_reason_msg: str = "Skipped: run cancelled",
) -> bool:
    """幂等补齐已取消批次缺失的 skipped 结果并重算计数（用于后台取消收敛竞态）。"""
    with session_factory() as session:
        run = session.get(TestRun, run_id)
        if run is None or run.status != "cancelled":
            return False
        _backfill_missing_skipped_and_recompute(
            session,
            run,
            planned_items,
            skip_reason_msg=skip_reason_msg,
        )
        session.commit()
        return True


def finalize_incomplete_run(
    session_factory: sessionmaker[Session],
    run_id: int,
    *,
    terminal_status: str,
    skip_reason_msg: str,
    planned_items: list[dict[str, Any]] | None = None,
    expected_status: str | Collection[str] | None = "running",
    expected_worker_id: str | None = None,
    require_expired_before: datetime | None = None,
) -> bool:
    """在超时、崩溃或租约过期后原子抢占终态转换，保留已落库用例结果并补齐 skipped。"""
    now_utc = utc_now()
    with session_factory() as session:
        now = _db_time(session, now_utc)
        conds: list[Any] = [
            TestRun.id == run_id,
            TestRun.status.notin_(list(_TERMINAL_RUN_STATUSES)),
        ]
        if expected_status is not None:
            if isinstance(expected_status, str):
                conds.append(TestRun.status == expected_status)
            else:
                conds.append(TestRun.status.in_(tuple(expected_status)))
        if expected_worker_id is not None:
            conds.append(
                or_(
                    TestRun.worker_id.is_(None),
                    TestRun.worker_id == "",
                    TestRun.worker_id == expected_worker_id,
                )
            )
        if require_expired_before is not None:
            db_before = _db_time(session, require_expired_before)
            conds.append(TestRun.lease_expires_at.is_not(None))
            conds.append(TestRun.lease_expires_at < db_before)

        upd = session.execute(
            update(TestRun)
            .where(*conds)
            .values(
                status=terminal_status,
                lease_expires_at=None,
                finished_at=now,
            )
            .execution_options(synchronize_session=False)
        )
        if int(getattr(upd, "rowcount", 0) or 0) != 1:
            session.rollback()
            return False

        run = session.get(TestRun, run_id)
        if run is None:
            session.rollback()
            return False
        _backfill_missing_skipped_and_recompute(
            session,
            run,
            planned_items,
            skip_reason_msg=skip_reason_msg,
        )
        if run.started_at is None:
            run.started_at = now
        session.commit()
        return True


def _auto_approve_trial_cases_in_session(session: Session, run: TestRun) -> int:
    """在批次完成同一事务内将试跑全通过的草稿用例晋升为 approved，避免完成态可见性竞态。"""
    if not run.allow_draft or run.status != "completed":
        return 0
    suite = session.get(TestSuite, run.suite_id)
    if suite is None:
        return 0
    project = session.get(Project, suite.project_id)
    if project is None or not project.auto_approve_on_trial_pass:
        return 0

    results = list(
        session.scalars(select(CaseResult).where(CaseResult.run_id == run.id)).all()
    )
    statuses_by_case: dict[int, list[str]] = {}
    for cr in results:
        if cr.case_id is not None:
            statuses_by_case.setdefault(cr.case_id, []).append(cr.status)

    now = _db_time(session, utc_now())
    candidate_cases: list[TestCase] = []
    for cid, statuses in statuses_by_case.items():
        if not statuses or not all(st == "passed" for st in statuses):
            continue
        tc = session.get(TestCase, cid)
        if tc is not None and tc.review_status == "draft":
            candidate_cases.append(tc)
    if not candidate_cases:
        return 0

    from api_pilot.services.case_risk import assess_cases_risk_with_db

    risk_map = assess_cases_risk_with_db(session, candidate_cases)
    promoted = 0
    for tc in candidate_cases:
        risk_info = risk_map.get(tc.id)
        if risk_info is not None and risk_info.risk_level == "high":
            logger.info(
                "Skip auto-approve for high-risk draft case %s (%s): %s",
                tc.id,
                tc.case_code,
                "; ".join(risk_info.risk_reasons),
            )
            continue
        tc.review_status = "approved"
        tc.reviewed_at = now
        session.add(
            AuditLog(
                project_id=project.id,
                actor_user_id=None,
                actor_username="system",
                action="case.auto_approve_trial",
                resource_type="test_case",
                resource_id=str(tc.id),
                detail={"run_id": run.id, "case_code": tc.case_code},
            )
        )
        promoted += 1
    return promoted


def _maybe_auto_approve_trial_cases(
    session_factory: sessionmaker[Session],
    run_id: int,
) -> None:
    """当试运行允许草稿且项目开启 auto_approve_on_trial_pass 时，将全通过草稿晋升为 approved。"""
    with session_factory() as session:
        run = session.get(TestRun, run_id)
        if run is None:
            return
        if _auto_approve_trial_cases_in_session(session, run) > 0:
            session.commit()


def _load_owned_active_run(
    session: Session,
    run_id: int,
    *,
    worker_id: str | None,
) -> TestRun | None:
    bind = session.get_bind()
    is_pg = bind is not None and bind.dialect.name == "postgresql"
    stmt = select(TestRun).where(TestRun.id == run_id)
    if is_pg:
        stmt = stmt.with_for_update()
    run = session.scalars(stmt).first()
    if run is None:
        return None
    if run.status in _TERMINAL_RUN_STATUSES:
        logger.warning(
            "Skipping terminal update for run %s: already in state '%s'",
            run_id,
            run.status,
        )
        return None
    if worker_id and run.worker_id and run.worker_id != worker_id:
        logger.warning(
            "Skipping terminal update for run %s: owned by %s instead of %s",
            run_id,
            run.worker_id,
            worker_id,
        )
        return None
    return run


def _claim_terminal_run(
    session: Session,
    run_id: int,
    *,
    target_status: str,
    worker_id: str | None,
    now: Any,
) -> TestRun | None:
    """通过条件原子 UPDATE 抢占 TestRun 终态转换，兼容 SQLite/PG 且严禁覆盖既有终态。"""
    conds: list[Any] = [
        TestRun.id == run_id,
        TestRun.status.notin_(tuple(_TERMINAL_RUN_STATUSES)),
    ]
    if worker_id:
        conds.append(
            or_(
                TestRun.worker_id.is_(None),
                TestRun.worker_id == "",
                TestRun.worker_id == worker_id,
            )
        )
    upd = session.execute(
        update(TestRun)
        .where(*conds)
        .values(
            status=target_status,
            lease_expires_at=None,
            started_at=func.coalesce(TestRun.started_at, now),
            finished_at=now,
        )
        .execution_options(synchronize_session=False)
    )
    if int(getattr(upd, "rowcount", 0) or 0) != 1:
        session.rollback()
        return None
    run = session.get(TestRun, run_id)
    if run is None:
        session.rollback()
        return None
    return run


def _finalize_streamed_run(
    session_factory: sessionmaker[Session],
    run_id: int,
    *,
    result_payload: dict[str, Any] | None,
    worker_id: str | None = None,
) -> bool:
    with session_factory() as session:
        now = _db_time(session, utc_now())
        run = _claim_terminal_run(
            session,
            run_id,
            target_status="completed",
            worker_id=worker_id,
            now=now,
        )
        if run is None:
            return False
        _recompute_run_counts(session, run)
        if isinstance(result_payload, dict) and isinstance(result_payload.get("duration_ms"), int):
            run.duration_ms = int(result_payload["duration_ms"])
        _auto_approve_trial_cases_in_session(session, run)
        session.commit()
        return True


def _persist_run_result(
    session_factory: sessionmaker[Session],
    run_id: int,
    result_payload: dict[str, Any] | None,
    *,
    worker_id: str | None = None,
    planned_items: list[dict[str, Any]] | None = None,
    skip_reason_msg: str = "Skipped: execution failed before producing results",
) -> bool:
    """Persist subprocess execution metrics and CaseResult rows in an isolated session."""
    with session_factory() as session:
        now = _db_time(session, utc_now())
        is_valid = (
            isinstance(result_payload, dict)
            and isinstance(result_payload.get("case_results"), list)
        )
        run = _claim_terminal_run(
            session,
            run_id,
            target_status="completed" if is_valid else "failed",
            worker_id=worker_id,
            now=now,
        )
        if run is None:
            return False
        if not is_valid:
            _backfill_missing_skipped_and_recompute(
                session,
                run,
                planned_items,
                skip_reason_msg=skip_reason_msg,
            )
            session.commit()
            return True

        assert isinstance(result_payload, dict)
        case_items = result_payload["case_results"]
        candidate_case_ids = {
            item.get("case_id")
            for item in case_items
            if isinstance(item, dict) and isinstance(item.get("case_id"), int)
        }
        valid_case_ids: set[int] = set()
        if candidate_case_ids:
            valid_case_ids = set(
                session.scalars(
                    select(TestCase.id).where(TestCase.id.in_(candidate_case_ids))
                ).all()
            )

        for item in case_items:
            if not isinstance(item, dict):
                continue
            session.add(_build_case_result_model(run_id, item, valid_case_ids))

        run.total = int(result_payload.get("total", len(case_items)))
        run.passed = int(result_payload.get("passed", 0))
        run.failed = int(result_payload.get("failed", 0))
        run.skipped = int(result_payload.get("skipped", 0))
        run.duration_ms = int(result_payload.get("duration_ms", 0))
        session.flush()
        _auto_approve_trial_cases_in_session(session, run)
        session.commit()
        return True
