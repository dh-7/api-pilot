"""测试运行状态流转、流式结果入库、不完整运行收口与试跑自动审批。"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select, update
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
    """Transition a TestRun record to running unless already cancelled or terminal."""
    now = utc_now()
    lease_exp = now + timedelta(seconds=max(10, int(lease_seconds)))
    with session_factory() as session:
        run = session.get(TestRun, run_id)
        if run is None or run.status in _TERMINAL_RUN_STATUSES:
            return False
        run.status = "running"
        if run.started_at is None:
            run.started_at = _db_time(session, now)
        if run.claimed_at is None:
            run.claimed_at = _db_time(session, now)
        run.heartbeat_at = _db_time(session, now)
        run.lease_expires_at = _db_time(session, lease_exp)
        if worker_id and not run.worker_id:
            run.worker_id = worker_id
        session.commit()
        return True


def _renew_run_lease(
    session_factory: sessionmaker[Session],
    run_id: int,
    *,
    worker_id: str | None = None,
    lease_seconds: int = 45,
) -> bool:
    """续约运行租约并校验归属权与取消状态（返回 False 表示已失效或被收割）。"""
    now = utc_now()
    lease_exp = now + timedelta(seconds=max(10, int(lease_seconds)))
    with session_factory() as session:
        run = session.get(TestRun, run_id)
        if run is None or run.status in _TERMINAL_RUN_STATUSES:
            return False
        if worker_id and run.worker_id and run.worker_id != worker_id:
            return False
        run.heartbeat_at = _db_time(session, now)
        run.lease_expires_at = _db_time(session, lease_exp)
        session.commit()
        return True


def _mark_run_failed(
    session_factory: sessionmaker[Session],
    run_id: int,
    *,
    worker_id: str | None = None,
) -> None:
    """Transition a TestRun record to failed when subprocess orchestration breaks."""
    with session_factory() as session:
        run = session.get(TestRun, run_id)
        if run is None or run.status in _TERMINAL_RUN_STATUSES:
            return
        if worker_id and run.worker_id and run.worker_id != worker_id:
            logger.warning(
                "Skipping failed mark for run %s: owned by %s instead of %s",
                run_id,
                run.worker_id,
                worker_id,
            )
            return
        now = _db_time(session, utc_now())
        if run.started_at is None:
            run.started_at = now
        run.status = "failed"
        run.lease_expires_at = None
        run.finished_at = now
        session.commit()


def _mark_run_cancelled(session_factory: sessionmaker[Session], run_id: int) -> None:
    """使用条件 UPDATE 原子置为 cancelled，严禁覆盖已达终态的批次。"""
    with session_factory() as session:
        now = _db_time(session, utc_now())
        stmt = (
            update(TestRun)
            .where(TestRun.id == run_id, TestRun.status.notin_(tuple(_TERMINAL_RUN_STATUSES)))
            .values(
                status="cancelled",
                lease_expires_at=None,
                started_at=func.coalesce(TestRun.started_at, now),
                finished_at=func.coalesce(TestRun.finished_at, now),
            )
            .execution_options(synchronize_session=False)
        )
        session.execute(stmt)
        session.commit()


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
    """将子进程流式刷盘的 CaseExecutionResult 增量写入数据库并校验运行态与归属权。"""
    if not items:
        return 0
    with session_factory() as session:
        run = _load_owned_active_run(session, run_id, worker_id=worker_id)
        # 显式要求 status == "running"（不改动 _load_owned_active_run 以保 _finalize_streamed_run）
        if run is None or run.status != "running":
            return -1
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
        inserted = 0
        for item in items:
            if not isinstance(item, dict):
                continue
            cr = _build_case_result_model(run_id, item, valid_case_ids)
            session.add(cr)
            if cr.status == "passed":
                run.passed = int(run.passed or 0) + 1
            elif cr.status == "skipped":
                run.skipped = int(run.skipped or 0) + 1
            else:
                run.failed = int(run.failed or 0) + 1
            run.duration_ms = int(run.duration_ms or 0) + int(cr.duration_ms or 0)
            inserted += 1
        session.commit()
        return inserted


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


def finalize_incomplete_run(
    session_factory: sessionmaker[Session],
    run_id: int,
    *,
    terminal_status: str,
    skip_reason_msg: str,
    planned_items: list[dict[str, Any]] | None = None,
    expected_status: str | None = None,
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
            conds.append(TestRun.status == expected_status)
        if expected_worker_id is not None:
            conds.append(TestRun.worker_id == expected_worker_id)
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
        existing = list(
            session.scalars(
                select(CaseResult)
                .where(CaseResult.run_id == run_id)
                .order_by(CaseResult.id.asc())
            ).all()
        )
        if planned_items:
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
                key = (p.get("case_id"), p.get("dataset_row_index"), str(p.get("case_name", "")))
                if key in recorded_keys:
                    continue
                raw_cid = p.get("case_id")
                cid = raw_cid if isinstance(raw_cid, int) and raw_cid in valid_case_ids else None
                session.add(
                    CaseResult(
                        run_id=run_id,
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


def _finalize_streamed_run(
    session_factory: sessionmaker[Session],
    run_id: int,
    *,
    result_payload: dict[str, Any] | None,
    worker_id: str | None = None,
) -> None:
    with session_factory() as session:
        run = _load_owned_active_run(session, run_id, worker_id=worker_id)
        if run is None:
            return
        _recompute_run_counts(session, run)
        if isinstance(result_payload, dict) and isinstance(result_payload.get("duration_ms"), int):
            run.duration_ms = int(result_payload["duration_ms"])
        run.status = "completed"
        run.lease_expires_at = None
        if run.started_at is None:
            run.started_at = _db_time(session, utc_now())
        run.finished_at = _db_time(session, utc_now())
        _auto_approve_trial_cases_in_session(session, run)
        session.commit()


def _persist_run_result(
    session_factory: sessionmaker[Session],
    run_id: int,
    result_payload: dict[str, Any] | None,
    *,
    worker_id: str | None = None,
) -> None:
    """Persist subprocess execution metrics and CaseResult rows in an isolated session."""
    with session_factory() as session:
        run = _load_owned_active_run(session, run_id, worker_id=worker_id)
        if run is None:
            return
        if run.started_at is None:
            run.started_at = _db_time(session, utc_now())

        if (
            not isinstance(result_payload, dict)
            or not isinstance(result_payload.get("case_results"), list)
        ):
            run.status = "failed"
            run.lease_expires_at = None
            run.finished_at = _db_time(session, utc_now())
            session.commit()
            return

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

        run.status = "completed"
        run.total = int(result_payload.get("total", len(case_items)))
        run.passed = int(result_payload.get("passed", 0))
        run.failed = int(result_payload.get("failed", 0))
        run.skipped = int(result_payload.get("skipped", 0))
        run.duration_ms = int(result_payload.get("duration_ms", 0))
        run.lease_expires_at = None
        run.finished_at = _db_time(session, utc_now())
        session.flush()
        _auto_approve_trial_cases_in_session(session, run)
        session.commit()
