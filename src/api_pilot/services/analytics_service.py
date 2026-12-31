"""Execution history trend aggregation and Flaky test stability analytics."""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, timedelta
from typing import Any

from sqlalchemy import case, func, literal_column, select
from sqlalchemy.orm import Session

from api_pilot.models import CaseResult, TestCase, TestRun, TestSuite
from api_pilot.models.base import utc_now
from api_pilot.schemas.schedule import (
    DailyTrendBucket,
    FlakyCaseItem,
    ProjectFlakyReport,
    ProjectTrendsReport,
    TrendPointRead,
)

_TERMINAL_RUN_STATUSES = (
    "completed",
    "failed",
    "cancelled",
    "timed_out",
    "interrupted",
)


def get_project_trends(
    db: Session,
    project_id: int,
    *,
    days: int = 30,
    limit: int = 50,
) -> ProjectTrendsReport:
    """聚合项目近期测试运行趋势（按天汇总与最近 N 批次明细）。"""
    safe_days = max(1, min(days, 365))
    safe_limit = max(1, min(limit, 200))
    cutoff = utc_now() - timedelta(days=safe_days)

    suites = list(
        db.scalars(select(TestSuite).where(TestSuite.project_id == project_id)).all()
    )
    suite_name_by_id = {s.id: s.name for s in suites}
    if not suite_name_by_id:
        return ProjectTrendsReport(
            project_id=project_id,
            days=safe_days,
            total_runs=0,
            overall_pass_rate=0.0,
            avg_duration_ms=0,
            daily=[],
            recent_runs=[],
        )

    # 轻量列投影 + SQL 窗口下推：避免加载大 JSON 快照且不截断汇总批次
    run_rows = db.execute(
        select(
            TestRun.id,
            TestRun.suite_id,
            TestRun.status,
            TestRun.trigger_source,
            TestRun.total,
            TestRun.passed,
            TestRun.failed,
            TestRun.skipped,
            TestRun.duration_ms,
            TestRun.started_at,
            TestRun.finished_at,
        )
        .where(
            TestRun.suite_id.in_(list(suite_name_by_id.keys())),
            TestRun.status.in_(_TERMINAL_RUN_STATUSES),
            func.coalesce(TestRun.started_at, TestRun.finished_at) >= cutoff,
        )
        .order_by(TestRun.id.desc())
    ).all()

    filtered_runs: list[Any] = []
    for row in run_rows:
        ts = row.started_at or row.finished_at
        if ts is not None:
            aware_ts = ts.replace(tzinfo=UTC) if ts.tzinfo is None else ts.astimezone(UTC)
            if aware_ts < cutoff:
                continue
        filtered_runs.append(row)

    recent_slice = filtered_runs[:safe_limit]
    daily_map: dict[str, list[Any]] = defaultdict(list)
    total_cases = 0
    total_passed = 0
    total_duration = 0

    for row in filtered_runs:
        total_cases += int(row.total or 0)
        total_passed += int(row.passed or 0)
        total_duration += int(row.duration_ms or 0)
        ts = row.started_at or row.finished_at or utc_now()
        day_key = ts.strftime("%Y-%m-%d")
        daily_map[day_key].append(row)

    daily_buckets: list[DailyTrendBucket] = []
    for day_key in sorted(daily_map.keys()):
        day_runs = daily_map[day_key]
        d_total = sum(int(r.total or 0) for r in day_runs)
        d_passed = sum(int(r.passed or 0) for r in day_runs)
        d_failed = sum(int(r.failed or 0) for r in day_runs)
        d_skipped = sum(int(r.skipped or 0) for r in day_runs)
        d_avg_dur = int(
            round(sum(int(r.duration_ms or 0) for r in day_runs) / max(1, len(day_runs)))
        )
        daily_buckets.append(
            DailyTrendBucket(
                date=day_key,
                run_count=len(day_runs),
                total_cases=d_total,
                passed_cases=d_passed,
                failed_cases=d_failed,
                skipped_cases=d_skipped,
                pass_rate=round((d_passed / d_total) * 100.0, 2) if d_total > 0 else 0.0,
                avg_duration_ms=d_avg_dur,
            )
        )

    recent_points = [
        TrendPointRead(
            run_id=r.id,
            suite_id=r.suite_id,
            suite_name=suite_name_by_id.get(r.suite_id, f"Suite #{r.suite_id}"),
            status=r.status,
            trigger_source=r.trigger_source or "manual",
            total=int(r.total or 0),
            passed=int(r.passed or 0),
            failed=int(r.failed or 0),
            skipped=int(r.skipped or 0),
            pass_rate=(
                round((int(r.passed or 0) / int(r.total or 0)) * 100.0, 2)
                if int(r.total or 0) > 0
                else 0.0
            ),
            duration_ms=int(r.duration_ms or 0),
            started_at=r.started_at,
        )
        for r in reversed(recent_slice)
    ]

    return ProjectTrendsReport(
        project_id=project_id,
        days=safe_days,
        total_runs=len(filtered_runs),
        overall_pass_rate=(
            round((total_passed / total_cases) * 100.0, 2) if total_cases > 0 else 0.0
        ),
        avg_duration_ms=(
            int(round(total_duration / max(1, len(filtered_runs))))
            if filtered_runs
            else 0
        ),
        daily=daily_buckets,
        recent_runs=recent_points,
    )


def get_project_flaky_cases(
    db: Session,
    project_id: int,
    *,
    limit: int = 30,
    min_runs: int = 2,
    window_per_case: int = 20,
) -> ProjectFlakyReport:
    """分析项目历史结果中的 Flaky 用例（状态翻转率 + 重试恢复率综合评分）。"""
    safe_limit = max(1, min(limit, 100))
    safe_min_runs = max(1, min(min_runs, 20))
    safe_window = max(1, int(window_per_case))

    # SQL 窗口函数按组仅取最近 window_per_case 条，避免无界全表加载到 Python 内存；
    # 同一 case_id 改名后仍归入同一分组，仅当 case_id 为空（用例已删）时回退按 case_name 区分。
    partition_cols: list[Any] = [
        CaseResult.case_id,
        case(
            (CaseResult.case_id.is_(None), CaseResult.case_name),
            else_=literal_column("''"),
        ),
    ]
    windowed = (
        select(
            CaseResult.id.label("result_id"),
            CaseResult.case_id.label("case_id"),
            CaseResult.case_name.label("case_name"),
            CaseResult.status.label("status"),
            CaseResult.attempts.label("attempts"),
            func.row_number()
            .over(partition_by=partition_cols, order_by=CaseResult.id.desc())
            .label("rn"),
        )
        .join(TestRun, CaseResult.run_id == TestRun.id)
        .join(TestSuite, TestRun.suite_id == TestSuite.id)
        .where(TestSuite.project_id == project_id)
        .subquery()
    )
    rows = db.execute(
        select(
            windowed.c.result_id,
            windowed.c.case_id,
            windowed.c.case_name,
            windowed.c.status,
            windowed.c.attempts,
        )
        .where(windowed.c.rn <= safe_window)
        .order_by(windowed.c.result_id.asc())
    ).all()

    grouped: dict[tuple[int | None, str | None], list[tuple[str, int, str]]] = defaultdict(list)
    for row in rows:
        row_name = str(row.case_name or "")
        group_key: tuple[int | None, str | None] = (
            (None, row_name) if row.case_id is None else (row.case_id, None)
        )
        grouped[group_key].append(
            (str(row.status), int(row.attempts or 1), row_name)
        )

    case_ids_needing_name = {
        case_id
        for (case_id, _fallback), history in grouped.items()
        if case_id is not None and not (history and history[-1][2])
    }
    case_names_by_id: dict[int, str] = {}
    if case_ids_needing_name:
        case_names_by_id = {
            int(cid): str(name or "")
            for cid, name in db.execute(
                select(TestCase.id, TestCase.name).where(
                    TestCase.id.in_(case_ids_needing_name)
                )
            ).all()
        }

    items: list[FlakyCaseItem] = []
    for (case_id, fallback_name), history in grouped.items():
        window = history[-safe_window:]
        if len(window) < safe_min_runs:
            continue
        latest_name = window[-1][2]
        if case_id is None:
            case_name = latest_name or fallback_name or ""
        else:
            case_name = latest_name or case_names_by_id.get(case_id, "")
        if not case_name:
            case_name = f"Case #{case_id}" if case_id is not None else "Unknown Case"

        # 仅对非 skipped 的实质执行计算翻转率（避免上游 Fail-Fast 干扰稳定度）
        non_skipped = [r for r in window if r[0] != "skipped"]
        passed = sum(1 for r in window if r[0] == "passed")
        failed = sum(1 for r in window if r[0] in {"failed", "error"})
        skipped = sum(1 for r in window if r[0] == "skipped")

        transitions = 0
        prev_ok: bool | None = None
        for r in non_skipped:
            cur_ok = r[0] == "passed"
            if prev_ok is not None and cur_ok != prev_ok:
                transitions += 1
            prev_ok = cur_ok

        eff_count = len(non_skipped)
        flip_rate = (
            round(transitions / (eff_count - 1), 4) if eff_count >= 2 else 0.0
        )
        fail_rate = round(failed / eff_count, 4) if eff_count > 0 else 0.0

        retry_recovered = sum(
            1
            for r in non_skipped
            if r[0] == "passed" and r[1] > 1
        )
        retry_recovered_rate = (
            round(retry_recovered / eff_count, 4) if eff_count > 0 else 0.0
        )

        # 综合 Flaky 评分：状态翻转占核心权重，重试勉强恢复次之（持续全失败不算 Flaky，算稳定缺陷）
        flaky_score = round(
            min(100.0, (flip_rate * 70.0) + (retry_recovered_rate * 30.0)),
            2,
        )
        if flaky_score >= 25.0 or (transitions >= 2):
            stability = "flaky"
        elif flaky_score > 0.0 or retry_recovered > 0:
            stability = "watch"
        else:
            stability = "stable"

        items.append(
            FlakyCaseItem(
                case_id=case_id,
                case_name=case_name,
                executions=len(window),
                passed=passed,
                failed=failed,
                skipped=skipped,
                transitions=transitions,
                flip_rate=flip_rate,
                fail_rate=fail_rate,
                retry_recovered_count=retry_recovered,
                retry_recovered_rate=retry_recovered_rate,
                flaky_score=flaky_score,
                stability=stability,
                recent_statuses=[r[0] for r in window[-10:]],
            )
        )

    items.sort(key=lambda x: (x.flaky_score, x.transitions, x.fail_rate), reverse=True)
    flaky_count = sum(1 for x in items if x.stability == "flaky")
    watch_count = sum(1 for x in items if x.stability == "watch")

    return ProjectFlakyReport(
        project_id=project_id,
        analyzed_cases=len(items),
        flaky_count=flaky_count,
        watch_count=watch_count,
        cases=items[:safe_limit],
    )
