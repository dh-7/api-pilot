"""Aggregation helpers for LLM token usage analytics and daily quota visibility."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import and_, case, func, or_, select
from sqlalchemy.orm import Session

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import db_utc_datetime
from api_pilot.core.llm_client import (
    _resolve_effective_timeout_seconds,
    _stale_pending_cutoff,
)
from api_pilot.models import LLMUsageLog
from api_pilot.schemas.auth import (
    LLMUsageLogRead,
    LLMUsageOperationBreakdown,
    ProjectLLMUsageSummary,
)


def get_llm_usage_summary(
    db: Session,
    *,
    project_id: int | None = None,
    days: int = 30,
    limit: int = 50,
    settings: Settings | None = None,
) -> ProjectLLMUsageSummary:
    """Aggregate LLM token consumption, latency, per-operation breakdown, and daily quota."""
    active_settings = settings or get_settings()
    filters: list[Any] = []
    if project_id is not None:
        filters.append(LLMUsageLog.project_id == project_id)
    if days > 0:
        since_dt = db_utc_datetime(db, datetime.now(UTC) - timedelta(days=days))
        filters.append(LLMUsageLog.created_at >= since_dt)

    agg_row = db.execute(
        select(
            func.count(LLMUsageLog.id),
            func.coalesce(
                func.sum(case((LLMUsageLog.status == "success", 1), else_=0)),
                0,
            ),
            func.coalesce(
                func.sum(case((LLMUsageLog.status == "error", 1), else_=0)),
                0,
            ),
            func.coalesce(func.sum(LLMUsageLog.prompt_tokens), 0),
            func.coalesce(func.sum(LLMUsageLog.completion_tokens), 0),
            func.coalesce(func.sum(LLMUsageLog.total_tokens), 0),
            func.coalesce(func.sum(LLMUsageLog.latency_ms), 0),
        ).where(*filters)
    ).one()
    total_calls = int(agg_row[0] or 0)
    success_calls = int(agg_row[1] or 0)
    error_calls = int(agg_row[2] or 0)
    prompt_tokens = int(agg_row[3] or 0)
    completion_tokens = int(agg_row[4] or 0)
    total_tokens = int(agg_row[5] or 0)
    total_latency_ms = int(agg_row[6] or 0)
    avg_latency = round(total_latency_ms / total_calls, 2) if total_calls > 0 else 0.0

    op_rows = db.execute(
        select(
            LLMUsageLog.operation_type,
            func.count(LLMUsageLog.id),
            func.coalesce(func.sum(LLMUsageLog.prompt_tokens), 0),
            func.coalesce(func.sum(LLMUsageLog.completion_tokens), 0),
            func.coalesce(func.sum(LLMUsageLog.total_tokens), 0),
            func.coalesce(func.sum(LLMUsageLog.latency_ms), 0),
        )
        .where(*filters)
        .group_by(LLMUsageLog.operation_type)
        .order_by(LLMUsageLog.operation_type)
    ).all()
    by_operation: list[LLMUsageOperationBreakdown] = []
    for op_row in op_rows:
        op_call_count = int(op_row[1] or 0)
        by_operation.append(
            LLMUsageOperationBreakdown(
                operation_type=str(op_row[0]),
                call_count=op_call_count,
                prompt_tokens=int(op_row[2] or 0),
                completion_tokens=int(op_row[3] or 0),
                total_tokens=int(op_row[4] or 0),
                avg_latency_ms=(
                    round(int(op_row[5] or 0) / op_call_count, 2)
                    if op_call_count > 0
                    else 0.0
                ),
            )
        )

    now_utc = datetime.now(UTC)
    day_start = db_utc_datetime(
        db,
        now_utc.replace(hour=0, minute=0, second=0, microsecond=0),
    )
    resolved_timeout = _resolve_effective_timeout_seconds(db)
    stale_cutoff = db_utc_datetime(
        db,
        _stale_pending_cutoff(
            active_settings,
            effective_timeout_seconds=resolved_timeout,
        ),
    )
    today_stmt = select(func.coalesce(func.sum(LLMUsageLog.total_tokens), 0)).where(
        LLMUsageLog.created_at >= day_start,
        LLMUsageLog.status != "abandoned",
        or_(
            LLMUsageLog.status != "pending",
            and_(
                LLMUsageLog.status == "pending",
                LLMUsageLog.created_at >= stale_cutoff,
            ),
        ),
    )
    if project_id is not None:
        today_stmt = today_stmt.where(LLMUsageLog.project_id == project_id)
    today_tokens = int(db.scalar(today_stmt) or 0)

    quota = int(active_settings.llm_daily_token_quota or 0)
    quota_remaining = max(0, quota - today_tokens) if quota > 0 else None

    recent_stmt = (
        select(LLMUsageLog)
        .where(*filters)
        .order_by(LLMUsageLog.id.desc())
        .limit(max(1, min(limit, 200)))
    )
    recent_logs = [
        LLMUsageLogRead.model_validate(row) for row in db.scalars(recent_stmt).all()
    ]
    return ProjectLLMUsageSummary(
        project_id=project_id,
        total_calls=total_calls,
        success_calls=success_calls,
        error_calls=error_calls,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        total_tokens=total_tokens,
        today_tokens=today_tokens,
        daily_token_quota=quota,
        quota_remaining=quota_remaining,
        avg_latency_ms=avg_latency,
        by_operation=by_operation,
        recent_logs=recent_logs,
    )
