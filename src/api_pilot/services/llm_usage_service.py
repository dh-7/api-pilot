"""Aggregation helpers for LLM token usage analytics and daily quota visibility."""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import db_utc_datetime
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
    stmt = select(LLMUsageLog).order_by(LLMUsageLog.id.desc())
    if project_id is not None:
        stmt = stmt.where(LLMUsageLog.project_id == project_id)
    if days > 0:
        since_dt = db_utc_datetime(db, datetime.now(UTC) - timedelta(days=days))
        stmt = stmt.where(LLMUsageLog.created_at >= since_dt)

    rows = list(db.scalars(stmt).all())

    total_calls = len(rows)
    success_calls = sum(1 for r in rows if r.status == "success")
    error_calls = total_calls - success_calls
    prompt_tokens = sum(r.prompt_tokens for r in rows)
    completion_tokens = sum(r.completion_tokens for r in rows)
    total_tokens = sum(r.total_tokens for r in rows)
    avg_latency = (
        round(sum(r.latency_ms for r in rows) / total_calls, 2) if total_calls > 0 else 0.0
    )

    by_op_buckets: dict[str, list[LLMUsageLog]] = defaultdict(list)
    for row in rows:
        by_op_buckets[row.operation_type].append(row)

    by_operation = [
        LLMUsageOperationBreakdown(
            operation_type=op_type,
            call_count=len(items),
            prompt_tokens=sum(i.prompt_tokens for i in items),
            completion_tokens=sum(i.completion_tokens for i in items),
            total_tokens=sum(i.total_tokens for i in items),
            avg_latency_ms=round(sum(i.latency_ms for i in items) / len(items), 2),
        )
        for op_type, items in sorted(by_op_buckets.items())
    ]

    day_start = db_utc_datetime(
        db,
        datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0),
    )
    today_stmt = select(func.coalesce(func.sum(LLMUsageLog.total_tokens), 0)).where(
        LLMUsageLog.created_at >= day_start
    )
    if project_id is not None:
        today_stmt = today_stmt.where(LLMUsageLog.project_id == project_id)
    today_tokens = int(db.scalar(today_stmt) or 0)

    quota = int(active_settings.llm_daily_token_quota or 0)
    quota_remaining = max(0, quota - today_tokens) if quota > 0 else None

    recent_logs = [LLMUsageLogRead.model_validate(r) for r in rows[: max(1, min(limit, 200))]]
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