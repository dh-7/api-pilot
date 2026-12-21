"""跨事件循环安全信号量与 PostgreSQL/SQLite 双模原子抢占辅助工具。"""

from __future__ import annotations

import asyncio
import weakref
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session, sessionmaker


class LoopSemaphoreCache:
    """按运行中的 Event Loop 弱引用隔离并发信号量，避免跨 loop 复用报错。"""

    def __init__(self) -> None:
        self._cache: weakref.WeakKeyDictionary[
            asyncio.AbstractEventLoop,
            tuple[int, asyncio.Semaphore],
        ] = weakref.WeakKeyDictionary()

    def get(self, limit: int) -> asyncio.Semaphore:
        size = max(1, int(limit))
        loop = asyncio.get_running_loop()
        cached = self._cache.get(loop)
        if cached is not None and cached[0] == size:
            return cached[1]
        sem = asyncio.Semaphore(size)
        self._cache[loop] = (size, sem)
        return sem


def claim_next_pending_row(
    session_factory: sessionmaker[Session],
    model: Any,
    *,
    worker_id: str,
    lease_seconds: int,
    min_lease_seconds: int,
    now: datetime,
    db_time_fn: Callable[[Session, datetime], Any],
    touch_updated_at: bool = False,
) -> int | None:
    """原子抢占一条 status='pending' 任务行（PG 用 SKIP LOCKED，SQLite 用条件 UPDATE）。"""
    lease_exp = now + timedelta(seconds=max(min_lease_seconds, int(lease_seconds)))
    with session_factory() as session:
        bind = session.get_bind()
        is_pg = bind is not None and bind.dialect.name == "postgresql"
        db_now = db_time_fn(session, now)
        db_lease = db_time_fn(session, lease_exp)

        if is_pg:
            row = session.scalars(
                select(model)
                .where(model.status == "pending")
                .order_by(model.id.asc())
                .with_for_update(skip_locked=True)
                .limit(1)
            ).first()
            if row is None:
                return None
            row.status = "running"
            row.worker_id = worker_id
            row.claimed_at = db_now
            row.heartbeat_at = db_now
            row.lease_expires_at = db_lease
            if row.started_at is None:
                row.started_at = db_now
            if touch_updated_at:
                row.updated_at = db_now
            session.commit()
            return int(row.id)

        candidate_id = session.scalar(
            select(model.id).where(model.status == "pending").order_by(model.id.asc()).limit(1)
        )
        if candidate_id is None:
            return None
        values: dict[str, Any] = {
            "status": "running",
            "worker_id": worker_id,
            "claimed_at": db_now,
            "heartbeat_at": db_now,
            "lease_expires_at": db_lease,
            "started_at": db_now,
        }
        if touch_updated_at:
            values["updated_at"] = db_now
        res = session.execute(
            update(model)
            .where(model.id == candidate_id, model.status == "pending")
            .values(**values)
            .execution_options(synchronize_session=False)
        )
        session.commit()
        return int(candidate_id) if int(getattr(res, "rowcount", 0) or 0) == 1 else None
