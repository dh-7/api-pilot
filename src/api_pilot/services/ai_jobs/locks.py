"""AI 异步任务的进程内句柄注册表与并发/落库互斥锁。"""

from __future__ import annotations

import asyncio
import logging
import weakref
from contextlib import suppress
from dataclasses import dataclass
from typing import Any

from api_pilot.core.async_utils import LoopSemaphoreCache
from api_pilot.core.config import Settings
from api_pilot.core.redis_coord import get_coordinator

logger = logging.getLogger(__name__)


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
