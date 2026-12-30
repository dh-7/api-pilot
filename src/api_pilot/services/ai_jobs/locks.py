"""AI 异步任务的进程内句柄注册表与并发/落库互斥锁。"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import weakref
from contextlib import suppress
from dataclasses import dataclass
from typing import Any

from sqlalchemy import text

from api_pilot.core.async_utils import LoopSemaphoreCache
from api_pilot.core.config import Settings
from api_pilot.core.redis_coord import CoordinatorUnavailableError, get_coordinator

logger = logging.getLogger(__name__)

_PERSIST_LOCK_TTL_SECONDS = 60
_PERSIST_LOCK_RENEW_INTERVAL_SECONDS = 20.0
_PERSIST_LOCK_MAX_ATTEMPTS = 120
_PERSIST_LOCK_RETRY_DELAY_SECONDS = 0.1
_PERSIST_ADVISORY_NAMESPACE = "apipilot:ai_job_persist"


class ProjectPersistLockError(RuntimeError):
    """项目级分布式持久化锁不可用或等待超时，调用方必须 fail-closed 终止写入。"""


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
        self._local_acquired = False
        self._renew_task: asyncio.Task[None] | None = None
        self._lock_lost = False

    @property
    def lock_lost(self) -> bool:
        """续租返回 False 或异常后置位，调用方须在提交前 fail-closed。"""
        return self._lock_lost

    async def __aenter__(self) -> None:
        await self._local_lock.acquire()
        self._local_acquired = True
        try:
            coord = get_coordinator(self._settings)
            for _ in range(_PERSIST_LOCK_MAX_ATTEMPTS):
                try:
                    tok = await asyncio.to_thread(
                        coord.acquire_lock,
                        self._lock_key,
                        ttl_seconds=_PERSIST_LOCK_TTL_SECONDS,
                        raise_on_error=True,
                    )
                except CoordinatorUnavailableError as exc:
                    raise ProjectPersistLockError(
                        "Distributed persist lock unavailable"
                    ) from exc
                if tok is not None:
                    self._dist_token = tok
                    self._lock_lost = False
                    self._renew_task = asyncio.create_task(self._renew_loop(coord, tok))
                    return
                await asyncio.sleep(_PERSIST_LOCK_RETRY_DELAY_SECONDS)
            raise ProjectPersistLockError("Timed out waiting for project persist lock")
        except BaseException:
            await self._release_resources()
            raise

    async def __aexit__(self, *_exc: object) -> None:
        await self._release_resources()

    async def _renew_loop(self, coord: Any, token: str) -> None:
        while True:
            await asyncio.sleep(_PERSIST_LOCK_RENEW_INTERVAL_SECONDS)
            try:
                renewed = await asyncio.to_thread(
                    coord.renew_lock,
                    self._lock_key,
                    token,
                    ttl_seconds=_PERSIST_LOCK_TTL_SECONDS,
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._lock_lost = True
                logger.error(
                    "Failed to renew distributed persist lock %s: %s",
                    self._lock_key,
                    exc,
                )
                break
            if not renewed:
                self._lock_lost = True
                logger.error(
                    "Distributed persist lock %s lost before renewal",
                    self._lock_key,
                )
                break

    def assert_lock_held(self) -> None:
        """提交前校验分布式锁仍由当前持有者掌握，失锁立即 fail-closed。"""
        token = self._dist_token
        if self._lock_lost or not token:
            raise ProjectPersistLockError("Project persist lock lost before commit")
        try:
            held = bool(get_coordinator(self._settings).is_lock_held(self._lock_key, token))
        except Exception as exc:
            raise ProjectPersistLockError(
                "Project persist lock lost before commit"
            ) from exc
        if not held:
            raise ProjectPersistLockError("Project persist lock lost before commit")

    async def _release_resources(self) -> None:
        renew_task = self._renew_task
        self._renew_task = None
        if renew_task is not None:
            renew_task.cancel()
            with suppress(asyncio.CancelledError, Exception):
                await renew_task
        token = self._dist_token
        self._dist_token = None
        try:
            if token is not None:
                with suppress(Exception):
                    coord = get_coordinator(self._settings)
                    await asyncio.to_thread(coord.release_lock, self._lock_key, token)
        finally:
            if self._local_acquired:
                self._local_acquired = False
                self._local_lock.release()


def _advisory_xact_lock_id(lock_key: str) -> int:
    digest = hashlib.sha256(lock_key.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big", signed=True)


def acquire_pg_project_persist_advisory_lock(db: Any, project_id: int) -> None:
    """PostgreSQL 方言下获取事务级项目锁，作为分布式锁失锁后的 DB 兜底互斥。"""
    get_bind = getattr(db, "get_bind", None)
    bind = get_bind() if callable(get_bind) else getattr(db, "bind", None)
    dialect = getattr(bind, "dialect", None)
    if getattr(dialect, "name", "") != "postgresql":
        return
    lock_key = f"{_PERSIST_ADVISORY_NAMESPACE}:project:{project_id}"
    db.execute(
        text("SELECT pg_advisory_xact_lock(:lock_id)"),
        {"lock_id": _advisory_xact_lock_id(lock_key)},
    )


def assert_persist_lock_held(lock_obj: Any) -> None:
    """若锁对象暴露 assert_lock_held 则执行校验，兼容测试替身与自定义锁。"""
    checker = getattr(lock_obj, "assert_lock_held", None)
    if callable(checker):
        checker()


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
