"""分布式协同后端：支持 Redis（生产多实例）与进程内内存（离线开发/单测）双模式。"""

from __future__ import annotations

import json
import logging
import secrets
import threading
import time
from collections import defaultdict, deque
from typing import Any, Protocol

from fastapi import HTTPException, status

from api_pilot.core.config import Settings, get_settings

logger = logging.getLogger(__name__)

_RATE_LIMIT_LUA = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local cutoff = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local ttl_ms = tonumber(ARGV[4])
local member = ARGV[5]
redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
local count = redis.call('ZCARD', key)
if count >= limit then
    redis.call('PEXPIRE', key, ttl_ms)
    return 0
end
redis.call('ZADD', key, now, member)
redis.call('PEXPIRE', key, ttl_ms)
return 1
"""

_RELEASE_LOCK_LUA = """
if redis.call('GET', KEYS[1]) == ARGV[1] then
    return redis.call('DEL', KEYS[1])
end
return 0
"""


class CoordinatorBackend(Protocol):
    """分布式协同接口：限流、互斥锁、跨节点取消广播、临时状态与 Worker 心跳。"""

    @property
    def mode(self) -> str: ...

    def check_rate_limit(
        self,
        scope: str,
        key: str,
        *,
        limit_per_minute: int,
        window_seconds: float = 60.0,
    ) -> None: ...

    def acquire_lock(self, lock_key: str, *, ttl_seconds: int = 30) -> str | None: ...

    def release_lock(self, lock_key: str, token: str) -> None: ...

    def publish_run_cancel(self, run_id: int, *, ttl_seconds: int = 3600) -> None: ...

    def is_cancel_signaled(self, run_id: int) -> bool: ...

    def clear_cancel_signal(self, run_id: int) -> None: ...

    def publish_ai_job_cancel(self, job_id: int, *, ttl_seconds: int = 3600) -> None: ...

    def is_ai_job_cancel_signaled(self, job_id: int) -> bool: ...

    def clear_ai_job_cancel_signal(self, job_id: int) -> None: ...

    def set_ephemeral(
        self,
        namespace: str,
        key: str,
        data: dict[str, Any],
        *,
        ttl_seconds: int = 300,
    ) -> None: ...

    def pop_ephemeral(self, namespace: str, key: str) -> dict[str, Any] | None: ...

    def heartbeat_worker(self, worker_id: str, *, ttl_seconds: int = 30) -> None: ...

    def remove_worker(self, worker_id: str) -> None: ...

    def count_online_workers(self) -> int: ...

    def ping(self) -> tuple[bool, float | None]: ...

    def reset(self) -> None: ...


class InMemoryCoordinator:
    """线程安全的进程内协同实现（无外部 Redis 依赖时自动启用）。"""

    mode = "in_memory"

    def __init__(self, *, max_keys: int = 10_000) -> None:
        self._lock = threading.Lock()
        self._windows: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._last_seen: dict[tuple[str, str], float] = {}
        self._max_keys = max(100, int(max_keys))
        self._ops = 0
        self._locks: dict[str, tuple[str, float]] = {}
        self._cancels: dict[int, float] = {}
        self._ai_job_cancels: dict[int, float] = {}
        self._ephemeral: dict[tuple[str, str], tuple[dict[str, Any], float]] = {}
        self._workers: dict[str, float] = {}

    def _evict_rate_keys(self, now: float, cutoff: float) -> None:
        stale = [k for k, q in self._windows.items() if not q or q[-1] <= cutoff]
        for k in stale:
            self._windows.pop(k, None)
            self._last_seen.pop(k, None)
        while len(self._windows) >= self._max_keys and self._last_seen:
            oldest = min(self._last_seen, key=lambda item: self._last_seen[item])
            self._windows.pop(oldest, None)
            self._last_seen.pop(oldest, None)

    def check_rate_limit(
        self,
        scope: str,
        key: str,
        *,
        limit_per_minute: int,
        window_seconds: float = 60.0,
    ) -> None:
        if limit_per_minute <= 0:
            return
        now = time.monotonic()
        cutoff = now - window_seconds
        composite = (scope, key or "anonymous")
        with self._lock:
            self._ops += 1
            if self._ops % 256 == 0 or (
                composite not in self._windows and len(self._windows) >= self._max_keys
            ):
                self._evict_rate_keys(now, cutoff)
            q = self._windows[composite]
            while q and q[0] <= cutoff:
                q.popleft()
            self._last_seen[composite] = now
            if len(q) >= limit_per_minute:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail=f"Rate limit exceeded for {scope} (limit={limit_per_minute}/min)",
                )
            q.append(now)

    def acquire_lock(self, lock_key: str, *, ttl_seconds: int = 30) -> str | None:
        now = time.monotonic()
        token = secrets.token_hex(12)
        with self._lock:
            existing = self._locks.get(lock_key)
            if existing is not None and existing[1] > now:
                return None
            self._locks[lock_key] = (token, now + max(1, int(ttl_seconds)))
            return token

    def release_lock(self, lock_key: str, token: str) -> None:
        with self._lock:
            existing = self._locks.get(lock_key)
            if existing is not None and existing[0] == token:
                self._locks.pop(lock_key, None)

    def publish_run_cancel(self, run_id: int, *, ttl_seconds: int = 3600) -> None:
        with self._lock:
            self._cancels[run_id] = time.monotonic() + max(10, int(ttl_seconds))

    def is_cancel_signaled(self, run_id: int) -> bool:
        now = time.monotonic()
        with self._lock:
            exp = self._cancels.get(run_id)
            if exp is None:
                return False
            if exp <= now:
                self._cancels.pop(run_id, None)
                return False
            return True

    def clear_cancel_signal(self, run_id: int) -> None:
        with self._lock:
            self._cancels.pop(run_id, None)

    def publish_ai_job_cancel(self, job_id: int, *, ttl_seconds: int = 3600) -> None:
        with self._lock:
            self._ai_job_cancels[job_id] = time.monotonic() + max(10, int(ttl_seconds))

    def is_ai_job_cancel_signaled(self, job_id: int) -> bool:
        now = time.monotonic()
        with self._lock:
            exp = self._ai_job_cancels.get(job_id)
            if exp is None:
                return False
            if exp <= now:
                self._ai_job_cancels.pop(job_id, None)
                return False
            return True

    def clear_ai_job_cancel_signal(self, job_id: int) -> None:
        with self._lock:
            self._ai_job_cancels.pop(job_id, None)

    def set_ephemeral(
        self,
        namespace: str,
        key: str,
        data: dict[str, Any],
        *,
        ttl_seconds: int = 300,
    ) -> None:
        with self._lock:
            self._ephemeral[(namespace, key)] = (
                dict(data),
                time.monotonic() + max(1, int(ttl_seconds)),
            )

    def pop_ephemeral(self, namespace: str, key: str) -> dict[str, Any] | None:
        now = time.monotonic()
        with self._lock:
            entry = self._ephemeral.pop((namespace, key), None)
            if entry is None:
                return None
            payload, exp = entry
            if exp <= now:
                return None
            return dict(payload)

    def heartbeat_worker(self, worker_id: str, *, ttl_seconds: int = 30) -> None:
        with self._lock:
            self._workers[worker_id] = time.monotonic() + max(5, int(ttl_seconds))

    def remove_worker(self, worker_id: str) -> None:
        with self._lock:
            self._workers.pop(worker_id, None)

    def count_online_workers(self) -> int:
        now = time.monotonic()
        with self._lock:
            stale = [wid for wid, exp in self._workers.items() if exp <= now]
            for wid in stale:
                self._workers.pop(wid, None)
            return len(self._workers)

    def ping(self) -> tuple[bool, float | None]:
        return True, 0.0

    def reset(self) -> None:
        with self._lock:
            self._windows.clear()
            self._last_seen.clear()
            self._ops = 0
            self._locks.clear()
            self._cancels.clear()
            self._ai_job_cancels.clear()
            self._ephemeral.clear()
            self._workers.clear()


class RedisCoordinator:
    """基于 Redis 7 的跨节点协同实现（Lua 原子限流、分布式锁、Pub/Sub 与 Worker 注册）。"""

    mode = "redis"

    def __init__(self, redis_url: str) -> None:
        import redis

        self._url = redis_url
        self._client = redis.Redis.from_url(
            redis_url,
            decode_responses=True,
            socket_timeout=3.0,
            socket_connect_timeout=3.0,
        )

    def check_rate_limit(
        self,
        scope: str,
        key: str,
        *,
        limit_per_minute: int,
        window_seconds: float = 60.0,
    ) -> None:
        if limit_per_minute <= 0:
            return
        now_ms = int(time.time() * 1000)
        window_ms = max(1000, int(window_seconds * 1000))
        cutoff_ms = now_ms - window_ms
        redis_key = f"apipilot:rl:{scope}:{key or 'anonymous'}"
        member = f"{now_ms}:{secrets.token_hex(6)}"
        allowed = int(
            self._client.eval(  # type: ignore[arg-type]
                _RATE_LIMIT_LUA,
                1,
                redis_key,
                str(now_ms),
                str(cutoff_ms),
                str(int(limit_per_minute)),
                str(window_ms + 5000),
                member,
            )
        )
        if allowed == 0:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Rate limit exceeded for {scope} (limit={limit_per_minute}/min)",
            )

    def acquire_lock(self, lock_key: str, *, ttl_seconds: int = 30) -> str | None:
        token = secrets.token_hex(12)
        ok = self._client.set(
            f"apipilot:lock:{lock_key}",
            token,
            nx=True,
            ex=max(1, int(ttl_seconds)),
        )
        return token if ok else None

    def release_lock(self, lock_key: str, token: str) -> None:
        try:
            self._client.eval(_RELEASE_LOCK_LUA, 1, f"apipilot:lock:{lock_key}", token)
        except Exception:
            logger.debug("Ignoring Redis lock release failure for %s", lock_key)

    def publish_run_cancel(self, run_id: int, *, ttl_seconds: int = 3600) -> None:
        key = f"apipilot:run:cancel:{run_id}"
        self._client.set(key, "1", ex=max(10, int(ttl_seconds)))
        try:
            self._client.publish("apipilot:run:cancel", str(run_id))
        except Exception:
            logger.debug("Redis pubsub publish failed for run %s", run_id)

    def is_cancel_signaled(self, run_id: int) -> bool:
        return bool(self._client.exists(f"apipilot:run:cancel:{run_id}"))

    def clear_cancel_signal(self, run_id: int) -> None:
        self._client.delete(f"apipilot:run:cancel:{run_id}")

    def publish_ai_job_cancel(self, job_id: int, *, ttl_seconds: int = 3600) -> None:
        key = f"apipilot:ai_job:cancel:{job_id}"
        self._client.set(key, "1", ex=max(10, int(ttl_seconds)))
        try:
            self._client.publish("apipilot:ai_job:cancel", str(job_id))
        except Exception:
            logger.debug("Redis pubsub publish failed for ai job %s", job_id)

    def is_ai_job_cancel_signaled(self, job_id: int) -> bool:
        return bool(self._client.exists(f"apipilot:ai_job:cancel:{job_id}"))

    def clear_ai_job_cancel_signal(self, job_id: int) -> None:
        self._client.delete(f"apipilot:ai_job:cancel:{job_id}")

    def set_ephemeral(
        self,
        namespace: str,
        key: str,
        data: dict[str, Any],
        *,
        ttl_seconds: int = 300,
    ) -> None:
        rkey = f"apipilot:eph:{namespace}:{key}"
        self._client.set(rkey, json.dumps(data, ensure_ascii=False), ex=max(1, int(ttl_seconds)))

    def pop_ephemeral(self, namespace: str, key: str) -> dict[str, Any] | None:
        rkey = f"apipilot:eph:{namespace}:{key}"
        raw = self._client.getdel(rkey)
        if not raw:
            return None
        loaded = json.loads(str(raw))
        return dict(loaded) if isinstance(loaded, dict) else None

    def heartbeat_worker(self, worker_id: str, *, ttl_seconds: int = 30) -> None:
        now = time.time()
        exp = now + max(5, int(ttl_seconds))
        self._client.zadd("apipilot:workers", {worker_id: exp})
        self._client.zremrangebyscore("apipilot:workers", "-inf", now)

    def remove_worker(self, worker_id: str) -> None:
        self._client.zrem("apipilot:workers", worker_id)

    def count_online_workers(self) -> int:
        now = time.time()
        self._client.zremrangebyscore("apipilot:workers", "-inf", now)
        return int(self._client.zcard("apipilot:workers") or 0)

    def ping(self) -> tuple[bool, float | None]:
        t0 = time.perf_counter()
        try:
            ok = bool(self._client.ping())
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return ok, latency_ms
        except Exception:
            return False, None

    def reset(self) -> None:
        prefixes = (
            "apipilot:rl:*",
            "apipilot:lock:*",
            "apipilot:eph:*",
            "apipilot:run:cancel:*",
            "apipilot:ai_job:cancel:*",
        )
        for prefix in prefixes:
            keys = list(self._client.scan_iter(match=prefix, count=200))
            if keys:
                self._client.delete(*keys)
        self._client.delete("apipilot:workers")


_coord_lock = threading.Lock()
_in_memory_singleton = InMemoryCoordinator()
_redis_singletons: dict[str, RedisCoordinator] = {}


def get_coordinator(settings: Settings | None = None) -> CoordinatorBackend:
    """根据运行配置返回 Redis 或内存协同后端实例。"""
    active = settings or get_settings()
    url = (active.redis_url or "").strip()
    if not url:
        return _in_memory_singleton
    with _coord_lock:
        existing = _redis_singletons.get(url)
        if existing is None:
            existing = RedisCoordinator(url)
            _redis_singletons[url] = existing
        return existing


def reset_coordinator() -> None:
    """清理默认内存协同器状态（供单元测试隔离使用）。"""
    _in_memory_singleton.reset()
