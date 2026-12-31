"""Unified LLM client abstraction supporting mock and OpenAI-compatible modes (ADR-004, ADR-008)."""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import logging
import random
import re
import threading
import time
import uuid
import weakref
from collections import OrderedDict
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import Any, Literal, cast
from urllib.parse import quote, urlsplit

from openai import (
    AsyncOpenAI,
    AuthenticationError,
    BadRequestError,
    NotFoundError,
    PermissionDeniedError,
    UnprocessableEntityError,
)
from sqlalchemy import Connection, Engine, and_, func, or_, select, text, update
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from api_pilot import __version__
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import db_utc_datetime, session_factory_from_db
from api_pilot.core.mock_llm import generate_mock_completion
from api_pilot.core.observability import metrics_registry
from api_pilot.core.security import (
    SSRFBlockedError,
    create_ssrf_safe_async_httpx_client,
    parse_csv_list,
    validate_outbound_url_async,
)
from api_pilot.models import LLMConfig, LLMTaskRoute, LLMUsageLog
from api_pilot.schemas.llm_config import LLM_TASK_LABELS, LLM_TASK_TYPES, LLMTaskType

ConfigSource = Literal["explicit", "task_route", "db_default", "env_fallback"]

ChatTransport = Callable[
    [list[dict[str, str]], "ResolvedLLMConfig"],
    Awaitable[str] | str,
]
MockHandler = Callable[
    [list[dict[str, str]], "ResolvedLLMConfig", dict[str, Any] | None],
    Awaitable[str] | str,
]
AsyncClientFactory = Callable[["ResolvedLLMConfig"], Any]


class LLMClientError(RuntimeError):
    """Base error raised by LLM client operations."""

    status_code: int = 502


class LLMConfigNotFoundError(LLMClientError):
    """Raised when an explicitly requested llm_config_id does not exist."""

    status_code: int = 404


class LLMInvocationError(LLMClientError):
    """Raised when an upstream LLM call fails, times out, or returns an invalid payload."""

    status_code: int = 502


class LLMQuotaExceededError(LLMClientError):
    """Raised when daily LLM token consumption reaches or exceeds the configured quota."""

    status_code: int = 429


class LLMServiceUnavailableError(LLMClientError):
    """Raised when transient coordination contention blocks safe LLM execution."""

    status_code: int = 503


@dataclass(slots=True, frozen=True)
class ResolvedLLMConfig:
    """Effective LLM connection configuration resolved from explicit ID, DB default, or .env."""

    config_id: int | None
    name: str
    provider: str
    base_url: str
    api_key: str
    model: str
    timeout_seconds: int
    source: ConfigSource
    reasoning_effort: str | None = None
    max_tokens: int | None = None
    temperature: float | None = None


@dataclass(slots=True, frozen=True)
class LLMCompletionResult:
    """Normalized completion response paired with resolved config metadata."""

    content: str
    config: ResolvedLLMConfig
    mode: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    latency_ms: int = 0


def _estimate_tokens(text: str) -> int:
    """Heuristic token estimator (~4 chars per token) when upstream usage is absent."""
    cleaned = (text or "").strip()
    if not cleaned:
        return 0
    return max(1, (len(cleaned) + 3) // 4)


def _estimate_messages_tokens(messages: list[dict[str, str]]) -> int:
    total = 0
    for msg in messages:
        total += _estimate_tokens(str(msg.get("content") or "")) + 4
    return max(1, total)


_NON_RETRYABLE_STATUS_CODES = frozenset({400, 401, 403, 404, 422})
_NON_RETRYABLE_OPENAI_ERRORS = (
    AuthenticationError,
    PermissionDeniedError,
    BadRequestError,
    NotFoundError,
    UnprocessableEntityError,
)
_OPENCODE_DEFAULT_USER_AGENT = f"ApiPilot/{__version__}"
# OpenCode Go 要求携带稳定会话 ID 以维持路由一致性与提示词缓存命中
_OPENCODE_SESSION_ID = f"ses_apipilot_{uuid.uuid4().hex[:16]}"
_quota_lock = threading.Lock()
_PENDING_QUOTA_STALE_MIN_SECONDS = 600
# 配额锁 TTL 需覆盖默认 statement_timeout=30000ms，并在持锁期间每 1/3 TTL 后台续租
_QUOTA_LOCK_TTL_SECONDS = 30
_QUOTA_LOCK_RENEW_INTERVAL_SECONDS = _QUOTA_LOCK_TTL_SECONDS / 3.0
_QUOTA_LOCK_DEADLINE_SECONDS = 5.0
_QUOTA_LOCK_INITIAL_BACKOFF_SECONDS = 0.03
_QUOTA_LOCK_MAX_BACKOFF_SECONDS = 0.25
_MAX_RETRY_AFTER_SECONDS = 30.0
_MAX_CLIENT_POOL_SIZE = 16
_SK_SECRET_RE = re.compile(r"sk-[A-Za-z0-9_-]{8,}")
_BEARER_SECRET_RE = re.compile(r"(?i)bearer\s+[A-Za-z0-9._-]+")
logger = logging.getLogger(__name__)

PoolKey = tuple[str, str, str, int, bool, tuple[str, ...]]
@dataclass(slots=True)
class _PooledClientEntry:
    client: Any
    in_flight: int = 0
    retired: bool = False


_pool_lock = threading.Lock()
_loop_client_pools: weakref.WeakKeyDictionary[
    asyncio.AbstractEventLoop, OrderedDict[PoolKey, _PooledClientEntry]
] = weakref.WeakKeyDictionary()


@dataclass(slots=True)
class _CircuitState:
    consecutive_failures: int = 0
    opened_until: float = 0.0
    half_open_in_flight: bool = False


_cb_lock = threading.Lock()
_circuit_breakers: dict[tuple[str, str, str], _CircuitState] = {}


def reset_llm_circuit_breakers() -> None:
    """清理内存中的 LLM 断路器状态（供单元测试隔离使用）。"""
    with _cb_lock:
        _circuit_breakers.clear()


def _circuit_key(resolved: ResolvedLLMConfig) -> tuple[str, str, str]:
    return (
        (resolved.provider or "").strip().lower(),
        (resolved.base_url or "").strip(),
        (resolved.model or "").strip(),
    )


def _check_circuit_breaker(resolved: ResolvedLLMConfig, settings: Settings) -> bool:
    """检查断路器状态：冷却期内拒绝；半开窗口严格仅放行单个并发探针。"""
    threshold = int(getattr(settings, "llm_circuit_breaker_threshold", 5) or 0)
    if threshold <= 0:
        return False
    key = _circuit_key(resolved)
    now = time.monotonic()
    with _cb_lock:
        state = _circuit_breakers.get(key)
        if state is None:
            return False
        if state.opened_until > now:
            raise LLMServiceUnavailableError(
                f"LLM circuit breaker open for {resolved.provider}/{resolved.model}"
            )
        if state.opened_until > 0.0:
            if state.half_open_in_flight:
                raise LLMServiceUnavailableError(
                    f"LLM circuit breaker half-open probe in progress for "
                    f"{resolved.provider}/{resolved.model}"
                )
            state.half_open_in_flight = True
            return True
    return False


def _release_half_open_probe(resolved: ResolvedLLMConfig) -> None:
    key = _circuit_key(resolved)
    with _cb_lock:
        state = _circuit_breakers.get(key)
        if state is not None:
            state.half_open_in_flight = False


def _record_circuit_success(resolved: ResolvedLLMConfig) -> None:
    key = _circuit_key(resolved)
    with _cb_lock:
        state = _circuit_breakers.get(key)
        if state is not None:
            state.consecutive_failures = 0
            state.opened_until = 0.0
            state.half_open_in_flight = False


def _record_circuit_retryable_failure(resolved: ResolvedLLMConfig, settings: Settings) -> bool:
    """记录一次可重试故障，达到阈值则打开断路器并返回 True。"""
    threshold = int(getattr(settings, "llm_circuit_breaker_threshold", 5) or 0)
    if threshold <= 0:
        return False
    cooldown = max(0.05, float(getattr(settings, "llm_circuit_breaker_cooldown_seconds", 30.0)))
    key = _circuit_key(resolved)
    now = time.monotonic()
    with _cb_lock:
        state = _circuit_breakers.get(key)
        if state is None:
            state = _CircuitState()
            _circuit_breakers[key] = state
        # 若此前处于半开探测期失败，直接重置开启状态；否则累加连续失败计数
        if state.opened_until > 0.0 and now >= state.opened_until:
            state.consecutive_failures = threshold
            state.opened_until = now + cooldown
            state.half_open_in_flight = False
            return True
        state.consecutive_failures += 1
        if state.consecutive_failures >= threshold:
            state.opened_until = now + cooldown
            state.half_open_in_flight = False
            return True
        return False


def sanitize_llm_error_message(
    raw_error: object,
    api_key: str | None = None,
    *,
    max_len: int = 1000,
) -> str:
    """擦除上游 LLM 异常文本中的明文 API Key、URL 编码密钥及 Bearer 凭据。"""
    text_msg = str(raw_error or "").strip()
    if not text_msg:
        return "Unknown LLM error"
    cleaned_key = (api_key or "").strip()
    if cleaned_key:
        text_msg = text_msg.replace(cleaned_key, "***")
        encoded_key = quote(cleaned_key, safe="")
        if encoded_key:
            text_msg = text_msg.replace(encoded_key, "***")
    text_msg = _SK_SECRET_RE.sub("sk-***", text_msg)
    text_msg = _BEARER_SECRET_RE.sub("Bearer ***", text_msg)
    if max_len > 0 and len(text_msg) > max_len:
        return text_msg[:max_len]
    return text_msg


def _parse_retry_after_seconds(exc: Exception) -> float | None:
    resp = getattr(exc, "response", None)
    headers = getattr(resp, "headers", None)
    if headers is None:
        return None
    raw_val: str | None = None
    if hasattr(headers, "get"):
        raw_val = headers.get("Retry-After") or headers.get("retry-after")
    if not raw_val or not isinstance(raw_val, str):
        return None
    stripped = raw_val.strip()
    if not stripped:
        return None
    try:
        seconds = float(stripped)
        return max(0.0, min(seconds, _MAX_RETRY_AFTER_SECONDS))
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(stripped)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        delta = (dt - datetime.now(UTC)).total_seconds()
        return max(0.0, min(delta, _MAX_RETRY_AFTER_SECONDS))
    except (TypeError, ValueError):
        return None


async def _safe_close_client(client: Any) -> None:
    """安全关闭 AsyncOpenAI / httpx 客户端，彻底消除协程二次 await RuntimeError。"""
    if client is None or not hasattr(client, "close") or not callable(client.close):
        return
    close_res = client.close()
    if inspect.isawaitable(close_res):
        close_task = asyncio.ensure_future(close_res)
        try:
            await asyncio.shield(close_task)
        except asyncio.CancelledError:
            with suppress(BaseException):
                await close_task
            raise
        except Exception:
            pass


async def _acquire_pooled_entry(
    resolved: ResolvedLLMConfig,
    *,
    allow_private_networks: bool,
    allowed_hosts: tuple[str, ...],
    increment_in_flight: bool = False,
) -> _PooledClientEntry:
    """获取或创建 Event Loop 隔离客户端条目（淘汰满池项时保留仍在飞行的引用直至完成）。"""
    loop = asyncio.get_running_loop()
    key_hash = hashlib.sha256((resolved.api_key or "").encode("utf-8")).hexdigest()
    pool_key: PoolKey = (
        resolved.provider,
        resolved.base_url,
        key_hash,
        int(resolved.timeout_seconds),
        bool(allow_private_networks),
        allowed_hosts,
    )
    evicted_entry: _PooledClientEntry | None = None
    with _pool_lock:
        pool = _loop_client_pools.get(loop)
        if pool is None:
            pool = OrderedDict()
            _loop_client_pools[loop] = pool
        existing = pool.get(pool_key)
        if existing is not None:
            pool.move_to_end(pool_key)
            if increment_in_flight:
                existing.in_flight += 1
            return existing
    new_client = create_async_openai_client(
        api_key=resolved.api_key,
        base_url=resolved.base_url,
        timeout=resolved.timeout_seconds,
        provider=resolved.provider,
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_hosts,
    )
    new_entry = _PooledClientEntry(client=new_client)
    with _pool_lock:
        pool = _loop_client_pools.get(loop)
        if pool is None:
            pool = OrderedDict()
            _loop_client_pools[loop] = pool
        existing = pool.get(pool_key)
        if existing is not None:
            pool.move_to_end(pool_key)
            if increment_in_flight:
                existing.in_flight += 1
            evicted_entry = new_entry
            entry_to_use = existing
        else:
            if increment_in_flight:
                new_entry.in_flight = 1
            pool[pool_key] = new_entry
            if len(pool) > _MAX_CLIENT_POOL_SIZE:
                _k, evicted_entry = pool.popitem(last=False)
                evicted_entry.retired = True
            entry_to_use = new_entry
    if evicted_entry is not None and evicted_entry.in_flight <= 0:
        try:
            await _safe_close_client(evicted_entry.client)
        except BaseException:
            # 淘汰旧客户端期间若被取消，必须回滚新条目的 in_flight 计数防止 Socket 永不释放
            if increment_in_flight:
                should_close_new = False
                with _pool_lock:
                    entry_to_use.in_flight = max(0, entry_to_use.in_flight - 1)
                    if entry_to_use.in_flight == 0 and entry_to_use.retired:
                        should_close_new = True
                        entry_to_use.retired = False
                if should_close_new:
                    with suppress(BaseException):
                        await _safe_close_client(entry_to_use.client)
            raise
    return entry_to_use


async def _get_or_create_pooled_client(
    resolved: ResolvedLLMConfig,
    *,
    allow_private_networks: bool,
    allowed_hosts: tuple[str, ...],
) -> Any:
    """按当前 Event Loop 隔离复用默认 AsyncOpenAI 客户端（LRU 上限 16）。"""
    entry = await _acquire_pooled_entry(
        resolved,
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_hosts,
        increment_in_flight=False,
    )
    return entry.client


@asynccontextmanager
async def _lease_pooled_client(
    resolved: ResolvedLLMConfig,
    *,
    allow_private_networks: bool,
    allowed_hosts: tuple[str, ...],
) -> AsyncIterator[Any]:
    """安全借用池化客户端，防止淘汰或停机在途关闭引发 ClientClosed RuntimeError。"""
    entry = await _acquire_pooled_entry(
        resolved,
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_hosts,
        increment_in_flight=True,
    )
    try:
        yield entry.client
    finally:
        should_close = False
        with _pool_lock:
            entry.in_flight = max(0, entry.in_flight - 1)
            if entry.in_flight == 0 and entry.retired:
                should_close = True
                entry.retired = False
        if should_close:
            await _safe_close_client(entry.client)


async def aclose_cached_llm_clients() -> None:
    """关闭当前 Event Loop 下全部缓存的 LLM 客户端（仍在飞行的标记 retired 后延关闭）。"""
    loop = asyncio.get_running_loop()
    with _pool_lock:
        pool = _loop_client_pools.pop(loop, None)
        entries = list(pool.values()) if pool else []
        idle_clients: list[Any] = []
        for entry in entries:
            entry.retired = True
            if entry.in_flight <= 0:
                entry.retired = False
                idle_clients.append(entry.client)
    for client in idle_clients:
        await _safe_close_client(client)


def build_openai_default_headers(
    *,
    base_url: str,
    provider: str = "",
    session_id: str | None = None,
) -> dict[str, str] | None:
    """为需要特定路由/标识头的兼容网关（如 OpenCode Go）构造默认请求头。"""
    hostname = (urlsplit((base_url or "").strip()).hostname or "").strip().lower().rstrip(".")
    normalized_provider = (provider or "").strip().lower()
    is_opencode = (
        hostname == "opencode.ai"
        or hostname.endswith(".opencode.ai")
        or normalized_provider.startswith("opencode")
    )
    if not is_opencode:
        return None
    resolved_session = (session_id or _OPENCODE_SESSION_ID).strip() or _OPENCODE_SESSION_ID
    return {
        "User-Agent": _OPENCODE_DEFAULT_USER_AGENT,
        "x-opencode-session": resolved_session,
    }


def create_async_openai_client(
    *,
    api_key: str,
    base_url: str,
    timeout: float | int,
    provider: str = "",
    allow_private_networks: bool = True,
    allowed_hosts: Sequence[str] = (),
) -> AsyncOpenAI:
    """统一创建 AsyncOpenAI 客户端并禁用 SDK 内置重试与重定向（内置 SSRF 建连防护）。"""
    http_client = create_ssrf_safe_async_httpx_client(
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_hosts,
        follow_redirects=False,
        timeout=timeout,
    )
    default_headers = build_openai_default_headers(base_url=base_url, provider=provider)
    if default_headers:
        return AsyncOpenAI(
            api_key=api_key,
            base_url=base_url,
            timeout=timeout,
            max_retries=0,
            default_headers=default_headers,
            http_client=cast(Any, http_client),
        )
    return AsyncOpenAI(
        api_key=api_key,
        base_url=base_url,
        timeout=timeout,
        max_retries=0,
        http_client=cast(Any, http_client),
    )


def _is_retryable_llm_error(exc: Exception) -> bool:
    """区分永久错误（400/401/403/404/422 立即失败）与临时故障（429/5xx/网络超时可重试）。"""
    if isinstance(exc, _NON_RETRYABLE_OPENAI_ERRORS):
        return False
    status_code = getattr(exc, "status_code", None)
    if isinstance(status_code, int) and status_code in _NON_RETRYABLE_STATUS_CODES:
        return False
    return True


def _stale_pending_cutoff(
    settings: Settings,
    *,
    effective_timeout_seconds: int | None = None,
    max_retries: int | None = None,
) -> datetime:
    """按有效单次超时与全部重试次数计算 pending 预占的过期截止时间（至少 600s）。"""
    env_timeout = max(1, int(settings.llm_timeout_seconds or 180))
    if effective_timeout_seconds is None or int(effective_timeout_seconds) <= 0:
        effective_timeout = max(_PENDING_QUOTA_STALE_MIN_SECONDS, env_timeout)
    else:
        effective_timeout = max(env_timeout, int(effective_timeout_seconds))
    raw_retries = settings.llm_max_retries if max_retries is None else max_retries
    retries = max(0, int(raw_retries or 0))
    stale_seconds = max(
        _PENDING_QUOTA_STALE_MIN_SECONDS,
        effective_timeout * (retries + 1) + 120,
    )
    return datetime.now(UTC) - timedelta(seconds=stale_seconds)


def _resolve_db_max_llm_timeout_seconds(db: Session) -> int | None:
    """读取 DB 中 LLMConfig/LLMTaskRoute 的最大超时，作为飞行中预占的保守上界。"""
    try:
        with db.no_autoflush:
            config_max = db.scalar(select(func.max(LLMConfig.timeout_seconds)))
            route_max = db.scalar(select(func.max(LLMTaskRoute.timeout_seconds)))
    except Exception:
        return None
    candidates: list[int] = []
    for raw in (config_max, route_max):
        if raw is None:
            continue
        try:
            value = int(raw)
        except (TypeError, ValueError):
            continue
        if value > 0:
            candidates.append(value)
    return max(candidates) if candidates else None


def _resolve_effective_timeout_seconds(
    db: Session,
    *,
    effective_timeout_seconds: int | None = None,
) -> int | None:
    candidates: list[int] = []
    if effective_timeout_seconds is not None and int(effective_timeout_seconds) > 0:
        candidates.append(int(effective_timeout_seconds))
    db_max = _resolve_db_max_llm_timeout_seconds(db)
    if db_max is not None:
        candidates.append(db_max)
    return max(candidates) if candidates else None


def _abandon_stale_pending_quota_rows(
    db: Session,
    *,
    project_id: int | None,
    settings: Settings,
    effective_timeout_seconds: int | None = None,
    max_retries: int | None = None,
) -> int:
    resolved_timeout = _resolve_effective_timeout_seconds(
        db,
        effective_timeout_seconds=effective_timeout_seconds,
    )
    cutoff = db_utc_datetime(
        db,
        _stale_pending_cutoff(
            settings,
            effective_timeout_seconds=resolved_timeout,
            max_retries=max_retries,
        ),
    )
    conds: list[Any] = [
        LLMUsageLog.status == "pending",
        LLMUsageLog.created_at < cutoff,
    ]
    if project_id is not None:
        conds.append(LLMUsageLog.project_id == project_id)
    res = db.execute(
        update(LLMUsageLog)
        .where(*conds)
        .values(
            status="abandoned",
            prompt_tokens=0,
            completion_tokens=0,
            total_tokens=0,
            error_msg="Abandoned stale pending quota reservation",
        )
        .execution_options(synchronize_session=False)
    )
    return int(getattr(res, "rowcount", 0) or 0)


def _quota_lock_key(project_id: int | None) -> str:
    return f"llm_quota:{project_id or 'global'}"


def _quota_advisory_lock_key(lock_key: str) -> int:
    digest = hashlib.sha256(lock_key.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big", signed=True)


def _acquire_pg_advisory_xact_lock(db: Session, lock_key: str) -> None:
    """PostgreSQL 事务级咨询锁作为分布式锁之外的第二道 DB 侧配额防线。"""
    bind = db.get_bind()
    dialect = getattr(bind, "dialect", None)
    if getattr(dialect, "name", "") != "postgresql":
        return
    db.execute(
        text("SELECT pg_advisory_xact_lock(:lock_key)"),
        {"lock_key": _quota_advisory_lock_key(lock_key)},
    )


def _create_pending_quota_reservation(
    db: Session,
    *,
    resolved: ResolvedLLMConfig,
    operation_type: str,
    project_id: int | None,
    user_id: int | None,
    estimated_prompt_tokens: int,
    settings: Settings,
    verify_lock_fn: Callable[[], bool] | None = None,
    commit: bool = True,
) -> LLMUsageLog:
    lock_key = _quota_lock_key(project_id)
    with _quota_lock:
        _acquire_pg_advisory_xact_lock(db, lock_key)
        _abandon_stale_pending_quota_rows(
            db,
            project_id=project_id,
            settings=settings,
            effective_timeout_seconds=resolved.timeout_seconds,
        )
        check_daily_token_quota(
            db,
            project_id=project_id,
            settings=settings,
            effective_timeout_seconds=resolved.timeout_seconds,
        )
        reserved = LLMUsageLog(
            project_id=project_id,
            user_id=user_id,
            llm_config_id=resolved.config_id,
            provider=resolved.provider,
            model=resolved.model,
            operation_type=operation_type,
            prompt_tokens=max(0, int(estimated_prompt_tokens)),
            completion_tokens=0,
            total_tokens=max(0, int(estimated_prompt_tokens)),
            latency_ms=0,
            status="pending",
            error_msg=None,
        )
        db.add(reserved)
        if verify_lock_fn is not None:
            lock_valid = False
            try:
                lock_valid = bool(verify_lock_fn())
            except Exception:
                lock_valid = False
            if not lock_valid:
                if commit:
                    db.rollback()
                elif reserved in db:
                    db.expunge(reserved)
                raise LLMServiceUnavailableError(
                    "LLM quota lock lost before commit, please retry"
                )
        if commit:
            db.commit()
            db.refresh(reserved)
        else:
            db.flush([reserved])
        return reserved


def _create_pending_quota_reservation_locally(
    db: Session,
    *,
    resolved: ResolvedLLMConfig,
    operation_type: str,
    project_id: int | None,
    user_id: int | None,
    estimated_prompt_tokens: int,
    settings: Settings,
    verify_lock_fn: Callable[[], bool] | None = None,
) -> int:
    """在调用方已有事务内预占配额（禁止 commit/rollback，仅 flush 待同步行）。"""
    with db.no_autoflush:
        row = _create_pending_quota_reservation(
            db,
            resolved=resolved,
            operation_type=operation_type,
            project_id=project_id,
            user_id=user_id,
            estimated_prompt_tokens=estimated_prompt_tokens,
            settings=settings,
            verify_lock_fn=verify_lock_fn,
            commit=False,
        )
    return int(row.id)


def _create_pending_quota_reservation_in_factory(
    factory: Any,
    *,
    resolved: ResolvedLLMConfig,
    operation_type: str,
    project_id: int | None,
    user_id: int | None,
    estimated_prompt_tokens: int,
    settings: Settings,
    verify_lock_fn: Callable[[], bool] | None = None,
) -> int:
    with factory() as sub_db:
        row = _create_pending_quota_reservation(
            sub_db,
            resolved=resolved,
            operation_type=operation_type,
            project_id=project_id,
            user_id=user_id,
            estimated_prompt_tokens=estimated_prompt_tokens,
            settings=settings,
            verify_lock_fn=verify_lock_fn,
        )
        return int(row.id)


async def _reserve_quota_if_needed_async(
    db: Session,
    *,
    resolved: ResolvedLLMConfig,
    operation_type: str,
    project_id: int | None,
    user_id: int | None,
    estimated_prompt_tokens: int,
    settings: Settings,
    caller_had_transaction: bool = False,
) -> int | None:
    """异步非阻塞分布式配额预占（子线程开独立 Session，绝不跨线程共享活动连接）。"""
    quota = int(settings.llm_daily_token_quota or 0)
    if quota <= 0:
        return None
    # 仅当调用方进入前未开事务时，才释放本次读配置隐式开启的只读事务
    if (
        not caller_had_transaction
        and db.in_transaction()
        and not db.new
        and not db.dirty
        and not db.deleted
    ):
        db.rollback()
    from api_pilot.core.redis_coord import CoordinatorUnavailableError, get_coordinator

    coord = get_coordinator(settings)
    lock_key = _quota_lock_key(project_id)
    ttl_seconds = _QUOTA_LOCK_TTL_SECONDS
    deadline = time.monotonic() + _QUOTA_LOCK_DEADLINE_SECONDS
    backoff = _QUOTA_LOCK_INITIAL_BACKOFF_SECONDS
    dist_token: str | None = None
    while True:
        try:
            dist_token = await asyncio.to_thread(
                coord.acquire_lock,
                lock_key,
                ttl_seconds=ttl_seconds,
                raise_on_error=True,
            )
        except CoordinatorUnavailableError as exc:
            raise LLMServiceUnavailableError(
                "Distributed quota coordinator unavailable, please retry"
            ) from exc
        if dist_token is not None:
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise LLMServiceUnavailableError("LLM quota lock contention, please retry")
        await asyncio.sleep(min(backoff + random.uniform(0.0, 0.01), remaining))
        backoff = min(backoff * 2, _QUOTA_LOCK_MAX_BACKOFF_SECONDS)
    assert dist_token is not None
    token = dist_token
    lock_lost = threading.Event()

    async def _renew_loop() -> None:
        try:
            while True:
                await asyncio.sleep(_QUOTA_LOCK_RENEW_INTERVAL_SECONDS)
                renewed = await asyncio.to_thread(
                    coord.renew_lock,
                    lock_key,
                    token,
                    ttl_seconds=ttl_seconds,
                )
                if not renewed:
                    lock_lost.set()
                    return
        except asyncio.CancelledError:
            raise
        except Exception:
            lock_lost.set()
            return

    def _verify_lock() -> bool:
        if lock_lost.is_set():
            return False
        return bool(coord.is_lock_held(lock_key, token))

    factory = session_factory_from_db(db)
    renew_task = asyncio.create_task(_renew_loop())
    try:
        if caller_had_transaction and _sqlite_caller_holds_write_transaction(db):
            # 调用方持有 SQLite 未提交写事务：独立连接写库会锁冲突，改在同事务内仅 flush
            return _create_pending_quota_reservation_locally(
                db,
                resolved=resolved,
                operation_type=operation_type,
                project_id=project_id,
                user_id=user_id,
                estimated_prompt_tokens=estimated_prompt_tokens,
                settings=settings,
                verify_lock_fn=_verify_lock,
            )
        return await asyncio.to_thread(
            _create_pending_quota_reservation_in_factory,
            factory,
            resolved=resolved,
            operation_type=operation_type,
            project_id=project_id,
            user_id=user_id,
            estimated_prompt_tokens=estimated_prompt_tokens,
            settings=settings,
            verify_lock_fn=_verify_lock,
        )
    finally:
        renew_task.cancel()
        with suppress(asyncio.CancelledError):
            await renew_task
        await asyncio.to_thread(coord.release_lock, lock_key, token)


def check_daily_token_quota(
    db: Session,
    *,
    project_id: int | None = None,
    settings: Settings | None = None,
    effective_timeout_seconds: int | None = None,
    max_retries: int | None = None,
) -> None:
    """Verify today's total LLM token usage is below configured daily quota (0 = unlimited)."""
    active_settings = settings or get_settings()
    quota = int(active_settings.llm_daily_token_quota or 0)
    if quota <= 0:
        return
    now_utc = datetime.now(UTC)
    day_start = db_utc_datetime(
        db,
        now_utc.replace(hour=0, minute=0, second=0, microsecond=0),
    )
    resolved_timeout = _resolve_effective_timeout_seconds(
        db,
        effective_timeout_seconds=effective_timeout_seconds,
    )
    stale_cutoff = db_utc_datetime(
        db,
        _stale_pending_cutoff(
            active_settings,
            effective_timeout_seconds=resolved_timeout,
            max_retries=max_retries,
        ),
    )
    stmt = select(func.coalesce(func.sum(LLMUsageLog.total_tokens), 0)).where(
        LLMUsageLog.created_at >= day_start,
        or_(
            LLMUsageLog.status != "pending",
            and_(
                LLMUsageLog.status == "pending",
                LLMUsageLog.created_at >= stale_cutoff,
            ),
        ),
    )
    if project_id is not None:
        stmt = stmt.where(LLMUsageLog.project_id == project_id)
    used_today = int(db.scalar(stmt) or 0)
    if used_today >= quota:
        scope = f"project {project_id}" if project_id is not None else "platform"
        raise LLMQuotaExceededError(
            f"Daily LLM token quota exceeded for {scope} ({used_today}/{quota} tokens)"
        )


def _can_isolate_usage_session(db: Session) -> bool:
    """判断能否为用量账本建立独立可见的短 Session（非共享内存 SQLite 除外）。"""
    try:
        bind = db.get_bind()
        engine = bind.engine if isinstance(bind, Connection) else bind
        if not isinstance(engine, Engine):
            return False
        url = engine.url
        if url.get_backend_name() != "sqlite":
            return True
        database = url.database
        if not database or database == ":memory:":
            return False
        return "mode=memory" not in str(url).lower()
    except Exception:
        return False


def _sqlite_caller_holds_write_transaction(db: Session) -> bool:
    """检测 SQLite 调用方是否持有未提交写事务（此时另一连接写同库会锁冲突）。"""
    try:
        bind = db.get_bind()
        engine = bind.engine if isinstance(bind, Connection) else bind
        if not isinstance(engine, Engine) or engine.url.get_backend_name() != "sqlite":
            return False
        transaction = db.get_transaction()
        if transaction is None:
            return False
        connections = getattr(transaction, "connections", None)
        if not connections:
            return False
        for connection in connections:
            dbapi = getattr(
                getattr(connection, "connection", None),
                "dbapi_connection",
                None,
            )
            if getattr(dbapi, "in_transaction", False):
                return True
        return False
    except Exception:
        return False


def _write_usage_in_isolated_session(
    db: Session,
    writer: Callable[[Session], LLMUsageLog | None],
) -> LLMUsageLog | None:
    """在独立短 Session 中提交用量账本写入，严禁提交或回滚调用方 Session。"""
    if _can_isolate_usage_session(db) and not _sqlite_caller_holds_write_transaction(db):
        try:
            factory = session_factory_from_db(db)
        except Exception:
            logger.warning(
                "Failed to build isolated LLM usage session factory; "
                "falling back to caller session flush",
                exc_info=True,
            )
        else:
            try:
                with factory() as usage_db:
                    row = writer(usage_db)
                    usage_db.commit()
                    if row is not None:
                        usage_db.refresh(row)
                        usage_db.expunge(row)
                    return row
            except OperationalError as exc:
                message = str(exc).lower()
                if not any(
                    token in message for token in ("locked", "busy", "no such table")
                ):
                    raise
                logger.warning(
                    "Isolated LLM usage write unavailable (%s); "
                    "falling back to caller session flush",
                    exc,
                )
    row = writer(db)
    if row is not None:
        db.flush([row])
    return row


def _update_usage_row_in_isolated_session(
    db: Session,
    reserved_id: int,
    *,
    prompt_tokens: int,
    completion_tokens: int,
    total_tokens: int,
    latency_ms: int,
    status: str,
    error_msg: str | None,
) -> LLMUsageLog | None:
    """在独立短 Session 中回写预占用量行；返回 None 表示预占行不存在。"""

    def _apply(usage_db: Session) -> LLMUsageLog | None:
        row = usage_db.get(LLMUsageLog, reserved_id)
        if row is None:
            return None
        row.prompt_tokens = max(0, int(prompt_tokens))
        row.completion_tokens = max(0, int(completion_tokens))
        row.total_tokens = max(0, int(total_tokens))
        row.latency_ms = max(0, int(latency_ms))
        row.status = status
        row.error_msg = error_msg[:1000] if isinstance(error_msg, str) else None
        return row

    return _write_usage_in_isolated_session(db, _apply)


def record_llm_usage(
    db: Session,
    *,
    resolved: ResolvedLLMConfig,
    operation_type: str = "completion",
    project_id: int | None = None,
    user_id: int | None = None,
    prompt_tokens: int = 0,
    completion_tokens: int = 0,
    total_tokens: int = 0,
    latency_ms: int = 0,
    status: str = "success",
    error_msg: str | None = None,
) -> LLMUsageLog:
    """Persist an LLM token usage and latency ledger row in an isolated short session."""
    error_text = error_msg[:1000] if isinstance(error_msg, str) else None

    def _persist(usage_db: Session) -> LLMUsageLog:
        log_row = LLMUsageLog(
            project_id=project_id,
            user_id=user_id,
            llm_config_id=resolved.config_id,
            provider=resolved.provider,
            model=resolved.model,
            operation_type=operation_type,
            prompt_tokens=max(0, int(prompt_tokens)),
            completion_tokens=max(0, int(completion_tokens)),
            total_tokens=max(0, int(total_tokens or (prompt_tokens + completion_tokens))),
            latency_ms=max(0, int(latency_ms)),
            status=status,
            error_msg=error_text,
        )
        usage_db.add(log_row)
        return log_row

    persisted = _write_usage_in_isolated_session(db, _persist)
    assert persisted is not None
    return persisted


def _resolve_base_default_llm_config(
    db: Session,
    *,
    settings: Settings,
) -> ResolvedLLMConfig:
    """解析全局默认 LLMConfig（DB is_default=True > .env 兜底）。"""
    default_cfg = db.scalars(
        select(LLMConfig).where(LLMConfig.is_default.is_(True)).order_by(LLMConfig.id.desc())
    ).first()
    if default_cfg is not None:
        return ResolvedLLMConfig(
            config_id=default_cfg.id,
            name=default_cfg.name,
            provider=default_cfg.provider,
            base_url=default_cfg.base_url,
            api_key=default_cfg.decrypted_api_key,
            model=default_cfg.model,
            timeout_seconds=int(
                default_cfg.timeout_seconds or settings.llm_timeout_seconds
            ),
            source="db_default",
            reasoning_effort=default_cfg.reasoning_effort,
            max_tokens=default_cfg.max_tokens,
            temperature=default_cfg.temperature,
        )

    return ResolvedLLMConfig(
        config_id=None,
        name="env-default",
        provider=settings.llm_provider,
        base_url=settings.llm_base_url,
        api_key=settings.llm_api_key,
        model=settings.llm_model,
        timeout_seconds=settings.llm_timeout_seconds,
        source="env_fallback",
    )


def resolve_llm_config(
    db: Session,
    *,
    llm_config_id: int | None = None,
    task_type: LLMTaskType | None = None,
    settings: Settings | None = None,
) -> ResolvedLLMConfig:
    """按优先级解析 LLM 配置：显式 ID > 任务级分层路由 > DB 全局默认 > .env 兜底。"""
    active_settings = settings or get_settings()

    if llm_config_id is not None:
        cfg = db.get(LLMConfig, llm_config_id)
        if cfg is None:
            raise LLMConfigNotFoundError(f"LLM config {llm_config_id} not found")
        return ResolvedLLMConfig(
            config_id=cfg.id,
            name=cfg.name,
            provider=cfg.provider,
            base_url=cfg.base_url,
            api_key=cfg.decrypted_api_key,
            model=cfg.model,
            timeout_seconds=int(cfg.timeout_seconds or active_settings.llm_timeout_seconds),
            source="explicit",
            reasoning_effort=cfg.reasoning_effort,
            max_tokens=cfg.max_tokens,
            temperature=cfg.temperature,
        )

    if task_type is not None:
        route = db.scalars(
            select(LLMTaskRoute).where(LLMTaskRoute.task_type == task_type)
        ).first()
        if route is not None:
            routed_cfg: LLMConfig | None = (
                db.get(LLMConfig, route.llm_config_id)
                if route.llm_config_id is not None
                else None
            )
            has_route_override = any(
                val is not None
                for val in (
                    route.timeout_seconds,
                    route.reasoning_effort,
                    route.max_tokens,
                    route.temperature,
                )
            )
            if routed_cfg is not None:
                return ResolvedLLMConfig(
                    config_id=routed_cfg.id,
                    name=routed_cfg.name,
                    provider=routed_cfg.provider,
                    base_url=routed_cfg.base_url,
                    api_key=routed_cfg.decrypted_api_key,
                    model=routed_cfg.model,
                    timeout_seconds=int(
                        route.timeout_seconds
                        or routed_cfg.timeout_seconds
                        or active_settings.llm_timeout_seconds
                    ),
                    source="task_route",
                    reasoning_effort=(
                        route.reasoning_effort
                        if route.reasoning_effort is not None
                        else routed_cfg.reasoning_effort
                    ),
                    max_tokens=(
                        route.max_tokens
                        if route.max_tokens is not None
                        else routed_cfg.max_tokens
                    ),
                    temperature=(
                        route.temperature
                        if route.temperature is not None
                        else routed_cfg.temperature
                    ),
                )
            base_default = _resolve_base_default_llm_config(db, settings=active_settings)
            if has_route_override:
                return ResolvedLLMConfig(
                    config_id=base_default.config_id,
                    name=base_default.name,
                    provider=base_default.provider,
                    base_url=base_default.base_url,
                    api_key=base_default.api_key,
                    model=base_default.model,
                    timeout_seconds=int(
                        route.timeout_seconds or base_default.timeout_seconds
                    ),
                    source="task_route",
                    reasoning_effort=(
                        route.reasoning_effort
                        if route.reasoning_effort is not None
                        else base_default.reasoning_effort
                    ),
                    max_tokens=(
                        route.max_tokens
                        if route.max_tokens is not None
                        else base_default.max_tokens
                    ),
                    temperature=(
                        route.temperature
                        if route.temperature is not None
                        else base_default.temperature
                    ),
                )
            return base_default

    return _resolve_base_default_llm_config(db, settings=active_settings)


def list_resolved_task_routes(
    db: Session,
    *,
    settings: Settings | None = None,
) -> list[dict[str, Any]]:
    """返回全部 5 个标准任务类型的路由配置与当前有效回退模型视图。"""
    active_settings = settings or get_settings()
    rows = {
        str(r.task_type): r
        for r in db.scalars(select(LLMTaskRoute)).all()
    }
    out: list[dict[str, Any]] = []
    for task_type in LLM_TASK_TYPES:
        route = rows.get(task_type)
        effective = resolve_llm_config(db, task_type=task_type, settings=active_settings)
        eff_source: Literal["task_route", "db_default", "env_fallback"] = (
            "task_route"
            if effective.source == "task_route"
            else ("db_default" if effective.source == "db_default" else "env_fallback")
        )
        out.append(
            {
                "task_type": task_type,
                "label": LLM_TASK_LABELS[task_type],
                "llm_config_id": route.llm_config_id if route is not None else None,
                "timeout_seconds": route.timeout_seconds if route is not None else None,
                "reasoning_effort": route.reasoning_effort if route is not None else None,
                "max_tokens": route.max_tokens if route is not None else None,
                "temperature": route.temperature if route is not None else None,
                "effective_config_id": effective.config_id,
                "effective_config_name": effective.name,
                "effective_provider": effective.provider,
                "effective_model": effective.model,
                "effective_source": eff_source,
                "effective_timeout_seconds": effective.timeout_seconds,
                "effective_reasoning_effort": effective.reasoning_effort,
                "effective_max_tokens": effective.max_tokens,
                "effective_temperature": effective.temperature,
                "updated_at": route.updated_at if route is not None else None,
            }
        )
    return out


class LLMClient:
    """Unified async LLM client supporting mock and OpenAI-compatible backends."""

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        transport: ChatTransport | None = None,
        mock_handler: MockHandler | None = None,
        client_factory: AsyncClientFactory | None = None,
    ) -> None:
        self._settings = settings
        self._transport = transport
        self._mock_handler = mock_handler
        self._client_factory = client_factory

    @property
    def has_custom_transport(self) -> bool:
        """Return True when a custom in-memory transport hook is injected."""
        return self._transport is not None

    async def chat_completion(
        self,
        db: Session,
        messages: list[dict[str, str]],
        *,
        llm_config_id: int | None = None,
        task_type: LLMTaskType | None = None,
        temperature: float = 0.2,
        max_tokens: int | None = None,
        default_max_tokens: int | None = None,
        mock_context: dict[str, Any] | None = None,
        operation_type: str = "completion",
        project_id: int | None = None,
        user_id: int | None = None,
        max_retries_override: int | None = None,
    ) -> LLMCompletionResult:
        """Execute a chat completion using resolved DB/.env config and configured mode."""
        caller_had_transaction = db.in_transaction()
        active_settings = self._settings or get_settings()
        resolved = resolve_llm_config(
            db,
            llm_config_id=llm_config_id,
            task_type=task_type,
            settings=active_settings,
        )
        est_prompt = _estimate_messages_tokens(messages)
        reserved_id = await _reserve_quota_if_needed_async(
            db,
            resolved=resolved,
            operation_type=operation_type,
            project_id=project_id,
            user_id=user_id,
            estimated_prompt_tokens=est_prompt,
            settings=active_settings,
            caller_had_transaction=caller_had_transaction,
        )
        # 仅调用方进入前未开事务时，回滚本次读配置隐式开启的只读事务
        if (
            not caller_had_transaction
            and reserved_id is None
            and db.in_transaction()
            and not db.new
            and not db.dirty
            and not db.deleted
        ):
            db.rollback()
        started = time.perf_counter()
        updated_row: LLMUsageLog | None = None
        try:
            result = await self.complete_with_config(
                resolved,
                messages,
                temperature=temperature,
                max_tokens=max_tokens,
                default_max_tokens=default_max_tokens,
                mock_context=mock_context,
                max_retries_override=max_retries_override,
            )
        except asyncio.CancelledError:
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            if reserved_id is not None:
                try:
                    _update_usage_row_in_isolated_session(
                        db,
                        reserved_id,
                        prompt_tokens=0,
                        completion_tokens=0,
                        total_tokens=0,
                        latency_ms=elapsed_ms,
                        status="cancelled",
                        error_msg="Cancelled by user",
                    )
                except Exception:
                    logger.warning(
                        "Failed to mark reserved LLM usage row as cancelled",
                        exc_info=True,
                    )
            raise
        except Exception as exc:
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            safe_err = sanitize_llm_error_message(exc, api_key=resolved.api_key)
            # SSRF 前置拦截或断路器熔断并未真正发出上游请求，不得虚耗每日 Token 配额
            blocked_before_dispatch = isinstance(
                exc,
                (SSRFBlockedError, LLMServiceUnavailableError),
            ) or isinstance(exc.__cause__, SSRFBlockedError)
            failed_prompt_tokens = 0 if blocked_before_dispatch else est_prompt
            updated_row = None
            if reserved_id is not None:
                updated_row = _update_usage_row_in_isolated_session(
                    db,
                    reserved_id,
                    prompt_tokens=failed_prompt_tokens,
                    completion_tokens=0,
                    total_tokens=failed_prompt_tokens,
                    latency_ms=elapsed_ms,
                    status="error",
                    error_msg=safe_err,
                )
            if updated_row is None:
                record_llm_usage(
                    db,
                    resolved=resolved,
                    operation_type=operation_type,
                    project_id=project_id,
                    user_id=user_id,
                    prompt_tokens=failed_prompt_tokens,
                    completion_tokens=0,
                    total_tokens=failed_prompt_tokens,
                    latency_ms=elapsed_ms,
                    status="error",
                    error_msg=safe_err,
                )
            raise

        updated_row = None
        if reserved_id is not None:
            updated_row = _update_usage_row_in_isolated_session(
                db,
                reserved_id,
                prompt_tokens=result.prompt_tokens,
                completion_tokens=result.completion_tokens,
                total_tokens=result.total_tokens,
                latency_ms=result.latency_ms,
                status="success",
                error_msg=None,
            )
        if updated_row is None:
            record_llm_usage(
                db,
                resolved=resolved,
                operation_type=operation_type,
                project_id=project_id,
                user_id=user_id,
                prompt_tokens=result.prompt_tokens,
                completion_tokens=result.completion_tokens,
                total_tokens=result.total_tokens,
                latency_ms=result.latency_ms,
                status="success",
            )
        return result

    async def complete_with_config(
        self,
        resolved: ResolvedLLMConfig,
        messages: list[dict[str, str]],
        *,
        temperature: float = 0.2,
        max_tokens: int | None = None,
        default_max_tokens: int | None = None,
        mock_context: dict[str, Any] | None = None,
        max_retries_override: int | None = None,
    ) -> LLMCompletionResult:
        """Execute a chat completion with an already-resolved LLM config (DB-free)."""
        active_settings = self._settings or get_settings()
        started = time.perf_counter()
        prompt_est = _estimate_messages_tokens(messages)
        metrics_registry.record_llm_request()

        if self._transport is not None:
            raw_reply = self._transport(messages, resolved)
            content = await raw_reply if inspect.isawaitable(raw_reply) else raw_reply
            if not isinstance(content, str) or not content.strip():
                raise LLMInvocationError("Custom LLM transport returned empty content")
            comp_est = _estimate_tokens(content)
            return LLMCompletionResult(
                content=content,
                config=resolved,
                mode=active_settings.llm_mode,
                prompt_tokens=prompt_est,
                completion_tokens=comp_est,
                total_tokens=prompt_est + comp_est,
                latency_ms=int((time.perf_counter() - started) * 1000),
            )

        if active_settings.llm_mode == "mock":
            if self._mock_handler is not None:
                raw_mock = self._mock_handler(messages, resolved, mock_context)
                content = await raw_mock if inspect.isawaitable(raw_mock) else raw_mock
            else:
                content = generate_mock_completion(
                    messages,
                    resolved,
                    mock_context=mock_context,
                )
            if not isinstance(content, str) or not content.strip():
                raise LLMInvocationError("Mock LLM handler returned empty content")
            comp_est = _estimate_tokens(content)
            return LLMCompletionResult(
                content=content,
                config=resolved,
                mode="mock",
                prompt_tokens=prompt_est,
                completion_tokens=comp_est,
                total_tokens=prompt_est + comp_est,
                latency_ms=int((time.perf_counter() - started) * 1000),
            )

        if active_settings.llm_mode != "openai_compatible":
            raise LLMInvocationError(f"Unsupported llm_mode: {active_settings.llm_mode}")

        content, p_tokens, c_tokens, t_tokens = await self._call_openai_compatible(
            resolved,
            messages,
            temperature=temperature,
            max_tokens=max_tokens,
            default_max_tokens=default_max_tokens,
            max_retries_override=max_retries_override,
        )
        return LLMCompletionResult(
            content=content,
            config=resolved,
            mode="openai_compatible",
            prompt_tokens=p_tokens,
            completion_tokens=c_tokens,
            total_tokens=t_tokens,
            latency_ms=int((time.perf_counter() - started) * 1000),
        )

    async def _call_openai_compatible(
        self,
        resolved: ResolvedLLMConfig,
        messages: list[dict[str, str]],
        *,
        temperature: float,
        max_tokens: int | None,
        default_max_tokens: int | None = None,
        max_retries_override: int | None = None,
    ) -> tuple[str, int, int, int]:
        active_settings = self._settings or get_settings()
        is_half_open_probe = _check_circuit_breaker(resolved, active_settings)
        raw_retries = (
            max_retries_override
            if max_retries_override is not None
            else active_settings.llm_max_retries
        )
        max_retries = max(0, int(raw_retries))
        backoff_base_s = max(0.01, float(active_settings.llm_retry_backoff_ms) / 1000.0)

        effective_temp = resolved.temperature if resolved.temperature is not None else temperature
        effective_max_tokens = (
            max_tokens
            if max_tokens is not None
            else (resolved.max_tokens if resolved.max_tokens is not None else default_max_tokens)
        )
        kwargs: dict[str, Any] = {
            "model": resolved.model,
            "messages": messages,
            "temperature": effective_temp,
        }
        if effective_max_tokens is not None:
            kwargs["max_tokens"] = effective_max_tokens
        if resolved.reasoning_effort:
            kwargs["reasoning_effort"] = resolved.reasoning_effort

        async def _execute_with_client(client: Any) -> Any:
            response_obj: Any = None
            last_exc: Exception | None = None
            for attempt in range(max_retries + 1):
                downgraded_reasoning = False
                downgraded_temp = False
                while True:
                    try:
                        response_obj = await client.chat.completions.create(**kwargs)
                        last_exc = None
                        break
                    except (BadRequestError, UnprocessableEntityError, TypeError) as exc:
                        err_text = str(exc).lower()
                        if (
                            "reasoning_effort" in kwargs
                            and "temperature" in kwargs
                            and "temperature" in err_text
                            and not downgraded_temp
                        ):
                            logger.warning(
                                "Model %s/%s rejected temperature with reasoning_effort; "
                                "retrying without temperature (%s)",
                                resolved.provider,
                                resolved.model,
                                sanitize_llm_error_message(exc, api_key=resolved.api_key),
                            )
                            kwargs.pop("temperature", None)
                            downgraded_temp = True
                            continue
                        if "reasoning_effort" in kwargs and not downgraded_reasoning:
                            logger.warning(
                                "Provider/model %s/%s rejected reasoning_effort=%r; "
                                "retrying without reasoning_effort (%s)",
                                resolved.provider,
                                resolved.model,
                                kwargs.get("reasoning_effort"),
                                sanitize_llm_error_message(exc, api_key=resolved.api_key),
                            )
                            kwargs.pop("reasoning_effort", None)
                            downgraded_reasoning = True
                            continue
                        last_exc = exc
                        break
                    except Exception as exc:
                        last_exc = exc
                        break

                if last_exc is None:
                    break
                if not _is_retryable_llm_error(last_exc):
                    break
                opened = _record_circuit_retryable_failure(resolved, active_settings)
                if opened or attempt >= max_retries:
                    break
                retry_after = _parse_retry_after_seconds(last_exc)
                if retry_after is not None:
                    delay_s = retry_after
                else:
                    base_delay = backoff_base_s * (2**attempt)
                    delay_s = random.uniform(0.5 * base_delay, 1.5 * base_delay)
                await asyncio.sleep(delay_s)

            if last_exc is not None:
                safe_msg = sanitize_llm_error_message(last_exc, api_key=resolved.api_key)
                raise LLMInvocationError(
                    f"LLM completion failed ({resolved.provider}/{resolved.model}): {safe_msg}"
                ) from last_exc
            return response_obj

        try:
            if self._client_factory is not None:
                client = self._client_factory(resolved)
                response = await _execute_with_client(client)
            else:
                allowed_hosts = parse_csv_list(active_settings.allowed_target_hosts)
                try:
                    await validate_outbound_url_async(
                        resolved.base_url,
                        allow_private_networks=active_settings.allow_private_network_urls,
                        allowed_hosts=allowed_hosts,
                    )
                except SSRFBlockedError as exc:
                    safe_ssrf_msg = sanitize_llm_error_message(exc, api_key=resolved.api_key)
                    raise LLMInvocationError(
                        f"Blocked LLM base_url ({resolved.provider}/{resolved.model}): "
                        f"{safe_ssrf_msg}"
                    ) from exc
                async with _lease_pooled_client(
                    resolved,
                    allow_private_networks=active_settings.allow_private_network_urls,
                    allowed_hosts=allowed_hosts,
                ) as pooled_client:
                    response = await _execute_with_client(pooled_client)
        finally:
            if is_half_open_probe:
                _release_half_open_probe(resolved)

        choices = getattr(response, "choices", None)
        if not choices:
            raise LLMInvocationError(
                f"LLM completion returned no choices ({resolved.provider}/{resolved.model})"
            )
        message = getattr(choices[0], "message", None)
        content = getattr(message, "content", None)
        if not isinstance(content, str) or not content.strip():
            raise LLMInvocationError(
                f"LLM completion returned empty content ({resolved.provider}/{resolved.model})"
            )
        # 仅在校验 choices 与非空 content 通过后才重置断路器，防止 200 空响应误复位故障计数
        _record_circuit_success(resolved)

        usage = getattr(response, "usage", None)
        prompt_tokens = int(getattr(usage, "prompt_tokens", 0) or 0) if usage else 0
        completion_tokens = int(getattr(usage, "completion_tokens", 0) or 0) if usage else 0
        total_tokens = int(getattr(usage, "total_tokens", 0) or 0) if usage else 0
        if prompt_tokens <= 0:
            prompt_tokens = _estimate_messages_tokens(messages)
        if completion_tokens <= 0:
            completion_tokens = _estimate_tokens(content)
        if total_tokens <= 0:
            total_tokens = prompt_tokens + completion_tokens
        return content, prompt_tokens, completion_tokens, total_tokens


__all__ = [
    "AsyncClientFactory",
    "ChatTransport",
    "ConfigSource",
    "LLMClient",
    "LLMClientError",
    "LLMCompletionResult",
    "LLMConfigNotFoundError",
    "LLMInvocationError",
    "LLMQuotaExceededError",
    "LLMServiceUnavailableError",
    "MockHandler",
    "ResolvedLLMConfig",
    "aclose_cached_llm_clients",
    "build_openai_default_headers",
    "check_daily_token_quota",
    "create_async_openai_client",
    "generate_mock_completion",
    "list_resolved_task_routes",
    "record_llm_usage",
    "reset_llm_circuit_breakers",
    "resolve_llm_config",
    "sanitize_llm_error_message",
]
