"""Unified LLM client abstraction supporting mock and OpenAI-compatible modes (ADR-004, ADR-008)."""

from __future__ import annotations

import asyncio
import inspect
import logging
import random
import threading
import time
import uuid
from collections.abc import Awaitable, Callable
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal
from urllib.parse import urlsplit

from openai import (
    AsyncOpenAI,
    AuthenticationError,
    BadRequestError,
    NotFoundError,
    PermissionDeniedError,
    UnprocessableEntityError,
)
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.mock_llm import generate_mock_completion
from api_pilot.models import LLMConfig, LLMUsageLog

ConfigSource = Literal["explicit", "db_default", "env_fallback"]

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


class LLMConfigNotFoundError(LLMClientError):
    """Raised when an explicitly requested llm_config_id does not exist."""


class LLMInvocationError(LLMClientError):
    """Raised when an upstream LLM call fails, times out, or returns an invalid payload."""


class LLMQuotaExceededError(LLMClientError):
    """Raised when daily LLM token consumption reaches or exceeds the configured quota."""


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
_OPENCODE_DEFAULT_USER_AGENT = "ApiPilot/0.2.0"
# OpenCode Go 要求携带稳定会话 ID 以维持路由一致性与提示词缓存命中
_OPENCODE_SESSION_ID = f"ses_apipilot_{uuid.uuid4().hex[:16]}"
_quota_lock = threading.Lock()
logger = logging.getLogger(__name__)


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
) -> AsyncOpenAI:
    """统一创建 AsyncOpenAI 客户端并禁用 SDK 内置重试（由上层统一控制退避重试）。"""
    default_headers = build_openai_default_headers(base_url=base_url, provider=provider)
    if default_headers:
        return AsyncOpenAI(
            api_key=api_key,
            base_url=base_url,
            timeout=timeout,
            max_retries=0,
            default_headers=default_headers,
        )
    return AsyncOpenAI(
        api_key=api_key,
        base_url=base_url,
        timeout=timeout,
        max_retries=0,
    )


def _is_retryable_llm_error(exc: Exception) -> bool:
    """区分永久错误（400/401/403/404/422 立即失败）与临时故障（429/5xx/网络超时可重试）。"""
    if isinstance(exc, _NON_RETRYABLE_OPENAI_ERRORS):
        return False
    status_code = getattr(exc, "status_code", None)
    if isinstance(status_code, int) and status_code in _NON_RETRYABLE_STATUS_CODES:
        return False
    return True


def _reserve_quota_if_needed(
    db: Session,
    *,
    resolved: ResolvedLLMConfig,
    operation_type: str,
    project_id: int | None,
    user_id: int | None,
    estimated_prompt_tokens: int,
    settings: Settings,
) -> LLMUsageLog | None:
    """在互斥锁内校验每日配额并预占估算额度，消除并发场景下的配额竞态超支。"""
    quota = int(settings.llm_daily_token_quota or 0)
    if quota <= 0:
        return None
    from api_pilot.core.redis_coord import get_coordinator

    coord = get_coordinator(settings)
    lock_key = f"llm_quota:{project_id or 'global'}"
    dist_token: str | None = None
    for _ in range(20):
        dist_token = coord.acquire_lock(lock_key, ttl_seconds=5)
        if dist_token is not None:
            break
        time.sleep(0.02)
    try:
        with _quota_lock:
            check_daily_token_quota(db, project_id=project_id, settings=settings)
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
            db.commit()
            db.refresh(reserved)
            return reserved
    finally:
        if dist_token is not None:
            coord.release_lock(lock_key, dist_token)


def check_daily_token_quota(
    db: Session,
    *,
    project_id: int | None = None,
    settings: Settings | None = None,
) -> None:
    """Verify today's total LLM token usage is below configured daily quota (0 = unlimited)."""
    active_settings = settings or get_settings()
    quota = int(active_settings.llm_daily_token_quota or 0)
    if quota <= 0:
        return
    now_utc = datetime.now(UTC)
    day_start = now_utc.replace(hour=0, minute=0, second=0, microsecond=0)
    bind = db.get_bind()
    if bind is not None and bind.dialect.name == "sqlite":
        day_start = day_start.replace(tzinfo=None)
    stmt = select(func.coalesce(func.sum(LLMUsageLog.total_tokens), 0)).where(
        LLMUsageLog.created_at >= day_start
    )
    if project_id is not None:
        stmt = stmt.where(LLMUsageLog.project_id == project_id)
    used_today = int(db.scalar(stmt) or 0)
    if used_today >= quota:
        scope = f"project {project_id}" if project_id is not None else "platform"
        raise LLMQuotaExceededError(
            f"Daily LLM token quota exceeded for {scope} ({used_today}/{quota} tokens)"
        )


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
    """Persist an LLM token usage and latency ledger row."""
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
        error_msg=error_msg[:1000] if isinstance(error_msg, str) else None,
    )
    db.add(log_row)
    db.commit()
    db.refresh(log_row)
    return log_row


def resolve_llm_config(
    db: Session,
    *,
    llm_config_id: int | None = None,
    settings: Settings | None = None,
) -> ResolvedLLMConfig:
    """Resolve LLM config using priority: explicit ID > DB default > Settings (.env)."""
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
                default_cfg.timeout_seconds or active_settings.llm_timeout_seconds
            ),
            source="db_default",
            reasoning_effort=default_cfg.reasoning_effort,
            max_tokens=default_cfg.max_tokens,
            temperature=default_cfg.temperature,
        )

    return ResolvedLLMConfig(
        config_id=None,
        name="env-default",
        provider=active_settings.llm_provider,
        base_url=active_settings.llm_base_url,
        api_key=active_settings.llm_api_key,
        model=active_settings.llm_model,
        timeout_seconds=active_settings.llm_timeout_seconds,
        source="env_fallback",
    )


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
        temperature: float = 0.2,
        max_tokens: int | None = None,
        mock_context: dict[str, Any] | None = None,
        operation_type: str = "completion",
        project_id: int | None = None,
        user_id: int | None = None,
    ) -> LLMCompletionResult:
        """Execute a chat completion using resolved DB/.env config and configured mode."""
        active_settings = self._settings or get_settings()
        resolved = resolve_llm_config(
            db,
            llm_config_id=llm_config_id,
            settings=active_settings,
        )
        est_prompt = _estimate_messages_tokens(messages)
        reserved_row = _reserve_quota_if_needed(
            db,
            resolved=resolved,
            operation_type=operation_type,
            project_id=project_id,
            user_id=user_id,
            estimated_prompt_tokens=est_prompt,
            settings=active_settings,
        )
        # 在进入长耗时 LLM 网络请求前释放只读隐式事务，归还连接池连接
        if reserved_row is None and db.in_transaction():
            db.commit()
        started = time.perf_counter()
        try:
            result = await self.complete_with_config(
                resolved,
                messages,
                temperature=temperature,
                max_tokens=max_tokens,
                mock_context=mock_context,
            )
        except asyncio.CancelledError:
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            if reserved_row is not None:
                try:
                    reserved_row.prompt_tokens = 0
                    reserved_row.completion_tokens = 0
                    reserved_row.total_tokens = 0
                    reserved_row.latency_ms = max(0, elapsed_ms)
                    reserved_row.status = "cancelled"
                    reserved_row.error_msg = "Cancelled by user"
                    db.commit()
                except Exception:
                    with suppress(Exception):
                        db.rollback()
            raise
        except Exception as exc:
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            if reserved_row is not None:
                reserved_row.prompt_tokens = est_prompt
                reserved_row.completion_tokens = 0
                reserved_row.total_tokens = est_prompt
                reserved_row.latency_ms = max(0, elapsed_ms)
                reserved_row.status = "error"
                reserved_row.error_msg = str(exc)[:1000]
                db.commit()
            else:
                record_llm_usage(
                    db,
                    resolved=resolved,
                    operation_type=operation_type,
                    project_id=project_id,
                    user_id=user_id,
                    prompt_tokens=est_prompt,
                    completion_tokens=0,
                    total_tokens=est_prompt,
                    latency_ms=elapsed_ms,
                    status="error",
                    error_msg=str(exc),
                )
            raise

        if reserved_row is not None:
            reserved_row.prompt_tokens = max(0, int(result.prompt_tokens))
            reserved_row.completion_tokens = max(0, int(result.completion_tokens))
            reserved_row.total_tokens = max(0, int(result.total_tokens))
            reserved_row.latency_ms = max(0, int(result.latency_ms))
            reserved_row.status = "success"
            reserved_row.error_msg = None
            db.commit()
        else:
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
        mock_context: dict[str, Any] | None = None,
    ) -> LLMCompletionResult:
        """Execute a chat completion with an already-resolved LLM config (DB-free)."""
        active_settings = self._settings or get_settings()
        started = time.perf_counter()
        prompt_est = _estimate_messages_tokens(messages)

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
    ) -> tuple[str, int, int, int]:
        active_settings = self._settings or get_settings()
        max_retries = max(0, int(active_settings.llm_max_retries))
        backoff_base_s = max(0.01, float(active_settings.llm_retry_backoff_ms) / 1000.0)

        created_client = False
        if self._client_factory is not None:
            client = self._client_factory(resolved)
        else:
            client = create_async_openai_client(
                api_key=resolved.api_key,
                base_url=resolved.base_url,
                timeout=resolved.timeout_seconds,
                provider=resolved.provider,
            )
            created_client = True

        effective_temp = resolved.temperature if resolved.temperature is not None else temperature
        effective_max_tokens = max_tokens if max_tokens is not None else resolved.max_tokens
        kwargs: dict[str, Any] = {
            "model": resolved.model,
            "messages": messages,
            "temperature": effective_temp,
        }
        if effective_max_tokens is not None:
            kwargs["max_tokens"] = effective_max_tokens
        if resolved.reasoning_effort:
            kwargs["reasoning_effort"] = resolved.reasoning_effort

        response: Any = None
        last_exc: Exception | None = None
        try:
            for attempt in range(max_retries + 1):
                downgraded_reasoning = False
                downgraded_temp = False
                while True:
                    try:
                        response = await client.chat.completions.create(**kwargs)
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
                                exc,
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
                                exc,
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
                if not _is_retryable_llm_error(last_exc) or attempt >= max_retries:
                    break
                delay_s = backoff_base_s * (2**attempt)
                jitter_s = random.uniform(0.0, min(0.05, delay_s * 0.1))
                await asyncio.sleep(delay_s + jitter_s)
            if last_exc is not None:
                raise LLMInvocationError(
                    f"LLM completion failed ({resolved.provider}/{resolved.model}): {last_exc}"
                ) from last_exc
        finally:
            if created_client and hasattr(client, "close") and callable(client.close):
                close_res = client.close()
                if inspect.isawaitable(close_res):
                    try:
                        await asyncio.shield(close_res)
                    except asyncio.CancelledError:
                        with suppress(BaseException):
                            await close_res
                        raise
                    except Exception:
                        pass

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
    "MockHandler",
    "ResolvedLLMConfig",
    "build_openai_default_headers",
    "check_daily_token_quota",
    "create_async_openai_client",
    "generate_mock_completion",
    "record_llm_usage",
    "resolve_llm_config",
]
