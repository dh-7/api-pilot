"""隔离执行器并发压测引擎（纯执行逻辑，动态注入传输与客户端工厂以保 monkeypatch 穿透）。"""

from __future__ import annotations

import asyncio
import inspect
import math
import time
from collections import Counter
from collections.abc import Awaitable, Callable
from typing import Any

import httpx

from api_pilot.engine.extractor import find_unresolved_placeholders, render_request_spec

AsyncClientFactory = Callable[..., Any]
DisableCookiePersistenceFn = Callable[[httpx.Client | httpx.AsyncClient], None]
PrepareRequestKwargsFn = Callable[..., tuple[dict[str, Any], dict[str, Any]]]
AsyncSendBoundedRequestFn = Callable[..., Awaitable[httpx.Response]]


def _accepts_kwarg(fn: Callable[..., Any], kwarg_name: str) -> bool:
    """兼容测试 monkeypatch 的自定义工厂/传输函数，仅在支持目标参数或 **kwargs 时传入。"""
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for param in sig.parameters.values():
        if param.kind is inspect.Parameter.VAR_KEYWORD:
            return True
        if param.name == kwarg_name and param.kind in {
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        }:
            return True
    return False


def percentile(sorted_values: list[float], pct: float) -> float:
    """Compute a linear-interpolated percentile from sorted numeric values."""
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return round(sorted_values[0], 2)
    rank = (pct / 100.0) * (len(sorted_values) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return round(sorted_values[low], 2)
    fraction = rank - low
    val = sorted_values[low] + (sorted_values[high] - sorted_values[low]) * fraction
    return round(val, 2)


async def run_concurrent_load(
    base_url: str,
    raw_request: dict[str, Any],
    effective_context: dict[str, Any],
    global_vars: dict[str, Any],
    load_profile: dict[str, Any],
    *,
    async_client_factory: AsyncClientFactory,
    disable_cookie_persistence_fn: DisableCookiePersistenceFn,
    prepare_request_kwargs_fn: PrepareRequestKwargsFn,
    async_send_bounded_request_fn: AsyncSendBoundedRequestFn,
    allow_private_networks: bool = True,
    allowed_target_hosts: tuple[str, ...] = (),
    max_response_bytes: int = 5 * 1024 * 1024,
    verify_tls: bool = True,
    service_urls: dict[str, Any] | None = None,
    rendered_default_headers: dict[str, str] | None = None,
    auth_header: tuple[str, str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], httpx.Response | None, int]:
    """Execute concurrent async requests inside subprocess with deterministic sample capture."""
    concurrency = max(1, min(200, int(load_profile.get("concurrency", 5))))
    total_requests = max(1, min(5000, int(load_profile.get("total_requests", 10))))
    timeout_seconds = max(1.0, min(300.0, float(load_profile.get("timeout_seconds", 30.0))))

    latencies_ms: list[float] = []
    status_counter: Counter[int] = Counter()
    error_counter: Counter[str] = Counter()
    network_errors = 0
    first_ok_response: httpx.Response | None = None
    first_err_response: httpx.Response | None = None
    first_actual_request: dict[str, Any] = {}
    ok_sample_claimed = False
    err_sample_claimed = False
    next_idx = 0

    def _should_retain_body(status_code: int) -> bool:
        """在事件循环单线程内同步首胜抢占，确保至多缓存 1 个成功样本与 1 个错误样本。"""
        nonlocal ok_sample_claimed, err_sample_claimed
        if status_code < 400:
            if not ok_sample_claimed:
                ok_sample_claimed = True
                return True
            return False
        if not err_sample_claimed:
            err_sample_claimed = True
            return True
        return False

    client_kwargs: dict[str, Any] = {
        "allow_private_networks": allow_private_networks,
        "allowed_hosts": allowed_target_hosts,
        "verify": verify_tls,
        "timeout": timeout_seconds,
    }
    if _accepts_kwarg(async_client_factory, "limits"):
        client_kwargs["limits"] = httpx.Limits(
            max_connections=concurrency,
            max_keepalive_connections=concurrency,
        )
    pass_should_retain = _accepts_kwarg(async_send_bounded_request_fn, "should_retain_body")

    async with async_client_factory(**client_kwargs) as async_client:
        disable_cookie_persistence_fn(async_client)

        async def _worker() -> None:
            nonlocal next_idx, network_errors, first_ok_response, first_err_response
            nonlocal first_actual_request
            while True:
                idx = next_idx
                if idx >= total_requests:
                    return
                next_idx = idx + 1
                req_start = time.perf_counter()
                try:
                    rendered = render_request_spec(
                        raw_request,
                        context_vars=effective_context,
                        global_vars=global_vars,
                    )
                    unresolved = find_unresolved_placeholders(rendered)
                    req_kwargs, req_snapshot = prepare_request_kwargs_fn(
                        base_url,
                        rendered,
                        unresolved,
                        service_urls=service_urls,
                        rendered_default_headers=rendered_default_headers,
                        auth_header=auth_header,
                    )
                    if idx == 0 and not first_actual_request:
                        first_actual_request = req_snapshot
                    send_kwargs: dict[str, Any] = {
                        "allow_private_networks": allow_private_networks,
                        "allowed_target_hosts": allowed_target_hosts,
                        "max_response_bytes": max_response_bytes,
                    }
                    if pass_should_retain:
                        send_kwargs["should_retain_body"] = _should_retain_body
                    resp = await async_send_bounded_request_fn(
                        async_client,
                        req_kwargs,
                        **send_kwargs,
                    )
                    elapsed_ms = max(0.0, (time.perf_counter() - req_start) * 1000.0)
                    latencies_ms.append(elapsed_ms)
                    status_counter[resp.status_code] += 1
                    if 200 <= resp.status_code < 400 and first_ok_response is None:
                        first_ok_response = resp
                    elif resp.status_code >= 400 and first_err_response is None:
                        first_err_response = resp
                except Exception as exc:
                    elapsed_ms = max(0.0, (time.perf_counter() - req_start) * 1000.0)
                    latencies_ms.append(elapsed_ms)
                    network_errors += 1
                    error_counter[type(exc).__name__] += 1

        worker_count = min(concurrency, total_requests)
        suite_start = time.perf_counter()
        await asyncio.gather(*(_worker() for _ in range(worker_count)))
        total_wall_ms = max(1, int(round((time.perf_counter() - suite_start) * 1000)))

    sorted_lat = sorted(latencies_ms)
    success_count = sum(cnt for code, cnt in status_counter.items() if 200 <= code < 400)
    failed_http_count = sum(cnt for code, cnt in status_counter.items() if code >= 400)
    total_errors = network_errors + failed_http_count
    avg_ms = round(sum(sorted_lat) / len(sorted_lat), 2) if sorted_lat else 0.0
    rps = round(total_requests / (total_wall_ms / 1000.0), 2)

    sample_resp = first_ok_response if first_ok_response is not None else first_err_response
    load_metrics: dict[str, Any] = {
        "concurrency": concurrency,
        "total_requests": total_requests,
        "success_count": success_count,
        "http_error_count": failed_http_count,
        "network_error_count": network_errors,
        "error_breakdown": dict(error_counter.most_common(5)),
        "error_rate": round(total_errors / total_requests, 4),
        "rps": rps,
        "min_ms": round(sorted_lat[0], 2) if sorted_lat else 0.0,
        "avg_ms": avg_ms,
        "p95_ms": percentile(sorted_lat, 95.0),
        "p99_ms": percentile(sorted_lat, 99.0),
        "max_ms": round(sorted_lat[-1], 2) if sorted_lat else 0.0,
        "status_counts": {str(k): v for k, v in sorted(status_counter.items())},
        "dominant_status": status_counter.most_common(1)[0][0] if status_counter else 0,
        "total_duration_ms": total_wall_ms,
    }
    return load_metrics, first_actual_request, sample_resp, total_wall_ms


__all__ = ["percentile", "run_concurrent_load"]
