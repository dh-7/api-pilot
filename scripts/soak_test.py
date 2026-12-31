#!/usr/bin/env python3
"""ApiPilot 生产长稳压测与运行态指标采集脚本（零额外依赖，复用 httpx）。

支持混合压测：
- 只读高频接口（/health、/api/v1/projects、/api/v1/projects/{id}/cases）
- 可选 Mock 网关路径探测（--mock-path）
- 可选套件异步触发与状态轮询（--suite-id + --env-id）
- 周期采样 /health/ready 与 /metrics?scope=all，输出结构化 Markdown 压测报告
"""

from __future__ import annotations

import argparse
import asyncio
import math
import re
import statistics
import sys
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx


@dataclass
class EndpointStats:
    """单类请求延迟与状态统计。"""

    latencies_ms: list[float] = field(default_factory=list)
    status_counts: Counter[str] = field(default_factory=Counter)
    errors: int = 0

    def record(self, elapsed_ms: float, status_key: str, *, is_error: bool) -> None:
        self.latencies_ms.append(elapsed_ms)
        self.status_counts[status_key] += 1
        if is_error:
            self.errors += 1

    @property
    def total(self) -> int:
        return len(self.latencies_ms)


@dataclass
class SampleSnapshot:
    """单次周期运行态探针快照。"""

    timestamp: str
    ready_status: int | None
    ready_detail: str
    metrics_status: int | None
    metric_highlights: dict[str, str]


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    rank = (pct / 100.0) * (len(sorted_vals) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return sorted_vals[low]
    weight = rank - low
    return sorted_vals[low] * (1.0 - weight) + sorted_vals[high] * weight


_HTTP_STATUS_RE = re.compile(r'status="(\d)\d\d"')

# 单值关键水位指标独立采集，不与多标签状态序列争抢槽位。
_SINGLE_VALUE_HIGHLIGHT_PREFIXES = (
    "apipilot_online_workers",
    "apipilot_active_runs",
    "apipilot_queued_runs",
    "apipilot_running_runs",
    "apipilot_draft_cases_total",
    "apipilot_llm_requests_processed_total",
    "apipilot_llm_calls_total",
    "apipilot_llm_tokens_total",
)
# 多标签状态序列按指标族独立限槽，避免 7+7 状态序列挤掉关键水位指标。
_GROUPED_HIGHLIGHT_LIMITS: tuple[tuple[str, int], ...] = (
    ("apipilot_test_runs_total", 8),
    ("apipilot_ai_jobs_total", 8),
)
_MAX_SINGLE_HIGHLIGHTS = 16


def _extract_prom_highlights(metrics_text: str) -> dict[str, str]:
    """从 Prometheus 文本输出中提取水位指标，单值指标与多标签状态序列分层限槽。"""
    highlights: dict[str, str] = {}
    single_count = 0
    group_counts: dict[str, int] = {}
    http_total = 0.0
    http_by_class: Counter[str] = Counter()

    for raw_line in metrics_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.rsplit(" ", 1)
        if len(parts) != 2:
            continue
        metric_key, raw_val = parts
        if metric_key.startswith("apipilot_http_requests_total"):
            try:
                val = float(raw_val)
            except ValueError:
                continue
            http_total += val
            m_status = _HTTP_STATUS_RE.search(metric_key)
            if m_status:
                http_by_class[f"{m_status.group(1)}xx"] += int(val)
            continue
        if any(metric_key.startswith(prefix) for prefix in _SINGLE_VALUE_HIGHLIGHT_PREFIXES):
            if metric_key not in highlights and single_count < _MAX_SINGLE_HIGHLIGHTS:
                highlights[metric_key] = raw_val
                single_count += 1
            continue
        for group_prefix, group_limit in _GROUPED_HIGHLIGHT_LIMITS:
            if not metric_key.startswith(group_prefix):
                continue
            if metric_key in highlights:
                break
            used = group_counts.get(group_prefix, 0)
            if used < group_limit:
                highlights[metric_key] = raw_val
                group_counts[group_prefix] = used + 1
            break

    if http_total > 0:
        ordered_classes = ", ".join(
            f"{cls}:{cnt}" for cls, cnt in sorted(http_by_class.items())
        )
        highlights["http_total"] = (
            f"{int(http_total)} ({ordered_classes})" if ordered_classes else str(int(http_total))
        )
    return highlights


def _sampler_failure_counts(
    samples: list[SampleSnapshot],
    *,
    warmup_samples: int = 0,
) -> tuple[int, int]:
    """统计非预热采样中 /health/ready 与 /metrics 非 200（含异常/不可达）的次数。"""
    ready_failures = 0
    metrics_failures = 0
    for snap in samples[max(0, warmup_samples):]:
        if snap.ready_status != 200:
            ready_failures += 1
        if snap.metrics_status != 200:
            metrics_failures += 1
    return ready_failures, metrics_failures


async def _probe_once(
    client: httpx.AsyncClient,
    stats: dict[str, EndpointStats],
    label: str,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
    ok_statuses: tuple[int, ...] = (200, 201, 202),
) -> httpx.Response | None:
    bucket = stats.setdefault(label, EndpointStats())
    started = time.perf_counter()
    try:
        resp = await client.request(method, url, headers=headers, json=json_body)
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        is_err = resp.status_code not in ok_statuses
        bucket.record(elapsed_ms, str(resp.status_code), is_error=is_err)
        return resp
    except Exception as exc:
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        bucket.record(elapsed_ms, type(exc).__name__, is_error=True)
        return None


async def _trigger_and_poll_suite(
    client: httpx.AsyncClient,
    stats: dict[str, EndpointStats],
    *,
    base_url: str,
    suite_id: int,
    env_id: int,
    auth_headers: dict[str, str],
    deadline: float,
) -> None:
    resp = await _probe_once(
        client,
        stats,
        f"POST /api/v1/suites/{suite_id}/run",
        "POST",
        f"{base_url}/api/v1/suites/{suite_id}/run",
        headers=auth_headers,
        json_body={"env_id": env_id},
        ok_statuses=(200, 201, 202),
    )
    if resp is None or resp.status_code not in (200, 201, 202):
        return
    try:
        payload = resp.json()
        raw_run_id = payload.get("run_id") if isinstance(payload, dict) else None
        if raw_run_id is None and isinstance(payload, dict):
            raw_run_id = payload.get("id")
        run_id = raw_run_id
    except Exception:
        return
    if not isinstance(run_id, int):
        return

    poll_end = min(deadline, time.monotonic() + 120.0)
    while time.monotonic() < poll_end:
        poll_resp = await _probe_once(
            client,
            stats,
            "GET /api/v1/runs/{run_id}",
            "GET",
            f"{base_url}/api/v1/runs/{run_id}",
            headers=auth_headers,
            ok_statuses=(200,),
        )
        if poll_resp is not None and poll_resp.status_code == 200:
            try:
                status_val = str(poll_resp.json().get("status", ""))
                if status_val in {"completed", "failed", "cancelled", "timed_out", "interrupted"}:
                    return
            except Exception:
                return
        await asyncio.sleep(1.0)


async def _sampler_loop(
    client: httpx.AsyncClient,
    *,
    base_url: str,
    metrics_token: str,
    interval_seconds: float,
    deadline: float,
    samples: list[SampleSnapshot],
) -> None:
    metrics_headers: dict[str, str] = {}
    if metrics_token:
        metrics_headers["Authorization"] = f"Bearer {metrics_token}"

    while True:
        now_iso = datetime.now(UTC).isoformat(timespec="seconds")
        ready_status: int | None = None
        ready_detail = "unreachable"
        try:
            r_resp = await client.get(f"{base_url}/health/ready")
            ready_status = r_resp.status_code
            ready_detail = r_resp.text[:160].replace("\n", " ")
        except Exception as exc:
            ready_detail = f"{type(exc).__name__}: {exc}"

        metrics_status: int | None = None
        highlights: dict[str, str] = {}
        try:
            m_resp = await client.get(f"{base_url}/metrics?scope=all", headers=metrics_headers)
            metrics_status = m_resp.status_code
            if m_resp.status_code == 200:
                highlights = _extract_prom_highlights(m_resp.text)
        except Exception:
            metrics_status = None

        samples.append(
            SampleSnapshot(
                timestamp=now_iso,
                ready_status=ready_status,
                ready_detail=ready_detail,
                metrics_status=metrics_status,
                metric_highlights=highlights,
            )
        )
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        await asyncio.sleep(min(interval_seconds, remaining))


async def _worker_loop(
    worker_idx: int,
    client: httpx.AsyncClient,
    stats: dict[str, EndpointStats],
    *,
    base_url: str,
    auth_headers: dict[str, str],
    project_id: int | None,
    suite_id: int | None,
    env_id: int | None,
    mock_path: str,
    deadline: float,
) -> None:
    iteration = 0
    last_mock_ts = 0.0
    while time.monotonic() < deadline:
        iteration += 1
        await _probe_once(client, stats, "GET /health", "GET", f"{base_url}/health")

        if auth_headers:
            await _probe_once(
                client,
                stats,
                "GET /api/v1/projects",
                "GET",
                f"{base_url}/api/v1/projects",
                headers=auth_headers,
            )
            if project_id is not None:
                await _probe_once(
                    client,
                    stats,
                    f"GET /api/v1/projects/{project_id}/cases",
                    "GET",
                    f"{base_url}/api/v1/projects/{project_id}/cases?limit=20",
                    headers=auth_headers,
                )

        # 仅由 0 号协程按 <= 4 req/s（240 req/min）探测 Mock 网关，避免触发默认 300 req/min 限流误报
        if mock_path and worker_idx == 0 and (time.monotonic() - last_mock_ts) >= 0.25:
            last_mock_ts = time.monotonic()
            normalized_mock = mock_path if mock_path.startswith("/") else f"/{mock_path}"
            await _probe_once(
                client,
                stats,
                f"GET {normalized_mock}",
                "GET",
                f"{base_url}{normalized_mock}",
                headers=auth_headers or None,
                ok_statuses=(200, 201, 204),
            )

        # 仅由 0 号协程按低频触发真实套件执行，避免将业务被测系统打垮
        if (
            worker_idx == 0
            and suite_id is not None
            and env_id is not None
            and auth_headers
            and iteration % 5 == 1
        ):
            await _trigger_and_poll_suite(
                client,
                stats,
                base_url=base_url,
                suite_id=suite_id,
                env_id=env_id,
                auth_headers=auth_headers,
                deadline=deadline,
            )

        await asyncio.sleep(0.05)


def render_markdown_report(
    *,
    base_url: str,
    duration_seconds: float,
    concurrency: int,
    stats: dict[str, EndpointStats],
    samples: list[SampleSnapshot],
    warmup_samples: int = 0,
) -> str:
    """将压测统计与周期探针快照渲染为结构化 Markdown 报告。"""
    total_reqs = sum(s.total for s in stats.values())
    total_errs = sum(s.errors for s in stats.values())
    error_rate = (total_errs / total_reqs * 100.0) if total_reqs > 0 else 0.0
    qps = total_reqs / max(duration_seconds, 0.001)
    all_lat = sorted(v for s in stats.values() for v in s.latencies_ms)
    p50 = _percentile(all_lat, 50)
    p95 = _percentile(all_lat, 95)
    p99 = _percentile(all_lat, 99)
    max_lat = max(all_lat) if all_lat else 0.0
    avg_lat = statistics.fmean(all_lat) if all_lat else 0.0
    ready_failures, metrics_failures = _sampler_failure_counts(
        samples, warmup_samples=warmup_samples
    )
    sampler_failures = ready_failures + metrics_failures

    lines = [
        "# ApiPilot 生产长稳压测报告 (Soak Test Report)",
        "",
        f"- 生成时间 (UTC): `{datetime.now(UTC).isoformat(timespec='seconds')}`",
        f"- 目标地址: `{base_url}`",
        f"- 压测时长: `{duration_seconds:.1f}s` · 并发协程数: `{concurrency}`",
        f"- 总请求数: `{total_reqs}` · 吞吐量: `{qps:.2f} req/s` · 错误数: `{total_errs}` "
        f"(`{error_rate:.3f}%`)",
        f"- 全局延迟: Avg `{avg_lat:.1f}ms` / P50 `{p50:.1f}ms` / P95 `{p95:.1f}ms` / "
        f"P99 `{p99:.1f}ms` / Max `{max_lat:.1f}ms`",
        f"- 运行态采样: `{len(samples)}` 次 · 采样失败: `{sampler_failures}` 次"
        f"（`/health/ready`: `{ready_failures}`, `/metrics`: `{metrics_failures}`, "
        f"预热跳过: `{max(0, warmup_samples)}`）",
        "",
        "## 分接口统计",
        "",
        "| 端点 | 请求数 | 错误数 | 错误率 | P50 (ms) | P95 (ms) | P99 (ms) | 状态码分布 |",
        "|------|--------|--------|--------|----------|----------|----------|------------|",
    ]

    for label, bucket in sorted(stats.items()):
        sorted_lat = sorted(bucket.latencies_ms)
        b_err_rate = (bucket.errors / bucket.total * 100.0) if bucket.total > 0 else 0.0
        dist = ", ".join(f"{k}:{v}" for k, v in sorted(bucket.status_counts.items()))
        lines.append(
            f"| `{label}` | {bucket.total} | {bucket.errors} | {b_err_rate:.2f}% | "
            f"{_percentile(sorted_lat, 50):.1f} | {_percentile(sorted_lat, 95):.1f} | "
            f"{_percentile(sorted_lat, 99):.1f} | `{dist}` |"
        )

    lines.extend(
        [
            "",
            "## 运行态周期探针 (`/health/ready` & `/metrics?scope=all`)",
            "",
            "| 采样时间 (UTC) | `/health/ready` | `/metrics` | 关键指标快照 |",
            "|----------------|-----------------|------------|--------------|",
        ]
    )
    for snap in samples:
        hl_text = (
            "; ".join(f"{k}={v}" for k, v in snap.metric_highlights.items())
            if snap.metric_highlights
            else "-"
        )
        safe_ready = snap.ready_detail[:80].replace("|", "\\|")
        safe_hl = hl_text.replace("|", "\\|")
        lines.append(
            f"| `{snap.timestamp}` | `{snap.ready_status}` ({safe_ready}) | "
            f"`{snap.metrics_status}` | `{safe_hl}` |"
        )

    lines.append("")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="ApiPilot production soak test & metrics sampler (zero extra deps)."
    )
    parser.add_argument(
        "--base-url",
        default="http://127.0.0.1:8000",
        help="ApiPilot 服务根地址（默认 http://127.0.0.1:8000）",
    )
    parser.add_argument(
        "--api-token",
        default="",
        help="项目级 API Token 或管理员 JWT（用于鉴权接口压测）",
    )
    parser.add_argument("--project-id", type=int, default=None, help="只读列表压测目标项目 ID")
    parser.add_argument("--suite-id", type=int, default=None, help="可选低频触发的测试套件 ID")
    parser.add_argument("--env-id", type=int, default=None, help="与 --suite-id 配套的环境 ID")
    parser.add_argument("--mock-path", default="", help="可选 Mock 网关路径（如 /mock/1/orders）")
    parser.add_argument(
        "--duration-seconds",
        type=float,
        default=60.0,
        help="压测持续秒数（默认 60；生产长稳推荐 14400）",
    )
    parser.add_argument("--concurrency", type=int, default=8, help="并发压测协程数（默认 8）")
    parser.add_argument(
        "--request-timeout",
        type=float,
        default=15.0,
        help="单请求超时秒数（默认 15）",
    )
    parser.add_argument(
        "--sample-interval",
        type=float,
        default=30.0,
        help="健康与指标周期采样间隔秒数（默认 30）",
    )
    parser.add_argument(
        "--metrics-token",
        default="",
        help="访问 /metrics?scope=all 的 METRICS_AUTH_TOKEN（可选）",
    )
    parser.add_argument(
        "--max-error-rate",
        type=float,
        default=1.0,
        help="最大允许错误率百分比，超过则返回非零退出码（默认 1.0）",
    )
    parser.add_argument(
        "--warmup-samples",
        type=int,
        default=0,
        help="忽略前 N 次预热采样失败（默认 0 严格校验全部采样）",
    )
    parser.add_argument(
        "--ignore-sampler-failures",
        action="store_true",
        help="忽略 /health/ready 与 /metrics 采样失败（默认纳入失败门禁）",
    )
    parser.add_argument(
        "--report-out",
        default="",
        help="可选 Markdown 报告输出路径（不传则仅打印至标准输出）",
    )
    return parser


async def _run_soak(args: argparse.Namespace) -> int:
    base_url = str(args.base_url).rstrip("/")
    duration = max(1.0, float(args.duration_seconds))
    concurrency = max(1, int(args.concurrency))
    warmup_samples = max(0, int(getattr(args, "warmup_samples", 0)))
    auth_headers = (
        {"Authorization": f"Bearer {str(args.api_token).strip()}"}
        if str(args.api_token).strip()
        else {}
    )

    stats: dict[str, EndpointStats] = {}
    samples: list[SampleSnapshot] = []
    started = time.monotonic()
    deadline = started + duration

    limits = httpx.Limits(
        max_connections=max(concurrency * 2, 20),
        max_keepalive_connections=max(concurrency, 10),
    )
    async with httpx.AsyncClient(
        timeout=httpx.Timeout(float(args.request_timeout)),
        limits=limits,
    ) as client:
        tasks = [
            asyncio.create_task(
                _worker_loop(
                    idx,
                    client,
                    stats,
                    base_url=base_url,
                    auth_headers=auth_headers,
                    project_id=args.project_id,
                    suite_id=args.suite_id,
                    env_id=args.env_id,
                    mock_path=str(args.mock_path or "").strip(),
                    deadline=deadline,
                )
            )
            for idx in range(concurrency)
        ]
        sampler_task = asyncio.create_task(
            _sampler_loop(
                client,
                base_url=base_url,
                metrics_token=(
                    str(args.metrics_token or "").strip() or str(args.api_token or "").strip()
                ),
                interval_seconds=max(1.0, float(args.sample_interval)),
                deadline=deadline,
                samples=samples,
            )
        )
        await asyncio.gather(*tasks, sampler_task)

    actual_duration = time.monotonic() - started
    report = render_markdown_report(
        base_url=base_url,
        duration_seconds=actual_duration,
        concurrency=concurrency,
        stats=stats,
        samples=samples,
        warmup_samples=warmup_samples,
    )
    if args.report_out:
        out_path = Path(args.report_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(report, encoding="utf-8")
        print(f"Soak report written to: {out_path}")
    else:
        print(report)

    total_reqs = sum(s.total for s in stats.values())
    total_errs = sum(s.errors for s in stats.values())
    err_rate = (total_errs / total_reqs * 100.0) if total_reqs > 0 else 100.0
    if err_rate > float(args.max_error_rate):
        print(
            f"Soak test failed: error rate {err_rate:.3f}% exceeded max {args.max_error_rate}%",
            file=sys.stderr,
        )
        return 1
    if not bool(getattr(args, "ignore_sampler_failures", False)):
        ready_failures, metrics_failures = _sampler_failure_counts(
            samples, warmup_samples=warmup_samples
        )
        sampler_failures = ready_failures + metrics_failures
        if sampler_failures > 0:
            print(
                f"Soak test failed: sampler failures={sampler_failures} "
                f"(/health/ready={ready_failures}, /metrics={metrics_failures}, "
                f"warmup_skipped={warmup_samples})",
                file=sys.stderr,
            )
            return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return asyncio.run(_run_soak(args))


if __name__ == "__main__":
    raise SystemExit(main())
