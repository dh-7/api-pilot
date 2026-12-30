"""Observability primitives: request-ID correlation, structured logging, and Prometheus metrics."""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from collections import defaultdict
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any, Literal

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from api_pilot.models import AiGenerationJob, LLMUsageLog, TestCase, TestRun

request_id_ctx: ContextVar[str | None] = ContextVar("apipilot_request_id", default=None)


def get_current_request_id() -> str | None:
    """Return the active HTTP request ID bound to the current execution context."""
    return request_id_ctx.get()


class JsonLogFormatter(logging.Formatter):
    """Structured JSON formatter enriched with active request_id for production log ingestion."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        req_id = get_current_request_id()
        if req_id:
            payload["request_id"] = req_id
        if record.exc_info:
            payload["exc_info"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)


def configure_logging(*, app_env: str = "dev") -> None:
    """Configure structured JSON logging and INFO level in production environments."""
    if app_env.lower() not in {"prod", "production"}:
        return
    raw_level = os.environ.get("LOG_LEVEL", "INFO").strip().upper()
    resolved_level = getattr(logging, raw_level, logging.INFO)
    if not isinstance(resolved_level, int):
        resolved_level = logging.INFO
    formatter = JsonLogFormatter()
    root_logger = logging.getLogger()
    root_logger.setLevel(resolved_level)
    if not root_logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(formatter)
        root_logger.addHandler(handler)
    else:
        for existing_handler in root_logger.handlers:
            existing_handler.setFormatter(formatter)
    for uvicorn_logger_name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        uv_logger = logging.getLogger(uvicorn_logger_name)
        for existing_handler in uv_logger.handlers:
            existing_handler.setFormatter(formatter)


_LATENCY_BUCKETS: tuple[float, ...] = (0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)
_ALLOWED_METRIC_METHODS: frozenset[str] = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
)


def _escape_prometheus_label(value: str) -> str:
    """转义 Prometheus 标签值中的反斜杠、引号与换行，杜绝标签注入。"""
    return (
        value.replace("\\", "\\\\")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace('"', '\\"')
    )


class MetricsRegistry:
    """Thread-safe in-process Prometheus metrics collector with bounded cardinality & DB cache."""

    def __init__(self, *, max_series: int = 500, db_cache_ttl_seconds: float = 5.0) -> None:
        self._lock = threading.Lock()
        self._db_query_lock = threading.Lock()
        self._http_requests: dict[tuple[str, str, int], int] = defaultdict(int)
        self._http_duration_buckets: list[int] = [0] * (len(_LATENCY_BUCKETS) + 1)
        self._http_duration_sum: float = 0.0
        self._http_duration_count: int = 0
        self._llm_requests_processed: int = 0
        self._max_series = max(50, int(max_series))
        self._db_cache_ttl_seconds = max(0.0, float(db_cache_ttl_seconds))
        self._cached_db_at: float = 0.0
        self._cached_db_stats: (
            tuple[list[tuple[str, int]], int, int, int, list[tuple[str, int]]] | None
        ) = None

    def record_http_request(
        self,
        *,
        method: str,
        path: str,
        status_code: int,
        duration_seconds: float,
    ) -> None:
        """Record a single completed HTTP request observation."""
        raw_method = str(method or "").strip().upper()
        safe_method = raw_method if raw_method in _ALLOWED_METRIC_METHODS else "OTHER"
        try:
            parsed_status = int(status_code)
        except (TypeError, ValueError):
            parsed_status = 0
        safe_status = parsed_status if 100 <= parsed_status <= 599 else 0
        normalized_path = path if len(path) <= 120 else path[:120]
        series_key = (safe_method, normalized_path, safe_status)
        clamped_duration = max(0.0, float(duration_seconds))
        with self._lock:
            if (
                series_key not in self._http_requests
                and len(self._http_requests) >= self._max_series
            ):
                series_key = (safe_method, "/__other__", safe_status)
                if (
                    series_key not in self._http_requests
                    and len(self._http_requests) >= self._max_series
                ):
                    series_key = ("OTHER", "/__other__", 0)
            self._http_requests[series_key] += 1
            for idx, upper in enumerate(_LATENCY_BUCKETS):
                if clamped_duration <= upper:
                    self._http_duration_buckets[idx] += 1
            self._http_duration_buckets[-1] += 1
            self._http_duration_sum += clamped_duration
            self._http_duration_count += 1

    def record_llm_request(self) -> None:
        """原子递增进程内单调 LLM 请求处理总计数。"""
        with self._lock:
            self._llm_requests_processed += 1

    def reset(self) -> None:
        """Clear collected in-memory metrics and DB snapshot cache (used by tests)."""
        with self._lock:
            self._http_requests.clear()
            self._http_duration_buckets = [0] * (len(_LATENCY_BUCKETS) + 1)
            self._http_duration_sum = 0.0
            self._http_duration_count = 0
            self._llm_requests_processed = 0
            self._cached_db_at = 0.0
            self._cached_db_stats = None

    def _get_db_stats(
        self,
        db: Session,
        *,
        bypass_cache: bool = False,
    ) -> tuple[list[tuple[str, int]], int, int, int, list[tuple[str, int]]]:
        now = time.monotonic()
        with self._lock:
            if (
                not bypass_cache
                and self._cached_db_stats is not None
                and self._db_cache_ttl_seconds > 0
                and (now - self._cached_db_at) < self._db_cache_ttl_seconds
            ):
                return self._cached_db_stats

        # 独立单飞锁防 /metrics 并发抓取击穿 DB；持 _db_query_lock 期间不得逆向持有 _lock
        with self._db_query_lock:
            now = time.monotonic()
            with self._lock:
                if (
                    not bypass_cache
                    and self._cached_db_stats is not None
                    and self._db_cache_ttl_seconds > 0
                    and (now - self._cached_db_at) < self._db_cache_ttl_seconds
                ):
                    return self._cached_db_stats

            run_rows = [
                (str(run_status), int(count))
                for run_status, count in db.execute(
                    select(TestRun.status, func.count(TestRun.id)).group_by(TestRun.status)
                ).all()
            ]
            ai_job_rows = [
                (str(job_status), int(count))
                for job_status, count in db.execute(
                    select(AiGenerationJob.status, func.count(AiGenerationJob.id)).group_by(
                        AiGenerationJob.status
                    )
                ).all()
            ]
            total_tokens = int(
                db.scalar(select(func.coalesce(func.sum(LLMUsageLog.total_tokens), 0))) or 0
            )
            total_llm_calls = int(db.scalar(select(func.count(LLMUsageLog.id))) or 0)
            draft_cases_count = int(
                db.scalar(
                    select(func.count(TestCase.id)).where(TestCase.review_status == "draft")
                )
                or 0
            )
            stats = (
                sorted(run_rows, key=lambda r: r[0]),
                total_tokens,
                total_llm_calls,
                draft_cases_count,
                sorted(ai_job_rows, key=lambda r: r[0]),
            )
            with self._lock:
                self._cached_db_at = time.monotonic()
                self._cached_db_stats = stats
            return stats

    def render_prometheus(
        self,
        db: Session | None,
        *,
        active_runs: int = 0,
        online_workers: int = 0,
        bypass_cache: bool = False,
        scope: Literal["all", "process", "cluster"] = "all",
    ) -> str:
        """Render Prometheus text format (0.0.4) supporting process/cluster/all scopes."""
        lines: list[str] = []
        if scope in {"all", "process"}:
            lines.extend(
                [
                    "# HELP apipilot_http_requests_total Total HTTP requests handled by ApiPilot.",
                    "# TYPE apipilot_http_requests_total counter",
                ]
            )
            with self._lock:
                items = sorted(self._http_requests.items())
                dur_buckets = list(self._http_duration_buckets)
                dur_sum = self._http_duration_sum
                dur_count = self._http_duration_count
                llm_requests_processed = self._llm_requests_processed

            for (method, path, status_code), count in items:
                safe_method = _escape_prometheus_label(method)
                safe_path = _escape_prometheus_label(path)
                lines.append(
                    f'apipilot_http_requests_total{{method="{safe_method}",'
                    f'path="{safe_path}",status="{status_code}"}} {count}'
                )

            lines.extend(
                [
                    (
                        "# HELP apipilot_http_request_duration_seconds "
                        "HTTP request latency histogram."
                    ),
                    "# TYPE apipilot_http_request_duration_seconds histogram",
                ]
            )
            for idx, upper in enumerate(_LATENCY_BUCKETS):
                lines.append(
                    f'apipilot_http_request_duration_seconds_bucket{{le="{upper}"}} '
                    f"{dur_buckets[idx]}"
                )
            lines.extend(
                [
                    (
                        'apipilot_http_request_duration_seconds_bucket{le="+Inf"} '
                        f"{dur_buckets[-1]}"
                    ),
                    f"apipilot_http_request_duration_seconds_sum {dur_sum:.6f}",
                    f"apipilot_http_request_duration_seconds_count {dur_count}",
                    (
                        "# HELP apipilot_llm_requests_processed_total "
                        "Monotonic processed LLM requests."
                    ),
                    "# TYPE apipilot_llm_requests_processed_total counter",
                    f"apipilot_llm_requests_processed_total {llm_requests_processed}",
                ]
            )
            if scope == "process":
                lines.extend(
                    [
                        (
                            "# HELP apipilot_active_runs "
                            "Currently active Pytest subprocess runs in this process."
                        ),
                        "# TYPE apipilot_active_runs gauge",
                        f"apipilot_active_runs {max(0, int(active_runs))}",
                    ]
                )
                return "\n".join(lines) + "\n"

        if db is None:
            raise ValueError(f"Database session is required for metrics scope={scope!r}")

        (
            run_rows,
            total_tokens,
            total_llm_calls,
            draft_cases_count,
            ai_job_rows,
        ) = self._get_db_stats(
            db,
            bypass_cache=bypass_cache,
        )
        run_status_map = dict(run_rows)
        if scope == "all":
            effective_active_runs = max(max(0, int(active_runs)), run_status_map.get("running", 0))
            lines.extend(
                [
                    "# HELP apipilot_active_runs Currently active Pytest subprocess runs.",
                    "# TYPE apipilot_active_runs gauge",
                    f"apipilot_active_runs {effective_active_runs}",
                ]
            )
        lines.extend(
            [
                "# HELP apipilot_test_runs_total Total test runs grouped by status.",
                "# TYPE apipilot_test_runs_total gauge",
            ]
        )
        for run_status, count in run_rows:
            lines.append(f'apipilot_test_runs_total{{status="{run_status}"}} {count}')

        lines.extend(
            [
                "# HELP apipilot_ai_jobs_total Total async AI generation jobs grouped by status.",
                "# TYPE apipilot_ai_jobs_total gauge",
            ]
        )
        for job_status, count in ai_job_rows:
            lines.append(f'apipilot_ai_jobs_total{{status="{job_status}"}} {count}')

        lines.extend(
            [
                "# HELP apipilot_queued_runs Queued test runs waiting for worker claim.",
                "# TYPE apipilot_queued_runs gauge",
                f"apipilot_queued_runs {run_status_map.get('pending', 0)}",
                "# HELP apipilot_running_runs Currently running test runs in DB.",
                "# TYPE apipilot_running_runs gauge",
                f"apipilot_running_runs {run_status_map.get('running', 0)}",
                "# HELP apipilot_online_workers Active background worker nodes.",
                "# TYPE apipilot_online_workers gauge",
                f"apipilot_online_workers {max(0, int(online_workers))}",
                "# HELP apipilot_draft_cases_total Test cases awaiting human review.",
                "# TYPE apipilot_draft_cases_total gauge",
                f"apipilot_draft_cases_total {draft_cases_count}",
                "# HELP apipilot_llm_calls_total Recorded LLM calls in retained usage logs.",
                "# TYPE apipilot_llm_calls_total gauge",
                f"apipilot_llm_calls_total {total_llm_calls}",
                "# HELP apipilot_llm_tokens_total Recorded LLM tokens in retained usage logs.",
                "# TYPE apipilot_llm_tokens_total gauge",
                f"apipilot_llm_tokens_total {total_tokens}",
            ]
        )
        return "\n".join(lines) + "\n"


metrics_registry = MetricsRegistry()