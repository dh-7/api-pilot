"""R2-E1 回归：soak 指标/采样门禁、E2E 环境隔离与 .env 模板补齐。"""

from __future__ import annotations

import asyncio
import importlib.util
import sys
from pathlib import Path
from typing import Any

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[1]

_REQUIRED_ENV_KEYS = (
    "APIPILOT_ENCRYPTION_KEY",
    "LLM_CIRCUIT_BREAKER_THRESHOLD",
    "LLM_CIRCUIT_BREAKER_COOLDOWN_SECONDS",
    "WORKER_HEALTH_FILE",
    "MAX_CONCURRENT_AI_JOBS",
    "AI_BATCH_ENDPOINT_CONCURRENCY",
    "AI_BATCH_MAX_ENDPOINTS",
    "AI_PROJECT_MAX_ACTIVE_JOBS",
    "AI_JOB_LEASE_SECONDS",
    "AI_JOB_HEARTBEAT_INTERVAL_SECONDS",
    "AI_GIANT_SCHEMA_CHARS",
    "AI_GIANT_SCHEMA_MAX_CASES",
    "DATA_SOURCE_SQLITE_ROOT",
    "RATE_LIMIT_NOTIFY_TEST_PER_MINUTE",
)


def _load_script_module(name: str, rel_path: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, _REPO_ROOT / rel_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _parse_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip()
    return values


def _make_snapshot(soak: Any, *, ready: int | None, metrics: int | None) -> Any:
    return soak.SampleSnapshot(
        timestamp="2026-01-01T00:00:00+00:00",
        ready_status=ready,
        ready_detail="ok" if ready == 200 else "failed",
        metrics_status=metrics,
        metric_highlights={},
    )


def _run_soak_with_samples(
    soak: Any,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    samples: list[Any],
    extra_args: tuple[str, ...] = (),
) -> tuple[int, str]:
    async def _fake_worker(
        _idx: int,
        _client: Any,
        stats: dict[str, Any],
        **_kwargs: Any,
    ) -> None:
        bucket = soak.EndpointStats()
        bucket.record(1.0, "200", is_error=False)
        stats["GET /health"] = bucket

    async def _fake_sampler(_client: Any, **kwargs: Any) -> None:
        kwargs["samples"].extend(samples)

    monkeypatch.setattr(soak, "_worker_loop", _fake_worker)
    monkeypatch.setattr(soak, "_sampler_loop", _fake_sampler)
    report_path = tmp_path / "soak_report.md"
    args = soak.build_parser().parse_args(
        [
            "--duration-seconds",
            "1",
            "--concurrency",
            "1",
            "--sample-interval",
            "1",
            "--report-out",
            str(report_path),
            *extra_args,
        ]
    )
    code = asyncio.run(soak._run_soak(args))
    return int(code), report_path.read_text(encoding="utf-8")


def test_p2_110_soak_highlights_keep_single_gauges_and_llm_tokens() -> None:
    soak = _load_script_module("r2_e1_soak_p2_110", "scripts/soak_test.py")
    prom_lines = [
        f'apipilot_test_runs_total{{status="s{i}"}} {i}' for i in range(7)
    ] + [
        f'apipilot_ai_jobs_total{{status="j{i}"}} {i}' for i in range(7)
    ] + [
        "apipilot_online_workers 3",
        "apipilot_queued_runs 2",
        "apipilot_active_runs 1",
        "apipilot_running_runs 4",
        "apipilot_draft_cases_total 9",
        "apipilot_llm_calls_total 12",
        "apipilot_llm_tokens_total 3456",
        "apipilot_llm_requests_processed_total 78",
    ]
    highlights = soak._extract_prom_highlights("\n".join(prom_lines))

    expected_singles = {
        "apipilot_online_workers": "3",
        "apipilot_queued_runs": "2",
        "apipilot_active_runs": "1",
        "apipilot_running_runs": "4",
        "apipilot_draft_cases_total": "9",
        "apipilot_llm_calls_total": "12",
        "apipilot_llm_tokens_total": "3456",
        "apipilot_llm_requests_processed_total": "78",
    }
    for key, value in expected_singles.items():
        assert highlights.get(key) == value
    assert len([k for k in highlights if k.startswith("apipilot_test_runs_total")]) == 7
    assert len([k for k in highlights if k.startswith("apipilot_ai_jobs_total")]) == 7


def test_p2_110_soak_grouped_series_are_capped_independently() -> None:
    soak = _load_script_module("r2_e1_soak_p2_110_cap", "scripts/soak_test.py")
    prom_lines = [
        f'apipilot_test_runs_total{{status="t{i}"}} {i}' for i in range(12)
    ] + [
        f'apipilot_ai_jobs_total{{status="j{i}"}} {i}' for i in range(12)
    ] + ["apipilot_online_workers 5", "apipilot_llm_tokens_total 99"]
    highlights = soak._extract_prom_highlights("\n".join(prom_lines))

    assert len([k for k in highlights if k.startswith("apipilot_test_runs_total")]) == 8
    assert len([k for k in highlights if k.startswith("apipilot_ai_jobs_total")]) == 8
    assert highlights["apipilot_online_workers"] == "5"
    assert highlights["apipilot_llm_tokens_total"] == "99"


def test_p2_111_sampler_failures_fail_soak_gate(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    soak = _load_script_module("r2_e1_soak_p2_111", "scripts/soak_test.py")

    failing = [
        _make_snapshot(soak, ready=503, metrics=200),
        _make_snapshot(soak, ready=200, metrics=401),
    ]
    code, report = _run_soak_with_samples(soak, monkeypatch, tmp_path, failing)
    assert code == 1
    assert "采样失败" in report
    assert "`/health/ready`: `1`" in report
    assert "`/metrics`: `1`" in report

    ignored_code, _ = _run_soak_with_samples(
        soak, monkeypatch, tmp_path, failing, ("--ignore-sampler-failures",)
    )
    assert ignored_code == 0

    healthy = [_make_snapshot(soak, ready=200, metrics=200)]
    ok_code, ok_report = _run_soak_with_samples(soak, monkeypatch, tmp_path, healthy)
    assert ok_code == 0
    assert "采样失败: `0` 次" in ok_report

    warmup_failure = [_make_snapshot(soak, ready=503, metrics=503)]
    warmup_code, _ = _run_soak_with_samples(
        soak, monkeypatch, tmp_path, warmup_failure, ("--warmup-samples", "1")
    )
    assert warmup_code == 0


def test_p2_114_e2e_runner_uses_whitelisted_isolated_env(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    runner = _load_script_module("r2_e1_e2e_runner", "scripts/e2e_server_runner.py")
    monkeypatch.setenv("APIPILOT_SECRET_KEY", "host-secret-should-not-leak")
    monkeypatch.setenv("APIPILOT_ENCRYPTION_KEY", "host-encryption-key-should-not-leak")
    monkeypatch.setenv("REDIS_URL", "redis://:hostpass@10.0.0.9:6379/0")
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://host/db")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-host-secret")

    base = runner._build_base_env()
    for key in (
        "APIPILOT_SECRET_KEY",
        "APIPILOT_ENCRYPTION_KEY",
        "REDIS_URL",
        "DATABASE_URL",
        "OPENAI_API_KEY",
    ):
        assert key not in base

    target_env = runner._build_target_env(base)
    for key in (
        "APIPILOT_SECRET_KEY",
        "APIPILOT_ENCRYPTION_KEY",
        "REDIS_URL",
        "DATABASE_URL",
        "OPENAI_API_KEY",
    ):
        assert key not in target_env
    assert target_env["TARGET_HOST"] == "127.0.0.1"
    assert target_env["TARGET_PORT"] == str(runner.TARGET_PORT)

    poisoned_base = dict(base)
    poisoned_base["REDIS_URL"] = "redis://:hostpass@10.0.0.9:6379/0"
    poisoned_base["RUN_DISPATCH_MODE"] = "worker"
    poisoned_base["AUTO_MIGRATE_ON_STARTUP"] = "false"
    poisoned_base["LLM_MODE"] = "openai_compatible"
    api_env = runner._build_api_env(
        poisoned_base, tmp_dir=tmp_path, dist_dir=tmp_path / "dist"
    )
    assert api_env["APP_ENV"] == "dev"
    assert api_env["AUTO_MIGRATE_ON_STARTUP"] == "true"
    assert api_env["REDIS_URL"] == ""
    assert api_env["RUN_DISPATCH_MODE"] == "embedded"
    assert api_env["LLM_MODE"] == "mock"
    assert api_env["WEBHOOK_SECRET"] == ""
    assert api_env["METRICS_AUTH_TOKEN"] == ""
    assert api_env["DATABASE_URL"].startswith("sqlite:///")

    source = (_REPO_ROOT / "scripts" / "e2e_server_runner.py").read_text(encoding="utf-8")
    assert "os.environ.copy()" not in source


def test_p2_112_and_p2_113_env_templates_complete_and_proxy_narrowed() -> None:
    dev_path = _REPO_ROOT / ".env.example"
    prod_path = _REPO_ROOT / ".env.production.example"
    dev_env = _parse_env_file(dev_path)
    prod_env = _parse_env_file(prod_path)

    for key in _REQUIRED_ENV_KEYS:
        assert key in dev_env, f".env.example 缺少 {key}"
        assert key in prod_env, f".env.production.example 缺少 {key}"

    assert dev_env["APIPILOT_ENCRYPTION_KEY"]
    assert dev_env["APIPILOT_ENCRYPTION_KEY"] != dev_env["APIPILOT_SECRET_KEY"]

    trusted = prod_env["TRUSTED_PROXY_IPS"]
    assert "10.0.0.0/8" not in trusted
    assert "172.16.0.0/12" not in trusted
    assert trusted == "127.0.0.1/32"
    prod_text = prod_path.read_text(encoding="utf-8")
    assert "10.244.0.10/32" in prod_text
    assert b"\r\n" not in prod_path.read_bytes()
