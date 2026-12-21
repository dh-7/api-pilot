"""Tests for teardown phase guarantees, repeat replay, error_responses, and load_profile."""

from __future__ import annotations

import asyncio
import time
from typing import Any

import httpx

from api_pilot.engine.extractor import evaluate_assertions
from api_pilot.engine.test_executor import execute_run


def test_json_schema_matches_error_responses() -> None:
    """Verify json_schema assertion resolves non-2xx error_responses when expected is omitted."""
    endpoint_response_schema = {
        "status_code": "201",
        "responses": {"201": {"schema": {"type": "object"}}},
        "error_responses": {
            "422": {
                "schema": {
                    "type": "object",
                    "required": ["detail"],
                    "properties": {"detail": {"type": "string"}},
                }
            }
        },
    }
    res_ok = evaluate_assertions(
        [{"type": "json_schema", "target": "$", "expected": None}],
        status_code=422,
        response_json={"detail": "Validation failed"},
        duration_ms=10,
        endpoint_response_schema=endpoint_response_schema,
    )
    assert res_ok[0]["passed"] is True


def test_execute_run_phase_ordering_teardown_and_repeat(live_target_base_url: str) -> None:
    """Verify setup -> main -> teardown phase ordering and repeat replay in execute_run."""
    result = execute_run(
        {
            "run_id": 101,
            "base_url": live_target_base_url,
            "global_vars": {},
            "cases": [
                {
                    "case_id": 1,
                    "name": "Teardown health probe (listed first but runs last)",
                    "phase": "teardown",
                    "request": {"method": "GET", "path": "/health", "headers": {}, "query": {}},
                    "extract": [],
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                },
                {
                    "case_id": 2,
                    "name": "Main repeat probe",
                    "phase": "main",
                    "request": {
                        "method": "GET",
                        "path": "/products",
                        "headers": {},
                        "query": {},
                        "repeat": 3,
                        "delay_before_ms": 10,
                    },
                    "extract": [],
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                },
                {
                    "case_id": 3,
                    "name": "Setup health check (listed last but runs first)",
                    "phase": "setup",
                    "request": {"method": "GET", "path": "/health", "headers": {}, "query": {}},
                    "extract": [],
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                },
            ],
        }
    )
    assert result["total"] == 3
    assert result["passed"] == 3
    assert [r["case_id"] for r in result["case_results"]] == [3, 2, 1]
    assert result["case_results"][1]["actual_response"]["repeat_count"] == 3
    assert result["case_results"][1]["actual_response"]["repeat_statuses"] == [200, 200, 200]


async def test_load_profile_concurrent_execution_via_suite_run(
    client: httpx.AsyncClient,
    live_target_base_url: str,
) -> None:
    """Verify load_profile concurrent execution & metrics assertions via Pytest subprocess."""
    proj = (await client.post("/api/v1/projects", json={"name": "Load Test Proj"})).json()
    pid = proj["id"]
    env = (
        await client.post(
            f"/api/v1/projects/{pid}/environments",
            json={"name": "local", "base_url": live_target_base_url, "global_vars": {}},
        )
    ).json()

    # Create a concurrent load test case on /health
    load_case = (
        await client.post(
            f"/api/v1/projects/{pid}/cases",
            json={
                "name": "Health 接口并发负载测试",
                "case_type": "positive",
                "load_profile": {
                    "concurrency": 4,
                    "total_requests": 12,
                    "timeout_seconds": 15.0,
                },
                "request": {"method": "GET", "path": "/health"},
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 200},
                    {"type": "p95_latency_lt", "target": "", "expected": 5000},
                    {"type": "p99_latency_lt", "target": "", "expected": 5000},
                    {"type": "error_rate_lt", "target": "", "expected": 0.05},
                    {"type": "rps_gt", "target": "", "expected": 1},
                    {"type": "success_count_lte", "target": "", "expected": 12},
                ],
            },
        )
    ).json()
    assert load_case["load_profile"]["concurrency"] == 4
    assert load_case["load_profile"]["total_requests"] == 12

    suite = (
        await client.post(
            f"/api/v1/projects/{pid}/suites",
            json={"name": "Load Suite", "case_ids": [load_case["id"]]},
        )
    ).json()

    run_resp = (
        await client.post(
            f"/api/v1/suites/{suite['id']}/run",
            json={"env_id": env["id"]},
        )
    ).json()
    run_id = run_resp["run_id"]

    deadline = time.monotonic() + 20.0
    detail: dict[str, Any] = {}
    while time.monotonic() < deadline:
        detail = (await client.get(f"/api/v1/runs/{run_id}")).json()
        if detail["status"] in {"completed", "failed", "cancelled"}:
            break
        await asyncio.sleep(0.15)

    assert detail["status"] == "completed"
    assert detail["total"] == 1
    assert detail["passed"] == 1
    metrics = detail["case_results"][0]["actual_response"]["load_metrics"]
    assert metrics["total_requests"] == 12
    assert metrics["success_count"] == 12
    assert metrics["error_rate"] == 0.0
    assert metrics["rps"] > 1.0
