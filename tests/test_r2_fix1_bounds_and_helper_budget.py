"""R2-FIX1 回归：全路径/查询/Schema int32 上限收口与用例更新联合 Helper 预算。"""

from __future__ import annotations

from typing import Any

import httpx
from sqlalchemy.orm import Session

from api_pilot.models import TestCase

_OVERFLOW_ID = 9_223_372_036_854_775_808


def _base_case_payload(name: str) -> dict[str, Any]:
    return {
        "name": name,
        "case_type": "positive",
        "request": {"method": "GET", "path": "/ping"},
    }


def _helper_step(var_name: str) -> dict[str, Any]:
    return {
        "kind": "helper",
        "helper": "signer",
        "extract": [{"var_name": var_name, "jsonpath": "$.value"}],
    }


async def _create_project(client: httpx.AsyncClient, name: str) -> int:
    resp = await client.post("/api/v1/projects", json={"name": name})
    assert resp.status_code == 201, resp.text
    return int(resp.json()["id"])


async def _create_case(
    client: httpx.AsyncClient,
    project_id: int,
    payload: dict[str, Any],
) -> dict[str, Any]:
    resp = await client.post(f"/api/v1/projects/{project_id}/cases", json=payload)
    assert resp.status_code == 201, resp.text
    data: dict[str, Any] = resp.json()
    return data


async def test_p1_08_int32_id_bounds_return_4xx_not_500(
    client: httpx.AsyncClient,
) -> None:
    project_id = await _create_project(client, "R2FIX1 Bounds")
    case = await _create_case(client, project_id, _base_case_payload("bounds-case"))
    case_id = int(case["id"])

    cases: list[tuple[str, str, dict[str, Any] | None]] = [
        ("GET", f"/api/v1/admin/audit-logs?project_id={_OVERFLOW_ID}", None),
        ("GET", f"/api/v1/runs/{_OVERFLOW_ID}", None),
        (
            "GET",
            f"/api/v1/projects/{project_id}/cases?endpoint_id={_OVERFLOW_ID}",
            None,
        ),
        (
            "POST",
            f"/api/v1/projects/{project_id}/suites",
            {"name": "bad-setup-suite", "setup_suite_id": _OVERFLOW_ID},
        ),
        (
            "POST",
            f"/api/v1/projects/{project_id}/cases",
            {
                **_base_case_payload("bad-create-case"),
                "endpoint_id": _OVERFLOW_ID,
            },
        ),
        (
            "PUT",
            f"/api/v1/cases/{case_id}",
            {"endpoint_id": _OVERFLOW_ID},
        ),
        (
            "POST",
            f"/api/v1/projects/{project_id}/cases/debug",
            {"env_id": _OVERFLOW_ID, "case_id": case_id},
        ),
    ]
    for method, url, payload in cases:
        resp = await client.request(method, url, json=payload)
        assert resp.status_code in (404, 422), (
            f"{method} {url} returned {resp.status_code}: {resp.text}"
        )


async def test_r2_final1_remaining_int32_id_entries_return_4xx_not_500(
    client: httpx.AsyncClient,
) -> None:
    project_id = await _create_project(client, "R2FINAL1 ID Bounds")

    cases: list[tuple[str, str, dict[str, Any] | None]] = [
        ("GET", f"/api/v1/projects/{_OVERFLOW_ID}", None),
        ("GET", f"/api/v1/projects/{_OVERFLOW_ID}/environments", None),
        ("GET", f"/api/v1/projects/{_OVERFLOW_ID}/suites", None),
        ("GET", f"/api/v1/projects/{_OVERFLOW_ID}/schedules", None),
        ("GET", f"/api/v1/projects/{_OVERFLOW_ID}/ai-jobs", None),
        ("GET", f"/api/v1/llm-configs/{_OVERFLOW_ID}", None),
        ("POST", f"/api/v1/llm-configs/{_OVERFLOW_ID}/test", None),
        (
            "PUT",
            "/api/v1/llm-configs/task-routes",
            {
                "routes": [
                    {"task_type": "generate_fast", "llm_config_id": _OVERFLOW_ID},
                ]
            },
        ),
        ("GET", f"/api/v1/environments/{_OVERFLOW_ID}", None),
        (
            "GET",
            f"/api/v1/projects/{project_id}/environments/{_OVERFLOW_ID}",
            None,
        ),
        (
            "PUT",
            f"/api/v1/projects/{project_id}/environments/{_OVERFLOW_ID}",
            {},
        ),
        (
            "DELETE",
            f"/api/v1/projects/{project_id}/environments/{_OVERFLOW_ID}",
            None,
        ),
        (
            "POST",
            f"/api/v1/projects/{project_id}/environments/test-auth",
            {"env_id": _OVERFLOW_ID},
        ),
        (
            "POST",
            f"/api/v1/projects/{project_id}/environments/test-helper",
            {"env_id": _OVERFLOW_ID, "helper_name": "signer"},
        ),
        ("GET", f"/api/v1/suites/{_OVERFLOW_ID}", None),
        ("PUT", f"/api/v1/suites/{_OVERFLOW_ID}", {"name": "bad-suite"}),
        (
            "POST",
            f"/api/v1/projects/{project_id}/schedules",
            {
                "name": "bad-suite-schedule",
                "suite_id": _OVERFLOW_ID,
                "env_id": 1,
                "cron_expr": "0 3 * * *",
            },
        ),
        (
            "POST",
            f"/api/v1/projects/{project_id}/schedules/test-notify",
            {"schedule_id": _OVERFLOW_ID},
        ),
        ("GET", f"/api/v1/schedules/{_OVERFLOW_ID}", None),
        ("PUT", f"/api/v1/schedules/{_OVERFLOW_ID}", {"name": "bad-schedule"}),
        ("DELETE", f"/api/v1/schedules/{_OVERFLOW_ID}", None),
        ("POST", f"/api/v1/schedules/{_OVERFLOW_ID}/trigger-now", None),
        (
            "PUT",
            f"/api/v1/projects/{project_id}/members/{_OVERFLOW_ID}",
            {"role": "viewer"},
        ),
        (
            "DELETE",
            f"/api/v1/projects/{project_id}/members/{_OVERFLOW_ID}",
            None,
        ),
        (
            "POST",
            f"/api/v1/projects/{project_id}/members",
            {"user_id": _OVERFLOW_ID, "role": "viewer"},
        ),
        (
            "DELETE",
            f"/api/v1/projects/{project_id}/tokens/{_OVERFLOW_ID}",
            None,
        ),
        ("PUT", f"/api/v1/users/{_OVERFLOW_ID}", {}),
        ("DELETE", f"/api/v1/users/{_OVERFLOW_ID}", None),
        (
            "POST",
            f"/api/v1/projects/{project_id}/mocks",
            {
                "name": "bad-endpoint-stub",
                "method": "GET",
                "path_pattern": "/bad-endpoint",
                "endpoint_id": _OVERFLOW_ID,
            },
        ),
        ("PUT", f"/api/v1/projects/{project_id}/mocks/{_OVERFLOW_ID}", {}),
        (
            "DELETE",
            f"/api/v1/projects/{project_id}/mocks/{_OVERFLOW_ID}",
            None,
        ),
        (
            "GET",
            f"/api/v1/projects/{project_id}/mocks?endpoint_id={_OVERFLOW_ID}",
            None,
        ),
        ("GET", f"/api/v1/ai-jobs/{_OVERFLOW_ID}", None),
        ("POST", f"/api/v1/ai-jobs/{_OVERFLOW_ID}/cancel", None),
        ("POST", f"/api/v1/ai-jobs/{_OVERFLOW_ID}/save-preview", None),
        (
            "POST",
            f"/api/v1/projects/{project_id}/ai-jobs/batch-generate",
            {"endpoint_ids": [_OVERFLOW_ID]},
        ),
        ("GET", f"/api/v1/projects/{project_id}/suites?offset={_OVERFLOW_ID}", None),
        ("GET", f"/api/v1/users?offset={_OVERFLOW_ID}", None),
        ("GET", f"/api/v1/projects/{project_id}/ai-jobs?offset={_OVERFLOW_ID}", None),
        ("GET", f"/api/v1/projects/{project_id}/cases?offset={_OVERFLOW_ID}", None),
        ("GET", f"/api/v1/projects/{project_id}/runs?offset={_OVERFLOW_ID}", None),
        ("GET", f"/api/v1/runs/1/case-results?offset={_OVERFLOW_ID}", None),
        ("GET", f"/api/v1/projects/{project_id}/endpoints?offset={_OVERFLOW_ID}", None),
    ]
    for method, url, payload in cases:
        resp = await client.request(method, url, json=payload)
        assert resp.status_code in (404, 422), (
            f"{method} {url} returned {resp.status_code}: {resp.text}"
        )


async def test_p2_020_case_update_enforces_combined_helper_budget(
    client: httpx.AsyncClient,
    db_session: Session,
) -> None:
    project_id = await _create_project(client, "R2FIX1 Helper Budget")
    pre_helpers = [_helper_step(f"pre_{i}") for i in range(5)]
    post_helpers = [_helper_step(f"post_{i}") for i in range(5)]
    created = await _create_case(
        client,
        project_id,
        {
            **_base_case_payload("helper-budget-case"),
            "pre_vars": pre_helpers,
        },
    )
    case_id = int(created["id"])
    assert len(created["pre_vars"]) == 5
    assert created["post_vars"] == []

    sequential = await client.put(
        f"/api/v1/cases/{case_id}",
        json={"post_vars": post_helpers},
    )
    assert sequential.status_code == 422, sequential.text
    stored = await client.get(f"/api/v1/cases/{case_id}")
    assert stored.status_code == 200
    stored_data: dict[str, Any] = stored.json()
    assert len(stored_data["pre_vars"]) == 5
    assert stored_data["post_vars"] == []

    simultaneous = await client.put(
        f"/api/v1/cases/{case_id}",
        json={"pre_vars": pre_helpers, "post_vars": post_helpers},
    )
    assert simultaneous.status_code == 422, simultaneous.text
    stored_after = await client.get(f"/api/v1/cases/{case_id}")
    assert stored_after.status_code == 200
    stored_after_data: dict[str, Any] = stored_after.json()
    assert len(stored_after_data["pre_vars"]) == 5
    assert stored_after_data["post_vars"] == []

    db_session.expire_all()
    row = db_session.get(TestCase, case_id)
    assert row is not None
    assert len(row.pre_vars or []) == 5
    assert not (row.post_vars or [])
