"""R2-A2 回归测试：路径/批量 ID 上限、用例组合互斥与 5xx 报错脱敏。"""

from __future__ import annotations

import logging
from typing import Any

import httpx
import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy.orm import Session

from api_pilot.api import deps, repairs
from api_pilot.core.llm_client import LLMInvocationError
from api_pilot.models import (
    CaseRepairProposal,
    CaseResult,
    Project,
    TestCase,
    TestRun,
    TestSuite,
)
from api_pilot.schemas.test_case import (
    CaseDebugDraft,
    TestCaseBatchReviewRequest,
    TestCaseUpdate,
)
from api_pilot.schemas.test_suite import TestSuiteCreate, TestSuiteUpdate

_INVALID_IDS = (0, -1, 2_147_483_648, 9_223_372_036_854_775_808)
_OVERFLOW_IDS = (2_147_483_648, 9_223_372_036_854_775_808)
_LOAD_PROFILE = {"concurrency": 2, "total_requests": 4}
_WS_REQUEST = {
    "method": "GET",
    "path": "/ws/echo",
    "websocket": {"steps": [{"action": "recv"}]},
}
_SSE_REQUEST = {"method": "GET", "path": "/events", "stream_mode": "sse"}


async def _create_project(client: httpx.AsyncClient, name: str) -> int:
    resp = await client.post("/api/v1/projects", json={"name": name})
    assert resp.status_code == 201, resp.text
    return int(resp.json()["id"])


async def _create_case(
    client: httpx.AsyncClient,
    project_id: int,
    payload: dict[str, Any],
) -> int:
    resp = await client.post(f"/api/v1/projects/{project_id}/cases", json=payload)
    assert resp.status_code == 201, resp.text
    return int(resp.json()["id"])


async def test_p1_08_batch_and_suite_id_bounds_and_lookup_overflow(
    client: httpx.AsyncClient,
    db_session: Session,
) -> None:
    project_id = await _create_project(client, "R2A2 Bounds Project")
    too_many_ids = list(range(1, 202))

    for suffix, body in (
        (
            "batch-review",
            {"case_ids": too_many_ids, "review_status": "approved"},
        ),
        ("batch-delete", {"case_ids": too_many_ids}),
        ("batch-update", {"case_ids": too_many_ids, "module": "core"}),
        ("export-pytest", {"case_ids": too_many_ids}),
    ):
        resp = await client.post(
            f"/api/v1/projects/{project_id}/cases/{suffix}", json=body
        )
        assert resp.status_code == 422, f"{suffix} accepted 201 ids: {resp.text}"

    for bad_id in _INVALID_IDS:
        for suffix, body in (
            (
                "batch-review",
                {"case_ids": [bad_id], "review_status": "approved"},
            ),
            ("batch-delete", {"case_ids": [bad_id]}),
            ("batch-update", {"case_ids": [bad_id], "module": "core"}),
            ("export-pytest", {"case_ids": [bad_id]}),
        ):
            resp = await client.post(
                f"/api/v1/projects/{project_id}/cases/{suffix}", json=body
            )
            assert resp.status_code == 422, (
                f"{suffix} accepted invalid id {bad_id}: "
                f"{resp.status_code} {resp.text}"
            )

    suite_too_many = list(range(1, 502))
    too_many_suite = await client.post(
        f"/api/v1/projects/{project_id}/suites",
        json={"name": "Too Many Cases", "case_ids": suite_too_many},
    )
    assert too_many_suite.status_code == 422
    too_many_suite_update = await client.put(
        "/api/v1/suites/1",
        json={"case_ids": suite_too_many},
    )
    assert too_many_suite_update.status_code == 422
    for bad_id in _OVERFLOW_IDS + (-1,):
        suite_create = await client.post(
            f"/api/v1/projects/{project_id}/suites",
            json={"name": f"Bad Suite {bad_id}", "case_ids": [bad_id]},
        )
        assert suite_create.status_code == 422, suite_create.text
        suite_update = await client.put(
            "/api/v1/suites/1",
            json={"case_ids": [bad_id]},
        )
        assert suite_update.status_code == 422, suite_update.text

    for huge_id in _OVERFLOW_IDS:
        lookup = await client.get(f"/api/v1/cases/{huge_id}")
        assert lookup.status_code == 404, lookup.text
        assert lookup.json() == {"detail": "Not found"}
    zero_lookup = await client.get("/api/v1/cases/0")
    assert zero_lookup.status_code == 404

    with pytest.raises(HTTPException) as opaque_exc:
        deps.get_opaque_or_404(db_session, TestCase, 9_223_372_036_854_775_808)
    assert opaque_exc.value.status_code == 404
    with pytest.raises(HTTPException) as labeled_exc:
        deps.get_or_404(db_session, TestCase, 2_147_483_648, "Test case")
    assert labeled_exc.value.status_code == 404

    with pytest.raises(ValidationError):
        TestCaseBatchReviewRequest.model_validate(
            {"case_ids": [2_147_483_648], "review_status": "approved"}
        )
    with pytest.raises(ValidationError):
        TestSuiteCreate.model_validate(
            {"name": "bad-suite", "case_ids": [2_147_483_648]}
        )
    with pytest.raises(ValidationError):
        TestSuiteUpdate.model_validate({"case_ids": [-1]})


async def test_p1_24_case_update_rejects_mode_conflicts_without_persisting(
    client: httpx.AsyncClient,
) -> None:
    project_id = await _create_project(client, "R2A2 Mutex Project")
    load_case_id = await _create_case(
        client,
        project_id,
        {
            "name": "load-profile-case",
            "case_type": "performance",
            "request": {"method": "GET", "path": "/mutex"},
            "load_profile": _LOAD_PROFILE,
        },
    )
    for new_request in (_WS_REQUEST, _SSE_REQUEST):
        conflict = await client.put(
            f"/api/v1/cases/{load_case_id}",
            json={"request": new_request},
        )
        assert conflict.status_code == 422, conflict.text
    retry_conflict = await client.put(
        f"/api/v1/cases/{load_case_id}",
        json={
            "request": {
                "method": "GET",
                "path": "/mutex",
                "retry": {"max_retries": 1},
            }
        },
    )
    assert retry_conflict.status_code == 422, retry_conflict.text
    stored_load_case = await client.get(f"/api/v1/cases/{load_case_id}")
    assert stored_load_case.status_code == 200
    load_case = stored_load_case.json()
    assert load_case["request"]["method"] == "GET"
    assert load_case["request"]["path"] == "/mutex"
    assert load_case["request"].get("websocket") is None
    assert load_case["request"].get("stream_mode") is None
    load_yaml = await client.get(f"/api/v1/cases/{load_case_id}/yaml")
    assert load_yaml.status_code == 200
    assert "websocket" not in load_yaml.text
    assert "stream_mode" not in load_yaml.text

    ws_case_id = await _create_case(
        client,
        project_id,
        {"name": "ws-case", "case_type": "positive", "request": _WS_REQUEST},
    )
    ws_add_load = await client.put(
        f"/api/v1/cases/{ws_case_id}", json={"load_profile": _LOAD_PROFILE}
    )
    assert ws_add_load.status_code == 422, ws_add_load.text
    ws_add_foreach = await client.put(
        f"/api/v1/cases/{ws_case_id}",
        json={"for_each": {"items_var": "items"}},
    )
    assert ws_add_foreach.status_code == 422, ws_add_foreach.text
    stored_ws = (await client.get(f"/api/v1/cases/{ws_case_id}")).json()
    assert stored_ws["request"]["websocket"] is not None
    assert stored_ws.get("load_profile") is None
    assert stored_ws.get("for_each") is None

    sse_case_id = await _create_case(
        client,
        project_id,
        {"name": "sse-case", "case_type": "positive", "request": _SSE_REQUEST},
    )
    sse_add_load = await client.put(
        f"/api/v1/cases/{sse_case_id}", json={"load_profile": _LOAD_PROFILE}
    )
    assert sse_add_load.status_code == 422, sse_add_load.text
    sse_add_foreach = await client.put(
        f"/api/v1/cases/{sse_case_id}",
        json={"for_each": {"items_var": "items"}},
    )
    assert sse_add_foreach.status_code == 422, sse_add_foreach.text
    stored_sse = (await client.get(f"/api/v1/cases/{sse_case_id}")).json()
    assert stored_sse["request"]["stream_mode"] == "sse"
    assert stored_sse.get("load_profile") is None
    assert stored_sse.get("for_each") is None

    foreach_case_id = await _create_case(
        client,
        project_id,
        {
            "name": "for-each-case",
            "case_type": "positive",
            "request": {"method": "GET", "path": "/loop"},
            "for_each": {"items_var": "items"},
        },
    )
    for new_request in (_WS_REQUEST, _SSE_REQUEST):
        conflict = await client.put(
            f"/api/v1/cases/{foreach_case_id}",
            json={"request": new_request},
        )
        assert conflict.status_code == 422, conflict.text
    stored_foreach = (await client.get(f"/api/v1/cases/{foreach_case_id}")).json()
    assert stored_foreach["request"]["path"] == "/loop"
    assert stored_foreach["request"].get("websocket") is None
    assert stored_foreach["request"].get("stream_mode") is None
    assert stored_foreach["for_each"] is not None


def test_p1_24_debug_draft_rejects_execution_mode_conflicts() -> None:
    invalid_payloads: list[dict[str, Any]] = [
        {
            "request": {"method": "GET", "path": "/ping"},
            "load_profile": _LOAD_PROFILE,
            "for_each": {"items_var": "items"},
        },
        {
            "request": {
                "method": "GET",
                "path": "/ping",
                "retry": {"max_retries": 1},
            },
            "load_profile": _LOAD_PROFILE,
        },
        {
            "request": {
                "method": "GET",
                "path": "/ping",
                "poll_until": {
                    "until_assertions": [{"type": "status_code", "expected": 200}]
                },
            },
            "load_profile": _LOAD_PROFILE,
        },
        {
            "request": {"method": "GET", "path": "/ping", "repeat": 2},
            "load_profile": _LOAD_PROFILE,
        },
        {"request": _WS_REQUEST, "load_profile": _LOAD_PROFILE},
        {"request": _WS_REQUEST, "for_each": {"items_var": "items"}},
        {"request": _SSE_REQUEST, "load_profile": _LOAD_PROFILE},
        {"request": _SSE_REQUEST, "for_each": {"items_var": "items"}},
    ]
    for payload in invalid_payloads:
        with pytest.raises(ValidationError):
            CaseDebugDraft.model_validate(payload)

    valid = CaseDebugDraft.model_validate(
        {
            "request": {"method": "GET", "path": "/ping"},
            "for_each": {"items_var": "items"},
        }
    )
    assert valid.for_each is not None
    with pytest.raises(ValidationError):
        TestCaseUpdate.model_validate(
            {"request": _WS_REQUEST, "load_profile": _LOAD_PROFILE}
        )


async def test_p2_016_5xx_redaction_hides_stderr_and_paths(
    client: httpx.AsyncClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    sensitive_message = (
        "Isolated executor failed: /secret/path "
        "Traceback (most recent call last): boom"
    )
    with pytest.raises(HTTPException) as mapped_exc:
        with deps.map_domain_errors({RuntimeError: 500}):
            raise RuntimeError(sensitive_message)
    assert mapped_exc.value.status_code == 500
    assert mapped_exc.value.detail == "Internal server error"

    with pytest.raises(HTTPException) as custom_exc:
        with deps.map_domain_errors(
            {RuntimeError: (500, "Repair verification executor failed")}
        ):
            raise RuntimeError(sensitive_message)
    assert custom_exc.value.status_code == 500
    assert custom_exc.value.detail == "Repair verification executor failed"

    with pytest.raises(HTTPException) as preserved_4xx:
        with deps.map_domain_errors({ValueError: 422}):
            raise ValueError("bad case payload")
    assert preserved_4xx.value.status_code == 422
    assert preserved_4xx.value.detail == "bad case payload"

    with pytest.raises(HTTPException) as preserved_502:
        with deps.map_domain_errors({}, dynamic_status_types=(LLMInvocationError,)):
            raise LLMInvocationError("Upstream LLM gateway timeout")
    assert preserved_502.value.status_code == 502
    assert "timeout" in str(preserved_502.value.detail).lower()

    with pytest.raises(HTTPException) as redacted_502:
        with deps.map_domain_errors({RuntimeError: 502}):
            raise RuntimeError(sensitive_message)
    assert redacted_502.value.status_code == 502
    assert redacted_502.value.detail == "Internal server error"

    project = Project(name="R2A2 Repair Sanitize")
    db_session.add(project)
    db_session.flush()
    tc = TestCase(
        project_id=project.id,
        name="Repair Target",
        request_data={"method": "GET", "path": "/ping"},
    )
    suite = TestSuite(project_id=project.id, name="Repair Suite", case_ids=[])
    db_session.add_all([tc, suite])
    db_session.flush()
    run = TestRun(suite_id=suite.id, env_id=None, status="failed", total=1)
    db_session.add(run)
    db_session.flush()
    cr = CaseResult(
        run_id=run.id,
        case_id=tc.id,
        case_name=tc.name,
        status="failed",
    )
    db_session.add(cr)
    db_session.flush()
    proposal = CaseRepairProposal(
        case_result_id=cr.id,
        case_id=tc.id,
        diagnosis_category="assertion_mismatch",
        status="draft",
        target_scope="case_spec",
        summary="r2-a2",
        patch_json={},
    )
    db_session.add(proposal)
    db_session.commit()
    proposal_id = proposal.id

    async def _boom_verify(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError(sensitive_message)

    monkeypatch.setattr(repairs, "verify_repair_proposal", _boom_verify)
    caplog.set_level(logging.ERROR, logger="api_pilot.api.deps")
    resp = await client.post(
        f"/api/v1/repair-proposals/{proposal_id}/verify",
        json={"env_id": 1},
    )
    assert resp.status_code == 500, resp.text
    assert "/secret/path" not in resp.text
    assert "Traceback" not in resp.text
    assert resp.json()["detail"] == repairs._VERIFY_REPAIR_SAFE_DETAIL
    assert any("RuntimeError" in record.getMessage() for record in caplog.records)
