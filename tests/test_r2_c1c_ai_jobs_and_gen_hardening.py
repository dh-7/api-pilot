"""R2-C1c 回归：AI 任务句柄清理、Flow 重复 ID、重复 case_code、mirror 透传与托管头剥离。"""

from __future__ import annotations

import asyncio
import json
from contextlib import suppress
from pathlib import Path
from typing import Any

import pytest
from helpers import init_isolated_db, make_test_settings

from api_pilot.core.config import Settings
from api_pilot.core.llm_client import LLMClient
from api_pilot.models import AiGenerationJob, ApiEndpoint, Environment, Project
from api_pilot.schemas.test_case import (
    AssertionRule,
    GenerateFlowRequest,
    RequestSpec,
    TestCaseSpec,
)
from api_pilot.services.ai_gen.auth_posture import (
    resolve_baseline_strip_auth_headers,
    strip_managed_auth_placeholders,
)
from api_pilot.services.ai_gen.sanitizer import _merge_accepted_specs
from api_pilot.services.ai_gen.single_endpoint import generate_test_cases_for_endpoint
from api_pilot.services.ai_jobs.exceptions import AiJobValidationError
from api_pilot.services.ai_jobs.executors import (
    _load_project_endpoints_ordered,
    execute_ai_generation_job,
)
from api_pilot.services.ai_jobs.locks import _active_ai_jobs, _background_ai_tasks
from api_pilot.services.ai_jobs.submitters import (
    build_embedded_ai_job_scheduler,
    submit_flow_generation_job,
)


def _make_spec(case_code: str, name: str) -> TestCaseSpec:
    return TestCaseSpec(
        case_code=case_code,
        module="dup",
        name=name,
        case_type="positive",
        priority="P1",
        request=RequestSpec(method="GET", path="/api/items"),
        assertions=[AssertionRule(type="status_code", target="", expected=200)],
    )


# ---------------------------------------------------------------------------
# FINAL-P1-49：AI 任务句柄与取消信号全生命周期零泄漏
# ---------------------------------------------------------------------------


async def test_p1_49_scheduler_done_callback_cleans_handle_when_cancelled_before_start(
    tmp_path: Path,
) -> None:
    settings = make_test_settings(tmp_path, "r2_c1c_p149_scheduler.db")
    engine, factory = init_isolated_db(settings)
    job_id: int | None = None
    try:
        with factory() as db:
            project = Project(name="P149 Scheduler")
            db.add(project)
            db.flush()
            job = AiGenerationJob(
                project_id=project.id,
                job_type="endpoint",
                title="cancelled before start",
                status="pending",
                request_payload={"endpoint_id": 1},
            )
            db.add(job)
            db.commit()
            db.refresh(job)
            job_id = int(job.id)

            schedule = build_embedded_ai_job_scheduler(
                db,
                job_id,
                settings=settings,
                llm_client=LLMClient(settings=settings),
            )
            assert schedule is not None
            existing_tasks = set(_background_ai_tasks)
            schedule()
            handle = _active_ai_jobs.get(job_id)
            assert handle is not None
            assert handle.outer_task is not None
            handle.outer_task.cancel()
            with suppress(asyncio.CancelledError):
                await handle.outer_task
            await asyncio.sleep(0)
            assert job_id not in _active_ai_jobs
            new_tasks = [t for t in _background_ai_tasks if t not in existing_tasks]
            if new_tasks:
                await asyncio.gather(*new_tasks, return_exceptions=True)
    finally:
        if job_id is not None:
            _active_ai_jobs.pop(job_id, None)
        engine.dispose()


async def test_p1_49_snapshot_error_marks_job_failed_and_cleans_handle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = make_test_settings(tmp_path, "r2_c1c_p149_snapshot.db")
    engine, factory = init_isolated_db(settings)
    job_id: int | None = None
    try:
        with factory() as db:
            project = Project(name="P149 Snapshot")
            db.add(project)
            db.flush()
            job = AiGenerationJob(
                project_id=project.id,
                job_type="endpoint",
                title="snapshot raises",
                status="pending",
                request_payload={"endpoint_id": 1},
            )
            db.add(job)
            db.commit()
            db.refresh(job)
            job_id = int(job.id)

        def _raise_snapshot_error(_factory: Any, _job_id: int) -> Any:
            raise RuntimeError("snapshot read failed")

        monkeypatch.setattr(
            "api_pilot.services.ai_jobs.executors._load_job_snapshot",
            _raise_snapshot_error,
        )
        await execute_ai_generation_job(
            factory,
            job_id,
            worker_id="embedded",
            settings=settings,
            llm_client=LLMClient(settings=settings),
        )
        assert job_id not in _active_ai_jobs
        with factory() as db:
            updated = db.get(AiGenerationJob, job_id)
            assert updated is not None
            assert updated.status == "failed"
            assert "snapshot read failed" in (updated.error_msg or "")
    finally:
        if job_id is not None:
            _active_ai_jobs.pop(job_id, None)
        engine.dispose()


# ---------------------------------------------------------------------------
# FINAL-P2-043：Flow 端点 ID 去重上限与防重复 db.expunge
# ---------------------------------------------------------------------------


def test_p2_043_load_project_endpoints_ordered_dedupes_duplicate_ids(
    tmp_path: Path,
) -> None:
    settings = make_test_settings(tmp_path, "r2_c1c_p2043_load.db")
    engine, factory = init_isolated_db(settings)
    try:
        with factory() as db:
            project = Project(name="P2043 Load")
            db.add(project)
            db.flush()
            ep1 = ApiEndpoint(project_id=project.id, method="GET", path="/api/a")
            ep2 = ApiEndpoint(project_id=project.id, method="GET", path="/api/b")
            db.add_all([ep1, ep2])
            db.commit()
            db.refresh(ep1)
            db.refresh(ep2)
            project_id = int(project.id)
            ep1_id = int(ep1.id)
            ep2_id = int(ep2.id)

        ordered = _load_project_endpoints_ordered(
            factory, project_id, [ep1_id, ep1_id, ep2_id]
        )
        assert [int(ep.id) for ep in ordered] == [ep1_id, ep2_id]
    finally:
        engine.dispose()


def test_p2_043_submit_flow_dedupes_and_enforces_batch_endpoint_limit(
    tmp_path: Path,
) -> None:
    settings = make_test_settings(
        tmp_path,
        "r2_c1c_p2043_flow.db",
        ai_batch_max_endpoints=2,
    )
    engine, factory = init_isolated_db(settings)
    try:
        with factory() as db:
            project = Project(name="P2043 Flow")
            db.add(project)
            db.flush()
            endpoints = [
                ApiEndpoint(project_id=project.id, method="GET", path=f"/api/e{i}")
                for i in range(3)
            ]
            db.add_all(endpoints)
            db.commit()
            for ep in endpoints:
                db.refresh(ep)
            project_id = int(project.id)
            ep_ids = [int(ep.id) for ep in endpoints]

            over_limit = GenerateFlowRequest(endpoint_ids=ep_ids, probe=False)
            with pytest.raises(AiJobValidationError):
                submit_flow_generation_job(
                    db,
                    project_id,
                    over_limit,
                    settings=settings,
                    llm_client=LLMClient(settings=settings),
                    auto_schedule=False,
                )

            duplicated = GenerateFlowRequest.model_construct(
                endpoint_ids=[ep_ids[0], ep_ids[0], ep_ids[1]],
                probe=False,
            )
            job = submit_flow_generation_job(
                db,
                project_id,
                duplicated,
                settings=settings,
                llm_client=LLMClient(settings=settings),
                auto_schedule=False,
            )
            assert job.request_payload["endpoint_ids"] == [ep_ids[0], ep_ids[1]]
            assert "2 个步骤" in job.title
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# FINAL-P2-047：同批重复 case_code 保留不静默覆盖
# ---------------------------------------------------------------------------


def test_p2_047_merge_accepted_specs_keeps_same_batch_duplicate_codes() -> None:
    accepted: dict[str, TestCaseSpec] = {}
    first = _make_spec("TC_DUP_001", "同批首条")
    second = _make_spec("TC_DUP_001", "同批重复条")
    _merge_accepted_specs(accepted, [first, second], attempt=0)
    assert len(accepted) == 2
    assert accepted["code:TC_DUP_001"].name == "同批首条"
    assert accepted["code:TC_DUP_001#dup1"].name == "同批重复条"

    repaired = _make_spec("TC_DUP_001", "跨轮修复首条")
    _merge_accepted_specs(accepted, [repaired], attempt=1)
    assert len(accepted) == 2
    assert accepted["code:TC_DUP_001"].name == "跨轮修复首条"
    assert accepted["code:TC_DUP_001#dup1"].name == "同批重复条"


# ---------------------------------------------------------------------------
# FINAL-P2-048：单接口保存显式透传 write_yaml_mirror
# ---------------------------------------------------------------------------


async def test_p2_048_single_endpoint_save_respects_injected_yaml_mirror_disabled(
    tmp_path: Path,
) -> None:
    settings = make_test_settings(tmp_path, "r2_c1c_p2048.db")
    engine, factory = init_isolated_db(settings)
    mirror_dir = tmp_path / "mirror_disabled_cases"
    run_settings = Settings(
        llm_mode="mock",
        yaml_mirror_enabled=False,
        cases_dir=str(mirror_dir),
    )
    try:
        with factory() as db:
            project = Project(name="P2048 Mirror")
            db.add(project)
            db.flush()
            ep = ApiEndpoint(
                project_id=project.id,
                method="GET",
                path="/api/items",
                summary="List items",
                response_schema={"responses": {"200": {"schema": {"type": "array"}}}},
            )
            db.add(ep)
            db.commit()
            db.refresh(ep)

            def _transport(_messages: list[dict[str, str]], _cfg: Any) -> str:
                return json.dumps(
                    {
                        "cases": [
                            {
                                "case_code": "TC_MIRROR_001",
                                "module": "items",
                                "name": "查询列表返回 200",
                                "case_type": "positive",
                                "priority": "P1",
                                "preconditions": ["服务可用"],
                                "steps": ["发送 GET /api/items"],
                                "expected_result": "返回 200",
                                "request": {"method": "GET", "path": "/api/items"},
                                "assertions": [
                                    {"type": "status_code", "target": "", "expected": 200}
                                ],
                            }
                        ]
                    },
                    ensure_ascii=False,
                )

            result = await generate_test_cases_for_endpoint(
                db,
                ep,
                strategies=["positive"],
                probe=False,
                save=True,
                settings=run_settings,
                cases_dir=mirror_dir,
                llm_client=LLMClient(settings=run_settings, transport=_transport),
            )
            assert result.saved is True
            assert len(result.saved_cases) == 1
            assert result.saved_cases[0].yaml_path is None
            assert not mirror_dir.exists()
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# FINAL-P2-049：禁止误删环境未托管的端点必需 X-API-Key 占位符
# ---------------------------------------------------------------------------


def test_p2_049_strip_managed_auth_headers_keeps_unmanaged_x_api_key() -> None:
    ep = ApiEndpoint(
        project_id=1,
        method="GET",
        path="/api/secure",
        request_schema={
            "security": [{"type": "apiKey", "in": "header", "name": "X-API-Key"}]
        },
    )
    env = Environment(
        project_id=1,
        name="authorization-only",
        base_url="http://127.0.0.1:9999",
        default_headers={"Authorization": "Bearer {{tok}}"},
    )
    strip_headers = resolve_baseline_strip_auth_headers(env, ep, None)
    assert "authorization" in strip_headers
    assert "x-api-key" not in strip_headers

    headers = {
        "Authorization": "Bearer {{auth_token}}",
        "X-API-Key": "{{api_key}}",
        "X-Trace-Id": "trace-1",
    }
    cleaned = strip_managed_auth_placeholders(headers, strip_headers)
    assert "Authorization" not in cleaned
    assert cleaned["X-API-Key"] == "{{api_key}}"
    assert cleaned["X-Trace-Id"] == "trace-1"

    # 环境实际注入端点声明的 X-Gotify-Key 时，同组多备选 apiKey 占位符仍一并剥离
    gotify_ep = ApiEndpoint(
        project_id=1,
        method="GET",
        path="/application",
        request_schema={
            "security": [
                {"type": "apiKey", "in": "header", "name": "Authorization"},
                {"type": "apiKey", "in": "header", "name": "X-Gotify-Key"},
            ]
        },
    )
    gotify_env = Environment(
        project_id=1,
        name="gotify-managed",
        base_url="http://127.0.0.1:9999",
        auth_config={
            "type": "http_login",
            "inject_header": "X-Gotify-Key",
            "token_prefix": "",
        },
    )
    gotify_strip = resolve_baseline_strip_auth_headers(gotify_env, gotify_ep, None)
    assert {"authorization", "x-gotify-key"} <= set(gotify_strip)
    assert resolve_baseline_strip_auth_headers(gotify_env, gotify_ep, "none") == frozenset()
