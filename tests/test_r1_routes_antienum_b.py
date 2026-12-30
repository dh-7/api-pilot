"""R1-WP06b 回归测试：四组直查路由统一防枚举 404、限流前拦截与 viewer 权限边界。"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
from helpers import init_isolated_db, make_test_settings, override_app_env
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.api import repairs
from api_pilot.core.config import Settings
from api_pilot.core.redis_coord import reset_coordinator
from api_pilot.core.security import hash_password
from api_pilot.main import app
from api_pilot.models import (
    AiGenerationJob,
    ApiEndpoint,
    CaseRepairProposal,
    CaseResult,
    Environment,
    Project,
    ProjectMember,
    RegressionSchedule,
    TestCase,
    TestRun,
    TestSuite,
    User,
)
from api_pilot.services.auth_service import create_access_token


def _session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(
        bind=engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )


@asynccontextmanager
async def _rbac_client(
    settings: Settings,
    factory: sessionmaker[Session],
) -> AsyncIterator[httpx.AsyncClient]:
    with override_app_env(settings, factory):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://testserver",
        ) as client:
            yield client


def _make_rbac_settings(tmp_path: Path) -> Settings:
    return make_test_settings(
        tmp_path,
        "r1_routes_b_rbac.db",
        {
            "auth_enabled": True,
            "webhook_secret": "",
            "apipilot_secret_key": "r1-wp06b-signing-key-at-least-32-bytes",
            "rate_limit_login_per_minute": 200,
            "rate_limit_llm_per_minute": 200,
        },
    )


async def _request(
    client: httpx.AsyncClient,
    method: str,
    path: str,
    headers: dict[str, str],
    payload: dict[str, Any] | None = None,
) -> httpx.Response:
    if payload is None:
        return await client.request(method, path, headers=headers)
    return await client.request(method, path, headers=headers, json=payload)


async def _assert_not_found_pair(
    client: httpx.AsyncClient,
    method: str,
    foreign_path: str,
    missing_path: str,
    headers: dict[str, str],
    payload: dict[str, Any] | None = None,
) -> None:
    """不存在 ID 与跨项目非成员访问必须返回逐字节一致的 404 Not found。"""
    foreign = await _request(client, method, foreign_path, headers, payload)
    missing = await _request(client, method, missing_path, headers, payload)
    assert foreign.status_code == 404, foreign.text
    assert missing.status_code == 404, missing.text
    assert foreign.json() == {"detail": "Not found"}
    assert missing.json() == {"detail": "Not found"}
    assert foreign.content == missing.content == b'{"detail":"Not found"}'


async def test_direct_lookup_routes_anti_enumeration_b(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """覆盖 endpoints/repairs/schedules/ai_jobs 直查路由的成对 404 与 viewer 403/200。"""
    reset_coordinator()
    settings = _make_rbac_settings(tmp_path)
    engine, factory = init_isolated_db(settings, with_admin=False)
    try:
        with factory() as db:
            viewer = User(
                username="r1b_viewer",
                email="v@r1b.local",
                password_hash=hash_password("ViewerPass123!"),
                is_superadmin=False,
                is_active=True,
                token_version=1,
            )
            db.add(viewer)
            db.flush()
            project_a = Project(name="R1 Routes B A")
            project_b = Project(name="R1 Routes B B")
            db.add_all([project_a, project_b])
            db.flush()
            db.add(
                ProjectMember(project_id=project_a.id, user_id=viewer.id, role="viewer")
            )
            env_a = Environment(
                project_id=project_a.id,
                name="env-a",
                base_url="http://127.0.0.1:9999",
            )
            env_b = Environment(
                project_id=project_b.id,
                name="env-b",
                base_url="http://127.0.0.1:9999",
            )
            endpoint_a = ApiEndpoint(
                project_id=project_a.id,
                method="GET",
                path="/r1b/alpha",
                summary="alpha",
            )
            endpoint_b = ApiEndpoint(
                project_id=project_b.id,
                method="GET",
                path="/r1b/beta",
                summary="beta",
            )
            db.add_all([env_a, env_b, endpoint_a, endpoint_b])
            db.flush()
            case_a = TestCase(
                project_id=project_a.id,
                case_code="R1B_CASE_A",
                module="r1b",
                name="local case",
                case_type="positive",
                request_data={"method": "GET", "path": "/r1b/alpha"},
                assertions=[{"type": "status_code", "target": "", "expected": 200}],
            )
            case_b = TestCase(
                project_id=project_b.id,
                case_code="R1B_CASE_B",
                module="r1b",
                name="foreign case",
                case_type="positive",
                request_data={"method": "GET", "path": "/r1b/beta"},
                assertions=[{"type": "status_code", "target": "", "expected": 200}],
            )
            db.add_all([case_a, case_b])
            db.flush()
            suite_a = TestSuite(
                project_id=project_a.id,
                name="R1B Suite A",
                case_ids=[case_a.id],
            )
            suite_b = TestSuite(
                project_id=project_b.id,
                name="R1B Suite B",
                case_ids=[case_b.id],
            )
            db.add_all([suite_a, suite_b])
            db.flush()
            run_a = TestRun(
                suite_id=suite_a.id,
                env_id=env_a.id,
                status="completed",
                total=1,
            )
            run_b = TestRun(
                suite_id=suite_b.id,
                env_id=env_b.id,
                status="completed",
                total=1,
            )
            db.add_all([run_a, run_b])
            db.flush()
            result_a = CaseResult(
                run_id=run_a.id,
                case_id=case_a.id,
                case_name="local case",
                status="failed",
                duration_ms=1,
            )
            result_b = CaseResult(
                run_id=run_b.id,
                case_id=case_b.id,
                case_name="foreign case",
                status="failed",
                duration_ms=1,
            )
            db.add_all([result_a, result_b])
            db.flush()
            proposal_a = CaseRepairProposal(
                case_result_id=result_a.id,
                case_id=case_a.id,
                diagnosis_category="assertion_mismatch",
                summary="local proposal",
            )
            proposal_b = CaseRepairProposal(
                case_result_id=result_b.id,
                case_id=case_b.id,
                diagnosis_category="assertion_mismatch",
                summary="foreign proposal",
            )
            schedule_a = RegressionSchedule(
                project_id=project_a.id,
                suite_id=suite_a.id,
                env_id=env_a.id,
                name="R1B Schedule A",
                cron_expr="0 * * * *",
            )
            schedule_b = RegressionSchedule(
                project_id=project_b.id,
                suite_id=suite_b.id,
                env_id=env_b.id,
                name="R1B Schedule B",
                cron_expr="0 * * * *",
            )
            job_a = AiGenerationJob(
                project_id=project_a.id,
                job_type="endpoint",
                title="R1B Job A",
                status="pending",
                current_stage="queued",
            )
            job_b = AiGenerationJob(
                project_id=project_b.id,
                job_type="endpoint",
                title="R1B Job B",
                status="pending",
                current_stage="queued",
            )
            db.add_all(
                [
                    proposal_a,
                    proposal_b,
                    schedule_a,
                    schedule_b,
                    job_a,
                    job_b,
                ]
            )
            db.commit()
            ids = {
                "ep_a": int(endpoint_a.id),
                "ep_b": int(endpoint_b.id),
                "env_a": int(env_a.id),
                "case_a": int(case_a.id),
                "case_b": int(case_b.id),
                "result_a": int(result_a.id),
                "result_b": int(result_b.id),
                "proposal_a": int(proposal_a.id),
                "proposal_b": int(proposal_b.id),
                "schedule_a": int(schedule_a.id),
                "schedule_b": int(schedule_b.id),
                "job_a": int(job_a.id),
                "job_b": int(job_b.id),
            }
            viewer_token, _ = create_access_token(viewer, settings=settings)
        viewer_h = {"Authorization": f"Bearer {viewer_token}"}

        async with _rbac_client(settings, factory) as client:
            # 1. endpoints.py：端点级领域上下文、覆盖率预览与同步生成
            await _assert_not_found_pair(
                client,
                "GET",
                f"/api/v1/endpoints/{ids['ep_b']}/domain-context",
                "/api/v1/endpoints/999999/domain-context",
                viewer_h,
            )
            await _assert_not_found_pair(
                client,
                "PUT",
                f"/api/v1/endpoints/{ids['ep_b']}/domain-context",
                "/api/v1/endpoints/999999/domain-context",
                viewer_h,
                payload={"business_rules": []},
            )
            await _assert_not_found_pair(
                client,
                "GET",
                f"/api/v1/endpoints/{ids['ep_b']}/coverage-preview",
                "/api/v1/endpoints/999999/coverage-preview",
                viewer_h,
            )
            await _assert_not_found_pair(
                client,
                "POST",
                f"/api/v1/endpoints/{ids['ep_b']}/generate-cases",
                "/api/v1/endpoints/999999/generate-cases",
                viewer_h,
                payload={},
            )
            ep_ctx = await client.get(
                f"/api/v1/endpoints/{ids['ep_a']}/domain-context",
                headers=viewer_h,
            )
            assert ep_ctx.status_code == 200, ep_ctx.text
            ep_ctx_put = await client.put(
                f"/api/v1/endpoints/{ids['ep_a']}/domain-context",
                headers=viewer_h,
                json={"business_rules": []},
            )
            assert ep_ctx_put.status_code == 403, ep_ctx_put.text
            ep_cov = await client.get(
                f"/api/v1/endpoints/{ids['ep_a']}/coverage-preview",
                headers=viewer_h,
            )
            assert ep_cov.status_code == 200, ep_cov.text
            ep_gen = await client.post(
                f"/api/v1/endpoints/{ids['ep_a']}/generate-cases",
                headers=viewer_h,
                json={},
            )
            assert ep_gen.status_code == 403, ep_gen.text

            # 2. repairs.py：自愈提案、版本列表与回滚均先鉴权再限流
            llm_limiter_calls: list[str] = []

            async def _spy_llm_limiter(*_args: object, **_kwargs: object) -> None:
                llm_limiter_calls.append("llm")

            monkeypatch.setattr(
                repairs, "enforce_llm_rate_limit_async", _spy_llm_limiter
            )
            await _assert_not_found_pair(
                client,
                "POST",
                f"/api/v1/case-results/{ids['result_b']}/repair-proposals",
                "/api/v1/case-results/999999/repair-proposals",
                viewer_h,
                payload={},
            )
            assert llm_limiter_calls == []
            viewer_create = await client.post(
                f"/api/v1/case-results/{ids['result_a']}/repair-proposals",
                headers=viewer_h,
                json={},
            )
            assert viewer_create.status_code == 403, viewer_create.text
            assert llm_limiter_calls == []
            await _assert_not_found_pair(
                client,
                "POST",
                f"/api/v1/case-results/{ids['result_b']}/repair-proposals/async",
                "/api/v1/case-results/999999/repair-proposals/async",
                viewer_h,
                payload={},
            )
            viewer_async_repair = await client.post(
                f"/api/v1/case-results/{ids['result_a']}/repair-proposals/async",
                headers=viewer_h,
                json={},
            )
            assert viewer_async_repair.status_code == 403, viewer_async_repair.text
            assert llm_limiter_calls == []
            await _assert_not_found_pair(
                client,
                "GET",
                f"/api/v1/cases/{ids['case_b']}/repair-proposals",
                "/api/v1/cases/999999/repair-proposals",
                viewer_h,
            )
            await _assert_not_found_pair(
                client,
                "GET",
                f"/api/v1/repair-proposals/{ids['proposal_b']}",
                "/api/v1/repair-proposals/999999",
                viewer_h,
            )
            await _assert_not_found_pair(
                client,
                "POST",
                f"/api/v1/repair-proposals/{ids['proposal_b']}/verify",
                "/api/v1/repair-proposals/999999/verify",
                viewer_h,
                payload={"env_id": ids["env_a"]},
            )
            await _assert_not_found_pair(
                client,
                "POST",
                f"/api/v1/repair-proposals/{ids['proposal_b']}/apply",
                "/api/v1/repair-proposals/999999/apply",
                viewer_h,
                payload={},
            )
            await _assert_not_found_pair(
                client,
                "POST",
                f"/api/v1/repair-proposals/{ids['proposal_b']}/reject",
                "/api/v1/repair-proposals/999999/reject",
                viewer_h,
                payload={},
            )
            await _assert_not_found_pair(
                client,
                "GET",
                f"/api/v1/cases/{ids['case_b']}/revisions",
                "/api/v1/cases/999999/revisions",
                viewer_h,
            )
            await _assert_not_found_pair(
                client,
                "POST",
                f"/api/v1/cases/{ids['case_b']}/rollback/1",
                "/api/v1/cases/999999/rollback/1",
                viewer_h,
                payload={},
            )
            proposals_local = await client.get(
                f"/api/v1/cases/{ids['case_a']}/repair-proposals",
                headers=viewer_h,
            )
            assert proposals_local.status_code == 200, proposals_local.text
            proposal_local = await client.get(
                f"/api/v1/repair-proposals/{ids['proposal_a']}",
                headers=viewer_h,
            )
            assert proposal_local.status_code == 200, proposal_local.text
            viewer_verify = await client.post(
                f"/api/v1/repair-proposals/{ids['proposal_a']}/verify",
                headers=viewer_h,
                json={"env_id": ids["env_a"]},
            )
            assert viewer_verify.status_code == 403, viewer_verify.text
            viewer_apply = await client.post(
                f"/api/v1/repair-proposals/{ids['proposal_a']}/apply",
                headers=viewer_h,
                json={},
            )
            assert viewer_apply.status_code == 403, viewer_apply.text
            viewer_reject = await client.post(
                f"/api/v1/repair-proposals/{ids['proposal_a']}/reject",
                headers=viewer_h,
                json={},
            )
            assert viewer_reject.status_code == 403, viewer_reject.text
            revisions_local = await client.get(
                f"/api/v1/cases/{ids['case_a']}/revisions",
                headers=viewer_h,
            )
            assert revisions_local.status_code == 200, revisions_local.text
            viewer_rollback = await client.post(
                f"/api/v1/cases/{ids['case_a']}/rollback/1",
                headers=viewer_h,
                json={},
            )
            assert viewer_rollback.status_code == 403, viewer_rollback.text

            # 3. schedules.py：更新、删除与立即触发均先校验项目归属
            await _assert_not_found_pair(
                client,
                "PUT",
                f"/api/v1/schedules/{ids['schedule_b']}",
                "/api/v1/schedules/999999",
                viewer_h,
                payload={"name": "R1B Rename"},
            )
            await _assert_not_found_pair(
                client,
                "DELETE",
                f"/api/v1/schedules/{ids['schedule_b']}",
                "/api/v1/schedules/999999",
                viewer_h,
            )
            await _assert_not_found_pair(
                client,
                "POST",
                f"/api/v1/schedules/{ids['schedule_b']}/trigger-now",
                "/api/v1/schedules/999999/trigger-now",
                viewer_h,
            )
            viewer_sched_put = await client.put(
                f"/api/v1/schedules/{ids['schedule_a']}",
                headers=viewer_h,
                json={"name": "R1B Viewer Rename"},
            )
            assert viewer_sched_put.status_code == 403, viewer_sched_put.text
            viewer_sched_del = await client.delete(
                f"/api/v1/schedules/{ids['schedule_a']}",
                headers=viewer_h,
            )
            assert viewer_sched_del.status_code == 403, viewer_sched_del.text
            viewer_sched_trigger = await client.post(
                f"/api/v1/schedules/{ids['schedule_a']}/trigger-now",
                headers=viewer_h,
            )
            assert viewer_sched_trigger.status_code == 403, viewer_sched_trigger.text

            # 4. ai_jobs.py：异步提交、详情与取消使用统一防枚举 404
            await _assert_not_found_pair(
                client,
                "POST",
                f"/api/v1/endpoints/{ids['ep_b']}/generate-cases/async",
                "/api/v1/endpoints/999999/generate-cases/async",
                viewer_h,
                payload={},
            )
            await _assert_not_found_pair(
                client,
                "GET",
                f"/api/v1/ai-jobs/{ids['job_b']}",
                "/api/v1/ai-jobs/999999",
                viewer_h,
            )
            await _assert_not_found_pair(
                client,
                "POST",
                f"/api/v1/ai-jobs/{ids['job_b']}/cancel",
                "/api/v1/ai-jobs/999999/cancel",
                viewer_h,
            )
            viewer_async = await client.post(
                f"/api/v1/endpoints/{ids['ep_a']}/generate-cases/async",
                headers=viewer_h,
                json={},
            )
            assert viewer_async.status_code == 403, viewer_async.text
            job_detail = await client.get(
                f"/api/v1/ai-jobs/{ids['job_a']}",
                headers=viewer_h,
            )
            assert job_detail.status_code == 200, job_detail.text
            viewer_cancel = await client.post(
                f"/api/v1/ai-jobs/{ids['job_a']}/cancel",
                headers=viewer_h,
            )
            assert viewer_cancel.status_code == 403, viewer_cancel.text
    finally:
        reset_coordinator()
        engine.dispose()
