"""R1-FIX3 回归测试：续租失锁 fail-closed、提交锁双防线、flow 托管头、预览保存与日志深度。"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from helpers import init_isolated_db, make_test_settings, override_app_env
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings
from api_pilot.core.llm_client import LLMClient
from api_pilot.core.redis_coord import InMemoryCoordinator, reset_coordinator
from api_pilot.main import app
from api_pilot.models import (
    AiGenerationJob,
    ApiEndpoint,
    Environment,
    Project,
    TestCase,
)
from api_pilot.recorder.access_log import parse_access_log_lines
from api_pilot.recorder.normalizer import TrafficRecorderStore
from api_pilot.schemas.test_case import (
    AssertionRule,
    GenerateCasesRequest,
    RequestSpec,
    TestCaseSpec,
)
from api_pilot.services.ai_gen.flow import generate_flow_for_endpoints
from api_pilot.services.ai_jobs import locks as locks_mod, submitters as submitters_mod
from api_pilot.services.ai_jobs.exceptions import AiJobConflictError
from api_pilot.services.ai_jobs.locks import (
    ProjectPersistLockError,
    _DistributedProjectPersistLock,
)
from api_pilot.services.ai_jobs.submitters import submit_endpoint_generation_job


def _make_preview_spec(case_code: str) -> TestCaseSpec:
    return TestCaseSpec(
        case_code=case_code,
        module="preview",
        name=f"预览用例 {case_code}",
        case_type="positive",
        priority="P1",
        preconditions=["服务可用"],
        steps=["发送请求"],
        expected_result="返回 200",
        request=RequestSpec(method="GET", path="/api/items"),
        assertions=[AssertionRule(type="status_code", target="", expected=200)],
    )


@pytest.fixture
def isolated_env(
    tmp_path: Path,
) -> Iterator[tuple[Settings, sessionmaker[Session], Path]]:
    reset_coordinator()
    settings = make_test_settings(
        tmp_path,
        "r1_fix3.db",
        {
            "allow_private_network_urls": True,
            "auth_enabled": False,
            "apipilot_secret_key": "test-r1-fix3-key-material-0123456789abcdef",
            "rate_limit_login_per_minute": 100,
            "rate_limit_llm_per_minute": 100,
            "max_concurrent_ai_jobs": 2,
            "ai_batch_endpoint_concurrency": 2,
            "ai_batch_max_endpoints": 20,
            "ai_project_max_active_jobs": 10,
            "llm_mode": "mock",
        },
    )
    engine, factory = init_isolated_db(settings)
    with override_app_env(settings, factory):
        try:
            yield settings, factory, tmp_path
        finally:
            reset_coordinator()
            engine.dispose()


@pytest.fixture
async def client(
    isolated_env: tuple[Settings, sessionmaker[Session], Path],
) -> AsyncIterator[httpx.AsyncClient]:
    _settings, _factory, _tmp = isolated_env
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


# ---------------------------------------------------------------------------
# 1. FINAL-P1-47：续租失锁 fail-closed 与 save-preview 失锁回滚
# ---------------------------------------------------------------------------


async def test_p1_47_renew_false_and_exception_mark_lock_lost(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(locks_mod, "_PERSIST_LOCK_RENEW_INTERVAL_SECONDS", 0.01)
    settings = Settings(llm_mode="mock")

    coord = InMemoryCoordinator()
    monkeypatch.setattr(locks_mod, "get_coordinator", lambda _settings=None: coord)
    monkeypatch.setattr(coord, "renew_lock", lambda *_args, **_kwargs: False)
    lost_lock = _DistributedProjectPersistLock(7410, settings=settings)
    async with lost_lock:
        await asyncio.sleep(0.05)
        assert lost_lock.lock_lost is True
        with pytest.raises(ProjectPersistLockError, match="lock lost before commit"):
            lost_lock.assert_lock_held()
    assert "ai_job:persist:project:7410" not in coord._locks

    coord2 = InMemoryCoordinator()

    def _boom_renew(*_args: Any, **_kwargs: Any) -> bool:
        raise RuntimeError("redis renew failure")

    monkeypatch.setattr(coord2, "renew_lock", _boom_renew)
    monkeypatch.setattr(locks_mod, "get_coordinator", lambda _settings=None: coord2)
    err_lock = _DistributedProjectPersistLock(7411, settings=settings)
    async with err_lock:
        await asyncio.sleep(0.05)
        assert err_lock.lock_lost is True
        with pytest.raises(ProjectPersistLockError, match="lock lost before commit"):
            err_lock.assert_lock_held()

    coord3 = InMemoryCoordinator()
    monkeypatch.setattr(locks_mod, "get_coordinator", lambda _settings=None: coord3)
    held_lock = _DistributedProjectPersistLock(7412, settings=settings)
    async with held_lock:
        monkeypatch.setattr(coord3, "is_lock_held", lambda *_args, **_kwargs: False)
        assert held_lock.lock_lost is False
        with pytest.raises(ProjectPersistLockError, match="lock lost before commit"):
            held_lock.assert_lock_held()


async def test_p1_47_save_preview_rolls_back_when_lock_lost(
    isolated_env: tuple[Settings, sessionmaker[Session], Path],
    client: httpx.AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _settings, factory, _tmp = isolated_env
    spec = _make_preview_spec("TC_LOCK_LOST_001")
    with factory() as db:
        proj = Project(name="LockLostPreviewProj")
        db.add(proj)
        db.commit()
        db.refresh(proj)
        ep = ApiEndpoint(
            project_id=proj.id,
            method="GET",
            path="/api/items",
            response_schema={"status_code": "200"},
        )
        db.add(ep)
        db.commit()
        db.refresh(ep)
        job = AiGenerationJob(
            project_id=proj.id,
            job_type="endpoint",
            title="Lock lost preview job",
            status="completed",
            current_stage="done",
            stage_message="生成完成",
            request_payload={"endpoint_id": int(ep.id), "save": False},
            result_summary={"preview_specs": [spec.model_dump(mode="json")]},
        )
        db.add(job)
        db.commit()
        db.refresh(job)
        project_id = int(proj.id)
        job_id = int(job.id)

    def _lock_lost(_self: Any) -> None:
        raise ProjectPersistLockError("Project persist lock lost before commit")

    monkeypatch.setattr(_DistributedProjectPersistLock, "assert_lock_held", _lock_lost)
    resp = await client.post(f"/api/v1/ai-jobs/{job_id}/save-preview")
    assert resp.status_code == 503, resp.text

    with factory() as db:
        cases = list(
            db.scalars(select(TestCase).where(TestCase.project_id == project_id)).all()
        )
        assert cases == []
        stored = db.get(AiGenerationJob, job_id)
        assert stored is not None
        assert stored.result_summary.get("preview_saved") is not True


# ---------------------------------------------------------------------------
# 2. FINAL-P1-50：提交锁 TTL、失锁回滚与 PostgreSQL 事务级咨询锁
# ---------------------------------------------------------------------------


def test_p1_50_submit_lock_lost_rolls_back_and_pg_advisory_lock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert submitters_mod._SUBMIT_LOCK_TTL_SECONDS >= 35
    reset_coordinator()
    settings = make_test_settings(
        tmp_path,
        "r1_fix3_submit.db",
        {"llm_mode": "mock", "ai_project_max_active_jobs": 5},
    )
    engine, factory = init_isolated_db(settings)
    try:
        with factory() as seed_db:
            proj = Project(name="SubmitLockLostProj")
            seed_db.add(proj)
            seed_db.commit()
            seed_db.refresh(proj)
            ep = ApiEndpoint(
                project_id=proj.id,
                method="GET",
                path="/api/submit-lock",
                response_schema={"status_code": "200"},
            )
            seed_db.add(ep)
            seed_db.commit()
            seed_db.refresh(ep)
            project_id = int(proj.id)
            endpoint_id = int(ep.id)

        coord = InMemoryCoordinator()
        monkeypatch.setattr(
            submitters_mod, "get_coordinator", lambda _settings=None: coord
        )
        monkeypatch.setattr(coord, "is_lock_held", lambda *_args, **_kwargs: False)
        with factory() as db:
            ep = db.get(ApiEndpoint, endpoint_id)
            assert ep is not None
            with pytest.raises(AiJobConflictError, match="lock lost before commit"):
                submit_endpoint_generation_job(
                    db,
                    ep,
                    GenerateCasesRequest(save=False),
                    settings=settings,
                    auto_schedule=False,
                )
        with factory() as check_db:
            count = check_db.scalar(
                select(func.count(AiGenerationJob.id)).where(
                    AiGenerationJob.project_id == project_id
                )
            )
            assert int(count or 0) == 0
        assert f"ai_job:submit:project:{project_id}" not in coord._locks
    finally:
        reset_coordinator()
        engine.dispose()


def test_p1_50_pg_dialect_executes_advisory_xact_lock() -> None:
    fake = _FakePgSession()
    submitters_mod._acquire_pg_submit_xact_lock(fake, 8801)  # type: ignore[arg-type]
    assert len(fake.executed) == 1
    assert "SELECT pg_advisory_xact_lock(:lock_id)" in fake.executed[0]
    params = fake.params[0]
    assert params is not None
    lock_id = params["lock_id"]
    assert isinstance(lock_id, int)
    assert -(2**63) <= lock_id < 2**63

    sqlite_fake = _FakeSqliteSession()
    submitters_mod._acquire_pg_submit_xact_lock(sqlite_fake, 8801)  # type: ignore[arg-type]
    assert sqlite_fake.executed == []


class _FakePgSession:
    def __init__(self) -> None:
        self.executed: list[str] = []
        self.params: list[dict[str, Any] | None] = []

    def get_bind(self) -> SimpleNamespace:
        return SimpleNamespace(dialect=SimpleNamespace(name="postgresql"))

    def execute(self, statement: Any, parameters: dict[str, Any] | None = None) -> None:
        self.executed.append(str(statement))
        self.params.append(parameters)


class _FakeSqliteSession(_FakePgSession):
    def get_bind(self) -> SimpleNamespace:
        return SimpleNamespace(dialect=SimpleNamespace(name="sqlite"))


# ---------------------------------------------------------------------------
# 3. FINAL-P1-58：flow 入口透传 managed_auth_headers，H9 清空全部托管头
# ---------------------------------------------------------------------------


async def test_p1_58_flow_h9_clears_all_managed_auth_headers(
    db_session: Session,
) -> None:
    proj = Project(name="FlowH9ManagedProj")
    db_session.add(proj)
    db_session.commit()
    db_session.refresh(proj)
    protected_ep = ApiEndpoint(
        project_id=proj.id,
        method="GET",
        path="/api/private",
        request_schema={"security": [{"type": "http", "scheme": "bearer"}]},
        response_schema={"status_code": "200"},
    )
    public_ep = ApiEndpoint(
        project_id=proj.id,
        method="GET",
        path="/api/public/info",
        request_schema={},
        response_schema={"status_code": "200", "responses": {"200": {"schema": {}}}},
    )
    env = Environment(
        project_id=proj.id,
        name="multi-managed-auth-env",
        base_url="http://127.0.0.1:9999",
        global_vars={},
        secret_vars={},
        auth_config={
            "type": "http_login",
            "method": "POST",
            "path_or_url": "/auth/login",
            "extract_source": "json",
            "extract_expr": "$.token",
            "inject_header": "Authorization",
            "token_prefix": "Bearer ",
        },
        default_headers={"X-Custom-Auth": "static-secret"},
    )
    db_session.add_all([protected_ep, public_ep, env])
    db_session.commit()
    db_session.refresh(env)
    db_session.refresh(public_ep)

    def _transport(_messages: list[dict[str, str]], _cfg: Any) -> str:
        return json.dumps(
            {
                "cases": [
                    {
                        "case_code": "TC_FLOW_H9_001",
                        "module": "public",
                        "name": "未携带认证凭据访问公开接口",
                        "case_type": "security",
                        "priority": "P1",
                        "preconditions": ["服务可用"],
                        "steps": ["发送 GET /api/public/info"],
                        "expected_result": "公开接口应正常返回 200",
                        "request": {
                            "method": "GET",
                            "path": "/api/public/info",
                            "headers": {
                                "Authorization": "Bearer {{auth_token}}",
                                "X-Custom-Auth": "static-secret",
                                "X-Trace-Id": "keep-trace",
                            },
                        },
                        "extract": [],
                        "assertions": [
                            {"type": "status_code", "target": "", "expected": 401}
                        ],
                        "coverage_points": ["security:missing_auth"],
                    }
                ]
            },
            ensure_ascii=False,
        )

    result = await generate_flow_for_endpoints(
        db_session,
        proj.id,
        [public_ep],
        env_id=env.id,
        probe=False,
        save=False,
        create_suite=False,
        llm_client=LLMClient(transport=_transport),
        settings=Settings(llm_mode="mock"),
    )
    assert len(result.specs) == 1
    headers = result.specs[0].request.headers
    lower_headers = {str(k).lower(): v for k, v in headers.items()}
    assert lower_headers.get("authorization") == ""
    assert lower_headers.get("x-custom-auth") == ""
    assert headers.get("X-Trace-Id") == "keep-trace"
    assert any(
        w.get("rule") == "H9_public_endpoint_auth" for w in result.quality_warnings
    )


# ---------------------------------------------------------------------------
# 4. FINAL-P1-85：partial_completed 预览保存放行且幂等
# ---------------------------------------------------------------------------


async def test_p1_85_partial_completed_preview_save_is_idempotent(
    isolated_env: tuple[Settings, sessionmaker[Session], Path],
    client: httpx.AsyncClient,
) -> None:
    _settings, factory, _tmp = isolated_env
    specs = [
        _make_preview_spec("TC_PARTIAL_001"),
        _make_preview_spec("TC_PARTIAL_002"),
    ]
    with factory() as db:
        proj = Project(name="PartialPreviewProj")
        db.add(proj)
        db.commit()
        db.refresh(proj)
        ep = ApiEndpoint(
            project_id=proj.id,
            method="GET",
            path="/api/items",
            response_schema={"status_code": "200"},
        )
        db.add(ep)
        db.commit()
        db.refresh(ep)
        job = AiGenerationJob(
            project_id=proj.id,
            job_type="batch_endpoints",
            title="Partial batch job",
            status="partial_completed",
            current_stage="done",
            stage_message="部分完成",
            progress_completed=1,
            progress_total=2,
            request_payload={"endpoint_ids": [int(ep.id)], "save": False},
            result_summary={
                "total_cases": 2,
                "saved_case_ids": [],
                "items": [],
                "preview_specs": [s.model_dump(mode="json") for s in specs],
            },
        )
        db.add(job)
        db.commit()
        db.refresh(job)
        project_id = int(proj.id)
        job_id = int(job.id)

    first = await client.post(f"/api/v1/ai-jobs/{job_id}/save-preview")
    assert first.status_code == 200, first.text
    first_data = first.json()
    assert first_data["already_saved"] is False
    assert first_data["saved_count"] == 2
    assert len(first_data["saved_case_ids"]) == 2

    second = await client.post(f"/api/v1/ai-jobs/{job_id}/save-preview")
    assert second.status_code == 200, second.text
    second_data = second.json()
    assert second_data["already_saved"] is True
    assert second_data["saved_count"] == 2
    assert second_data["saved_case_ids"] == first_data["saved_case_ids"]

    with factory() as db:
        cases = list(
            db.scalars(select(TestCase).where(TestCase.project_id == project_id)).all()
        )
        assert len(cases) == 2
        assert {int(case.id) for case in cases} == set(first_data["saved_case_ids"])


# ---------------------------------------------------------------------------
# 5. FINAL-P1-25：访问日志 JSONL 深层嵌套安全跳过
# ---------------------------------------------------------------------------


def test_p1_25_access_log_skips_deeply_nested_json_line() -> None:
    deep_line = (
        '{"method":"GET","request_uri":"/api/deep","x":'
        + "[" * 200
        + "0"
        + "]" * 200
        + "}"
    )
    normal_line = json.dumps(
        {
            "method": "GET",
            "request_uri": "/api/ok",
            "status": 200,
            "content_type": "application/json",
        }
    )
    store = TrafficRecorderStore(origin_base_url="http://recorded.local")
    stats = parse_access_log_lines([deep_line, normal_line], store, log_format="json")
    assert stats.lines_read == 2
    assert stats.lines_parsed == 1
    assert stats.lines_skipped == 1
    assert stats.unique_recorded == 1
