"""R1-FINAL2 回归测试：批量建套件与 save-preview 全路径失锁阻断及单事务提交。"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from helpers import init_isolated_db, make_test_settings, override_app_env
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.api import ai_jobs as ai_jobs_mod
from api_pilot.core.config import Settings
from api_pilot.core.redis_coord import reset_coordinator
from api_pilot.main import app
from api_pilot.models import (
    AiGenerationJob,
    ApiEndpoint,
    AuditLog,
    Project,
    TestCase,
    TestSuite,
)
from api_pilot.schemas.test_case import AssertionRule, RequestSpec, TestCaseSpec
from api_pilot.services.ai_jobs import executors as executors_mod
from api_pilot.services.ai_jobs.exceptions import AiJobConflictError
from api_pilot.services.ai_jobs.executors import _create_batch_suite, _JobExecutionContext
from api_pilot.services.ai_jobs.locks import (
    ProjectPersistLockError,
    _ActiveAiJobHandle,
    _DistributedProjectPersistLock,
)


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
        "r1_final2.db",
        {
            "allow_private_network_urls": True,
            "auth_enabled": False,
            "apipilot_secret_key": "test-r1-final2-key-material-0123456789abcdef",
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


class _FakePersistLock:
    """模拟真实锁：__aenter__ 返回 None，assert_lock_held 按配置抛失锁异常。"""

    def __init__(self, *, lost: bool) -> None:
        self._lost = lost
        self.enter_count = 0
        self.exit_count = 0

    async def __aenter__(self) -> None:
        self.enter_count += 1

    async def __aexit__(self, *_exc: object) -> None:
        self.exit_count += 1

    def assert_lock_held(self) -> None:
        if self._lost:
            raise ProjectPersistLockError("Project persist lock lost before commit")


def _make_exec_ctx(
    *,
    factory: sessionmaker[Session],
    project_id: int,
    cases_dir: Path,
    persist_lock: Any,
    job_id: int = 9201,
) -> _JobExecutionContext:
    async def _on_stage(_stage: str, _message: str) -> None:
        return None

    return _JobExecutionContext(
        session_factory=factory,
        job_id=job_id,
        worker_id="test-worker",
        project_id=project_id,
        payload={"suite_name": "R1-FINAL2 批量套件"},
        settings=Settings(llm_mode="mock"),
        llm_client=SimpleNamespace(),
        cases_dir=cases_dir,
        handle=_ActiveAiJobHandle(job_id=job_id),
        persist_lock=persist_lock,
        on_stage=_on_stage,
        is_cancelled=lambda: False,
    )


def _seed_project(factory: sessionmaker[Session], name: str) -> int:
    with factory() as db:
        proj = Project(name=name)
        db.add(proj)
        db.commit()
        db.refresh(proj)
        return int(proj.id)


# ---------------------------------------------------------------------------
# 1. FINAL-P1-47：批量建套件全路径失锁阻断与 PG 咨询锁
# ---------------------------------------------------------------------------


async def test_create_batch_suite_rolls_back_when_persist_lock_lost(
    isolated_env: tuple[Settings, sessionmaker[Session], Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _settings, factory, tmp_path = isolated_env
    project_id = _seed_project(factory, "BatchSuiteLockLostProj")
    advisory_calls: list[tuple[int, int]] = []

    def _record_advisory(session: Any, pid: int) -> None:
        advisory_calls.append((id(session), pid))

    monkeypatch.setattr(
        executors_mod, "acquire_pg_project_persist_advisory_lock", _record_advisory
    )
    lock = _FakePersistLock(lost=True)
    ctx = _make_exec_ctx(
        factory=factory,
        project_id=project_id,
        cases_dir=tmp_path,
        persist_lock=lock,
    )

    with pytest.raises(ProjectPersistLockError, match="lock lost before commit"):
        await _create_batch_suite(ctx, [101, 102])

    assert lock.enter_count == 1
    assert lock.exit_count == 1
    assert [pid for _sid, pid in advisory_calls] == [project_id]
    with factory() as db:
        suites = list(
            db.scalars(select(TestSuite).where(TestSuite.project_id == project_id)).all()
        )
        assert suites == []
    assert not (tmp_path / f"project_{project_id}" / "suites.yaml").exists()


async def test_create_batch_suite_acquires_pg_advisory_lock_and_commits(
    isolated_env: tuple[Settings, sessionmaker[Session], Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _settings, factory, tmp_path = isolated_env
    project_id = _seed_project(factory, "BatchSuiteOkProj")
    recorded: list[tuple[int, int]] = []

    def _record_advisory(session: Any, pid: int) -> None:
        # 事务起始即取锁：此时套件尚未 add 进会话
        assert len(session.new) == 0
        recorded.append((id(session), pid))

    monkeypatch.setattr(
        executors_mod, "acquire_pg_project_persist_advisory_lock", _record_advisory
    )
    lock = _FakePersistLock(lost=False)
    ctx = _make_exec_ctx(
        factory=factory,
        project_id=project_id,
        cases_dir=tmp_path,
        persist_lock=lock,
    )

    suite_id = await _create_batch_suite(ctx, [201, 202])

    assert lock.enter_count == 1
    assert lock.exit_count == 1
    assert [pid for _sid, pid in recorded] == [project_id]
    with factory() as db:
        suite = db.get(TestSuite, suite_id)
        assert suite is not None
        assert suite.project_id == project_id
        assert suite.name == "R1-FINAL2 批量套件"
        assert list(suite.case_ids) == [201, 202]


# ---------------------------------------------------------------------------
# 2. FINAL-P1-47：save-preview 单事务提交前失锁回滚与 409 映射
# ---------------------------------------------------------------------------


async def test_save_preview_rolls_back_when_lock_lost_after_prepare(
    isolated_env: tuple[Settings, sessionmaker[Session], Path],
    client: httpx.AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _settings, factory, tmp_path = isolated_env
    spec = _make_preview_spec("TC_FINAL2_LOCK_001")
    with factory() as db:
        proj = Project(name="Final2PreviewProj")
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
            title="Final2 lock lost preview job",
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

    prepare_flags: list[bool] = []
    real_prepare = ai_jobs_mod.prepare_cases_yaml_batch

    def _spy_prepare(db: Session, cases: Any, **kwargs: Any) -> Any:
        prepare_flags.append(bool(kwargs.get("commit", True)))
        return real_prepare(db, cases, **kwargs)

    monkeypatch.setattr(ai_jobs_mod, "prepare_cases_yaml_batch", _spy_prepare)

    lock_checks = {"count": 0}

    def _flaky_assert_lock_held(_self: Any) -> None:
        lock_checks["count"] += 1
        if lock_checks["count"] >= 2:
            raise ProjectPersistLockError("Project persist lock lost before commit")

    monkeypatch.setattr(
        _DistributedProjectPersistLock, "assert_lock_held", _flaky_assert_lock_held
    )

    resp = await client.post(f"/api/v1/ai-jobs/{job_id}/save-preview")
    assert resp.status_code == 503, resp.text
    assert prepare_flags == [False]
    assert lock_checks["count"] == 2

    with factory() as db:
        cases = list(
            db.scalars(select(TestCase).where(TestCase.project_id == project_id)).all()
        )
        assert cases == []
        stored = db.get(AiGenerationJob, job_id)
        assert stored is not None
        summary = stored.result_summary or {}
        assert summary.get("preview_saved") is not True
        assert not summary.get("saved_case_ids")
        audits = list(
            db.scalars(select(AuditLog).where(AuditLog.action == "ai_job.save_preview")).all()
        )
        assert audits == []
    assert not list((tmp_path / "cases").rglob("*.yaml"))


async def test_submit_endpoint_conflict_error_maps_to_409(
    isolated_env: tuple[Settings, sessionmaker[Session], Path],
    client: httpx.AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _settings, factory, _tmp = isolated_env
    with factory() as db:
        proj = Project(name="ConflictMapProj")
        db.add(proj)
        db.commit()
        db.refresh(proj)
        ep = ApiEndpoint(
            project_id=proj.id,
            method="GET",
            path="/api/conflict",
            response_schema={"status_code": "200"},
        )
        db.add(ep)
        db.commit()
        db.refresh(ep)
        ep_id = int(ep.id)

    def _raise_conflict(*_args: Any, **_kwargs: Any) -> Any:
        raise AiJobConflictError("Project submission lock unavailable")

    monkeypatch.setattr(ai_jobs_mod, "submit_endpoint_generation_job", _raise_conflict)
    resp = await client.post(
        f"/api/v1/endpoints/{ep_id}/generate-cases/async",
        json={"coverage_level": "fast", "save": False, "probe": False},
    )
    assert resp.status_code == 409, resp.text
