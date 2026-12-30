"""R1-WP12a 专项回归：LLM 配额分布式锁续租/预算与 DB 覆盖率 yaml_path 脱钩。"""

from __future__ import annotations

import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy
from helpers import make_test_settings
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core import llm_client, redis_coord
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, init_db
from api_pilot.core.llm_client import (
    LLMServiceUnavailableError,
    ResolvedLLMConfig,
    _reserve_quota_if_needed_async,
)
from api_pilot.core.redis_coord import (
    CoordinatorUnavailableError,
    InMemoryCoordinator,
    RedisCoordinator,
)
from api_pilot.models import (
    ApiEndpoint,
    CaseResult,
    LLMUsageLog,
    Project,
    TestCase,
    TestRun,
    TestSuite,
)
from api_pilot.services.case_storage import save_case_yaml
from api_pilot.services.coverage.evaluator import (
    evaluate_endpoint_coverage,
    evaluate_project_coverage,
)
from api_pilot.services.coverage.point_planner import (
    plan_advisory_points,
    plan_endpoint_coverage,
)


class _BrokenRedisClient:
    """模拟 Redis 运行期连接失败的假客户端。"""

    def set(self, *_args: Any, **_kwargs: Any) -> Any:
        raise RedisConnectionError("simulated redis set timeout")

    def get(self, *_args: Any, **_kwargs: Any) -> Any:
        raise RedisConnectionError("simulated redis get timeout")


class _DictRedisClient:
    """最小内存假客户端，仅支持配额锁相关 set/get 以校验 RedisCoordinator 行为。"""

    def __init__(self) -> None:
        self.store: dict[str, str] = {}

    def set(
        self,
        key: str,
        value: str,
        *,
        nx: bool = False,
        ex: int | None = None,
    ) -> bool | None:
        if nx and key in self.store:
            return None
        self.store[key] = value
        return True

    def get(self, key: str) -> str | None:
        return self.store.get(key)


def _resolved_config() -> ResolvedLLMConfig:
    return ResolvedLLMConfig(
        config_id=None,
        name="quota-test",
        provider="deepseek",
        base_url="https://api.deepseek.com/v1",
        api_key="sk-test-only",
        model="deepseek-chat",
        timeout_seconds=60,
        source="env_fallback",
    )


@pytest.fixture
def quota_env(
    tmp_path: Path,
) -> Iterator[tuple[Settings, sessionmaker[Session], int]]:
    settings = make_test_settings(
        tmp_path,
        "r1_quota.db",
        {"llm_daily_token_quota": 10_000, "llm_mode": "mock"},
    )
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    factory = sessionmaker(
        bind=engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    with factory() as seed_db:
        project = Project(name="Quota Lock Project")
        seed_db.add(project)
        seed_db.commit()
        seed_db.refresh(project)
        project_id = int(project.id)
    try:
        yield settings, factory, project_id
    finally:
        engine.dispose()


def test_p1_43_coordinator_is_lock_held_and_error_semantics() -> None:
    mem = InMemoryCoordinator()
    token = mem.acquire_lock("lock-a", ttl_seconds=30, raise_on_error=True)
    assert token is not None
    assert mem.is_lock_held("lock-a", token) is True
    assert mem.is_lock_held("lock-a", "wrong-token") is False
    mem._locks["lock-a"] = (token, time.monotonic() - 1.0)
    assert mem.is_lock_held("lock-a", token) is False
    mem.release_lock("lock-a", token)

    ok_coord = RedisCoordinator("redis://127.0.0.1:6379/0")
    ok_coord._client = _DictRedisClient()  # type: ignore[assignment]
    redis_token = ok_coord.acquire_lock("lock-b", ttl_seconds=30, raise_on_error=True)
    assert redis_token is not None
    assert ok_coord.is_lock_held("lock-b", redis_token) is True
    assert ok_coord.is_lock_held("lock-b", "other-token") is False
    assert ok_coord.acquire_lock("lock-b", ttl_seconds=30, raise_on_error=True) is None

    broken = RedisCoordinator("redis://127.0.0.1:6379/0")
    broken._client = _BrokenRedisClient()  # type: ignore[assignment]
    assert broken.acquire_lock("lock-c", ttl_seconds=30) is None
    assert broken.is_lock_held("lock-c", "any-token") is False
    with pytest.raises(CoordinatorUnavailableError):
        broken.acquire_lock("lock-c", ttl_seconds=30, raise_on_error=True)


async def test_p1_44_redis_unavailable_fails_fast_without_retry_and_rolls_back_first(
    quota_env: tuple[Settings, sessionmaker[Session], int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings, factory, project_id = quota_env
    coord = RedisCoordinator("redis://127.0.0.1:6379/0")
    coord._client = _BrokenRedisClient()  # type: ignore[assignment]
    events: list[str] = []
    calls = 0
    orig_acquire = coord.acquire_lock

    def _counting_acquire(
        lock_key: str,
        *,
        ttl_seconds: int = 30,
        raise_on_error: bool = False,
    ) -> str | None:
        nonlocal calls
        calls += 1
        events.append("acquire")
        return orig_acquire(
            lock_key,
            ttl_seconds=ttl_seconds,
            raise_on_error=raise_on_error,
        )

    monkeypatch.setattr(coord, "acquire_lock", _counting_acquire)
    monkeypatch.setattr(redis_coord, "get_coordinator", lambda _settings=None: coord)
    with factory() as db:
        db.scalar(select(func.count()).select_from(Project))
        assert db.in_transaction()
        orig_rollback = db.rollback

        def _tracking_rollback() -> None:
            events.append("rollback")
            orig_rollback()

        monkeypatch.setattr(db, "rollback", _tracking_rollback)
        started = time.monotonic()
        with pytest.raises(LLMServiceUnavailableError) as exc_info:
            await _reserve_quota_if_needed_async(
                db,
                resolved=_resolved_config(),
                operation_type="test",
                project_id=project_id,
                user_id=None,
                estimated_prompt_tokens=10,
                settings=settings,
            )
        elapsed = time.monotonic() - started
        assert "coordinator unavailable" in str(exc_info.value)
        assert exc_info.value.status_code == 503
        assert calls == 1
        assert events[:2] == ["rollback", "acquire"]
        assert not db.in_transaction()
        assert elapsed < 1.0


async def test_p1_44_lock_contention_bounded_by_total_deadline(
    quota_env: tuple[Settings, sessionmaker[Session], int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings, factory, project_id = quota_env
    coord = InMemoryCoordinator()
    lock_key = f"llm_quota:{project_id}"
    assert coord.acquire_lock(lock_key, ttl_seconds=30) is not None
    calls = 0
    seen_ttls: list[int] = []
    orig_acquire = coord.acquire_lock

    def _contended(
        key: str,
        *,
        ttl_seconds: int = 30,
        raise_on_error: bool = False,
    ) -> str | None:
        nonlocal calls
        calls += 1
        seen_ttls.append(ttl_seconds)
        return orig_acquire(key, ttl_seconds=ttl_seconds, raise_on_error=raise_on_error)

    monkeypatch.setattr(coord, "acquire_lock", _contended)
    monkeypatch.setattr(redis_coord, "get_coordinator", lambda _settings=None: coord)
    monkeypatch.setattr(llm_client, "_QUOTA_LOCK_DEADLINE_SECONDS", 0.25)
    with factory() as db:
        started = time.monotonic()
        with pytest.raises(LLMServiceUnavailableError) as exc_info:
            await _reserve_quota_if_needed_async(
                db,
                resolved=_resolved_config(),
                operation_type="test",
                project_id=project_id,
                user_id=None,
                estimated_prompt_tokens=10,
                settings=settings,
            )
        elapsed = time.monotonic() - started
    assert "contention" in str(exc_info.value)
    assert exc_info.value.status_code == 503
    assert calls > 1
    assert seen_ttls and min(seen_ttls) >= 30
    assert elapsed >= 0.2
    assert elapsed < 2.0


async def test_p1_43_lock_ttl_is_extended_and_renewed_during_slow_db_write(
    quota_env: tuple[Settings, sessionmaker[Session], int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings, factory, project_id = quota_env
    coord = InMemoryCoordinator()
    seen_ttls: list[int] = []
    renew_calls = 0
    orig_acquire = coord.acquire_lock
    orig_renew = coord.renew_lock

    def _acquire(
        lock_key: str,
        *,
        ttl_seconds: int = 30,
        raise_on_error: bool = False,
    ) -> str | None:
        seen_ttls.append(ttl_seconds)
        return orig_acquire(
            lock_key,
            ttl_seconds=ttl_seconds,
            raise_on_error=raise_on_error,
        )

    def _renew(lock_key: str, token: str, *, ttl_seconds: int = 30) -> bool:
        nonlocal renew_calls
        renew_calls += 1
        return orig_renew(lock_key, token, ttl_seconds=ttl_seconds)

    monkeypatch.setattr(coord, "acquire_lock", _acquire)
    monkeypatch.setattr(coord, "renew_lock", _renew)
    monkeypatch.setattr(redis_coord, "get_coordinator", lambda _settings=None: coord)
    monkeypatch.setattr(llm_client, "_QUOTA_LOCK_RENEW_INTERVAL_SECONDS", 0.02)
    orig_reserve = llm_client._create_pending_quota_reservation_in_factory

    def _slow_reserve(*args: Any, **kwargs: Any) -> int:
        time.sleep(0.25)
        return orig_reserve(*args, **kwargs)

    monkeypatch.setattr(
        llm_client,
        "_create_pending_quota_reservation_in_factory",
        _slow_reserve,
    )
    with factory() as db:
        reserved_id = await _reserve_quota_if_needed_async(
            db,
            resolved=_resolved_config(),
            operation_type="test",
            project_id=project_id,
            user_id=None,
            estimated_prompt_tokens=12,
            settings=settings,
        )
        assert reserved_id is not None
        assert not db.in_transaction()
    lock_key = f"llm_quota:{project_id}"
    assert lock_key not in coord._locks
    assert seen_ttls and min(seen_ttls) >= 30
    assert renew_calls >= 1
    with factory() as check_db:
        row = check_db.get(LLMUsageLog, reserved_id)
        assert row is not None
        assert row.status == "pending"
        assert int(row.total_tokens) == 12


async def test_p1_43_lock_lost_before_commit_rolls_back_pending_row(
    quota_env: tuple[Settings, sessionmaker[Session], int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings, factory, project_id = quota_env
    coord = InMemoryCoordinator()
    monkeypatch.setattr(redis_coord, "get_coordinator", lambda _settings=None: coord)
    verify_calls = 0

    def _lost(lock_key: str, token: str) -> bool:
        nonlocal verify_calls
        verify_calls += 1
        return False

    monkeypatch.setattr(coord, "is_lock_held", _lost)
    with factory() as db:
        with pytest.raises(LLMServiceUnavailableError) as exc_info:
            await _reserve_quota_if_needed_async(
                db,
                resolved=_resolved_config(),
                operation_type="test",
                project_id=project_id,
                user_id=None,
                estimated_prompt_tokens=10,
                settings=settings,
            )
        assert "lock lost" in str(exc_info.value)
        assert exc_info.value.status_code == 503
    assert verify_calls >= 1
    assert f"llm_quota:{project_id}" not in coord._locks
    with factory() as check_db:
        pending_count = check_db.scalar(
            select(func.count())
            .select_from(LLMUsageLog)
            .where(LLMUsageLog.status == "pending")
        )
    assert int(pending_count or 0) == 0


def _build_endpoint(project_id: int) -> ApiEndpoint:
    return ApiEndpoint(
        project_id=project_id,
        method="POST",
        path="/widgets",
        request_schema={
            "type": "object",
            "required": ["title", "count"],
            "properties": {
                "title": {"type": "string", "minLength": 3, "maxLength": 20},
                "count": {"type": "integer", "minimum": 1},
            },
        },
        response_schema={
            "status_code": "201",
            "responses": {"201": {"schema": {}}},
            "error_codes": ["400", "422"],
            "error_responses": {
                "400": {"description": "Bad Request"},
                "422": {"description": "Unprocessable"},
            },
        },
    )


def _build_case(project_id: int, endpoint_id: int, *, case_id: int | None = None) -> TestCase:
    extra: dict[str, Any] = {}
    if case_id is not None:
        extra["id"] = case_id
    return TestCase(
        project_id=project_id,
        endpoint_id=endpoint_id,
        case_code="TC_W_POS",
        module="widgets",
        name="Create widget ok",
        case_type="positive",
        priority="P0",
        coverage_points=["positive:valid"],
        request_data={
            "method": "POST",
            "path": "/widgets",
            "json_body": {"title": "abc", "count": 2},
        },
        assertions=[{"type": "status_code", "target": "", "expected": 201}],
        **extra,
    )


def _seed_passed_case_result(db: Session, project: Project, case: TestCase) -> None:
    suite = TestSuite(project_id=project.id, name="S1", case_ids=[case.id])
    db.add(suite)
    db.commit()
    db.refresh(suite)
    run = TestRun(suite_id=suite.id, status="completed", total=1, passed=1, failed=0)
    db.add(run)
    db.commit()
    db.refresh(run)
    db.add(
        CaseResult(
            run_id=run.id,
            case_id=case.id,
            case_name=case.name,
            status="passed",
            coverage_points=["positive:valid"],
        )
    )
    db.commit()


def test_p1_46_persisted_case_without_yaml_path_keeps_coverage_consistent(
    db_session: Session,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("YAML_MIRROR_ENABLED", "false")
    get_settings.cache_clear()
    assert get_settings().yaml_mirror_enabled is False

    project = Project(name="Coverage No Mirror")
    db_session.add(project)
    db_session.commit()
    db_session.refresh(project)
    endpoint = _build_endpoint(project.id)
    db_session.add(endpoint)
    db_session.commit()
    db_session.refresh(endpoint)

    cases_dir = tmp_path / "cases"
    case = _build_case(project.id, endpoint.id)
    save_case_yaml(db_session, case, cases_dir=cases_dir)
    assert case.yaml_path is None
    assert isinstance(case.id, int) and case.id > 0
    _seed_passed_case_result(db_session, project, case)

    ep_report = evaluate_endpoint_coverage(
        db_session,
        endpoint,
        plan_endpoint_coverage_fn=plan_endpoint_coverage,
        plan_advisory_points_fn=plan_advisory_points,
        cases_dir=cases_dir,
    )
    ep_report_from_cases = evaluate_endpoint_coverage(
        db_session,
        endpoint,
        plan_endpoint_coverage_fn=plan_endpoint_coverage,
        plan_advisory_points_fn=plan_advisory_points,
        cases=[case],
        cases_dir=cases_dir,
    )
    project_report = evaluate_project_coverage(
        db_session,
        project.id,
        plan_endpoint_coverage_fn=plan_endpoint_coverage,
        plan_advisory_points_fn=plan_advisory_points,
        cases_dir=cases_dir,
    )

    assert ep_report.executed_points > 0
    assert ep_report.verified_pass_rate > 0
    assert project_report.executed_points > 0
    assert project_report.verified_pass_rate > 0
    assert ep_report_from_cases.executed_points == ep_report.executed_points
    assert ep_report_from_cases.verified_pass_rate == ep_report.verified_pass_rate
    assert ep_report_from_cases.status_counts == ep_report.status_counts
    assert project_report.executed_points == ep_report.executed_points
    assert project_report.passed_points == ep_report.passed_points
    assert project_report.status_counts["passed"] == ep_report.status_counts["passed"]
    assert len(project_report.endpoints) == 1
    embedded = project_report.endpoints[0]
    assert embedded.executed_points == ep_report.executed_points
    assert embedded.verified_pass_rate == ep_report.verified_pass_rate
    assert embedded.status_counts == ep_report.status_counts
    point = next(p for p in ep_report.points if p.key == "positive:valid")
    assert point.status == "passed"


def test_p1_46_transient_preview_case_not_linked_to_persisted_results(
    db_session: Session,
    tmp_path: Path,
) -> None:
    project = Project(name="Coverage Preview")
    db_session.add(project)
    db_session.commit()
    db_session.refresh(project)
    endpoint = _build_endpoint(project.id)
    db_session.add(endpoint)
    db_session.commit()
    db_session.refresh(endpoint)

    cases_dir = tmp_path / "cases"
    persisted = _build_case(project.id, endpoint.id)
    save_case_yaml(
        db_session,
        persisted,
        cases_dir=cases_dir,
        write_yaml_mirror=False,
    )
    assert persisted.id == 1
    assert persisted.yaml_path is None
    _seed_passed_case_result(db_session, project, persisted)

    preview = _build_case(project.id, endpoint.id, case_id=1)
    assert sqlalchemy.inspect(preview).transient is True
    assert preview.yaml_path is None
    assert preview.updated_at is None

    preview_report = evaluate_endpoint_coverage(
        db_session,
        endpoint,
        plan_endpoint_coverage_fn=plan_endpoint_coverage,
        plan_advisory_points_fn=plan_advisory_points,
        cases=[preview],
        cases_dir=cases_dir,
    )
    point = next(p for p in preview_report.points if p.key == "positive:valid")
    assert point.executed is False
    assert point.status == "generated"
    assert preview_report.executed_points == 0
