"""Phase 13 (ADR-025) 基础设施故障注入、断路器韧性与性能并发基准测试。"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings
from api_pilot.core.db import create_db_engine, init_db
from api_pilot.core.llm_client import (
    LLMClient,
    LLMInvocationError,
    LLMServiceUnavailableError,
    aclose_cached_llm_clients,
    reset_llm_circuit_breakers,
)
from api_pilot.core.redis_coord import RedisCoordinator
from api_pilot.models import Environment, Project, TestCase, TestRun, TestSuite
from api_pilot.services.ai_generator import _run_generation_with_repair
from api_pilot.services.maintenance_service import cleanup_expired_runs
from api_pilot.services.worker_service import claim_next_pending_run


class _FaultyRedisClient:
    """模拟 Redis 运行期断连/超时异常的故障注入桩。"""

    def eval(self, *_args: Any, **_kwargs: Any) -> Any:
        raise RedisConnectionError("simulated redis eval timeout")

    def set(self, *_args: Any, **_kwargs: Any) -> Any:
        raise RedisConnectionError("simulated redis set timeout")

    def exists(self, *_args: Any, **_kwargs: Any) -> Any:
        raise RedisConnectionError("simulated redis exists timeout")

    def delete(self, *_args: Any, **_kwargs: Any) -> Any:
        raise RedisConnectionError("simulated redis delete timeout")

    def zadd(self, *_args: Any, **_kwargs: Any) -> Any:
        raise RedisConnectionError("simulated redis zadd timeout")

    def zrem(self, *_args: Any, **_kwargs: Any) -> Any:
        raise RedisConnectionError("simulated redis zrem timeout")

    def zremrangebyscore(self, *_args: Any, **_kwargs: Any) -> Any:
        raise RedisConnectionError("simulated redis zremrangebyscore timeout")

    def zcard(self, *_args: Any, **_kwargs: Any) -> Any:
        raise RedisConnectionError("simulated redis zcard timeout")

    def publish(self, *_args: Any, **_kwargs: Any) -> Any:
        raise RedisConnectionError("simulated redis publish timeout")

    def ping(self) -> Any:
        raise RedisConnectionError("simulated redis ping timeout")


@pytest.fixture
def p13_perf_db(tmp_path: Path) -> Iterator[tuple[Settings, sessionmaker[Session]]]:
    db_file = tmp_path / "phase13_perf.db"
    settings = Settings(
        database_url=f"sqlite:///{db_file.as_posix()}",
        runs_dir=str(tmp_path / "runs"),
        cases_dir=str(tmp_path / "cases"),
        backups_dir=str(tmp_path / "backups"),
        llm_mode="mock",
    )
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)
    try:
        yield settings, factory
    finally:
        engine.dispose()


def test_fault_injection_redis_failure_graceful_degradation() -> None:
    """注入 Redis 运行期异常：限流安全回退内存、锁续期返回 False、心跳与取消探测不崩溃。"""
    coord = RedisCoordinator("redis://127.0.0.1:6379/0")
    coord._client = _FaultyRedisClient()  # type: ignore[assignment]

    coord.check_rate_limit("login", "127.0.0.1:bob", limit_per_minute=2)
    coord.check_rate_limit("login", "127.0.0.1:bob", limit_per_minute=2)
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as exc_info:
        coord.check_rate_limit("login", "127.0.0.1:bob", limit_per_minute=2)
    assert exc_info.value.status_code == 429

    assert coord.acquire_lock("maint", ttl_seconds=10) is None
    assert coord.renew_lock("maint", "tok-1", ttl_seconds=10) is False
    coord.release_lock("maint", "tok-1")
    coord.heartbeat_worker("w-fault", ttl_seconds=15)
    assert coord.is_cancel_signaled(1) is False
    assert coord.count_online_workers() == 0
    ping_ok, latency = coord.ping()
    assert ping_ok is False
    assert latency is None


async def test_fault_injection_llm_circuit_breaker_retry_after_budget_and_pool_cleanup(
    p13_perf_db: tuple[Settings, sessionmaker[Session]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """注入 LLM 503 触发断路器快失败与半开恢复、429 Retry-After 退避、自修复预算及连接池清理。"""
    settings, factory = p13_perf_db
    reset_llm_circuit_breakers()

    call_attempts = 0
    should_fail = True

    class _Fake503Error(RuntimeError):
        status_code = 503

    class _Completions:
        async def create(self, **_kwargs: Any) -> Any:
            nonlocal call_attempts
            call_attempts += 1
            if should_fail:
                raise _Fake503Error("upstream 503")
            return SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(content='{"cases": []}'))],
                usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5, total_tokens=15),
            )

    cb_settings = settings.model_copy(
        update={
            "llm_mode": "openai_compatible",
            "llm_max_retries": 0,
            "llm_circuit_breaker_threshold": 5,
            "llm_circuit_breaker_cooldown_seconds": 0.15,
        }
    )
    client = LLMClient(
        settings=cb_settings,
        client_factory=lambda _cfg: SimpleNamespace(
            chat=SimpleNamespace(completions=_Completions())
        ),
    )

    with factory() as db:
        for _ in range(5):
            with pytest.raises(LLMInvocationError):
                await client.chat_completion(db, [{"role": "user", "content": "ping"}])
        assert call_attempts == 5

        # 第 6 次处于冷却期内，必须立即抛 LLMServiceUnavailableError(503) 且不打下游
        with pytest.raises(LLMServiceUnavailableError) as cb_exc:
            await client.chat_completion(db, [{"role": "user", "content": "ping"}])
        assert cb_exc.value.status_code == 503
        assert call_attempts == 5

        # 等待冷却到期：先测半开探测失败重开冷却，再恢复成功复位
        await asyncio.sleep(0.18)
        with pytest.raises(LLMInvocationError):
            await client.chat_completion(db, [{"role": "user", "content": "ping"}])
        assert call_attempts == 6
        with pytest.raises(LLMServiceUnavailableError):
            await client.chat_completion(db, [{"role": "user", "content": "ping"}])

        should_fail = False
        await asyncio.sleep(0.18)
        ok_res = await client.chat_completion(db, [{"role": "user", "content": "ping"}])
        assert ok_res.content == '{"cases": []}'
        assert call_attempts == 7

    # 2. 验证 429 Retry-After 解析与自修复重试预算 (attempt > 0 传 max_retries_override=1)
    reset_llm_circuit_breakers()

    class _Fake429Error(RuntimeError):
        status_code = 429

        def __init__(self) -> None:
            super().__init__("rate limited")
            self.response = SimpleNamespace(headers={"Retry-After": "0.02"})

    repair_calls_per_round: list[int | None] = []

    class _SpyLlmClient(LLMClient):
        async def chat_completion(
            self, db: Session, messages: list[dict[str, str]], **kw: Any
        ) -> Any:
            repair_calls_per_round.append(kw.get("max_retries_override"))
            if len(repair_calls_per_round) == 1:
                return SimpleNamespace(
                    content="not-json",
                    config=SimpleNamespace(provider="mock", model="m"),
                    mode="mock",
                )
            ok_payload = json.dumps(
                {
                    "cases": [
                        {
                            "case_code": "TC_1",
                            "module": "m",
                            "name": "ok",
                            "case_type": "positive",
                            "priority": "P1",
                            "preconditions": [],
                            "steps": ["s"],
                            "test_data": {},
                            "expected_result": "ok",
                            "request": {"method": "GET", "path": "/health"},
                            "extract": [],
                            "assertions": [],
                        }
                    ]
                }
            )
            return SimpleNamespace(
                content=ok_payload,
                config=SimpleNamespace(provider="mock", model="m"),
                mode="mock",
            )

    with factory() as db:
        specs, retries, _comp, _dropped = await _run_generation_with_repair(
            db,
            llm_client=_SpyLlmClient(settings=settings),
            messages=[{"role": "user", "content": "gen"}],
            llm_config_id=None,
            mock_context={},
            max_retries=1,
            operation_type="generate_cases",
            project_id=None,
            user_id=None,
            require_eight_elements=False,
        )
        assert retries == 1
        assert len(specs) == 1
        assert repair_calls_per_round == [None, 1]

    # 验证 429 Retry-After 退避分支
    from api_pilot.core.llm_client import _parse_retry_after_seconds

    assert _parse_retry_after_seconds(_Fake429Error()) == pytest.approx(0.02)

    # 2.1 真实驱动：首轮 429 按 Retry-After 退避，次轮成功返回结果
    retry_attempts = 0

    class _RetryCompletions:
        async def create(self, **_kwargs: Any) -> Any:
            nonlocal retry_attempts
            retry_attempts += 1
            if retry_attempts == 1:
                raise _Fake429Error()
            return SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(content="recovered-429"))],
                usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5, total_tokens=15),
            )

    retry_settings = settings.model_copy(
        update={
            "llm_mode": "openai_compatible",
            "llm_max_retries": 1,
            # 放大默认退避基数，确保实际 sleep 值只能来源于 Retry-After
            "llm_retry_backoff_ms": 5000,
        }
    )
    retry_client = LLMClient(
        settings=retry_settings,
        client_factory=lambda _cfg: SimpleNamespace(
            chat=SimpleNamespace(completions=_RetryCompletions())
        ),
    )
    recorded_delays: list[float] = []
    real_sleep = asyncio.sleep

    async def _spy_sleep(delay: float, result: Any = None) -> Any:
        recorded_delays.append(delay)
        return await real_sleep(0, result=result)

    with factory() as db:
        with monkeypatch.context() as mp:
            mp.setattr(asyncio, "sleep", _spy_sleep)
            retried = await retry_client.chat_completion(
                db, [{"role": "user", "content": "retry"}]
            )
    assert retried.content == "recovered-429"
    assert retry_attempts == 2
    assert recorded_delays == [pytest.approx(0.02)]

    # 3. 验证默认池化客户端按 Event Loop 隔离复用与 aclose_cached_llm_clients 清理
    import api_pilot.core.llm_client as llm_mod
    from api_pilot.core.llm_client import ResolvedLLMConfig, _get_or_create_pooled_client

    cfg_a = ResolvedLLMConfig(
        config_id=None,
        name="p",
        provider="deepseek",
        base_url="http://127.0.0.1:18081/v1",
        api_key="test-pool-api-key",
        model="deepseek-chat",
        timeout_seconds=15,
        source="env_fallback",
    )
    closed_callbacks: list[str] = []

    class _TrackedPooledClient:
        def __init__(self, tag: str) -> None:
            self.tag = tag
            self.close_count = 0

        async def close(self) -> None:
            self.close_count += 1
            closed_callbacks.append(self.tag)

    created_clients: list[_TrackedPooledClient] = []

    def _fake_create_client(**_kwargs: Any) -> Any:
        tracked = _TrackedPooledClient(f"pooled-{len(created_clients)}")
        created_clients.append(tracked)
        return tracked

    def _probe_loop_isolation() -> tuple[Any, bool]:
        # 在工作线程中运行独立事件循环，验证跨 loop 隔离与单 loop 复用/清理
        async def _probe() -> tuple[Any, bool]:
            c1 = await _get_or_create_pooled_client(
                cfg_a, allow_private_networks=True, allowed_hosts=()
            )
            c2 = await _get_or_create_pooled_client(
                cfg_a, allow_private_networks=True, allowed_hosts=()
            )
            assert c1 is c2
            await aclose_cached_llm_clients()
            pool_after = llm_mod._loop_client_pools.get(asyncio.get_running_loop())
            return c1, not pool_after

        return asyncio.run(_probe())

    with monkeypatch.context() as mp:
        mp.setattr(llm_mod, "create_async_openai_client", _fake_create_client)
        try:
            client_loop_1, cleared_1 = await asyncio.to_thread(_probe_loop_isolation)
            client_loop_2, cleared_2 = await asyncio.to_thread(_probe_loop_isolation)
        finally:
            await aclose_cached_llm_clients()
    assert client_loop_1 is not client_loop_2
    assert cleared_1 is True
    assert cleared_2 is True
    assert len(created_clients) == 2
    assert closed_callbacks == ["pooled-0", "pooled-1"]
    assert [client.close_count for client in created_clients] == [1, 1]


async def test_perf_pagination_batch_cleanup_and_concurrent_worker_claim(
    p13_perf_db: tuple[Settings, sessionmaker[Session]],
) -> None:
    """性能与并发基准：1000+ 用例分页延迟、450+ 批次分块留存清理、多线程抢占零重复。"""
    settings, factory = p13_perf_db
    with factory() as db:
        proj = Project(name="PerfProj")
        db.add(proj)
        db.flush()
        env = Environment(project_id=proj.id, name="dev", base_url="http://127.0.0.1:8000")
        db.add(env)
        db.flush()
        cases = [
            TestCase(
                project_id=proj.id,
                case_code=f"TC_PERF_{idx:04d}",
                module="perf",
                name=f"Perf Case {idx}",
                case_type="positive",
                priority="P2",
                request_data={"method": "GET", "path": "/health"},
                assertions=[],
            )
            for idx in range(1050)
        ]
        db.add_all(cases)
        db.flush()
        suite = TestSuite(project_id=proj.id, name="PerfSuite", case_ids=[cases[0].id])
        db.add(suite)
        db.flush()

        old_dt = datetime.now(UTC).replace(tzinfo=None) - timedelta(days=45)
        expired_runs = [
            TestRun(
                suite_id=suite.id,
                env_id=env.id,
                status="completed",
                total=1,
                passed=1,
                failed=0,
                skipped=0,
                duration_ms=10,
                finished_at=old_dt,
            )
            for _ in range(450)
        ]
        db.add_all(expired_runs)
        db.commit()
        pid = proj.id
        sid = suite.id
        eid = env.id

    # 1. SQL 分页兜底上界（1050 条用例分页读取，防死锁/退化至 15s 内）
    from api_pilot.core.db import get_db
    from api_pilot.main import app

    def _override_db() -> Iterator[Session]:
        session = factory()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = _override_db
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            t_start = time.perf_counter()
            page_resp = await client.get(
                f"/api/v1/projects/{pid}/cases?limit=20&offset=500&hydrate_yaml=false"
            )
            elapsed = time.perf_counter() - t_start
            assert page_resp.status_code == 200
            assert len(page_resp.json()) == 20
            assert page_resp.headers.get("X-Total-Count") == "1050"
            assert elapsed < 15.0
    finally:
        app.dependency_overrides.clear()

    # 2. 450 条过期记录分块留存清理（batch_size=200）
    with factory() as db:
        t_clean = time.perf_counter()
        cleanup = cleanup_expired_runs(db, max_days=30, max_runs_per_suite=0, settings=settings)
        assert cleanup.deleted_runs == 450
        assert (time.perf_counter() - t_clean) < 15.0

    # 3. 4 线程并发抢占 12 条 pending 任务，零重复消费
    with factory() as db:
        for _ in range(12):
            db.add(
                TestRun(
                    suite_id=sid,
                    env_id=eid,
                    status="pending",
                    total=1,
                    passed=0,
                    failed=0,
                    skipped=0,
                )
            )
        db.commit()

    def _worker_claim_all(wid: str) -> list[int]:
        claimed: list[int] = []
        while True:
            rid = claim_next_pending_run(factory, worker_id=wid, lease_seconds=30)
            if rid is None:
                break
            claimed.append(rid)
        return claimed

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(_worker_claim_all, ["w-1", "w-2", "w-3", "w-4"]))
    flat_ids = [rid for batch in results for rid in batch]
    assert len(flat_ids) == 12
    assert len(set(flat_ids)) == 12
