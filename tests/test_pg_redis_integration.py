"""Real PostgreSQL 16 + Redis 7 enterprise integration test suite (activated in CI)."""

from __future__ import annotations

import os
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit, urlunsplit

import pytest
from fastapi import HTTPException, Request
from sqlalchemy import event, select
from sqlalchemy.orm import sessionmaker

from api_pilot.api.cases import batch_delete_cases
from api_pilot.core.config import Settings
from api_pilot.core.db import create_db_engine, init_db
from api_pilot.core.migrations import HEAD_MIGRATION_VERSION, get_migration_status, run_migrations
from api_pilot.core.redis_coord import RedisCoordinator
from api_pilot.engine.data_checker import run_data_checks
from api_pilot.models import (
    AiGenerationJob,
    CaseResult,
    Environment,
    Project,
    TestCase,
    TestRun,
    TestSuite,
)
from api_pilot.schemas.test_case import TestCaseBatchDeleteRequest
from api_pilot.services.ai_job_service import (
    _finalize_ai_job,
    claim_next_pending_ai_job,
    reap_expired_ai_job_leases,
)
from api_pilot.services.auth_service import AuthPrincipal
from api_pilot.services.maintenance_service import (
    create_logical_snapshot_backup,
    restore_logical_snapshot_backup,
)
from api_pilot.services.runner_service import (
    _finalize_streamed_run,
    recover_interrupted_runs,
)
from api_pilot.services.worker_service import claim_next_pending_run, reap_expired_leases

_PG_URL = os.environ.get("APIPILOT_TEST_PG_URL", "").strip()
_REDIS_URL = os.environ.get("APIPILOT_TEST_REDIS_URL", "").strip()


def _replace_url_path(url: str, new_path: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, new_path, parts.query, parts.fragment))


pytestmark = pytest.mark.skipif(
    not (_PG_URL and _REDIS_URL),
    reason="Requires APIPILOT_TEST_PG_URL and APIPILOT_TEST_REDIS_URL (executed in CI)",
)


def _pg_settings(tmp_path: Path, **overrides: object) -> Settings:
    base: dict[str, object] = {
        "database_url": _PG_URL,
        "redis_url": _REDIS_URL,
        "runs_dir": str(tmp_path / "runs"),
        "cases_dir": str(tmp_path / "cases"),
        "backups_dir": str(tmp_path / "backups"),
        "llm_mode": "mock",
        "run_dispatch_mode": "worker",
        "auth_enabled": True,
        "apipilot_secret_key": "pg-redis-ci-secret-key-at-least-32-bytes-long",
    }
    base.update(overrides)
    return Settings(**base)  # type: ignore[arg-type]


def test_pg_concurrent_migrations_skip_locked_and_worker_recovery(tmp_path: Path) -> None:
    """验证真实 PostgreSQL 下并发迁移锁、SKIP LOCKED 抢占、租约回收 CAS 与防误杀。"""
    settings = _pg_settings(tmp_path)
    engine = create_db_engine(_PG_URL)
    try:
        # 1. 多线程并发 init_db + run_migrations 无 DDL 或主键冲突
        with ThreadPoolExecutor(max_workers=4) as pool:
            futs = [pool.submit(init_db, engine) for _ in range(4)]
            futs.extend(pool.submit(run_migrations, engine) for _ in range(4))
            for fut in futs:
                fut.result()

        mig_status = get_migration_status(engine)
        assert mig_status["current_version"] == HEAD_MIGRATION_VERSION

        factory = sessionmaker(
            bind=engine, autocommit=False, autoflush=False, expire_on_commit=False
        )
        with factory() as db:
            proj = Project(name="PG Integration Proj")
            db.add(proj)
            db.flush()
            env = Environment(project_id=proj.id, name="pg-env", base_url="http://127.0.0.1:18080")
            db.add(env)
            tc = TestCase(project_id=proj.id, name="PG Case 1")
            db.add(tc)
            db.flush()
            suite = TestSuite(project_id=proj.id, name="PG Suite", case_ids=[tc.id])
            db.add(suite)
            db.flush()
            runs = [
                TestRun(suite_id=suite.id, env_id=env.id, status="pending", total=1)
                for _ in range(4)
            ]
            db.add_all(runs)
            db.commit()
            run_ids = [r.id for r in runs]
            proj_id = proj.id
            suite_id = suite.id
            env_id = env.id

        # 2. 多线程 SKIP LOCKED 抢占零重复
        claimed: list[int | None] = []
        with ThreadPoolExecutor(max_workers=4) as pool:
            futs = [
                pool.submit(
                    claim_next_pending_run,
                    factory,
                    worker_id=f"pg-worker-{idx}",
                    lease_seconds=45,
                )
                for idx in range(4)
            ]
            claimed = [f.result() for f in futs]
        non_none = [cid for cid in claimed if cid is not None]
        assert len(non_none) == 4
        assert len(set(non_none)) == 4

        # 3. worker 模式下 recover_interrupted_runs 不误杀运行中批次
        killed = recover_interrupted_runs(factory, runs_dir=tmp_path / "runs", settings=settings)
        assert killed == 0

        # 4. 租约过期并发收割 + 脑裂写防护
        target_rid = run_ids[0]
        with factory() as db:
            target = db.get(TestRun, target_rid)
            assert target is not None
            target.lease_expires_at = datetime.now(UTC) - timedelta(seconds=30)
            db.commit()

        import asyncio

        async def _reap_concurrent() -> list[int]:
            return await asyncio.gather(
                reap_expired_leases(factory, settings=settings),
                reap_expired_leases(factory, settings=settings),
            )

        reaped_counts = asyncio.run(_reap_concurrent())
        assert sum(reaped_counts) == 1

        # 原 Worker 尝试回写已收割任务，应被拒绝不覆写 interrupted
        _finalize_streamed_run(
            factory,
            target_rid,
            result_payload={"duration_ms": 100},
            worker_id="pg-worker-0",
        )
        with factory() as db:
            rechecked = db.get(TestRun, target_rid)
            assert rechecked is not None
            assert rechecked.status == "interrupted"
            cr_count = len(
                db.scalars(select(CaseResult).where(CaseResult.run_id == target_rid)).all()
            )
            assert cr_count == 1

        # 5. AI Job SKIP LOCKED + 租约收割 + 防脑裂
        with factory() as db:
            job = AiGenerationJob(
                project_id=proj_id,
                job_type="endpoint",
                title="PG AI Job",
                status="pending",
                current_stage="queued",
                stage_message="queued",
            )
            db.add(job)
            db.commit()
            jid = job.id

        claimed_jid = claim_next_pending_ai_job(factory, worker_id="pg-ai-w1", lease_seconds=30)
        assert claimed_jid == jid
        with factory() as db:
            jrow = db.get(AiGenerationJob, jid)
            assert jrow is not None
            jrow.lease_expires_at = datetime.now(UTC) - timedelta(seconds=20)
            db.commit()

        reaped_ai = asyncio.run(reap_expired_ai_job_leases(factory, settings=settings))
        assert reaped_ai == 1
        _finalize_ai_job(
            factory,
            jid,
            status="completed",
            stage_message="stale overwrite",
            expected_worker_id="pg-ai-w1",
        )
        with factory() as db:
            jrow2 = db.get(AiGenerationJob, jid)
            assert jrow2 is not None
            assert jrow2.status == "interrupted"

        # 6. 逻辑快照一致性备份 + 含自引用 parent_run_id 恢复
        with factory() as db:
            parent_run = TestRun(
                suite_id=suite_id,
                env_id=env_id,
                status="completed",
                total=1,
                passed=1,
            )
            db.add(parent_run)
            db.flush()
            child_run = TestRun(
                suite_id=suite_id,
                env_id=env_id,
                parent_run_id=parent_run.id,
                status="completed",
                total=1,
                passed=1,
            )
            db.add(child_run)
            db.commit()
            child_id = child_run.id
            parent_id = parent_run.id

            rec = create_logical_snapshot_backup(
                db,
                cases_dir=tmp_path / "cases",
                backups_dir=tmp_path / "backups",
                settings=settings,
            )
            archive_path = tmp_path / "backups" / rec.filename
            res = restore_logical_snapshot_backup(
                db,
                archive_path,
                cases_dir=tmp_path / "cases_restored",
                settings=settings,
            )
            assert res["restored"] is True
            restored_child = db.get(TestRun, child_id)
            assert restored_child is not None
            assert restored_child.parent_run_id == parent_id
    finally:
        engine.dispose()


def test_real_redis_coordinator_operations() -> None:
    """验证真实 Redis 7 下的探活、Lua 原子限流、分布式锁、GETDEL 与 Worker 心跳。"""
    coord = RedisCoordinator(_REDIS_URL)
    coord.reset()
    try:
        ok, latency = coord.ping()
        assert ok is True
        assert latency is not None and latency >= 0.0

        # Lua 滑动窗口限流
        coord.check_rate_limit("pg_ci", "user1", limit_per_minute=2, window_seconds=60.0)
        coord.check_rate_limit("pg_ci", "user1", limit_per_minute=2, window_seconds=60.0)
        with pytest.raises(HTTPException) as exc_info:
            coord.check_rate_limit("pg_ci", "user1", limit_per_minute=2, window_seconds=60.0)
        assert exc_info.value.status_code == 429

        # 分布式锁互斥
        tok1 = coord.acquire_lock("ci_lock_1", ttl_seconds=10)
        assert tok1 is not None
        assert coord.acquire_lock("ci_lock_1", ttl_seconds=10) is None
        coord.release_lock("ci_lock_1", tok1)
        tok2 = coord.acquire_lock("ci_lock_1", ttl_seconds=10)
        assert tok2 is not None
        coord.release_lock("ci_lock_1", tok2)

        # GETDEL 一次性消费
        coord.set_ephemeral("oidc_exchange", "code_123", {"user_id": 42}, ttl_seconds=30)
        assert coord.pop_ephemeral("oidc_exchange", "code_123") == {"user_id": 42}
        assert coord.pop_ephemeral("oidc_exchange", "code_123") is None

        # Worker 心跳与取消信号
        coord.heartbeat_worker("ci-worker-1", ttl_seconds=30)
        assert coord.count_online_workers() == 1
        coord.remove_worker("ci-worker-1")
        assert coord.count_online_workers() == 0

        coord.publish_run_cancel(77)
        assert coord.is_cancel_signaled(77) is True
        coord.clear_cancel_signal(77)
        assert coord.is_cancel_signaled(77) is False
    finally:
        coord.reset()


def test_pg_redis_data_checker_readonly_and_batch_delete_for_update(tmp_path: Path) -> None:
    """验证真实 PG16 + Redis7 下 data_checker 只读隔离护栏与套件 FOR UPDATE 行锁。"""
    import redis

    settings = _pg_settings(tmp_path)
    engine = create_db_engine(_PG_URL)
    r_client = redis.Redis.from_url(_REDIS_URL, decode_responses=True)
    redis_key = "apipilot:ci:data_check:smoke"
    try:
        init_db(engine)
        run_migrations(engine)
        factory = sessionmaker(
            bind=engine, autocommit=False, autoflush=False, expire_on_commit=False
        )
        with factory() as db:
            proj = Project(name="PG DataCheck Proj")
            db.add(proj)
            db.flush()
            c1 = TestCase(project_id=proj.id, name="DC Case 1")
            c2 = TestCase(project_id=proj.id, name="DC Case 2")
            db.add_all([c1, c2])
            db.flush()
            suite = TestSuite(
                project_id=proj.id,
                name="DC ForUpdate Suite",
                case_ids=[c1.id, c2.id],
            )
            db.add(suite)
            db.commit()
            proj_id = proj.id
            c1_id = c1.id
            c2_id = c2.id
            suite_id = suite.id

        data_sources = {
            "pg_src": {"type": "postgresql", "dsn": _PG_URL, "timeout_seconds": 3.0},
            "redis_src": {"type": "redis", "dsn": _REDIS_URL, "timeout_seconds": 3.0},
        }

        # 1. PG 只读 SELECT（含参数化提取与断言）
        ctx: dict[str, object] = {}
        ok_results, ok_errors = run_data_checks(
            [
                {
                    "name": "query_project",
                    "source": "pg_src",
                    "sql": "SELECT id, name FROM projects WHERE name = :proj_name",
                    "params": {"proj_name": "PG DataCheck Proj"},
                    "extract": [{"var_name": "pg_proj_id", "jsonpath": "$.rows[0].id"}],
                    "assertions": [
                        {
                            "type": "jsonpath_eq",
                            "target": "$.rows[0].name",
                            "expected": "PG DataCheck Proj",
                        }
                    ],
                }
            ],
            data_sources,
            context_vars=ctx,
            global_vars={},
            allow_private_networks=True,
        )
        assert ok_errors == []
        assert ok_results and all(item["passed"] is True for item in ok_results)
        assert ctx.get("pg_proj_id") == proj_id

        # 2. PG 写语句与危险函数被只读护栏拦截
        blocked_results, blocked_errors = run_data_checks(
            [
                {
                    "name": "blocked_delete",
                    "source": "pg_src",
                    "sql": "DELETE FROM projects WHERE id = :pid",
                    "params": {"pid": proj_id},
                },
                {
                    "name": "blocked_sleep",
                    "source": "pg_src",
                    "sql": "SELECT pg_sleep(1)",
                    "params": {},
                },
            ],
            data_sources,
            context_vars={},
            global_vars={},
            allow_private_networks=True,
        )
        assert len(blocked_results) == 2
        assert all(item["passed"] is False for item in blocked_results)
        assert len(blocked_errors) == 2

        # 3. Redis 只读 GET 通过、写命令 SET 被白名单拦截
        r_client.set(redis_key, "ready-ok", ex=60)
        redis_ok, redis_ok_err = run_data_checks(
            [
                {
                    "name": "get_smoke_key",
                    "source": "redis_src",
                    "redis_cmd": "GET",
                    "redis_args": [redis_key],
                    "assertions": [
                        {
                            "type": "jsonpath_eq",
                            "target": "$.value",
                            "expected": "ready-ok",
                        }
                    ],
                }
            ],
            data_sources,
            context_vars={},
            global_vars={},
            allow_private_networks=True,
        )
        assert redis_ok_err == []
        assert redis_ok and all(item["passed"] is True for item in redis_ok)

        redis_blocked, redis_blocked_err = run_data_checks(
            [
                {
                    "name": "blocked_set",
                    "source": "redis_src",
                    "redis_cmd": "SET",
                    "redis_args": [redis_key, "mutated"],
                }
            ],
            data_sources,
            context_vars={},
            global_vars={},
            allow_private_networks=True,
        )
        assert len(redis_blocked) == 1
        assert redis_blocked[0]["passed"] is False
        assert len(redis_blocked_err) == 1

        # 4. 同 (host, port) 不同 dbname / db index 的平台实例同样被拦截
        pg_platform_db = urlsplit(_PG_URL).path.lstrip("/") or "postgres"
        other_pg_db = "other_db" if pg_platform_db != "other_db" else "other_db_2"
        pg_other_dsn = _replace_url_path(_PG_URL, f"/{other_pg_db}")
        pg_self_results, pg_self_errors = run_data_checks(
            [
                {
                    "name": "self_pg_other_db",
                    "source": "pg_src",
                    "sql": "SELECT 1",
                    "params": {},
                }
            ],
            {
                "pg_src": {
                    "type": "postgresql",
                    "dsn": pg_other_dsn,
                    "timeout_seconds": 3.0,
                }
            },
            context_vars={},
            global_vars={},
            allow_private_networks=True,
            platform_db_path=_PG_URL,
        )
        assert pg_self_errors and pg_self_results[0]["passed"] is False
        assert "platform database" in pg_self_errors[0]

        redis_parts = urlsplit(_REDIS_URL)
        platform_redis_db = redis_parts.path.lstrip("/")
        if not platform_redis_db:
            for qk, qv in parse_qsl(redis_parts.query):
                if qk.lower() == "db" and qv.isdigit():
                    platform_redis_db = qv
                    break
        other_redis_db = "2" if platform_redis_db != "2" else "3"
        redis_other_dsn = _replace_url_path(_REDIS_URL, f"/{other_redis_db}")
        redis_self_results, redis_self_errors = run_data_checks(
            [
                {
                    "name": "self_redis_other_db",
                    "source": "redis_src",
                    "redis_cmd": "GET",
                    "redis_args": [redis_key],
                }
            ],
            {
                "redis_src": {
                    "type": "redis",
                    "dsn": redis_other_dsn,
                    "timeout_seconds": 3.0,
                }
            },
            context_vars={},
            global_vars={},
            allow_private_networks=True,
            platform_redis_url=_REDIS_URL,
        )
        assert redis_self_errors and redis_self_results[0]["passed"] is False
        assert "platform Redis" in redis_self_errors[0]

        # 5. 真实 batch-delete 路由触发 PostgreSQL FOR UPDATE 行锁与并发写入顺序化
        (tmp_path / "cases").mkdir(parents=True, exist_ok=True)
        captured_sql: list[str] = []
        captured_sql_lock = threading.Lock()
        delete_thread_id: dict[str, int] = {}
        lock_acquired = threading.Event()
        release_lock = threading.Event()
        update_blocked = threading.Event()
        session2_done = threading.Event()

        def _on_before_cursor_execute(
            _conn: Any,
            _cursor: Any,
            statement: str,
            _parameters: Any,
            _context: Any,
            _executemany: bool,
        ) -> None:
            if delete_thread_id.get("id") == threading.get_ident():
                with captured_sql_lock:
                    captured_sql.append(statement)
                return
            if (
                not release_lock.is_set()
                and "UPDATE TEST_SUITES" in statement.upper()
            ):
                update_blocked.set()

        def _on_after_cursor_execute(
            _conn: Any,
            _cursor: Any,
            statement: str,
            _parameters: Any,
            _context: Any,
            _executemany: bool,
        ) -> None:
            if (
                not lock_acquired.is_set()
                and delete_thread_id.get("id") == threading.get_ident()
                and "FOR UPDATE" in statement.upper()
            ):
                lock_acquired.set()
                release_lock.wait(timeout=10.0)

        request = Request(
            {
                "type": "http",
                "method": "POST",
                "path": f"/api/v1/projects/{proj_id}/cases/batch-delete",
                "headers": [],
                "query_string": b"",
                "scheme": "http",
                "server": ("testserver", 80),
                "client": ("127.0.0.1", 12345),
            }
        )
        principal = AuthPrincipal(
            user_id=None,
            username="pg-ci",
            is_superadmin=True,
            auth_method="jwt",
        )
        delete_payload = TestCaseBatchDeleteRequest(case_ids=[c1_id])
        delete_response: list[Any] = []
        session2_observed: list[list[int]] = []
        thread_errors: list[Exception] = []

        def _run_batch_delete() -> None:
            delete_thread_id["id"] = threading.get_ident()
            try:
                with factory() as db:
                    delete_response.append(
                        batch_delete_cases(
                            pid=proj_id,
                            payload=delete_payload,
                            request=request,
                            db=db,
                            settings=settings,
                            principal=principal,
                        )
                    )
            except Exception as exc:
                thread_errors.append(exc)

        def _run_concurrent_update() -> None:
            try:
                with factory() as db2:
                    suite2 = db2.get(TestSuite, suite_id)
                    assert suite2 is not None
                    suite2.name = "DC ForUpdate Suite Concurrent"
                    db2.commit()
                    db2.refresh(suite2)
                    session2_observed.append(list(suite2.case_ids or []))
            except Exception as exc:
                thread_errors.append(exc)
            finally:
                session2_done.set()

        t_delete = threading.Thread(target=_run_batch_delete, daemon=True)
        t_update = threading.Thread(target=_run_concurrent_update, daemon=True)
        delete_started = False
        update_started = False
        event.listen(engine, "before_cursor_execute", _on_before_cursor_execute)
        event.listen(engine, "after_cursor_execute", _on_after_cursor_execute)
        try:
            t_delete.start()
            delete_started = True
            assert lock_acquired.wait(timeout=10.0), "应用事务未执行 SELECT ... FOR UPDATE"
            t_update.start()
            update_started = True
            assert update_blocked.wait(timeout=10.0), "第二 Session 未发起并发更新"
            assert not session2_done.is_set(), "第二 Session 被行锁阻塞前已提前完成"
            release_lock.set()
        finally:
            release_lock.set()
            if delete_started:
                t_delete.join(timeout=10.0)
            if update_started:
                t_update.join(timeout=10.0)
            event.remove(engine, "before_cursor_execute", _on_before_cursor_execute)
            event.remove(engine, "after_cursor_execute", _on_after_cursor_execute)
        assert not t_delete.is_alive()
        assert not t_update.is_alive()
        assert thread_errors == [], thread_errors
        assert len(delete_response) == 1
        resp = delete_response[0]
        assert resp.deleted == 1
        assert resp.case_ids == [c1_id]
        assert resp.suites_updated == 1
        with captured_sql_lock:
            sql_snapshot = list(captured_sql)
        assert any(
            "FOR UPDATE" in statement.upper() and "TEST_SUITES" in statement.upper()
            for statement in sql_snapshot
        ), f"未捕获到真实 FOR UPDATE 行锁 SQL: {sql_snapshot}"
        assert update_blocked.is_set()
        assert session2_observed == [[c2_id]]

        with factory() as db:
            refreshed = db.get(TestSuite, suite_id)
            assert refreshed is not None
            assert list(refreshed.case_ids or []) == [c2_id]
            assert refreshed.name == "DC ForUpdate Suite Concurrent"
            assert db.get(TestCase, c1_id) is None
            assert db.get(TestCase, c2_id) is not None
    finally:
        r_client.delete(redis_key)
        r_client.close()
        engine.dispose()
