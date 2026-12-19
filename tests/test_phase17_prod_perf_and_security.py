"""Phase 17 专项测试：纯 Alembic 单轨、流式字节偏移读、Run 分页、Mock 轮转、指标分离与异步诊断。"""

from __future__ import annotations

import json
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, get_db, init_db
from api_pilot.core.migrations import _sync_alembic_head
from api_pilot.core.redis_coord import reset_coordinator
from api_pilot.core.security import hash_password
from api_pilot.main import app, validate_production_baseline
from api_pilot.models import (
    AiGenerationJob,
    CaseResult,
    Environment,
    Project,
    ProjectMember,
    TestRun,
    TestSuite,
    User,
)
from api_pilot.services.auth_service import create_access_token
from api_pilot.services.mock_service import (
    revoke_project_mock_token,
    rotate_project_mock_token,
    verify_persisted_project_mock_token,
)
from api_pilot.services.runner_service import _read_new_stream_lines


def _build_env(tmp_path: Path, **overrides: Any) -> tuple[Settings, sessionmaker[Session], Any]:
    db_file = tmp_path / "phase17.db"
    settings = Settings(
        app_env="dev",
        database_url=f"sqlite:///{db_file.as_posix()}",
        cases_dir=str(tmp_path / "cases"),
        runs_dir=str(tmp_path / "runs"),
        backups_dir=str(tmp_path / "backups"),
        auth_enabled=True,
        apipilot_secret_key="phase17-secret-key-at-least-32-bytes-long",
        apipilot_encryption_key="phase17-encryption-key-at-least-32-bytes",
        metrics_auth_token="phase17-metrics-token-secret",
        llm_mode="mock",
        **overrides,
    )
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)
    return settings, factory, engine


def test_t17_0_missing_alembic_dir_fails_fast(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """单轨迁移模式下缺失 alembic.ini / alembic 目录必须抛出 FileNotFoundError 而非静默跳过。"""
    import api_pilot.core.migrations as mig_mod

    engine = create_db_engine(f"sqlite:///{(tmp_path / 'empty.db').as_posix()}")
    try:
        monkeypatch.setattr(mig_mod, "_PROJECT_ROOT", tmp_path / "nonexistent")
        with pytest.raises(FileNotFoundError, match="Alembic migration assets missing"):
            _sync_alembic_head(engine, existing_versions={"V007"})
    finally:
        engine.dispose()


def test_t17_1_stream_byte_offset_handles_partial_malformed_and_blank_lines(
    tmp_path: Path,
) -> None:
    """验证字节偏移增量读：半截行回退、空行/坏行推进防死循环、合法 JSON 精确解析。"""
    stream_file = tmp_path / "stream.ndjson"
    line1 = json.dumps({"case_name": "c1", "status": "passed"}, ensure_ascii=False) + "\n"
    partial_line2 = '{"case_name": "c2", "stat'
    stream_file.write_bytes(line1.encode("utf-8") + b"\n" + partial_line2.encode("utf-8"))

    items1, off1 = _read_new_stream_lines(stream_file, 0)
    assert len(items1) == 1
    assert items1[0]["case_name"] == "c1"
    # 偏移应停在 partial_line2 之前
    assert off1 == len(line1.encode("utf-8")) + 1

    # 再次读取未完半行不得重复读也不得推进
    items_retry, off_retry = _read_new_stream_lines(stream_file, off1)
    assert items_retry == []
    assert off_retry == off1

    # 补全损坏行（带换行）+ 合法第 3 行：损坏行应被跳过且偏移继续推进到文件尾
    full_content = (
        line1.encode("utf-8")
        + b"\n"
        + b"{broken json line}\n"
        + b"   \n"
        + (json.dumps({"case_name": "c3", "status": "failed"}) + "\n").encode("utf-8")
    )
    stream_file.write_bytes(full_content)
    items2, off2 = _read_new_stream_lines(stream_file, off1)
    assert [x["case_name"] for x in items2] == ["c3"]
    assert off2 == len(full_content)

    # 仅有损坏行时仍必须推进偏移，避免外层 0.15s 死循环刷屏
    bad_tail = b"not-json\n"
    stream_file.write_bytes(full_content + bad_tail)
    items3, off3 = _read_new_stream_lines(stream_file, off2)
    assert items3 == []
    assert off3 == len(full_content) + len(bad_tail)


def test_t17_1_run_detail_pagination_and_case_result_idor(tmp_path: Path) -> None:
    """验证 include_results=false、分页列投影省略大载荷及 GET /case-results/{crid} 防 IDOR。"""
    reset_coordinator()
    settings, factory, engine = _build_env(tmp_path)

    def _override_db() -> Iterator[Session]:
        with factory() as db:
            yield db

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: settings
    try:
        with factory() as db:
            u_a = User(
                username="p17_a",
                email="a@test.local",
                password_hash=hash_password("Pass1234"),
                is_superadmin=False,
                is_active=True,
            )
            u_b = User(
                username="p17_b",
                email="b@test.local",
                password_hash=hash_password("Pass1234"),
                is_superadmin=False,
                is_active=True,
            )
            proj_a = Project(name="ProjA")
            proj_b = Project(name="ProjB")
            db.add_all([u_a, u_b, proj_a, proj_b])
            db.flush()
            db.add_all(
                [
                    ProjectMember(project_id=proj_a.id, user_id=u_a.id, role="maintainer"),
                    ProjectMember(project_id=proj_b.id, user_id=u_b.id, role="viewer"),
                ]
            )
            env = Environment(project_id=proj_a.id, name="dev", base_url="http://127.0.0.1:9999")
            suite = TestSuite(project_id=proj_a.id, name="S1", case_ids=[])
            db.add_all([env, suite])
            db.flush()
            run = TestRun(
                suite_id=suite.id,
                env_id=env.id,
                status="completed",
                total=3,
                passed=1,
                failed=2,
                skipped=0,
                duration_ms=100,
            )
            db.add(run)
            db.flush()
            cr1 = CaseResult(
                run_id=run.id,
                case_name="ok_case",
                status="passed",
                duration_ms=10,
                actual_request={"method": "GET", "path": "/ok"},
                actual_response={"status_code": 200, "body": "huge" * 50},
                assertion_results=[{"type": "status_code", "passed": True}],
            )
            cr2 = CaseResult(
                run_id=run.id,
                case_name="fail_one",
                status="failed",
                duration_ms=20,
                actual_request={"method": "POST", "path": "/fail"},
                actual_response={"status_code": 500, "body": "err"},
                assertion_results=[{"type": "status_code", "passed": False}],
                error_msg="boom error",
            )
            cr3 = CaseResult(
                run_id=run.id,
                case_name="err_two",
                status="error",
                duration_ms=30,
                actual_request={},
                actual_response={},
                assertion_results=[],
                error_msg="timeout",
            )
            db.add_all([cr1, cr2, cr3])
            db.commit()
            tok_a, _ = create_access_token(u_a, settings=settings)
            tok_b, _ = create_access_token(u_b, settings=settings)
            run_id = run.id
            cr1_id = cr1.id

        hdr_a = {"Authorization": f"Bearer {tok_a}"}
        hdr_b = {"Authorization": f"Bearer {tok_b}"}
        with TestClient(app) as client:
            summary_r = client.get(
                f"/api/v1/runs/{run_id}?include_results=false",
                headers=hdr_a,
            )
            assert summary_r.status_code == 200
            assert summary_r.json()["case_results"] == []
            assert summary_r.json()["failed"] == 2

            full_r = client.get(f"/api/v1/runs/{run_id}", headers=hdr_a)
            assert full_r.status_code == 200
            assert len(full_r.json()["case_results"]) == 3

            page_r = client.get(
                f"/api/v1/runs/{run_id}/case-results?status=failed,error&limit=1&offset=0",
                headers=hdr_a,
            )
            assert page_r.status_code == 200
            assert page_r.headers["X-Total-Count"] == "2"
            items = page_r.json()
            assert len(items) == 1
            assert items[0]["case_name"] == "fail_one"
            assert items[0]["actual_request"] == {}
            assert items[0]["actual_response"] == {}
            assert items[0]["has_payload"] is True

            detail_ok = client.get(f"/api/v1/case-results/{cr1_id}", headers=hdr_a)
            assert detail_ok.status_code == 200
            assert detail_ok.json()["actual_response"]["status_code"] == 200

            detail_idor = client.get(f"/api/v1/case-results/{cr1_id}", headers=hdr_b)
            assert detail_idor.status_code == 403
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_t17_2_mock_token_lifecycle_and_metrics_scope_and_prod_sqlite_gate(
    tmp_path: Path,
) -> None:
    """验证 Mock Token 持久化轮转吊销、scope=process 零 DB 与 prod+worker 禁 SQLite。"""
    reset_coordinator()
    settings, factory, engine = _build_env(tmp_path)

    def _boom_db() -> Iterator[Session]:
        raise AssertionError("DB session must not be opened for scope=process with static token")

    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_db] = _boom_db
    try:
        with TestClient(app) as client:
            # scope=process + 静态 METRICS_AUTH_TOKEN 不得触碰 DB 或 Redis
            r_proc = client.get(
                "/metrics?scope=process",
                headers={"Authorization": f"Bearer {settings.metrics_auth_token}"},
            )
            assert r_proc.status_code == 200
            assert "apipilot_http_requests_total" in r_proc.text
            assert "apipilot_test_runs_total" not in r_proc.text
            assert "apipilot_online_workers" not in r_proc.text
    finally:
        app.dependency_overrides.clear()

    # 校验 Mock Token 持久化轮转/吊销语义
    with factory() as db:
        proj = Project(name="TokProj")
        db.add(proj)
        db.commit()
        _, tok1 = rotate_project_mock_token(db, proj.id)
        assert verify_persisted_project_mock_token(db, proj.id, tok1) is True
        _, tok2 = rotate_project_mock_token(db, proj.id)
        assert verify_persisted_project_mock_token(db, proj.id, tok1) is False
        assert verify_persisted_project_mock_token(db, proj.id, tok2) is True
        assert revoke_project_mock_token(db, proj.id) == 1
        assert verify_persisted_project_mock_token(db, proj.id, tok2) is False
    engine.dispose()

    # prod + worker 模式使用 SQLite 必须 Fail-Fast 阻断启动
    bad_prod = Settings(
        app_env="prod",
        database_url="sqlite:///./prod.db",
        run_dispatch_mode="worker",
        auth_enabled=True,
        apipilot_secret_key="prod-secret-key-at-least-32-bytes-long-ok",
        apipilot_encryption_key="prod-encrypt-key-at-least-32-bytes-long-ok",
        initial_admin_password="StrongAdminPass123",
    )
    with pytest.raises(RuntimeError, match="RUN_DISPATCH_MODE=worker requires PostgreSQL"):
        validate_production_baseline(bad_prod, db_has_superadmin=True)


def test_t17_3_async_diagnose_run_dedup_and_execution(tmp_path: Path) -> None:
    """验证异步批量诊断 diagnose_run 202 提交、活跃去重 409 与独立 Session 并发完成。"""
    reset_coordinator()
    settings, factory, engine = _build_env(tmp_path)

    def _override_db() -> Iterator[Session]:
        with factory() as db:
            yield db

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: settings
    try:
        with factory() as db:
            user = User(
                username="diag_admin",
                email="d@test.local",
                password_hash=hash_password("Pass1234"),
                is_superadmin=True,
                is_active=True,
            )
            proj = Project(name="DiagProj")
            db.add_all([user, proj])
            db.flush()
            env = Environment(project_id=proj.id, name="dev", base_url="http://127.0.0.1:9999")
            suite = TestSuite(project_id=proj.id, name="S1", case_ids=[])
            db.add_all([env, suite])
            db.flush()
            run = TestRun(
                suite_id=suite.id,
                env_id=env.id,
                status="completed",
                total=2,
                passed=0,
                failed=2,
                skipped=0,
                duration_ms=50,
            )
            db.add(run)
            db.flush()
            cr1 = CaseResult(
                run_id=run.id,
                case_name="fail_1",
                status="failed",
                duration_ms=10,
                actual_request={"method": "POST", "path": "/orders"},
                actual_response={"status_code": 200, "json": {"code": 0}},
                assertion_results=[
                    {"type": "status_code", "expected": 400, "actual": 200, "passed": False}
                ],
                error_msg="Expected 400 got 200",
            )
            cr2 = CaseResult(
                run_id=run.id,
                case_name="fail_2",
                status="failed",
                duration_ms=10,
                actual_request={"method": "GET", "path": "/orders/1"},
                actual_response={"status_code": 200, "json": {"code": 0}},
                assertion_results=[
                    {"type": "status_code", "expected": 403, "actual": 200, "passed": False}
                ],
                error_msg="Expected 403 got 200",
            )
            db.add_all([cr1, cr2])
            db.commit()
            tok, _ = create_access_token(user, settings=settings)
            run_id = run.id
            proj_id = proj.id

        hdr = {"Authorization": f"Bearer {tok}"}
        with TestClient(app) as client:
            # 预先插入一条活跃 diagnose_run 校验 409 去重
            with factory() as db:
                blocker = AiGenerationJob(
                    project_id=proj_id,
                    job_type="diagnose_run",
                    title="busy",
                    status="running",
                    current_stage="diagnosing",
                    stage_message="busy",
                    progress_completed=0,
                    progress_total=2,
                    request_payload={"run_id": run_id},
                    result_summary={},
                )
                db.add(blocker)
                db.commit()
                blocker_id = blocker.id

            dup_resp = client.post(
                f"/api/v1/runs/{run_id}/diagnose-failed/async",
                headers=hdr,
                json={},
            )
            assert dup_resp.status_code == 409

            with factory() as db:
                b = db.get(AiGenerationJob, blocker_id)
                assert b is not None
                b.status = "completed"
                db.commit()

            sub_resp = client.post(
                f"/api/v1/runs/{run_id}/diagnose-failed/async",
                headers=hdr,
                json={},
            )
            assert sub_resp.status_code == 202
            job_id = sub_resp.json()["id"]
            assert sub_resp.json()["job_type"] == "diagnose_run"

            # 轮询等待异步任务完成
            final_job: dict[str, Any] = {}
            deadline = time.monotonic() + 15.0
            while time.monotonic() < deadline:
                g = client.get(f"/api/v1/ai-jobs/{job_id}", headers=hdr)
                assert g.status_code == 200
                final_job = g.json()
                if final_job["status"] in {"completed", "partial_completed", "failed"}:
                    break
                time.sleep(0.05)
            assert final_job["status"] == "completed"
            assert final_job["result_summary"]["diagnosed_count"] == 2
            assert final_job["result_summary"]["failed_count"] == 0
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_grafana_dashboard_json_metrics_match_registry(tmp_path: Path) -> None:
    """校验预置 Grafana Dashboard JSON 中全部 PromQL 指标名与实际导出 100% 一致。"""
    import json
    import re
    from pathlib import Path as _Path

    dashboard_path = _Path("deploy/monitoring/grafana-dashboard-apipilot.json")
    assert dashboard_path.is_file(), f"Missing Grafana dashboard: {dashboard_path}"
    dashboard = json.loads(dashboard_path.read_text(encoding="utf-8"))
    assert dashboard["uid"] == "apipilot-prod-overview"
    assert dashboard["schemaVersion"] == 39
    panels = dashboard.get("panels") or []
    assert len([p for p in panels if p.get("type") != "row"]) >= 10

    from api_pilot.core.observability import MetricsRegistry

    _settings, factory, engine = _build_env(tmp_path)
    try:
        reg = MetricsRegistry(db_cache_ttl_seconds=0.0)
        reg.record_http_request(
            method="GET", path="/health", status_code=200, duration_seconds=0.02
        )
        with factory() as db:
            proj = Project(name="GrafanaProj")
            db.add(proj)
            db.flush()
            env = Environment(project_id=proj.id, name="dev", base_url="http://127.0.0.1:8001")
            suite = TestSuite(project_id=proj.id, name="S", case_ids=[])
            db.add_all([env, suite])
            db.flush()
            db.add(TestRun(suite_id=suite.id, env_id=env.id, status="completed", total=1, passed=1))
            db.add(
                AiGenerationJob(
                    project_id=proj.id,
                    job_type="endpoint",
                    title="GrafanaJob",
                    status="completed",
                    current_stage="done",
                    stage_message="done",
                )
            )
            db.commit()
            rendered = reg.render_prometheus(db, active_runs=1, online_workers=1, scope="all")

        exported_metrics = set(
            re.findall(r"^(apipilot_[a-z0-9_]+)(?:\{|\s)", rendered, flags=re.MULTILINE)
        )
        exprs = [
            str(t["expr"])
            for p in panels
            for t in (p.get("targets") or [])
            if isinstance(t, dict) and t.get("expr")
        ]
        assert exprs
        referenced_metrics = {
            m for expr in exprs for m in re.findall(r"\bapipilot_[a-z0-9_]+\b", expr)
        }
        assert referenced_metrics
        unknown = sorted(referenced_metrics - exported_metrics)
        assert not unknown, f"Grafana dashboard references unknown metrics: {unknown}"
    finally:
        engine.dispose()
