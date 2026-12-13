"""M4 专项测试：AI 用例审核门禁、自动晋升、4xx 反幻觉断言清洗与黄金评测 CLI。"""

from __future__ import annotations

import asyncio
import json
import socket
import threading
import time
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from fastapi import FastAPI
from httpx import ASGITransport
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from api_pilot import cli
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, get_db, init_db
from api_pilot.models import ApiEndpoint, AuditLog, TestCase
from api_pilot.schemas.test_case import AssertionRule, RequestSpec, TestCaseSpec
from api_pilot.services.ai_generator import sanitize_ungrounded_error_assertions
from api_pilot.services.auth_service import create_access_token, ensure_initial_admin
from api_pilot.services.scheduler_service import create_schedule, trigger_schedule_now


def _start_probe_server() -> tuple[str, list[str], uvicorn.Server, threading.Thread]:
    hits: list[str] = []
    srv = FastAPI()

    @srv.get("/ping")
    def ping() -> dict[str, Any]:
        hits.append("ping")
        return {"code": 0, "ok": True}

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    server = uvicorn.Server(uvicorn.Config(srv, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        try:
            if httpx.get(f"{base_url}/ping", timeout=1.0).status_code == 200:
                hits.clear()
                break
        except httpx.HTTPError:
            time.sleep(0.05)
    return base_url, hits, server, thread


@pytest.fixture(scope="module")
def probe_server() -> Iterator[tuple[str, list[str]]]:
    base_url, hits, server, thread = _start_probe_server()
    try:
        yield base_url, hits
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)


@pytest.fixture
def m4_env(tmp_path: Path) -> Iterator[tuple[Settings, sessionmaker[Session], Engine]]:
    db_file = tmp_path / "m4.db"
    engine = create_db_engine(f"sqlite:///{db_file}")
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)
    settings = Settings(
        database_url=f"sqlite:///{db_file}",
        runs_dir=str(tmp_path / "runs"),
        cases_dir=str(tmp_path / "cases"),
        backups_dir=str(tmp_path / "backups"),
        llm_mode="mock",
        auth_enabled=True,
        apipilot_secret_key="m4-test-secret-key-at-least-32-bytes-long",
        allow_private_network_urls=True,
        run_dispatch_mode="embedded",
    )
    yield settings, factory, engine
    engine.dispose()


@pytest.fixture
async def m4_client(
    m4_env: tuple[Settings, sessionmaker[Session], Engine],
) -> AsyncIterator[httpx.AsyncClient]:
    from api_pilot.main import app

    settings, factory, _engine = m4_env

    def _override_db() -> Iterator[Session]:
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: settings
    try:
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://test",
        ) as ac:
            yield ac
    finally:
        app.dependency_overrides.clear()
        get_settings.cache_clear()


async def test_ai_review_gate_batch_review_webhook_and_trial_auto_approve(
    m4_client: httpx.AsyncClient,
    m4_env: tuple[Settings, sessionmaker[Session], Engine],
    probe_server: tuple[str, list[str]],
) -> None:
    """验证 AI 草稿门禁、自动化入口拦截、批量审批 RBAC 与试运行自动晋升。"""
    settings, factory, _engine = m4_env
    base_url, hits = probe_server
    hits.clear()

    with factory() as db:
        admin = ensure_initial_admin(db, settings=settings)
        admin_tok, _ttl = create_access_token(admin, settings=settings)
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}

    # 创建一个只读 viewer 用户验证 batch-review 越权拦截
    viewer_resp = await m4_client.post(
        "/api/v1/users",
        headers=admin_hdr,
        json={"username": "viewer_m4", "password": "ViewerPass!2026"},
    )
    assert viewer_resp.status_code == 201
    viewer_id = viewer_resp.json()["id"]
    viewer_login = await m4_client.post(
        "/api/v1/auth/login",
        json={"username": "viewer_m4", "password": "ViewerPass!2026"},
    )
    viewer_hdr = {"Authorization": f"Bearer {viewer_login.json()['access_token']}"}

    proj = (
        await m4_client.post(
            "/api/v1/projects",
            headers=admin_hdr,
            json={"name": "ReviewGateProj", "auto_approve_on_trial_pass": True},
        )
    ).json()
    pid = proj["id"]
    assert proj["auto_approve_on_trial_pass"] is True

    await m4_client.post(
        f"/api/v1/projects/{pid}/members",
        headers=admin_hdr,
        json={"user_id": viewer_id, "role": "viewer"},
    )
    env_id = (
        await m4_client.post(
            f"/api/v1/projects/{pid}/environments",
            headers=admin_hdr,
            json={"name": "probe", "base_url": base_url},
        )
    ).json()["id"]

    # 导入 OpenAPI 并触发 AI 生成 -> 默认全部为 draft
    openapi_doc = {
        "openapi": "3.0.3",
        "info": {"title": "Probe", "version": "1.0"},
        "paths": {"/ping": {"get": {"responses": {"200": {"description": "ok"}}}}},
    }
    imp = (
        await m4_client.post(
            f"/api/v1/projects/{pid}/openapi/import",
            headers=admin_hdr,
            files={"file": ("probe.json", json.dumps(openapi_doc).encode(), "application/json")},
        )
    ).json()
    ep_id = imp["endpoints"][0]["id"]

    gen_resp = await m4_client.post(
        f"/api/v1/endpoints/{ep_id}/generate-cases",
        headers=admin_hdr,
        json={"strategies": ["positive"], "save": True},
    )
    assert gen_resp.status_code == 200
    draft_case = gen_resp.json()["cases"][0]
    assert draft_case["review_status"] == "draft"
    # 确保生成的请求打到 /ping
    await m4_client.put(
        f"/api/v1/cases/{draft_case['id']}",
        headers=admin_hdr,
        json={
            "request": {"method": "GET", "path": "/ping"},
            "assertions": [{"type": "status_code", "target": "", "expected": 200}],
        },
    )

    manual_case = (
        await m4_client.post(
            f"/api/v1/projects/{pid}/cases",
            headers=admin_hdr,
            json={
                "name": "手工已审核用例",
                "case_type": "positive",
                "request": {"method": "GET", "path": "/ping"},
                "assertions": [{"type": "status_code", "target": "", "expected": 200}],
            },
        )
    ).json()
    assert manual_case["review_status"] == "approved"

    draft_list = (
        await m4_client.get(f"/api/v1/projects/{pid}/cases?review_status=draft", headers=admin_hdr)
    ).json()
    assert len(draft_list) == 1

    # 1) Webhook 触发：仅执行 approved，draft 自动跳过（未向 /ping 发起第 2 次请求）
    suite_id = (
        await m4_client.post(
            f"/api/v1/projects/{pid}/suites",
            headers=admin_hdr,
            json={"name": "Gate Suite", "case_ids": [draft_case["id"], manual_case["id"]]},
        )
    ).json()["id"]

    wh_resp = await m4_client.post(
        "/api/v1/webhooks/trigger",
        headers=admin_hdr,
        json={"suite_id": suite_id, "env_id": env_id, "wait": True},
    )
    assert wh_resp.status_code == 200
    wh_data = wh_resp.json()
    assert wh_data["passed"] == 1
    assert wh_data["skipped"] == 1
    assert len(hits) == 1

    # 2) 定时回归触发同样拦截 draft
    with factory() as db:
        sched = create_schedule(
            db,
            project_id=pid,
            name="Nightly",
            suite_id=suite_id,
            env_id=env_id,
            cron_expr="0 3 * * *",
            settings=settings,
        )
        sched_run = trigger_schedule_now(db, sched.id, settings=settings)
    for _ in range(100):
        sr = (await m4_client.get(f"/api/v1/runs/{sched_run.id}", headers=admin_hdr)).json()
        if sr["status"] in {"completed", "failed"}:
            break
        await asyncio.sleep(0.1)
    assert sr["passed"] == 1 and sr["skipped"] == 1

    # 3) viewer 调 batch-review 被 403 拦截
    forbidden = await m4_client.post(
        f"/api/v1/projects/{pid}/cases/batch-review",
        headers=viewer_hdr,
        json={"case_ids": [draft_case["id"]], "review_status": "approved"},
    )
    assert forbidden.status_code == 403

    # 4) 手动含草稿试运行（include_draft=True）：通过后因 auto_approve_on_trial_pass 自动晋升
    trial_run = (
        await m4_client.post(
            f"/api/v1/suites/{suite_id}/run",
            headers=admin_hdr,
            json={"env_id": env_id, "include_draft": True},
        )
    ).json()
    for _ in range(100):
        tr = (await m4_client.get(f"/api/v1/runs/{trial_run['run_id']}", headers=admin_hdr)).json()
        if tr["status"] in {"completed", "failed"}:
            break
        await asyncio.sleep(0.1)
    assert tr["passed"] == 2 and tr["skipped"] == 0

    with factory() as db:
        promoted = db.get(TestCase, draft_case["id"])
        assert promoted is not None and promoted.review_status == "approved"
        auto_audit = (
            db.query(AuditLog)
            .filter_by(project_id=pid, action="case.auto_approve_trial")
            .first()
        )
        assert auto_audit is not None

    # 5) 批量驳回后再批量批准
    rej_resp = await m4_client.post(
        f"/api/v1/projects/{pid}/cases/batch-review",
        headers=admin_hdr,
        json={"case_ids": [draft_case["id"]], "review_status": "rejected", "comment": "需人工复核"},
    )
    assert rej_resp.status_code == 200
    assert rej_resp.json()["updated"] == 1
    app_resp = await m4_client.post(
        f"/api/v1/projects/{pid}/cases/batch-review",
        headers=admin_hdr,
        json={"case_ids": [draft_case["id"]], "review_status": "approved"},
    )
    assert app_resp.status_code == 200
    with factory() as db:
        assert (
            db.query(AuditLog).filter_by(project_id=pid, action="case.batch_review").count() == 2
        )


def test_anti_hallucination_strips_ungrounded_error_assertions() -> None:
    """验证未声明 4xx Schema 属性时自动清洗臆测错误体断言，已声明属性则保留。"""
    spec = TestCaseSpec(
        case_code="TC_ERR_001",
        module="图书管理",
        name="添加图书-未携带token",
        case_type="security",
        priority="P0",
        preconditions=["未登录"],
        steps=["发送未授权请求"],
        test_data={"headers": {}, "query": {}, "json_body": None},
        expected_result="返回 401",
        request=RequestSpec(method="POST", path="/books/v1"),
        assertions=[
            AssertionRule(type="status_code", target="", expected=401),
            AssertionRule(type="jsonpath_eq", target="$.status", expected="fail"),
            AssertionRule(type="jsonpath_exists", target="$.message", expected=True),
            AssertionRule(type="body_not_contains", target="", expected="Traceback"),
        ],
    )
    ep_undoc = ApiEndpoint(
        project_id=1,
        method="POST",
        path="/books/v1",
        request_schema={},
        response_schema={"type": "object", "properties": {"id": {"type": "integer"}}},
    )
    cleaned_undoc = sanitize_ungrounded_error_assertions([spec], ep_undoc)
    assert [a.type for a in cleaned_undoc[0].assertions] == ["status_code", "body_not_contains"]

    ep_doc = ApiEndpoint(
        project_id=1,
        method="POST",
        path="/books/v1",
        request_schema={},
        response_schema={
            "error_responses": {
                "401": {
                    "type": "object",
                    "properties": {"status": {"type": "string"}, "message": {"type": "string"}},
                }
            }
        },
    )
    cleaned_doc = sanitize_ungrounded_error_assertions([spec], ep_doc)
    assert len(cleaned_doc[0].assertions) == 4


def test_eval_llm_golden_benchmark_cli_mock(tmp_path: Path, capsys: object) -> None:
    """验证 api-pilot eval-llm 黄金评测套件在 mock 模式下可完整跑通并输出评分卡。"""
    out_file = tmp_path / "reports" / "eval.json"
    rc = cli.main(
        [
            "eval-llm",
            "--llm-mode",
            "mock",
            "--min-score",
            "0.8",
            "--report-out",
            str(out_file),
        ]
    )
    assert rc == 0
    assert out_file.is_file()
    report = json.loads(out_file.read_text(encoding="utf-8"))
    assert report["schema_first_pass_rate"] == 1.0
    assert report["schema_final_pass_rate"] == 1.0
    assert report["positive_pass_rate"] == 1.0
    assert report["seeded_defect_detection_rate"] == 1.0
    assert report["real_bug_diagnosis_rate"] == 1.0
    assert report["overall_score"] >= 0.8
