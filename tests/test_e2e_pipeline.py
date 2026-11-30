"""End-to-end offline pipeline smoke tests for T07."""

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
from httpx import ASGITransport
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, get_db, init_db
from api_pilot.main import app
from target_app.main import app as target_app
from target_app.main import reset_state as reset_target_state


@pytest.fixture
def e2e_db_engine(tmp_path: Path) -> Iterator[Engine]:
    """Create an isolated file-backed SQLite engine in tmp_path."""
    db_file = tmp_path / "e2e_api_pilot.db"
    test_engine = create_db_engine(f"sqlite:///{db_file}")
    init_db(test_engine)
    yield test_engine
    test_engine.dispose()


@pytest.fixture
async def e2e_client(
    e2e_db_engine: Engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> AsyncIterator[httpx.AsyncClient]:
    """Provide an AsyncClient wired to isolated DB, cwd, tmp_path RUNS_DIR, and mock LLM."""
    runs_dir = tmp_path / "runs"
    cases_dir = tmp_path / "cases"
    isolated_cwd = tmp_path / "cwd"
    isolated_cwd.mkdir(parents=True, exist_ok=True)
    monkeypatch.chdir(isolated_cwd)
    monkeypatch.setenv("RUNS_DIR", str(runs_dir))
    monkeypatch.setenv("CASES_DIR", str(cases_dir))
    monkeypatch.setenv("LLM_MODE", "mock")
    get_settings.cache_clear()

    testing_session_local = sessionmaker(
        bind=e2e_db_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )

    def _override_get_db() -> Iterator[Session]:
        db = testing_session_local()
        try:
            yield db
        finally:
            db.close()

    def _override_get_settings() -> Settings:
        return Settings(runs_dir=str(runs_dir), cases_dir=str(cases_dir), llm_mode="mock")

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_settings] = _override_get_settings
    try:
        transport = ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as async_client:
            yield async_client
    finally:
        app.dependency_overrides.clear()
        get_settings.cache_clear()


@pytest.fixture
def live_target_base_url() -> Iterator[str]:
    """Start target_app on a free local port in a background thread for subprocess runs."""
    reset_target_state()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]

    config = uvicorn.Config(target_app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()

    deadline = time.monotonic() + 5.0
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    assert server.started, "target_app uvicorn server failed to start in time"

    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
        sock.close()
        reset_target_state()


async def test_e2e_full_offline_pipeline(
    e2e_client: httpx.AsyncClient,
    live_target_base_url: str,
    tmp_path: Path,
) -> None:
    """Exercise the complete ApiPilot workflow end-to-end strictly via REST APIs."""
    repo_root = Path(__file__).resolve().parent.parent
    repo_runs_dir = repo_root / "runs"
    repo_db_file = repo_root / "api_pilot.db"
    repo_runs_before = set(repo_runs_dir.iterdir()) if repo_runs_dir.exists() else None
    repo_db_mtime_before = repo_db_file.stat().st_mtime_ns if repo_db_file.exists() else None

    # 1) Health check
    health_resp = await e2e_client.get("/health")
    assert health_resp.status_code == 200
    health_data = health_resp.json()
    assert health_data["status"] == "ok"
    assert health_data["llm_mode"] == "mock"

    # 2) Create project and environment pointing to live local target_app
    project_resp = await e2e_client.post(
        "/api/v1/projects",
        json={"name": "E2E E-Commerce Pilot", "description": "Full offline E2E smoke test"},
    )
    assert project_resp.status_code == 201
    project_id = project_resp.json()["id"]

    env_resp = await e2e_client.post(
        f"/api/v1/projects/{project_id}/environments",
        json={
            "name": "local-target-app",
            "base_url": live_target_base_url,
            "global_vars": {"e2e_tag": "mvp-phase1"},
        },
    )
    assert env_resp.status_code == 201
    env_id = env_resp.json()["id"]
    assert env_resp.json()["base_url"] == live_target_base_url

    # 3) Create default LLM config, verify API key masking, and test connectivity
    llm_resp = await e2e_client.post(
        "/api/v1/llm-configs",
        json={
            "name": "DeepSeek E2E Default",
            "provider": "deepseek",
            "base_url": "https://api.deepseek.com/v1",
            "api_key": "sk-deepseek-e2e-secret-9876",
            "model": "deepseek-chat",
            "is_default": True,
        },
    )
    assert llm_resp.status_code == 201
    llm_data = llm_resp.json()
    llm_config_id = llm_data["id"]
    assert llm_data["is_default"] is True
    assert llm_data["api_key_masked"] == "sk-****9876"
    assert "api_key" not in llm_data

    llm_test_resp = await e2e_client.post(f"/api/v1/llm-configs/{llm_config_id}/test")
    assert llm_test_resp.status_code == 200
    llm_test_data = llm_test_resp.json()
    assert llm_test_data["ok"] is True
    assert llm_test_data["mode"] == "mock"

    # 4) Export target_app OpenAPI 3.x JSON, import via multipart/form-data, and verify assets
    openapi_bytes = json.dumps(target_app.openapi(), ensure_ascii=False).encode("utf-8")
    import_resp = await e2e_client.post(
        f"/api/v1/projects/{project_id}/openapi/import",
        files={"file": ("target_openapi.json", openapi_bytes, "application/json")},
    )
    assert import_resp.status_code == 200
    import_data = import_resp.json()
    assert import_data["project_id"] == project_id
    assert import_data["total"] == 8
    assert import_data["created"] == 8
    assert import_data["updated"] == 0

    endpoints_resp = await e2e_client.get(f"/api/v1/projects/{project_id}/endpoints")
    assert endpoints_resp.status_code == 200
    endpoints_by_key = {(ep["method"], ep["path"]): ep for ep in endpoints_resp.json()}

    core_endpoint_keys = [
        ("POST", "/auth/register"),
        ("POST", "/auth/login"),
        ("GET", "/products"),
        ("POST", "/orders"),
        ("GET", "/orders"),
        ("GET", "/orders/{order_id}"),
    ]
    for key in core_endpoint_keys:
        assert key in endpoints_by_key, f"Missing imported endpoint: {key}"

    # 5) Generate AI test cases for core endpoints and persist them
    cases_by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
    for method, path in core_endpoint_keys:
        endpoint_id = endpoints_by_key[(method, path)]["id"]
        gen_resp = await e2e_client.post(
            f"/api/v1/endpoints/{endpoint_id}/generate-cases",
            json={
                "strategies": ["positive", "boundary", "negative", "security"],
                "llm_config_id": llm_config_id,
                "save": True,
            },
        )
        assert gen_resp.status_code == 200
        gen_data = gen_resp.json()
        assert gen_data["saved"] is True
        assert gen_data["llm_mode"] == "mock"
        assert gen_data["total"] == 4
        for case_item in gen_data["cases"]:
            assert case_item["is_ai_generated"] is True
            cases_by_key[(method, path, case_item["case_type"])] = case_item

    listed_cases_resp = await e2e_client.get(f"/api/v1/projects/{project_id}/cases")
    assert listed_cases_resp.status_code == 200
    assert len(listed_cases_resp.json()) == len(core_endpoint_keys) * 4

    # 6) Compose ordered suite: positive chain first, followed by deliberate defect probes
    ordered_keys = [
        ("POST", "/auth/register", "positive"),
        ("POST", "/auth/login", "positive"),
        ("GET", "/products", "positive"),
        ("POST", "/orders", "positive"),
        ("GET", "/orders/{order_id}", "positive"),
        ("GET", "/orders", "positive"),
        ("POST", "/orders", "boundary"),  # Defect #1: quantity == 0
        ("POST", "/orders", "negative"),  # Defect #1: quantity == -2
        ("GET", "/orders", "security"),   # Defect #2: horizontal IDOR user_id=999
    ]
    ordered_case_ids = [cases_by_key[key]["id"] for key in ordered_keys]

    suite_resp = await e2e_client.post(
        f"/api/v1/projects/{project_id}/suites",
        json={"name": "E2E 电商全链路与缺陷探测集", "case_ids": ordered_case_ids},
    )
    assert suite_resp.status_code == 201
    suite_id = suite_resp.json()["id"]
    assert suite_resp.json()["case_ids"] == ordered_case_ids

    # 7) Trigger async Pytest subprocess execution and poll until completion
    run_resp = await e2e_client.post(
        f"/api/v1/suites/{suite_id}/run",
        json={"env_id": env_id},
    )
    assert run_resp.status_code == 202
    run_init = run_resp.json()
    run_id = run_init["run_id"]
    assert run_init["status"] == "pending"

    run_detail: dict[str, Any] = {}
    for _ in range(150):
        poll_resp = await e2e_client.get(f"/api/v1/runs/{run_id}")
        assert poll_resp.status_code == 200
        run_detail = poll_resp.json()
        if run_detail["status"] in {"completed", "failed"}:
            break
        await asyncio.sleep(0.1)

    assert run_detail["status"] == "completed"

    # 8) Verify mixed pass/fail counts, variable chaining, and request/response snapshots
    assert run_detail["passed"] >= 1
    assert run_detail["failed"] >= 1
    assert run_detail["passed"] == 6
    assert run_detail["failed"] == 3
    assert run_detail["total"] == run_detail["passed"] + run_detail["failed"] == 9
    assert run_detail["started_at"] is not None
    assert run_detail["finished_at"] is not None

    case_results = run_detail["case_results"]
    assert len(case_results) == 9
    assert [cr["case_id"] for cr in case_results] == ordered_case_ids
    assert [cr["status"] for cr in case_results] == [
        "passed",
        "passed",
        "passed",
        "passed",
        "passed",
        "passed",
        "failed",
        "failed",
        "failed",
    ]

    reg_res, login_res, products_res, order_res, order_detail_res, order_list_res = case_results[:6]
    zero_qty_res, neg_qty_res, idor_res = case_results[6:]

    # Variable extraction & substitution across positive chain
    registered_username = reg_res["actual_response"]["json"]["data"]["username"]
    assert reg_res["actual_request"]["json_body"]["username"] == registered_username
    assert registered_username.startswith("user_")
    assert "@" in reg_res["actual_request"]["json_body"]["email"]
    assert reg_res["actual_response"]["status_code"] == 201

    assert login_res["actual_request"]["json_body"]["username"] == registered_username
    assert login_res["actual_response"]["status_code"] == 200
    auth_token = login_res["actual_response"]["json"]["data"]["access_token"]
    assert isinstance(auth_token, str) and auth_token.startswith("eyJ")

    assert products_res["actual_response"]["status_code"] == 200
    assert products_res["actual_response"]["json"]["data"]["total"] >= 1

    expected_masked_auth = f"Bearer {auth_token[:3]}****{auth_token[-4:]}"
    assert order_res["actual_request"]["headers"]["Authorization"] == expected_masked_auth
    assert auth_token not in order_res["actual_request"]["headers"]["Authorization"]
    assert order_res["actual_response"]["status_code"] == 201
    created_order_id = order_res["actual_response"]["json"]["data"]["id"]
    assert isinstance(created_order_id, int)

    assert order_detail_res["actual_request"]["path"] == f"/orders/{created_order_id}"
    assert order_detail_res["actual_request"]["headers"]["Authorization"] == expected_masked_auth
    assert order_detail_res["actual_response"]["status_code"] == 200
    assert order_detail_res["actual_response"]["json"]["data"]["id"] == created_order_id

    assert order_list_res["actual_request"]["headers"]["Authorization"] == expected_masked_auth
    assert order_list_res["actual_response"]["status_code"] == 200
    assert order_list_res["actual_response"]["json"]["data"]["total"] >= 1

    # Snapshot integrity on deliberate defect hits
    assert zero_qty_res["actual_request"]["json_body"]["quantity"] == 0
    assert zero_qty_res["actual_response"]["status_code"] == 201
    assert zero_qty_res["assertion_results"][0]["passed"] is False
    assert zero_qty_res["error_msg"]

    assert neg_qty_res["actual_request"]["json_body"]["quantity"] == -2
    assert neg_qty_res["actual_response"]["status_code"] == 201
    assert neg_qty_res["assertion_results"][0]["passed"] is False
    assert neg_qty_res["error_msg"]

    assert idor_res["actual_request"]["query"] == {"user_id": 999}
    assert idor_res["actual_response"]["status_code"] == 200
    assert idor_res["assertion_results"][0]["passed"] is False
    assert idor_res["error_msg"]

    run_artifacts = tmp_path / "runs" / str(run_id)
    assert (run_artifacts / "input.json").is_file()
    assert (run_artifacts / "result.json").is_file()

    # 9) Diagnose failed case results and verify persistence + historical runs API
    failed_results = [cr for cr in case_results if cr["status"] in {"failed", "error"}]
    assert len(failed_results) == 3

    diagnosed_by_id: dict[int, dict[str, Any]] = {}
    for failed_cr in failed_results:
        diag_resp = await e2e_client.post(
            f"/api/v1/case-results/{failed_cr['id']}/diagnose",
            json={"llm_config_id": llm_config_id},
        )
        assert diag_resp.status_code == 200
        diag_data = diag_resp.json()
        assert diag_data["id"] == failed_cr["id"]
        assert diag_data["ai_diagnosis"]

        parsed_diag = json.loads(diag_data["ai_diagnosis"])
        assert parsed_diag["root_cause"]
        assert parsed_diag["evidence"]
        assert parsed_diag["suggestion"]
        diagnosed_by_id[failed_cr["id"]] = parsed_diag

    assert "quantity=0" in diagnosed_by_id[zero_qty_res["id"]]["root_cause"]
    assert "quantity=-2" in diagnosed_by_id[neg_qty_res["id"]]["root_cause"]
    assert "IDOR" in diagnosed_by_id[idor_res["id"]]["root_cause"]

    refreshed_run_resp = await e2e_client.get(f"/api/v1/runs/{run_id}")
    assert refreshed_run_resp.status_code == 200
    refreshed_results = refreshed_run_resp.json()["case_results"]
    for cr in refreshed_results:
        if cr["status"] == "passed":
            assert cr["ai_diagnosis"] is None
        else:
            assert cr["ai_diagnosis"] is not None
            assert json.loads(cr["ai_diagnosis"]) == diagnosed_by_id[cr["id"]]

    runs_history_resp = await e2e_client.get(f"/api/v1/projects/{project_id}/runs")
    assert runs_history_resp.status_code == 200
    runs_history = runs_history_resp.json()
    assert len(runs_history) == 1
    assert runs_history[0]["id"] == run_id
    assert runs_history[0]["suite_id"] == suite_id
    assert runs_history[0]["env_id"] == env_id
    assert runs_history[0]["status"] == "completed"
    assert runs_history[0]["total"] == 9
    assert runs_history[0]["passed"] == 6
    assert runs_history[0]["failed"] == 3

    # Verify zero workspace pollution in isolated cwd and repo root
    assert not (Path.cwd() / "runs").exists()
    assert not (Path.cwd() / "api_pilot.db").exists()
    repo_runs_after = set(repo_runs_dir.iterdir()) if repo_runs_dir.exists() else None
    repo_db_mtime_after = repo_db_file.stat().st_mtime_ns if repo_db_file.exists() else None
    assert repo_runs_after == repo_runs_before
    assert repo_db_mtime_after == repo_db_mtime_before
