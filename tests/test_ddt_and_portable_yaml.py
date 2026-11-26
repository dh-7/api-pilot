"""Tests for YAML DDT parameterization and portable YAML import/export for envs, suites, bundles."""

from __future__ import annotations

import asyncio
import socket
import sqlite3
import threading
import time
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
import yaml
from httpx import ASGITransport
from sqlalchemy import Engine, inspect
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, get_db, init_db
from api_pilot.main import app
from target_app.main import app as target_app
from target_app.main import reset_state as reset_target_state


@pytest.fixture
def db_engine(tmp_path: Path) -> Iterator[Engine]:
    """Create an isolated file-backed SQLite engine in tmp_path."""
    db_file = tmp_path / "test_ddt_portable.db"
    test_engine = create_db_engine(f"sqlite:///{db_file}")
    init_db(test_engine)
    yield test_engine
    test_engine.dispose()


@pytest.fixture
async def client(
    db_engine: Engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> AsyncIterator[httpx.AsyncClient]:
    """Provide an AsyncClient wired to isolated DB, RUNS_DIR, CASES_DIR, and mock LLM."""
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
        bind=db_engine,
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
        return Settings(
            runs_dir=str(runs_dir),
            cases_dir=str(cases_dir),
            llm_mode="mock",
        )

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
    """Start target_app on a free local port in a background thread."""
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
    assert server.started

    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
        sock.close()
        reset_target_state()


async def _poll_run(client: httpx.AsyncClient, run_id: int) -> dict[str, Any]:
    detail: dict[str, Any] = {}
    for _ in range(150):
        detail = (await client.get(f"/api/v1/runs/{run_id}")).json()
        if detail["status"] in {"completed", "failed"}:
            return detail
        await asyncio.sleep(0.1)
    return detail


async def test_ddt_data_file_and_inline_parameters_execution_and_security(
    client: httpx.AsyncClient,
    live_target_base_url: str,
    tmp_path: Path,
) -> None:
    """Verify data_file + inline parameters expansion, dynamic assertions, and path guards."""
    proj = (await client.post("/api/v1/projects", json={"name": "DDT Project"})).json()
    pid = proj["id"]
    env = (
        await client.post(
            f"/api/v1/projects/{pid}/environments",
            json={"name": "local", "base_url": live_target_base_url, "global_vars": {}},
        )
    ).json()

    # Path traversal & invalid extension rejected
    bad_case = await client.post(
        f"/api/v1/projects/{pid}/cases",
        json={
            "name": "Bad data_file traversal",
            "case_type": "negative",
            "data_file": "../secret.yaml",
            "request": {"method": "GET", "path": "/health"},
        },
    )
    assert bad_case.status_code == 422

    bad_put_df = await client.put(
        f"/api/v1/projects/{pid}/data-files/bad.txt",
        json={"rows": [{"a": 1}]},
    )
    assert bad_put_df.status_code == 400

    # Save valid DDT data file
    df_resp = await client.put(
        f"/api/v1/projects/{pid}/data-files/orders_ddt.yaml",
        json={
            "rows": [
                {"row_name": "正常下单1件", "product_id": 1, "quantity": 1, "expected_status": 201},
                {"row_name": "零数量缺陷", "product_id": 1, "quantity": 0, "expected_status": 400},
            ]
        },
    )
    assert df_resp.status_code == 200
    assert df_resp.json()["row_count"] == 2
    assert (tmp_path / "cases" / f"project_{pid}" / "data" / "orders_ddt.yaml").is_file()

    listed_df = (await client.get(f"/api/v1/projects/{pid}/data-files")).json()
    assert len(listed_df) == 1
    assert listed_df[0]["filename"] == "orders_ddt.yaml"

    # Build chained cases: register -> login -> parameterized order
    reg_case = (
        await client.post(
            f"/api/v1/projects/{pid}/cases",
            json={
                "case_code": "TC_AUTH_REG",
                "module": "auth",
                "name": "注册用户",
                "case_type": "positive",
                "request": {
                    "method": "POST",
                    "path": "/auth/register",
                    "json_body": {
                        "username": "ddt_{{$random_str}}",
                        "email": "{{$random_email}}",
                        "password": "Password123!",
                    },
                },
                "extract": [{"var_name": "reg_user", "jsonpath": "$.data.username"}],
                "assertions": [{"type": "status_code", "target": "", "expected": 201}],
            },
        )
    ).json()

    login_case = (
        await client.post(
            f"/api/v1/projects/{pid}/cases",
            json={
                "case_code": "TC_AUTH_LOGIN",
                "module": "auth",
                "name": "登录鉴权",
                "case_type": "positive",
                "request": {
                    "method": "POST",
                    "path": "/auth/login",
                    "json_body": {"username": "{{reg_user}}", "password": "Password123!"},
                },
                "extract": [{"var_name": "auth_token", "jsonpath": "$.data.access_token"}],
                "assertions": [{"type": "status_code", "target": "", "expected": 200}],
            },
        )
    ).json()

    ddt_case = (
        await client.post(
            f"/api/v1/projects/{pid}/cases",
            json={
                "case_code": "TC_ORDER_DDT",
                "module": "orders",
                "name": "参数化创建订单",
                "case_type": "positive",
                "data_file": "data/orders_ddt.yaml",
                "parameters": [
                    {
                        "row_name": "内联行2件",
                        "product_id": 1,
                        "quantity": 2,
                        "expected_status": 201,
                    }
                ],
                "request": {
                    "method": "POST",
                    "path": "/orders",
                    "headers": {"Authorization": "Bearer {{auth_token}}"},
                    "json_body": {
                        "product_id": "{{product_id}}",
                        "quantity": "{{quantity}}",
                    },
                },
                "assertions": [
                    {"type": "status_code", "target": "", "expected": "{{expected_status}}"},
                ],
            },
        )
    ).json()

    suite = (
        await client.post(
            f"/api/v1/projects/{pid}/suites",
            json={
                "name": "DDT Order Suite",
                "case_ids": [reg_case["id"], login_case["id"], ddt_case["id"]],
            },
        )
    ).json()

    run_resp = await client.post(
        f"/api/v1/suites/{suite['id']}/run",
        json={"env_id": env["id"]},
    )
    assert run_resp.status_code == 202
    detail = await _poll_run(client, run_resp.json()["run_id"])
    assert detail["status"] == "completed"
    # 1 (reg) + 1 (login) + 2 (data_file) + 1 (inline parameter) = 5 executions
    assert detail["total"] == 5
    assert detail["passed"] == 4
    assert detail["failed"] == 1
    names = [item["case_name"] for item in detail["case_results"]]
    assert "参数化创建订单 [正常下单1件]" in names
    assert "参数化创建订单 [零数量缺陷]" in names
    assert "参数化创建订单 [内联行2件]" in names

    # Missing data_file returns 400 when scheduling run
    missing_df_case = (
        await client.post(
            f"/api/v1/projects/{pid}/cases",
            json={
                "name": "Missing df",
                "case_type": "positive",
                "data_file": "data/nonexistent.yaml",
                "request": {"method": "GET", "path": "/health"},
            },
        )
    ).json()
    bad_suite = (
        await client.post(
            f"/api/v1/projects/{pid}/suites",
            json={"name": "Bad DF Suite", "case_ids": [missing_df_case["id"]]},
        )
    ).json()
    bad_run = await client.post(
        f"/api/v1/suites/{bad_suite['id']}/run",
        json={"env_id": env["id"]},
    )
    assert bad_run.status_code == 400

    # Delete data file
    del_df = await client.delete(f"/api/v1/projects/{pid}/data-files/orders_ddt.yaml")
    assert del_df.status_code == 200
    after_del = await client.get(f"/api/v1/projects/{pid}/data-files/orders_ddt.yaml")
    assert after_del.status_code == 404


async def test_portable_env_suite_and_project_bundle_yaml_roundtrip(
    client: httpx.AsyncClient,
    live_target_base_url: str,
    tmp_path: Path,
) -> None:
    """Verify env/suite YAML sync, secret masking, and full project bundle migration."""
    proj = (
        await client.post(
            "/api/v1/projects",
            json={"name": "Source Portable Project", "description": "Bundle source"},
        )
    ).json()
    pid = proj["id"]

    await client.post(
        f"/api/v1/projects/{pid}/environments",
        json={
            "name": "staging",
            "base_url": live_target_base_url,
            "global_vars": {"api_key": "secret-1234", "region": "cn-east"},
        },
    )
    env_yaml_file = tmp_path / "cases" / f"project_{pid}" / "environments.yaml"
    assert env_yaml_file.is_file()

    # Mask secrets export vs raw export
    masked_resp = await client.get(
        f"/api/v1/projects/{pid}/environments/export-yaml",
        params={"mask_secrets": "true"},
    )
    assert masked_resp.status_code == 200
    masked_doc = yaml.safe_load(masked_resp.text)
    assert masked_doc["environments"][0]["global_vars"]["api_key"] == "***"
    assert masked_doc["environments"][0]["global_vars"]["region"] == "cn-east"

    # Add DDT data file + parameterized case + suite
    await client.put(
        f"/api/v1/projects/{pid}/data-files/health_rows.yaml",
        json={"rows": [{"row_name": "探活1", "expected_code": 200}]},
    )
    health_case = (
        await client.post(
            f"/api/v1/projects/{pid}/cases",
            json={
                "case_code": "TC_HEALTH_001",
                "module": "system",
                "name": "健康检查",
                "case_type": "positive",
                "data_file": "data/health_rows.yaml",
                "request": {"method": "GET", "path": "/health"},
                "assertions": [
                    {"type": "status_code", "target": "", "expected": "{{expected_code}}"}
                ],
            },
        )
    ).json()
    await client.post(
        f"/api/v1/projects/{pid}/suites",
        json={"name": "Smoke Portable Suite", "case_ids": [health_case["id"]]},
    )
    suites_yaml_file = tmp_path / "cases" / f"project_{pid}" / "suites.yaml"
    assert suites_yaml_file.is_file()
    suites_doc = yaml.safe_load(suites_yaml_file.read_text(encoding="utf-8"))
    assert suites_doc["suites"][0]["case_codes"] == ["TC_HEALTH_001"]

    # Upsert environments via YAML import
    env_import = await client.post(
        f"/api/v1/projects/{pid}/environments/import-yaml",
        files={
            "file": (
                "envs.yaml",
                yaml.safe_dump(
                    {
                        "environments": [
                            {
                                "name": "staging",
                                "base_url": live_target_base_url,
                                "global_vars": {"api_key": "updated-key", "region": "cn-north"},
                            },
                            {
                                "name": "qa",
                                "base_url": live_target_base_url,
                                "global_vars": {},
                            },
                        ]
                    },
                    allow_unicode=True,
                ).encode("utf-8"),
                "text/yaml",
            )
        },
    )
    assert env_import.status_code == 201
    assert env_import.json()["updated"] == 1
    assert env_import.json()["created"] == 1

    # Export full portable bundle & import into a brand-new project
    bundle_resp = await client.get(f"/api/v1/projects/{pid}/export-bundle")
    assert bundle_resp.status_code == 200
    bundle_doc = yaml.safe_load(bundle_resp.text)
    assert bundle_doc["project"]["name"] == "Source Portable Project"
    assert len(bundle_doc["data_files"]) == 1
    assert bundle_doc["suites"][0]["case_codes"] == ["TC_HEALTH_001"]

    import_bundle_resp = await client.post(
        "/api/v1/projects/import-bundle",
        files={"file": ("project_bundle.yaml", bundle_resp.content, "text/yaml")},
    )
    assert import_bundle_resp.status_code == 201
    imp_summary = import_bundle_resp.json()
    new_pid = imp_summary["project_id"]
    assert new_pid != pid
    assert imp_summary["environments_imported"] == 2
    assert imp_summary["data_files_imported"] == 1
    assert imp_summary["cases_imported"] == 1
    assert imp_summary["suites_imported"] == 1

    # Run the imported suite in the new project (case_ids were remapped automatically!)
    new_envs = (await client.get(f"/api/v1/projects/{new_pid}/environments")).json()
    new_suites = (await client.get(f"/api/v1/projects/{new_pid}/suites")).json()
    run_resp = await client.post(
        f"/api/v1/suites/{new_suites[0]['id']}/run",
        json={"env_id": new_envs[0]["id"]},
    )
    assert run_resp.status_code == 202
    detail = await _poll_run(client, run_resp.json()["run_id"])
    assert detail["status"] == "completed"
    assert detail["passed"] == 1
    assert detail["total"] == 1

    # Invalid suite import referencing unknown case_code -> 400
    bad_suite_import = await client.post(
        f"/api/v1/projects/{new_pid}/suites/import-yaml",
        files={
            "file": (
                "suites.yaml",
                b"suites:\n  - name: Broken\n    case_codes: [NO_SUCH_CODE]\n",
                "text/yaml",
            )
        },
    )
    assert bad_suite_import.status_code == 400


def test_init_db_migrates_ddt_columns_on_legacy_sqlite(tmp_path: Path) -> None:
    """Verify init_db backfills parameters and data_file on existing SQLite tables."""
    db_file = tmp_path / "legacy_ddt.db"
    conn = sqlite3.connect(db_file)
    conn.execute("CREATE TABLE projects (id INTEGER PRIMARY KEY, name VARCHAR(100) NOT NULL)")
    conn.execute(
        """
        CREATE TABLE test_cases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project_id INTEGER NOT NULL,
            endpoint_id INTEGER,
            case_code VARCHAR(64) NOT NULL DEFAULT '',
            module VARCHAR(100) NOT NULL DEFAULT 'default',
            name VARCHAR(255) NOT NULL,
            case_type VARCHAR(32) NOT NULL DEFAULT 'positive',
            priority VARCHAR(16) NOT NULL DEFAULT 'P1',
            preconditions JSON NOT NULL DEFAULT '[]',
            steps JSON NOT NULL DEFAULT '[]',
            test_data JSON NOT NULL DEFAULT '{}',
            expected_result TEXT NOT NULL DEFAULT '',
            yaml_path VARCHAR(500),
            request_data JSON NOT NULL DEFAULT '{}',
            extract_rules JSON NOT NULL DEFAULT '[]',
            assertions JSON NOT NULL DEFAULT '[]',
            is_ai_generated BOOLEAN NOT NULL DEFAULT 0,
            updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    conn.commit()
    conn.close()

    eng = create_db_engine(f"sqlite:///{db_file}")
    try:
        init_db(eng)
        cols = {col["name"] for col in inspect(eng).get_columns("test_cases")}
        assert {"parameters", "data_file"}.issubset(cols)
    finally:
        eng.dispose()
