"""Phase 14 (ADR-026) REST/HTTP+JSON 接口测试完备性与生产硬化回归测试套件。"""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import os
import threading
import zipfile
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import jwt
import pytest
from alembic.config import Config as AlembicConfig
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy import inspect, select, text
from sqlalchemy.orm import Session, sessionmaker

from alembic import command as alembic_command
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, get_db, init_db
from api_pilot.core.migrations import (
    HEAD_MIGRATION_VERSION,
    get_migration_status,
    sync_schema_migrations_ledger,
)
from api_pilot.core.observability import metrics_registry
from api_pilot.core.redis_coord import InMemoryCoordinator, RedisCoordinator, reset_coordinator
from api_pilot.core.security import (
    create_ssrf_safe_httpx_client,
    resolve_and_pin_host_ips,
)
from api_pilot.engine import test_executor as test_executor_mod
from api_pilot.engine.extractor import evaluate_assertions, extract_variables
from api_pilot.engine.functions import TemplateFunctionError, evaluate_dynamic_function
from api_pilot.engine.test_executor import execute_run
from api_pilot.main import app
from api_pilot.models import CaseResult, MockStub, TestRun, TestSuite
from api_pilot.schemas import TestCaseSpec
from api_pilot.services import oidc_service
from api_pilot.services.ai_repairer import RepairNotAllowedError, validate_no_assertion_weakening
from api_pilot.services.auth_service import ensure_initial_admin
from api_pilot.services.cron_utils import next_run_time, validate_timezone


def _make_settings(tmp_path: Path) -> Settings:
    db_path = (tmp_path / "phase14.db").as_posix()
    return Settings(
        app_env="dev",
        database_url=f"sqlite:///{db_path}",
        llm_mode="mock",
        secret_key="phase14-secret-key-at-least-32-bytes-long",
        auth_enabled=False,
        allow_private_network_urls=True,
        cases_dir=str(tmp_path / "cases"),
        runs_dir=str(tmp_path / "runs"),
    )


def _setup_test_app(
    tmp_path: Path,
) -> tuple[Settings, sessionmaker[Session], TestClient, Any]:
    reset_coordinator()
    metrics_registry.reset()
    reset_coordinator()
    settings = _make_settings(tmp_path)
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    factory = sessionmaker(
        bind=engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    with factory() as db:
        ensure_initial_admin(db, settings=settings)

    def _override_db() -> Iterator[Session]:
        sess = factory()
        try:
            yield sess
        finally:
            sess.close()

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: settings
    client = TestClient(app)
    return settings, factory, client, engine


def test_wp1_v010_to_v011_migration_and_offline_sql(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """验证 V010->V011 增量迁移、server_default 约束以及 Alembic 离线 --sql 双库脚本生成。"""
    repo_root = Path(__file__).resolve().parents[1]
    assert HEAD_MIGRATION_VERSION >= "V011"

    # 1. Alembic 离线 SQLite & PostgreSQL --sql 生成检查（无 NULL 绑定且索引无重复创建）
    for url in (
        f"sqlite:///{(tmp_path / 'offline_v11.db').as_posix()}",
        "postgresql+psycopg://user:pass@localhost:5432/apipilot",
    ):
        cfg = AlembicConfig(str(repo_root / "alembic.ini"))
        cfg.set_main_option("script_location", str(repo_root / "alembic"))
        cfg.set_main_option("sqlalchemy.url", url)
        alembic_command.upgrade(cfg, "head", sql=True)
        ddl_sql = capsys.readouterr().out
        assert "mock_stubs" in ddl_sql
        assert "setup_suite_id" in ddl_sql
        assert "timezone" in ddl_sql
        if url.startswith("postgresql"):
            assert "fk_test_suites_setup_suite_id" in ddl_sql
        else:
            assert "fk_test_suites_setup_suite_id" not in ddl_sql

    # 2. 在线从 V010 模拟旧库升级到 V011，校验新增列、默认值与 mock_stubs 表结构
    upgrade_db = tmp_path / "upgrade_v10.db"
    engine = create_db_engine(f"sqlite:///{upgrade_db.as_posix()}")
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "CREATE TABLE projects (id INTEGER PRIMARY KEY, name VARCHAR(120) NOT NULL)"
                )
            )
            conn.execute(
                text(
                    "CREATE TABLE api_endpoints (id INTEGER PRIMARY KEY, "
                    "project_id INTEGER NOT NULL)"
                )
            )
            conn.execute(
                text(
                    "CREATE TABLE environments (id INTEGER PRIMARY KEY, "
                    "project_id INTEGER NOT NULL, name VARCHAR(100) NOT NULL, "
                    "base_url VARCHAR(500) NOT NULL)"
                )
            )
            conn.execute(
                text(
                    "CREATE TABLE test_cases (id INTEGER PRIMARY KEY, "
                    "project_id INTEGER NOT NULL)"
                )
            )
            conn.execute(
                text(
                    "CREATE TABLE test_suites (id INTEGER PRIMARY KEY, "
                    "project_id INTEGER NOT NULL, name VARCHAR(200) NOT NULL)"
                )
            )
            conn.execute(
                text(
                    "CREATE TABLE regression_schedules (id INTEGER PRIMARY KEY, "
                    "project_id INTEGER NOT NULL, name VARCHAR(200) NOT NULL, "
                    "cron_expr VARCHAR(100) NOT NULL)"
                )
            )
            conn.execute(
                text(
                    "CREATE TABLE schema_migrations (version VARCHAR(32) PRIMARY KEY, "
                    "name VARCHAR(200) NOT NULL, checksum VARCHAR(64) NOT NULL, "
                    "applied_at VARCHAR(64) NOT NULL)"
                )
            )
            sync_schema_migrations_ledger(conn, up_to_version="V010")

        init_db(engine)
        status_info = get_migration_status(engine)
        assert status_info["head_version"] == HEAD_MIGRATION_VERSION
        assert status_info["current_version"] == HEAD_MIGRATION_VERSION
        assert status_info["up_to_date"] is True

        insp = inspect(engine)
        env_cols = {c["name"] for c in insp.get_columns("environments")}
        assert {"default_headers", "verify_tls", "service_urls", "auth_config"} <= env_cols
        case_cols = {c["name"] for c in insp.get_columns("test_cases")}
        assert {"skip_if", "for_each"} <= case_cols
        suite_cols = {c["name"] for c in insp.get_columns("test_suites")}
        assert {"setup_suite_id", "persist_cookies"} <= suite_cols
        sched_cols = {c["name"] for c in insp.get_columns("regression_schedules")}
        assert "timezone" in sched_cols
        assert insp.has_table("mock_stubs")
    finally:
        engine.dispose()


def test_wp2_dynamic_functions_and_safe_calc_security() -> None:
    """验证新增协议函数（URL/HMAC/AES-GCM/canonical_query）与纯 AST $calc 沙箱拒绝。"""
    encoded = evaluate_dynamic_function("$url_encode('hello world/a=1&b=2')")
    assert encoded == "hello%20world%2Fa%3D1%26b%3D2"
    assert evaluate_dynamic_function(f"$url_decode('{encoded}')") == "hello world/a=1&b=2"

    expected_hmac_sha1 = hmac.new(b"sec", b"msg", hashlib.sha1).hexdigest()
    assert evaluate_dynamic_function("$hmac_sha1(sec, 'msg')") == expected_hmac_sha1
    sig512 = evaluate_dynamic_function("$hmac_sha512(sec, 'msg')")
    assert len(sig512) == 128

    canonical = evaluate_dynamic_function('$canonical_query({"z": "2", "a": "1"})')
    assert canonical == "a=1&z=2"
    canonical_kv = evaluate_dynamic_function("$canonical_query(b=hello, a=1)")
    assert canonical_kv == "a=1&b=hello"

    # AES-256-GCM 加解密可逆校验
    key_raw = os.urandom(32)
    key_b64 = base64.b64encode(key_raw).decode("ascii")
    cipher_b64 = evaluate_dynamic_function(f"$aes_gcm_encrypt('{key_b64}', 'secret-payload')")
    cipher_blob = base64.b64decode(cipher_b64)
    nonce, ciphertext = cipher_blob[:12], cipher_blob[12:]
    assert AESGCM(key_raw).decrypt(nonce, ciphertext, None) == b"secret-payload"

    # AST 安全 $calc 四则运算与 round
    assert evaluate_dynamic_function("$calc(1 + 2 * 3 - round(4.6))") == "2"
    assert evaluate_dynamic_function("$calc((10 + 5) / 2)") == "7.5"

    # 恶意/越界/除零拒绝
    for malicious in (
        "$calc(__import__('os').system('id'))",
        "$calc(2 ** 100)",
        "$calc(1 / 0)",
        f"$calc({'1+' * 260}1)",
    ):
        with pytest.raises(TemplateFunctionError):
            evaluate_dynamic_function(malicious)


def test_wp2_extract_match_modes_binary_and_11_new_assertions() -> None:
    """验证 match_mode(first/all/count/last)、binary 提取与全部 11 类新断言（含 ReDoS 拦截）。"""
    sample_bytes = b"PDF-BINARY-PAYLOAD-123456"
    sample_sha256 = hashlib.sha256(sample_bytes).hexdigest()
    payload = {
        "status": "ACTIVE",
        "items": [
            {"id": 10, "ok": True, "code": "A1"},
            {"id": 20, "ok": True, "code": "B2"},
        ],
        "meta": {"total": 2, "nullable": None},
    }

    ctx: dict[str, Any] = {}
    extracted = extract_variables(
        payload,
        [
            {
                "var_name": "all_ids",
                "source": "json",
                "jsonpath": "$.items[*].id",
                "match_mode": "all",
            },
            {
                "var_name": "item_cnt",
                "source": "json",
                "jsonpath": "$.items[*].id",
                "match_mode": "count",
            },
            {
                "var_name": "last_id",
                "source": "json",
                "jsonpath": "$.items[*].id",
                "match_mode": "last",
            },
            {"var_name": "bin_sha", "source": "binary", "expression": "sha256"},
            {"var_name": "bin_len", "source": "binary", "expression": "byte_length"},
            {"var_name": "bin_name", "source": "binary", "expression": "filename"},
        ],
        ctx,
        response_headers={"Content-Disposition": 'attachment; filename="report.pdf"'},
        response_bytes=sample_bytes,
        response_sha256=sample_sha256,
        response_byte_length=len(sample_bytes),
    )
    assert extracted["all_ids"] == [10, 20]
    assert extracted["item_cnt"] == 2
    assert extracted["last_id"] == 20
    assert extracted["bin_sha"] == sample_sha256
    assert extracted["bin_len"] == len(sample_bytes)
    assert extracted["bin_name"] == "report.pdf"

    results = evaluate_assertions(
        [
            {"type": "jsonpath_ne", "target": "$.status", "expected": "FAILED"},
            {"type": "jsonpath_all_eq", "target": "$.items[*].ok", "expected": True},
            {"type": "jsonpath_any_eq", "target": "$.items[*].code", "expected": "B2"},
            {"type": "jsonpath_len_eq", "target": "$.items", "expected": 2},
            {"type": "jsonpath_len_gte", "target": "$.items", "expected": 2},
            {"type": "jsonpath_len_lte", "target": "$.items", "expected": 5},
            {"type": "jsonpath_regex", "target": "$.items[0].code", "expected": r"^[A-Z]\d+$"},
            {"type": "jsonpath_type", "target": "$.items", "expected": "array"},
            {"type": "jsonpath_type", "target": "$.meta.total", "expected": "number"},
            {"type": "body_contains", "target": "", "expected": "ACTIVE"},
            {"type": "binary_sha256_eq", "target": "", "expected": sample_sha256},
            {"type": "binary_size_gte", "target": "", "expected": len(sample_bytes)},
        ],
        status_code=200,
        response_json=payload,
        duration_ms=12,
        response_text="ACTIVE-STREAM",
        response_sha256=sample_sha256,
        response_byte_length=len(sample_bytes),
    )
    assert all(r["passed"] for r in results), results

    # ReDoS 嵌套量词正则必须被安全拦截
    redos_res = evaluate_assertions(
        [{"type": "jsonpath_regex", "target": "$.status", "expected": r"(a+)+b"}],
        status_code=200,
        response_json=payload,
        duration_ms=5,
    )
    assert redos_res[0]["passed"] is False
    assert "unsafe" in str(redos_res[0]["error"]).lower() or "redos" in str(
        redos_res[0]["error"]
    ).lower()


def test_wp3_auth_401_single_flight_refresh_and_exemptions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证 OAuth2 并发单飞 401 自动刷新，且预期 401 安全用例与静态覆写不触发刷新。"""
    token_calls = 0
    lock = threading.Lock()

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal token_calls
        if request.url.path == "/oauth/token":
            with lock:
                token_calls += 1
                idx = token_calls
            tok = "tok_v1" if idx == 1 else "tok_v2"
            return httpx.Response(200, json={"access_token": tok, "expires_in": 3600})

        auth_val = request.headers.get("Authorization", "")
        if request.url.path == "/protected":
            # 模拟令牌在服务端失效：仅接受刷新后的 tok_v2，强制并发请求同时触发 401 刷新
            if auth_val == "Bearer tok_v2":
                return httpx.Response(200, json={"ok": True})
            return httpx.Response(401, json={"detail": "expired"})

        if request.url.path == "/security-check":
            if auth_val == "":
                return httpx.Response(401, json={"detail": "unauthorized"})
            return httpx.Response(200, json={"unexpected": True})

        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    captured_verify: list[Any] = []

    def _mock_client_factory(**kwargs: Any) -> httpx.Client:
        captured_verify.append(kwargs.get("verify", True))
        return httpx.Client(transport=transport, follow_redirects=False)

    monkeypatch.setattr(test_executor_mod, "create_ssrf_safe_httpx_client", _mock_client_factory)

    run_output = execute_run(
        {
            "run_id": 1001,
            "base_url": "http://127.0.0.1:8001",
            "verify_tls": False,
            "parallelism": 3,
            "global_vars": {"csec": "client-secret-val"},
            "sensitive_values": ["client-secret-val"],
            "auth_config": {
                "type": "oauth2_client_credentials",
                "token_url": "http://127.0.0.1:8001/oauth/token",
                "client_id": "cid",
                "client_secret_key": "csec",
            },
            "cases": [
                {
                    "case_id": idx,
                    "case_code": f"TC_AUTH_{idx}",
                    "case_name": f"并发鉴权刷新_{idx}",
                    "phase": "main",
                    "request": {
                        "method": "GET",
                        "path": "/protected",
                        "headers": {},
                        "query": {},
                        "json_body": None,
                    },
                    "extract": [],
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                }
                for idx in (1, 2, 3)
            ]
            + [
                {
                    "case_id": 4,
                    "case_code": "TC_SEC_401",
                    "case_name": "空鉴权头预期401且不触发刷新",
                    "phase": "teardown",
                    "request": {
                        "method": "GET",
                        "path": "/security-check",
                        "headers": {"Authorization": ""},
                        "query": {},
                        "json_body": None,
                    },
                    "extract": [],
                    "assertions": [{"type": "status_code", "target": "", "expected": 401}],
                }
            ],
        }
    )

    assert captured_verify == [False]
    # 初始获取 1 次 + 3 路并发 401 单飞刷新 1 次 = 2 次（预期 401 的第 4 条未触发额外刷新）
    assert token_calls == 2
    assert run_output["passed"] == 4
    assert run_output["failed"] == 0


def test_wp3_service_alias_cookies_skip_if_for_each_and_multifile(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证 @service_alias、default_headers、persist_cookies、skip_if、for_each 与多文件上传。"""
    seen_calls: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_calls.append(
            {
                "url": str(request.url),
                "headers": dict(request.headers),
                "cookie": request.headers.get("cookie", ""),
            }
        )
        if request.url.path == "/session/login":
            return httpx.Response(
                200,
                json={"items": ["101", "102"], "flag": "skip_me"},
                headers={"Set-Cookie": "sid=cookie_abc; Path=/"},
            )
        if request.url.port == 8002 and request.url.path.startswith("/invoices/"):
            return httpx.Response(200, json={"oid": request.url.path.rsplit("/", 1)[-1]})
        if request.url.path == "/upload":
            raw_body = request.read()
            has_two = b"alpha.txt" in raw_body and b"beta.txt" in raw_body
            return httpx.Response(200, json={"multi_ok": has_two})
        return httpx.Response(404)

    monkeypatch.setattr(
        test_executor_mod,
        "create_ssrf_safe_httpx_client",
        lambda **kwargs: httpx.Client(
            transport=httpx.MockTransport(handler),
            follow_redirects=False,
        ),
    )

    stream_file = tmp_path / "stream.jsonl"
    run_output = execute_run(
        {
            "run_id": 1002,
            "base_url": "http://127.0.0.1:8001",
            "persist_cookies": True,
            "default_headers": {"X-Tenant": "tenant-1"},
            "service_urls": {"billing": "http://127.0.0.1:8002"},
            "cases": [
                {
                    "case_id": 10,
                    "case_code": "TC_LOGIN",
                    "case_name": "登录种下Cookie",
                    "phase": "setup",
                    "request": {
                        "method": "POST",
                        "path": "/session/login",
                        "headers": {},
                        "query": {},
                        "json_body": {},
                    },
                    "extract": [
                        {"var_name": "order_ids", "jsonpath": "$.items"},
                        {"var_name": "env_flag", "jsonpath": "$.flag"},
                    ],
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                },
                {
                    "case_id": 11,
                    "case_code": "TC_SKIP",
                    "case_name": "条件跳过用例",
                    "phase": "main",
                    "skip_if": {"left": "env_flag", "operator": "eq", "right": "skip_me"},
                    "request": {
                        "method": "GET",
                        "path": "/never-called",
                        "headers": {},
                        "query": {},
                        "json_body": None,
                    },
                    "extract": [],
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                },
                {
                    "case_id": 12,
                    "case_code": "TC_FOREACH",
                    "case_name": "循环调用微服务并合并单条结果",
                    "phase": "main",
                    "for_each": {
                        "items_var": "order_ids",
                        "item_alias": "oid",
                        "index_alias": "idx",
                    },
                    "request": {
                        "method": "GET",
                        "path": "@billing/invoices/{{oid}}",
                        "headers": {},
                        "query": {"i": "{{idx}}"},
                        "json_body": None,
                    },
                    "extract": [],
                    "assertions": [
                        {"type": "jsonpath_eq", "target": "$.oid", "expected": "{{oid}}"}
                    ],
                },
                {
                    "case_id": 13,
                    "case_code": "TC_UPLOAD",
                    "case_name": "同字段多文件multipart上传",
                    "phase": "main",
                    "request": {
                        "method": "POST",
                        "path": "/upload",
                        "headers": {},
                        "query": {},
                        "multipart_body": {
                            "files": [
                                {"filename": "alpha.txt", "content": "aaa"},
                                {"filename": "beta.txt", "content": "bbb"},
                            ]
                        },
                    },
                    "extract": [],
                    "assertions": [
                        {"type": "jsonpath_eq", "target": "$.multi_ok", "expected": True}
                    ],
                },
            ],
        },
        stream_path=stream_file,
    )

    stream_lines = [
        line for line in stream_file.read_text(encoding="utf-8").splitlines() if line.strip()
    ]
    # 校验流式事件数与总用例数严格保持 1:1 不变量（for_each 聚合为 1 条结果）
    assert len(run_output["case_results"]) == 4
    assert len(stream_lines) == 4
    assert run_output["passed"] == 3, run_output["case_results"]
    assert run_output["skipped"] == 1, run_output["case_results"]
    assert run_output["failed"] == 0, run_output["case_results"]

    for_each_res = run_output["case_results"][2]
    assert len(for_each_res["actual_response"]["for_each_iterations"]) == 2
    assert any(c["url"].startswith("http://127.0.0.1:8002/invoices/101") for c in seen_calls)
    assert any("sid=cookie_abc" in c["cookie"] for c in seen_calls[1:])
    assert all(c["headers"].get("x-tenant") == "tenant-1" for c in seen_calls)
    assert not any("/never-called" in c["url"] for c in seen_calls)


def test_wp3_setup_suite_cycle_400_and_rerun_incomplete_closure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证 setup_suite_id 成环 400、前缀链展开传参以及 rerun-incomplete 新字段透传。"""
    _settings, factory, client, engine = _setup_test_app(tmp_path)
    try:
        pid = client.post("/api/v1/projects", json={"name": "ChainProj"}).json()["id"]
        env_id = client.post(
            f"/api/v1/projects/{pid}/environments",
            json={
                "name": "staging",
                "base_url": "http://api.local",
                "default_headers": {"X-Env": "stg"},
                "verify_tls": False,
                "service_urls": {"auth": "http://auth.local"},
            },
        ).json()["id"]
        case_a_resp = client.post(
            f"/api/v1/projects/{pid}/cases",
            json={
                "name": "SuiteA Setup",
                "case_type": "positive",
                "request": {"method": "GET", "path": "/init"},
                "assertions": [{"type": "status_code", "target": "", "expected": 200}],
            },
        )
        assert case_a_resp.status_code == 201, case_a_resp.text
        case_a = case_a_resp.json()["id"]
        case_b_resp = client.post(
            f"/api/v1/projects/{pid}/cases",
            json={
                "name": "SuiteB Main",
                "case_type": "positive",
                "request": {"method": "GET", "path": "/main"},
                "assertions": [{"type": "status_code", "target": "", "expected": 200}],
            },
        )
        assert case_b_resp.status_code == 201, case_b_resp.text
        case_b = case_b_resp.json()["id"]

        suite_a = client.post(
            f"/api/v1/projects/{pid}/suites",
            json={"name": "SuiteA", "case_ids": [case_a]},
        ).json()["id"]
        suite_b = client.post(
            f"/api/v1/projects/{pid}/suites",
            json={
                "name": "SuiteB",
                "case_ids": [case_b],
                "setup_suite_id": suite_a,
                "persist_cookies": True,
            },
        ).json()["id"]

        # 闭环依赖应返回 400
        cyc_resp = client.put(
            f"/api/v1/suites/{suite_a}",
            json={"setup_suite_id": suite_b},
        )
        assert cyc_resp.status_code == 400

        # 构造 interrupted Run 并附带一条失败 CaseResult，验证 rerun-incomplete 透传新字段
        with factory() as db:
            run = TestRun(
                suite_id=suite_b,
                env_id=env_id,
                status="interrupted",
                total=2,
                passed=1,
                failed=1,
                skipped=0,
            )
            db.add(run)
            db.flush()
            db.add(
                CaseResult(
                    run_id=run.id,
                    case_id=case_b,
                    case_name="SuiteB Main",
                    status="failed",
                    duration_ms=5,
                )
            )
            db.commit()
            db.refresh(run)
            run_id = run.id

        captured_payloads: list[dict[str, Any]] = []

        async def _fake_schedule_async(
            db: Session,
            suite: TestSuite,
            env: Any,
            **kwargs: Any,
        ) -> TestRun:
            from api_pilot.services.runner_service import build_run_execution_context

            ctx, _, _, _ = build_run_execution_context(
                db,
                suite,
                env,
                run_id=999,
                cases_dir=kwargs.get("cases_dir"),
                case_id_filter=kwargs.get("case_id_filter"),
                allow_draft=bool(kwargs.get("allow_draft", False)),
                settings=kwargs.get("settings"),
            )
            captured_payloads.append(ctx)
            new_run = TestRun(
                suite_id=suite.id,
                env_id=env.id,
                status="pending",
                total=len(ctx["cases"]),
                parent_run_id=kwargs.get("parent_run_id"),
            )
            db.add(new_run)
            db.commit()
            db.refresh(new_run)
            return new_run

        import api_pilot.api.runs as runs_api_mod

        monkeypatch.setattr(
            runs_api_mod,
            "create_and_schedule_suite_run_async",
            _fake_schedule_async,
        )
        rerun_resp = client.post(f"/api/v1/runs/{run_id}/rerun-incomplete")
        assert rerun_resp.status_code == 202
        assert len(captured_payloads) == 1
        ctx_payload = captured_payloads[0]
        assert ctx_payload["verify_tls"] is False
        assert ctx_payload["persist_cookies"] is True
        assert ctx_payload["default_headers"] == {"X-Env": "stg"}
        assert ctx_payload["service_urls"] == {"auth": "http://auth.local"}
        # SuiteA 用例已作为前置 setup 阶段并入执行序列
        assert [c["case_id"] for c in ctx_payload["cases"]] == [case_a, case_b]
        assert ctx_payload["cases"][0]["phase"] == "setup"
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_wp3_ssrf_fail_closed_and_dual_stack_resolution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证 SSRF 网络后端篡改 Fail-Closed 抛出 RuntimeError，以及双栈安全 IP 列表返回。"""
    ips = resolve_and_pin_host_ips("localhost", 80, allow_private_networks=True)
    assert ips and any(ip in {"127.0.0.1", "::1"} for ip in ips)

    client = create_ssrf_safe_httpx_client(allow_private_networks=True, verify=False)
    try:
        assert client._transport._pool._ssl_context.check_hostname is False
    finally:
        client.close()

    from types import SimpleNamespace

    monkeypatch.setattr(httpx, "HTTPTransport", lambda **kw: SimpleNamespace(_pool=object()))
    with pytest.raises(RuntimeError, match="SSRF"):
        create_ssrf_safe_httpx_client(allow_private_networks=False)


def test_wp4_har_import_and_openapi_zip_multifile_and_zip_bomb(tmp_path: Path) -> None:
    """验证 HAR 1.2 导入清洗、多文件 OpenAPI ZIP 跨文件 $ref 解析与流式 Zip Bomb 阻断。"""
    _settings, factory, client, engine = _setup_test_app(tmp_path)
    try:
        pid = client.post("/api/v1/projects", json={"name": "ImportProj"}).json()["id"]

        # 1. HAR 1.2 导入测试：应过滤 .js / OPTIONS / WebSocket，保留 API 并剥离 :authority/host
        har_doc = {
            "log": {
                "version": "1.2",
                "pages": [{"title": "Shop Checkout Trace"}],
                "entries": [
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://api.shop.test/static/app.js",
                            "headers": [],
                        },
                        "response": {
                            "status": 200,
                            "content": {"mimeType": "application/javascript"},
                        },
                    },
                    {
                        "request": {
                            "method": "OPTIONS",
                            "url": "https://api.shop.test/v1/orders",
                            "headers": [],
                        },
                        "response": {"status": 204, "content": {}},
                    },
                    {
                        "request": {
                            "method": "POST",
                            "url": "https://api.shop.test/v1/orders?dry=false",
                            "headers": [
                                {"name": ":authority", "value": "api.shop.test"},
                                {"name": "Host", "value": "api.shop.test"},
                                {"name": "Content-Length", "value": "19"},
                                {"name": "Cookie", "value": "sid=secret_session"},
                                {"name": "X-CSRF-Token", "value": "csrf_xyz"},
                                {"name": "Authorization", "value": "Bearer tkn"},
                            ],
                            "postData": {
                                "mimeType": "application/json",
                                "text": json.dumps(
                                    {"sku": "A1", "qty": 2, "password": "raw_har_password"}
                                ),
                            },
                        },
                        "response": {
                            "status": 201,
                            "content": {
                                "mimeType": "application/json",
                                "text": json.dumps(
                                    {
                                        "code": 0,
                                        "order_id": 88,
                                        "access_token": "tok_secret_resp",
                                    }
                                ),
                            },
                        },
                    },
                ],
            }
        }
        har_resp = client.post(
            f"/api/v1/projects/{pid}/import/har",
            files={
                "file": (
                    "trace.har",
                    json.dumps(har_doc).encode("utf-8"),
                    "application/json",
                )
            },
            params={"host_filter": "api.shop.test", "path_prefix": "/v1"},
        )
        assert har_resp.status_code == 201, har_resp.text
        har_body = har_resp.json()
        assert har_body["archive_title"] == "Shop Checkout Trace"
        assert har_body["cases_created"] == 1
        imported_case = har_body["cases"][0]
        req_headers = imported_case["request"]["headers"]
        assert ":authority" not in req_headers and "Host" not in req_headers
        assert "Cookie" not in req_headers and "X-CSRF-Token" not in req_headers
        assert req_headers.get("Authorization") == "Bearer {{access_token}}"
        assert imported_case["request"]["json_body"]["password"] == "{{password}}"
        resp_token_asserts = [
            a for a in imported_case["assertions"] if a["target"] == "$.access_token"
        ]
        assert resp_token_asserts and resp_token_asserts[0]["type"] == "jsonpath_exists"
        assert har_body["suite"] is not None

        # 2. 多文件 OpenAPI ZIP 导入：openapi.yaml -> ./paths/users.yaml -> ../components/user.yaml
        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(
                "openapi.yaml",
                "openapi: 3.0.3\ninfo:\n  title: ZipSvc\n  version: 1.0.0\n"
                "paths:\n  /users:\n    $ref: ./paths/users.yaml\n",
            )
            zf.writestr(
                "paths/users.yaml",
                "get:\n  summary: List Users\n  responses:\n    '200':\n      description: OK\n"
                "      content:\n        application/json:\n          schema:\n"
                "            $ref: ../components/user.yaml#/User\n",
            )
            zf.writestr(
                "components/user.yaml",
                "User:\n  type: object\n  properties:\n    id:\n      type: integer\n"
                "    name:\n      type: string\n",
            )

        zip_resp = client.post(
            f"/api/v1/projects/{pid}/openapi/import",
            files={"file": ("bundle.zip", zip_buf.getvalue(), "application/zip")},
        )
        assert zip_resp.status_code == 200, zip_resp.text
        zip_json = zip_resp.json()
        assert zip_json["created"] >= 1
        user_ep = next(ep for ep in zip_json["endpoints"] if ep["path"] == "/users")
        assert "id" in user_ep["response_schema"]["schema"]["properties"]

        # 3. Zip 路径穿越与流式解压体积炸弹拒绝
        evil_zip = io.BytesIO()
        with zipfile.ZipFile(evil_zip, "w") as zf:
            zf.writestr("../escape.yaml", "openapi: 3.0.3\npaths: {}")
        evil_resp = client.post(
            f"/api/v1/projects/{pid}/openapi/import",
            files={"file": ("evil.zip", evil_zip.getvalue(), "application/zip")},
        )
        assert evil_resp.status_code == 400

        # 高压缩比大内容触发流式 20MB 解压阈值拦截
        bomb_zip = io.BytesIO()
        with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("openapi.yaml", "a" * (21 * 1024 * 1024))
        bomb_resp = client.post(
            f"/api/v1/projects/{pid}/openapi/import",
            files={"file": ("bomb.zip", bomb_zip.getvalue(), "application/zip")},
        )
        assert bomb_resp.status_code == 400
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_wp4_project_mock_gateway_stub_contract_and_xss_guard(tmp_path: Path) -> None:
    """验证 /mock/{pid} Stub 匹配、hit_count 递增、契约回退、不泄露 secret 与 sandbox CSP。"""
    _settings, factory, client, engine = _setup_test_app(tmp_path)
    try:
        pid = client.post("/api/v1/projects", json={"name": "MockProj"}).json()["id"]
        # 录入环境密钥，确认 Mock 网关绝对不渲染/泄露 secret_vars
        client.post(
            f"/api/v1/projects/{pid}/environments",
            json={
                "name": "prod",
                "base_url": "http://svc.local",
                "secret_vars": {"api_secret": "SUPER_SECRET_123"},
            },
        )
        # 录入一个 OpenAPI 接口验证无 Stub 时回退契约合成
        client.post(
            f"/api/v1/projects/{pid}/openapi/import",
            files={
                "file": (
                    "spec.json",
                    json.dumps(
                        {
                            "openapi": "3.0.3",
                            "info": {"title": "Catalog", "version": "1.0.0"},
                            "paths": {
                                "/catalog/items": {
                                    "get": {
                                        "responses": {
                                            "200": {
                                                "description": "OK",
                                                "content": {
                                                    "application/json": {
                                                        "schema": {
                                                            "type": "object",
                                                            "properties": {
                                                                "sku": {
                                                                    "type": "string",
                                                                    "example": "SKU-9",
                                                                }
                                                            },
                                                        }
                                                    }
                                                },
                                            }
                                        }
                                    }
                                }
                            },
                        }
                    ).encode("utf-8"),
                    "application/json",
                )
            },
        )

        # 创建包含潜在 HTML Content-Type 与 secret 占位符的 Stub
        stub_resp = client.post(
            f"/api/v1/projects/{pid}/mocks",
            json={
                "name": "PayStub",
                "method": "GET",
                "path_pattern": "/orders/{oid}",
                "status_code": 200,
                "delay_ms": 5,
                "match_query": {"v": "2"},
                "response_headers": {"Content-Type": "text/html; charset=utf-8"},
                "response_body": "{\"id\": \"{{oid}}\", \"leak\": \"{{api_secret}}\"}",
            },
        )
        assert stub_resp.status_code == 201, stub_resp.text
        stub_id = stub_resp.json()["id"]

        # 1. 命中 Stub：原子计数 +1、HTML 降级为 text/plain、CSP=sandbox、secret 未外泄
        hit_resp = client.get(f"/mock/{pid}/orders/77?v=2")
        assert hit_resp.status_code == 200
        assert hit_resp.headers["X-ApiPilot-Mock-Source"] == "stub"
        assert hit_resp.headers["Content-Security-Policy"] == "sandbox"
        assert hit_resp.headers["X-Content-Type-Options"] == "nosniff"
        assert "text/plain" in hit_resp.headers["content-type"]
        assert "77" in hit_resp.text
        assert "SUPER_SECRET_123" not in hit_resp.text

        with factory() as db:
            stub_row = db.scalar(select(MockStub).where(MockStub.id == stub_id))
            assert stub_row is not None and stub_row.hit_count == 1

        # 2. 未命中 Stub 但命中 OpenAPI 契约回退
        contract_resp = client.get(f"/mock/{pid}/catalog/items")
        assert contract_resp.status_code == 200
        assert contract_resp.headers["X-ApiPilot-Mock-Source"] == "contract"
        assert contract_resp.headers["Content-Security-Policy"] == "sandbox"
        assert contract_resp.json()["sku"] == "SKU-9"

        # 3. 均未命中返回 404 JSON，绝不被 SPA fallback 吞掉
        miss_resp = client.get(f"/mock/{pid}/unknown-route")
        assert miss_resp.status_code == 404
        assert "application/json" in miss_resp.headers["content-type"]
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


@pytest.mark.asyncio
async def test_wp5_cron_timezone_redis_fallback_oidc_cache_and_repair_guard() -> None:
    """验证 Cron 时区/DST、Redis ephemeral 故障降级、OIDC 300s 缓存+kid刷新及 AI 修复防弱化。"""
    # 1. Cron 时区校准（Asia/Shanghai 08:00 == UTC 00:00）及夏令时跳变
    assert validate_timezone("Asia/Shanghai").key == "Asia/Shanghai"
    with pytest.raises(ValueError):
        validate_timezone("Mars/Olympus_Mons")

    base_utc = datetime(2026, 6, 1, 23, 30, tzinfo=UTC)
    next_utc = next_run_time("0 8 * * *", after=base_utc, tz_name="Asia/Shanghai")
    assert next_utc == datetime(2026, 6, 2, 0, 0, tzinfo=UTC)

    # 2026-03-08 02:00 为春季夏令时缺失时刻，应平滑顺延到次日 02:30 EDT (UTC 06:30)
    dst_before = datetime(2026, 3, 8, 6, 0, tzinfo=UTC)  # EST 01:00
    dst_next = next_run_time("30 2 * * *", after=dst_before, tz_name="America/New_York")
    assert dst_next == datetime(2026, 3, 9, 6, 30, tzinfo=UTC)

    # 秋季回拨重叠小时：05:10 UTC (01:10 EDT) 之后应精准命中 05:15 UTC 而非跳到 06:00 UTC
    fall_before = datetime(2026, 11, 1, 5, 10, tzinfo=UTC)
    fall_next = next_run_time("*/15 * * * *", after=fall_before, tz_name="America/New_York")
    assert fall_next == datetime(2026, 11, 1, 5, 15, tzinfo=UTC)

    # 2. Redis ephemeral 读写故障降级到本地 InMemoryCoordinator
    coord = RedisCoordinator.__new__(RedisCoordinator)
    coord._fallback = InMemoryCoordinator()
    coord._redis_error_cls = RedisConnectionError
    coord._last_err_log_lock = threading.Lock()
    coord._last_err_log_at = {}

    class _BrokenRedis:
        def set(self, *args: Any, **kwargs: Any) -> Any:
            raise RedisConnectionError("down")

        def getdel(self, *args: Any, **kwargs: Any) -> Any:
            raise RedisConnectionError("down")

    coord._client = _BrokenRedis()
    coord.set_ephemeral("oidc_state", "st1", {"nonce": "n1"}, ttl_seconds=60)
    assert coord.pop_ephemeral("oidc_state", "st1") == {"nonce": "n1"}
    assert coord.pop_ephemeral("oidc_state", "st1") is None

    # 3. OIDC Discovery 300s 缓存与未知 kid 强制刷新 JWKS
    oidc_service.clear_oidc_caches()
    priv_key_1 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_key_2 = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def _pub_jwk(priv: rsa.RSAPrivateKey, kid: str) -> dict[str, Any]:
        raw_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(priv.public_key()))
        raw_jwk["kid"] = kid
        raw_jwk["use"] = "sig"
        raw_jwk["alg"] = "RS256"
        return dict(raw_jwk)

    discovery_hits = 0
    jwks_hits = 0
    rotate_jwks = False

    def oidc_handler(request: httpx.Request) -> httpx.Response:
        nonlocal discovery_hits, jwks_hits
        if request.url.path == "/.well-known/openid-configuration":
            discovery_hits += 1
            return httpx.Response(
                200,
                json={
                    "issuer": "https://idp.test",
                    "authorization_endpoint": "https://idp.test/authorize",
                    "token_endpoint": "https://idp.test/token",
                    "jwks_uri": "https://idp.test/jwks.json",
                },
            )
        if request.url.path == "/jwks.json":
            jwks_hits += 1
            active_priv = priv_key_2 if rotate_jwks else priv_key_1
            active_kid = "k2" if rotate_jwks else "k1"
            return httpx.Response(200, json={"keys": [_pub_jwk(active_priv, active_kid)]})
        return httpx.Response(404)

    oidc_transport = httpx.MockTransport(oidc_handler)
    oidc_settings = Settings(
        app_env="dev",
        database_url="sqlite:///ignored.db",
        oidc_enabled=True,
        oidc_discovery_url="https://idp.test/.well-known/openid-configuration",
        oidc_client_id="cid",
        oidc_redirect_uri="http://localhost:8000/callback",
        allow_private_network_urls=True,
    )
    await oidc_service._fetch_oidc_discovery(oidc_settings, transport=oidc_transport)
    await oidc_service._fetch_oidc_discovery(oidc_settings, transport=oidc_transport)
    assert discovery_hits == 1

    keys_1 = await oidc_service._fetch_oidc_jwks_keys(
        "https://idp.test/jwks.json",
        oidc_settings,
        transport=oidc_transport,
    )
    keys_2 = await oidc_service._fetch_oidc_jwks_keys(
        "https://idp.test/jwks.json",
        oidc_settings,
        transport=oidc_transport,
    )
    assert jwks_hits == 1 and keys_1[0]["kid"] == "k1" and keys_2[0]["kid"] == "k1"

    rotate_jwks = True
    keys_rotated = await oidc_service._fetch_oidc_jwks_keys(
        "https://idp.test/jwks.json",
        oidc_settings,
        transport=oidc_transport,
        force_refresh=True,
    )
    assert jwks_hits == 2 and keys_rotated[0]["kid"] == "k2"

    # 4. AI Repair 反弱化护栏拒绝删除强结构/二进制断言仅留 status_code
    orig_spec = TestCaseSpec(
        case_code="TC_BIN",
        module="files",
        name="BinaryDownload",
        case_type="positive",
        request={"method": "GET", "path": "/dl"},
        assertions=[
            {"type": "status_code", "target": "", "expected": 200},
            {"type": "binary_sha256_eq", "target": "", "expected": "abc123"},
        ],
    )
    weak_spec = TestCaseSpec(
        case_code="TC_BIN",
        module="files",
        name="BinaryDownload",
        case_type="positive",
        request={"method": "GET", "path": "/dl"},
        assertions=[{"type": "status_code", "target": "", "expected": 200}],
    )
    with pytest.raises(RepairNotAllowedError):
        validate_no_assertion_weakening(orig_spec, weak_spec)


@pytest.mark.asyncio
async def test_phase14_audit_mock_security_and_enum_protection(tmp_path: Path) -> None:
    """验证 Mock 网关防 SSTI、危险头剥离、XML 降级、生产鉴权防枚举及 MockStubUpdate 校验。"""
    from api_pilot.core.security import hash_password
    from api_pilot.models import Project, ProjectMember, User
    from api_pilot.services.auth_service import create_access_token

    reset_coordinator()
    metrics_registry.reset()
    reset_coordinator()
    db_path = (tmp_path / "mock_sec.db").as_posix()
    settings = Settings(
        app_env="dev",
        database_url=f"sqlite:///{db_path}",
        llm_mode="mock",
        apipilot_secret_key="phase14-mock-sec-secret-key-at-least-32-bytes",
        auth_enabled=True,
        mock_gateway_allow_anonymous=False,
        allow_private_network_urls=True,
        cases_dir=str(tmp_path / "cases"),
        runs_dir=str(tmp_path / "runs"),
    )
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)

    def _override_db() -> Iterator[Session]:
        sess = factory()
        try:
            yield sess
        finally:
            sess.close()

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: settings
    try:
        with factory() as db:
            admin = User(
                username="mock_admin",
                email="ma@test.local",
                password_hash=hash_password("Pass1234"),
                is_superadmin=True,
                is_active=True,
                must_change_password=False,
            )
            outsider = User(
                username="mock_outsider",
                email="mo@test.local",
                password_hash=hash_password("Pass1234"),
                is_superadmin=False,
                is_active=True,
                must_change_password=False,
            )
            db.add_all([admin, outsider])
            db.flush()
            proj_a = Project(name="MockA")
            proj_b = Project(name="MockB")
            db.add_all([proj_a, proj_b])
            db.flush()
            db.add(ProjectMember(project_id=proj_a.id, user_id=admin.id, role="maintainer"))
            db.add(ProjectMember(project_id=proj_b.id, user_id=admin.id, role="maintainer"))
            db.commit()
            pid_a, pid_b = proj_a.id, proj_b.id
            admin_token, _ = create_access_token(admin, settings=settings)
            outsider_token, _ = create_access_token(outsider, settings=settings)

        client = TestClient(app)
        auth_hdr = {"Authorization": f"Bearer {admin_token}"}
        outsider_hdr = {"Authorization": f"Bearer {outsider_token}"}

        # 1. 创建含嵌套 HMAC 函数、危险响应头与 XML MIME 的 MockStub，以及非法函数健壮性测试
        stub_res = client.post(
            f"/api/v1/projects/{pid_a}/mocks",
            headers=auth_hdr,
            json={
                "name": "SstiAndHeadersStub",
                "method": "GET",
                "path_pattern": "/echo/{oid}",
                "status_code": 200,
                "match_query": {"tag": "v1"},
                "response_headers": {
                    "Set-Cookie": "evil=1; Path=/",
                    "Location": "https://evil.example/",
                    "Refresh": "0;url=https://evil.example/",
                    "Access-Control-Allow-Origin": "*",
                    "Content-Type": "text/xml; charset=utf-8",
                    "X-Custom-Mock": "ok",
                },
                "response_body": {
                    "echo": "{{oid}}",
                    "q_echo": "{{q}}",
                    "sig": "{{$hmac_sha256(k1, {{oid}})}}",
                    "bad_date": "{{$random_date(%q)}}",
                },
            },
        )
        assert stub_res.status_code == 201, stub_res.text
        stub_id = stub_res.json()["id"]

        # 2. MockStubUpdate 拒不可空列显式 null (422)，允许 endpoint_id/response_body 为 null (200)
        assert (
            client.put(
                f"/api/v1/projects/{pid_a}/mocks/{stub_id}",
                headers=auth_hdr,
                json={"name": None},
            ).status_code
            == 422
        )
        assert (
            client.put(
                f"/api/v1/projects/{pid_a}/mocks/{stub_id}",
                headers=auth_hdr,
                json={"endpoint_id": None, "response_body": None},
            ).status_code
            == 200
        )
        # 恢复响应体用于后续 SSTI 验证
        assert (
            client.put(
                f"/api/v1/projects/{pid_a}/mocks/{stub_id}",
                headers=auth_hdr,
                json={
                    "response_body": {
                        "echo": "{{oid}}",
                        "q_echo": "{{q}}",
                        "sig": "{{$hmac_sha256(k1, {{oid}})}}",
                        "bad_date": "{{$random_date(%q)}}",
                    }
                },
            ).status_code
            == 200
        )

        # 3. GET /mocks/token 仅返回脱敏元信息（不含明文），轮转接口一次性签发且含 no-store
        status_resp = client.get(f"/api/v1/projects/{pid_a}/mocks/token", headers=auth_hdr)
        assert status_resp.status_code == 200
        assert status_resp.headers.get("Cache-Control") == "no-store"
        assert status_resp.json()["has_active_token"] is False
        assert "mock_token" not in status_resp.json()

        rot_resp = client.post(f"/api/v1/projects/{pid_a}/mocks/token/rotate", headers=auth_hdr)
        assert rot_resp.status_code == 200
        assert rot_resp.headers.get("Cache-Control") == "no-store"
        mock_tok_a = rot_resp.json()["mock_token"]
        assert mock_tok_a.startswith(f"ap_mock_{pid_a}_")

        status_after = client.get(f"/api/v1/projects/{pid_a}/mocks/token", headers=auth_hdr)
        assert status_after.status_code == 200
        assert status_after.json()["has_active_token"] is True
        assert status_after.json()["token_prefix"] == rot_resp.json()["token_prefix"]

        # 4. 生产鉴权模式：匿名 401，跨项目 Token 401，非成员 Bearer 无论存在与否均返 403 防枚举
        assert client.get(f"/mock/{pid_a}/echo/77?tag=v1").status_code == 401
        assert (
            client.get(
                f"/mock/{pid_b}/echo/77",
                headers={"X-ApiPilot-Mock-Token": mock_tok_a},
            ).status_code
            == 401
        )
        assert client.get(f"/mock/{pid_b}/any", headers=outsider_hdr).status_code == 403
        assert client.get("/mock/999999/any", headers=outsider_hdr).status_code == 403

        # 5. 合法 Mock Token 命中：零 SSTI、合法嵌套 HMAC、Set-Cookie/Location/CORS 剥离、XML 降级
        ok_resp = client.get(
            f"/mock/{pid_a}/echo/42?tag=v1&q=%7B%7B%24calc%286*7%29%7D%7D",
            headers={"X-ApiPilot-Mock-Token": mock_tok_a},
        )
        assert ok_resp.status_code == 200
        assert "set-cookie" not in ok_resp.headers
        assert "location" not in ok_resp.headers
        assert "refresh" not in ok_resp.headers
        assert "access-control-allow-origin" not in ok_resp.headers
        assert ok_resp.headers.get("X-Custom-Mock") == "ok"
        assert "text/plain" in ok_resp.headers["content-type"]
        body_json = ok_resp.json()
        assert body_json["echo"] == "42"
        assert body_json["q_echo"] == "{{$calc(6*7)}}"
        assert body_json["sig"] == hmac.new(b"k1", b"42", hashlib.sha256).hexdigest()
        assert body_json["bad_date"] == "{{$random_date(%q)}}"

        # 6. ?mock_token= query 明文传参必须被拒绝（401）
        q_denied = client.get(
            f"/mock/{pid_a}/echo/42?tag=v1&mock_token={mock_tok_a}&q=%7B%7Bmock_token%7D%7D"
        )
        assert q_denied.status_code == 401

        # 7. 吊销令牌后旧令牌立即返回 401
        rev_resp = client.delete(f"/api/v1/projects/{pid_a}/mocks/token", headers=auth_hdr)
        assert rev_resp.status_code == 200
        assert rev_resp.json()["deleted"] is True
        assert (
            client.get(
                f"/mock/{pid_a}/echo/42?tag=v1",
                headers={"X-ApiPilot-Mock-Token": mock_tok_a},
            ).status_code
            == 401
        )
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_phase14_audit_openapi_dag_har_env_and_redaction(tmp_path: Path) -> None:
    """验证 OpenAPI DAG OOM/多文件安全开关、HAR 权限/体积限流、Environment 明文拦截与脱敏。"""
    from api_pilot.core.security import hash_password, sanitize_request_snapshot
    from api_pilot.models import Project, ProjectMember, User
    from api_pilot.services.auth_service import create_access_token
    from api_pilot.services.portable_yaml import (
        PortableYamlError,
        build_environments_yaml_payload,
        import_environments_yaml,
    )
    from api_pilot.specs.openapi_parser import OpenAPIParseError, parse_openapi_zip_bytes

    # 1. OpenAPI 25 层二分无环 DAG 必须在超节点预算时快速抛 OpenAPIParseError (400)
    dag_schemas: dict[str, Any] = {"S25": {"type": "string"}}
    for lvl in range(24, -1, -1):
        nxt = f"S{lvl + 1}"
        dag_schemas[f"S{lvl}"] = {
            "type": "object",
            "properties": {
                "left": {"$ref": f"#/components/schemas/{nxt}"},
                "right": {"$ref": f"#/components/schemas/{nxt}"},
            },
        }
    dag_spec = {
        "openapi": "3.0.3",
        "info": {"title": "DAG", "version": "1.0.0"},
        "paths": {
            "/dag": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {
                                "application/json": {"schema": {"$ref": "#/components/schemas/S0"}}
                            },
                        }
                    }
                }
            }
        },
        "components": {"schemas": dag_schemas},
    }

    # 2. 跨文件 path_item + 根 securitySchemes + 链式 path_item $ref + 损坏 ZIP
    multi_zip = io.BytesIO()
    with zipfile.ZipFile(multi_zip, "w") as zf:
        zf.writestr(
            "openapi.yaml",
            "openapi: 3.0.3\ninfo:\n  title: Multi\n  version: 1.0.0\n"
            "components:\n  x_schemes:\n    myBearer:\n      type: http\n      scheme: bearer\n"
            "  securitySchemes:\n    realAuth:\n      $ref: '#/components/x_schemes/myBearer'\n"
            "paths:\n  /chain:\n    $ref: ./paths/p1.yaml\n",
        )
        zf.writestr("paths/p1.yaml", "$ref: ./p2.yaml\n")
        zf.writestr(
            "paths/p2.yaml",
            "get:\n  security:\n    - realAuth: []\n"
            "  responses:\n    '200':\n      description: ok\n",
        )
    parsed_multi = parse_openapi_zip_bytes(multi_zip.getvalue())
    assert len(parsed_multi) == 1
    assert parsed_multi[0].request_schema["security"][0]["scheme"] == "bearer"

    corrupt_zip = io.BytesIO(multi_zip.getvalue()[:-12] + b"corrupted!!")
    with pytest.raises(OpenAPIParseError):
        parse_openapi_zip_bytes(corrupt_zip.getvalue())

    _settings, factory, client, engine = _setup_test_app(tmp_path)
    try:
        pid = client.post("/api/v1/projects", json={"name": "SecProj"}).json()["id"]
        dag_resp = client.post(
            f"/api/v1/projects/{pid}/openapi/import",
            files={"file": ("dag.json", json.dumps(dag_spec).encode("utf-8"), "application/json")},
        )
        assert dag_resp.status_code == 400

        # 3. Environment 明文凭据守卫（列表嵌套、Authorization、default_headers）与非凭据放行
        assert (
            client.post(
                f"/api/v1/projects/{pid}/environments",
                json={
                    "name": "bad-list",
                    "base_url": "http://127.0.0.1:8001",
                    "auth_config": {
                        "type": "http_login",
                        "path_or_url": "/login",
                        "json_body": [{"password": "plaintext"}],
                        "extract_expr": "$.token",
                    },
                },
            ).status_code
            == 422
        )
        assert (
            client.post(
                f"/api/v1/projects/{pid}/environments",
                json={
                    "name": "bad-hdr",
                    "base_url": "http://127.0.0.1:8001",
                    "default_headers": {"Authorization": "Bearer hardcoded-secret"},
                },
            ).status_code
            == 422
        )
        ok_env_resp = client.post(
            f"/api/v1/projects/{pid}/environments",
            json={
                "name": "good-env",
                "base_url": "http://127.0.0.1:8001",
                "default_headers": {
                    "X-Token-Type": "bearer",
                    "Authorization": "Bearer {{access_token}}",
                },
                "auth_config": {
                    "type": "oauth2_client_credentials",
                    "token_url": "http://127.0.0.1:8001/token",
                    "client_id": "cid",
                    "client_secret_key": "csec",
                },
            },
        )
        assert ok_env_resp.status_code == 201, ok_env_resp.text

        # 4. portable_yaml 静态 SSRF 预检与 mask_secrets=True 脱敏策略
        with factory() as db:
            from api_pilot.models import Environment

            with pytest.raises(PortableYamlError):
                import_environments_yaml(
                    db,
                    pid,
                    b"environments:\n  - name: ssrf\n    base_url: http://169.254.169.254/latest\n",
                )
            env_row = db.scalar(select(Environment).where(Environment.project_id == pid))
            assert env_row is not None
            masked_yaml = build_environments_yaml_payload([env_row], mask_secrets=True)
            env_entry = masked_yaml["environments"][0]
            assert env_entry["default_headers"]["Authorization"] == "Bearer {{access_token}}"
            assert env_entry["auth_config"]["client_secret_key"] == "csec"

        # 5. sanitize_request_snapshot URL 编码态密钥脱敏与超短串豁免
        snap = sanitize_request_snapshot(
            {
                "method": "GET",
                "path": "/pay?s=sec%2Fret%2B1%3D2&short=ab",
                "headers": {},
            },
            sensitive_values=["sec/ret+1=2", "a"],
        )
        assert "sec%2Fret%2B1%3D2" not in snap["path"]
        assert snap["method"] == "GET"
    finally:
        app.dependency_overrides.clear()
        engine.dispose()

    # 6. HAR 导入权限 viewer 403 与 413 上传超限
    reset_coordinator()
    db2_path = (tmp_path / "har_rbac.db").as_posix()
    settings2 = Settings(
        app_env="dev",
        database_url=f"sqlite:///{db2_path}",
        llm_mode="mock",
        apipilot_secret_key="phase14-har-rbac-secret-key-at-least-32-bytes",
        auth_enabled=True,
        max_upload_bytes=128,
        cases_dir=str(tmp_path / "cases2"),
        runs_dir=str(tmp_path / "runs2"),
    )
    engine2 = create_db_engine(settings2.database_url)
    init_db(engine2)
    factory2 = sessionmaker(bind=engine2, autocommit=False, autoflush=False, expire_on_commit=False)

    def _override_db2() -> Iterator[Session]:
        sess = factory2()
        try:
            yield sess
        finally:
            sess.close()

    app.dependency_overrides[get_db] = _override_db2
    app.dependency_overrides[get_settings] = lambda: settings2
    try:
        with factory2() as db:
            viewer = User(
                username="har_viewer",
                email="hv@test.local",
                password_hash=hash_password("Pass1234"),
                is_superadmin=False,
                is_active=True,
                must_change_password=False,
            )
            maint = User(
                username="har_maint",
                email="hm@test.local",
                password_hash=hash_password("Pass1234"),
                is_superadmin=False,
                is_active=True,
                must_change_password=False,
            )
            db.add_all([viewer, maint])
            db.flush()
            proj = Project(name="HarProj")
            db.add(proj)
            db.flush()
            db.add(ProjectMember(project_id=proj.id, user_id=viewer.id, role="viewer"))
            db.add(ProjectMember(project_id=proj.id, user_id=maint.id, role="maintainer"))
            db.commit()
            pid_har = proj.id
            viewer_tok, _ = create_access_token(viewer, settings=settings2)
            maint_tok, _ = create_access_token(maint, settings=settings2)

        client2 = TestClient(app)
        r403 = client2.post(
            f"/api/v1/projects/{pid_har}/import/har",
            headers={"Authorization": f"Bearer {viewer_tok}"},
            files={"file": ("small.har", b"{}", "application/json")},
        )
        assert r403.status_code == 403
        r413 = client2.post(
            f"/api/v1/projects/{pid_har}/import/har",
            headers={"Authorization": f"Bearer {maint_tok}"},
            files={"file": ("big.har", b"x" * 256, "application/json")},
        )
        assert r413.status_code == 413
    finally:
        app.dependency_overrides.clear()
        engine2.dispose()


@pytest.mark.asyncio
async def test_phase14_audit_executor_calc_redos_redis_oidc_and_other_guards(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证 ReDoS/合法正则、$calc、_split_args、握手失败记 error、Cookie 隔离、Redis 与 OIDC。"""
    # 1. ReDoS 无括号连续重叠量词 & 反向引用拦截 + 合法正则放行
    for unsafe_pat in (r"a+a+a+a+b", r".*.*.*.*X", r"(.+)\1+X"):
        res_bad = evaluate_assertions(
            [{"type": "jsonpath_regex", "target": "$.s", "expected": unsafe_pat}],
            status_code=200,
            response_json={"s": "aaaa"},
            duration_ms=1,
        )
        assert res_bad[0]["passed"] is False, unsafe_pat
        assert "unsafe" in str(res_bad[0]["error"]).lower() or "redos" in str(
            res_bad[0]["error"]
        ).lower()

    for safe_pat, sample_val in (
        (r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", "user@example.com"),
        (r"^https?://.+/.+$", "https://api.example.com/v1"),
        (r"^\w+\s+\w+$", "hello world"),
        (r"^(\d+)?$", "123"),
    ):
        res_ok = evaluate_assertions(
            [{"type": "jsonpath_regex", "target": "$.s", "expected": safe_pat}],
            status_code=200,
            response_json={"s": sample_val},
            duration_ms=1,
        )
        assert res_ok[0]["passed"] is True, (safe_pat, res_ok)

    # 2. repeat_statuses_eq 非数字不崩溃 & $calc/$hmac_sha256/$random_date 修复
    rep_err = evaluate_assertions(
        [{"type": "repeat_statuses_eq", "target": "", "expected": [[200, "ok"], [200]]}],
        status_code=200,
        response_json={},
        duration_ms=1,
        repeat_statuses=[200, 200],
    )
    assert rep_err[0]["passed"] is False

    assert evaluate_dynamic_function("$calc(100000.5 + 0.25)") == "100000.75"
    assert evaluate_dynamic_function("$calc(-0.0)") == "0"
    assert evaluate_dynamic_function('$hmac_sha256(mysecret, "key=1&a=2")') == hmac.new(
        b"mysecret", b"key=1&a=2", hashlib.sha256
    ).hexdigest()
    assert evaluate_dynamic_function('$hmac_sha256(key="a=b", msg="c")') == hmac.new(
        b"a=b", b"c", hashlib.sha256
    ).hexdigest()
    with pytest.raises(TemplateFunctionError):
        evaluate_dynamic_function("$random_date(%q)")
    with pytest.raises(TemplateFunctionError):
        evaluate_dynamic_function('$date_offset(1, 0, "%q")')
    with pytest.raises(TemplateFunctionError):
        evaluate_dynamic_function('$random_date("%Y-%")')
    assert evaluate_dynamic_function('$date_offset(0, 0, "%%Y")') == "%Y"
    iso_sample = evaluate_dynamic_function('$date_offset(0, 0, "%Y-%m-%dT%H:%M:%S%z")')
    assert iso_sample.endswith("+0000")

    # 3. auth_config 握手失败记首条 error (含 DDT) 保 total == stream_lines == 2 & failed == 1
    monkeypatch.setattr(
        test_executor_mod,
        "create_ssrf_safe_httpx_client",
        lambda **kwargs: httpx.Client(
            transport=httpx.MockTransport(lambda req: httpx.Response(500, json={"err": "down"})),
            follow_redirects=False,
        ),
    )
    stream_auth_fail = tmp_path / "auth_fail.jsonl"
    fail_out = execute_run(
        {
            "run_id": 2001,
            "base_url": "http://127.0.0.1:8001",
            "auth_config": {
                "type": "http_login",
                "method": "POST",
                "path_or_url": "/login",
                "extract_source": "json",
                "extract_expr": "$.token",
            },
            "cases": [
                {
                    "case_id": 1,
                    "case_code": "TC_DDT_1",
                    "name": "DDT首条用例",
                    "phase": "main",
                    "dataset_rows": [{"row_name": "r1"}, {"row_name": "r2"}],
                    "request": {"method": "GET", "path": "/items"},
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                }
            ],
        },
        stream_path=stream_auth_fail,
    )
    assert fail_out["total"] == 2
    assert fail_out["failed"] == 1
    assert fail_out["skipped"] == 1
    assert fail_out["case_results"][0]["status"] == "error"
    assert fail_out["case_results"][1]["status"] == "skipped"
    assert len(stream_auth_fail.read_text(encoding="utf-8").splitlines()) == 2

    # 4. 跨角色 {{other_token}} 不刷新、persist_cookies=True 跨源不丢也不漏 Cookie、@missing 报错
    saw_other_hdrs: list[str] = []
    saw_origin_a_cookie_after_redirect = ""
    saw_origin_b_cookie = "UNSET"
    refresh_calls = 0

    def cookie_and_role_handler(request: httpx.Request) -> httpx.Response:
        nonlocal refresh_calls, saw_origin_a_cookie_after_redirect, saw_origin_b_cookie
        if request.url.path == "/oauth/token":
            refresh_calls += 1
            return httpx.Response(200, json={"access_token": "env_tok_1"})
        if request.url.path == "/cross-role":
            saw_other_hdrs.append(request.headers.get("Authorization", ""))
            return httpx.Response(401, json={"detail": "wrong role"})
        if request.url.path == "/set-cookie":
            return httpx.Response(
                200,
                json={"ok": True},
                headers={"Set-Cookie": "sid=stay_safe; Path=/"},
            )
        if request.url.host == "127.0.0.1" and request.url.path == "/redir":
            return httpx.Response(302, headers={"Location": "http://localhost:8001/external"})
        if request.url.host == "localhost" and request.url.path == "/external":
            saw_origin_b_cookie = request.headers.get("cookie", "")
            return httpx.Response(200, json={"ext": True})
        if request.url.host == "127.0.0.1" and request.url.path == "/check-cookie":
            saw_origin_a_cookie_after_redirect = request.headers.get("cookie", "")
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(404)

    monkeypatch.setattr(
        test_executor_mod,
        "create_ssrf_safe_httpx_client",
        lambda **kwargs: httpx.Client(
            transport=httpx.MockTransport(cookie_and_role_handler),
            follow_redirects=False,
        ),
    )
    iso_out = execute_run(
        {
            "run_id": 2002,
            "base_url": "http://127.0.0.1:8001",
            "persist_cookies": True,
            "global_vars": {"csec": "csec-1234", "other_token": "low_priv_tok"},
            "auth_config": {
                "type": "oauth2_client_credentials",
                "token_url": "http://127.0.0.1:8001/oauth/token",
                "client_id": "cid",
                "client_secret_key": "csec",
            },
            "cases": [
                {
                    "case_id": 10,
                    "case_code": "TC_ROLE",
                    "name": "跨角色401不刷新",
                    "phase": "main",
                    "request": {
                        "method": "GET",
                        "path": "/cross-role",
                        "headers": {"Authorization": "Bearer {{other_token}}"},
                    },
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                },
                {
                    "case_id": 11,
                    "case_code": "TC_CK_1",
                    "name": "种Cookie",
                    "phase": "main",
                    "request": {"method": "GET", "path": "/set-cookie"},
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                },
                {
                    "case_id": 12,
                    "case_code": "TC_CK_2",
                    "name": "跨源跳转不泄露不清空",
                    "phase": "main",
                    "request": {"method": "GET", "path": "/redir"},
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                },
                {
                    "case_id": 13,
                    "case_code": "TC_CK_3",
                    "name": "回原站Cookie保留",
                    "phase": "main",
                    "request": {"method": "GET", "path": "/check-cookie"},
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                },
                {
                    "case_id": 14,
                    "case_code": "TC_ALIAS_ERR",
                    "name": "未知别名报错",
                    "phase": "main",
                    "request": {"method": "GET", "path": "@missing_svc/ping"},
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                },
                {
                    "case_id": 15,
                    "case_code": "TC_FE_LP_ERR",
                    "name": "for_each与load_profile互斥",
                    "phase": "main",
                    "for_each": {"items_var": "arr"},
                    "load_profile": {"concurrency": 2, "total_requests": 4},
                    "request": {"method": "GET", "path": "/check-cookie"},
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                },
            ],
        }
    )
    assert refresh_calls == 1
    assert saw_other_hdrs == ["Bearer low_priv_tok"]
    assert saw_origin_b_cookie == ""
    assert "sid=stay_safe" in saw_origin_a_cookie_after_redirect
    assert iso_out["case_results"][4]["status"] == "error"
    assert "missing_svc" in str(iso_out["case_results"][4]["error_msg"])
    assert iso_out["case_results"][5]["status"] == "error"

    # 5. PUT /cases/{cid} 拦截 load_profile + retry (422)
    put_dir = tmp_path / "case_put"
    put_dir.mkdir(parents=True, exist_ok=True)
    _, _, api_client, api_engine = _setup_test_app(put_dir)
    try:
        pid_put = api_client.post("/api/v1/projects", json={"name": "PutMutex"}).json()["id"]
        created_tc = api_client.post(
            f"/api/v1/projects/{pid_put}/cases",
            json={
                "name": "MutexCase",
                "case_type": "positive",
                "request": {"method": "GET", "path": "/ping"},
                "assertions": [{"type": "status_code", "target": "", "expected": 200}],
            },
        )
        assert created_tc.status_code == 201
        cid_put = created_tc.json()["id"]
        mutex_resp = api_client.put(
            f"/api/v1/cases/{cid_put}",
            json={
                "load_profile": {"concurrency": 2, "total_requests": 4},
                "request": {"method": "GET", "path": "/ping", "retry": {"max_retries": 1}},
            },
        )
        assert mutex_resp.status_code == 422
    finally:
        app.dependency_overrides.clear()
        api_engine.dispose()

    # 6. InMemoryCoordinator _ephemeral 容量淘汰 & RedisCoordinator 恢复后兜底消费 _fallback
    mem = InMemoryCoordinator(max_keys=100)
    for idx in range(150):
        mem.set_ephemeral("oidc_state", f"s{idx}", {"idx": idx}, ttl_seconds=60)
    assert len(mem._ephemeral) <= 100

    class _FlakyRedis:
        def __init__(self) -> None:
            self.down = True

        def set(self, *args: Any, **kwargs: Any) -> Any:
            if self.down:
                raise RedisConnectionError("down")
            return True

        def getdel(self, *args: Any, **kwargs: Any) -> Any:
            if self.down:
                raise RedisConnectionError("down")
            return None

    rcoord = RedisCoordinator.__new__(RedisCoordinator)
    rcoord._fallback = InMemoryCoordinator()
    rcoord._redis_error_cls = RedisConnectionError
    rcoord._last_err_log_lock = threading.Lock()
    rcoord._last_err_log_at = {}
    flaky = _FlakyRedis()
    rcoord._client = flaky
    rcoord.set_ephemeral("oidc_state", "st_flaky", {"nonce": "ok"}, ttl_seconds=60)
    flaky.down = False  # Redis 恢复后但 key 在本地 _fallback
    assert rcoord.pop_ephemeral("oidc_state", "st_flaky") == {"nonce": "ok"}

    # 7. OIDC 30s 强制刷新冷却 & 上游非 JSON 返 502
    oidc_service.clear_oidc_caches()
    jwks_calls = 0

    def oidc_cool_handler(request: httpx.Request) -> httpx.Response:
        nonlocal jwks_calls
        if request.url.path == "/bad-json":
            return httpx.Response(200, text="<html>502</html>")
        if request.url.path == "/jwks.json":
            jwks_calls += 1
            return httpx.Response(200, json={"keys": [{"kty": "RSA", "kid": f"k{jwks_calls}"}]})
        return httpx.Response(404)

    bad_oidc_settings = Settings(
        app_env="dev",
        database_url="sqlite:///ignored.db",
        oidc_enabled=True,
        oidc_discovery_url="https://idp.test/bad-json",
        oidc_client_id="cid",
        oidc_redirect_uri="http://localhost:8000/cb",
        allow_private_network_urls=True,
    )
    cool_transport = httpx.MockTransport(oidc_cool_handler)
    with pytest.raises(oidc_service.OIDCAuthError) as exc_info:
        await oidc_service._fetch_oidc_discovery(bad_oidc_settings, transport=cool_transport)
    assert exc_info.value.status_code == 502

    # 首次拉取 -> 第 1 次 force_refresh=True 允许 -> 立即第 2 次 force_refresh=True 命中冷却
    await oidc_service._fetch_oidc_jwks_keys(
        "https://idp.test/jwks.json", bad_oidc_settings, transport=cool_transport
    )
    await oidc_service._fetch_oidc_jwks_keys(
        "https://idp.test/jwks.json",
        bad_oidc_settings,
        transport=cool_transport,
        force_refresh=True,
    )
    await oidc_service._fetch_oidc_jwks_keys(
        "https://idp.test/jwks.json",
        bad_oidc_settings,
        transport=cool_transport,
        force_refresh=True,
    )
    assert jwks_calls == 2
