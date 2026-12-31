"""Phase 30（ADR-044）专项回归测试：SSE 流式 HTTP 与 GraphQL 轻量契约全链路验证。"""

from __future__ import annotations

import ast
import io
import json
import os
import socket
import subprocess
import sys
import threading
import time
import zipfile
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, get_db, init_db
from api_pilot.engine.test_executor import execute_run
from api_pilot.main import app
from api_pilot.models import (
    ApiEndpoint,
    Environment,
    Project,
    ProjectMember,
    TestCase,
    TestSuite,
    User,
)
from api_pilot.schemas.test_case import (
    AssertionRule,
    CaseDebugDraft,
    GraphQLRequestSpec,
    LoadProfile,
    PollConfig,
    RequestSpec,
    TestCaseSpec,
)
from api_pilot.services.ai_gen.sanitizer import sanitize_ungrounded_success_assertions
from api_pilot.services.ai_gen.single_endpoint import generate_test_cases_for_endpoint
from api_pilot.services.ai_repairer import (
    _ASSERTION_STRENGTH_WEIGHT,
    RepairNotAllowedError,
    _enforce_repair_invariants,
    validate_no_assertion_weakening,
)
from api_pilot.services.auth_service import create_access_token, hash_password
from api_pilot.services.case_hygiene import (
    _apply_h3_schema_assertion,
    _apply_h8_load_assertion_guard,
    _apply_h20_graphql_errors_guard,
)
from api_pilot.services.case_storage import save_case_yaml
from api_pilot.services.debug_service import build_sanitized_curl_command
from api_pilot.services.portable_yaml import export_project_bundle_yaml
from api_pilot.services.pytest_exporter import export_suite_as_pytest_zip
from api_pilot.services.response_probe import ProbeObservation
from api_pilot.specs.graphql_parser import (
    GraphQLParseError,
    parse_graphql_bytes,
    parse_graphql_introspection_dict,
    parse_graphql_sdl,
)
from target_app.main import app as target_app, reset_state as reset_target_store


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.fixture
def target_server_url() -> Iterator[str]:
    """在本地随机端口启动 target_app（含 /events/stream、/events/secure-stream、/graphql）。"""
    reset_target_store()
    port = _pick_free_port()
    config = uvicorn.Config(
        target_app,
        host="127.0.0.1",
        port=port,
        log_level="warning",
        access_log=False,
    )
    server = uvicorn.Server(config)
    server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + 10.0
    ready = False
    while time.monotonic() < deadline:
        try:
            resp = httpx.get(f"{base_url}/health", timeout=0.5, trust_env=False)
            if resp.status_code == 200:
                ready = True
                break
        except httpx.HTTPError:
            pass
        time.sleep(0.05)
    assert ready, "target_app uvicorn server failed to start in time"

    try:
        yield base_url
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
        reset_target_store()


class _BoundarySseHandler(BaseHTTPRequestHandler):
    """用于覆盖超大字节体与 401 自动刷新重连的极简本地 SSE 服务。"""

    auth_attempts = 0
    login_attempts = 0

    def log_message(self, _format: str, *_args: Any) -> None:  # noqa: D102
        return None

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or "0")
        if length > 0:
            self.rfile.read(length)

        if self.path == "/auth/login":
            _BoundarySseHandler.login_attempts += 1
            tok = (
                "stale-sse-token-v1"
                if _BoundarySseHandler.login_attempts == 1
                else "fresh-sse-token-2026"
            )
            raw = json.dumps({"token": tok}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return

        if self.path == "/sse/huge":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            chunk = ("data: " + ("X" * 16384) + "\n\n").encode("utf-8")
            try:
                for _ in range(30):
                    self.wfile.write(chunk)
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
                return
            return

        if self.path == "/sse/slow":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            try:
                self.wfile.write(b'event: delta\ndata: {"chunk":"first"}\n\n')
                self.wfile.flush()
                time.sleep(1.5)
                self.wfile.write(b'event: delta\ndata: {"chunk":"too-late"}\n\n')
                self.wfile.flush()
            except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
                return
            return

        if self.path == "/sse/refresh-once":
            _BoundarySseHandler.auth_attempts += 1
            auth_hdr = self.headers.get("Authorization", "")
            if auth_hdr != "Bearer fresh-sse-token-2026":
                raw = json.dumps({"detail": "expired token"}).encode("utf-8")
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            body = (
                b'event: delta\ndata: {"status":"refreshed","ok":true}\n\n'
                b"event: done\ndata: [DONE]\n\n"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        self.send_response(404)
        self.end_headers()


@pytest.fixture
def boundary_sse_url() -> Iterator[str]:
    _BoundarySseHandler.auth_attempts = 0
    _BoundarySseHandler.login_attempts = 0
    server = ThreadingHTTPServer(("127.0.0.1", 0), _BoundarySseHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def _make_isolated_db(tmp_path: Path, name: str = "p30.db") -> tuple[Any, Any, Path]:
    db_path = tmp_path / name
    engine = create_db_engine(f"sqlite:///{db_path.as_posix()}")
    init_db(engine)
    session_factory = sessionmaker(
        bind=engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    return engine, session_factory, db_path


def _seed_project_and_user(
    db: Session,
    *,
    base_url: str,
    env_vars: dict[str, Any] | None = None,
    settings: Settings | None = None,
) -> tuple[User, Project, Environment, str]:
    user = User(
        username="p30_owner",
        email="p30_owner@example.com",
        password_hash=hash_password("P30StrongPass!2026"),
        is_superadmin=True,
        is_active=True,
    )
    db.add(user)
    db.flush()

    project = Project(name="Phase 30 SSE & GraphQL Demo", description="Phase 30 test project")
    db.add(project)
    db.flush()

    db.add(ProjectMember(project_id=project.id, user_id=user.id, role="admin"))
    env = Environment(
        project_id=project.id,
        name="local",
        base_url=base_url,
        global_vars=dict(env_vars or {}),
    )
    db.add(env)
    db.commit()
    token, _ttl = create_access_token(user, settings=settings or get_settings())
    return user, project, env, token


def _make_api_client(
    session_factory: Any,
    cases_dir: Path,
    *,
    allow_private: bool = True,
) -> tuple[TestClient, Settings]:
    settings = Settings(
        llm_mode="mock",
        cases_dir=str(cases_dir),
        allow_private_network_urls=allow_private,
        auth_enabled=True,
    )

    def _override_db() -> Iterator[Session]:
        s = session_factory()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: settings
    return TestClient(app), settings


# ---------------------------------------------------------------------------
# 1. 协议 Schema 互斥校验（SSE 与 GraphQL）
# ---------------------------------------------------------------------------


def test_sse_and_graphql_schema_mutual_exclusion() -> None:
    """校验 SSE 子参数/冲突特性互斥与 GraphQL body/方法约束。"""
    # 未启用 stream_mode="sse" 时禁止单独设置流式子参数
    with pytest.raises(ValidationError, match="stream_mode"):
        RequestSpec(method="POST", path="/events/stream", max_events=10)
    with pytest.raises(ValidationError, match="stream_mode"):
        RequestSpec(method="POST", path="/events/stream", stop_on_data="[DONE]")
    with pytest.raises(ValidationError, match="stream_mode"):
        RequestSpec(method="POST", path="/events/stream", stream_timeout_ms=5000)

    # stream_mode="sse" 与 poll_until / repeat > 1 互斥
    with pytest.raises(ValidationError, match="poll_until"):
        RequestSpec(
            method="POST",
            path="/events/stream",
            stream_mode="sse",
            poll_until=PollConfig(
                until_assertions=[
                    AssertionRule(type="jsonpath_eq", target="$.done", expected=True)
                ]
            ),
        )
    with pytest.raises(ValidationError, match="repeat"):
        RequestSpec(method="POST", path="/events/stream", stream_mode="sse", repeat=2)

    # TestCaseSpec: stream_mode="sse" 与 load_profile / for_each 互斥
    base_req = RequestSpec(method="POST", path="/events/stream", stream_mode="sse")
    base_asserts = [AssertionRule(type="status_code", target="", expected=200)]
    with pytest.raises(ValidationError, match="load_profile"):
        TestCaseSpec(
            name="sse-load-conflict",
            case_type="positive",
            request=base_req,
            assertions=base_asserts,
            load_profile=LoadProfile(concurrency=2, total_requests=4),
        )
    with pytest.raises(ValidationError, match="for_each"):
        TestCaseSpec(
            name="sse-foreach-conflict",
            case_type="positive",
            request=base_req,
            assertions=base_asserts,
            for_each={"items_var": "items"},  # type: ignore[arg-type]
        )
    with pytest.raises(ValidationError, match="for_each"):
        CaseDebugDraft(
            name="debug-sse-foreach-conflict",
            request=base_req,
            assertions=base_asserts,
            for_each={"items_var": "items"},  # type: ignore[arg-type]
        )

    # GraphQL 与其它 body 互斥且强制 POST
    gql = GraphQLRequestSpec(query="query { products { id } }")
    with pytest.raises(ValidationError, match="POST"):
        RequestSpec(method="GET", path="/graphql", graphql=gql)
    with pytest.raises(ValidationError, match="Only one request body mode"):
        RequestSpec(
            method="POST",
            path="/graphql",
            graphql=gql,
            json_body={"query": "conflict"},
        )


# ---------------------------------------------------------------------------
# 2. SSE 端到端执行、5 类流式断言、提取、脱敏与调试接口
# ---------------------------------------------------------------------------


def test_sse_e2e_execution_assertions_extraction_redaction_and_debug(
    tmp_path: Path,
    target_server_url: str,
) -> None:
    """验证 /events/stream 真实流消费、5 类断言、sse_concat 提取、敏感脱敏与 debug 接口。"""
    # 核验 target_app.openapi() 仍严格保持既有 7 个 REST 路径（8 个操作）零回归
    openapi_doc = target_app.openapi()
    openapi_paths = set(openapi_doc.get("paths", {}).keys())
    assert "/events/stream" not in openapi_paths
    assert "/events/secure-stream" not in openapi_paths
    assert "/graphql" not in openapi_paths
    assert len(openapi_paths) == 7
    total_ops = sum(len(methods) for methods in openapi_doc.get("paths", {}).values())
    assert total_ops == 8

    cases_dir = tmp_path / "cases"
    cases_dir.mkdir()
    engine, session_factory, _ = _make_isolated_db(tmp_path, "p30_sse_e2e.db")
    client, settings = _make_api_client(session_factory, cases_dir, allow_private=True)

    try:
        with session_factory() as db:
            _user, project, env, token = _seed_project_and_user(
                db, base_url=target_server_url, settings=settings
            )
            project_id, env_id = project.id, env.id

            # 1) 直接测试 execute_run（含正向 5 类 SSE 断言 + 脱敏样本 + 提取 + 负向断言失败用例）
            run_payload = {
                "run_id": 101,
                "base_url": target_server_url,
                "allow_private_network_urls": True,
                "include_extracted_vars": True,
                "global_vars": {"prompt_word": "pilot"},
                "cases": [
                    {
                        "id": 1,
                        "case_code": "TC_SSE_OK",
                        "name": "SSE 正向流式消费与脱敏",
                        "request": {
                            "method": "POST",
                            "path": "/events/stream",
                            "json_body": {
                                "prompt": "{{prompt_word}}",
                                "chunks": 3,
                                "delay_ms": 5,
                                "emit_done": True,
                                "include_secret_sample": True,
                            },
                            "stream_mode": "sse",
                            "max_events": 20,
                            "stream_timeout_ms": 5000,
                            "stop_on_data": "[DONE]",
                        },
                        "extract": [
                            {
                                "var_name": "concat_out",
                                "source": "text",
                                "expression": "sse_concat",
                            },
                            {
                                "var_name": "finish_reason",
                                "source": "json",
                                "jsonpath": "$.finish_reason",
                            },
                        ],
                        "assertions": [
                            {"type": "status_code", "target": "", "expected": 200},
                            {"type": "ttfb_lt", "target": "", "expected": 3000},
                            {"type": "sse_event_count_gte", "target": "", "expected": 4},
                            {"type": "sse_any_data_contains", "target": "", "expected": "pilot-2"},
                            {"type": "sse_concat_contains", "target": "", "expected": "pilot-3"},
                            {
                                "type": "sse_last_jsonpath_eq",
                                "target": "$.finish_reason",
                                "expected": "stop",
                            },
                        ],
                    },
                    {
                        "id": 2,
                        "case_code": "TC_SSE_FAIL",
                        "name": "SSE 断言失败边界核验",
                        "request": {
                            "method": "POST",
                            "path": "/events/stream",
                            "json_body": {"prompt": "hi", "chunks": 2, "delay_ms": 2},
                            "stream_mode": "sse",
                            "stop_on_data": "[DONE]",
                        },
                        "assertions": [
                            {"type": "sse_event_count_gte", "target": "", "expected": 99},
                            {
                                "type": "sse_last_jsonpath_eq",
                                "target": "$.finish_reason",
                                "expected": "length",
                            },
                        ],
                    },
                ],
            }
            summary = execute_run(run_payload)
            assert summary["passed"] == 1
            assert summary["failed"] == 1

            ok_res = summary["case_results"][0]
            assert ok_res["status"] == "passed"
            sse_snap = ok_res["actual_response"]["sse"]
            assert sse_snap["event_count"] == 4  # 3 delta + 1 summary; [DONE] 不计入
            assert sse_snap["stopped_by_sentinel"] is True
            assert sse_snap["ttfb_ms"] >= 0
            assert sse_snap["first_event_ms"] >= 0
            assert sse_snap["bytes_read"] > 0
            # 验证敏感字段 api_key 在 actual_response.sse 快照中被彻底脱敏
            serialized_resp = json.dumps(ok_res["actual_response"], ensure_ascii=False)
            assert "sk-live-secret-should-mask-9999" not in serialized_resp
            # 验证 sse_concat 与末帧 JSONPath 提取（同时确认提取预览亦不含敏感明文）
            extracted_raw = ok_res["extracted_vars"]
            assert isinstance(extracted_raw, dict)
            assert extracted_raw["finish_reason"]["value"] == "stop"
            assert "pilot-1" in str(extracted_raw["concat_out"]["value"])
            assert "sk-live-secret-should-mask-9999" not in str(
                extracted_raw["concat_out"]["value"]
            )

            fail_res = summary["case_results"][1]
            assert fail_res["status"] == "failed"
            assert all(not item["passed"] for item in fail_res["assertion_results"])

        # 2) 通过 /api/v1/projects/{pid}/cases/debug 隔离子进程验证 SSE 调试与 cURL -N
        resp = client.post(
            f"/api/v1/projects/{project_id}/cases/debug",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "env_id": env_id,
                "draft_case": {
                    "name": "在线调试 SSE",
                    "request": {
                        "method": "POST",
                        "path": "/events/stream",
                        "json_body": {"prompt": "dbg", "chunks": 2, "delay_ms": 2},
                        "stream_mode": "sse",
                        "max_events": 120,  # 超过调试 50 封顶，应被自动封顶
                        "stream_timeout_ms": 60000,  # 超过调试 15000 封顶
                        "stop_on_data": "[DONE]",
                    },
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": 200},
                        {"type": "sse_event_count_gte", "target": "", "expected": 3},
                    ],
                },
            },
        )
        assert resp.status_code == 200, resp.text
        dbg_data = resp.json()
        assert dbg_data["status"] == "passed"
        assert dbg_data["actual_response"]["sse"]["event_count"] == 3
        assert " -N " in f" {dbg_data['curl_command']} "

        curl_sse = build_sanitized_curl_command(
            {
                "method": "POST",
                "url": f"{target_server_url}/events/stream",
                "headers": {"Accept": "text/event-stream"},
                "stream_mode": "sse",
            }
        )
        assert " -N " in f" {curl_sse} "
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


# ---------------------------------------------------------------------------
# 3. SSE 边界与安全防线（max_events、超时、体积超限、SSRF、401 刷新）
# ---------------------------------------------------------------------------


def test_sse_boundaries_timeout_max_events_size_ssrf_and_401_refresh(
    target_server_url: str,
    boundary_sse_url: str,
) -> None:
    """验证 SSE 的 max_events 截断、stream_timeout_ms、体积上限、SSRF 拦截与 401 自动续期。"""
    # 1) max_events 提前截断
    res_max = execute_run(
        {
            "run_id": 201,
            "base_url": target_server_url,
            "allow_private_network_urls": True,
            "cases": [
                {
                    "id": 1,
                    "name": "max-events-cap",
                    "request": {
                        "method": "POST",
                        "path": "/events/stream",
                        "json_body": {"prompt": "cap", "chunks": 6, "delay_ms": 2},
                        "stream_mode": "sse",
                        "max_events": 2,
                    },
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": 200},
                        {"type": "sse_event_count_gte", "target": "", "expected": 2},
                    ],
                }
            ],
        }
    )
    assert res_max["passed"] == 1
    sse_cap = res_max["case_results"][0]["actual_response"]["sse"]
    assert sse_cap["event_count"] == 2
    assert sse_cap["truncated_reason"] == "max_events"

    # 2) stream_timeout_ms 超时优雅截断（保留已收到的首帧）
    res_timeout = execute_run(
        {
            "run_id": 202,
            "base_url": boundary_sse_url,
            "allow_private_network_urls": True,
            "cases": [
                {
                    "id": 2,
                    "name": "sse-timeout-graceful",
                    "request": {
                        "method": "POST",
                        "path": "/sse/slow",
                        "stream_mode": "sse",
                        "stream_timeout_ms": 500,
                    },
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": 200},
                        {"type": "sse_event_count_gte", "target": "", "expected": 1},
                        {"type": "sse_any_data_contains", "target": "", "expected": "first"},
                    ],
                }
            ],
        }
    )
    assert res_timeout["passed"] == 1
    sse_to = res_timeout["case_results"][0]["actual_response"]["sse"]
    assert sse_to["truncated_reason"] == "timeout"
    assert sse_to["event_count"] == 1

    # 3) max_response_bytes 字节上限强阻断
    res_huge = execute_run(
        {
            "run_id": 203,
            "base_url": boundary_sse_url,
            "allow_private_network_urls": True,
            "max_response_bytes": 32 * 1024,
            "cases": [
                {
                    "id": 3,
                    "name": "sse-huge-blocked",
                    "request": {
                        "method": "POST",
                        "path": "/sse/huge",
                        "stream_mode": "sse",
                        "max_events": 100,
                    },
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                }
            ],
        }
    )
    assert res_huge["failed"] == 1
    assert res_huge["case_results"][0]["status"] == "error"
    assert "exceeded maximum allowed size" in (res_huge["case_results"][0]["error_msg"] or "")

    # 4) SSRF 防护：云元数据永远拦截 & 关闭私网访问拦截 127.0.0.1
    res_meta = execute_run(
        {
            "run_id": 204,
            "base_url": "http://169.254.169.254",
            "allow_private_network_urls": True,
            "cases": [
                {
                    "id": 4,
                    "name": "sse-ssrf-meta",
                    "request": {
                        "method": "GET",
                        "path": "/latest/meta-data/",
                        "stream_mode": "sse",
                    },
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                }
            ],
        }
    )
    assert res_meta["failed"] == 1
    assert res_meta["case_results"][0]["status"] == "error"
    assert "SSRF" in (res_meta["case_results"][0]["error_msg"] or "").upper() or "blocked" in (
        res_meta["case_results"][0]["error_msg"] or ""
    ).lower()

    res_loopback_denied = execute_run(
        {
            "run_id": 205,
            "base_url": target_server_url,
            "allow_private_network_urls": False,
            "cases": [
                {
                    "id": 5,
                    "name": "sse-ssrf-loopback",
                    "request": {
                        "method": "POST",
                        "path": "/events/stream",
                        "stream_mode": "sse",
                    },
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                }
            ],
        }
    )
    assert res_loopback_denied["failed"] == 1
    assert res_loopback_denied["case_results"][0]["status"] == "error"

    # 5) 401 鉴权过期自动触发 auth_config(http_login) 刷新并重连 SSE 流
    res_refresh = execute_run(
        {
            "run_id": 206,
            "base_url": boundary_sse_url,
            "allow_private_network_urls": True,
            "auth_config": {
                "type": "http_login",
                "method": "POST",
                "path_or_url": "/auth/login",
                "extract_source": "json",
                "extract_expr": "$.token",
                "inject_header": "Authorization",
                "token_prefix": "Bearer",
                "refresh_on_401": True,
            },
            "cases": [
                {
                    "id": 6,
                    "name": "sse-401-refresh",
                    "request": {
                        "method": "POST",
                        "path": "/sse/refresh-once",
                        "stream_mode": "sse",
                        "stop_on_data": "[DONE]",
                    },
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": 200},
                        {
                            "type": "sse_last_jsonpath_eq",
                            "target": "$.status",
                            "expected": "refreshed",
                        },
                    ],
                }
            ],
        }
    )
    assert res_refresh["passed"] == 1, res_refresh
    assert _BoundarySseHandler.login_attempts == 2
    assert _BoundarySseHandler.auth_attempts >= 2


# ---------------------------------------------------------------------------
# 4. SSE & GraphQL 卫生规则与 AI 自愈护栏校验
# ---------------------------------------------------------------------------


def test_sse_hygiene_and_repairer_invariants() -> None:
    """校验 H3/H8 跳过 SSE 流式用例、ai_repairer 锁定 stream_mode 及防断言放宽。"""
    sse_spec = TestCaseSpec(
        case_code="TC_SSE_H",
        name="SSE 用例不触发 H3/H8",
        case_type="positive",
        request=RequestSpec(method="POST", path="/events/stream", stream_mode="sse"),
        assertions=[
            AssertionRule(type="status_code", target="", expected=200),
            AssertionRule(type="ttfb_lt", target="", expected=1500),
            AssertionRule(type="sse_event_count_gte", target="", expected=2),
            AssertionRule(type="sse_concat_contains", target="", expected="hello"),
        ],
    )
    fake_obs = ProbeObservation(
        endpoint_id=1,
        method="POST",
        path="/events/stream",
        status="ok",
        status_code=200,
        schema_conformance=True,
    )
    checked_h3, warn_h3 = _apply_h3_schema_assertion(sse_spec, fake_obs)
    assert warn_h3 == []
    assert all(a.type != "json_schema" for a in checked_h3.assertions)

    checked_h8, warn_h8 = _apply_h8_load_assertion_guard(
        sse_spec, None, preferred_load_profile=None
    )
    assert warn_h8 == []
    assert len(checked_h8.assertions) == len(sse_spec.assertions)

    # AI 自愈不变量必须锁定 request.stream_mode（无论 AI 试图清除还是擅自新增）
    orig = sse_spec.model_dump()
    tampered = json.loads(json.dumps(orig))
    tampered["request"]["stream_mode"] = None
    locked = _enforce_repair_invariants(orig, tampered)
    assert locked["request"]["stream_mode"] == "sse"

    rest_orig = {
        "name": "rest-case",
        "request": {"method": "GET", "path": "/products"},
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    rest_tampered = {
        "name": "rest-case",
        "request": {"method": "GET", "path": "/products", "stream_mode": "sse"},
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    rest_locked = _enforce_repair_invariants(rest_orig, rest_tampered)
    assert rest_locked["request"].get("stream_mode") is None

    # 5 类 SSE 断言已登记权重，删光 SSE 断言退化为仅 status_code 必须被防放宽拒绝
    for sse_type in (
        "ttfb_lt",
        "sse_event_count_gte",
        "sse_any_data_contains",
        "sse_concat_contains",
        "sse_last_jsonpath_eq",
    ):
        assert sse_type in _ASSERTION_STRENGTH_WEIGHT
    weakened_spec = sse_spec.model_copy(
        update={"assertions": [AssertionRule(type="status_code", target="", expected=200)]}
    )
    with pytest.raises(RepairNotAllowedError):
        validate_no_assertion_weakening(sse_spec, weakened_spec)


# ---------------------------------------------------------------------------
# 5. GraphQL 零依赖契约解析器（Introspection JSON + SDL + 异常/循环防 DoS）
# ---------------------------------------------------------------------------


def test_graphql_zero_dep_parser_introspection_and_sdl() -> None:
    """验证 Introspection JSON 与 SDL 解析、extend type、循环引用保护与忽略 Subscription。"""
    sdl = '''
    """电商 GraphQL Schema"""
    scalar DateTime

    enum OrderStatus {
      CREATED
      PAID
    }

    input CreateOrderInput {
      productId: Int!
      quantity: Int! = 1
      note: String
    }

    type Node {
      id: ID!
      parent: Node
      children: [Node!]!
    }

    type Product {
      id: Int!
      name: String!
      price: Float
    }

    type Query {
      "按 ID 查询商品"
      product(id: Int!): Product
      legacyTree(rootId: ID!): Node @deprecated(reason: "use v2")
    }

    extend type Query {
      products(category: String): [Product!]!
    }

    type Mutation {
      createOrder(input: CreateOrderInput!): OrderStatus!
    }

    type Subscription {
      orderUpdated(orderId: ID!): OrderStatus
    }
    '''
    eps = parse_graphql_sdl(sdl, endpoint_path="/api/graphql")
    paths = {ep.path for ep in eps}
    # 明确包含 Query/Mutation，严禁包含 Subscription
    assert paths == {
        "/api/graphql#query.product",
        "/api/graphql#query.legacyTree",
        "/api/graphql#query.products",
        "/api/graphql#mutation.createOrder",
    }
    ep_map = {ep.path: ep for ep in eps}
    assert ep_map["/api/graphql#query.legacyTree"].is_spec_deprecated is True
    assert ep_map["/api/graphql#query.product"].method == "POST"
    assert ep_map["/api/graphql#query.product"].request_schema["protocol"] == "graphql"
    assert "product(id: $id)" in ep_map["/api/graphql#query.product"].request_schema["graphql"][
        "default_query"
    ]
    # 自引用类型 Node 不会死循环，且返回合法 JSON Schema
    assert ep_map["/api/graphql#query.legacyTree"].response_schema["schema"]["type"] == "object"

    # Introspection JSON 往返测试（复用 target_app 的 __schema）
    introspection_resp = TestClient(target_app).post(
        "/graphql", json={"query": "{ __schema { queryType { name } } }"}
    )
    assert introspection_resp.status_code == 200
    intro_eps = parse_graphql_introspection_dict(
        introspection_resp.json(), endpoint_path="/graphql"
    )
    assert {ep.path for ep in intro_eps} == {
        "/graphql#query.products",
        "/graphql#query.product",
        "/graphql#query.myOrders",
        "/graphql#mutation.createOrder",
    }
    # 字节入口自动识别 JSON / SDL，非法内容抛出 GraphQLParseError
    assert len(parse_graphql_bytes(sdl.encode("utf-8"), endpoint_path="/graphql")) == 4
    with pytest.raises(GraphQLParseError):
        parse_graphql_sdl("type Subscription { onTick: String }")
    with pytest.raises(GraphQLParseError):
        parse_graphql_bytes(b"{invalid json")


# ---------------------------------------------------------------------------
# 6. GraphQL REST 导入（文本/文件/URL+SSRF）与字段级 Diff 影响分析
# ---------------------------------------------------------------------------


def test_url_import_ssrf_toggle_for_private_network(
    tmp_path: Path,
    target_server_url: str,
) -> None:
    """校验 127.0.0.1 导入在 allow_private=False 被 400 拦截、=True 放行 200。"""
    cases_dir = tmp_path / "cases"
    cases_dir.mkdir()
    engine, session_factory, _ = _make_isolated_db(tmp_path, "p30_url_ssrf_toggle.db")
    try:
        blocked_client, blocked_settings = _make_api_client(
            session_factory, cases_dir, allow_private=False
        )
        with session_factory() as db:
            _user, project, _env, token = _seed_project_and_user(
                db, base_url=target_server_url, settings=blocked_settings
            )
            pid = project.id
        headers = {"Authorization": f"Bearer {token}"}
        targets = (
            (
                f"/api/v1/projects/{pid}/openapi/import-url",
                f"{target_server_url}/openapi.json",
            ),
            (
                f"/api/v1/projects/{pid}/graphql/import-url",
                f"{target_server_url}/graphql",
            ),
        )

        for route, url in targets:
            blocked_resp = blocked_client.post(route, headers=headers, json={"url": url})
            assert blocked_resp.status_code == 400, blocked_resp.text

        allowed_client, _ = _make_api_client(
            session_factory, cases_dir, allow_private=True
        )
        for route, url in targets:
            allowed_resp = allowed_client.post(route, headers=headers, json={"url": url})
            assert allowed_resp.status_code == 200, allowed_resp.text
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_graphql_api_import_url_ssrf_and_field_diff_impact(
    tmp_path: Path,
    target_server_url: str,
) -> None:
    """验证 GraphQL 导入三入口、SSRF 阻断及字段级 contract_hash Diff 影响命中。"""
    cases_dir = tmp_path / "cases"
    cases_dir.mkdir()
    engine, session_factory, _ = _make_isolated_db(tmp_path, "p30_gql_api.db")
    client, settings = _make_api_client(session_factory, cases_dir, allow_private=True)

    try:
        with session_factory() as db:
            _user, project, _env, token = _seed_project_and_user(
                db, base_url=target_server_url, settings=settings
            )
            pid = project.id

        headers = {"Authorization": f"Bearer {token}"}

        # 1) 在线 import-url 拉取 target_app /graphql Introspection
        imp_url_resp = client.post(
            f"/api/v1/projects/{pid}/graphql/import-url",
            headers=headers,
            json={"url": f"{target_server_url}/graphql"},
        )
        assert imp_url_resp.status_code == 200, imp_url_resp.text
        imp_data = imp_url_resp.json()
        assert imp_data["created"] == 4
        assert imp_data["total"] == 4

        # 2) SSRF 阻断：拉取云元数据必须返回 400
        ssrf_resp = client.post(
            f"/api/v1/projects/{pid}/graphql/import-url",
            headers=headers,
            json={"url": "http://169.254.169.254/latest/meta-data/"},
        )
        assert ssrf_resp.status_code == 400

        # 3) 创建关联 /graphql#mutation.createOrder 的用例，测试 diff-text 字段变更影响命中
        eps_resp = client.get(f"/api/v1/projects/{pid}/endpoints", headers=headers)
        assert eps_resp.status_code == 200
        ep_items = eps_resp.json()
        create_order_ep = next(
            e for e in ep_items if e["path"] == "/graphql#mutation.createOrder"
        )
        case_resp = client.post(
            f"/api/v1/projects/{pid}/cases",
            headers=headers,
            json={
                "endpoint_id": create_order_ep["id"],
                "case_code": "TC_GQL_DIFF_01",
                "name": "GraphQL 创建订单",
                "case_type": "positive",
                "request": {
                    "method": "POST",
                    "path": "/graphql",
                    "graphql": {
                        "query": (
                            "mutation createOrder($productId: Int!, $quantity: Int!) "
                            "{ createOrder(productId: $productId, quantity: $quantity) { id } }"
                        ),
                        "variables": {"productId": 1, "quantity": 2},
                        "operation_name": "createOrder",
                    },
                },
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 200},
                    {"type": "jsonpath_exists", "target": "$.errors", "expected": False},
                ],
            },
        )
        assert case_resp.status_code == 201, case_resp.text

        # 4) 提交变更后的 SDL 执行 diff-text：createOrder 新增必填字段 couponCode，移除 myOrders
        updated_sdl = """
        type Product { id: Int! name: String! category: String price: Float stock: Int }
        type Order { id: Int! productId: Int quantity: Int totalPrice: Float status: String }
        type Query {
          products(category: String): [Product!]!
          product(id: Int!): Product
        }
        type Mutation {
          createOrder(productId: Int!, quantity: Int!, couponCode: String!): Order!
          cancelOrder(orderId: Int!): Boolean!
        }
        """
        diff_resp = client.post(
            f"/api/v1/projects/{pid}/graphql/diff-text",
            headers=headers,
            json={"schema_text": updated_sdl, "endpoint_path": "/graphql"},
        )
        assert diff_resp.status_code == 200, diff_resp.text
        diff_data = diff_resp.json()
        assert len(diff_data["added"]) == 1
        assert len(diff_data["deprecated"]) == 1
        changed_paths = {item["path"] for item in diff_data["changed"]}
        assert "/graphql#mutation.createOrder" in changed_paths
        impact = diff_data["impact_analysis"]
        assert impact is not None
        assert impact["impacted_case_count"] >= 1
        create_impact = next(
            item
            for item in impact["endpoints"]
            if item["path"] == "/graphql#mutation.createOrder"
        )
        assert any(c["case_code"] == "TC_GQL_DIFF_01" for c in create_impact["impacted_cases"])

        # 5) 文件上传导入 SDL 覆盖更新
        upload_resp = client.post(
            f"/api/v1/projects/{pid}/graphql/import?endpoint_path=/graphql",
            headers=headers,
            files={"file": ("schema.graphql", updated_sdl.encode("utf-8"), "text/plain")},
        )
        assert upload_resp.status_code == 200, upload_resp.text
        assert upload_resp.json()["created"] >= 1
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


# ---------------------------------------------------------------------------
# 7. GraphQL 真实执行（变量渲染、鉴权/错误结构）+ Bundle 脱敏 + Pytest ZIP 实跑
# ---------------------------------------------------------------------------


def test_graphql_and_sse_e2e_bundle_redaction_and_pytest_export_runnable(
    tmp_path: Path,
    target_server_url: str,
) -> None:
    """验证 GraphQL 模板渲染/鉴权/errors 执行、Bundle 脱敏，以及导出的 pytest ZIP 真跑全绿。"""
    cases_dir = tmp_path / "cases"
    cases_dir.mkdir()
    engine, session_factory, _ = _make_isolated_db(tmp_path, "p30_export.db")

    try:
        # 先向 target_app 注册并登录获取真实 JWT，验证 GraphQL 鉴权 Mutation
        with httpx.Client(base_url=target_server_url, trust_env=False) as hc:
            reg = hc.post(
                "/auth/register",
                json={
                    "username": "gql_buyer",
                    "email": "gql_buyer@example.com",
                    "password": "Password123!",
                },
            )
            assert reg.status_code in (200, 201), reg.text
            login = hc.post(
                "/auth/login",
                json={"username": "gql_buyer", "password": "Password123!"},
            )
            assert login.status_code == 200, login.text
            jwt_token = login.json()["data"]["access_token"]

        # 1) 端到端执行 GraphQL（变量渲染、鉴权成功、未鉴权返 $.errors 与 #fragment 剥离）
        gql_run = execute_run(
            {
                "run_id": 301,
                "base_url": target_server_url,
                "allow_private_network_urls": True,
                "global_vars": {"pid_var": 1, "qty_var": 2, "auth_token": jwt_token},
                "cases": [
                    {
                        "id": 1,
                        "case_code": "TC_GQL_PROD",
                        "name": "GraphQL 查询商品（带变量模板与 #fragment 剥离）",
                        "request": {
                            "method": "POST",
                            "path": "/graphql#query.product",
                            "graphql": {
                                "query": (
                                    "query product($id: Int!) { "
                                    "product(id: $id) { id name price } }"
                                ),
                                "variables": {"id": "{{pid_var}}"},
                                "operation_name": "product",
                            },
                        },
                        "extract": [
                            {
                                "var_name": "fetched_pid",
                                "source": "json",
                                "jsonpath": "$.data.product.id",
                            }
                        ],
                        "assertions": [
                            {"type": "status_code", "target": "", "expected": 200},
                            {"type": "jsonpath_exists", "target": "$.errors", "expected": False},
                            {"type": "jsonpath_eq", "target": "$.data.product.id", "expected": 1},
                        ],
                    },
                    {
                        "id": 2,
                        "case_code": "TC_GQL_ORDER_OK",
                        "name": "GraphQL 鉴权下单成功",
                        "request": {
                            "method": "POST",
                            "path": "/graphql",
                            "headers": {"Authorization": "Bearer {{auth_token}}"},
                            "graphql": {
                                "query": (
                                    "mutation createOrder($productId: Int!, $quantity: Int!) { "
                                    "createOrder(productId: $productId, quantity: $quantity) "
                                    "{ id productId quantity status } }"
                                ),
                                "variables": {
                                    "productId": "{{fetched_pid}}",
                                    "quantity": "{{qty_var}}",
                                },
                                "operation_name": "createOrder",
                            },
                        },
                        "assertions": [
                            {"type": "status_code", "target": "", "expected": 200},
                            {"type": "jsonpath_exists", "target": "$.errors", "expected": False},
                            {
                                "type": "jsonpath_eq",
                                "target": "$.data.createOrder.status",
                                "expected": "created",
                            },
                        ],
                    },
                    {
                        "id": 3,
                        "case_code": "TC_GQL_UNAUTH",
                        "name": "GraphQL 未鉴权下单校验 errors",
                        "request": {
                            "method": "POST",
                            "path": "/graphql",
                            "graphql": {
                                "query": (
                                    "mutation createOrder($productId: Int!, $quantity: Int!) { "
                                    "createOrder(productId: $productId, quantity: $quantity) "
                                    "{ id } }"
                                ),
                                "variables": {"productId": 1, "quantity": 1},
                                "operation_name": "createOrder",
                            },
                        },
                        "assertions": [
                            {"type": "status_code", "target": "", "expected": 200},
                            {"type": "jsonpath_exists", "target": "$.errors", "expected": True},
                            {
                                "type": "jsonpath_eq",
                                "target": "$.errors[0].extensions.code",
                                "expected": "UNAUTHENTICATED",
                            },
                        ],
                    },
                ],
            }
        )
        assert gql_run["passed"] == 3, gql_run
        assert gql_run["failed"] == 0
        # 确认 actual_request URL 已剥离 #query.product
        assert "#" not in gql_run["case_results"][0]["actual_request"]["url"]

        # 2) 构建套件并测试 Bundle 脱敏 + pytest_exporter ZIP 导出并在子进程真实运行 pytest
        with session_factory() as db:
            _user, project, env, _tok = _seed_project_and_user(
                db,
                base_url=target_server_url,
                env_vars={"target_pid": "1"},
            )

            tc_sse = TestCase(
                project_id=project.id,
                case_code="TC_EXP_SSE_01",
                module="sse",
                name="导出验证-SSE流式",
                case_type="positive",
                priority="P0",
                request_data={
                    "method": "POST",
                    "path": "/events/stream",
                    "json_body": {"prompt": "zip", "chunks": 2, "delay_ms": 2},
                    "stream_mode": "sse",
                    "max_events": 10,
                    "stream_timeout_ms": 5000,
                    "stop_on_data": "[DONE]",
                },
                extract_rules=[
                    {"var_name": "sse_text", "source": "text", "expression": "sse_concat"},
                ],
                assertions=[
                    {"type": "status_code", "target": "", "expected": 200},
                    {"type": "ttfb_lt", "target": "", "expected": 3000},
                    {"type": "sse_event_count_gte", "target": "", "expected": 3},
                    {"type": "sse_any_data_contains", "target": "", "expected": "zip-1"},
                    {"type": "sse_concat_contains", "target": "", "expected": "zip-2"},
                    {"type": "sse_last_jsonpath_eq", "target": "$.done", "expected": True},
                ],
            )
            tc_gql = TestCase(
                project_id=project.id,
                case_code="TC_EXP_GQL_01",
                module="graphql",
                name="导出验证-GraphQL查询与变量脱敏",
                case_type="positive",
                priority="P0",
                request_data={
                    "method": "POST",
                    "path": "/graphql",
                    "graphql": {
                        "query": (
                            "query product($id: Int!) { product(id: $id) { id name price } }"
                        ),
                        "variables": {"id": 1, "api_key": "plain-gql-secret-do-not-export"},
                        "operation_name": "product",
                    },
                },
                assertions=[
                    {"type": "status_code", "target": "", "expected": 200},
                    {"type": "jsonpath_exists", "target": "$.errors", "expected": False},
                    {"type": "jsonpath_eq", "target": "$.data.product.id", "expected": 1},
                ],
            )
            db.add_all([tc_sse, tc_gql])
            db.flush()
            for tc in (tc_sse, tc_gql):
                save_case_yaml(db, tc, cases_dir=cases_dir)
            suite = TestSuite(
                project_id=project.id,
                name="Phase30 Export Suite",
                case_ids=[tc_sse.id, tc_gql.id],
            )
            db.add(suite)
            db.commit()

            # 校验 Portable YAML Bundle 导出对 GraphQL variables 敏感键脱敏
            bundle_yaml = export_project_bundle_yaml(db, project, mask_secrets=True)
            assert "plain-gql-secret-do-not-export" not in bundle_yaml

            # 导出独立 pytest ZIP 并校验源码语法 + 敏感脱敏
            zip_bytes, _filename = export_suite_as_pytest_zip(
                db,
                suite,
                env=env,
                cases_dir=cases_dir,
            )

        extract_dir = tmp_path / "exported_pytest"
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
            zf.extractall(extract_dir)
            names = set(zf.namelist())
            assert "helpers.py" in names
            assert "cases_data.json" in names
            # 所有 .py 文件必须通过 ast.parse 静态校验
            for fname in names:
                if fname.endswith(".py"):
                    ast.parse(zf.read(fname).decode("utf-8"), filename=fname)
            # 导出数据包不得泄露明文敏感 GraphQL 变量
            cases_raw = zf.read("cases_data.json").decode("utf-8")
            assert "plain-gql-secret-do-not-export" not in cases_raw

        # 在隔离子进程真实执行导出的 pytest 项目对抗本地 target_app
        run_env = dict(os.environ)
        run_env["BASE_URL"] = target_server_url
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-q"],
            cwd=str(extract_dir),
            env=run_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
            check=False,
        )
        assert proc.returncode == 0, f"Exported pytest failed:\n{proc.stdout}\n{proc.stderr}"
        assert "2 passed" in proc.stdout
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# 8. GraphQL AI Mock 生成、Sanitizer 放行与 H20 卫生规则护栏
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_graphql_ai_mock_generation_sanitizer_and_h20_guard(tmp_path: Path) -> None:
    """验证 LLM_MODE=mock 生成 GraphQL 4 策略用例、Sanitizer 不误删 $.errors 与 H20 规则。"""
    cases_dir = tmp_path / "cases"
    cases_dir.mkdir()
    engine, session_factory, _ = _make_isolated_db(tmp_path, "p30_gql_ai.db")
    settings = Settings(llm_mode="mock", cases_dir=str(cases_dir))

    try:
        with session_factory() as db:
            _user, project, _env, _tok = _seed_project_and_user(
                db, base_url="http://127.0.0.1:8001"
            )
            sdl = """
            type Product { id: Int! name: String! }
            type Query {
              product(id: Int!): Product
            }
            """
            parsed = parse_graphql_sdl(sdl, endpoint_path="/graphql")
            ep_data = parsed[0]
            ep = ApiEndpoint(
                project_id=project.id,
                method=ep_data.method,
                path=ep_data.path,
                summary=ep_data.summary,
                description=ep_data.description,
                tags=ep_data.tags,
                request_schema=ep_data.request_schema,
                response_schema=ep_data.response_schema,
                contract_version=ep_data.contract_version,
                contract_hash=ep_data.contract_hash,
            )
            db.add(ep)
            db.commit()

            # 1) LLM_MODE=mock 生成 4 策略 GraphQL 用例
            result = await generate_test_cases_for_endpoint(
                db,
                ep,
                strategies=["positive", "boundary", "negative", "security"],
                settings=settings,
                cases_dir=cases_dir,
            )
            assert len(result.saved_cases) == 4
            by_type = {tc.case_type: tc for tc in result.saved_cases}
            pos_tc = by_type["positive"]
            assert pos_tc.request_data.get("graphql") is not None
            assert pos_tc.request_data["path"] == "/graphql"
            # 正向用例必须保留 jsonpath_exists($.errors, false) 且未被 sanitizer 清洗
            assert any(
                a.get("type") == "jsonpath_exists"
                and a.get("target") == "$.errors"
                and a.get("expected") is False
                for a in pos_tc.assertions
            )
            # 负向/安全用例校验 $.errors 存在
            assert any(
                str(a.get("target", "")).startswith("$.errors")
                for a in by_type["negative"].assertions
            )

            # 2) Sanitizer 显式保留 jsonpath_exists($.errors, false)
            pos_spec = TestCaseSpec(
                case_code="TC_GQL_SAN",
                name="GraphQL 正向清洗放行",
                case_type="positive",
                request=RequestSpec(
                    method="POST",
                    path="/graphql",
                    graphql=GraphQLRequestSpec(
                        query="query product($id: Int!) { product(id: $id) { id } }",
                        variables={"id": 1},
                        operation_name="product",
                    ),
                ),
                assertions=[
                    AssertionRule(type="status_code", target="", expected=200),
                    AssertionRule(type="jsonpath_exists", target="$.errors", expected=False),
                ],
            )
            probe_obs = ProbeObservation(
                endpoint_id=ep.id,
                method="POST",
                path="/graphql",
                status="ok",
                status_code=200,
                skeleton={
                    "$.data": "object",
                    "$.data.product": "object",
                    "$.data.product.id": "integer",
                },
            )
            sanitized_list, _san_warns = sanitize_ungrounded_success_assertions(
                [pos_spec],
                ep,
                probe_obs,
            )
            sanitized_spec = sanitized_list[0]
            assert any(
                a.type == "jsonpath_exists" and a.target == "$.errors" and a.expected is False
                for a in sanitized_spec.assertions
            )

            # 3) H20 规则：正向缺 $.errors 自动补全；负向允许 200 缺 $.errors 告警；REST 用例零影响
            pos_missing = pos_spec.model_copy(
                update={"assertions": [AssertionRule(type="status_code", target="", expected=200)]}
            )
            fixed_pos, pos_warns = _apply_h20_graphql_errors_guard(pos_missing, ep)
            assert len(pos_warns) == 1
            assert pos_warns[0].auto_fixed is True
            assert any(
                a.type == "jsonpath_exists" and a.target == "$.errors" and a.expected is False
                for a in fixed_pos.assertions
            )

            neg_missing = pos_missing.model_copy(update={"case_type": "negative"})
            _neg_checked, neg_warns = _apply_h20_graphql_errors_guard(neg_missing, ep)
            assert len(neg_warns) == 1
            assert neg_warns[0].auto_fixed is False

            rest_spec = TestCaseSpec(
                case_code="TC_REST_ZERO_IMPACT",
                name="普通 REST 不触发 H20",
                case_type="positive",
                request=RequestSpec(method="GET", path="/products"),
                assertions=[AssertionRule(type="status_code", target="", expected=200)],
            )
            rest_checked, rest_warns = _apply_h20_graphql_errors_guard(rest_spec, None)
            assert rest_warns == []
            assert len(rest_checked.assertions) == 1
    finally:
        engine.dispose()
