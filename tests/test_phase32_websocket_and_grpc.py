"""Phase 32 专项回归测试：原生 WebSocket 与可选 gRPC Unary 传输全链路验证。"""

from __future__ import annotations

import ast
import copy
import io
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import get_args

import httpx
import pytest
from pydantic import ValidationError
from sqlalchemy.orm import Session

from api_pilot.core.security import SSRFBlockedError
from api_pilot.engine import grpc_transport, ws_transport
from api_pilot.engine.case_helpers import _bound_ws_snapshot, _redact_ws_response_fields
from api_pilot.engine.grpc_transport import execute_grpc_unary_call
from api_pilot.engine.test_executor import execute_run
from api_pilot.engine.ws_transport import execute_websocket_request
from api_pilot.models import Environment, Project, TestCase, TestSuite
from api_pilot.schemas.test_case import (
    AssertionRule,
    AssertionType,
    ForEachSpec,
    GraphQLRequestSpec,
    LoadProfile,
    PollConfig,
    RequestSpec,
    TestCaseSpec,
    WebSocketSpec,
    WebSocketStepSpec,
    build_default_expected_result,
)
from api_pilot.services.ai_repairer import (
    _ASSERTION_STRENGTH_WEIGHT,
    RepairNotAllowedError,
    _enforce_repair_invariants,
    validate_no_assertion_weakening,
)
from api_pilot.services.case_hygiene import (
    _apply_h3_schema_assertion,
    _apply_h8_load_assertion_guard,
    _apply_h13_no_body_status_guard,
)
from api_pilot.services.case_storage import save_case_yaml
from api_pilot.services.debug_service import (
    _sanitize_debug_case_payload,
    _sanitize_websocket_debug_config,
    build_sanitized_curl_command,
)
from api_pilot.services.pytest_exporter import export_suite_as_pytest_zip
from api_pilot.services.response_probe import ProbeObservation
from api_pilot.specs import grpc_reflection
from api_pilot.specs.grpc_reflection import (
    GRPC_OPTIONAL_DEPENDENCY_MISSING,
    GrpcOptionalDependencyError,
    parse_grpc_descriptor_json,
)


def _basic_ws_spec() -> WebSocketSpec:
    """构造最小可用 WebSocket 会话规格。"""
    return WebSocketSpec(
        steps=[
            WebSocketStepSpec(action="send_text", data="hello"),
            WebSocketStepSpec(action="recv"),
        ]
    )


def test_websocket_schema_validation_mutual_exclusion_and_expected_result() -> None:
    """校验 WebSocketSpec 强制 GET、全部互斥模式拦截与 45 类断言默认预期渲染。"""
    ws_spec = _basic_ws_spec()
    assert ws_spec.max_messages == 100

    with pytest.raises(ValidationError, match="GET"):
        RequestSpec(method="POST", path="/ws/echo", websocket=ws_spec)

    with pytest.raises(ValidationError, match="json_body"):
        RequestSpec(
            method="GET",
            path="/ws/echo",
            websocket=ws_spec,
            json_body={"hello": "world"},
        )

    # GraphQL 强制 POST，与 WebSocket 强制 GET 天然互斥
    with pytest.raises(ValidationError, match="GraphQL request requires HTTP method POST"):
        RequestSpec(
            method="GET",
            path="/ws/echo",
            websocket=ws_spec,
            graphql=GraphQLRequestSpec(query="query { products { id } }"),
        )

    with pytest.raises(ValidationError, match="stream_mode"):
        RequestSpec(
            method="GET",
            path="/ws/echo",
            websocket=ws_spec,
            stream_mode="sse",
        )

    with pytest.raises(ValidationError, match="poll_until"):
        RequestSpec(
            method="GET",
            path="/ws/echo",
            websocket=ws_spec,
            poll_until=PollConfig(
                until_assertions=[AssertionRule(type="status_code", expected=200)]
            ),
        )

    with pytest.raises(ValidationError, match="repeat"):
        RequestSpec(method="GET", path="/ws/echo", websocket=ws_spec, repeat=2)

    ws_request = RequestSpec(method="GET", path="/ws/echo", websocket=ws_spec)
    with pytest.raises(ValidationError, match="load_profile"):
        TestCaseSpec(
            name="ws-load-conflict",
            case_type="positive",
            request=ws_request,
            load_profile=LoadProfile(concurrency=2, total_requests=4),
        )
    with pytest.raises(ValidationError, match="for_each"):
        TestCaseSpec(
            name="ws-foreach-conflict",
            case_type="positive",
            request=ws_request,
            for_each=ForEachSpec(items_var="items"),
        )

    all_assertions = [
        AssertionRule(type="status_code", expected=200),
        AssertionRule(type="jsonpath_eq", target="$.a", expected=1),
        AssertionRule(type="jsonpath_contains", target="$.a", expected="x"),
        AssertionRule(type="jsonpath_exists", target="$.a", expected=True),
        AssertionRule(type="response_time_lt", expected=1000),
        AssertionRule(type="json_schema", expected={}),
        AssertionRule(type="header_eq", target="X-Test", expected="ok"),
        AssertionRule(type="header_exists", target="X-Test", expected=True),
        AssertionRule(type="header_contains", target="X-Test", expected="o"),
        AssertionRule(type="body_contains", expected="ok"),
        AssertionRule(type="body_not_contains", expected="error"),
        AssertionRule(type="jsonpath_ne", target="$.a", expected=2),
        AssertionRule(type="jsonpath_all_eq", target="$.items[*]", expected=1),
        AssertionRule(type="jsonpath_any_eq", target="$.items[*]", expected=1),
        AssertionRule(type="jsonpath_in", target="$.a", expected=[1, 2]),
        AssertionRule(type="jsonpath_len_eq", target="$.items", expected=1),
        AssertionRule(type="jsonpath_len_gte", target="$.items", expected=1),
        AssertionRule(type="jsonpath_len_lte", target="$.items", expected=2),
        AssertionRule(type="jsonpath_regex", target="$.a", expected="^x"),
        AssertionRule(type="jsonpath_type", target="$.a", expected="string"),
        AssertionRule(type="binary_sha256_eq", expected="0" * 64),
        AssertionRule(type="binary_size_gte", expected=10),
        AssertionRule(type="jsonpath_gt", target="$.a", expected=0),
        AssertionRule(type="jsonpath_gte", target="$.a", expected=0),
        AssertionRule(type="jsonpath_lt", target="$.a", expected=10),
        AssertionRule(type="jsonpath_lte", target="$.a", expected=10),
        AssertionRule(type="p95_latency_lt", expected=100),
        AssertionRule(type="p99_latency_lt", expected=200),
        AssertionRule(type="error_rate_lt", expected=0.01),
        AssertionRule(type="rps_gt", expected=10),
        AssertionRule(type="success_count_lte", expected=1),
        AssertionRule(type="repeat_statuses_eq", expected=[200, 200]),
        AssertionRule(type="repeat_consistent_jsonpath", target="$.a"),
        AssertionRule(type="ttfb_lt", expected=500),
        AssertionRule(type="sse_event_count_gte", expected=2),
        AssertionRule(type="sse_any_data_contains", expected="data"),
        AssertionRule(type="sse_concat_contains", expected="data"),
        AssertionRule(type="sse_last_jsonpath_eq", target="$.done", expected=True),
        AssertionRule(type="ws_message_count_gte", expected=2),
        AssertionRule(type="ws_any_message_contains", expected="hello"),
        AssertionRule(type="ws_last_jsonpath_eq", target="$.seq", expected=2),
        AssertionRule(type="ws_close_code_eq", expected=1000),
        AssertionRule(type="var_eq", target="resp_status", expected=200),
        AssertionRule(type="var_contains", target="decrypted_body", expected="ok"),
        AssertionRule(type="var_jsonpath_eq", target="decoded:$.code", expected=0),
    ]
    all_types = set(get_args(AssertionType))
    assert len(all_types) == 45
    assert {rule.type for rule in all_assertions} == all_types

    rendered = build_default_expected_result(all_assertions)
    parts = rendered.split("；")
    assert len(parts) == 45
    assert all(part.strip() for part in parts)
    assert "WebSocket 消息数不少于 2" in rendered
    assert "WebSocket 任一条消息包含 'hello'" in rendered
    assert "WebSocket 末帧 JSONPath $.seq 等于 2" in rendered
    assert "WebSocket 关闭码为 1000" in rendered


def test_websocket_e2e_echo_extraction_chain_and_secure_handshake(
    live_target_base_url: str,
) -> None:
    """验证 /ws/echo 多步收发、5 类断言、双来源提取串联 HTTP 与 secure-echo JWT 握手。"""
    username = "ws_buyer"
    password = "Password123!"
    with httpx.Client(base_url=live_target_base_url, trust_env=False) as hc:
        reg = hc.post(
            "/auth/register",
            json={
                "username": username,
                "email": "ws_buyer@example.com",
                "password": password,
            },
        )
        assert reg.status_code in (200, 201), reg.text

    echo_run = execute_run(
        {
            "run_id": 401,
            "base_url": live_target_base_url,
            "allow_private_network_urls": True,
            "include_extracted_vars": True,
            "cases": [
                {
                    "id": 1,
                    "case_code": "TC_WS_ECHO",
                    "name": "WebSocket 多步回显与双来源提取",
                    "request": {
                        "method": "GET",
                        "path": "/ws/echo",
                        "websocket": {
                            "steps": [
                                {"action": "send_text", "data": "hello-pilot"},
                                {
                                    "action": "recv",
                                    "timeout_ms": 3000,
                                    "expect_contains": "hello-pilot",
                                },
                                {
                                    "action": "send_json",
                                    "data": {"value": "keyboard"},
                                },
                                {
                                    "action": "recv",
                                    "timeout_ms": 3000,
                                    "expect_contains": "keyboard",
                                },
                                {"action": "send_text", "data": "close"},
                                {"action": "recv", "timeout_ms": 3000},
                            ],
                            "connect_timeout_ms": 3000,
                            "max_messages": 20,
                        },
                    },
                    "extract": [
                        {
                            "var_name": "ws_keyword",
                            "source": "json",
                            "jsonpath": "$.echo.value",
                        },
                        {
                            "var_name": "ws_all_text",
                            "source": "text",
                            "expression": "ws_concat",
                        },
                    ],
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": 101},
                        {"type": "ws_message_count_gte", "target": "", "expected": 2},
                        {
                            "type": "ws_any_message_contains",
                            "target": "",
                            "expected": "hello-pilot",
                        },
                        {
                            "type": "ws_last_jsonpath_eq",
                            "target": "$.seq",
                            "expected": 2,
                        },
                        {"type": "ws_close_code_eq", "target": "", "expected": 1000},
                        {"type": "ttfb_lt", "target": "", "expected": 3000},
                    ],
                },
                {
                    "id": 2,
                    "case_code": "TC_WS_CHAIN_HTTP",
                    "name": "WebSocket 提取变量串联 HTTP",
                    "request": {
                        "method": "GET",
                        "path": "/products",
                        "query": {
                            "keyword": "{{ws_keyword}}",
                            "trace": "{{ws_all_text}}",
                        },
                    },
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": 200},
                        {"type": "jsonpath_eq", "target": "$.data.total", "expected": 1},
                        {
                            "type": "body_contains",
                            "target": "",
                            "expected": "Mechanical Keyboard Pro",
                        },
                    ],
                },
            ],
        }
    )
    assert echo_run["passed"] == 2, echo_run
    assert echo_run["failed"] == 0

    ws_res = echo_run["case_results"][0]
    assert ws_res["status"] == "passed"
    assert ws_res["actual_response"]["status_code"] == 101
    assert ws_res["actual_response"]["websocket"]["close_code"] == 1000
    assert len(ws_res["actual_response"]["websocket"]["messages"]) == 2
    extracted = ws_res["extracted_vars"]
    assert extracted["ws_keyword"]["value"] == "keyboard"
    assert "hello-pilot" in str(extracted["ws_all_text"]["value"])

    chain_res = echo_run["case_results"][1]
    assert chain_res["status"] == "passed"
    assert chain_res["actual_request"]["query"]["keyword"] == "keyboard"
    assert "hello-pilot" in str(chain_res["actual_request"]["query"]["trace"])

    secure_run = execute_run(
        {
            "run_id": 402,
            "base_url": live_target_base_url,
            "allow_private_network_urls": True,
            "auth_config": {
                "type": "http_login",
                "method": "POST",
                "path_or_url": "/auth/login",
                "json_body": {"username": username, "password": password},
                "extract_source": "json",
                "extract_expr": "$.data.access_token",
                "inject_header": "Authorization",
                "token_prefix": "Bearer",
                "export_var": "access_token",
                "refresh_on_401": True,
            },
            "cases": [
                {
                    "id": 3,
                    "case_code": "TC_WS_SECURE_OK",
                    "name": "WebSocket 自动注入 JWT 握手",
                    "request": {
                        "method": "GET",
                        "path": "/ws/secure-echo",
                        "websocket": {
                            "steps": [
                                {"action": "send_text", "data": "secure-hello"},
                                {
                                    "action": "recv",
                                    "timeout_ms": 3000,
                                    "expect_contains": "secure-hello",
                                },
                            ],
                            "connect_timeout_ms": 3000,
                        },
                    },
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": 101},
                        {
                            "type": "ws_last_jsonpath_eq",
                            "target": "$.user",
                            "expected": username,
                        },
                        {
                            "type": "ws_any_message_contains",
                            "target": "",
                            "expected": "secure-hello",
                        },
                    ],
                }
            ],
        }
    )
    assert secure_run["passed"] == 1, secure_run

    unauth_run = execute_run(
        {
            "run_id": 403,
            "base_url": live_target_base_url,
            "allow_private_network_urls": True,
            "cases": [
                {
                    "id": 4,
                    "case_code": "TC_WS_SECURE_NO_AUTH",
                    "name": "WebSocket 无认证握手拒绝",
                    "request": {
                        "method": "GET",
                        "path": "/ws/secure-echo",
                        "websocket": {
                            "steps": [
                                {"action": "send_text", "data": "should-not-send"},
                                {"action": "recv", "timeout_ms": 1000},
                            ],
                            "connect_timeout_ms": 3000,
                        },
                    },
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": 401}
                    ],
                }
            ],
        }
    )
    assert unauth_run["passed"] == 1, unauth_run
    unauth_res = unauth_run["case_results"][0]
    assert unauth_res["actual_response"]["status_code"] == 401
    assert unauth_res["actual_response"]["status_code"] != 101
    assert unauth_res["actual_response"]["websocket"]["message_count"] == 0


def test_websocket_ssrf_and_proxy_none_with_pinned_socket(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证云元数据/私网 SSRF 拦截、显式 proxy=None 与预建 IP Pinning socket 传入。"""
    with pytest.raises(SSRFBlockedError):
        execute_websocket_request(
            "ws://169.254.169.254/latest/meta-data/",
            steps=[{"action": "recv"}],
            allow_private_networks=True,
        )

    with pytest.raises(SSRFBlockedError):
        execute_websocket_request(
            "ws://127.0.0.1:8765/ws",
            steps=[{"action": "recv"}],
            allow_private_networks=False,
        )

    class _FakeSocket:
        def __init__(self) -> None:
            self.closed = False
            self.timeout: float | None = None

        def settimeout(self, value: float | None) -> None:
            self.timeout = value

        def close(self) -> None:
            self.closed = True

    class _FakeResponse:
        headers = {"X-Handshake": "ok"}

    class _FakeConnection:
        def __init__(self) -> None:
            self.response = _FakeResponse()
            self.subprotocol = "chat"
            self.close_code = 1000
            self.sent: list[str] = []
            self._incoming = ["pong"]

        def __enter__(self) -> _FakeConnection:
            return self

        def __exit__(self, *_args: object) -> bool:
            return False

        def send(self, data: str) -> None:
            self.sent.append(data)

        def recv(self, timeout: float | None = None) -> str:
            _ = timeout
            return self._incoming.pop(0)

    fake_sock = _FakeSocket()
    fake_conn = _FakeConnection()
    created_addresses: list[tuple[str, int]] = []
    captured_kwargs: dict[str, object] = {}

    def _fake_create_connection(
        address: tuple[str, int],
        timeout: float | None = None,
    ) -> _FakeSocket:
        _ = timeout
        created_addresses.append(address)
        return fake_sock

    def _fake_ws_connect(url: str, **kwargs: object) -> _FakeConnection:
        captured_kwargs["url"] = url
        captured_kwargs.update(kwargs)
        return fake_conn

    monkeypatch.setattr(ws_transport.socket, "create_connection", _fake_create_connection)
    monkeypatch.setattr(ws_transport, "ws_connect", _fake_ws_connect)

    result = execute_websocket_request(
        "ws://127.0.0.1:8765/ws",
        steps=[
            {"action": "send_text", "data": "ping"},
            {"action": "recv"},
        ],
        subprotocols=["chat"],
        connect_timeout_ms=1000,
        allow_private_networks=True,
    )

    assert created_addresses == [("127.0.0.1", 8765)]
    assert captured_kwargs["sock"] is fake_sock
    assert "proxy" in captured_kwargs
    assert captured_kwargs["proxy"] is None
    assert captured_kwargs["open_timeout"] == 1.0
    assert fake_conn.sent == ["ping"]
    assert fake_sock.closed is True
    assert result["status_code"] == 101
    assert result["websocket"]["message_count"] == 1
    assert result["websocket"]["subprotocol"] == "chat"
    assert result["text"] == "pong"


def test_websocket_snapshot_truncation_redaction_and_debug_caps(
    live_target_base_url: str,
) -> None:
    """验证落库快照 50 帧/字符截断、响应敏感字段脱敏与调试封顶及 websocat 命令脱敏。"""
    raw_messages = [
        {
            "index": idx,
            "type": "text",
            "data": f"frame-{idx}",
            "json": None,
            "offset_ms": idx,
        }
        for idx in range(60)
    ]
    snapshot = _bound_ws_snapshot(
        {
            "url": "ws://127.0.0.1:8001/ws/echo",
            "subprotocol": None,
            "close_code": 1000,
            "message_count": 60,
            "messages": raw_messages,
            "concat_text": "x" * 20_000,
            "last_json": None,
        },
        fallback_text="",
    )
    assert snapshot is not None
    assert len(snapshot["messages"]) == 50
    assert snapshot["truncated"] is True
    assert len(snapshot["concat_text"]) == 16_384

    oversized = _bound_ws_snapshot(
        {
            "messages": [{"index": 0, "type": "text", "data": "a" * 3000}],
            "concat_text": "a" * 3000,
        },
        fallback_text="",
    )
    assert oversized is not None
    assert len(oversized["messages"][0]["data"]) == 2048
    assert oversized["truncated"] is True

    raw_resp = {
        "websocket": {
            "messages": [
                {
                    "data": json.dumps(
                        {
                            "api_key": "sk-live-secret-9999",
                            "password": "hidden-pass-1234",
                            "note": "ok",
                        }
                    ),
                    "json": {
                        "api_key": "sk-live-secret-9999",
                        "password": "hidden-pass-1234",
                        "note": "ok",
                    },
                }
            ],
            "concat_text": "api_key=sk-live-secret-9999",
            "last_json": {"api_key": "sk-live-secret-9999"},
        },
        "text": "token=sk-live-secret-9999",
        "json": {"api_key": "sk-live-secret-9999"},
    }
    _redact_ws_response_fields(raw_resp, ())
    serialized_resp = json.dumps(raw_resp, ensure_ascii=False)
    assert "sk-live-secret-9999" not in serialized_resp
    assert "hidden-pass-1234" not in serialized_resp
    assert "***" in serialized_resp

    secret_run = execute_run(
        {
            "run_id": 404,
            "base_url": live_target_base_url,
            "allow_private_network_urls": True,
            "cases": [
                {
                    "id": 5,
                    "case_code": "TC_WS_SECRET_REDACT",
                    "name": "WebSocket 响应快照脱敏",
                    "request": {
                        "method": "GET",
                        "path": "/ws/echo",
                        "websocket": {
                            "steps": [
                                {
                                    "action": "send_json",
                                    "data": {
                                        "api_key": "sk-live-ws-secret-9999",
                                        "message": "secret-check",
                                    },
                                },
                                {
                                    "action": "recv",
                                    "timeout_ms": 3000,
                                    "expect_contains": "secret-check",
                                },
                            ],
                        },
                    },
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": 101},
                        {"type": "ws_message_count_gte", "target": "", "expected": 1},
                    ],
                }
            ],
        }
    )
    assert secret_run["passed"] == 1, secret_run
    secret_serialized = json.dumps(
        secret_run["case_results"][0],
        ensure_ascii=False,
    )
    assert "sk-live-ws-secret-9999" not in secret_serialized
    assert "***" in secret_serialized

    clamped = _sanitize_websocket_debug_config(
        {
            "max_messages": 999,
            "connect_timeout_ms": 999_999,
            "steps": [{"action": "recv", "timeout_ms": 999_999}],
        }
    )
    assert clamped is not None
    assert clamped["max_messages"] == 50
    assert clamped["connect_timeout_ms"] == 15_000
    assert clamped["steps"][0]["timeout_ms"] == 15_000

    sanitized_case, total_rows, executed_idx = _sanitize_debug_case_payload(
        {
            "request": {
                "method": "GET",
                "path": "/ws/echo",
                "repeat": 5,
                "websocket": {
                    "max_messages": 500,
                    "connect_timeout_ms": 60_000,
                    "steps": [{"action": "recv"}],
                },
            }
        },
        is_prerequisite=False,
    )
    assert total_rows == 0
    assert executed_idx is None
    assert sanitized_case["request"]["repeat"] == 1
    assert sanitized_case["request"]["websocket"]["max_messages"] == 50
    assert sanitized_case["request"]["websocket"]["connect_timeout_ms"] == 15_000

    command = build_sanitized_curl_command(
        {
            "method": "GET",
            "url": "ws://127.0.0.1:8001/ws/echo?token=query-secret-9999",
            "headers": {
                "Authorization": "Bearer super-secret-token-12345",
                "X-Api-Key": "plain-api-key-9876",
            },
            "cookies": {"session": "cookie-secret-12345"},
            "websocket": {
                "subprotocols": ["chat"],
                "steps": [
                    {
                        "action": "send_json",
                        "data": {
                            "api_key": "sk-live-step-secret-9999",
                            "message": "hi",
                        },
                    },
                    {"action": "send_text", "data": "password=plain-text-secret"},
                    {"action": "recv", "expect_contains": "token=expect-secret"},
                ],
            },
        },
        sensitive_values=(
            "super-secret-token-12345",
            "cookie-secret-12345",
            "query-secret-9999",
        ),
    )
    assert command.startswith("websocat ")
    assert "WebSocket 调试预览" in command
    assert "Sec-WebSocket-Protocol" in command
    for secret in (
        "super-secret-token-12345",
        "plain-api-key-9876",
        "cookie-secret-12345",
        "query-secret-9999",
        "sk-live-step-secret-9999",
        "plain-text-secret",
        "expect-secret",
    ):
        assert secret not in command
    assert "***" in command


def test_websocket_ai_repair_lock_and_hygiene_skip() -> None:
    """验证 AI 自愈锁定 request.websocket、WS 断言权重登记与 H3/H8/H13 跳过 WS 用例。"""
    ws_steps = [
        WebSocketStepSpec(action="send_text", data="hi"),
        WebSocketStepSpec(action="recv"),
    ]
    ws_spec = TestCaseSpec(
        case_code="TC_WS_REPAIR",
        name="WebSocket 自愈与卫生规则护栏",
        case_type="positive",
        request=RequestSpec(
            method="GET",
            path="/ws/echo",
            websocket=WebSocketSpec(steps=ws_steps),
        ),
        assertions=[
            AssertionRule(type="status_code", target="", expected=101),
            AssertionRule(type="ws_message_count_gte", target="", expected=1),
            AssertionRule(type="ws_any_message_contains", target="", expected="hi"),
            AssertionRule(type="ws_last_jsonpath_eq", target="$.seq", expected=1),
            AssertionRule(type="ws_close_code_eq", target="", expected=1000),
        ],
    )
    orig = ws_spec.model_dump()

    # 三阶段（生成提案 / 规范化复核 / 隔离验证与应用）均锁定 websocket 协议开关
    tampered_clear = copy.deepcopy(orig)
    tampered_clear["request"].pop("websocket", None)
    tampered_clear["request"]["method"] = "POST"
    stage_one = _enforce_repair_invariants(orig, tampered_clear)
    assert stage_one["request"]["websocket"] == orig["request"]["websocket"]
    assert stage_one["request"]["method"] == "GET"

    normalized = TestCaseSpec.model_validate(stage_one).model_dump()
    stage_two = _enforce_repair_invariants(orig, normalized)
    assert stage_two["request"]["websocket"] == orig["request"]["websocket"]

    tampered_replace = copy.deepcopy(orig)
    tampered_replace["request"]["websocket"] = {"steps": [{"action": "recv"}]}
    stage_three = _enforce_repair_invariants(orig, tampered_replace)
    assert stage_three["request"]["websocket"] == orig["request"]["websocket"]

    non_ws_orig = {
        "name": "rest-case",
        "request": {"method": "GET", "path": "/products"},
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    non_ws_tampered = copy.deepcopy(non_ws_orig)
    non_ws_tampered["request"]["websocket"] = {"steps": [{"action": "recv"}]}
    locked_rest = _enforce_repair_invariants(non_ws_orig, non_ws_tampered)
    assert "websocket" not in locked_rest["request"]

    for ws_assert_type in (
        "ws_message_count_gte",
        "ws_any_message_contains",
        "ws_last_jsonpath_eq",
        "ws_close_code_eq",
    ):
        assert _ASSERTION_STRENGTH_WEIGHT.get(ws_assert_type, 0) >= 2
    assert _ASSERTION_STRENGTH_WEIGHT["ws_last_jsonpath_eq"] == 3

    weakened = ws_spec.model_copy(
        update={
            "assertions": [
                AssertionRule(type="status_code", target="", expected=101)
            ]
        }
    )
    with pytest.raises(RepairNotAllowedError):
        validate_no_assertion_weakening(ws_spec, weakened)

    fake_obs = ProbeObservation(
        endpoint_id=1,
        method="GET",
        path="/ws/echo",
        status="ok",
        status_code=200,
        schema_conformance=True,
    )
    h3_spec = ws_spec.model_copy(
        update={
            "assertions": [
                AssertionRule(type="status_code", target="", expected=200),
                AssertionRule(type="ws_message_count_gte", target="", expected=1),
            ]
        }
    )
    checked_h3, warn_h3 = _apply_h3_schema_assertion(h3_spec, fake_obs)
    assert warn_h3 == []
    assert all(rule.type != "json_schema" for rule in checked_h3.assertions)

    h8_spec = ws_spec.model_copy(
        update={
            "assertions": [
                *ws_spec.assertions,
                AssertionRule(type="p95_latency_lt", target="", expected=100),
            ]
        }
    )
    checked_h8, warn_h8 = _apply_h8_load_assertion_guard(
        h8_spec,
        None,
        preferred_load_profile=None,
    )
    assert warn_h8 == []
    assert checked_h8.load_profile is None
    assert len(checked_h8.assertions) == len(h8_spec.assertions)
    assert any(rule.type == "p95_latency_lt" for rule in checked_h8.assertions)

    h13_spec = ws_spec.model_copy(
        update={
            "assertions": [
                AssertionRule(type="status_code", target="", expected=204),
                AssertionRule(type="jsonpath_exists", target="$.foo", expected=True),
                AssertionRule(type="ws_message_count_gte", target="", expected=1),
            ]
        }
    )
    checked_h13, warn_h13 = _apply_h13_no_body_status_guard(h13_spec)
    assert warn_h13 == []
    assert len(checked_h13.assertions) == len(h13_spec.assertions)
    assert any(
        rule.type == "jsonpath_exists" and rule.target == "$.foo"
        for rule in checked_h13.assertions
    )


def test_websocket_pytest_export_redaction_and_subprocess_run(
    tmp_path: Path,
    live_target_base_url: str,
    db_session: Session,
) -> None:
    """验证导出含 WS 用例的 ZIP 凭据脱敏、语法合法且子进程真实 pytest 通过。"""
    cases_dir = tmp_path / "cases"
    project = Project(name="Phase32 WebSocket Export")
    db_session.add(project)
    db_session.flush()
    env = Environment(
        project_id=project.id,
        name="local",
        base_url=live_target_base_url,
    )
    db_session.add(env)
    db_session.flush()
    tc_ws = TestCase(
        project_id=project.id,
        case_code="TC_EXP_WS_01",
        module="websocket",
        name="导出验证-WebSocket回显",
        case_type="positive",
        priority="P0",
        request_data={
            "method": "GET",
            "path": "/ws/echo",
            "headers": {
                "Authorization": "Bearer plain-ws-token-do-not-export",
                "X-Api-Key": "plain-ws-api-key-123456",
            },
            "query": {"trace": "ws"},
            "websocket": {
                "steps": [
                    {"action": "send_text", "data": "hello-zip"},
                    {
                        "action": "recv",
                        "timeout_ms": 3000,
                        "expect_contains": "hello-zip",
                    },
                    {
                        "action": "send_json",
                        "data": {
                            "message": "zip-ws",
                            "api_key": "plain-ws-secret-do-not-export",
                        },
                    },
                    {
                        "action": "recv",
                        "timeout_ms": 3000,
                        "expect_contains": "zip-ws",
                    },
                    {"action": "send_text", "data": "close"},
                    {"action": "recv", "timeout_ms": 3000},
                ],
                "connect_timeout_ms": 3000,
                "max_messages": 20,
            },
        },
        extract_rules=[],
        assertions=[
            {"type": "status_code", "target": "", "expected": 101},
            {"type": "ws_message_count_gte", "target": "", "expected": 2},
            {"type": "ws_any_message_contains", "target": "", "expected": "zip-ws"},
            {"type": "ws_last_jsonpath_eq", "target": "$.seq", "expected": 2},
            {"type": "ws_close_code_eq", "target": "", "expected": 1000},
        ],
    )
    db_session.add(tc_ws)
    db_session.flush()
    save_case_yaml(db_session, tc_ws, cases_dir=cases_dir)
    suite = TestSuite(
        project_id=project.id,
        name="Phase32 Export Suite",
        case_ids=[tc_ws.id],
    )
    db_session.add(suite)
    db_session.commit()

    zip_bytes, filename = export_suite_as_pytest_zip(
        db_session,
        suite,
        env=env,
        cases_dir=cases_dir,
    )
    assert filename.endswith(".zip")

    extract_dir = tmp_path / "exported_ws_pytest"
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        names = set(zf.namelist())
        assert "helpers.py" in names
        assert "cases_data.json" in names
        for fname in names:
            if fname.endswith(".py"):
                ast.parse(zf.read(fname).decode("utf-8"), filename=fname)
        cases_raw = zf.read("cases_data.json").decode("utf-8")
        for secret in (
            "plain-ws-token-do-not-export",
            "plain-ws-api-key-123456",
            "plain-ws-secret-do-not-export",
        ):
            assert secret not in cases_raw
        zf.extractall(extract_dir)

    run_env = dict(os.environ)
    run_env["API_BASE_URL"] = live_target_base_url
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
    assert "1 passed" in proc.stdout


def test_grpc_descriptor_parsing_optional_dependency_and_ssrf(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证 gRPC Descriptor 仅保留 Unary 方法、缺可选依赖降级与元数据地址 SSRF 拦截。"""
    descriptor = {
        "file": [
            {
                "name": "greeter.proto",
                "package": "demo.v1",
                "messageType": [
                    {
                        "name": "HelloRequest",
                        "field": [
                            {
                                "name": "name",
                                "number": 1,
                                "label": "LABEL_OPTIONAL",
                                "type": "TYPE_STRING",
                            }
                        ],
                    },
                    {
                        "name": "HelloReply",
                        "field": [
                            {
                                "name": "message",
                                "number": 1,
                                "label": "LABEL_OPTIONAL",
                                "type": "TYPE_STRING",
                            }
                        ],
                    },
                ],
                "service": [
                    {
                        "name": "Greeter",
                        "method": [
                            {
                                "name": "SayHello",
                                "inputType": ".demo.v1.HelloRequest",
                                "outputType": ".demo.v1.HelloReply",
                            },
                            {
                                "name": "Watch",
                                "inputType": ".demo.v1.HelloRequest",
                                "outputType": ".demo.v1.HelloReply",
                                "serverStreaming": True,
                            },
                            {
                                "name": "Upload",
                                "inputType": ".demo.v1.HelloRequest",
                                "outputType": ".demo.v1.HelloReply",
                                "clientStreaming": True,
                            },
                            {
                                "name": "Chat",
                                "inputType": ".demo.v1.HelloRequest",
                                "outputType": ".demo.v1.HelloReply",
                                "clientStreaming": True,
                                "serverStreaming": True,
                            },
                        ],
                    }
                ],
            }
        ]
    }
    endpoints = parse_grpc_descriptor_json(descriptor)
    assert len(endpoints) == 1
    endpoint = endpoints[0]
    assert endpoint["method"] == "POST"
    assert endpoint["path"] == "/grpc/demo.v1.Greeter/SayHello"
    assert endpoint["summary"] == "demo.v1.Greeter.SayHello"
    assert endpoint["request_schema"]["properties"]["name"]["type"] == "string"
    assert endpoint["response_schema"]["properties"]["message"]["type"] == "string"

    normalized = {
        "services": [
            {
                "name": "EchoService",
                "methods": [
                    {
                        "name": "Echo",
                        "input_schema": {
                            "type": "object",
                            "properties": {"text": {"type": "string"}},
                        },
                        "output_schema": {
                            "type": "object",
                            "properties": {"reply": {"type": "string"}},
                        },
                    },
                    {
                        "name": "StreamEcho",
                        "server_streaming": True,
                        "input_schema": {},
                        "output_schema": {},
                    },
                ],
            }
        ]
    }
    normalized_endpoints = parse_grpc_descriptor_json(normalized, service_prefix="/grpc")
    assert [ep["path"] for ep in normalized_endpoints] == ["/grpc/EchoService/Echo"]

    # 确定性模拟未安装可选依赖组 grpc，验证结构化错误与异常降级
    monkeypatch.setattr(grpc_transport, "is_grpc_extra_installed", lambda: False)
    missing_result = execute_grpc_unary_call(
        "127.0.0.1:50051",
        "/demo.v1.Greeter/SayHello",
        {"name": "pilot"},
    )
    assert missing_result["ok"] is False
    assert missing_result["error_code"] == GRPC_OPTIONAL_DEPENDENCY_MISSING
    assert GRPC_OPTIONAL_DEPENDENCY_MISSING in str(missing_result["error"])

    monkeypatch.setattr(grpc_reflection, "is_grpc_extra_installed", lambda: False)
    with pytest.raises(GrpcOptionalDependencyError):
        grpc_reflection.fetch_grpc_reflection_descriptors("127.0.0.1:50051")

    # 云元数据地址在依赖检查前即被 SSRF 前置校验拦截
    with pytest.raises(SSRFBlockedError):
        execute_grpc_unary_call(
            "169.254.169.254:50051",
            "/demo.v1.Greeter/SayHello",
            {"name": "pilot"},
            allow_private_networks=True,
        )
