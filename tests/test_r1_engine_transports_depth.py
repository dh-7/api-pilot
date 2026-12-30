"""R1-WP09b 回归测试：引擎认证、SSE 与 gRPC 传输层深层 JSON 解析兜底。"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import httpx

from api_pilot.engine.env_auth import _EnvAuthManager
from api_pilot.engine.grpc_transport import _decode_grpc_response, _encode_grpc_payload
from api_pilot.engine.http_transport import _bound_persisted_json, _try_parse_sse_json


def _deep_json_text(depth: int = 200) -> str:
    return "[" * depth + "]" * depth


def _deep_python_object(depth: int = 1500) -> dict[str, Any]:
    root: dict[str, Any] = {}
    cursor = root
    for _ in range(depth):
        child: dict[str, Any] = {}
        cursor["next"] = child
        cursor = child
    return root


def _run_env_handshake(
    auth_cfg: dict[str, Any],
    handler: Callable[[httpx.Request], httpx.Response],
) -> tuple[str | None, str | None]:
    context_vars: dict[str, Any] = {}
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        manager = _EnvAuthManager(
            auth_cfg,
            client=client,
            base_url="http://127.0.0.1",
            service_urls={},
            global_vars={"client_secret": "r1-wp09b-secret"},
            context_vars=context_vars,
            sensitive_values=[],
            allow_private_networks=True,
            allowed_target_hosts=(),
            max_response_bytes=1024 * 1024,
        )
        err = manager.ensure_initial()
        return err, manager.current_token


def test_env_auth_oauth2_deep_json_returns_clean_failure_summary() -> None:
    def _handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text=_deep_json_text(),
            headers={"content-type": "application/json"},
        )

    auth_cfg = {
        "type": "oauth2_client_credentials",
        "token_url": "/oauth/token",
        "client_id": "r1-client",
        "client_secret_key": "client_secret",
    }
    err, token = _run_env_handshake(auth_cfg, _handler)
    assert err is not None
    assert "OAuth2 token endpoint returned invalid or excessively nested JSON" in err
    assert "maximum recursion depth" not in err.lower()
    assert token is None


def test_env_auth_http_login_deep_json_reports_extraction_failure() -> None:
    def _handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text=_deep_json_text(),
            headers={"content-type": "application/json"},
        )

    auth_cfg = {
        "type": "http_login",
        "method": "POST",
        "path_or_url": "/login",
        "form_body": {"username": "alice", "password": "pw"},
        "extract_source": "json",
        "extract_expr": "$.token",
        "export_var": "auth_token",
    }
    err, token = _run_env_handshake(auth_cfg, _handler)
    assert err is not None
    assert "http_login failed to extract auth_token" in err
    assert "not valid JSON" in err
    assert "maximum recursion depth" not in err.lower()
    assert token is None


def test_env_auth_http_login_header_extraction_survives_deep_json_body() -> None:
    def _handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text=_deep_json_text(),
            headers={
                "content-type": "application/json",
                "X-Auth-Token": "header-token-r1",
            },
        )

    auth_cfg = {
        "type": "http_login",
        "method": "POST",
        "path_or_url": "/login",
        "form_body": {"username": "alice", "password": "pw"},
        "extract_source": "header",
        "extract_expr": "X-Auth-Token",
        "export_var": "auth_token",
    }
    err, token = _run_env_handshake(auth_cfg, _handler)
    assert err is None
    assert token == "header-token-r1"


def test_sse_json_deep_nesting_returns_none_and_normal_json_parses() -> None:
    assert _try_parse_sse_json(_deep_json_text()) is None
    assert _try_parse_sse_json('{"event": "done", "n": 1}') == {
        "event": "done",
        "n": 1,
    }
    assert _try_parse_sse_json("[1, 2, 3]") == [1, 2, 3]


def test_bound_persisted_json_deep_object_truncates_without_recursion_error() -> None:
    result = _bound_persisted_json(_deep_python_object(), "deep-preview-text")
    assert result == {"_truncated": True, "preview": "deep-preview-text"}


def test_grpc_decode_response_deep_json_returns_none_and_normal_json_parses() -> None:
    deep_text = _deep_json_text()
    text, parsed = _decode_grpc_response(deep_text.encode("utf-8"))
    assert text == deep_text
    assert parsed is None

    normal_text, normal_parsed = _decode_grpc_response(b'{"status": "ok", "count": 2}')
    assert normal_text == '{"status": "ok", "count": 2}'
    assert normal_parsed == {"status": "ok", "count": 2}


def test_grpc_encode_payload_deep_object_does_not_raise_recursion_error() -> None:
    encoded = _encode_grpc_payload(_deep_python_object())
    assert isinstance(encoded, bytes)
