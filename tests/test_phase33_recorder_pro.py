"""Phase 33 阶段 B 专项回归：正向代理、流串联合成、ASGI 录制中间件、HAR 转 Mock 与 MCP 工具。"""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from helpers import make_test_settings, setup_test_app
from httpx import ASGITransport
from pydantic import ValidationError
from sqlalchemy import select
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from api_pilot.main import app as fastapi_app
from api_pilot.mcp_server import (
    McpServerConfig,
    SecretToken,
    create_mcp_server,
)
from api_pilot.mcp_server.schemas import ImportRecordedHarInput
from api_pilot.models import AuditLog, MockStub
from api_pilot.recorder import (
    ApiPilotRecorderMiddleware,
    HarUploadError,
    RecorderProxyError,
    TrafficRecorderStore,
    create_recorder_proxy_app,
    synthesize_recorded_flow,
    upload_har_as_mocks,
    validate_forward_target_url,
)
from api_pilot.specs.har_parser import parse_har_bytes
from target_app.main import app as target_app, reset_state


class _HostRoutingTransport(httpx.AsyncBaseTransport):
    """按 Host:port 将正向代理上游请求路由至对应本地 ASGI 测试应用。"""

    def __init__(self, apps: dict[str, Starlette]) -> None:
        self._transports = {
            netloc: ASGITransport(app=asgi_app) for netloc, asgi_app in apps.items()
        }

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        netloc = (
            f"{request.url.host}:{request.url.port}"
            if request.url.port is not None
            else request.url.host
        )
        transport = self._transports.get(netloc)
        if transport is None:
            return httpx.Response(502, text="unknown upstream", request=request)
        return await transport.handle_async_request(request)


async def test_forward_proxy_multi_target_recording_whitelist_metadata_and_connect() -> None:
    """正向代理：多目标本地明文录制、白名单拦截、云元数据封禁与 CONNECT 501。"""

    async def _orders_handler(_request: Request) -> JSONResponse:
        return JSONResponse({"order_id": 101, "source": "orders"})

    async def _billing_handler(_request: Request) -> JSONResponse:
        return JSONResponse({"invoice_id": 202, "source": "billing"})

    async def _allowed_handler(_request: Request) -> JSONResponse:
        return JSONResponse({"ok": True, "source": "allowed"})

    def _build_app(handler: Any) -> Starlette:
        return Starlette(
            routes=[
                Route("/", handler, methods=["GET", "POST"]),
                Route("/{path:path}", handler, methods=["GET", "POST"]),
            ]
        )

    store = TrafficRecorderStore(origin_base_url="http://127.0.0.1:8888")
    upstream = _HostRoutingTransport(
        {
            "127.0.0.1:9101": _build_app(_orders_handler),
            "127.0.0.1:9102": _build_app(_billing_handler),
            "allowed.example.test:8080": _build_app(_allowed_handler),
        }
    )
    proxy_app = create_recorder_proxy_app(
        None,
        store,
        mode="forward",
        allow_hosts=("allowed.example.test:8080",),
        listen_host="127.0.0.1",
        listen_port=8888,
        upstream_transport=upstream,
    )

    async with proxy_app.router.lifespan_context(proxy_app):
        async with httpx.AsyncClient(
            transport=ASGITransport(app=proxy_app),
            timeout=5.0,
        ) as client:
            r_orders = await client.get("http://127.0.0.1:9101/api/orders/42?page=1")
            assert r_orders.status_code == 200
            assert r_orders.json()["source"] == "orders"

            r_billing = await client.get("http://127.0.0.1:9102/api/invoices/7")
            assert r_billing.status_code == 200
            assert r_billing.json()["source"] == "billing"

            r_allowed = await client.post(
                "http://allowed.example.test:8080/api/ping",
                json={"ping": True},
            )
            assert r_allowed.status_code == 200
            assert r_allowed.json()["source"] == "allowed"

            r_denied = await client.get("http://blocked.example.test:8080/api/secret")
            assert r_denied.status_code == 403

            r_metadata = await client.get("http://169.254.169.254/latest/meta-data")
            assert r_metadata.status_code == 403

        # CONNECT 方法在 ASGI 层直接返回 501，拒绝 HTTPS 隧道劫持
        connect_messages: list[dict[str, Any]] = []

        async def _receive() -> dict[str, Any]:
            return {"type": "http.request", "body": b"", "more_body": False}

        async def _send(message: dict[str, Any]) -> None:
            connect_messages.append(message)

        connect_scope: dict[str, Any] = {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": "2.3"},
            "http_version": "1.1",
            "method": "CONNECT",
            "scheme": "http",
            "path": "allowed.example.test:443",
            "raw_path": b"allowed.example.test:443",
            "query_string": b"",
            "headers": [],
            "client": ("127.0.0.1", 55000),
            "server": ("127.0.0.1", 8888),
        }
        await proxy_app(connect_scope, _receive, _send)
        assert connect_messages[0]["status"] == 501
        connect_payload = json.loads(connect_messages[1]["body"])
        assert connect_payload["code"] == "https_connect_not_supported"

    exchanges = store.list_exchanges()
    assert {(item.method, item.raw_path) for item in exchanges} == {
        ("GET", "/api/orders/42"),
        ("GET", "/api/invoices/7"),
        ("POST", "/api/ping"),
    }
    assert store.stats().unique_count == 3

    assert (
        validate_forward_target_url(
            "http://allowed.example.test:8080/api/ping",
            allow_hosts=("allowed.example.test:8080",),
        )
        == "http://allowed.example.test:8080/api/ping"
    )
    with pytest.raises(RecorderProxyError):
        validate_forward_target_url(
            "http://blocked.example.test/api/secret",
            allow_hosts=("allowed.example.test:8080",),
        )
    for metadata_url in (
        "http://169.254.169.254/latest/meta-data",
        "http://metadata.google.internal/computeMetadata/v1/",
    ):
        with pytest.raises(RecorderProxyError):
            validate_forward_target_url(metadata_url)


def _flow_entry(
    started: str,
    method: str,
    url: str,
    *,
    request_json: Any = None,
    request_headers: list[dict[str, str]] | None = None,
    status: int = 200,
    response_json: Any = None,
) -> dict[str, Any]:
    request: dict[str, Any] = {
        "method": method,
        "url": url,
        "headers": request_headers or [],
        "queryString": [],
    }
    if request_json is not None:
        request["postData"] = {
            "mimeType": "application/json",
            "text": json.dumps(request_json, ensure_ascii=False),
        }
    return {
        "startedDateTime": started,
        "time": 12,
        "request": request,
        "response": {
            "status": status,
            "headers": [{"name": "Content-Type", "value": "application/json"}],
            "content": {
                "mimeType": "application/json",
                "text": json.dumps(response_json, ensure_ascii=False)
                if response_json is not None
                else "",
            },
        },
    }


def test_flow_synthesizer_extracts_token_and_order_id_chaining() -> None:
    """登录令牌与创建订单主键自动串联至下游请求，并生成 ExtractRule 与 depends_on。"""
    secret_token = "tok_flow_secret_9988776655"
    entries = [
        _flow_entry(
            "2026-12-28T10:00:00.000Z",
            "POST",
            "http://api.example.test/api/auth/login",
            request_json={"username": "alice", "password": "Password123!"},
            response_json={"access_token": secret_token, "token_type": "bearer"},
        ),
        _flow_entry(
            "2026-12-28T10:00:01.000Z",
            "POST",
            "http://api.example.test/api/orders",
            request_headers=[
                {"name": "Authorization", "value": f"Bearer {secret_token}"},
            ],
            request_json={"sku": "A1"},
            status=201,
            response_json={"order_id": 4242, "status": "created"},
        ),
        _flow_entry(
            "2026-12-28T10:00:02.000Z",
            "POST",
            "http://api.example.test/api/orders/4242/confirm",
            request_json={"order_id": 4242, "access_token": secret_token},
            response_json={"ok": True},
        ),
    ]

    cases = synthesize_recorded_flow(entries)
    assert [case["case_code"] for case in cases] == [
        "TC_FLOW_001",
        "TC_FLOW_002",
        "TC_FLOW_003",
    ]

    login_extract = cases[0]["extract"]
    assert any(
        rule["var_name"] == "access_token"
        and rule["jsonpath"] == "$.access_token"
        and rule["sensitive"] is True
        for rule in login_extract
    )
    assert cases[0]["depends_on"] == []

    assert cases[1]["depends_on"] == ["TC_FLOW_001"]
    assert cases[1]["request"]["headers"]["Authorization"] == "Bearer {{access_token}}"
    assert any(
        rule["var_name"] == "order_id" and rule["jsonpath"] == "$.order_id"
        for rule in cases[1]["extract"]
    )

    assert "TC_FLOW_001" in cases[2]["depends_on"]
    assert "TC_FLOW_002" in cases[2]["depends_on"]
    assert cases[2]["request"]["path"] == "/api/orders/{{order_id}}/confirm"
    assert cases[2]["request"]["json_body"]["order_id"] == "{{order_id}}"
    assert cases[2]["request"]["json_body"]["access_token"] == "{{access_token}}"
    assert secret_token not in json.dumps(cases, ensure_ascii=False)


async def test_recorder_middleware_records_redacts_and_exports_har(tmp_path: Path) -> None:
    """挂载 ApiPilotRecorderMiddleware 至 target_app：请求录制、凭据脱敏与原子 HAR 导出。"""
    reset_state()
    store = TrafficRecorderStore(origin_base_url="http://recorded.local")
    har_path = tmp_path / "middleware.har"
    wrapped = ApiPilotRecorderMiddleware(
        target_app,
        har_out=har_path,
        exclude_paths=("/health",),
        store=store,
    )
    async with httpx.AsyncClient(
        transport=ASGITransport(app=wrapped),
        base_url="http://target.local",
    ) as client:
        health = await client.get("/health")
        assert health.status_code == 200
        resp = await client.get(
            "/products",
            params={"api_key": "mw_query_secret_12345"},
            headers={"Authorization": "Bearer mw_header_secret_67890"},
        )
        assert resp.status_code == 200
        assert "data" in resp.json()

    assert store.stats().unique_count == 1
    exchanges = store.list_exchanges()
    assert exchanges[0].method == "GET"
    assert exchanges[0].raw_path == "/products"
    assert har_path.is_file()

    har_text = har_path.read_text(encoding="utf-8")
    assert "mw_query_secret_12345" not in har_text
    assert "mw_header_secret_67890" not in har_text
    parsed = parse_har_bytes(har_path.read_bytes())
    assert len(parsed.entries) == 1
    headers_lower = {k.lower(): v for k, v in parsed.entries[0].headers.items()}
    assert headers_lower.get("authorization") == "Bearer {{access_token}}"
    assert parsed.entries[0].query.get("api_key") == "{{api_key}}"


def _build_har_to_mocks_document() -> dict[str, Any]:
    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "ApiPilot Recorder", "version": "1.0.0"},
            "entries": [
                {
                    "request": {
                        "method": "GET",
                        "url": "http://api.example.test/orders/101",
                        "headers": [],
                        "queryString": [],
                    },
                    "response": {
                        "status": 200,
                        "headers": [
                            {"name": "Content-Type", "value": "application/json"},
                            {"name": "Set-Cookie", "value": "sid=secret_cookie_value"},
                            {
                                "name": "X-Api-Key",
                                "value": "secret_api_key_value",
                            },
                            {"name": "Authorization", "value": "Bearer secret_auth_value"},
                            {"name": "X-Trace-Id", "value": "trace-123"},
                            {"name": "Cache-Control", "value": "no-store"},
                        ],
                        "content": {
                            "mimeType": "application/json",
                            "text": json.dumps(
                                {
                                    "id": 101,
                                    "status": "paid",
                                    "access_token": "resp_secret_token_value",
                                },
                                ensure_ascii=False,
                            ),
                        },
                    },
                },
                {
                    "request": {
                        "method": "GET",
                        "url": "http://api.example.test/assets/app.js",
                        "headers": [],
                        "queryString": [],
                    },
                    "response": {
                        "status": 200,
                        "headers": [
                            {
                                "name": "Content-Type",
                                "value": "application/javascript",
                            }
                        ],
                        "content": {"mimeType": "application/javascript", "text": "console.log(1)"},
                    },
                },
                {
                    "request": {
                        "method": "GET",
                        "url": "http://api.example.test/orders/missing",
                        "headers": [],
                        "queryString": [],
                    },
                    "response": {
                        "status": 404,
                        "headers": [{"name": "Content-Type", "value": "application/json"}],
                        "content": {
                            "mimeType": "application/json",
                            "text": json.dumps({"detail": "not found"}),
                        },
                    },
                },
            ],
        }
    }


def test_har_to_mocks_idempotent_upsert_header_stripping_and_gateway_hit(
    tmp_path: Path,
) -> None:
    """HAR 转 Mock：双重载体导入幂等 upsert、响应头白名单剥离与 /mock/{pid} 真实命中。"""
    _settings, factory, client, engine = setup_test_app(
        make_test_settings(tmp_path, "phase33_mocks.db", app_env="dev")
    )
    try:
        pid = client.post("/api/v1/projects", json={"name": "Phase33 HAR Mocks"}).json()["id"]
        har_doc = _build_har_to_mocks_document()
        har_bytes = json.dumps(har_doc, ensure_ascii=False).encode("utf-8")

        first = client.post(
            f"/api/v1/projects/{pid}/import/har-to-mocks",
            files={"file": ("recorded.har", har_bytes, "application/json")},
        )
        assert first.status_code == 201, first.text
        first_body = first.json()
        assert first_body["created"] == 1
        assert first_body["updated"] == 0
        assert first_body["skipped"] == 2
        assert len(first_body["stubs"]) == 1
        stub = first_body["stubs"][0]
        assert stub["name"] == "[HAR] GET /orders/{id}"
        assert stub["path_pattern"] == "/orders/{id}"
        assert stub["method"] == "GET"
        header_keys = {key.lower() for key in stub["response_headers"]}
        assert "content-type" in header_keys
        assert "x-trace-id" in header_keys
        assert "set-cookie" not in header_keys
        assert "x-api-key" not in header_keys
        assert "authorization" not in header_keys
        assert stub["response_body"]["id"] == 101
        assert stub["response_body"]["status"] == "paid"
        assert stub["response_body"]["access_token"] == "***"

        # 第二次通过 JSON Body har_text 导入：按 (project_id, method, path_pattern) 幂等更新
        second = client.post(
            f"/api/v1/projects/{pid}/import/har-to-mocks",
            json={"har_text": json.dumps(har_doc, ensure_ascii=False)},
        )
        assert second.status_code == 201, second.text
        second_body = second.json()
        assert second_body["created"] == 0
        assert second_body["updated"] == 1
        assert second_body["skipped"] == 2
        assert second_body["stubs"][0]["id"] == stub["id"]

        with factory() as db:
            rows = db.scalars(
                select(MockStub).where(MockStub.project_id == pid)
            ).all()
            assert len(rows) == 1
            audit_rows = db.scalars(
                select(AuditLog).where(
                    AuditLog.project_id == pid,
                    AuditLog.action == "mock_stub.import_har",
                )
            ).all()
            assert len(audit_rows) == 2

        hit = client.get(f"/mock/{pid}/orders/777")
        assert hit.status_code == 200, hit.text
        assert hit.headers["X-ApiPilot-Mock-Source"] == "stub"
        assert hit.headers.get("x-trace-id") == "trace-123"
        assert "set-cookie" not in {key.lower() for key in hit.headers}
        hit_body = hit.json()
        assert hit_body["id"] == 101
        assert hit_body["status"] == "paid"
        assert hit_body["access_token"] == "***"
        assert "secret_cookie_value" not in hit.text
        assert "secret_api_key_value" not in hit.text
        assert "resp_secret_token_value" not in hit.text
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


def test_upload_har_as_mocks_hits_endpoint_and_redacts_errors() -> None:
    """录制上传器调用 har-to-mocks 接口并在错误消息中擦除 Token 明文。"""
    captured: dict[str, str] = {}

    def _ok_handler(request: httpx.Request) -> httpx.Response:
        captured["path"] = request.url.path
        return httpx.Response(
            201,
            json={"created": 1, "updated": 0, "skipped": 0, "stubs": []},
        )

    token = "ap_live_uploader_secret_token_123456"
    result = upload_har_as_mocks(
        "http://127.0.0.1:8000",
        5,
        {"log": {"version": "1.2", "entries": []}},
        api_token=token,
        transport=httpx.MockTransport(_ok_handler),
    )
    assert captured["path"] == "/api/v1/projects/5/import/har-to-mocks"
    assert result["created"] == 1

    def _err_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, text=f"denied leaked {token}")

    with pytest.raises(HarUploadError) as exc_info:
        upload_har_as_mocks(
            "http://127.0.0.1:8000",
            5,
            b"{}",
            api_token=token,
            transport=httpx.MockTransport(_err_handler),
        )
    assert token not in str(exc_info.value)


def test_import_recorded_har_input_validation_blocks_oversize_and_paths() -> None:
    """MCP 入参仅接受内联 HAR JSON 文本，拒绝宿主机路径与超限载荷。"""
    valid_har = json.dumps({"log": {"version": "1.2", "entries": []}})
    parsed = ImportRecordedHarInput(har_json=valid_har)
    assert parsed.target == "cases"
    assert parsed.preserve_existing_metadata is True

    for path_like in ("/etc/passwd", "C:\\Windows\\win.ini", "file:///etc/passwd"):
        with pytest.raises(ValidationError):
            ImportRecordedHarInput(har_json=path_like)

    oversize = '{"log":{"entries":[]},"pad":"' + ("x" * 524_300) + '"}'
    with pytest.raises(ValidationError):
        ImportRecordedHarInput(har_json=oversize)

    with pytest.raises(ValidationError):
        ImportRecordedHarInput.model_validate(
            {"har_json": valid_har, "file_path": "C:\\secret.har"}
        )


async def test_mcp_import_recorded_har_cases_and_mocks_with_redaction() -> None:
    """MCP import_recorded_har 覆盖 cases/mocks 双模式、强制元数据保护与全量脱敏。"""
    token_raw = "ap_live_phase33_mcp_secret_token_12345"
    seen_requests: list[httpx.Request] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(request)
        if request.url.path == "/api/v1/projects/7/import/har":
            return httpx.Response(
                201,
                json={
                    "project_id": 7,
                    "archive_title": f"HAR {token_raw}",
                    "endpoints_created": 1,
                    "endpoints_updated": 0,
                    "cases_created": 2,
                    "suite": None,
                    "cases": [
                        {
                            "id": 1,
                            "name": "GET /products",
                            "note": "Bearer inline_secret_note_123456",
                        }
                    ],
                },
            )
        if request.url.path == "/api/v1/projects/7/import/har-to-mocks":
            return httpx.Response(
                201,
                json={
                    "created": 1,
                    "updated": 0,
                    "skipped": 2,
                    "stubs": [
                        {
                            "id": 5,
                            "name": "[HAR] GET /orders/{id}",
                            "method": "GET",
                            "path_pattern": "/orders/{id}",
                            "status_code": 200,
                            "delay_ms": 0,
                            "enabled": True,
                            "match_query": {},
                            "match_headers": {},
                            "response_headers": {"content-type": "application/json"},
                            "response_body": {
                                "id": 101,
                                "access_token": "resp_secret_token_value",
                                "nested": {"api_key": "sk-live-secret-123456"},
                            },
                            "hit_count": 0,
                            "created_at": "2026-12-28T00:00:00Z",
                            "updated_at": "2026-12-28T00:00:00Z",
                            "project_id": 7,
                            "endpoint_id": None,
                        }
                    ],
                },
            )
        return httpx.Response(404, json={"detail": "unexpected path"})

    cfg = McpServerConfig(
        server_url="http://127.0.0.1:8000",
        api_token=SecretToken(token_raw),
        extra_redacted_values=(token_raw,),
    )
    server, http_client = create_mcp_server(cfg, http_transport=httpx.MockTransport(_handler))
    try:
        har_json = json.dumps({"log": {"version": "1.2", "entries": []}})
        res_cases = await server.call_tool(
            "import_recorded_har",
            {
                "params": {
                    "project_id": 7,
                    "har_json": har_json,
                    "target": "cases",
                    "preserve_existing_metadata": False,
                }
            },
        )
        assert res_cases.is_error is not True
        text_cases = res_cases.content[0].text  # type: ignore[union-attr]
        assert token_raw not in text_cases
        assert "inline_secret_note_123456" not in text_cases
        cases_payload = json.loads(text_cases)
        assert cases_payload["target"] == "cases"
        assert cases_payload["preserve_existing_metadata"] is True
        assert cases_payload["cases_created"] == 2
        assert cases_payload["endpoints_created"] == 1

        cases_request = seen_requests[-1]
        assert cases_request.method == "POST"
        assert cases_request.url.path == "/api/v1/projects/7/import/har"
        assert cases_request.url.params.get("preserve_existing_metadata") == "true"

        res_mocks = await server.call_tool(
            "import_recorded_har",
            {"params": {"project_id": 7, "har_json": har_json, "target": "mocks"}},
        )
        assert res_mocks.is_error is not True
        text_mocks = res_mocks.content[0].text  # type: ignore[union-attr]
        assert "resp_secret_token_value" not in text_mocks
        assert "sk-live-secret-123456" not in text_mocks
        mocks_payload = json.loads(text_mocks)
        assert mocks_payload["target"] == "mocks"
        assert mocks_payload["created"] == 1
        assert mocks_payload["stub_count"] == 1
        assert mocks_payload["skipped"] == 2

        mocks_request = seen_requests[-1]
        assert mocks_request.method == "POST"
        assert mocks_request.url.path == "/api/v1/projects/7/import/har-to-mocks"
        mocks_body = json.loads(mocks_request.content)
        assert mocks_body["har_text"] == har_json
    finally:
        await http_client.aclose()


def test_mcp_server_still_zero_db_or_services_imports() -> None:
    """静态架构守卫：新增第 9 工具后 mcp_server 仍严禁导入 DB/ORM/Services。"""
    mcp_dir = Path(__file__).resolve().parents[1] / "src" / "api_pilot" / "mcp_server"
    forbidden_prefixes = (
        "sqlalchemy",
        "api_pilot.core.db",
        "api_pilot.models",
        "api_pilot.services",
    )
    py_files = sorted(mcp_dir.glob("*.py"))
    assert py_files
    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith(forbidden_prefixes), (
                        f"{py_file.name} 违规导入 {alias.name}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.startswith(forbidden_prefixes), (
                    f"{py_file.name} 违规从 {node.module} 导入"
                )
