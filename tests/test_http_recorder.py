"""Phase 27 阶段 B 专项测试：轻量回环 HTTP 录制代理、脱敏去重、元数据保护与日志解析。"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from httpx import ASGITransport
from sqlalchemy import Engine, select
from sqlalchemy.orm import sessionmaker
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, Response
from starlette.routing import Route

from api_pilot.cli import EXIT_CONFIG_ERROR, EXIT_SUCCESS, main as cli_main
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db
from api_pilot.main import app
from api_pilot.models import ApiEndpoint, Project, ProjectMember
from api_pilot.recorder import (
    HarUploadError,
    RecorderProxyError,
    TrafficRecorderStore,
    build_har_document,
    create_recorder_proxy_app,
    normalize_api_path,
    parse_access_log_lines,
    parse_listen_address,
    push_har_to_apipilot,
    validate_proxy_target_url,
    write_har_file_atomic,
)
from api_pilot.recorder.har_builder import serialize_har_bytes
from api_pilot.services.auth_service import ensure_initial_admin, issue_project_api_token
from api_pilot.services.openapi_service import import_openapi_for_project
from api_pilot.specs.har_parser import parse_har_bytes


class _SyncAsgiTransport(httpx.BaseTransport):
    """将同步 httpx.Client 请求桥接到本地 FastAPI TestClient，实现零端口离线测试。"""

    def __init__(self, test_client: TestClient) -> None:
        self._tc = test_client

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        body = request.read()
        resp = self._tc.request(
            method=request.method,
            url=str(request.url.copy_with(scheme="http", host="testserver", port=None)),
            headers=dict(request.headers),
            content=body,
            follow_redirects=False,
        )
        return httpx.Response(
            status_code=resp.status_code,
            headers=list(resp.headers.multi_items()),
            content=resp.content,
            request=request,
        )


def test_recorder_loopback_and_target_security_guards() -> None:
    """严格回环绑定、云元数据封禁与代理自环拦截。"""
    assert parse_listen_address("127.0.0.1:8888") == ("127.0.0.1", 8888)
    assert parse_listen_address("localhost:9000") == ("localhost", 9000)
    assert parse_listen_address("[::1]:8889") == ("::1", 8889)

    for bad_listen in ("0.0.0.0:8888", "192.168.1.5:8888", "example.com:8888", "127.0.0.1:99999"):
        with pytest.raises(RecorderProxyError):
            parse_listen_address(bad_listen)

    assert (
        validate_proxy_target_url(
            "http://127.0.0.1:8001/", listen_host="127.0.0.1", listen_port=8888
        )
        == "http://127.0.0.1:8001"
    )
    for bad_target in (
        "http://169.254.169.254",
        "http://100.100.100.200",
        "http://metadata.google.internal",
        "http://user:pass@127.0.0.1:8001",
        "http://127.0.0.1:8888",
        "ftp://127.0.0.1:8001",
    ):
        with pytest.raises(RecorderProxyError):
            validate_proxy_target_url(bad_target, listen_host="127.0.0.1", listen_port=8888)

    # CLI 拒绝绑定 0.0.0.0
    assert (
        cli_main(
            [
                "record",
                "--listen",
                "0.0.0.0:8888",
                "--target",
                "http://127.0.0.1:8001",
                "--har-out",
                "out.har",
            ]
        )
        == EXIT_CONFIG_ERROR
    )


def test_path_normalization_dedup_quality_and_redaction() -> None:
    """验证路径参数归一化、静态资源过滤、双端凭据脱敏与 (method, normalized_path) 择优去重。"""
    assert normalize_api_path("/api/v1/orders/12345") == "/api/v1/orders/{id}"
    assert (
        normalize_api_path("/api/v1/items/550e8400-e29b-41d4-a716-446655440000/detail")
        == "/api/v1/items/{uuid}/detail"
    )
    assert (
        normalize_api_path("/api/v2/docs/507f1f77bcf86cd799439011")
        == "/api/v2/docs/{id}"
    )

    store = TrafficRecorderStore(origin_base_url="http://127.0.0.1:8001")
    # 静态资源与 OPTIONS 自动过滤
    assert not store.record(
        method="GET",
        path="/static/app.js",
        status_code=200,
        response_headers=[("Content-Type", "application/javascript")],
        response_body=b"console.log(1)",
    )
    assert not store.record(
        method="OPTIONS",
        path="/api/orders",
        status_code=204,
    )

    # 同一归一化路径：先录 500，再录 200 JSON，再录 404 → 仅保留 200 JSON 最佳样本
    store.record(
        method="GET",
        path="/api/orders/101",
        status_code=500,
        response_headers=[("Content-Type", "application/json")],
        response_body=b'{"error":"boom"}',
    )
    store.record(
        method="GET",
        path="/api/orders/202",
        query_string="page=1&api_key=raw_query_secret_777",
        request_headers=[
            ("Authorization", "Bearer raw_bearer_secret_999"),
            ("Cookie", "sessionid=raw_cookie_secret"),
            ("X-CSRF-Token", "csrf_secret_123"),
            ("X-Trace-Id", "trace-001"),
        ],
        status_code=200,
        response_headers=[
            ("Content-Type", "application/json"),
            ("Set-Cookie", "sid=resp_cookie_secret; HttpOnly"),
        ],
        response_body=json.dumps(
            {"id": 202, "status": "paid", "access_token": "resp_jwt_secret_555"}
        ).encode("utf-8"),
    )
    store.record(
        method="GET",
        path="/api/orders/303",
        status_code=404,
        response_headers=[("Content-Type", "application/json")],
        response_body=b'{"detail":"not found"}',
    )

    stats = store.stats()
    assert stats.filtered_static == 1
    assert stats.filtered_scope == 1
    assert stats.unique_count == 1
    assert stats.dedup_replaced == 1
    assert stats.dedup_skipped == 1

    har_bytes = serialize_har_bytes(store.list_exchanges(), title="Unit Test Recording")
    har_text = har_bytes.decode("utf-8")
    # 断言所有明文凭据均已被剥离或脱敏，零明文落盘
    for leaked in (
        "raw_query_secret_777",
        "raw_bearer_secret_999",
        "raw_cookie_secret",
        "csrf_secret_123",
        "resp_cookie_secret",
        "resp_jwt_secret_555",
    ):
        assert leaked not in har_text

    # 往返喂入现有 har_parser，确认 100% 兼容且保留字段结构与占位符
    parsed = parse_har_bytes(har_bytes)
    assert len(parsed.entries) == 1
    entry = parsed.entries[0]
    assert entry.path == "/api/orders/202"
    assert entry.expected_status == 200
    assert entry.headers.get("Authorization") == "Bearer {{access_token}}"
    assert "Cookie" not in entry.headers
    assert "X-CSRF-Token" not in entry.headers
    assert entry.query["api_key"] == "{{api_key}}"
    assert entry.query["page"] == "1"


async def test_recorder_proxy_passthrough_preserves_auth_and_redacts_har(
    tmp_path: Path,
) -> None:
    """反向代理透传真实请求不破坏业务，同时在录制落盘层剥离危险头并双端脱敏。"""
    seen_auth_headers: list[str] = []
    seen_cookies: list[str] = []

    async def _api_login(request: Request) -> Response:
        seen_auth_headers.append(request.headers.get("authorization", ""))
        seen_cookies.append(request.headers.get("cookie", ""))
        body = await request.json()
        return JSONResponse(
            {
                "user": body.get("username"),
                "access_token": "live_response_token_secret_xyz",
                "code": 0,
            },
            headers={"Set-Cookie": "session=live_cookie_secret; HttpOnly"},
        )

    async def _static_bundle(_request: Request) -> Response:
        return PlainTextResponse("window.app={};", media_type="application/javascript")

    upstream_app = Starlette(
        routes=[
            Route("/api/login", _api_login, methods=["POST"]),
            Route("/assets/main.js", _static_bundle, methods=["GET"]),
        ]
    )

    store = TrafficRecorderStore(origin_base_url="http://upstream.local")
    proxy_app = create_recorder_proxy_app(
        "http://upstream.local",
        store,
        upstream_transport=ASGITransport(app=upstream_app),
    )

    async with proxy_app.router.lifespan_context(proxy_app):
        async with httpx.AsyncClient(
            transport=ASGITransport(app=proxy_app),
            base_url="http://127.0.0.1:8888",
        ) as client:
            r_static = await client.get("/assets/main.js")
            assert r_static.status_code == 200

            r_login = await client.post(
                "/api/login",
                headers={
                    "Authorization": "Bearer real_client_token_abc123",
                    "Cookie": "sid=real_client_cookie_xyz",
                },
                json={"username": "alice", "password": "MyRealPassword!99"},
            )
            assert r_login.status_code == 200
            # 业务客户端仍收到上游真实响应体，代理不篡改业务流程
            assert r_login.json()["access_token"] == "live_response_token_secret_xyz"
            assert seen_auth_headers == ["Bearer real_client_token_abc123"]
            assert seen_cookies == ["sid=real_client_cookie_xyz"]

    # 录制侧已过滤静态资源并对请求/响应敏感数据全量脱敏
    assert store.stats().unique_count == 1
    assert store.stats().filtered_static == 1

    har_path = write_har_file_atomic(
        build_har_document(store.list_exchanges(), title="Proxy Test"),
        tmp_path / "recorded.har",
    )
    raw_har = har_path.read_text(encoding="utf-8")
    for secret in (
        "real_client_token_abc123",
        "real_client_cookie_xyz",
        "MyRealPassword!99",
        "live_response_token_secret_xyz",
        "live_cookie_secret",
    ):
        assert secret not in raw_har

    parsed = parse_har_bytes(har_path.read_bytes())
    assert len(parsed.entries) == 1
    assert parsed.entries[0].json_body["password"] == "{{password}}"
    assert parsed.entries[0].json_body["username"] == "alice"


def test_push_har_preserves_authoritative_openapi_metadata_and_redacts_errors(
    db_engine: Engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """推送录制 HAR 至项目时经由 RBAC Token 鉴权，且绝不覆盖已有权威 OpenAPI 元数据与契约。"""
    cases_dir = tmp_path / "cases"
    monkeypatch.setenv("CASES_DIR", str(cases_dir))
    monkeypatch.setenv("AUTH_ENABLED", "true")
    get_settings.cache_clear()

    factory = sessionmaker(
        bind=db_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    active_settings = Settings(cases_dir=str(cases_dir), auth_enabled=True)

    authoritative_openapi = {
        "openapi": "3.0.3",
        "info": {"title": "Auth Spec", "version": "1.0.0"},
        "paths": {
            "/api/items": {
                "get": {
                    "summary": "权威商品查询接口",
                    "description": "不可被录制流量覆盖的权威业务描述",
                    "tags": ["authoritative_catalog"],
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["items", "total"],
                                        "properties": {
                                            "items": {"type": "array", "items": {"type": "object"}},
                                            "total": {"type": "integer"},
                                        },
                                    }
                                }
                            },
                        }
                    },
                }
            }
        },
    }

    with factory() as db:
        admin = ensure_initial_admin(db, settings=active_settings)
        proj = Project(name="HAR Metadata Guard Project")
        db.add(proj)
        db.commit()
        db.refresh(proj)
        db.add(ProjectMember(project_id=proj.id, user_id=admin.id, role="admin"))
        db.commit()

        import_openapi_for_project(
            db,
            proj.id,
            json.dumps(authoritative_openapi, ensure_ascii=False).encode("utf-8"),
            cases_dir=cases_dir,
        )
        orig_ep = db.scalars(
            select(ApiEndpoint).where(
                ApiEndpoint.project_id == proj.id,
                ApiEndpoint.method == "GET",
                ApiEndpoint.path == "/api/items",
            )
        ).first()
        assert orig_ep is not None
        orig_hash = orig_ep.contract_hash
        orig_resp_schema = dict(orig_ep.response_schema or {})

        _, live_token = issue_project_api_token(
            db,
            project_id=proj.id,
            user_id=admin.id,
            name="recorder-push",
            role="maintainer",
        )
        pid = proj.id

    def _override_get_db() -> Iterator[Any]:
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_settings] = lambda: active_settings
    try:
        # 录制 1 条同路径 (/api/items) 与 1 条新路径 (/api/cart) 流量
        store = TrafficRecorderStore(origin_base_url="http://127.0.0.1:8001")
        store.record(
            method="GET",
            path="/api/items",
            status_code=200,
            response_headers=[("Content-Type", "application/json")],
            response_body=b'{"extra_only": true}',
        )
        store.record(
            method="POST",
            path="/api/cart",
            request_headers=[("Content-Type", "application/json")],
            request_body=b'{"sku":"A1","qty":1}',
            status_code=201,
            response_headers=[("Content-Type", "application/json")],
            response_body=b'{"cart_id": 99}',
        )
        har_bytes = serialize_har_bytes(store.list_exchanges(), title="Recorded Push")

        with TestClient(app) as tc:
            transport = _SyncAsgiTransport(tc)
            res = push_har_to_apipilot(
                har_bytes,
                server_url="http://127.0.0.1:8000",
                project_id=pid,
                api_token=live_token,
                suite_name="Recorded Smoke",
                transport=transport,
            )
            assert res["endpoints_created"] == 1
            assert res["cases_created"] == 2

            # 校验已有权威 OpenAPI 元数据与契约哈希 100% 未被覆盖
            with factory() as db:
                ep_after = db.scalars(
                    select(ApiEndpoint).where(
                        ApiEndpoint.project_id == pid,
                        ApiEndpoint.method == "GET",
                        ApiEndpoint.path == "/api/items",
                    )
                ).first()
                assert ep_after is not None
                assert ep_after.summary == "权威商品查询接口"
                assert ep_after.description == "不可被录制流量覆盖的权威业务描述"
                assert ep_after.tags == ["authoritative_catalog"]
                assert ep_after.contract_hash == orig_hash
                assert ep_after.response_schema == orig_resp_schema

            # 无效 Token 推送被 401 拒绝且错误消息不回显明文 Token
            bad_tok = "ap_live_invalid_push_token_secret_12345"
            with pytest.raises(HarUploadError) as exc_info:
                push_har_to_apipilot(
                    har_bytes,
                    server_url="http://127.0.0.1:8000",
                    project_id=pid,
                    api_token=bad_tok,
                    transport=transport,
                )
            assert bad_tok not in str(exc_info.value)
    finally:
        app.dependency_overrides.clear()
        get_settings.cache_clear()


def test_access_log_parser_nginx_json_and_cli(tmp_path: Path) -> None:
    """验证 --from-access-log 解析 Nginx Combined 与 JSON Lines、过滤静态、脱敏与去重。"""
    log_lines = [
        # Nginx Combined: 静态资源应被过滤
        (
            '127.0.0.1 - - [27/Dec/2026:10:00:00 +0800] '
            '"GET /assets/logo.png HTTP/1.1" 200 1024 "-" "Mozilla"'
        ),
        # Nginx Combined: 同归一化路径重复 2 次，带敏感 query 参数
        (
            '127.0.0.1 - - [27/Dec/2026:10:00:01 +0800] '
            '"GET /api/v1/orders/11?access_token=raw_tok_1 HTTP/1.1" 500 88 "-" "curl"'
        ),
        (
            '127.0.0.1 - - [27/Dec/2026:10:00:02 +0800] '
            '"GET /api/v1/orders/22?access_token=raw_tok_2&page=1 HTTP/1.1" 200 256 "-" "curl"'
        ),
        # JSON Lines 访问日志
        json.dumps(
            {
                "method": "POST",
                "request_uri": "/api/v1/orders?api_key=raw_json_key_99",
                "status": 201,
                "request_time": 0.045,
                "content_type": "application/json",
            }
        ),
        # 畸形行与超长行安全跳过
        "malformed log line without quotes",
        "x" * 40_000,
    ]

    store = TrafficRecorderStore(origin_base_url="http://recorded.local")
    stats = parse_access_log_lines(log_lines, store, log_format="auto")
    assert stats.lines_parsed == 4
    assert stats.lines_skipped == 2
    assert stats.unique_recorded == 2

    log_file = tmp_path / "access.log"
    log_file.write_text("\n".join(log_lines), encoding="utf-8")
    har_out = tmp_path / "from_log.har"

    code = cli_main(
        [
            "record",
            "--from-access-log",
            str(log_file),
            "--har-out",
            str(har_out),
            "--use-normalized-path",
        ]
    )
    assert code == EXIT_SUCCESS
    assert har_out.is_file()
    raw_text = har_out.read_text(encoding="utf-8")
    assert "raw_tok_1" not in raw_text
    assert "raw_tok_2" not in raw_text
    assert "raw_json_key_99" not in raw_text

    parsed = parse_har_bytes(har_out.read_bytes())
    paths = {(e.method, e.path) for e in parsed.entries}
    assert paths == {("GET", "/api/v1/orders/{id}"), ("POST", "/api/v1/orders")}


async def test_live_loopback_proxy_server_records_and_exits_on_max_unique(
    live_target_base_url: str,
) -> None:
    """真实回环端口启动录制代理转发至本地 target_app，命中 max_unique=1 后优雅停止。"""
    import asyncio
    import socket

    from api_pilot.recorder.proxy import run_recorder_proxy

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        proxy_port = int(sock.getsockname()[1])

    store = TrafficRecorderStore(origin_base_url=live_target_base_url)
    proxy_task = asyncio.create_task(
        run_recorder_proxy(
            listen_host="127.0.0.1",
            listen_port=proxy_port,
            target_url=live_target_base_url,
            store=store,
            duration_seconds=10.0,
            max_unique=1,
        )
    )
    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy_port}", timeout=5.0) as c:
            resp = None
            for _ in range(40):
                try:
                    resp = await c.get(
                        "/products",
                        headers={"Authorization": "Bearer live_loopback_secret_123456"},
                    )
                    break
                except httpx.ConnectError:
                    await asyncio.sleep(0.05)
            assert resp is not None
            assert resp.status_code == 200
            body = resp.json()
            assert body["code"] == 0
            assert isinstance(body["data"]["items"], list)
        await asyncio.wait_for(proxy_task, timeout=10.0)
    finally:
        if not proxy_task.done():
            proxy_task.cancel()
            try:
                await proxy_task
            except asyncio.CancelledError:
                pass

    exchanges = store.list_exchanges()
    assert len(exchanges) == 1
    assert exchanges[0].method == "GET"
    assert exchanges[0].raw_path == "/products"
    har_text = serialize_har_bytes(exchanges).decode("utf-8")
    assert "live_loopback_secret_123456" not in har_text
