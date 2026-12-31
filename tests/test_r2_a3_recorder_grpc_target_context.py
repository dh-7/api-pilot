"""R2-A3 回归：Recorder 自环边界、gRPC 反射上限、TargetApp 内部守卫与 ContextSync 键脱敏。"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from api_pilot.cli.context_cmd import (
    _check_response,
    _sanitize_output,
    sync_context_to_server,
)
from api_pilot.context_sync.builder import scan_repo_domain_context
from api_pilot.core.sec.ssrf import SSRFBlockedError
from api_pilot.recorder import (
    RecorderProxyError,
    TrafficRecorderStore,
    create_recorder_proxy_app,
    validate_forward_target_url,
    validate_proxy_target_url,
)
from api_pilot.recorder.proxy import run_recorder_proxy
from api_pilot.specs import grpc_reflection
from api_pilot.specs.grpc_reflection import (
    GrpcDescriptorParseError,
    GrpcOptionalDependencyError,
)
from target_app.main import (
    app as target_app,
    reset_state,
    set_defects_enabled,
)

_CREATE_ORDER_QUERY = (
    "mutation createOrder($productId: Int!, $quantity: Int!) { "
    "createOrder(productId: $productId, quantity: $quantity) "
    "{ id productId quantity totalPrice status } }"
)
_MY_ORDERS_QUERY = "query myOrders($user_id: Int) { myOrders { id quantity } }"


# ---------------------------------------------------------------------------
# FINAL-P1-19：录制代理尾点 / IPv4-mapped 自环与公共入口强制校验
# ---------------------------------------------------------------------------


def test_final_p1_19_proxy_loopback_trailing_dot_mapped_and_entry_guard() -> None:
    """尾点 localhost.、IPv4-mapped 回环与公共入口非法监听/目标均被拦截。"""
    for bad_target in (
        "http://localhost.:8888",
        "http://[::ffff:127.0.0.1]:8888",
        "http://[::1]:8888",
    ):
        with pytest.raises(RecorderProxyError):
            validate_proxy_target_url(
                bad_target,
                listen_host="127.0.0.1",
                listen_port=8888,
            )

    for bad_forward in (
        "http://localhost.:8888/api/ping",
        "http://[::ffff:127.0.0.1]:8888/api/ping",
        "http://127.0.0.1:8888/api/ping",
    ):
        with pytest.raises(RecorderProxyError):
            validate_forward_target_url(bad_forward, listen_port=8888)

    assert (
        validate_forward_target_url(
            "http://localhost.:9999/api/ping",
            listen_host="127.0.0.1",
            listen_port=8888,
        )
        == "http://localhost.:9999/api/ping"
    )

    store = TrafficRecorderStore(origin_base_url="http://127.0.0.1:8001")
    with pytest.raises(RecorderProxyError):
        create_recorder_proxy_app(
            "http://127.0.0.1:8001",
            store,
            listen_host="0.0.0.0",
            listen_port=8888,
        )
    with pytest.raises(RecorderProxyError):
        create_recorder_proxy_app(
            None,
            store,
            mode="forward",
            listen_host="192.168.1.5",
            listen_port=8888,
        )
    with pytest.raises(RecorderProxyError):
        create_recorder_proxy_app(
            "http://localhost.:8888",
            store,
            listen_host="127.0.0.1",
            listen_port=8888,
        )
    with pytest.raises(RecorderProxyError):
        create_recorder_proxy_app(
            "http://[::ffff:127.0.0.1]:8888",
            store,
            listen_host="127.0.0.1",
            listen_port=8888,
        )


@pytest.mark.asyncio
async def test_final_p1_19_run_recorder_proxy_rejects_non_loopback_binding() -> None:
    """run_recorder_proxy 公共入口在启动前即拒绝非回环监听地址。"""
    store = TrafficRecorderStore(origin_base_url="http://127.0.0.1:8001")
    with pytest.raises(RecorderProxyError):
        await run_recorder_proxy(
            listen_host="0.0.0.0",
            listen_port=8888,
            target_url="http://127.0.0.1:8001",
            store=store,
        )


# ---------------------------------------------------------------------------
# FINAL-P2-030：gRPC 反射依赖探测、资源上限、总超时与错误归一化
# ---------------------------------------------------------------------------


class _FakeReflectionRpcError(Exception):
    """模拟 grpc.RpcError。"""


class _FakeProtobufDecodeError(Exception):
    """模拟 protobuf DecodeError。"""


class _FakeChannel:
    def __init__(self, target: str) -> None:
        self.target = target
        self.closed = False

    def close(self) -> None:
        self.closed = True


class _FakeFileDescriptorProto:
    def __init__(self) -> None:
        self.name = ""

    def ParseFromString(self, raw: bytes) -> None:
        if raw == b"BAD":
            raise _FakeProtobufDecodeError("invalid protobuf bytes")
        self.name = raw.decode("utf-8")


class _FakeFileDescriptorSet:
    def __init__(self) -> None:
        self.file: list[_FakeFileDescriptorProto] = []


class _FakeDescriptorPb2:
    FileDescriptorProto = _FakeFileDescriptorProto
    FileDescriptorSet = _FakeFileDescriptorSet


class _FakeJsonFormat:
    @staticmethod
    def MessageToDict(
        descriptor_set: Any,
        *,
        preserving_proto_field_name: bool = True,
    ) -> dict[str, Any]:
        return {"file": []}


class _FakeReflectionRequest:
    def __init__(self, **kwargs: Any) -> None:
        self.list_services = kwargs.get("list_services")
        self.file_containing_symbol = kwargs.get("file_containing_symbol")


def _build_fake_reflection_runtime(
    *,
    service_names: list[str] | None = None,
    descriptors_by_service: dict[str, list[bytes]] | None = None,
    error_to_raise: Exception | None = None,
) -> tuple[Any, Any, Any, Any, Any, dict[str, Any]]:
    services = list(service_names or [])
    descriptors = dict(descriptors_by_service or {})
    state: dict[str, Any] = {"timeouts": [], "channels": []}

    class _Stub:
        def __init__(self, channel: _FakeChannel) -> None:
            self.channel = channel

        def ServerReflectionInfo(
            self,
            requests: Any,
            timeout: float | None = None,
        ) -> Any:
            state["timeouts"].append(timeout)
            if error_to_raise is not None:
                raise error_to_raise
            for request in requests:
                if request.list_services is not None:
                    yield SimpleNamespace(
                        list_services_response=SimpleNamespace(
                            service=[SimpleNamespace(name=name) for name in services]
                        )
                    )
                elif request.file_containing_symbol is not None:
                    raws = descriptors.get(request.file_containing_symbol, [])
                    yield SimpleNamespace(
                        file_descriptor_response=SimpleNamespace(
                            file_descriptor_proto=raws
                        )
                    )

    class _FakeGrpc:
        RpcError = _FakeReflectionRpcError

        @staticmethod
        def insecure_channel(target: str) -> _FakeChannel:
            channel = _FakeChannel(target)
            state["channels"].append(channel)
            return channel

        @staticmethod
        def secure_channel(target: str, credentials: Any) -> _FakeChannel:
            return _FakeGrpc.insecure_channel(target)

        @staticmethod
        def ssl_channel_credentials() -> object:
            return object()

    runtime = (
        _FakeGrpc,
        _FakeDescriptorPb2,
        _FakeJsonFormat,
        SimpleNamespace(ServerReflectionRequest=_FakeReflectionRequest),
        SimpleNamespace(ServerReflectionStub=_Stub),
        state,
    )
    return runtime


def _install_fake_reflection_runtime(
    monkeypatch: pytest.MonkeyPatch,
    **kwargs: Any,
) -> dict[str, Any]:
    runtime = _build_fake_reflection_runtime(**kwargs)
    monkeypatch.setattr(grpc_reflection, "is_grpc_extra_installed", lambda: True)
    monkeypatch.setattr(
        grpc_reflection,
        "_load_reflection_runtime",
        lambda: runtime[:5],
    )
    return runtime[5]


def test_final_p2_030_grpc_dependency_checks_reflection_module_and_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """依赖探测必须覆盖 grpc_reflection.v1alpha，且 SSRF 目标校验先于依赖检查。"""
    checked: list[str] = []

    def _fake_find_spec(name: str) -> object | None:
        checked.append(name)
        if name == "grpc_reflection.v1alpha":
            return None
        return object()

    with monkeypatch.context() as find_ctx:
        find_ctx.setattr(grpc_reflection.importlib.util, "find_spec", _fake_find_spec)
        assert grpc_reflection.is_grpc_extra_installed() is False
        assert set(checked) >= {"grpc", "google.protobuf", "grpc_reflection.v1alpha"}

    with monkeypatch.context() as find_ctx:
        find_ctx.setattr(
            grpc_reflection.importlib.util,
            "find_spec",
            lambda _name: object(),
        )
        assert grpc_reflection.is_grpc_extra_installed() is True

    monkeypatch.setattr(grpc_reflection, "is_grpc_extra_installed", lambda: False)
    with pytest.raises(SSRFBlockedError):
        grpc_reflection.fetch_grpc_reflection_descriptors("169.254.169.254:50051")
    with pytest.raises(GrpcOptionalDependencyError):
        grpc_reflection.fetch_grpc_reflection_descriptors("127.0.0.1:50051")


def test_final_p2_030_grpc_reflection_limits_and_error_normalization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """服务数/单条/累计字节/文件数超限、非法 protobuf 与 RPC 异常均转领域错误。"""
    monkeypatch.setattr(grpc_reflection, "MAX_REFLECTION_SERVICES", 2)
    state = _install_fake_reflection_runtime(
        monkeypatch,
        service_names=["svc1", "svc2", "svc3"],
    )
    with pytest.raises(GrpcDescriptorParseError, match="服务数量"):
        grpc_reflection.fetch_grpc_reflection_descriptors("127.0.0.1:50051")
    assert state["channels"][0].closed is True

    monkeypatch.setattr(grpc_reflection, "MAX_REFLECTION_SERVICES", 200)
    monkeypatch.setattr(grpc_reflection, "MAX_SINGLE_DESCRIPTOR_BYTES", 4)
    monkeypatch.setattr(grpc_reflection, "MAX_TOTAL_DESCRIPTOR_BYTES", 100)
    _install_fake_reflection_runtime(
        monkeypatch,
        service_names=["svc1"],
        descriptors_by_service={"svc1": [b"12345"]},
    )
    with pytest.raises(GrpcDescriptorParseError, match="单个文件描述符"):
        grpc_reflection.fetch_grpc_reflection_descriptors("127.0.0.1:50051")

    monkeypatch.setattr(grpc_reflection, "MAX_SINGLE_DESCRIPTOR_BYTES", 10)
    monkeypatch.setattr(grpc_reflection, "MAX_TOTAL_DESCRIPTOR_BYTES", 5)
    _install_fake_reflection_runtime(
        monkeypatch,
        service_names=["svc1"],
        descriptors_by_service={"svc1": [b"abcd", b"efgh"]},
    )
    with pytest.raises(GrpcDescriptorParseError, match="累计文件描述符"):
        grpc_reflection.fetch_grpc_reflection_descriptors("127.0.0.1:50051")

    monkeypatch.setattr(grpc_reflection, "MAX_SINGLE_DESCRIPTOR_BYTES", 1024)
    monkeypatch.setattr(grpc_reflection, "MAX_TOTAL_DESCRIPTOR_BYTES", 1024)
    monkeypatch.setattr(grpc_reflection, "MAX_REFLECTION_FILES", 1)
    _install_fake_reflection_runtime(
        monkeypatch,
        service_names=["svc1"],
        descriptors_by_service={"svc1": [b"f1", b"f2"]},
    )
    with pytest.raises(GrpcDescriptorParseError, match="文件数"):
        grpc_reflection.fetch_grpc_reflection_descriptors("127.0.0.1:50051")

    monkeypatch.setattr(grpc_reflection, "MAX_REFLECTION_FILES", 500)
    _install_fake_reflection_runtime(
        monkeypatch,
        service_names=["svc1"],
        descriptors_by_service={"svc1": [b"BAD"]},
    )
    with pytest.raises(GrpcDescriptorParseError, match="非法 Protobuf"):
        grpc_reflection.fetch_grpc_reflection_descriptors("127.0.0.1:50051")

    _install_fake_reflection_runtime(
        monkeypatch,
        error_to_raise=_FakeReflectionRpcError("unavailable"),
    )
    with pytest.raises(GrpcDescriptorParseError, match="_FakeReflectionRpcError"):
        grpc_reflection.fetch_grpc_reflection_descriptors("127.0.0.1:50051")

    _install_fake_reflection_runtime(
        monkeypatch,
        error_to_raise=TimeoutError("slow reflection"),
    )
    with pytest.raises(GrpcDescriptorParseError, match="超时"):
        grpc_reflection.fetch_grpc_reflection_descriptors("127.0.0.1:50051")

    happy_state = _install_fake_reflection_runtime(
        monkeypatch,
        service_names=["svc1"],
        descriptors_by_service={"svc1": [b"greeter.proto"]},
    )
    assert grpc_reflection.fetch_grpc_reflection_descriptors("127.0.0.1:50051") == []
    assert happy_state["channels"][0].closed is True
    assert all(
        timeout is not None and timeout > 0 for timeout in happy_state["timeouts"]
    )


def test_final_p2_030_grpc_reflection_total_deadline_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """整次反射拉取共享总超时预算，耗尽后抛领域错误而非逐服务续期。"""
    _install_fake_reflection_runtime(
        monkeypatch,
        service_names=["svc1"],
        descriptors_by_service={"svc1": [b"f1"]},
    )
    ticks = iter([1000.0, 2000.0])
    monkeypatch.setattr(
        grpc_reflection,
        "time",
        SimpleNamespace(monotonic=lambda: next(ticks)),
    )
    with pytest.raises(GrpcDescriptorParseError, match="超时"):
        grpc_reflection.fetch_grpc_reflection_descriptors(
            "127.0.0.1:50051",
            timeout_seconds=5.0,
        )


# ---------------------------------------------------------------------------
# FINAL-P2-031：TargetApp 内部端点回环守卫与 GraphQL defects_enabled 对齐
# ---------------------------------------------------------------------------


def _target_client(client_host: str) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(
        app=target_app,
        client=(client_host, 45678),
    )
    return httpx.AsyncClient(transport=transport, base_url="http://target.local")


async def _register_and_login_target(
    client: httpx.AsyncClient,
    username: str,
) -> tuple[int, str]:
    register_resp = await client.post(
        "/auth/register",
        json={
            "username": username,
            "email": f"{username}@example.com",
            "password": "Password123!",
        },
    )
    assert register_resp.status_code == 201, register_resp.text
    user_id = int(register_resp.json()["data"]["id"])
    login_resp = await client.post(
        "/auth/login",
        json={"username": username, "password": "Password123!"},
    )
    assert login_resp.status_code == 200, login_resp.text
    return user_id, str(login_resp.json()["data"]["access_token"])


@pytest.mark.asyncio
async def test_final_p2_031_internal_endpoints_require_loopback_or_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """外部来源访问 /_internal/* 返回 403，回环或共享令牌放行且 OpenAPI 契约不变。"""
    reset_state()
    try:
        async with _target_client("203.0.113.10") as external:
            denied_reset = await external.post("/_internal/reset")
            assert denied_reset.status_code == 403
            denied_defects = await external.post(
                "/_internal/defects",
                json={"enabled": False},
            )
            assert denied_defects.status_code == 403

        async with _target_client("127.0.0.1") as loopback:
            ok_reset = await loopback.post("/_internal/reset")
            assert ok_reset.status_code == 200
            assert ok_reset.json()["status"] == "reset"
            ok_defects = await loopback.post(
                "/_internal/defects",
                json={"enabled": False},
            )
            assert ok_defects.status_code == 200
            assert ok_defects.json()["defects_enabled"] is False

        monkeypatch.setenv("TARGET_APP_INTERNAL_TOKEN", "r2a3-internal-token")
        async with _target_client("203.0.113.10") as external:
            wrong_token = await external.post(
                "/_internal/defects",
                json={"enabled": True},
                headers={"X-Internal-Token": "wrong-token"},
            )
            assert wrong_token.status_code == 403
            ok_token = await external.post(
                "/_internal/defects",
                json={"enabled": True},
                headers={"X-Internal-Token": "r2a3-internal-token"},
            )
            assert ok_token.status_code == 200
            assert ok_token.json()["defects_enabled"] is True

        schema = target_app.openapi()
        paths = schema.get("paths", {})
        assert len(paths) == 7
        assert sum(len(methods) for methods in paths.values()) == 8
        assert "/_internal/reset" not in paths
        assert "/_internal/defects" not in paths
    finally:
        reset_state()


@pytest.mark.asyncio
async def test_final_p2_031_graphql_aligns_with_defects_toggle() -> None:
    """GraphQL createOrder/myOrders 与 REST 缺陷开关双模式语义保持一致。"""
    reset_state(defects_enabled=True)
    try:
        async with _target_client("127.0.0.1") as client:
            user_a_id, token_a = await _register_and_login_target(client, "gql_user_a")
            user_b_id, token_b = await _register_and_login_target(client, "gql_user_b")
            assert user_a_id != user_b_id
            headers_a = {"Authorization": f"Bearer {token_a}"}
            headers_b = {"Authorization": f"Bearer {token_b}"}

            defect_create = await client.post(
                "/graphql",
                headers=headers_a,
                json={
                    "query": _CREATE_ORDER_QUERY,
                    "variables": {"productId": 1, "quantity": -2},
                },
            )
            defect_body = defect_create.json()
            assert "errors" not in defect_body
            assert defect_body["data"]["createOrder"]["quantity"] == -2

            create_b = await client.post(
                "/graphql",
                headers=headers_b,
                json={
                    "query": _CREATE_ORDER_QUERY,
                    "variables": {"productId": 2, "quantity": 1},
                },
            )
            assert "errors" not in create_b.json()

            cross_view = await client.post(
                "/graphql",
                headers=headers_a,
                json={
                    "query": _MY_ORDERS_QUERY,
                    "variables": {"user_id": user_b_id},
                },
            )
            cross_body = cross_view.json()
            assert "errors" not in cross_body
            assert len(cross_body["data"]["myOrders"]) >= 1

            assert set_defects_enabled(False) is False
            bad_qty = await client.post(
                "/graphql",
                headers=headers_a,
                json={
                    "query": _CREATE_ORDER_QUERY,
                    "variables": {"productId": 1, "quantity": 0},
                },
            )
            bad_qty_body = bad_qty.json()
            assert bad_qty_body["errors"][0]["extensions"]["code"] == "BAD_USER_INPUT"
            assert (
                bad_qty_body["errors"][0]["message"]
                == "Quantity must be greater than 0"
            )

            oversell = await client.post(
                "/graphql",
                headers=headers_a,
                json={
                    "query": _CREATE_ORDER_QUERY,
                    "variables": {"productId": 4, "quantity": 99},
                },
            )
            oversell_body = oversell.json()
            assert oversell_body["errors"][0]["extensions"]["code"] == "CONFLICT"

            forbidden_view = await client.post(
                "/graphql",
                headers=headers_a,
                json={
                    "query": _MY_ORDERS_QUERY,
                    "variables": {"user_id": user_b_id},
                },
            )
            forbidden_body = forbidden_view.json()
            assert forbidden_body["data"] is None
            assert forbidden_body["errors"][0]["extensions"]["code"] == "FORBIDDEN"

            own_view = await client.post(
                "/graphql",
                headers=headers_a,
                json={
                    "query": "query myOrders { myOrders { id } }",
                    "variables": {},
                },
            )
            own_body = own_view.json()
            assert "errors" not in own_body
            assert len(own_body["data"]["myOrders"]) >= 1
    finally:
        reset_state()


# ---------------------------------------------------------------------------
# FINAL-P2-032 & FINAL-P2-040：ContextSync 路由键脱敏与先脱敏再截断
# ---------------------------------------------------------------------------


def test_final_p2_032_context_builder_and_sanitize_redact_dict_keys(
    tmp_path: Path,
) -> None:
    """含内联凭据的路由键在 builder 输出与 _sanitize_output 中均被擦除。"""
    repo_dir = tmp_path / "secret_routes_repo"
    repo_dir.mkdir()
    (repo_dir / "routes.py").write_text(
        '''from fastapi import APIRouter

router = APIRouter()


@router.get("/api/v1/sk-secret1234567890")
def sk_route():
    """内联 sk 凭据路由"""
    return {"ok": True}


@router.get("/api/v1/password=secret123")
def password_route():
    """内联密码路由"""
    return {"ok": True}


@router.get("/api/v1/orders/{order_id}")
def order_route(order_id: int):
    """普通订单查询"""
    return {"id": order_id}
''',
        encoding="utf-8",
        newline="\n",
    )
    scan_result = scan_repo_domain_context(repo_dir)
    endpoint_keys = set(scan_result["endpoint_contexts"])
    assert "GET /api/v1/sk-secret1234567890" not in endpoint_keys
    assert "GET /api/v1/password=secret123" not in endpoint_keys
    assert any("***" in key for key in endpoint_keys)
    assert "GET /api/v1/orders/{order_id}" in endpoint_keys
    serialized = json.dumps(scan_result, ensure_ascii=False)
    assert "sk-secret1234567890" not in serialized
    assert "secret123" not in serialized

    other_key = "sk" + "-other-secret-1234567890"
    raw_payload = {
        "GET /api/v1/sk-secret1234567890": (
            f"Authorization: Bearer {other_key}"
        ),
        "GET /api/v1/password=secret123": "token=value-secret-12345678",
        "GET /auth/token": "keep-route-key",
    }
    sanitized = _sanitize_output(
        raw_payload,
        secret_values=("ap_live_phase34_inline_token_123456",),
    )
    assert isinstance(sanitized, dict)
    sanitized_text = json.dumps(sanitized, ensure_ascii=False)
    assert "sk-secret1234567890" not in sanitized_text
    assert "secret123" not in sanitized_text
    assert "value-secret-12345678" not in sanitized_text
    assert other_key not in sanitized_text
    assert "GET /auth/token" in sanitized
    assert any("***" in key for key in sanitized)
    ap_live_value = _sanitize_output(
        {"inline": "prefix ap_live_inline_abcdef123456 suffix"},
        secret_values=(),
    )
    assert "ap_live_inline_abcdef123456" not in json.dumps(
        ap_live_value,
        ensure_ascii=False,
    )


def test_final_p2_040_context_error_response_redacts_before_truncation() -> None:
    """HTTP 错误摘要必须先在完整响应上脱敏再截断，跨 400 字符边界零 Token 前缀残留。"""
    token = "ap_live_boundary_secret_token_1234567890abcdef"
    boundary_text = ("x" * 340) + f" Authorization: Bearer {token} trailing"
    resp = httpx.Response(500, text=boundary_text)
    with pytest.raises(RuntimeError) as exc_info:
        _check_response(
            resp,
            action="同步项目级领域上下文",
            secret_values=(token,),
        )
    message = str(exc_info.value)
    assert token[:10] not in message
    assert "ap_live_boundary" not in message
    assert "***" in message

    captured: dict[str, Any] = {}

    def _handler(request: httpx.Request) -> httpx.Response:
        captured["path"] = request.url.path
        return httpx.Response(500, text=boundary_text)

    scan_result = {
        "project_context": {"business_rules": ["规则"]},
        "endpoint_contexts": {},
    }
    with pytest.raises(RuntimeError) as sync_exc:
        sync_context_to_server(
            scan_result,
            server="http://127.0.0.1:8000",
            project_id=1,
            api_token=token,
            transport=httpx.MockTransport(_handler),
        )
    assert captured["path"] == "/api/v1/projects/1/domain-context"
    sync_message = str(sync_exc.value)
    assert token[:10] not in sync_message
    assert "ap_live_boundary" not in sync_message
    assert "同步项目级领域上下文" in sync_message
