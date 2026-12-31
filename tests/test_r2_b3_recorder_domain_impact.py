"""R2-B3 回归：Helper 字节比对、反向 CONNECT、HAR 异步落盘、脏领域上下文与契约影响分析。"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import threading
import time
import types
from pathlib import Path
from typing import Any

import httpx
import pytest
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

import api_pilot.recorder.asgi_middleware as middleware_mod
from api_pilot.cli import main as cli_main
from api_pilot.models import TestCase
from api_pilot.recorder import (
    ApiPilotRecorderMiddleware,
    TrafficRecorderStore,
    create_recorder_proxy_app,
)
from api_pilot.schemas.domain_context import (
    DOMAIN_CONTEXT_MAX_TOTAL_CHARS,
    DomainContextSpec,
)
from api_pilot.services.contract_impact import (
    _extract_jsonpath_segments,
    analyze_endpoint_contract_diff,
)
from api_pilot.services.domain_context import (
    dump_domain_context_for_storage,
    merge_and_render_domain_context,
    parse_domain_context,
)


async def _asgi_call(
    app: Any,
    *,
    method: str,
    path: str,
    headers: list[tuple[bytes, bytes]],
    body: bytes = b"",
) -> tuple[int, bytes]:
    messages: list[dict[str, Any]] = []
    delivered = False

    async def _receive() -> dict[str, Any]:
        nonlocal delivered
        if not delivered:
            delivered = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    async def _send(message: dict[str, Any]) -> None:
        messages.append(message)

    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "root_path": "",
        "headers": headers,
        "client": ("127.0.0.1", 50000),
        "server": ("testserver", 80),
    }
    await app(scope, _receive, _send)
    start = next(item for item in messages if item.get("type") == "http.response.start")
    response_body = b"".join(
        item.get("body", b"")
        for item in messages
        if item.get("type") == "http.response.body"
    )
    return int(start["status"]), response_body


# ---------------------------------------------------------------------------
# FINAL-P2-034：生成模板鉴权中间件使用 UTF-8 字节恒定时间比较
# ---------------------------------------------------------------------------


async def test_final_p2_034_helper_template_uses_utf8_byte_compare(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    out_dir = tmp_path / "helper_project"
    assert cli_main(["init-helper", "--out", str(out_dir)]) == 0
    source = (out_dir / "helper_app.py").read_text(encoding="utf-8")
    assert 'provided.strip().encode("utf-8")' in source
    assert 'expected.encode("utf-8")' in source

    token = "café-helper-token-123"
    monkeypatch.setenv("HELPER_AUTH_TOKEN", token)
    monkeypatch.delenv("HELPER_SIGNING_KEY", raising=False)
    monkeypatch.delenv("HELPER_AES_KEY_B64", raising=False)
    spec = importlib.util.spec_from_file_location(
        "r2_b3_generated_helper_app",
        out_dir / "helper_app.py",
    )
    assert spec is not None and spec.loader is not None
    helper_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper_module)

    wrong_status, _ = await _asgi_call(
        helper_module.app,
        method="POST",
        path="/sign",
        headers=[
            (b"host", b"testserver"),
            (b"authorization", b"Bearer ascii-wrong-token"),
            (b"content-type", b"application/json"),
        ],
        body=b'{"payload":"hello"}',
    )
    assert wrong_status == 401

    payload = b'{"payload":"hello"}'
    ok_status, response_body = await _asgi_call(
        helper_module.app,
        method="POST",
        path="/sign",
        headers=[
            (b"host", b"testserver"),
            (b"authorization", f"Bearer {token}".encode("latin-1")),
            (b"content-type", b"application/json"),
            (b"content-length", str(len(payload)).encode("ascii")),
        ],
        body=payload,
    )
    assert ok_status == 200
    assert json.loads(response_body)["algorithm"] == "HMAC-SHA256"


# ---------------------------------------------------------------------------
# FINAL-P2-036：正向与反向代理统一在 ASGI 层对 CONNECT 返回 501
# ---------------------------------------------------------------------------


async def test_final_p2_036_forward_and_reverse_proxy_reject_connect_with_501() -> None:
    store = TrafficRecorderStore(origin_base_url="http://upstream.local")
    reverse_app = create_recorder_proxy_app("http://upstream.local", store)
    forward_app = create_recorder_proxy_app(None, store, mode="forward")

    results: list[tuple[int, dict[str, Any]]] = []
    for proxy_app in (reverse_app, forward_app):
        status, body = await _asgi_call(
            proxy_app,
            method="CONNECT",
            path="upstream.local:443",
            headers=[(b"host", b"upstream.local:443")],
        )
        results.append((status, json.loads(body)))

    assert results[0][0] == 501
    assert results[1][0] == 501
    assert results[0][1] == results[1][1]
    assert results[0][1]["code"] == "https_connect_not_supported"


# ---------------------------------------------------------------------------
# FINAL-P2-038：HAR 异步落盘、快照导出锁内串行防旧快照覆盖
# ---------------------------------------------------------------------------


async def test_final_p2_038_middleware_request_path_flushes_har_via_to_thread(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _items(_request: Any) -> JSONResponse:
        return JSONResponse({"ok": True})

    inner = Starlette(routes=[Route("/items", _items)])
    har_path = tmp_path / "async.har"
    middleware = ApiPilotRecorderMiddleware(inner, har_out=har_path)

    real_to_thread = asyncio.to_thread
    to_thread_calls: list[Any] = []

    async def _fake_to_thread(func: Any, *args: Any, **kwargs: Any) -> Any:
        to_thread_calls.append(func)
        return await real_to_thread(func, *args, **kwargs)

    monkeypatch.setattr(
        middleware_mod,
        "asyncio",
        types.SimpleNamespace(to_thread=_fake_to_thread),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=middleware),
        base_url="http://recorded.local",
    ) as client:
        resp = await client.get("/items")

    assert resp.status_code == 200
    assert len(to_thread_calls) == 1
    assert getattr(to_thread_calls[0], "__self__", None) is middleware
    assert har_path.is_file()
    har_doc = json.loads(har_path.read_text(encoding="utf-8"))
    assert len(har_doc["log"]["entries"]) == 1


def test_final_p2_038_concurrent_flush_never_overwrites_with_stale_snapshot(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = TrafficRecorderStore(origin_base_url="http://recorded.local")
    har_path = tmp_path / "concurrent.har"
    middleware = ApiPilotRecorderMiddleware(
        Starlette(routes=[]),
        har_out=har_path,
        store=store,
    )
    assert store.record(
        method="GET",
        path="/items",
        query_string="",
        request_headers=[],
        request_body=b"",
        status_code=200,
        response_headers=[("content-type", "application/json")],
        response_body=b'{"ok": true}',
        duration_ms=1.0,
    )
    original_export = middleware.export_har_dict
    first_export_started = threading.Event()
    release_first_export = threading.Event()
    export_count = 0
    count_lock = threading.Lock()

    def _controlled_export(*, title: str | None = None) -> dict[str, Any]:
        nonlocal export_count
        with count_lock:
            export_count += 1
            call_no = export_count
        if call_no == 1:
            first_export_started.set()
            assert release_first_export.wait(timeout=5.0)
            return {"log": {"version": "1.2", "entries": [{"stale": True}]}}
        return original_export(title=title)

    monkeypatch.setattr(middleware, "export_har_dict", _controlled_export)
    errors: list[Exception] = []

    def _run_flush() -> None:
        try:
            middleware.flush_har()
        except Exception as exc:
            errors.append(exc)

    first = threading.Thread(target=_run_flush)
    second = threading.Thread(target=_run_flush)
    first.start()
    assert first_export_started.wait(timeout=5.0)
    second.start()
    time.sleep(0.05)
    release_first_export.set()
    first.join(timeout=5.0)
    second.join(timeout=5.0)

    assert not first.is_alive()
    assert not second.is_alive()
    assert errors == []
    assert export_count == 2
    raw_text = har_path.read_text(encoding="utf-8")
    assert '"stale"' not in raw_text
    har_doc = json.loads(raw_text)
    assert [entry["request"]["url"] for entry in har_doc["log"]["entries"]] == [
        "http://recorded.local/items"
    ]


# ---------------------------------------------------------------------------
# FINAL-P2-054：脏领域上下文容错保留、预算裁剪兜底与写库前脱敏
# ---------------------------------------------------------------------------


def test_final_p2_054_dirty_domain_context_preserves_nested_and_fits_budget() -> None:
    dirty = {
        "business_rules": ["规则" + ("x" * 400)],
        "state_machines": [
            {
                "entity": "ticket",
                "states": ["open", "closed"],
                "transitions": ["open -> closed"],
                "forbidden_transitions": ["closed -> open"],
                "notes": "终态回退禁止",
                "unknown_extra": "ignored",
            },
            {"entity": "", "states": ["invalid"]},
            {"entity": "order", "states": ["pending"], "extra": 1},
        ],
        "error_codes": [
            {
                "code": "ERR_CLOSED",
                "http_status": 409,
                "meaning": "终态禁止修改",
                "when": "closed 工单修改",
                "unknown_extra": True,
            },
            {"code": "", "meaning": "invalid"},
            {
                "code": "ERR_BAD_STATUS",
                "http_status": 999,
                "meaning": "非法状态码降级",
            },
        ],
        "role_matrix": ["admin: 全部"],
        "code_summary": "摘要",
        "top_level_unknown": {"anything": True},
    }
    spec = parse_domain_context(dirty)
    assert [sm.entity for sm in spec.state_machines] == ["ticket", "order"]
    assert spec.state_machines[0].forbidden_transitions == ["closed -> open"]
    assert spec.state_machines[0].notes == "终态回退禁止"
    codes = {ec.code: ec for ec in spec.error_codes}
    assert codes["ERR_CLOSED"].http_status == 409
    assert codes["ERR_CLOSED"].when == "closed 工单修改"
    assert codes["ERR_BAD_STATUS"].http_status is None

    oversized = {
        "business_rules": [
            f"规则{i:02d}:" + ("x" * 390) for i in range(40)
        ],
        "role_matrix": [f"角色{i:02d}:" + ("y" * 290) for i in range(30)],
        "error_codes": [
            {
                "code": f"E{i:03d}",
                "http_status": 400,
                "meaning": "m" * 200,
            }
            for i in range(40)
        ],
        "state_machines": dirty["state_machines"],
        "code_summary": "z" * 4000,
        "unknown_extra": "forces fallback",
    }
    parsed = parse_domain_context(oversized)
    assert parsed.serialized_chars() <= DOMAIN_CONTEXT_MAX_TOTAL_CHARS
    assert parsed.code_summary is None
    assert [sm.entity for sm in parsed.state_machines] == ["ticket", "order"]


def test_final_p2_054_storage_dump_and_render_redact_english_and_chinese_secrets() -> None:
    spec = DomainContextSpec(
        business_rules=["密码: Secret123"],
        state_machines=[
            {
                "entity": "user",
                "states": ["active"],
                "transitions": ["active -> locked"],
                "forbidden_transitions": ["locked -> active"],
                "notes": "口令：Secret123",
            }
        ],
        error_codes=[
            {
                "code": "AUTH_FAIL",
                "http_status": 401,
                "meaning": "失败: 密钥=Secret123",
            }
        ],
        role_matrix=["admin: password: Secret123"],
        code_summary="token: Secret123 密码: Secret123",
    )
    dumped = dump_domain_context_for_storage(spec)
    serialized = json.dumps(dumped, ensure_ascii=False)
    assert "Secret123" not in serialized
    assert dumped["business_rules"] == ["密码: ***"]
    assert "口令：***" in dumped["state_machines"][0]["notes"]
    assert "密钥=***" in dumped["error_codes"][0]["meaning"]
    assert "密码: ***" in dumped["code_summary"]
    assert dump_domain_context_for_storage(None) == {}
    assert dump_domain_context_for_storage(DomainContextSpec()) == {}

    merged = merge_and_render_domain_context(
        project_context=spec.model_dump(mode="json"),
        purpose="diagnose",
    )
    assert merged.prompt_text is not None
    assert "Secret123" not in merged.prompt_text


# ---------------------------------------------------------------------------
# FINAL-P2-075：组合 Schema 展开与括号 JSONPath 键影响分析
# ---------------------------------------------------------------------------


def test_final_p2_075_bracket_jsonpath_segments_and_impact_matching() -> None:
    assert {"data", "data.id", "id"} <= _extract_jsonpath_segments("$['data']['id']")
    assert "data.user_id" in _extract_jsonpath_segments('$.data["user_id"]')
    assert "items[].code" in _extract_jsonpath_segments("$.items[*]['code']")
    assert "items[].name" in _extract_jsonpath_segments("$.items[0]['name']")
    assert "data.id" in _extract_jsonpath_segments("$.data.id")

    old_response = {
        "status_code": 200,
        "schema": {
            "type": "object",
            "properties": {
                "data": {
                    "type": "object",
                    "properties": {"id": {"type": "integer"}},
                }
            },
        },
    }
    new_response = {
        "status_code": 200,
        "schema": {
            "type": "object",
            "properties": {
                "data": {
                    "type": "object",
                    "properties": {"id": {"type": "string"}},
                }
            },
        },
    }
    case = TestCase(
        id=101,
        project_id=1,
        endpoint_id=1,
        case_code="TC_BRACKET_JSONPATH",
        name="bracket jsonpath response extract",
        request_data={"method": "GET", "path": "/items", "headers": {}, "query": {}},
        extract_rules=[{"var_name": "item_id", "jsonpath": "$['data']['id']"}],
        assertions=[],
    )
    report = analyze_endpoint_contract_diff(
        {},
        old_response,
        {},
        new_response,
        endpoint_id=1,
        method="GET",
        path="/items",
        linked_cases=[case],
    )
    assert report.breaking_changes >= 1
    assert len(report.impacted_cases) == 1
    impacted = report.impacted_cases[0]
    assert impacted.case_id == 101
    assert any("data.id" in reason for reason in impacted.impact_reasons)


def test_final_p2_075_combined_schemas_and_additional_properties_diff() -> None:
    old_body = {
        "body": {
            "schema": {
                "allOf": [
                    {
                        "type": "object",
                        "properties": {"tenant_id": {"type": "string"}},
                        "required": ["tenant_id"],
                    },
                    {
                        "type": "object",
                        "properties": {"item_id": {"type": "integer"}},
                        "required": ["item_id"],
                    },
                ],
                "additionalProperties": True,
            }
        }
    }
    new_body = {
        "body": {
            "schema": {
                "allOf": [
                    {
                        "type": "object",
                        "properties": {"tenant_id": {"type": "string"}},
                        "required": ["tenant_id"],
                    },
                    {
                        "type": "object",
                        "properties": {
                            "item_id": {"type": "integer"},
                            "quantity": {"type": "integer"},
                        },
                        "required": ["item_id", "quantity"],
                    },
                ],
                "additionalProperties": False,
            }
        }
    }
    allof_report = analyze_endpoint_contract_diff(
        old_body,
        {},
        new_body,
        {},
        endpoint_id=1,
        method="POST",
        path="/orders",
    )
    allof_paths = {change.field_path for change in allof_report.changes}
    assert "quantity" in allof_paths
    assert "additionalProperties" in allof_paths
    assert any(
        change.field_path == "quantity" and change.breaking
        for change in allof_report.changes
    )
    assert any(
        change.field_path == "additionalProperties" and change.breaking
        for change in allof_report.changes
    )

    old_oneof = {
        "body": {
            "schema": {
                "oneOf": [
                    {
                        "type": "object",
                        "properties": {"id": {"type": "string"}},
                        "required": ["id"],
                    },
                    {
                        "type": "object",
                        "properties": {"code": {"type": "integer"}},
                        "required": ["code"],
                    },
                ]
            }
        }
    }
    new_oneof = {
        "body": {
            "schema": {
                "oneOf": [
                    {
                        "type": "object",
                        "properties": {
                            "id": {"type": "integer"},
                            "name": {"type": "string"},
                        },
                        "required": ["id", "name"],
                    },
                    {
                        "type": "object",
                        "properties": {"code": {"type": "integer"}},
                        "required": ["code"],
                    },
                ]
            }
        }
    }
    oneof_report = analyze_endpoint_contract_diff(
        old_oneof,
        {},
        new_oneof,
        {},
        endpoint_id=2,
        method="POST",
        path="/things",
    )
    assert any(change.field_path == "oneOf" for change in oneof_report.changes)
    assert any(
        change.change_type == "field_type_changed" and change.field_path == "id"
        for change in oneof_report.changes
    )
    assert any(
        change.change_type == "field_added" and change.field_path == "name"
        for change in oneof_report.changes
    )

    old_anyof = {
        "body": {
            "schema": {
                "anyOf": [
                    {
                        "type": "object",
                        "properties": {"value": {"type": "string"}},
                    },
                    {
                        "type": "object",
                        "properties": {"flag": {"type": "boolean"}},
                    },
                ]
            }
        }
    }
    new_anyof = {
        "body": {
            "schema": {
                "anyOf": [
                    {
                        "type": "object",
                        "properties": {"value": {"type": "integer"}},
                    },
                    {
                        "type": "object",
                        "properties": {"flag": {"type": "boolean"}},
                    },
                ]
            }
        }
    }
    anyof_report = analyze_endpoint_contract_diff(
        old_anyof,
        {},
        new_anyof,
        {},
        endpoint_id=3,
        method="POST",
        path="/flags",
    )
    assert any(change.field_path == "anyOf" for change in anyof_report.changes)
    assert any(
        change.change_type == "field_type_changed" and change.field_path == "value"
        for change in anyof_report.changes
    )

    old_ap_schema = {
        "body": {
            "schema": {
                "type": "object",
                "additionalProperties": {"type": "string"},
            }
        }
    }
    new_ap_schema = {
        "body": {
            "schema": {
                "type": "object",
                "additionalProperties": {"type": "integer"},
            }
        }
    }
    ap_report = analyze_endpoint_contract_diff(
        old_ap_schema,
        {},
        new_ap_schema,
        {},
        endpoint_id=4,
        method="POST",
        path="/dynamic",
    )
    assert any(
        change.change_type == "field_type_changed"
        and "additionalProperties" in change.field_path
        for change in ap_report.changes
    )
