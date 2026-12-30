"""R0-WP03 回归：json_schema 禁用外部 $ref/$dynamicRef 与远程 retrieve（SSRF）。"""

from __future__ import annotations

import urllib.request
from typing import Any

import pytest

from api_pilot.engine.extraction.assertions import (
    _assert_safe_local_json_schema,
    _normalize_openapi_schema_for_jsonschema,
    evaluate_assertions,
)


@pytest.fixture(autouse=True)
def _forbid_outbound_urlopen(monkeypatch: pytest.MonkeyPatch) -> None:
    """全局断网探针：任何 json_schema 触发的 urlopen 都直接判定失败。"""

    def _fail_urlopen(*args: Any, **kwargs: Any) -> Any:
        pytest.fail("Unexpected outbound urlopen triggered by json_schema")

    monkeypatch.setattr(urllib.request, "urlopen", _fail_urlopen)


def _run_json_schema(
    rule: dict[str, Any],
    *,
    response_json: Any,
    endpoint_response_schema: dict[str, Any] | None = None,
) -> dict[str, Any]:
    results = evaluate_assertions(
        [rule],
        status_code=200,
        response_json=response_json,
        duration_ms=5,
        endpoint_response_schema=endpoint_response_schema,
    )
    assert len(results) == 1
    return results[0]


@pytest.mark.parametrize(
    "schema",
    [
        pytest.param(
            {"$ref": "http://169.254.169.254/latest/meta-data/"},
            id="http-metadata",
        ),
        pytest.param(
            {
                "type": "object",
                "properties": {"x": {"$ref": "https://evil.example/schema.json"}},
            },
            id="nested-https-ref",
        ),
        pytest.param({"$ref": "file:///etc/passwd"}, id="file-protocol"),
        pytest.param({"$ref": "common.json#/$defs/Item"}, id="relative-file"),
        pytest.param(
            {"$dynamicRef": "http://127.0.0.1:8000/dyn.json#meta"},
            id="external-dynamic-ref",
        ),
    ],
)
def test_external_refs_are_rejected_without_outbound_access(
    schema: dict[str, Any],
) -> None:
    result = _run_json_schema(
        {"type": "json_schema", "target": "$", "expected": schema},
        response_json={"x": 1},
    )
    assert result["passed"] is False
    assert result["error"] is not None
    assert "is forbidden" in result["error"]


def test_endpoint_response_schema_external_ref_is_rejected() -> None:
    endpoint_response_schema = {
        "status_code": "200",
        "responses": {
            "200": {
                "schema": {"$ref": "http://169.254.169.254/latest/meta-data/"},
            }
        },
    }
    result = _run_json_schema(
        {"type": "json_schema", "target": "$", "expected": "endpoint"},
        response_json={"x": 1},
        endpoint_response_schema=endpoint_response_schema,
    )
    assert result["passed"] is False
    assert result["error"] is not None
    assert "is forbidden" in result["error"]


def test_invalid_local_ref_returns_structured_failure() -> None:
    result = _run_json_schema(
        {
            "type": "json_schema",
            "target": "$",
            "expected": {"$ref": "#/$defs/DoesNotExist"},
        },
        response_json={"x": 1},
    )
    assert result["passed"] is False
    assert result["error"] is not None
    assert "JSON Schema resolution failed" in result["error"]


def _build_deep_schema(levels: int) -> dict[str, Any]:
    schema: dict[str, Any] = {"type": "string"}
    for _ in range(levels):
        schema = {"type": "object", "properties": {"nested": schema}}
    return schema


def test_deeply_nested_schema_is_rejected() -> None:
    result = _run_json_schema(
        {
            "type": "json_schema",
            "target": "$",
            "expected": _build_deep_schema(40),
        },
        response_json={"nested": {}},
    )
    assert result["passed"] is False
    assert result["error"] is not None
    assert "maximum nesting depth (32)" in result["error"]


def test_deeply_nested_schema_depth_600_returns_structured_failure() -> None:
    deep_schema = _build_deep_schema(600)
    result = _run_json_schema(
        {"type": "json_schema", "target": "$", "expected": deep_schema},
        response_json={"nested": {}},
    )
    assert result["passed"] is False
    assert result["error"] is not None
    assert "maximum nesting depth (32)" in result["error"]

    # 直接调用归一化入口同样受深度守卫保护，不得抛 RecursionError
    normalized = _normalize_openapi_schema_for_jsonschema(_build_deep_schema(600))
    assert isinstance(normalized, dict)


def test_schema_guard_node_budget_and_non_string_ref() -> None:
    assert _assert_safe_local_json_schema({"$ref": 123}) is not None
    oversized = {"enum": [str(i) for i in range(2001)]}
    err = _assert_safe_local_json_schema(oversized)
    assert err is not None
    assert "maximum node budget (2000)" in err


@pytest.mark.parametrize("ref_prefix", ["#/$defs/Item", "#/definitions/Item"])
def test_local_ref_schema_resolves_and_validates(ref_prefix: str) -> None:
    container_key = "$defs" if ref_prefix.startswith("#/$defs/") else "definitions"
    schema = {
        "type": "object",
        "required": ["item"],
        "properties": {"item": {"$ref": ref_prefix}},
        container_key: {
            "Item": {
                "type": "object",
                "required": ["id"],
                "properties": {"id": {"type": "integer"}},
            }
        },
    }
    rule = {"type": "json_schema", "target": "$", "expected": schema}

    matched = _run_json_schema(rule, response_json={"item": {"id": 1}})
    assert matched["passed"] is True
    assert matched["error"] is None

    mismatched = _run_json_schema(rule, response_json={"item": {"id": "oops"}})
    assert mismatched["passed"] is False
    assert mismatched["error"] is not None
    assert "JSON Schema mismatch at 'item.id'" in mismatched["error"]
