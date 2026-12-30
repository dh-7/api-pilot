"""R1-FIX2 回归：封堵引擎 6 项红队绕过（转义/标志、深层 JSON、变量依赖、数据放大、数值脱敏）。"""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import httpx
import pytest

from api_pilot.engine import suite_runner, test_executor as test_executor_mod
from api_pilot.engine.case_helpers import (
    _redact_sse_response_fields,
    _redact_ws_response_fields,
)
from api_pilot.engine.data_checker import (
    DataCheckError,
    _execute_redis_check,
    validate_readonly_sql,
)
from api_pilot.engine.extraction.assertions import evaluate_assertions
from api_pilot.engine.extraction.templates import _is_unsafe_regex_pattern
from api_pilot.engine.functions import TemplateFunctionError, evaluate_dynamic_function
from api_pilot.services.isolated_executor import build_raw_env_execution_payload


def _eval_single(rule: dict[str, Any], *, response_json: Any = None) -> dict[str, Any]:
    results = evaluate_assertions(
        [rule],
        status_code=200,
        response_json=response_json if response_json is not None else {},
        duration_ms=1,
        context_vars={},
        global_vars={},
    )
    assert len(results) == 1
    return results[0]


def test_p1_27_p1_33_regex_escape_and_inline_flag_bypasses_blocked() -> None:
    evil_patterns = (
        r"(\x61+)(a+)$",
        r"([\x61-\x7a]+)([a-f]+)$",
        r"(?i)([a-z]+)([A-Z]+)$",
        r"(?i:[a-z]+)([A-Z]+)$",
    )
    for pattern in evil_patterns:
        assert _is_unsafe_regex_pattern(pattern) is True, pattern
    safe_patterns = (
        r"^[a-z]+[0-9]+$",
        r"^[A-Z]+_[0-9]+$",
        r"^\d{4}-\d{2}-\d{2}$",
    )
    for pattern in safe_patterns:
        assert _is_unsafe_regex_pattern(pattern) is False, pattern

    for expr in (
        r'$regex_extract("aaaa", "(\x61+)(a+)$")',
        r'$regex_extract("AAAA", "(?i)([a-z]+)([A-Z]+)$")',
    ):
        with pytest.raises(TemplateFunctionError, match="unsafe regex"):
            evaluate_dynamic_function(expr)

    pattern_schema = {
        "type": "object",
        "properties": {"v": {"type": "string", "pattern": r"(\x61+)(a+)$"}},
    }
    res = _eval_single(
        {"type": "json_schema", "target": "$", "expected": pattern_schema},
        response_json={"v": "aaaa"},
    )
    assert res["passed"] is False
    assert "unsafe regex pattern" in str(res["error"])

    pat_props_schema = {
        "type": "object",
        "patternProperties": {r"(?i)([a-z]+)([A-Z]+)$": {"type": "string"}},
    }
    res2 = _eval_single(
        {"type": "json_schema", "target": "$", "expected": pat_props_schema},
        response_json={"abc": "x"},
    )
    assert res2["passed"] is False
    assert "patternProperties" in str(res2["error"])

    regex_res = _eval_single(
        {
            "type": "jsonpath_regex",
            "target": "$.v",
            "expected": r"([\x61-\x7a]+)([a-f]+)$",
        },
        response_json={"v": "aaaa"},
    )
    assert regex_res["passed"] is False
    assert "unsafe" in str(regex_res["error"]).lower()


def test_p1_25_sse_ws_redaction_handles_deep_json_without_recursion_error() -> None:
    deep_json = "[" * 1023 + "1" + "]" * 1023
    assert len(deep_json) == 2047

    sse_resp: dict[str, Any] = {
        "sse": {
            "events": [
                {"data": deep_json},
                {"data": '{"password":"sse-secret-value"}'},
            ],
            "concat_text": "token=sse-secret-value",
        },
        "text": "token=sse-secret-value",
    }
    _redact_sse_response_fields(sse_resp, ())
    sse_serialized = json.dumps(sse_resp, ensure_ascii=False)
    assert "sse-secret-value" not in sse_serialized
    assert sse_resp["sse"]["events"][0]["data"] == deep_json

    ws_resp: dict[str, Any] = {
        "websocket": {
            "messages": [
                {"data": deep_json},
                {"data": '{"password":"ws-secret-value"}'},
            ],
            "concat_text": "token=ws-secret-value",
            "last_json": {"password": "ws-secret-value"},
        },
        "text": "token=ws-secret-value",
    }
    _redact_ws_response_fields(ws_resp, ())
    ws_serialized = json.dumps(ws_resp, ensure_ascii=False)
    assert "ws-secret-value" not in ws_serialized
    assert ws_resp["websocket"]["messages"][0]["data"] == deep_json


def test_p1_32_bare_var_assertion_targets_track_dependencies(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    var_eq_case = {
        "request": {"method": "GET", "path": "/ok"},
        "assertions": [{"type": "var_eq", "target": "flag_var", "expected": "1"}],
    }
    assert "flag_var" in suite_runner._extract_referenced_vars(var_eq_case)
    assert suite_runner._is_stateless_independent(var_eq_case, {"flag_var"}) is False

    var_contains_case = {
        "request": {"method": "GET", "path": "/ok"},
        "assertions": [{"type": "var_contains", "target": "flag_var", "expected": "1"}],
    }
    assert "flag_var" in suite_runner._extract_referenced_vars(var_contains_case)

    var_jsonpath_case = {
        "request": {"method": "GET", "path": "/ok"},
        "assertions": [
            {"type": "var_jsonpath_eq", "target": "order_var:$.id", "expected": 1}
        ],
    }
    assert "order_var" in suite_runner._extract_referenced_vars(var_jsonpath_case)
    assert (
        suite_runner._is_stateless_independent(var_jsonpath_case, {"order_var"})
        is False
    )

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/fail":
            return httpx.Response(500, json={"err": True})
        return httpx.Response(200, json={"ok": True})

    monkeypatch.setattr(
        test_executor_mod,
        "create_ssrf_safe_httpx_client",
        lambda **_kw: httpx.Client(transport=httpx.MockTransport(_handler)),
    )
    cases: list[dict[str, Any]] = [
        {
            "case_id": 1,
            "case_code": "S_FAIL",
            "name": "setup fail",
            "phase": "setup",
            "request": {"method": "GET", "path": "/fail"},
            "extract": [
                {"var_name": "flag_var", "source": "json", "expression": "$.flag"},
                {"var_name": "order_var", "source": "json", "expression": "$.order"},
            ],
            "assertions": [{"type": "status_code", "target": "", "expected": 200}],
        },
        {
            "case_id": 2,
            "case_code": "M_VAR_EQ",
            "name": "var eq consumer",
            "request": {"method": "GET", "path": "/ok"},
            "assertions": [{"type": "var_eq", "target": "flag_var", "expected": "1"}],
        },
        {
            "case_id": 3,
            "case_code": "M_VAR_JSONPATH",
            "name": "var jsonpath consumer",
            "request": {"method": "GET", "path": "/ok"},
            "assertions": [
                {
                    "type": "var_jsonpath_eq",
                    "target": "order_var:$.id",
                    "expected": 1,
                }
            ],
        },
        {
            "case_id": 4,
            "case_code": "M_UNRELATED",
            "name": "unrelated",
            "request": {"method": "GET", "path": "/ok"},
            "assertions": [{"type": "status_code", "target": "", "expected": 200}],
        },
    ]
    result = test_executor_mod.execute_run(
        {
            "run_id": 9201,
            "base_url": "http://127.0.0.1:8080",
            "setup_failure_policy": "dependents_only",
            "allow_private_network_urls": True,
            "cases": cases,
        }
    )
    by_name = {item["case_name"]: item for item in result["case_results"]}
    assert by_name["setup fail"]["status"] == "failed"
    assert by_name["var eq consumer"]["status"] == "skipped"
    assert "flag_var" in str(by_name["var eq consumer"].get("error_msg") or "")
    assert by_name["var jsonpath consumer"]["status"] == "skipped"
    assert "order_var" in str(by_name["var jsonpath consumer"].get("error_msg") or "")
    assert by_name["unrelated"]["status"] == "passed"


def test_p1_30_pg_materialization_blacklist_and_redis_hgetall_preflight(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(DataCheckError, match="Disallowed PostgreSQL function"):
        validate_readonly_sql(
            "SELECT array_to_json(array_fill(1, ARRAY[20000000]))",
            dialect="postgres",
        )
    for fn_name in (
        "array_fill",
        "array_to_json",
        "json_agg",
        "jsonb_agg",
        "json_object_agg",
        "jsonb_object_agg",
        "xmlagg",
        "string_to_array",
        "regexp_split_to_array",
        "to_json",
        "to_jsonb",
        "xmlconcat",
        "xmlelement",
        "xmlforest",
    ):
        with pytest.raises(DataCheckError, match="Disallowed PostgreSQL function"):
            validate_readonly_sql(f"SELECT {fn_name}('x')", dialect="postgres")

    import redis

    calls = {"hkeys": 0, "hstrlen": 0, "hmget": 0, "hget": 0}

    class _HugeHashRedis:
        def hkeys(self, _key: str) -> list[str]:
            calls["hkeys"] += 1
            return ["big_field"]

        def hstrlen(self, _key: str, _field: str) -> int:
            calls["hstrlen"] += 1
            return 70_000

        def hmget(self, _key: str, _fields: list[str]) -> list[str]:
            calls["hmget"] += 1
            return ["should-not-fetch"]

        def hget(self, _key: str, _field: str) -> str:
            calls["hget"] += 1
            return "should-not-fetch"

        def close(self) -> None:
            return None

    monkeypatch.setattr(redis, "Redis", lambda **_kwargs: _HugeHashRedis())
    with pytest.raises(DataCheckError, match="exceeds maximum allowed size"):
        _execute_redis_check(
            "redis://127.0.0.1:6379/0",
            "HGETALL",
            ["hash-key"],
            timeout_ms=1000,
            allow_private_networks=True,
            allowed_target_hosts=(),
        )
    assert calls["hstrlen"] == 1
    assert calls["hmget"] == 0
    assert calls["hget"] == 0

    class _SmallHashRedis:
        def hkeys(self, _key: str) -> list[str]:
            return ["f1", "f2"]

        def hstrlen(self, _key: str, _field: str) -> int:
            return 3

        def hmget(self, _key: str, _fields: list[str]) -> list[str]:
            return ["v1", "v2"]

        def close(self) -> None:
            return None

    monkeypatch.setattr(redis, "Redis", lambda **_kwargs: _SmallHashRedis())
    small = _execute_redis_check(
        "redis://127.0.0.1:6379/0",
        "HGETALL",
        ["hash-key"],
        timeout_ms=1000,
        allow_private_networks=True,
        allowed_target_hosts=(),
    )
    assert small["value"]["fields"] == {"f1": "v1", "f2": "v2"}
    assert small["value"]["truncated"] is False

    class _FallbackHashRedis:
        def hscan_iter(self, _key: str, count: int = 100) -> Iterator[tuple[str, str]]:
            _ = count
            yield "f1", "v1"

        def close(self) -> None:
            return None

    monkeypatch.setattr(redis, "Redis", lambda **_kwargs: _FallbackHashRedis())
    fallback = _execute_redis_check(
        "redis://127.0.0.1:6379/0",
        "HGETALL",
        ["hash-key"],
        timeout_ms=1000,
        allow_private_networks=True,
        allowed_target_hosts=(),
    )
    assert fallback["value"]["fields"] == {"f1": "v1"}


def test_p1_18_numeric_sensitive_override_values_are_collected() -> None:
    payload, secret_keys = build_raw_env_execution_payload(
        env_id=1,
        base_url="http://127.0.0.1:9",
        global_vars={},
        decrypted_secrets={},
        cases=[],
        override_vars={"password": 98765432, "flag": 1},
    )
    assert "98765432" in payload["sensitive_values"]
    assert "password" in payload["secret_keys"]
    assert "password" in secret_keys
    assert "flag" not in payload["secret_keys"]
    assert "1" not in payload["sensitive_values"]
