"""R1-WP07 回归测试：只读数据校验资源护栏、严格递归相等、ReDoS 精准化与断言摘要裁剪。"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import httpx
import pytest

from api_pilot.engine.case_helpers import _build_case_response_result
from api_pilot.engine.data_checker import (
    DataCheckError,
    _execute_postgres_check,
    _execute_redis_check,
    _execute_sqlite_check,
    run_data_checks,
    validate_readonly_sql,
)
from api_pilot.engine.extraction.assertions import (
    _json_values_equal,
    _var_values_equal,
    evaluate_assertions,
)
from api_pilot.engine.extraction.templates import _is_unsafe_regex_pattern
from api_pilot.engine.functions import TemplateFunctionError, evaluate_dynamic_function


def _eval_single(
    rule: dict[str, Any],
    *,
    response_json: Any = None,
    context_vars: dict[str, Any] | None = None,
) -> dict[str, Any]:
    results = evaluate_assertions(
        [rule],
        status_code=200,
        response_json=response_json if response_json is not None else {},
        duration_ms=1,
        context_vars=context_vars,
        global_vars={},
    )
    assert len(results) == 1
    return results[0]


def _build_result(
    *,
    resp: httpx.Response,
    case_payload: dict[str, Any],
    assertions: list[dict[str, Any]] | None = None,
    extract_rules: list[dict[str, Any]] | None = None,
    shared_context: dict[str, Any] | None = None,
    effective_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    ctx = shared_context if shared_context is not None else {}
    eff = effective_context if effective_context is not None else dict(ctx)
    return _build_case_response_result(
        resp_obj=resp,
        actual_req={"method": "GET", "path": "/x"},
        duration_ms=1,
        unresolved=[],
        attempts=1,
        cov_points=[],
        case_id=1,
        case_name="case",
        case_payload=case_payload,
        assertions=assertions if assertions is not None else [],
        extract_rules=extract_rules or [],
        endpoint_response_schema=None,
        extract_context_vars=ctx,
        effective_context=eff,
        effective_global_vars={},
        data_sources=None,
        data_checks_fn=lambda *args, **kwargs: ([], []),
        snapshot_sensitive=lambda: (),
        record_sensitive=lambda values: None,
        mask_request_headers=True,
        dataset_row_index=None,
        allow_private_networks=True,
        allowed_target_hosts=(),
        include_extracted_vars=True,
        secret_keys=frozenset(),
        auth_export_var="",
        auth_export_vars=frozenset(),
        pre_var_computed_meta={},
    )


def test_data_checker_platform_self_query_and_resource_guards(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 平台 PG / Redis 同 (host, port) 不同 dbname / db_index 一律拦截
    with pytest.raises(DataCheckError, match="platform database"):
        _execute_postgres_check(
            "postgresql://127.0.0.1:5432/other_db",
            "SELECT 1",
            {},
            timeout_ms=1000,
            allow_private_networks=True,
            allowed_target_hosts=(),
            platform_db_url="postgresql://127.0.0.1:5432/platform_db",
        )
    with pytest.raises(DataCheckError, match="platform Redis"):
        _execute_redis_check(
            "redis://127.0.0.1:6379/2",
            "GET",
            ["k"],
            timeout_ms=1000,
            allow_private_networks=True,
            allowed_target_hosts=(),
            platform_redis_url="redis://127.0.0.1:6379/0",
        )

    # run_data_checks 正确透传平台自查参数并拦截
    pg_run_res, pg_run_errs = run_data_checks(
        [{"name": "pg_self", "source": "pg", "sql": "SELECT 1"}],
        {
            "pg": {
                "type": "postgresql",
                "dsn": "postgresql://127.0.0.1:5432/other_db",
            }
        },
        context_vars={},
        global_vars={},
        allow_private_networks=True,
        platform_db_path="postgresql://127.0.0.1:5432/platform_db",
    )
    assert pg_run_errs and pg_run_res[0]["passed"] is False
    assert "platform database" in pg_run_errs[0]
    redis_run_res, redis_run_errs = run_data_checks(
        [
            {
                "name": "redis_self",
                "source": "rd",
                "redis_cmd": "GET",
                "redis_args": ["k"],
            }
        ],
        {"rd": {"type": "redis", "dsn": "redis://127.0.0.1:6379/2"}},
        context_vars={},
        global_vars={},
        allow_private_networks=True,
        platform_redis_url="redis://127.0.0.1:6379/0",
    )
    assert redis_run_errs and redis_run_res[0]["passed"] is False
    assert "platform Redis" in redis_run_errs[0]

    # PG 大值物化函数词法拦截
    for fn_sql in (
        "SELECT repeat('a', 1000000)",
        "SELECT lpad('a', 1000000, 'x')",
        "SELECT rpad('a', 1000000, 'x')",
    ):
        with pytest.raises(DataCheckError, match="Disallowed PostgreSQL function"):
            validate_readonly_sql(fn_sql, dialect="postgres")

    # SQLite randomblob/zeroblob 词法与执行双拦截
    for sql in ("SELECT randomblob(10000000)", "SELECT zeroblob(10000000)"):
        with pytest.raises(DataCheckError, match="Disallowed SQLite function"):
            validate_readonly_sql(sql, dialect="sqlite")
    root = tmp_path / "sqlite_sandbox"
    root.mkdir()
    db_file = root / "biz.db"
    conn = sqlite3.connect(str(db_file))
    conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY)")
    conn.execute("INSERT INTO t (id) VALUES (1)")
    conn.commit()
    conn.close()
    for sql in ("SELECT randomblob(10000000)", "SELECT zeroblob(10000000)"):
        res, errs = run_data_checks(
            [{"name": "blocked_blob", "source": "biz", "sql": sql}],
            {"biz": {"type": "sqlite", "dsn": f"sqlite:///{db_file.as_posix()}"}},
            context_vars={},
            global_vars={},
            sqlite_root=str(root),
        )
        assert errs and res[0]["passed"] is False

    # SQLITE_LIMIT_LENGTH（拼接触发 string or blob too big）与逐行字节预算双防线拦截超大结果
    with pytest.raises(DataCheckError, match="string or blob too big|exceeds maximum allowed size"):
        _execute_sqlite_check(
            f"sqlite:///{db_file.as_posix()}",
            "SELECT printf('%40000s', 'x') || printf('%40000s', 'y')",
            {},
            timeout_ms=2000,
            sqlite_root=str(root),
            platform_db_path=None,
        )
    with pytest.raises(DataCheckError, match="exceeds maximum allowed size"):
        _execute_sqlite_check(
            f"sqlite:///{db_file.as_posix()}",
            "SELECT printf('%40000s', 'x') AS a, printf('%40000s', 'y') AS b",
            {},
            timeout_ms=2000,
            sqlite_root=str(root),
            platform_db_path=None,
        )

    # Redis GET 在 fetch 前通过 STRLEN 预检，确认 get() 未被调用
    import redis

    calls = {"strlen": 0, "get": 0}

    class _FakeRedisClient:
        def strlen(self, _key: str) -> int:
            calls["strlen"] += 1
            return 70_000

        def get(self, _key: str) -> str:
            calls["get"] += 1
            return "should-not-fetch"

        def close(self) -> None:
            return None

    fake_client = _FakeRedisClient()
    monkeypatch.setattr(redis, "Redis", lambda **_kwargs: fake_client)
    with pytest.raises(DataCheckError, match="exceeds maximum allowed size"):
        _execute_redis_check(
            "redis://127.0.0.1:6379/0",
            "GET",
            ["big-key"],
            timeout_ms=1000,
            allow_private_networks=True,
            allowed_target_hosts=(),
        )
    assert calls["strlen"] == 1
    assert calls["get"] == 0


def test_strict_deep_equal_bool_int_across_assertions() -> None:
    assert _json_values_equal({"flag": 1}, {"flag": True}) is False
    assert _json_values_equal([0, 1], [False, True]) is False
    assert _json_values_equal({"flag": 1}, {"flag": 1}) is True
    assert _json_values_equal({"flag": True}, {"flag": True}) is True
    assert _var_values_equal({"flag": 1}, {"flag": True}) is False
    assert _var_values_equal([0, 1], [False, True]) is False
    assert _var_values_equal(200, "200") is True

    response = {"obj": {"flag": 1}, "arr": [0, 1]}
    for rule in (
        {"type": "jsonpath_eq", "target": "$.obj", "expected": {"flag": True}},
        {"type": "jsonpath_in", "target": "$.obj", "expected": [{"flag": True}]},
        {"type": "jsonpath_contains", "target": "$.obj", "expected": {"flag": True}},
        {"type": "jsonpath_contains", "target": "$.arr", "expected": False},
    ):
        res = _eval_single(rule, response_json=response)
        assert res["passed"] is False, rule
    for rule in (
        {"type": "jsonpath_eq", "target": "$.obj", "expected": {"flag": 1}},
        {"type": "jsonpath_eq", "target": "$.arr", "expected": [0, 1]},
        {"type": "jsonpath_contains", "target": "$.obj", "expected": {"flag": 1}},
    ):
        res = _eval_single(rule, response_json=response)
        assert res["passed"] is True, rule

    ctx = {
        "obj_int": {"flag": 1},
        "obj_bool": {"flag": True},
        "arr_int": [0, 1],
        "arr_bool": [False, True],
        "json_int": json.dumps({"flag": 1}),
        "json_arr_int": json.dumps([0, 1]),
    }
    for rule in (
        {"type": "var_eq", "target": "obj_int", "expected": {"flag": True}},
        {"type": "var_eq", "target": "arr_int", "expected": [False, True]},
        {"type": "var_contains", "target": "obj_int", "expected": {"flag": True}},
        {"type": "var_contains", "target": "arr_int", "expected": True},
        {"type": "var_jsonpath_eq", "target": "json_int:$.flag", "expected": True},
        {"type": "var_jsonpath_eq", "target": "json_arr_int:$", "expected": [False, True]},
    ):
        res = _eval_single(rule, context_vars=ctx)
        assert res["passed"] is False, rule
    for rule in (
        {"type": "var_eq", "target": "obj_int", "expected": {"flag": 1}},
        {"type": "var_eq", "target": "obj_bool", "expected": {"flag": True}},
        {"type": "var_contains", "target": "obj_bool", "expected": {"flag": True}},
        {"type": "var_jsonpath_eq", "target": "json_int:$.flag", "expected": 1},
        {"type": "var_jsonpath_eq", "target": "json_arr_int:$", "expected": [0, 1]},
    ):
        res = _eval_single(rule, context_vars=ctx)
        assert res["passed"] is True, rule


def test_json_schema_rejects_unsafe_patterns_and_allows_safe_classes() -> None:
    unsafe_pattern_schema = {
        "type": "object",
        "properties": {"payload": {"type": "string", "pattern": "^(a+)+$"}},
    }
    res = _eval_single(
        {"type": "json_schema", "target": "$", "expected": unsafe_pattern_schema},
        response_json={"payload": "a" * 5000},
    )
    assert res["passed"] is False
    assert "unsafe regex pattern" in str(res["error"])

    pat_props_schema = {
        "type": "object",
        "patternProperties": {"^(a+)+$": {"type": "string"}},
    }
    res2 = _eval_single(
        {"type": "json_schema", "target": "$", "expected": pat_props_schema},
        response_json={"aaa": "x"},
    )
    assert res2["passed"] is False
    assert "patternProperties" in str(res2["error"])
    assert "unsafe regex pattern" in str(res2["error"])

    safe_schema = {
        "type": "object",
        "properties": {"code": {"type": "string", "pattern": "^[a-z]+[0-9]+$"}},
        "required": ["code"],
    }
    ok_res = _eval_single(
        {"type": "json_schema", "target": "$", "expected": safe_schema},
        response_json={"code": "abc123"},
    )
    assert ok_res["passed"] is True
    bad_res = _eval_single(
        {"type": "json_schema", "target": "$", "expected": safe_schema},
        response_json={"code": "ABC"},
    )
    assert bad_res["passed"] is False


def test_assertion_results_persisted_size_is_bounded() -> None:
    large_payload = "x" * 1_000_000
    chunk = "y" * 2800
    chunks = [chunk for _ in range(40)]
    body = json.dumps({"payload": large_payload, "chunks": chunks}).encode("utf-8")
    resp = httpx.Response(
        200,
        content=body,
        headers={"content-type": "application/json"},
    )
    assertions: list[dict[str, Any]] = [
        {
            "type": "json_schema",
            "target": "$",
            "expected": {
                "type": "object",
                "properties": {"payload": {"type": "string"}},
            },
        },
        {
            "type": "json_schema",
            "target": "$",
            "expected": {
                "type": "object",
                "properties": {"payload": {"type": "string", "minLength": 1}},
            },
        },
        {
            "type": "jsonpath_eq",
            "target": "$.payload",
            "expected": large_payload,
        },
    ]
    for idx in range(40):
        assertions.append(
            {
                "type": "jsonpath_eq",
                "target": f"$.chunks[{idx}]",
                "expected": chunk,
            }
        )
    result = _build_result(resp=resp, case_payload={}, assertions=assertions)
    stored = result["assertion_results"]
    assert len(stored) >= 2
    total_bytes = len(
        json.dumps(stored, ensure_ascii=False, default=str).encode("utf-8")
    )
    assert total_bytes <= 131_072
    for item in stored:
        assert {"type", "target", "passed", "error"}.issubset(item)
        if "actual" in item:
            encoded = json.dumps(
                item["actual"], ensure_ascii=False, default=str
            ).encode("utf-8")
            assert len(encoded) <= 4096


def test_redos_cross_group_and_precise_char_class_checks() -> None:
    for pattern in (
        r"(a+)(a+)(a+)(a+)(a+)b",
        r"(a+)(a+)",
        r"(?:a+)(?:a+)",
        r"([a-z]+)([a-z]+)",
        r"([a-z]+)([a-f]+)",
    ):
        assert _is_unsafe_regex_pattern(pattern) is True, pattern
    for pattern in (
        r"^[a-z]+[0-9]+$",
        r"^[A-Z]+_[0-9]+$",
        r"^\d{4}-\d{2}-\d{2}$",
        r"(a+)-([a-z]+)",
    ):
        assert _is_unsafe_regex_pattern(pattern) is False, pattern


def test_deep_json_guards_across_engine_branches() -> None:
    deep_json = "[" * 200 + "1" + "]" * 200
    deep_obj_json = '{"a":' * 200 + "1" + "}" * 200

    resp = httpx.Response(
        200,
        content=deep_json.encode("utf-8"),
        headers={"content-type": "application/json"},
    )
    result = _build_result(
        resp=resp,
        case_payload={},
        assertions=[{"type": "jsonpath_eq", "target": "$", "expected": 1}],
    )
    assert result["status"] == "failed"
    assert result["actual_response"]["json"] is None
    assert "not valid JSON" in str(result["error_msg"])

    status_res = evaluate_assertions(
        [{"type": "status_code", "target": "", "expected": deep_json}],
        status_code=200,
        response_json={},
        duration_ms=1,
    )
    assert status_res[0]["passed"] is False
    var_res = evaluate_assertions(
        [{"type": "var_jsonpath_eq", "target": "deep:$.a", "expected": 1}],
        status_code=200,
        response_json={},
        duration_ms=1,
        context_vars={"deep": deep_obj_json},
    )
    assert var_res[0]["passed"] is False
    assert "not valid JSON" in str(var_res[0]["error"])

    signing_key = "s" * 32
    for expr in (
        f"$canonical_json({deep_obj_json})",
        f"$canonical_query({deep_obj_json})",
        f"$json_get({deep_obj_json}, $.a)",
        f"$json_dumps({deep_json})",
        f'$jwt_sign({deep_obj_json}, "{signing_key}", "HS256")',
    ):
        with pytest.raises(TemplateFunctionError):
            evaluate_dynamic_function(expr)

    nested_literal = "[" * 200 + "'leaf'" + "]" * 200
    with pytest.raises(TemplateFunctionError):
        evaluate_dynamic_function(f"$json_dumps({nested_literal})")


def test_post_vars_failure_preserves_shared_context_atomicity() -> None:
    resp = httpx.Response(
        200,
        content=json.dumps({"ok": True}).encode("utf-8"),
        headers={"content-type": "application/json"},
    )
    shared_ok: dict[str, Any] = {}
    ok_result = _build_result(
        resp=resp,
        case_payload={
            "post_vars": [
                {"kind": "expr", "name": "var_a", "expr": "persisted-ok"},
                {"kind": "expr", "name": "var_b", "expr": "persisted-b"},
            ]
        },
        shared_context=shared_ok,
    )
    assert ok_result["status"] == "passed", ok_result.get("error_msg")
    assert shared_ok["var_a"] == "persisted-ok"
    assert shared_ok["var_b"] == "persisted-b"

    shared_fail: dict[str, Any] = {}
    fail_result = _build_result(
        resp=resp,
        case_payload={
            "post_vars": [
                {"kind": "expr", "name": "var_a", "expr": "must-not-leak"},
                {
                    "kind": "expr",
                    "name": "var_b",
                    "expr": "{{$b64_decode(%%%invalid%%%)}}",
                },
            ]
        },
        shared_context=shared_fail,
    )
    assert fail_result["status"] == "failed"
    assert "var_a" not in shared_fail
    assert "var_b" not in shared_fail
