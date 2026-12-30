"""R1-FINAL1 回归：底座脱敏、URL、cURL、ReDoS 自动机、PG16 与依赖集合根治。"""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from api_pilot.core.sec.redact import mask_url_userinfo, redact_inline_secret_text
from api_pilot.engine import suite_runner, test_executor as test_executor_mod
from api_pilot.engine.data_checker import DataCheckError, validate_readonly_sql
from api_pilot.engine.extraction.assertions import evaluate_assertions
from api_pilot.engine.extraction.templates import _is_unsafe_regex_pattern
from api_pilot.specs.curl_parser import parse_curl_command


def test_final_p1_04_json_container_and_unicode_key_redaction() -> None:
    array_val = redact_inline_secret_text('{"password":["hunter2"]}')
    assert "hunter2" not in array_val
    assert array_val == '{"password":["***"]}'

    obj_val = redact_inline_secret_text('{"password":{"value":"hunter2"}}')
    assert "hunter2" not in obj_val
    assert '"***"' in obj_val
    assert '{"***": "***"}' in obj_val

    unicode_key = redact_inline_secret_text(r'{"\u0070assword":"secret"}')
    assert "secret" not in unicode_key
    assert unicode_key == r'{"\u0070assword":"***"}'

    escaped_container = redact_inline_secret_text(r'{\"password\":[\"hunter2\"]}')
    assert "hunter2" not in escaped_container
    assert r'[\"***\"]' in escaped_container

    # 普通内联 KV、转义标量与占位符既有契约保持
    assert redact_inline_secret_text("password=secret") == "password=***"
    assert redact_inline_secret_text(r'{\"password\":\"secret\"}') == (
        r'{\"password\":\"***\"}'
    )
    assert redact_inline_secret_text('{"password": "{{db_password}}"}') == (
        '{"password": "{{db_password}}"}'
    )


def test_final_p1_05_mask_url_userinfo_empty_password_and_contract() -> None:
    masked_empty = mask_url_userinfo("https://ghp_secret:@api.example.com/base")
    assert "ghp_secret" not in masked_empty
    assert masked_empty in {
        "https://***:@api.example.com/base",
        "https://***@api.example.com/base",
    }
    assert mask_url_userinfo("redis://:secret@redis:6379/0") == (
        "redis://:***@redis:6379/0"
    )
    assert mask_url_userinfo("https://u:p@host/base") == "https://u:***@host/base"
    assert mask_url_userinfo("https://{{tok}}@host/base") == (
        "https://{{tok}}@host/base"
    )


def test_final_p1_36_curl_value_options_and_unknown_option_priority() -> None:
    parsed = parse_curl_command("curl --netrc-file /tmp/netrc example.com/api")
    assert parsed.origin == "http://example.com"
    assert parsed.path == "/api"

    parsed_unknown = parse_curl_command(
        "curl --future-unknown-flag /var/data/x.pem example.com/v2/items"
    )
    assert parsed_unknown.origin == "http://example.com"
    assert parsed_unknown.path == "/v2/items"

    parsed_localhost = parse_curl_command(
        "curl --output-dir /tmp/out localhost:8080/v1/items"
    )
    assert parsed_localhost.origin == "http://localhost:8080"
    assert parsed_localhost.path == "/v1/items"


def _eval_json_schema_pattern(pattern: str) -> dict[str, Any]:
    results = evaluate_assertions(
        [
            {
                "type": "json_schema",
                "target": "$",
                "expected": {
                    "type": "object",
                    "properties": {"v": {"type": "string", "pattern": pattern}},
                },
            }
        ],
        status_code=200,
        response_json={"v": "aaaa"},
        duration_ms=1,
        context_vars={},
        global_vars={},
    )
    assert len(results) == 1
    return results[0]


def test_final_p1_27_p1_33_zero_width_and_nullable_automaton() -> None:
    evil_patterns = (
        r"(a+b*)(a+)$",
        r"(a+(?:b)?)(a+)$",
        r"(a+\B)(a+)$",
        r"(a+(?=a))(a+)$",
    )
    for pattern in evil_patterns:
        assert _is_unsafe_regex_pattern(pattern) is True, pattern
        result = _eval_json_schema_pattern(pattern)
        assert result["passed"] is False, pattern
        assert "unsafe regex pattern" in str(result.get("error")), pattern

    safe_patterns = (
        r"^[a-z]+[0-9]+$",
        r"^[A-Z]+_[0-9]+$",
        r"^\d{4}-\d{2}-\d{2}$",
        r"^(a+)-([a-z]+)$",
        r"^[\w.-]+@[\w.-]+\.[A-Za-z]{2,}$",
        r"^[a-z]+(?:-[a-z0-9]+)*$",
    )
    for pattern in safe_patterns:
        assert _is_unsafe_regex_pattern(pattern) is False, pattern


def test_final_p1_30_pg16_functions_and_with_recursive_blocked() -> None:
    for sql in (
        "SELECT json_arrayagg(n) FROM t",
        "SELECT json_objectagg(k: v) FROM t",
        "SELECT xmlserialize(content x AS text) FROM t",
        "SELECT xpath('/a', x) FROM t",
    ):
        with pytest.raises(DataCheckError, match="Disallowed PostgreSQL function"):
            validate_readonly_sql(sql, dialect="postgres")

    recursive_sql = (
        "WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM t "
        "WHERE n<100) SELECT * FROM t"
    )
    for dialect in ("postgres", "sqlite"):
        with pytest.raises(DataCheckError, match="WITH RECURSIVE"):
            validate_readonly_sql(recursive_sql, dialect=dialect)

    assert validate_readonly_sql(
        "WITH cte AS (SELECT 1 AS n) SELECT * FROM cte", dialect="postgres"
    )


def test_final_p1_32_extract_rule_var_names_tracked_as_dependencies(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    var_eq_case = {
        "request": {"method": "GET", "path": "/ok"},
        "assertions": [{"type": "var_eq", "target": "flag-var", "expected": "1"}],
    }
    assert "flag-var" in suite_runner._extract_referenced_vars(var_eq_case)
    assert suite_runner._is_stateless_independent(var_eq_case, {"flag-var"}) is False

    dotted_case = {
        "request": {"method": "GET", "path": "/ok"},
        "assertions": [{"type": "var_eq", "target": "order.id", "expected": 1}],
    }
    assert "order.id" in suite_runner._extract_referenced_vars(dotted_case)
    assert suite_runner._is_stateless_independent(dotted_case, {"order.id"}) is False

    jsonpath_case = {
        "request": {"method": "GET", "path": "/ok"},
        "assertions": [
            {"type": "var_jsonpath_eq", "target": "x:y", "expected": 1}
        ],
    }
    assert "x" in suite_runner._extract_referenced_vars(jsonpath_case)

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
                {"var_name": "flag-var", "source": "json", "expression": "$.flag"}
            ],
            "assertions": [{"type": "status_code", "target": "", "expected": 200}],
        },
        {
            "case_id": 2,
            "case_code": "M_DEP",
            "name": "flag-var consumer",
            "request": {"method": "GET", "path": "/ok"},
            "assertions": [{"type": "var_eq", "target": "flag-var", "expected": "1"}],
        },
        {
            "case_id": 3,
            "case_code": "M_OK",
            "name": "unrelated",
            "request": {"method": "GET", "path": "/ok"},
            "assertions": [{"type": "status_code", "target": "", "expected": 200}],
        },
    ]
    result = test_executor_mod.execute_run(
        {
            "run_id": 9310,
            "base_url": "http://127.0.0.1:8080",
            "setup_failure_policy": "dependents_only",
            "allow_private_network_urls": True,
            "cases": cases,
        }
    )
    by_name = {item["case_name"]: item for item in result["case_results"]}
    assert by_name["setup fail"]["status"] == "failed"
    assert by_name["flag-var consumer"]["status"] == "skipped"
    assert "flag-var" in str(by_name["flag-var consumer"].get("error_msg") or "")
    assert by_name["unrelated"]["status"] == "passed"


def test_r1_close1_final_p1_04_json_inline_redaction_boundaries() -> None:
    escaped_tricky = redact_inline_secret_text(
        r'{\"password\":[\"a\\\"]b\",\"hunter2\"]}'
    )
    assert "hunter2" not in escaped_tricky
    assert escaped_tricky == r'{\"password\":[\"***\"]}'

    escaped_even = redact_inline_secret_text(
        r'{\"password\":[\"a\\\\\",\"hunter2\"]}'
    )
    assert "hunter2" not in escaped_even
    assert escaped_even == r'{\"password\":[\"***\"]}'

    newline_array = redact_inline_secret_text('{"password":\n["hunter2"]}')
    assert "hunter2" not in newline_array
    assert newline_array == '{"password":\n["***"]}'

    crlf_object = redact_inline_secret_text(
        '{"password"\r\n:\r\n{"value": "hunter2"}}'
    )
    assert "hunter2" not in crlf_object

    nested_secret = redact_inline_secret_text(
        '{"payload":"{\\"password\\":[\\"hunter2\\"]}"}'
    )
    assert "hunter2" not in nested_secret
    assert r'[\"***\"]' in nested_secret

    nested_safe = redact_inline_secret_text(
        '{"payload":"{\\"username\\":[\\"alice\\"]}"}'
    )
    assert "alice" in nested_safe


def test_r1_close1_final_p1_36_proxy_options_and_unknown_priority() -> None:
    preproxy = parse_curl_command(
        "curl --preproxy http://proxy.internal:8080 example.com/api"
    )
    assert preproxy.origin == "http://example.com"
    assert preproxy.path == "/api"

    future_host = parse_curl_command(
        "curl --future-opt https://proxy.internal:8080 example.com/api"
    )
    assert future_host.origin == "http://example.com"
    assert future_host.path == "/api"

    future_localhost = parse_curl_command(
        "curl --future-opt https://proxy.internal:8080 localhost:8080/v1/items"
    )
    assert future_localhost.origin == "http://localhost:8080"
    assert future_localhost.path == "/v1/items"

    future_ipv6 = parse_curl_command(
        "curl --future-opt https://proxy.internal:8080 [::1]:8080/v1"
    )
    assert future_ipv6.origin == "http://[::1]:8080"
    assert future_ipv6.path == "/v1"


def test_r1_close1_final_p1_27_33_regex_regression_and_lexical_fail_closed() -> None:
    evil_patterns = (
        r"((a+)b)+$",
        r"(a+b)+$",
        r"(?:-[a-z0-9-]+)*",
        r"(?x)(a+) (a+)$",
        r"(a+)(?#x)(a+)$",
        r"(\N{LATIN SMALL LETTER A}+)(a+)$",
    )
    for pattern in evil_patterns:
        assert _is_unsafe_regex_pattern(pattern) is True, pattern
        pattern_res = _eval_json_schema_pattern(pattern)
        assert pattern_res["passed"] is False, pattern
        assert "unsafe regex pattern" in str(pattern_res.get("error")), pattern

        prop_res = evaluate_assertions(
            [
                {
                    "type": "json_schema",
                    "target": "$",
                    "expected": {
                        "type": "object",
                        "patternProperties": {pattern: {"type": "string"}},
                    },
                }
            ],
            status_code=200,
            response_json={"v": "aaaa"},
            duration_ms=1,
            context_vars={},
            global_vars={},
        )[0]
        assert prop_res["passed"] is False, pattern
        assert "unsafe regex pattern" in str(prop_res.get("error")), pattern

    safe_patterns = (
        r"^[a-z]+(?:-[a-z0-9]+)*$",
        r"token=(foo|bar)_([A-Za-z0-9]+)",
        r"^\d{4}-\d{2}-\d{2}$",
        r"^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$",
        r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    )
    for pattern in safe_patterns:
        assert _is_unsafe_regex_pattern(pattern) is False, pattern


def test_r1_close1_final_p1_30_sql_line_comment_cr_handling() -> None:
    cr_sql = (
        "WITH --x\rRECURSIVE t(n) AS (\n"
        "SELECT 1 UNION ALL SELECT n+1 FROM t WHERE n<100000)\n"
        "--y\rSELECT json_arrayagg(n) FROM t"
    )
    with pytest.raises(DataCheckError, match="WITH RECURSIVE"):
        validate_readonly_sql(cr_sql, dialect="postgres")

    assert validate_readonly_sql("-- normal comment\nSELECT 1", dialect="postgres")
    assert validate_readonly_sql("-- win comment\r\nSELECT 1", dialect="postgres")
    assert validate_readonly_sql("-- lone cr\rSELECT 1", dialect="postgres")


def test_r1_close1_final_p1_32_extract_var_dependency_parity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    jsonpath_case = {
        "request": {"method": "GET", "path": "/ok"},
        "assertions": [
            {
                "type": "var_jsonpath_eq",
                "target": "order_var:$.{{field}}",
                "expected": 1,
            }
        ],
    }
    refs = suite_runner._extract_referenced_vars(jsonpath_case)
    assert "order_var" in refs
    assert "field" in refs
    assert suite_runner._is_stateless_independent(jsonpath_case, {"order_var"}) is False

    spaced_case = {
        "request": {"method": "GET", "path": "/ok"},
        "assertions": [
            {"type": "var_eq", "target": "flag var", "expected": "ok"}
        ],
    }
    assert "flag var" in suite_runner._extract_referenced_vars(spaced_case)
    assert suite_runner._is_stateless_independent(spaced_case, {"flag var"}) is False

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
            "case_id": 11,
            "case_code": "S_FAIL2",
            "name": "setup fail spaced",
            "phase": "setup",
            "request": {"method": "GET", "path": "/fail"},
            "extract": [
                {"var_name": "flag var", "source": "json", "expression": "$.flag"}
            ],
            "assertions": [{"type": "status_code", "target": "", "expected": 200}],
        },
        {
            "case_id": 12,
            "case_code": "M_DEP2",
            "name": "spaced consumer",
            "request": {"method": "GET", "path": "/ok"},
            "assertions": [
                {"type": "var_eq", "target": "flag var", "expected": "ok"}
            ],
        },
        {
            "case_id": 13,
            "case_code": "M_OK2",
            "name": "unrelated spaced",
            "request": {"method": "GET", "path": "/ok"},
            "assertions": [{"type": "status_code", "target": "", "expected": 200}],
        },
    ]
    result = test_executor_mod.execute_run(
        {
            "run_id": 9311,
            "base_url": "http://127.0.0.1:8080",
            "setup_failure_policy": "dependents_only",
            "allow_private_network_urls": True,
            "cases": cases,
        }
    )
    by_name = {item["case_name"]: item for item in result["case_results"]}
    assert by_name["setup fail spaced"]["status"] == "failed"
    assert by_name["spaced consumer"]["status"] == "skipped"
    assert "flag var" in str(by_name["spaced consumer"].get("error_msg") or "")
    assert by_name["unrelated spaced"]["status"] == "passed"
