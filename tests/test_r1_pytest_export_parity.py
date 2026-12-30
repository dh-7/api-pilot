"""R1-WP14 回归：Pytest 导出包 45 断言 / 44 动态函数 / 6 提取源完整对齐。"""

from __future__ import annotations

import ast
import base64
import hashlib
import importlib.util
import io
import json
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, get_args

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding, rsa
from sqlalchemy.orm import Session

from api_pilot.engine.functions import (
    KNOWN_DYNAMIC_FUNCTION_NAMES,
    evaluate_dynamic_function,
)
from api_pilot.models import ApiEndpoint, Environment, Project, TestCase
from api_pilot.schemas.test_case import AssertionType, ExtractSource
from api_pilot.services.pytest_export.templates import _HELPERS_PY
from api_pilot.services.pytest_exporter import export_cases_as_pytest_zip


def _load_helpers(tmp_path: Path, name: str) -> Any:
    """将导出模板 helpers.py 落盘并动态加载为模块用于跨端执行验证。"""
    module_path = tmp_path / f"{name}.py"
    module_path.write_text(_HELPERS_PY, encoding="utf-8")
    spec = importlib.util.spec_from_file_location(f"r1_wp14_{name}", module_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_assertion_parity_45_unknown_repeat_and_json_schema(tmp_path: Path) -> None:
    helpers = _load_helpers(tmp_path, "assertions")
    expected_types = set(get_args(AssertionType))
    assert len(expected_types) == 45
    for a_type in expected_types:
        assert f'"{a_type}"' in _HELPERS_PY

    resp = httpx.Response(
        200,
        json={"name": "ok", "flag": True, "num": 1, "items": [1, 1]},
        headers={"Content-Type": "application/json", "X-Trace": "abc"},
    )
    body = {"name": "ok", "flag": True, "num": 1, "items": [1, 1]}
    helpers.check_assertions(
        [{"type": "status_code", "target": "", "expected": 200}],
        resp,
        body,
        5.0,
        {},
    )
    with pytest.raises(AssertionError, match="Unsupported assertion type"):
        helpers.check_assertions(
            [{"type": "not_a_real_assertion", "target": "", "expected": 1}],
            resp,
            body,
            5.0,
            {},
        )
    repeat_rule = [{"type": "repeat_statuses_eq", "target": "", "expected": [200, 200]}]
    with pytest.raises(AssertionError, match="repeat >= 2"):
        helpers.check_assertions(repeat_rule, resp, body, 5.0, {}, repeat_statuses=None)
    with pytest.raises(AssertionError, match="repeat >= 2"):
        helpers.check_assertions(repeat_rule, resp, body, 5.0, {}, repeat_statuses=[200])
    helpers.check_assertions(
        repeat_rule,
        resp,
        body,
        5.0,
        {},
        repeat_statuses=[200, 200],
    )

    schema = {
        "type": "object",
        "properties": {"name": {"type": "string"}},
        "required": ["name"],
    }
    helpers.check_assertions(
        [{"type": "json_schema", "target": "$", "expected": schema}],
        resp,
        {"name": "ok"},
        5.0,
        {},
    )
    with pytest.raises(AssertionError, match="JSON Schema mismatch"):
        helpers.check_assertions(
            [{"type": "json_schema", "target": "$", "expected": schema}],
            resp,
            {"name": 1},
            5.0,
            {},
        )
    endpoint_schema = {"responses": {"200": {"schema": schema}}}
    helpers.check_assertions(
        [{"type": "json_schema", "target": "", "expected": None}],
        resp,
        {"name": "ok"},
        5.0,
        {},
        endpoint_response_schema=endpoint_schema,
    )
    with pytest.raises(AssertionError, match="External or unsupported"):
        helpers.check_assertions(
            [
                {
                    "type": "json_schema",
                    "target": "$",
                    "expected": {"$ref": "http://example.com/schema.json"},
                }
            ],
            resp,
            {"name": "ok"},
            5.0,
            {},
        )
    with pytest.raises(AssertionError, match="unsafe regex"):
        helpers.check_assertions(
            [
                {
                    "type": "json_schema",
                    "target": "$",
                    "expected": {
                        "type": "object",
                        "properties": {
                            "s": {"type": "string", "pattern": "(a+)+$"}
                        },
                    },
                }
            ],
            resp,
            {"s": "aaaa"},
            5.0,
            {},
        )

    helpers.check_assertions(
        [{"type": "jsonpath_in", "target": "$.flag", "expected": [True]}],
        resp,
        {"flag": True},
        5.0,
        {},
    )
    with pytest.raises(AssertionError):
        helpers.check_assertions(
            [{"type": "jsonpath_in", "target": "$.flag", "expected": [True]}],
            resp,
            {"flag": 1},
            5.0,
            {},
        )
    with pytest.raises(AssertionError):
        helpers.check_assertions(
            [{"type": "jsonpath_eq", "target": "$.flag", "expected": 1}],
            resp,
            {"flag": True},
            5.0,
            {},
        )
    with pytest.raises(AssertionError):
        helpers.check_assertions(
            [{"type": "var_eq", "target": "v", "expected": 1}],
            resp,
            {},
            5.0,
            {"v": True},
        )
    assert helpers._strict_deep_equal(True, 1) is False
    assert helpers._strict_deep_equal({"a": [True]}, {"a": [True]}) is True

    helpers.check_assertions(
        [{"type": "jsonpath_all_eq", "target": "$.items[*]", "expected": 1}],
        resp,
        {"items": [1, 1]},
        5.0,
        {},
    )
    helpers.check_assertions(
        [{"type": "jsonpath_any_eq", "target": "$.items[*]", "expected": 2}],
        resp,
        {"items": [1, 2]},
        5.0,
        {},
    )
    helpers.check_assertions(
        [{"type": "jsonpath_regex", "target": "$.name", "expected": "^[a-z]+$"}],
        resp,
        {"name": "ok"},
        5.0,
        {},
    )
    with pytest.raises(AssertionError, match="unsafe"):
        helpers.check_assertions(
            [{"type": "jsonpath_regex", "target": "$.name", "expected": "(a+)+$"}],
            resp,
            {"name": "aaaa"},
            5.0,
            {},
        )
    helpers.check_assertions(
        [{"type": "jsonpath_type", "target": "$.num", "expected": "integer"}],
        resp,
        {"num": 1},
        5.0,
        {},
    )
    with pytest.raises(AssertionError, match="not available"):
        helpers.check_assertions(
            [{"type": "p95_latency_lt", "target": "", "expected": 100}],
            resp,
            {},
            5.0,
            {},
        )
    helpers.check_assertions(
        [
            {"type": "p95_latency_lt", "target": "", "expected": 100},
            {"type": "p99_latency_lt", "target": "", "expected": 200},
            {"type": "error_rate_lt", "target": "", "expected": 0.05},
            {"type": "rps_gt", "target": "", "expected": 10},
            {"type": "success_count_lte", "target": "", "expected": 50},
        ],
        resp,
        {},
        5.0,
        {},
        load_metrics={
            "p95_ms": 50,
            "p99_ms": 100,
            "error_rate": 0.01,
            "rps": 20,
            "success_count": 10,
        },
    )
    binary_resp = httpx.Response(200, content=b"hello")
    helpers.check_assertions(
        [
            {
                "type": "binary_sha256_eq",
                "target": "",
                "expected": hashlib.sha256(b"hello").hexdigest(),
            },
            {"type": "binary_size_gte", "target": "", "expected": 5},
        ],
        binary_resp,
        None,
        5.0,
        {},
    )
    with pytest.raises(AssertionError):
        helpers.check_assertions(
            [{"type": "binary_size_gte", "target": "", "expected": 6}],
            binary_resp,
            None,
            5.0,
            {},
        )
    repeat_resp = httpx.Response(200, json={"v": 1})
    helpers.check_assertions(
        [{"type": "repeat_consistent_jsonpath", "target": "$.v", "expected": "strict"}],
        repeat_resp,
        {"v": 1},
        5.0,
        {},
        repeat_statuses=[200, 200],
        repeat_responses_json=[{"v": 1}, {"v": 1}],
    )
    with pytest.raises(AssertionError, match="inconsistent"):
        helpers.check_assertions(
            [
                {
                    "type": "repeat_consistent_jsonpath",
                    "target": "$.v",
                    "expected": "strict",
                }
            ],
            repeat_resp,
            {"v": 1},
            5.0,
            {},
            repeat_statuses=[200, 200],
            repeat_responses_json=[{"v": 1}, {"v": 2}],
        )


def test_dynamic_functions_44_parity_and_crypto(tmp_path: Path) -> None:
    helpers = _load_helpers(tmp_path, "functions")
    assert len(KNOWN_DYNAMIC_FUNCTION_NAMES) == 44
    assert helpers.SUPPORTED_DYNAMIC_FUNCTIONS == set(KNOWN_DYNAMIC_FUNCTION_NAMES)

    expressions = [
        "$calc(1 + 2 * 3 - round(4.6))",
        "$calc((10 + 5) / 2)",
        "$calc(100000.5 + 0.25)",
        "$calc(-0.0)",
        "$sha256(hello)",
        "$sm3(abc)",
        "$md5(hello)",
        '$hmac_sha256(mysecret, "key=1&a=2")',
        '$hmac_sha256(key="a=b", msg="c")',
        '$hmac_sha256_b64("secret", "message")',
        "$url_encode(a b)",
        "$url_decode(a%20b)",
        "$base64_encode(hello)",
        "$base64_decode(aGVsbG8=)",
        "$b64_encode(hello)",
        "$b64_decode(aGVsbG8)",
        '$canonical_json({"b": 1, "a": {"z": 2, "y": 3}})',
        "$canonical_query(b=2, a=1)",
        '$json_dumps({"a": 1})',
        '$json_get({"a": {"b": 2}}, "$.a.b")',
        "$join(-, a, b, c)",
        "$lower(ABC)",
        "$upper(abc)",
        "$substr(abcdef, 1, 3)",
        "$hex_to_base64(616263)",
    ]
    for expr in expressions:
        assert helpers._eval_func(expr) == evaluate_dynamic_function(expr), expr
    assert helpers._eval_func("$sm3(abc)") == (
        "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
    )
    for bad_expr in (
        "$calc(2 ** 100)",
        "$calc(__import__('os'))",
        "$calc(1 / 0)",
        r'$regex_extract("aaaaaaaaaaaa", "(a+)+$")',
    ):
        with pytest.raises(ValueError):
            helpers._eval_func(bad_expr)

    assert helpers._eval_func('$date_offset(0, 0, "%%Y")') == "%Y"
    iso_sample = helpers._eval_func('$date_offset(0, 0, "%Y-%m-%dT%H:%M:%S%z")')
    assert iso_sample.endswith("+0000")
    random_day = helpers._eval_func('$random_date("%Y-%m-%d")')
    parsed_day = datetime.strptime(random_day, "%Y-%m-%d").replace(tzinfo=UTC)
    now = datetime.now(UTC)
    assert now - timedelta(days=5 * 365 + 2) <= parsed_day
    assert parsed_day <= now + timedelta(days=365 + 2)
    for bad_date in ("$random_date(%q)", '$date_offset(1, 0, "%q")'):
        with pytest.raises(ValueError):
            helpers._eval_func(bad_date)
        with pytest.raises(ValueError):
            evaluate_dynamic_function(bad_date)

    aes_key = bytes(range(32))
    aes_iv = bytes(range(16))
    key_b64 = base64.b64encode(aes_key).decode("ascii")
    iv_b64 = base64.b64encode(aes_iv).decode("ascii")
    cbc_expr = f'$aes_cbc_encrypt("{key_b64}", "hello-aes", "{iv_b64}")'
    assert helpers._eval_func(cbc_expr) == evaluate_dynamic_function(cbc_expr)
    cbc_ct = helpers._eval_func(cbc_expr)
    assert (
        helpers._eval_func(f'$aes_cbc_decrypt("{key_b64}", "{iv_b64}", "{cbc_ct}")')
        == "hello-aes"
    )
    auto_ct = helpers._eval_func(f'$aes_cbc_encrypt("{key_b64}", "hello-auto")')
    assert (
        helpers._eval_func(f'$aes_cbc_decrypt("{key_b64}", "{auto_ct}")')
        == "hello-auto"
    )
    gcm_blob = helpers._eval_func(f'$aes_gcm_encrypt("{key_b64}", "hello-gcm")')
    assert (
        evaluate_dynamic_function(f'$aes_gcm_decrypt("{key_b64}", "{gcm_blob}")')
        == "hello-gcm"
    )
    plat_gcm = evaluate_dynamic_function(
        f'$aes_gcm_encrypt("{key_b64}", "hello-gcm")'
    )
    assert (
        helpers._eval_func(f'$aes_gcm_decrypt("{key_b64}", "{plat_gcm}")')
        == "hello-gcm"
    )

    sm4_key = bytes(range(16))
    sm4_iv = bytes(range(16, 32))
    sm4_key_b64 = base64.b64encode(sm4_key).decode("ascii")
    sm4_iv_b64 = base64.b64encode(sm4_iv).decode("ascii")
    sm4_expr = f'$sm4_cbc_encrypt("{sm4_key_b64}", "hello-sm4", "{sm4_iv_b64}")'
    assert helpers._eval_func(sm4_expr) == evaluate_dynamic_function(sm4_expr)
    sm4_ct = helpers._eval_func(sm4_expr)
    assert (
        evaluate_dynamic_function(
            f'$sm4_cbc_decrypt("{sm4_key_b64}", "{sm4_iv_b64}", "{sm4_ct}")'
        )
        == "hello-sm4"
    )
    assert (
        helpers._eval_func(
            f'$sm4_cbc_decrypt("{sm4_key_b64}", "{sm4_iv_b64}", "{sm4_ct}")'
        )
        == "hello-sm4"
    )
    sm4_hex_ct = base64.b64decode(sm4_ct).hex()
    assert (
        helpers._eval_func(
            f'$sm4_cbc_decrypt("{sm4_key.hex()}", "{sm4_iv.hex()}", "{sm4_hex_ct}")'
        )
        == "hello-sm4"
    )
    auto_sm4 = helpers._eval_func(f'$sm4_cbc_encrypt("{sm4_key_b64}", "hello-sm4-auto")')
    assert (
        evaluate_dynamic_function(f'$sm4_cbc_decrypt("{sm4_key_b64}", "{auto_sm4}")')
        == "hello-sm4-auto"
    )

    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = priv.public_key()
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    pub_pem = pub.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    priv_esc = priv_pem.replace("\n", "\\n")
    pub_esc = pub_pem.replace("\n", "\\n")
    enc_b64 = helpers._eval_func(f"$rsa_oaep_encrypt('{pub_esc}', 'secret-msg')")
    decrypted = priv.decrypt(
        base64.b64decode(enc_b64),
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    assert decrypted == b"secret-msg"
    pss_sig = helpers._eval_func(f"$rsa_pss_sign('{priv_esc}', 'payload')")
    pub.verify(
        base64.b64decode(pss_sig),
        b"payload",
        asym_padding.PSS(
            mgf=asym_padding.MGF1(hashes.SHA256()),
            salt_length=asym_padding.PSS.AUTO,
        ),
        hashes.SHA256(),
    )
    pkcs_expr = f"$rsa_pkcs1_sign('{priv_esc}', 'payload')"
    assert helpers._eval_func(pkcs_expr) == evaluate_dynamic_function(pkcs_expr)

    jwt_expr = (
        '$jwt_sign({"sub": "u1", "nested": {"role": "qa"}}, "jwt-secret", "HS256")'
    )
    helper_token = helpers._eval_func(jwt_expr)
    assert helper_token == evaluate_dynamic_function(jwt_expr)
    decoded = jwt.decode(helper_token, "jwt-secret", algorithms=["HS256"])
    assert decoded["sub"] == "u1"
    with pytest.raises(ValueError, match="algorithm"):
        helpers._eval_func('$jwt_sign({"sub": "u1"}, "k", "none")')


def test_extract_sources_count_zero_and_regex_guards(tmp_path: Path) -> None:
    helpers = _load_helpers(tmp_path, "extract")
    assert len(get_args(ExtractSource)) == 6
    assert set(get_args(ExtractSource)) == {
        "json",
        "header",
        "cookie",
        "regex",
        "text",
        "binary",
    }
    content = b"id=123 report-bytes"
    resp = httpx.Response(
        200,
        request=httpx.Request("GET", "https://example.test/report"),
        content=content,
        headers={
            "Content-Disposition": 'attachment; filename="report.bin"',
            "X-Trace": "trace-1",
            "Set-Cookie": "sid=abc123; Path=/",
            "Content-Type": "text/plain; charset=utf-8",
        },
    )
    ctx: dict[str, Any] = {}
    helpers.extract_vars(
        [
            {"var_name": "sha", "source": "binary", "expression": "sha256"},
            {"var_name": "sha_default", "source": "binary"},
            {"var_name": "size", "source": "binary", "expression": "byte_length"},
            {"var_name": "fname", "source": "binary", "expression": "filename"},
            {"var_name": "hdr", "source": "header", "expression": "X-Trace"},
            {"var_name": "sid", "source": "cookie", "expression": "sid"},
            {"var_name": "rid", "source": "regex", "expression": r"id=(\d+)"},
            {"var_name": "body", "source": "text", "expression": "strip"},
        ],
        resp,
        None,
        ctx,
    )
    assert ctx["sha"] == hashlib.sha256(content).hexdigest()
    assert ctx["sha_default"] == hashlib.sha256(content).hexdigest()
    assert ctx["size"] == len(content)
    assert ctx["fname"] == "report.bin"
    assert ctx["hdr"] == "trace-1"
    assert ctx["sid"] == "abc123"
    assert ctx["rid"] == "123"
    assert ctx["body"] == "id=123 report-bytes"

    star_resp = httpx.Response(
        200,
        content=b"x",
        headers={
            "Content-Disposition": (
                "attachment; filename*=UTF-8''%E6%8A%A5%E5%91%8A.txt"
            )
        },
    )
    star_ctx: dict[str, Any] = {}
    helpers.extract_vars(
        [{"var_name": "fname", "source": "binary", "expression": "filename"}],
        star_resp,
        None,
        star_ctx,
    )
    assert star_ctx["fname"] == "报告.txt"

    json_resp = httpx.Response(200, json={"a": 1, "items": [1, 2, 3]})
    json_ctx: dict[str, Any] = {}
    helpers.extract_vars(
        [
            {
                "var_name": "missing_count",
                "source": "json",
                "expression": "$.missing[*]",
                "match_mode": "count",
            },
            {
                "var_name": "items_count",
                "source": "json",
                "expression": "$.items[*]",
                "match_mode": "count",
            },
            {
                "var_name": "items_all",
                "source": "json",
                "expression": "$.items[*]",
                "match_mode": "all",
            },
            {
                "var_name": "last",
                "source": "json",
                "expression": "$.items[*]",
                "match_mode": "last",
            },
        ],
        json_resp,
        {"a": 1, "items": [1, 2, 3]},
        json_ctx,
    )
    assert json_ctx["missing_count"] == 0
    assert json_ctx["items_count"] == 3
    assert json_ctx["items_all"] == [1, 2, 3]
    assert json_ctx["last"] == 3

    with pytest.raises(ValueError, match="unsafe"):
        helpers.extract_vars(
            [{"var_name": "bad", "source": "regex", "expression": "(a+)+$"}],
            httpx.Response(200, text="aaaa"),
            None,
            {},
        )
    trunc_resp = httpx.Response(200, text="a" * 65536 + "B")
    trunc_ctx: dict[str, Any] = {}
    helpers.extract_vars(
        [{"var_name": "tail", "source": "regex", "expression": "B"}],
        trunc_resp,
        None,
        trunc_ctx,
    )
    assert "tail" not in trunc_ctx
    assert helpers._eval_func(r'$regex_extract("id=123", "(\d+)", 1)') == "123"
    with pytest.raises(ValueError, match="unsafe"):
        helpers._eval_func(r'$regex_extract("aaaaaaaaaaaa", "(a+)+$")')
    with pytest.raises(ValueError, match="matched nothing"):
        helpers._eval_func(r'$regex_extract("' + ("a" * 66000) + 'B", "B")')


def test_skip_if_contract_and_multipart_run_case(tmp_path: Path) -> None:
    helpers = _load_helpers(tmp_path, "runtime")
    assert (
        helpers._should_skip(
            {
                "left": "env",
                "operator": "eq",
                "right": "prod",
                "reason": "prod skip",
            },
            {"env": "prod"},
        )
        == "prod skip"
    )
    assert (
        helpers._should_skip(
            {"left": "env", "operator": "ne", "right": "prod"},
            {"env": "prod"},
        )
        is None
    )
    assert helpers._should_skip(
        {"left": "{{env}}", "operator": "eq", "right": "{{target}}"},
        {"env": "qa", "target": "qa"},
    )
    assert helpers._should_skip(
        {"left": "items", "operator": "empty"}, {"items": []}
    )
    assert helpers._should_skip(
        {"left": "items", "operator": "not_empty"}, {"items": [1]}
    )
    assert helpers._should_skip(
        {"left": "txt", "operator": "contains", "right": "abc"},
        {"txt": "xxabcxx"},
    )
    assert helpers._should_skip(
        {"left": "txt", "operator": "not_contains", "right": "zzz"},
        {"txt": "abc"},
    )
    assert helpers._should_skip(
        {"left": "role", "operator": "in", "right": ["admin", "ops"]},
        {"role": "admin"},
    )
    assert helpers._should_skip(
        {"left": "role", "operator": "not_in", "right": ["admin"]},
        {"role": "user"},
    )
    assert helpers._should_skip(
        {"left": "missing", "operator": "exists"}, {}
    ) is None
    assert helpers._should_skip(
        {"left": "missing", "operator": "not_exists"}, {}
    )
    assert (
        helpers._should_skip({"var": "token", "op": "exists"}, {"token": "x"})
        == "skip_if: token exists"
    )
    assert helpers._should_skip({"var": "token", "op": "exists"}, {}) is None

    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200, json={"ok": True})

    case_def: dict[str, Any] = {
        "request": {
            "method": "POST",
            "path": "/upload",
            "multipart_body": {
                "note": "hello {{who}}",
                "file": {
                    "filename": "a.txt",
                    "content": "file-content-{{who}}",
                    "content_type": "text/plain",
                },
                "files": [
                    {
                        "filename": "b.bin",
                        "content_base64": base64.b64encode(b"\x00\x01").decode(
                            "ascii"
                        ),
                        "content_type": "application/octet-stream",
                    }
                ],
            },
        },
        "extract": [],
        "assertions": [
            {"type": "status_code", "target": "", "expected": 200}
        ],
    }
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        helpers.run_case(
            client,
            case_def,
            base_url="http://mock.test",
            service_urls={},
            default_headers={},
            ctx={"who": "world"},
            bundle_config={},
        )
    assert len(captured) == 1
    req = captured[0]
    content_type = req.headers.get("content-type", "")
    assert content_type.startswith("multipart/form-data; boundary=")
    body = req.content
    assert b"hello world" in body
    assert b"file-content-world" in body
    assert b"a.txt" in body
    assert b"b.bin" in body
    assert b"\x00\x01" in body
    with pytest.raises(ValueError, match="content_base64"):
        helpers._build_multipart_payload(
            {"file": {"filename": "x.txt", "content_base64": "!!!"}},
            {},
        )


def test_pytest_zip_sanitizes_schema_and_adds_requirements(
    db_session: Session,
    tmp_path: Path,
) -> None:
    project = Project(name="R1 WP14 Export Project")
    db_session.add(project)
    db_session.flush()
    endpoint = ApiEndpoint(
        project_id=project.id,
        method="GET",
        path="/contract",
        response_schema={
            "responses": {
                "200": {
                    "schema": {
                        "type": "object",
                        "description": "password=endpoint_secret_value",
                        "properties": {
                            "name": {"type": "string"},
                            "password": {
                                "type": "string",
                                "default": "endpoint_secret_value",
                            },
                        },
                    }
                }
            }
        },
    )
    db_session.add(endpoint)
    db_session.flush()
    key_b64 = base64.b64encode(bytes(range(16))).decode("ascii")
    case = TestCase(
        project_id=project.id,
        endpoint_id=endpoint.id,
        case_code="TC_R1_WP14",
        module="r1",
        name="export parity",
        case_type="positive",
        request_data={
            "method": "GET",
            "path": "/contract",
            "query": {
                "aes_expr": "{{$aes_gcm_encrypt(" + key_b64 + ", hello)}}",
                "payload_expr": (
                    '{{$jwt_sign({"sub": "u1"}, "k", "HS256")}}'
                ),
            },
        },
        assertions=[
            {"type": "status_code", "target": "", "expected": 200},
            {"type": "json_schema", "target": "", "expected": None},
        ],
    )
    simple_case = TestCase(
        project_id=project.id,
        case_code="TC_R1_WP14_SIMPLE",
        module="r1",
        name="export plain",
        case_type="positive",
        request_data={"method": "GET", "path": "/ping"},
        assertions=[
            {"type": "status_code", "target": "", "expected": 200}
        ],
    )
    db_session.add_all([case, simple_case])
    db_session.commit()
    db_session.refresh(project)
    db_session.refresh(endpoint)
    db_session.refresh(case)
    db_session.refresh(simple_case)
    env = Environment(
        project_id=project.id,
        name="qa",
        base_url="http://127.0.0.1:8001",
        global_vars={},
    )
    db_session.add(env)
    db_session.commit()
    db_session.refresh(env)

    zip_bytes, _filename = export_cases_as_pytest_zip(
        db_session,
        [case],
        env=env,
        cases_dir=tmp_path / "cases",
    )
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        names = set(zf.namelist())
        assert {
            "helpers.py",
            "test_suite.py",
            "conftest.py",
            "cases_data.json",
            "requirements.txt",
        } <= names
        zip_texts = {
            name: zf.read(name).decode("utf-8") for name in names
        }
        for name, source in zip_texts.items():
            if name.endswith(".py"):
                ast.parse(source, filename=name)
                assert "eval(" not in source
                assert "exec(" not in source
    requirements = zip_texts["requirements.txt"]
    assert "jsonschema>=4.23.0" in requirements
    assert "cryptography>=42.0.0" in requirements
    assert "PyJWT>=2.9.0" in requirements
    assert all(
        "endpoint_secret_value" not in text for text in zip_texts.values()
    )
    exported_cases = json.loads(zip_texts["cases_data.json"])
    assert len(exported_cases) == 1
    exported_schema = exported_cases[0]["endpoint_response_schema"]
    assert exported_schema["responses"]["200"]["schema"]["properties"]["name"] == {
        "type": "string"
    }
    assert (
        exported_schema["responses"]["200"]["schema"]["properties"]["password"][
            "default"
        ]
        == "***"
    )

    plain_zip, _plain_name = export_cases_as_pytest_zip(
        db_session,
        [simple_case],
        env=env,
        cases_dir=tmp_path / "cases",
    )
    with zipfile.ZipFile(io.BytesIO(plain_zip)) as zf:
        plain_requirements = zf.read("requirements.txt").decode("utf-8")
    assert "jsonschema>=" not in plain_requirements
    assert "cryptography>=" not in plain_requirements
    assert "PyJWT>=" not in plain_requirements
