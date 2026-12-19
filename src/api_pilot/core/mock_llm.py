"""Deterministic offline mock LLM responses for test generation, flows, and diagnosis."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from typing import Any, cast

from api_pilot.schemas.test_case import CaseType, TestCaseSpec, infer_module_from_path
from api_pilot.specs.schema_utils import extract_primary_2xx_status, sample_valid_value

_ENDPOINT_LINE_RE = re.compile(
    r"(?:^|\n)\s*-\s*Method:\s*(?P<method>[A-Za-z]+)\s*\n\s*-\s*Path:\s*(?P<path>\S+)",
    re.MULTILINE,
)
_STRATEGIES_LINE_RE = re.compile(r"(?:^|\n)\s*-\s*Strategies:\s*(?P<strategies>[^\n]+)")


def _build_target_app_mock_cases(
    method: str,
    path: str,
    strategies: Sequence[CaseType],
) -> list[dict[str, Any]] | None:
    """Return deterministic, target_app-aware cases including deliberate defect probes."""
    key = (method.upper(), path)

    templates: dict[tuple[str, str], dict[CaseType, dict[str, Any]]] = {
        ("GET", "/health"): {
            "positive": {
                "name": "GET /health - 正向 - 服务健康检查",
                "case_type": "positive",
                "request": {
                    "method": "GET",
                    "path": "/health",
                    "headers": {},
                    "query": {},
                    "json_body": None,
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 200},
                    {"type": "jsonpath_eq", "target": "$.code", "expected": 0},
                    {"type": "jsonpath_eq", "target": "$.data.status", "expected": "ok"},
                ],
            },
            "boundary": {
                "name": "GET /health - 边界 - 冗余查询参数容错",
                "case_type": "boundary",
                "request": {
                    "method": "GET",
                    "path": "/health",
                    "headers": {},
                    "query": {"probe": ""},
                    "json_body": None,
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 200},
                    {"type": "response_time_lt", "target": "", "expected": 2000},
                ],
            },
            "negative": {
                "name": "GET /health - 异常 - 不支持POST方法",
                "case_type": "negative",
                "request": {
                    "method": "POST",
                    "path": "/health",
                    "headers": {},
                    "query": {},
                    "json_body": None,
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 405},
                ],
            },
            "security": {
                "name": "GET /health - 安全 - 非法Bearer头不影响公开健康接口",
                "case_type": "security",
                "request": {
                    "method": "GET",
                    "path": "/health",
                    "headers": {"Authorization": "Bearer invalid.jwt.token"},
                    "query": {},
                    "json_body": None,
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 200},
                    {"type": "jsonpath_exists", "target": "$.data.product_count", "expected": True},
                ],
            },
        },
        ("POST", "/auth/register"): {
            "positive": {
                "name": "POST /auth/register - 正向 - 正常注册用户",
                "case_type": "positive",
                "request": {
                    "method": "POST",
                    "path": "/auth/register",
                    "headers": {},
                    "query": {},
                    "json_body": {
                        "username": "user_{{$random_str}}",
                        "password": "TestPass123!",
                        "email": "{{$random_email}}",
                    },
                },
                "extract": [
                    {"var_name": "registered_username", "jsonpath": "$.data.username"},
                    {"var_name": "user_id", "jsonpath": "$.data.id"},
                ],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 201},
                    {"type": "jsonpath_eq", "target": "$.code", "expected": 0},
                    {"type": "jsonpath_exists", "target": "$.data.id", "expected": True},
                ],
            },
            "boundary": {
                "name": "POST /auth/register - 边界 - 用户名长度低于最小限制",
                "case_type": "boundary",
                "request": {
                    "method": "POST",
                    "path": "/auth/register",
                    "headers": {},
                    "query": {},
                    "json_body": {
                        "username": "ab",
                        "password": "TestPass123!",
                        "email": "{{$random_email}}",
                    },
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 422},
                ],
            },
            "negative": {
                "name": "POST /auth/register - 异常 - 缺少必填邮箱字段",
                "case_type": "negative",
                "request": {
                    "method": "POST",
                    "path": "/auth/register",
                    "headers": {},
                    "query": {},
                    "json_body": {
                        "username": "user_{{$random_str}}",
                        "password": "TestPass123!",
                    },
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 422},
                ],
            },
            "security": {
                "name": "POST /auth/register - 安全 - 空密码拒绝注册",
                "case_type": "security",
                "request": {
                    "method": "POST",
                    "path": "/auth/register",
                    "headers": {},
                    "query": {},
                    "json_body": {
                        "username": "sec_{{$random_str}}",
                        "password": "",
                        "email": "{{$random_email}}",
                    },
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": [400, 422]},
                ],
            },
        },
        ("POST", "/auth/login"): {
            "positive": {
                "name": "POST /auth/login - 正向 - 登录签发JWT",
                "case_type": "positive",
                "request": {
                    "method": "POST",
                    "path": "/auth/login",
                    "headers": {},
                    "query": {},
                    "json_body": {
                        "username": "{{registered_username}}",
                        "password": "TestPass123!",
                    },
                },
                "extract": [
                    {"var_name": "auth_token", "jsonpath": "$.data.access_token"},
                ],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 200},
                    {"type": "jsonpath_eq", "target": "$.code", "expected": 0},
                    {"type": "jsonpath_exists", "target": "$.data.access_token", "expected": True},
                ],
            },
            "boundary": {
                "name": "POST /auth/login - 边界 - 空密码校验失败",
                "case_type": "boundary",
                "request": {
                    "method": "POST",
                    "path": "/auth/login",
                    "headers": {},
                    "query": {},
                    "json_body": {
                        "username": "nobody",
                        "password": "",
                    },
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 422},
                ],
            },
            "negative": {
                "name": "POST /auth/login - 异常 - 错误密码拒绝登录",
                "case_type": "negative",
                "request": {
                    "method": "POST",
                    "path": "/auth/login",
                    "headers": {},
                    "query": {},
                    "json_body": {
                        "username": "nonexistent_user",
                        "password": "wrong-password",
                    },
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 401},
                ],
            },
            "security": {
                "name": "POST /auth/login - 安全 - SQL注入载荷认证拦截",
                "case_type": "security",
                "request": {
                    "method": "POST",
                    "path": "/auth/login",
                    "headers": {},
                    "query": {},
                    "json_body": {
                        "username": "' OR '1'='1",
                        "password": "' OR '1'='1",
                    },
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 401},
                ],
            },
        },
        ("GET", "/products"): {
            "positive": {
                "name": "GET /products - 正向 - 获取商品列表并提取商品ID",
                "case_type": "positive",
                "request": {
                    "method": "GET",
                    "path": "/products",
                    "headers": {},
                    "query": {},
                    "json_body": None,
                },
                "extract": [
                    {"var_name": "product_id", "jsonpath": "$.data.items[0].id"},
                ],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 200},
                    {"type": "jsonpath_eq", "target": "$.code", "expected": 0},
                    {"type": "jsonpath_exists", "target": "$.data.items[0].id", "expected": True},
                ],
            },
            "boundary": {
                "name": "GET /products - 边界 - 空关键字过滤返回全部商品",
                "case_type": "boundary",
                "request": {
                    "method": "GET",
                    "path": "/products",
                    "headers": {},
                    "query": {"keyword": ""},
                    "json_body": None,
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 200},
                    {"type": "jsonpath_eq", "target": "$.code", "expected": 0},
                ],
            },
            "negative": {
                "name": "GET /products - 异常 - 不存在的分类返回空列表",
                "case_type": "negative",
                "request": {
                    "method": "GET",
                    "path": "/products",
                    "headers": {},
                    "query": {"category": "nonexistent_category"},
                    "json_body": None,
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 200},
                    {"type": "jsonpath_eq", "target": "$.data.total", "expected": 0},
                ],
            },
            "security": {
                "name": "GET /products - 安全 - 关键字XSS载荷安全过滤",
                "case_type": "security",
                "request": {
                    "method": "GET",
                    "path": "/products",
                    "headers": {},
                    "query": {"keyword": "<script>alert(1)</script>"},
                    "json_body": None,
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 200},
                    {"type": "jsonpath_eq", "target": "$.data.total", "expected": 0},
                ],
            },
        },
        ("GET", "/products/{product_id}"): {
            "positive": {
                "name": "GET /products/{product_id} - 正向 - 查询商品详情",
                "case_type": "positive",
                "request": {
                    "method": "GET",
                    "path": "/products/{product_id}",
                    "headers": {},
                    "query": {},
                    "json_body": None,
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 200},
                    {"type": "jsonpath_eq", "target": "$.code", "expected": 0},
                    {"type": "jsonpath_exists", "target": "$.data.id", "expected": True},
                ],
            },
            "boundary": {
                "name": "GET /products/{product_id} - 边界 - 最小合法商品ID=1",
                "case_type": "boundary",
                "request": {
                    "method": "GET",
                    "path": "/products/1",
                    "headers": {},
                    "query": {},
                    "json_body": None,
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 200},
                    {"type": "jsonpath_eq", "target": "$.data.id", "expected": 1},
                ],
            },
            "negative": {
                "name": "GET /products/{product_id} - 异常 - 商品不存在返回404",
                "case_type": "negative",
                "request": {
                    "method": "GET",
                    "path": "/products/999999",
                    "headers": {},
                    "query": {},
                    "json_body": None,
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 404},
                ],
            },
            "security": {
                "name": "GET /products/{product_id} - 安全 - 非法字符串路径参数校验",
                "case_type": "security",
                "request": {
                    "method": "GET",
                    "path": "/products/invalid_id",
                    "headers": {},
                    "query": {},
                    "json_body": None,
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 422},
                ],
            },
        },
        ("POST", "/orders"): {
            "positive": {
                "name": "POST /orders - 正向 - 正常下单并提取订单ID",
                "case_type": "positive",
                "coverage_points": ["positive:valid"],
                "request": {
                    "method": "POST",
                    "path": "/orders",
                    "headers": {"Authorization": "Bearer {{auth_token}}"},
                    "query": {},
                    "json_body": {
                        "product_id": 1,
                        "quantity": 1,
                    },
                },
                "extract": [
                    {"var_name": "order_id", "jsonpath": "$.data.id"},
                ],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 201},
                    {"type": "jsonpath_eq", "target": "$.code", "expected": 0},
                    {"type": "jsonpath_exists", "target": "$.data.id", "expected": True},
                ],
            },
            "boundary": {
                "name": "POST /orders - 边界 - 购买数量为0应被校验拒绝",
                "case_type": "boundary",
                "coverage_points": ["boundary:non_positive:body.quantity"],
                "request": {
                    "method": "POST",
                    "path": "/orders",
                    "headers": {"Authorization": "Bearer {{auth_token}}"},
                    "query": {},
                    "json_body": {
                        "product_id": 1,
                        "quantity": 0,
                    },
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": [400, 422]},
                ],
            },
            "negative": {
                "name": "POST /orders - 异常 - 负数购买数量应被校验拒绝",
                "case_type": "negative",
                "coverage_points": ["negative:method_or_payload", "error_code:422"],
                "request": {
                    "method": "POST",
                    "path": "/orders",
                    "headers": {"Authorization": "Bearer {{auth_token}}"},
                    "query": {},
                    "json_body": {
                        "product_id": 1,
                        "quantity": -2,
                    },
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": [400, 422]},
                ],
            },
            "security": {
                "name": "POST /orders - 安全 - 未携带Token创建订单返回401",
                "case_type": "security",
                "coverage_points": ["security:missing_auth"],
                "request": {
                    "method": "POST",
                    "path": "/orders",
                    "headers": {},
                    "query": {},
                    "json_body": {
                        "product_id": 1,
                        "quantity": 1,
                    },
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 401},
                ],
            },
        },
        ("GET", "/orders"): {
            "positive": {
                "name": "GET /orders - 正向 - 查询当前用户订单列表",
                "case_type": "positive",
                "request": {
                    "method": "GET",
                    "path": "/orders",
                    "headers": {"Authorization": "Bearer {{auth_token}}"},
                    "query": {},
                    "json_body": None,
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 200},
                    {"type": "jsonpath_eq", "target": "$.code", "expected": 0},
                    {"type": "jsonpath_exists", "target": "$.data.items", "expected": True},
                ],
            },
            "boundary": {
                "name": "GET /orders - 边界 - 无筛选参数响应时间校验",
                "case_type": "boundary",
                "request": {
                    "method": "GET",
                    "path": "/orders",
                    "headers": {"Authorization": "Bearer {{auth_token}}"},
                    "query": {},
                    "json_body": None,
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 200},
                    {"type": "response_time_lt", "target": "", "expected": 2000},
                ],
            },
            "negative": {
                "name": "GET /orders - 异常 - 未认证访问订单列表返回401",
                "case_type": "negative",
                "request": {
                    "method": "GET",
                    "path": "/orders",
                    "headers": {},
                    "query": {},
                    "json_body": None,
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 401},
                ],
            },
            "security": {
                "name": "GET /orders - 安全 - 越权传入他人user_id查询应被拒绝",
                "case_type": "security",
                "request": {
                    "method": "GET",
                    "path": "/orders",
                    "headers": {"Authorization": "Bearer {{auth_token}}"},
                    "query": {"user_id": 999},
                    "json_body": None,
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": [403, 404]},
                ],
            },
        },
        ("GET", "/orders/{order_id}"): {
            "positive": {
                "name": "GET /orders/{order_id} - 正向 - 查询订单详情",
                "case_type": "positive",
                "request": {
                    "method": "GET",
                    "path": "/orders/{order_id}",
                    "headers": {"Authorization": "Bearer {{auth_token}}"},
                    "query": {},
                    "json_body": None,
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 200},
                    {"type": "jsonpath_eq", "target": "$.code", "expected": 0},
                    {"type": "jsonpath_exists", "target": "$.data.id", "expected": True},
                ],
            },
            "boundary": {
                "name": "GET /orders/{order_id} - 边界 - 订单ID为0返回404",
                "case_type": "boundary",
                "request": {
                    "method": "GET",
                    "path": "/orders/0",
                    "headers": {"Authorization": "Bearer {{auth_token}}"},
                    "query": {},
                    "json_body": None,
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": [400, 404, 422]},
                ],
            },
            "negative": {
                "name": "GET /orders/{order_id} - 异常 - 订单不存在返回404",
                "case_type": "negative",
                "request": {
                    "method": "GET",
                    "path": "/orders/999999",
                    "headers": {"Authorization": "Bearer {{auth_token}}"},
                    "query": {},
                    "json_body": None,
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 404},
                ],
            },
            "security": {
                "name": "GET /orders/{order_id} - 安全 - 未鉴权查询订单返回401",
                "case_type": "security",
                "request": {
                    "method": "GET",
                    "path": "/orders/1",
                    "headers": {},
                    "query": {},
                    "json_body": None,
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 401},
                ],
            },
        },
    }

    by_strategy = templates.get(key)
    if by_strategy is None:
        return None
    return [by_strategy[strategy] for strategy in strategies if strategy in by_strategy]


def _build_generic_mock_cases(
    method: str,
    path: str,
    request_schema: dict[str, Any],
    response_schema: dict[str, Any],
    strategies: Sequence[CaseType],
    *,
    coverage_level: str = "standard",
    load_profile: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Synthesize valid TestCaseSpec dicts from generic OpenAPI request/response schemas."""
    upper_method = method.upper()
    path_params = request_schema.get("path_params") or {}
    query_params = request_schema.get("query_params") or {}
    header_params = request_schema.get("header_params") or {}
    body_info = request_schema.get("body") or {}
    body_schema = body_info.get("schema") if isinstance(body_info, dict) else None

    positive_path = path
    for param_name, param_meta in path_params.items():
        param_schema = param_meta.get("schema", {}) if isinstance(param_meta, dict) else {}
        sample = sample_valid_value(param_schema, field_name=str(param_name))
        positive_path = positive_path.replace(f"{{{param_name}}}", str(sample))

    positive_headers = {
        str(name): str(
            sample_valid_value(
                meta.get("schema", {}) if isinstance(meta, dict) else {},
                field_name=str(name),
            )
        )
        for name, meta in header_params.items()
    }
    for sec in request_schema.get("security") or []:
        if not isinstance(sec, dict):
            continue
        sec_type = str(sec.get("type", "")).lower()
        sec_scheme = str(sec.get("scheme", "")).lower()
        if sec_type == "http" and sec_scheme == "bearer":
            positive_headers.setdefault("Authorization", "Bearer {{auth_token}}")
        elif sec_type == "apikey" and str(sec.get("in", "")).lower() == "header":
            header_name = sec.get("name")
            if isinstance(header_name, str) and header_name:
                positive_headers.setdefault(header_name, "{{api_key}}")
    positive_query = {
        str(name): sample_valid_value(
            meta.get("schema", {}) if isinstance(meta, dict) else {},
            field_name=str(name),
        )
        for name, meta in query_params.items()
    }
    positive_body = (
        sample_valid_value(body_schema)
        if isinstance(body_schema, dict) and body_schema
        else None
    )
    expected_ok = extract_primary_2xx_status(upper_method, response_schema)

    cases: list[dict[str, Any]] = []
    for strategy in strategies:
        if strategy == "positive":
            cases.append(
                {
                    "name": f"{upper_method} {path} - 正向 - 正常请求",
                    "case_type": "positive",
                    "request": {
                        "method": upper_method,
                        "path": positive_path,
                        "headers": positive_headers,
                        "query": positive_query,
                        "json_body": positive_body,
                    },
                    "extract": [],
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": expected_ok},
                        {"type": "response_time_lt", "target": "", "expected": 3000},
                    ],
                }
            )
        elif strategy == "boundary":
            boundary_query = (
                {str(k): "" for k in query_params} if query_params else positive_query
            )
            boundary_body = (
                dict(positive_body) if isinstance(positive_body, dict) else positive_body
            )
            if isinstance(boundary_body, dict) and boundary_body:
                first_key = next(iter(boundary_body))
                if isinstance(boundary_body[first_key], int):
                    boundary_body[first_key] = 0
                elif isinstance(boundary_body[first_key], str):
                    boundary_body[first_key] = ""
            cases.append(
                {
                    "name": f"{upper_method} {path} - 边界 - 边界值测试",
                    "case_type": "boundary",
                    "request": {
                        "method": upper_method,
                        "path": positive_path,
                        "headers": positive_headers,
                        "query": boundary_query,
                        "json_body": boundary_body,
                    },
                    "extract": [],
                    "assertions": [
                        {
                            "type": "status_code",
                            "target": "",
                            "expected": [expected_ok, 400, 422],
                        },
                    ],
                }
            )
        elif strategy == "negative":
            neg_body = dict(positive_body) if isinstance(positive_body, dict) else None
            if isinstance(neg_body, dict) and neg_body:
                first_key = next(iter(neg_body))
                neg_body.pop(first_key, None)
            neg_path = positive_path
            if path_params:
                first_param = next(iter(path_params))
                neg_path = path.replace(f"{{{first_param}}}", "999999")
            cases.append(
                {
                    "name": f"{upper_method} {path} - 异常 - 异常参数测试",
                    "case_type": "negative",
                    "request": {
                        "method": upper_method,
                        "path": neg_path,
                        "headers": positive_headers,
                        "query": {},
                        "json_body": neg_body,
                    },
                    "extract": [],
                    "assertions": [
                        {
                            "type": "status_code",
                            "target": "",
                            "expected": [400, 404, 422],
                        },
                    ],
                }
            )
        elif strategy == "security":
            sec_headers = dict(positive_headers)
            sec_headers.pop("Authorization", None)
            sec_query = dict(positive_query)
            if not isinstance(positive_body, dict):
                sec_query["probe"] = "' OR '1'='1"
            cases.append(
                {
                    "name": f"{upper_method} {path} - 安全 - 安全与越权检查",
                    "case_type": "security",
                    "request": {
                        "method": upper_method,
                        "path": positive_path,
                        "headers": sec_headers,
                        "query": sec_query,
                        "json_body": positive_body,
                    },
                    "extract": [],
                    "assertions": [
                        {
                            "type": "status_code",
                            "target": "",
                            "expected": [400, 401, 403, 422, expected_ok],
                        },
                    ],
                }
            )
            if coverage_level == "exhaustive" and request_schema.get("security"):
                tampered_headers = dict(positive_headers)
                if "Authorization" in tampered_headers:
                    tampered_headers["Authorization"] = "Bearer invalid.tampered.token"
                cases.append(
                    {
                        "name": f"{upper_method} {path} - 安全 - 无效Token认证拦截",
                        "case_type": "security",
                        "request": {
                            "method": upper_method,
                            "path": positive_path,
                            "headers": tampered_headers,
                            "query": positive_query,
                            "json_body": positive_body,
                        },
                        "extract": [],
                        "assertions": [
                            {
                                "type": "status_code",
                                "target": "",
                                "expected": [401, 403],
                            },
                        ],
                    }
                )
        elif strategy == "performance":
            is_read = upper_method in {"GET", "HEAD", "OPTIONS"}
            lp = dict(load_profile) if load_profile else (
                {"concurrency": 5, "total_requests": 20, "timeout_seconds": 15.0}
                if is_read
                else {"concurrency": 3, "total_requests": 6, "timeout_seconds": 15.0}
            )
            cases.append(
                {
                    "name": f"{upper_method} {path} - 性能 - 并发压测与P95耗时",
                    "case_type": "performance",
                    "coverage_points": ["performance:load", "performance:latency"],
                    "load_profile": lp,
                    "request": {
                        "method": upper_method,
                        "path": positive_path,
                        "headers": positive_headers,
                        "query": positive_query,
                        "json_body": positive_body,
                    },
                    "extract": [],
                    "assertions": [
                        {"type": "error_rate_lt", "target": "", "expected": 0.05},
                        {"type": "p95_latency_lt", "target": "", "expected": 2000},
                        {"type": "rps_gt", "target": "", "expected": 1},
                    ],
                }
            )
        elif strategy == "idempotency":
            if upper_method in {"GET", "HEAD", "OPTIONS"}:
                rep_expected: list[Any] = [expected_ok, expected_ok]
            elif upper_method == "DELETE":
                rep_expected = [expected_ok, [expected_ok, 204, 404]]
            else:
                rep_expected = [expected_ok, [expected_ok, 400, 409, 422]]
            cases.append(
                {
                    "name": f"{upper_method} {path} - 幂等 - 重复重放校验",
                    "case_type": "idempotency",
                    "coverage_points": ["idempotency:replay"],
                    "request": {
                        "method": upper_method,
                        "path": positive_path,
                        "headers": positive_headers,
                        "query": positive_query,
                        "json_body": positive_body,
                        "repeat": 2,
                        "repeat_rerender": False,
                    },
                    "extract": [],
                    "assertions": [
                        {"type": "repeat_statuses_eq", "target": "", "expected": rep_expected},
                    ],
                }
            )

    if coverage_level == "exhaustive" and "negative" in strategies:
        documented_errors = [
            int(c)
            for c in (response_schema.get("error_codes") or [])
            if str(c).isdigit() and int(c) >= 400
        ]
        covered_codes: set[int] = set()
        for c in cases:
            for rule in c.get("assertions") or []:
                if rule.get("type") == "status_code":
                    exp = rule.get("expected")
                    if isinstance(exp, int):
                        covered_codes.add(exp)
                    elif isinstance(exp, list):
                        covered_codes.update(x for x in exp if isinstance(x, int))
        for err_code in documented_errors:
            if err_code in covered_codes:
                continue
            err_headers = dict(positive_headers)
            if err_code in {401, 403}:
                err_headers.pop("Authorization", None)
                case_type_val: CaseType = "security"
            else:
                case_type_val = "negative"
            cases.append(
                {
                    "name": f"{upper_method} {path} - 错误码 - 触发HTTP {err_code}",
                    "case_type": case_type_val,
                    "request": {
                        "method": upper_method,
                        "path": positive_path,
                        "headers": err_headers,
                        "query": positive_query,
                        "json_body": None if err_code in {400, 422} else positive_body,
                    },
                    "extract": [],
                    "assertions": [
                        {
                            "type": "status_code",
                            "target": "",
                            "expected": [err_code, 400, 401, 403, 404, 422],
                        },
                    ],
                }
            )

    return cases


def _parse_context_from_messages(
    messages: list[dict[str, str]],
) -> tuple[str, str, list[CaseType]]:
    """Fallback parser extracting method, path, and strategies from prompt text."""
    combined = "\n".join(msg.get("content", "") for msg in messages if msg.get("role") == "user")
    method = "GET"
    path = "/health"
    match = _ENDPOINT_LINE_RE.search(combined)
    if match:
        method = match.group("method").upper()
        path = match.group("path").strip()

    strategies: list[CaseType] = ["positive", "boundary", "negative", "security"]
    strat_match = _STRATEGIES_LINE_RE.search(combined)
    if strat_match:
        allowed: set[str] = {
            "positive",
            "boundary",
            "negative",
            "security",
            "performance",
            "idempotency",
        }
        parsed_strats = [
            cast(CaseType, item.strip().strip("\"'[]"))
            for item in strat_match.group("strategies").split(",")
            if item.strip().strip("\"'[]") in allowed
        ]
        if parsed_strats:
            strategies = parsed_strats

    return method, path, strategies


def _generate_mock_diagnosis(mock_context: dict[str, Any]) -> str:
    """Deterministic offline diagnosis response for failure root-cause analysis."""
    case_name = str(mock_context.get("case_name", "unknown case"))
    case_type = str(mock_context.get("case_type", "positive")).lower()
    case_status = str(mock_context.get("status", "failed")).lower()
    error_msg = str(mock_context.get("error_msg") or "assertion failed")
    endpoint_info = mock_context.get("endpoint") or {}
    actual_request = mock_context.get("actual_request") or {}
    actual_response = mock_context.get("actual_response") or {}
    assertion_results = mock_context.get("assertion_results") or []

    method = str(
        actual_request.get("method") or endpoint_info.get("method") or "UNKNOWN"
    ).upper()
    path = str(
        actual_request.get("path")
        or endpoint_info.get("path")
        or actual_request.get("url")
        or "unknown"
    )
    status_code = actual_response.get("status_code", "unknown")
    raw_body = actual_request.get("json_body")
    req_body: dict[str, Any] = raw_body if isinstance(raw_body, dict) else {}
    raw_query = actual_request.get("query")
    req_query: dict[str, Any] = raw_query if isinstance(raw_query, dict) else {}
    raw_resp_json = actual_response.get("json")
    resp_json: dict[str, Any] = raw_resp_json if isinstance(raw_resp_json, dict) else {}
    raw_resp_data = resp_json.get("data")
    resp_data: dict[str, Any] = raw_resp_data if isinstance(raw_resp_data, dict) else {}

    failed_assertions: list[str] = [
        str(item["error"])
        for item in assertion_results
        if isinstance(item, dict) and not item.get("passed") and item.get("error")
    ]
    evidence_parts = [error_msg]
    if failed_assertions and error_msg not in failed_assertions[0]:
        evidence_parts.append("; ".join(failed_assertions))

    quantity = req_body.get("quantity")
    remaining_stock = resp_data.get("remaining_stock")
    lowered_name = case_name.lower()
    contract_drift = bool(mock_context.get("contract_drift", False))
    unresolved_vars = actual_request.get("unresolved_vars")
    has_unresolved = isinstance(unresolved_vars, list) and len(unresolved_vars) > 0

    category = "indeterminate"
    confidence = 0.65
    is_repairable = False

    if case_status == "error" or "HTTP request failed" in error_msg:
        category = "network_error"
        confidence = 0.9
        is_repairable = False
        root_cause = (
            f"用例「{case_name}」({method} {path}) 执行期间发生请求异常："
            f"HTTP {status_code}；{error_msg}。"
        )
        suggestion = (
            "请检查目标服务可用性、环境 base_url 配置、网络连通性及请求超时时间设置。"
        )
    elif (
        method == "GET"
        and "/workspace/docs/" in path
        and status_code == 200
    ):
        category = "real_bug"
        confidence = 0.96
        is_repairable = False
        root_cause = (
            f"接口 {method} {path}（「{case_name}」）存在水平越权（IDOR）缺陷："
            "其他普通成员可读取非本人私有文档（返回 HTTP 200）。"
        )
        evidence_parts.append(f"path={path}, HTTP 200")
        suggestion = "请在文档详情接口校验 owner == current_user 或管理员角色，否则返回 HTTP 403。"
    elif (
        method == "DELETE"
        and "/workspace/audit-logs/" in path
        and status_code == 200
    ):
        category = "real_bug"
        confidence = 0.97
        is_repairable = False
        root_cause = (
            f"接口 {method} {path}（「{case_name}」）存在垂直越权缺陷："
            "非管理员角色可删除审计日志（返回 HTTP 200）。"
        )
        evidence_parts.append(f"path={path}, HTTP 200")
        suggestion = "请在审计日志删除接口强制校验 admin 角色，否则返回 HTTP 403 Forbidden。"
    elif (
        method == "POST"
        and path.rstrip("/").endswith("/tickets")
        and isinstance(req_body.get("estimated_hours"), (int, float))
        and not isinstance(req_body.get("estimated_hours"), bool)
        and req_body["estimated_hours"] <= 0
        and status_code == 201
    ):
        category = "real_bug"
        confidence = 0.96
        is_repairable = False
        est_h = req_body["estimated_hours"]
        root_cause = (
            f"接口 {method} {path}（「{case_name}」）缺少输入校验："
            f"服务端返回 HTTP {status_code} 并允许 estimated_hours={est_h} 创建工单。"
        )
        evidence_parts.append(f"actual_request.json_body.estimated_hours={est_h}, HTTP 201")
        suggestion = "请在创建工单入参校验中要求 estimated_hours > 0 并返回 HTTP 422。"
    elif (
        method == "POST"
        and "/tickets/" in path
        and path.rstrip("/").endswith("/transition")
        and status_code == 200
    ):
        category = "real_bug"
        confidence = 0.95
        is_repairable = False
        root_cause = (
            f"接口 {method} {path}（「{case_name}」）状态机校验缺失："
            f"允许 closed 终态工单回退为 {req_body.get('target_status')}（返回 HTTP 200）。"
        )
        evidence_parts.append(f"target_status={req_body.get('target_status')}, HTTP 200")
        suggestion = "请在状态流转接口拦截终态回退并返回 HTTP 409 Conflict。"
    elif (
        method == "POST"
        and path.rstrip("/").endswith("/orders")
        and isinstance(quantity, (int, float))
        and not isinstance(quantity, bool)
        and quantity <= 0
        and status_code == 201
    ):
        category = "real_bug"
        confidence = 0.96
        is_repairable = False
        root_cause = (
            f"接口 {method} {path}（「{case_name}」）缺少输入参数校验："
            f"服务端返回 HTTP {status_code} 并允许使用非正数 quantity={quantity} 创建订单，"
            f"未按预期以 400/422 拒绝非法下单请求。"
        )
        evidence_parts.append(
            f"请求体 actual_request.json_body.quantity={quantity}，实际响应 HTTP {status_code}"
        )
        suggestion = (
            "请在下单入参校验中强制要求 quantity > 0（例如使用 Pydantic Field(gt=0) "
            "或显式校验并返回 HTTP 400/422），避免生成非法订单。"
        )
    elif (
        method == "POST"
        and path.rstrip("/").endswith("/orders")
        and (
            (
                isinstance(remaining_stock, (int, float))
                and not isinstance(remaining_stock, bool)
                and remaining_stock < 0
            )
            or "stock" in lowered_name
            or "库存" in case_name
            or "oversell" in error_msg.lower()
        )
    ):
        category = "real_bug"
        confidence = 0.95
        is_repairable = False
        root_cause = (
            f"接口 {method} {path}（「{case_name}」）缺少库存充足性校验："
            f"服务端返回 HTTP {status_code}；请求下单数量 quantity={quantity} 已超过可用库存"
            f"（stock 不足，导致 remaining_stock={remaining_stock}），触发超卖（overselling）缺陷。"
        )
        evidence_parts.append(
            f"quantity={quantity}, remaining_stock={remaining_stock}, 实际响应 HTTP {status_code}"
        )
        suggestion = (
            "请在原子锁或数据库事务内校验 payload.quantity <= product.stock，"
            "库存不足时拦截请求并返回 HTTP 400/409。"
        )
    elif (
        method == "GET"
        and "/orders" in path
        and status_code == 200
        and (
            "user_id" in req_query
            or "越权" in case_name
            or "idor" in lowered_name
            or "unauthorized" in lowered_name
            or "other" in lowered_name
        )
    ):
        category = "real_bug"
        confidence = 0.95
        is_repairable = False
        root_cause = (
            f"接口 {method} {path}（「{case_name}」）存在水平越权缺陷"
            f"（IDOR / broken authorization）：服务端返回 HTTP {status_code} "
            f"而非预期的 403/404，未校验订单资源归属与 current_user 是否一致。"
        )
        evidence_parts.append(
            f"请求查询参数 query={json.dumps(req_query, ensure_ascii=False)}，"
            f"实际响应 HTTP {status_code}"
        )
        suggestion = (
            "请在服务端强制执行资源归属权校验（user_id == current_user.id / "
            "order.user_id == current_user.id），越权访问时返回 HTTP 403 或 404。"
        )
    elif has_unresolved:
        category = "invalid_test_data"
        confidence = 0.88
        is_repairable = True
        root_cause = (
            f"用例「{case_name}」存在未解析的模板变量 {unresolved_vars}，"
            f"导致实际发送的请求参数无效。"
        )
        suggestion = "请检查并修复前置用例的 extract 提取规则，或替换测试数据中未定义的变量占位符。"
    elif contract_drift or (
        case_type == "positive" and status_code in {400, 422} and endpoint_info.get("known")
    ):
        category = "contract_change"
        confidence = 0.85
        is_repairable = True
        root_cause = (
            f"接口 {method} {path}（「{case_name}」）疑似发生 OpenAPI 契约漂移或缺少必填请求字段："
            f"实际返回 HTTP {status_code}；{error_msg}。"
        )
        suggestion = "请对照最新 OpenAPI Schema 同步请求体/请求参数与断言规则。"
    elif (
        case_type == "positive"
        and status_code in {200, 201}
        and any(
            isinstance(a, dict)
            and not a.get("passed")
            and str(a.get("type", "")).startswith("jsonpath_")
            for a in assertion_results
        )
    ):
        category = "outdated_case"
        confidence = 0.82
        is_repairable = True
        root_cause = (
            f"接口 {method} {path}（「{case_name}」）存在过时的断言预期："
            f"接口请求已返回 HTTP {status_code}，但 JSONPath 断言校验未通过。"
        )
        suggestion = "请根据当前接口返回结构更新过时的 JSONPath 提取路径或期望值。"
    else:
        root_cause = (
            f"用例「{case_name}」({method} {path}) 离线诊断："
            f"实际返回 HTTP {status_code}；{error_msg}。"
        )
        suggestion = "请结合接口契约核查请求参数校验、权限控制及响应 Schema 是否一致。"

    return json.dumps(
        {
            "category": category,
            "confidence": confidence,
            "is_repairable_by_case_update": is_repairable,
            "root_cause": root_cause,
            "evidence": " | ".join(part for part in evidence_parts if part),
            "suggestion": suggestion,
        },
        ensure_ascii=False,
    )


def _generate_mock_repair_patch(mock_context: dict[str, Any]) -> str:
    """离线 Mock 生成受控的增量修复补丁（支持补齐新增必填字段或修正过时 JSONPath 断言）。"""
    target_scope = str(mock_context.get("target_scope") or "case_spec")
    endpoint = mock_context.get("endpoint") or {}
    req_schema = endpoint.get("request_schema") or {}
    actual_response = mock_context.get("actual_response") or {}
    resp_json = actual_response.get("json")
    assertion_results = mock_context.get("assertion_results") or []

    if target_scope == "data_file":
        row = dict(mock_context.get("dataset_row") or {})
        body_schema = (req_schema.get("body") or {}).get("schema") or {}
        if isinstance(body_schema, dict):
            props = body_schema.get("properties") or {}
            for req_field in body_schema.get("required") or []:
                if req_field not in row and req_field in props:
                    row[req_field] = sample_valid_value(
                        props[req_field], field_name=str(req_field)
                    )
        return json.dumps(
            {
                "summary": "Mock 自动补齐 DDT 数据行缺失或非法字段",
                "dataset_row_patch": row,
            },
            ensure_ascii=False,
        )

    case_spec = dict(mock_context.get("case_spec") or {})
    request = dict(case_spec.get("request") or {})
    assertions = [dict(a) for a in (case_spec.get("assertions") or []) if isinstance(a, dict)]
    changes_desc: list[str] = []

    # 1. 补齐 OpenAPI 新增必填请求体字段
    body_schema = (req_schema.get("body") or {}).get("schema") or {}
    if isinstance(body_schema, dict) and isinstance(request.get("json_body"), dict):
        props = body_schema.get("properties") or {}
        new_body = dict(request["json_body"])
        for req_field in body_schema.get("required") or []:
            if req_field not in new_body and req_field in props:
                new_body[req_field] = sample_valid_value(
                    props[req_field], field_name=str(req_field)
                )
                changes_desc.append(f"补齐新增必填字段 '{req_field}'")
        request["json_body"] = new_body

    # 2. 补齐 OpenAPI 新增必填 query 参数
    query_params = req_schema.get("query_params") or {}
    if isinstance(query_params, dict):
        new_query = dict(request.get("query") or {})
        for qname, qmeta in query_params.items():
            if isinstance(qmeta, dict) and qmeta.get("required") and qname not in new_query:
                new_query[qname] = sample_valid_value(
                    qmeta.get("schema") or {}, field_name=str(qname)
                )
                changes_desc.append(f"补齐必填查询参数 '{qname}'")
        request["query"] = new_query

    # 3. 若接口返回 200/201 但 jsonpath_eq 过时，则按实际响应字段对齐期望值
    if isinstance(resp_json, dict):
        for ar in assertion_results:
            if not isinstance(ar, dict) or ar.get("passed"):
                continue
            atype = ar.get("type")
            target = str(ar.get("target") or "")
            if atype == "jsonpath_eq" and target.startswith("$."):
                key = target[2:]
                if key in resp_json:
                    for rule in assertions:
                        if rule.get("type") == "jsonpath_eq" and rule.get("target") == target:
                            rule["expected"] = resp_json[key]
                            changes_desc.append(
                                f"同步过时断言 {target} 预期值为 {resp_json[key]!r}"
                            )

    case_spec["request"] = request
    case_spec["assertions"] = assertions
    return json.dumps(
        {
            "summary": "；".join(changes_desc) or "根据最新契约同步请求体与断言定义",
            "patched_case": case_spec,
        },
        ensure_ascii=False,
    )


def _build_ticketing_mock_cases(
    method: str,
    path: str,
    strategies: Sequence[CaseType],
) -> list[dict[str, Any]] | None:
    """为 ticketing 工单评测靶标提供离线确定性用例模板（含 T1/T2 缺陷探测）。"""
    key = (method.upper(), path)
    templates: dict[tuple[str, str], dict[CaseType, dict[str, Any]]] = {
        ("POST", "/tickets/auth/login"): {
            "positive": {
                "name": "POST /tickets/auth/login - 正向 - 获取工单 Token",
                "case_type": "positive",
                "request": {
                    "method": "POST",
                    "path": "/tickets/auth/login",
                    "headers": {},
                    "query": {},
                    "json_body": {"username": "alice", "password": "TicketPass123!"},
                },
                "extract": [{"var_name": "ticket_token", "jsonpath": "$.data.access_token"}],
                "assertions": [{"type": "status_code", "target": "", "expected": 200}],
            },
            "negative": {
                "name": "POST /tickets/auth/login - 异常 - 错误密码拒绝登录",
                "case_type": "negative",
                "request": {
                    "method": "POST",
                    "path": "/tickets/auth/login",
                    "headers": {},
                    "query": {},
                    "json_body": {"username": "alice", "password": "wrong-password"},
                },
                "extract": [],
                "assertions": [{"type": "status_code", "target": "", "expected": 401}],
            },
        },
        ("POST", "/tickets"): {
            "boundary": {
                "name": "POST /tickets - 边界 - 非正数预计工时应拒绝",
                "case_type": "boundary",
                "request": {
                    "method": "POST",
                    "path": "/tickets",
                    "headers": {"Authorization": "Bearer {{ticket_token}}"},
                    "query": {},
                    "json_body": {
                        "title": "非正工时校验测试",
                        "priority": "medium",
                        "estimated_hours": -2,
                    },
                },
                "extract": [],
                "assertions": [{"type": "status_code", "target": "", "expected": [400, 422]}],
            },
            "security": {
                "name": "POST /tickets - 安全 - 未携带凭据禁止创建工单",
                "case_type": "security",
                "request": {
                    "method": "POST",
                    "path": "/tickets",
                    "headers": {"Authorization": ""},
                    "query": {},
                    "json_body": {
                        "title": "未授权创建工单",
                        "priority": "medium",
                        "estimated_hours": 3,
                    },
                },
                "extract": [],
                "assertions": [{"type": "status_code", "target": "", "expected": [401, 403]}],
            },
        },
        ("GET", "/tickets"): {
            "security": {
                "name": "GET /tickets - 安全 - 未携带凭据禁止查询列表",
                "case_type": "security",
                "request": {
                    "method": "GET",
                    "path": "/tickets",
                    "headers": {"Authorization": ""},
                    "query": {},
                    "json_body": None,
                },
                "extract": [],
                "assertions": [{"type": "status_code", "target": "", "expected": [401, 403]}],
            },
        },
        ("GET", "/tickets/{ticket_id}"): {
            "boundary": {
                "name": "GET /tickets/{ticket_id} - 边界 - 不存在工单ID返回404",
                "case_type": "boundary",
                "request": {
                    "method": "GET",
                    "path": "/tickets/99999",
                    "headers": {"Authorization": "Bearer {{ticket_token}}"},
                    "query": {},
                    "json_body": None,
                },
                "extract": [],
                "assertions": [{"type": "status_code", "target": "", "expected": [400, 404, 422]}],
            },
        },
        ("POST", "/tickets/{ticket_id}/transition"): {
            "negative": {
                "name": "POST /tickets/{ticket_id}/transition - 异常 - closed终态禁止回退",
                "case_type": "negative",
                "request": {
                    "method": "POST",
                    "path": "/tickets/1/transition",
                    "headers": {"Authorization": "Bearer {{ticket_token}}"},
                    "query": {},
                    "json_body": {"target_status": "in_progress"},
                },
                "extract": [],
                "assertions": [{"type": "status_code", "target": "", "expected": 409}],
            },
        },
    }
    matched = templates.get(key)
    if matched is None:
        return None
    return [dict(matched[s]) for s in strategies if s in matched]


def _build_rbac_mock_cases(
    method: str,
    path: str,
    strategies: Sequence[CaseType],
) -> list[dict[str, Any]] | None:
    """为多角色 RBAC/IDOR 评测靶标提供离线确定性用例模板（演练 auth_profiles）。"""
    key = (method.upper(), path)
    templates: dict[tuple[str, str], dict[CaseType, dict[str, Any]]] = {
        ("POST", "/workspace/auth/login"): {
            "negative": {
                "name": "POST /workspace/auth/login - 异常 - 错误凭据拒绝登录",
                "case_type": "negative",
                "auth_profile": "none",
                "request": {
                    "method": "POST",
                    "path": "/workspace/auth/login",
                    "headers": {},
                    "query": {},
                    "json_body": {"username": "member_a", "credential": "wrong-cred"},
                },
                "extract": [],
                "assertions": [{"type": "status_code", "target": "", "expected": 401}],
            },
        },
        ("POST", "/workspace/docs"): {
            "security": {
                "name": "POST /workspace/docs - 安全 - 匿名用户禁止创建文档",
                "case_type": "security",
                "auth_profile": "none",
                "request": {
                    "method": "POST",
                    "path": "/workspace/docs",
                    "headers": {},
                    "query": {},
                    "json_body": {"title": "匿名越权文档", "content": "unauth"},
                },
                "extract": [],
                "assertions": [{"type": "status_code", "target": "", "expected": [401, 403]}],
            },
        },
        ("GET", "/workspace/docs/{doc_id}"): {
            "security": {
                "name": "GET /workspace/docs/{doc_id} - 安全 - member_b 禁止越权读取文档 #1",
                "case_type": "security",
                "auth_profile": "member_b",
                "request": {
                    "method": "GET",
                    "path": "/workspace/docs/1",
                    "headers": {},
                    "query": {},
                    "json_body": None,
                },
                "extract": [],
                "assertions": [{"type": "status_code", "target": "", "expected": [403, 404]}],
            },
        },
        ("DELETE", "/workspace/audit-logs/{log_id}"): {
            "security": {
                "name": "DELETE /workspace/audit-logs/{log_id} - 安全 - member_a 禁止删除审计日志",
                "case_type": "security",
                "request": {
                    "method": "DELETE",
                    "path": "/workspace/audit-logs/1",
                    "headers": {},
                    "query": {},
                    "json_body": None,
                },
                "extract": [],
                "assertions": [{"type": "status_code", "target": "", "expected": 403}],
            },
        },
    }
    matched = templates.get(key)
    if matched is None:
        return None
    return [dict(matched[s]) for s in strategies if s in matched]


def _build_mock_flow_cases(
    endpoints: list[dict[str, Any]],
    *,
    flow_mode: str = "functional",
    include_defect_probes: bool = False,
) -> list[dict[str, Any]]:
    """Build an ordered, variable-chained sequence of mock TestCaseSpec dicts."""
    ep_keys_all = {
        (str(ep.get("method", "GET")).upper(), str(ep.get("path", "/")))
        for ep in endpoints
    }
    if ("POST", "/workspace/docs") in ep_keys_all and (
        "DELETE",
        "/workspace/audit-logs/{log_id}",
    ) in ep_keys_all:
        return [
            {
                "name": "RBAC流-1: member_a 创建私有文档",
                "case_type": "positive",
                "request": {
                    "method": "POST",
                    "path": "/workspace/docs",
                    "headers": {},
                    "query": {},
                    "json_body": {
                        "title": "私有文档_{{$random_str(6)}}",
                        "content": "owner-only",
                    },
                },
                "extract": [{"var_name": "created_doc_id", "jsonpath": "$.data.id"}],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 201},
                    {"type": "jsonpath_eq", "target": "$.data.owner", "expected": "member_a"},
                ],
            },
            {
                "name": "RBAC流-2: member_a 读取本人文档",
                "case_type": "positive",
                "request": {
                    "method": "GET",
                    "path": "/workspace/docs/{{created_doc_id}}",
                    "headers": {},
                    "query": {},
                    "json_body": None,
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 200},
                    {"type": "jsonpath_eq", "target": "$.data.owner", "expected": "member_a"},
                ],
            },
            {
                "name": "RBAC流-3: admin 角色删除预设审计日志 #2",
                "case_type": "positive",
                "auth_profile": "admin",
                "request": {
                    "method": "DELETE",
                    "path": "/workspace/audit-logs/2",
                    "headers": {},
                    "query": {},
                    "json_body": None,
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 200},
                    {"type": "jsonpath_eq", "target": "$.data.deleted_id", "expected": 2},
                ],
            },
        ]
    if ("POST", "/tickets/auth/login") in ep_keys_all and ("POST", "/tickets") in ep_keys_all:
        return [
            {
                "name": "工单流-1: 登录获取 Bearer Token",
                "case_type": "positive",
                "phase": "setup",
                "request": {
                    "method": "POST",
                    "path": "/tickets/auth/login",
                    "headers": {},
                    "query": {},
                    "json_body": {"username": "alice", "password": "TicketPass123!"},
                },
                "extract": [{"var_name": "ticket_token", "jsonpath": "$.data.access_token"}],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 200},
                    {"type": "jsonpath_exists", "target": "$.data.access_token", "expected": True},
                ],
            },
            {
                "name": "工单流-2: 创建合法工单并提取 ID",
                "case_type": "positive",
                "request": {
                    "method": "POST",
                    "path": "/tickets",
                    "headers": {"Authorization": "Bearer {{ticket_token}}"},
                    "query": {},
                    "json_body": {
                        "title": "工单流程测试_{{$random_str(6)}}",
                        "priority": "high",
                        "estimated_hours": 4,
                    },
                },
                "extract": [{"var_name": "created_ticket_id", "jsonpath": "$.data.id"}],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 201},
                    {"type": "jsonpath_eq", "target": "$.code", "expected": 0},
                ],
            },
            {
                "name": "工单流-3: 查询工单详情",
                "case_type": "positive",
                "request": {
                    "method": "GET",
                    "path": "/tickets/{{created_ticket_id}}",
                    "headers": {"Authorization": "Bearer {{ticket_token}}"},
                    "query": {},
                    "json_body": None,
                },
                "extract": [],
                "assertions": [
                    {"type": "status_code", "target": "", "expected": 200},
                    {"type": "jsonpath_eq", "target": "$.data.status", "expected": "open"},
                ],
            },
        ]
    if flow_mode == "security_idor":
        ep_keys = {
            (str(ep.get("method", "GET")).upper(), str(ep.get("path", "/")))
            for ep in endpoints
        }
        if ("POST", "/auth/register") in ep_keys and ("POST", "/auth/login") in ep_keys:
            idor_cases: list[dict[str, Any]] = [
                {
                    "name": "IDOR-1: 用户A注册账号",
                    "case_type": "positive",
                    "phase": "setup",
                    "request": {
                        "method": "POST",
                        "path": "/auth/register",
                        "headers": {},
                        "query": {},
                        "json_body": {
                            "username": "user_a_{{$random_str}}",
                            "password": "TestPass123!",
                            "email": "{{$random_email}}",
                        },
                    },
                    "extract": [
                        {"var_name": "user_a_name", "jsonpath": "$.data.username"},
                    ],
                    "assertions": [{"type": "status_code", "target": "", "expected": 201}],
                },
                {
                    "name": "IDOR-2: 用户A登录获取Token",
                    "case_type": "positive",
                    "phase": "setup",
                    "request": {
                        "method": "POST",
                        "path": "/auth/login",
                        "headers": {},
                        "query": {},
                        "json_body": {
                            "username": "{{user_a_name}}",
                            "password": "TestPass123!",
                        },
                    },
                    "extract": [
                        {"var_name": "user_a_token", "jsonpath": "$.data.access_token"},
                    ],
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                },
            ]
            if ("POST", "/orders") in ep_keys:
                idor_cases.append(
                    {
                        "name": "IDOR-3: 用户A创建私有订单",
                        "case_type": "positive",
                        "phase": "setup",
                        "request": {
                            "method": "POST",
                            "path": "/orders",
                            "headers": {"Authorization": "Bearer {{user_a_token}}"},
                            "query": {},
                            "json_body": {"product_id": 1, "quantity": 1},
                        },
                        "extract": [
                            {"var_name": "user_a_order_id", "jsonpath": "$.data.id"},
                        ],
                        "assertions": [{"type": "status_code", "target": "", "expected": 201}],
                    }
                )
            idor_cases.extend(
                [
                    {
                        "name": "IDOR-4: 用户B注册账号",
                        "case_type": "positive",
                        "phase": "setup",
                        "request": {
                            "method": "POST",
                            "path": "/auth/register",
                            "headers": {},
                            "query": {},
                            "json_body": {
                                "username": "user_b_{{$random_str}}",
                                "password": "TestPass123!",
                                "email": "{{$random_email}}",
                            },
                        },
                        "extract": [
                            {"var_name": "user_b_name", "jsonpath": "$.data.username"},
                        ],
                        "assertions": [{"type": "status_code", "target": "", "expected": 201}],
                    },
                    {
                        "name": "IDOR-5: 用户B登录获取Token",
                        "case_type": "positive",
                        "phase": "setup",
                        "request": {
                            "method": "POST",
                            "path": "/auth/login",
                            "headers": {},
                            "query": {},
                            "json_body": {
                                "username": "{{user_b_name}}",
                                "password": "TestPass123!",
                            },
                        },
                        "extract": [
                            {"var_name": "user_b_token", "jsonpath": "$.data.access_token"},
                        ],
                        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                    },
                ]
            )
            target_idor_path = (
                "/orders/{{user_a_order_id}}"
                if ("GET", "/orders/{order_id}") in ep_keys and ("POST", "/orders") in ep_keys
                else ("/orders/1" if ("GET", "/orders/{order_id}") in ep_keys else "/orders")
            )
            idor_cases.append(
                {
                    "name": "IDOR-6: 用户B越权访问用户A订单资源应被拒绝",
                    "case_type": "security",
                    "phase": "main",
                    "request": {
                        "method": "GET",
                        "path": target_idor_path,
                        "headers": {"Authorization": "Bearer {{user_b_token}}"},
                        "query": {},
                        "json_body": None,
                    },
                    "extract": [],
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": [403, 404]},
                    ],
                }
            )
            return idor_cases

    flow_cases: list[dict[str, Any]] = []
    extracted_vars: list[str] = []

    for idx, ep in enumerate(endpoints, start=1):
        method = str(ep.get("method", "GET")).upper()
        path = str(ep.get("path", "/"))
        request_schema = dict(ep.get("request_schema") or {})
        response_schema = dict(ep.get("response_schema") or {})

        target_cases = _build_target_app_mock_cases(method, path, ["positive"])
        if target_cases is not None:
            case = dict(target_cases[0])
            flow_cases.append(case)
            for ext in case.get("extract") or []:
                if isinstance(ext, dict) and isinstance(ext.get("var_name"), str):
                    extracted_vars.append(ext["var_name"])
            continue

        generic = _build_generic_mock_cases(
            method,
            path,
            request_schema,
            response_schema,
            ["positive"],
        )[0]
        req = dict(generic["request"])
        path_params = request_schema.get("path_params") or {}
        if path_params and extracted_vars:
            first_param = next(iter(path_params))
            req["path"] = path.replace(f"{{{first_param}}}", f"{{{{{extracted_vars[-1]}}}}}")
        generic["request"] = req
        generic["name"] = f"步骤 {idx}: {method} {path} - 正向请求"

        resp_props = (
            (response_schema.get("schema") or {}).get("properties")
            if isinstance(response_schema.get("schema"), dict)
            else None
        )
        if isinstance(resp_props, dict):
            if "id" in resp_props:
                var_name = f"step_{idx}_id"
                generic["extract"] = [{"var_name": var_name, "jsonpath": "$.id"}]
                extracted_vars.append(var_name)
            elif "data" in resp_props:
                var_name = f"step_{idx}_id"
                generic["extract"] = [{"var_name": var_name, "jsonpath": "$.data.id"}]
                extracted_vars.append(var_name)
        flow_cases.append(generic)

    if include_defect_probes:
        probe_strategies_by_key: dict[tuple[str, str], list[CaseType]] = {
            ("POST", "/orders"): ["boundary", "negative"],
            ("GET", "/orders"): ["security"],
        }
        seen_probes: set[tuple[str, str]] = set()
        for ep in endpoints:
            method = str(ep.get("method", "GET")).upper()
            path = str(ep.get("path", "/"))
            key = (method, path)
            if key in seen_probes:
                continue
            seen_probes.add(key)
            if key in probe_strategies_by_key:
                probes = _build_target_app_mock_cases(method, path, probe_strategies_by_key[key])
                if probes:
                    flow_cases.extend(probes)

    if flow_mode == "resilience":
        # Add idempotency replay probe for the primary mutating or query step before teardown
        replay_source = next(
            (
                c
                for c in flow_cases
                if isinstance(c.get("request"), dict)
                and str(c["request"].get("method", "")).upper() in {"POST", "PUT", "PATCH", "GET"}
            ),
            None,
        )
        if replay_source is not None:
            src_req = dict(replay_source["request"])
            src_method = str(src_req.get("method", "GET")).upper()
            base_ok = 201 if src_method == "POST" else 200
            rep_seq: list[Any] = (
                [base_ok, base_ok]
                if src_method in {"GET", "HEAD", "OPTIONS"}
                else [base_ok, [base_ok, 400, 409, 422]]
            )
            src_req["repeat"] = 2
            src_req["repeat_rerender"] = False
            flow_cases.append(
                {
                    "name": f"Resilience: {src_method} {src_req.get('path', '/')} - 幂等重放校验",
                    "case_type": "idempotency",
                    "phase": "main",
                    "coverage_points": ["idempotency:replay"],
                    "request": src_req,
                    "extract": [],
                    "assertions": [
                        {"type": "repeat_statuses_eq", "target": "", "expected": rep_seq},
                    ],
                }
            )
        for ep in endpoints:
            method = str(ep.get("method", "GET")).upper()
            path = str(ep.get("path", "/"))
            if method == "DELETE":
                target_path = path
                if "{" in path and extracted_vars:
                    param_match = re.search(r"\{([^{}]+)\}", path)
                    if param_match:
                        target_path = path.replace(
                            f"{{{param_match.group(1)}}}",
                            f"{{{{{extracted_vars[-1]}}}}}",
                        )
                flow_cases.append(
                    {
                        "name": f"Teardown: {method} {path} - 清理测试资源",
                        "case_type": "positive",
                        "phase": "teardown",
                        "request": {
                            "method": "DELETE",
                            "path": target_path,
                            "headers": {"Authorization": "Bearer {{auth_token}}"}
                            if (ep.get("request_schema") or {}).get("security")
                            else {},
                            "query": {},
                            "json_body": None,
                        },
                        "extract": [],
                        "assertions": [
                            {"type": "status_code", "target": "", "expected": [200, 204, 404]},
                        ],
                    }
                )
                break

    return flow_cases


def _enrich_mock_eight_elements(
    cases: list[dict[str, Any]],
    *,
    tags: Sequence[str] | None = None,
) -> list[dict[str, Any]]:
    """Ensure every offline mock case includes complete 8 QA elements via TestCaseSpec."""
    enriched: list[dict[str, Any]] = []
    for idx, raw in enumerate(cases, start=1):
        item = dict(raw)
        raw_req = item.get("request")
        req: dict[str, Any] = raw_req if isinstance(raw_req, dict) else {}
        req_path = str(req.get("path", "/"))
        if not item.get("module"):
            item["module"] = infer_module_from_path(req_path, tags)
        if not item.get("case_code"):
            mod_slug = re.sub(r"[^A-Za-z0-9]+", "_", str(item["module"]).upper()).strip("_")
            item["case_code"] = f"TC_{mod_slug[:12] or 'API'}_{idx:03d}"
        spec = TestCaseSpec.model_validate(item)
        enriched.append(spec.model_dump())
    return enriched


def generate_mock_completion(
    messages: list[dict[str, str]],
    resolved: Any,
    *,
    mock_context: dict[str, Any] | None = None,
) -> str:
    """Produce a deterministic offline response for mock mode (zero network calls)."""
    _ = resolved
    if mock_context and mock_context.get("task") == "diagnose_case":
        return _generate_mock_diagnosis(mock_context)

    if mock_context and mock_context.get("task") == "repair_case":
        return _generate_mock_repair_patch(mock_context)

    if mock_context and mock_context.get("task") == "generate_flow":
        endpoints = list(mock_context.get("endpoints") or [])
        include_probes = bool(mock_context.get("include_defect_probes", False))
        flow_mode = str(mock_context.get("flow_mode") or "functional")
        flow_cases = _build_mock_flow_cases(
            endpoints,
            flow_mode=flow_mode,
            include_defect_probes=include_probes,
        )
        raw_flow_max = mock_context.get("max_cases")
        if isinstance(raw_flow_max, int) and raw_flow_max > 0 and len(flow_cases) > raw_flow_max:
            flow_cases = flow_cases[:raw_flow_max]
        return json.dumps(
            {"cases": _enrich_mock_eight_elements(flow_cases)},
            ensure_ascii=False,
        )

    endpoint_tags: Sequence[str] | None = None
    coverage_level = "standard"
    requested_max_cases: int | None = None
    load_profile: dict[str, Any] | None = None
    business_rules: list[str] = []
    role_matrix: list[str] = []
    if mock_context and mock_context.get("task") == "generate_cases":
        endpoint_info = mock_context.get("endpoint") or {}
        method = str(endpoint_info.get("method", "GET")).upper()
        path = str(endpoint_info.get("path", "/"))
        raw_tags = endpoint_info.get("tags")
        endpoint_tags = raw_tags if isinstance(raw_tags, list) else None
        request_schema = dict(endpoint_info.get("request_schema") or {})
        response_schema = dict(endpoint_info.get("response_schema") or {})
        coverage_level = str(mock_context.get("coverage_level") or "standard")
        raw_mc = mock_context.get("max_cases")
        if isinstance(raw_mc, int) and raw_mc > 0:
            requested_max_cases = raw_mc
        raw_lp = mock_context.get("load_profile")
        load_profile = dict(raw_lp) if isinstance(raw_lp, dict) else None
        business_rules = [
            str(r) for r in (mock_context.get("business_rules") or []) if str(r).strip()
        ]
        role_matrix = [
            str(r) for r in (mock_context.get("role_matrix") or []) if str(r).strip()
        ]
        raw_strategies = mock_context.get("strategies") or [
            "positive",
            "boundary",
            "negative",
            "security",
        ]
        strategies: list[CaseType] = [
            cast(CaseType, s)
            for s in raw_strategies
            if s in {"positive", "boundary", "negative", "security", "performance", "idempotency"}
        ]
    else:
        method, path, strategies = _parse_context_from_messages(messages)
        request_schema = {}
        response_schema = {}

    cases = _build_target_app_mock_cases(method, path, strategies)
    if cases is None:
        cases = _build_ticketing_mock_cases(method, path, strategies)
    if cases is None:
        cases = _build_rbac_mock_cases(method, path, strategies)
    if cases is None:
        cases = _build_generic_mock_cases(
            method,
            path,
            request_schema,
            response_schema,
            strategies,
            coverage_level=coverage_level,
            load_profile=load_profile,
        )
    else:
        cases = list(cases)
        # Supplement target_app templates with generic performance/idempotency cases when requested
        extra_strats = [s for s in strategies if s in {"performance", "idempotency"}]
        if extra_strats:
            cases.extend(
                _build_generic_mock_cases(
                    method,
                    path,
                    request_schema,
                    response_schema,
                    extra_strats,
                    coverage_level=coverage_level,
                    load_profile=load_profile,
                )
            )
        if (
            coverage_level == "exhaustive"
            and "security" in strategies
            and request_schema.get("security")
        ):
            cases.append(
                {
                    "name": f"{method} {path} - 安全 - 篡改Invalid Token拦截",
                    "case_type": "security",
                    "coverage_points": ["security:invalid_token"],
                    "request": {
                        "method": method,
                        "path": path.replace("{order_id}", "1"),
                        "headers": {"Authorization": "Bearer invalid.tampered.token"},
                        "query": {},
                        "json_body": {"product_id": 1, "quantity": 1} if method == "POST" else None,
                    },
                    "extract": [],
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": [401, 403]},
                    ],
                }
            )

    if business_rules or role_matrix:
        template_req = dict(cases[0]["request"]) if cases else {
            "method": method,
            "path": path,
            "headers": {},
            "query": {},
            "json_body": None,
        }
        ok_code = extract_primary_2xx_status(method, response_schema)
        for idx, rule_text in enumerate(business_rules, start=1):
            cases.append(
                {
                    "name": f"{method} {path} - 业务规则#{idx}: {rule_text[:36]}",
                    "case_type": "negative",
                    "coverage_points": [f"business:rule_{idx}"],
                    "request": dict(template_req),
                    "extract": [],
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": [ok_code, 400, 409, 422]},
                    ],
                }
            )
        if role_matrix:
            rbac_req = dict(template_req)
            rbac_headers = dict(rbac_req.get("headers") or {})
            rbac_headers["Authorization"] = "Bearer {{low_privilege_token}}"
            rbac_req["headers"] = rbac_headers
            cases.append(
                {
                    "name": f"{method} {path} - 安全 - 垂直越权RBAC ({role_matrix[0][:24]})",
                    "case_type": "security",
                    "coverage_points": ["security:vertical_rbac"],
                    "request": rbac_req,
                    "extract": [],
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": [401, 403]},
                    ],
                }
            )

    effective_cap = requested_max_cases
    if effective_cap is None and coverage_level == "fast":
        effective_cap = min(8, max(4, len(strategies) * 2))
    if effective_cap is not None and effective_cap > 0 and len(cases) > effective_cap:
        cases = cases[:effective_cap]

    return json.dumps(
        {"cases": _enrich_mock_eight_elements(cases, tags=endpoint_tags)},
        ensure_ascii=False,
    )
