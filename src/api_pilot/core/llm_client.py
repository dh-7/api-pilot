"""Unified LLM client abstraction supporting mock and OpenAI-compatible modes (ADR-004, ADR-008)."""

from __future__ import annotations

import inspect
import json
import re
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Any, Literal, cast

from openai import AsyncOpenAI
from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.core.config import Settings, get_settings
from api_pilot.models import LLMConfig
from api_pilot.schemas.test_case import CaseType, TestCaseSpec, infer_module_from_path

ConfigSource = Literal["explicit", "db_default", "env_fallback"]

ChatTransport = Callable[
    [list[dict[str, str]], "ResolvedLLMConfig"],
    Awaitable[str] | str,
]
MockHandler = Callable[
    [list[dict[str, str]], "ResolvedLLMConfig", dict[str, Any] | None],
    Awaitable[str] | str,
]
AsyncClientFactory = Callable[["ResolvedLLMConfig"], Any]

_ENDPOINT_LINE_RE = re.compile(
    r"(?:^|\n)\s*-\s*Method:\s*(?P<method>[A-Za-z]+)\s*\n\s*-\s*Path:\s*(?P<path>\S+)",
    re.MULTILINE,
)
_STRATEGIES_LINE_RE = re.compile(r"(?:^|\n)\s*-\s*Strategies:\s*(?P<strategies>[^\n]+)")


class LLMClientError(RuntimeError):
    """Base error raised by LLM client operations."""


class LLMConfigNotFoundError(LLMClientError):
    """Raised when an explicitly requested llm_config_id does not exist."""


class LLMInvocationError(LLMClientError):
    """Raised when an upstream LLM call fails, times out, or returns an invalid payload."""


@dataclass(slots=True, frozen=True)
class ResolvedLLMConfig:
    """Effective LLM connection configuration resolved from explicit ID, DB default, or .env."""

    config_id: int | None
    name: str
    provider: str
    base_url: str
    api_key: str
    model: str
    timeout_seconds: int
    source: ConfigSource


@dataclass(slots=True, frozen=True)
class LLMCompletionResult:
    """Normalized completion response paired with resolved config metadata."""

    content: str
    config: ResolvedLLMConfig
    mode: str


def resolve_llm_config(
    db: Session,
    *,
    llm_config_id: int | None = None,
    settings: Settings | None = None,
) -> ResolvedLLMConfig:
    """Resolve LLM config using priority: explicit ID > DB default > Settings (.env)."""
    active_settings = settings or get_settings()

    if llm_config_id is not None:
        cfg = db.get(LLMConfig, llm_config_id)
        if cfg is None:
            raise LLMConfigNotFoundError(f"LLM config {llm_config_id} not found")
        return ResolvedLLMConfig(
            config_id=cfg.id,
            name=cfg.name,
            provider=cfg.provider,
            base_url=cfg.base_url,
            api_key=cfg.api_key,
            model=cfg.model,
            timeout_seconds=active_settings.llm_timeout_seconds,
            source="explicit",
        )

    default_cfg = db.scalars(
        select(LLMConfig).where(LLMConfig.is_default.is_(True)).order_by(LLMConfig.id.desc())
    ).first()
    if default_cfg is not None:
        return ResolvedLLMConfig(
            config_id=default_cfg.id,
            name=default_cfg.name,
            provider=default_cfg.provider,
            base_url=default_cfg.base_url,
            api_key=default_cfg.api_key,
            model=default_cfg.model,
            timeout_seconds=active_settings.llm_timeout_seconds,
            source="db_default",
        )

    return ResolvedLLMConfig(
        config_id=None,
        name="env-default",
        provider=active_settings.llm_provider,
        base_url=active_settings.llm_base_url,
        api_key=active_settings.llm_api_key,
        model=active_settings.llm_model,
        timeout_seconds=active_settings.llm_timeout_seconds,
        source="env_fallback",
    )


def _sample_value_from_schema(schema: Any, *, field_name: str = "") -> Any:
    """Synthesize a deterministic JSON value from a JSON Schema fragment."""
    if not isinstance(schema, dict):
        return "sample"

    if "example" in schema:
        return schema["example"]
    if "default" in schema:
        return schema["default"]
    if isinstance(schema.get("enum"), list) and schema["enum"]:
        return schema["enum"][0]

    for composite_key in ("anyOf", "oneOf"):
        variants = schema.get(composite_key)
        if isinstance(variants, list):
            non_null = [v for v in variants if isinstance(v, dict) and v.get("type") != "null"]
            if non_null:
                return _sample_value_from_schema(non_null[0], field_name=field_name)

    schema_type = schema.get("type")
    if isinstance(schema_type, list):
        non_null_types = [t for t in schema_type if t != "null"]
        schema_type = non_null_types[0] if non_null_types else "string"

    lowered_name = field_name.lower()
    if schema_type == "integer":
        minimum = schema.get("minimum")
        if isinstance(minimum, (int, float)):
            return max(1, int(minimum))
        return 1
    if schema_type == "number":
        minimum = schema.get("minimum")
        if isinstance(minimum, (int, float)):
            return max(1.0, float(minimum))
        return 10.5
    if schema_type == "boolean":
        return True
    if schema_type == "array":
        item_schema = schema.get("items")
        return [_sample_value_from_schema(item_schema, field_name=field_name)]
    if schema_type == "object" or isinstance(schema.get("properties"), dict):
        props = schema.get("properties")
        if not isinstance(props, dict):
            return {}
        return {
            str(key): _sample_value_from_schema(prop_schema, field_name=str(key))
            for key, prop_schema in props.items()
        }

    fmt = str(schema.get("format", "")).lower()
    if fmt == "email" or "email" in lowered_name:
        return "{{$random_email}}"
    if "phone" in lowered_name:
        return "{{$random_phone}}"
    if fmt == "uuid":
        return "123e4567-e89b-12d3-a456-426614174000"
    if fmt == "date-time":
        return "2026-01-01T00:00:00Z"
    if "password" in lowered_name:
        return "TestPass123!"
    if "username" in lowered_name:
        return "user_{{$random_str}}"

    min_len = int(schema.get("minLength", 1) or 1)
    base = f"{field_name or 'val'}_{{$random_str}}"
    if len(base) < min_len:
        return "a" * min_len
    return base


def _expected_2xx_status(method: str, response_schema: dict[str, Any]) -> int:
    raw_code = str(response_schema.get("status_code", "")).strip()
    if raw_code.isdigit() and 200 <= int(raw_code) < 300:
        return int(raw_code)
    return 201 if method == "POST" else 200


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
        sample = _sample_value_from_schema(param_schema, field_name=str(param_name))
        positive_path = positive_path.replace(f"{{{param_name}}}", str(sample))

    positive_headers = {
        str(name): str(
            _sample_value_from_schema(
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
        str(name): _sample_value_from_schema(
            meta.get("schema", {}) if isinstance(meta, dict) else {},
            field_name=str(name),
        )
        for name, meta in query_params.items()
    }
    positive_body = (
        _sample_value_from_schema(body_schema)
        if isinstance(body_schema, dict) and body_schema
        else None
    )
    expected_ok = _expected_2xx_status(upper_method, response_schema)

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

    if coverage_level == "exhaustive" and "negative" in strategies:
        documented_errors = [
            int(c)
            for c in (response_schema.get("error_codes") or [])
            if str(c).isdigit() and int(c) >= 400
        ]
        covered_codes = set()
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
        allowed: set[str] = {"positive", "boundary", "negative", "security"}
        parsed_strats = [
            cast(CaseType, item.strip().strip("\"'[]"))
            for item in strat_match.group("strategies").split(",")
            if item.strip().strip("\"'[]") in allowed
        ]
        if parsed_strats:
            strategies = parsed_strats

    return method, path, strategies


def _generate_mock_diagnosis(mock_context: dict[str, Any]) -> str:
    """Deterministic offline diagnosis response for T06 failure root-cause analysis."""
    case_name = str(mock_context.get("case_name", "unknown case"))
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

    if case_status == "error" or "HTTP request failed" in error_msg:
        root_cause = (
            f"Request execution error for '{case_name}' ({method} {path}): "
            f"HTTP {status_code}; {error_msg}."
        )
        suggestion = (
            "Verify target service availability, environment base_url, "
            "network connectivity, and request timeout settings."
        )
    elif (
        method == "POST"
        and path.rstrip("/").endswith("/orders")
        and isinstance(quantity, (int, float))
        and not isinstance(quantity, bool)
        and quantity <= 0
        and status_code == 201
    ):
        root_cause = (
            f"Missing input validation on {method} {path} ('{case_name}'): "
            f"received HTTP {status_code} and created an order with non-positive "
            f"quantity={quantity} instead of rejecting it with 400/422."
        )
        evidence_parts.append(f"actual_request.json_body.quantity={quantity}, HTTP {status_code}")
        suggestion = (
            "Add validation enforcing quantity > 0 (e.g., Pydantic Field(gt=0) or "
            "explicit check returning HTTP 400/422) before creating the order."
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
        root_cause = (
            f"Missing inventory sufficiency check on {method} {path} ('{case_name}'): "
            f"received HTTP {status_code}; requested quantity={quantity} exceeded "
            f"available stock (remaining_stock={remaining_stock}), causing overselling."
        )
        evidence_parts.append(
            f"quantity={quantity}, remaining_stock={remaining_stock}, HTTP {status_code}"
        )
        suggestion = (
            "Check payload.quantity <= product.stock inside an atomic lock/transaction "
            "and return HTTP 400/409 when stock is insufficient."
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
        root_cause = (
            f"Broken horizontal authorization (IDOR) on {method} {path} ('{case_name}'): "
            f"received HTTP {status_code} instead of 403/404, exposing order data "
            f"without verifying resource ownership against current_user."
        )
        evidence_parts.append(
            f"query={json.dumps(req_query, ensure_ascii=False)}, HTTP {status_code}"
        )
        suggestion = (
            "Enforce ownership verification (user_id == current_user.id / "
            "order.user_id == current_user.id) and return HTTP 403 or 404 on mismatch."
        )
    else:
        root_cause = (
            f"Mock diagnosis for '{case_name}' ({method} {path}): "
            f"received HTTP {status_code}; {error_msg}."
        )
        suggestion = "Verify request validation, authorization checks, and response schema."

    return json.dumps(
        {
            "root_cause": root_cause,
            "evidence": " | ".join(part for part in evidence_parts if part),
            "suggestion": suggestion,
        },
        ensure_ascii=False,
    )


def _build_mock_flow_cases(
    endpoints: list[dict[str, Any]],
    *,
    flow_mode: str = "functional",
    include_defect_probes: bool = False,
) -> list[dict[str, Any]]:
    """Build an ordered, variable-chained sequence of mock TestCaseSpec dicts."""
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
    resolved: ResolvedLLMConfig,
    *,
    mock_context: dict[str, Any] | None = None,
) -> str:
    """Produce a deterministic offline response for mock mode (zero network calls)."""
    _ = resolved
    if mock_context and mock_context.get("task") == "diagnose_case":
        return _generate_mock_diagnosis(mock_context)

    if mock_context and mock_context.get("task") == "generate_flow":
        endpoints = list(mock_context.get("endpoints") or [])
        include_probes = bool(mock_context.get("include_defect_probes", False))
        flow_mode = str(mock_context.get("flow_mode") or "functional")
        flow_cases = _build_mock_flow_cases(
            endpoints,
            flow_mode=flow_mode,
            include_defect_probes=include_probes,
        )
        return json.dumps(
            {"cases": _enrich_mock_eight_elements(flow_cases)},
            ensure_ascii=False,
        )

    endpoint_tags: Sequence[str] | None = None
    coverage_level = "standard"
    if mock_context and mock_context.get("task") == "generate_cases":
        endpoint_info = mock_context.get("endpoint") or {}
        method = str(endpoint_info.get("method", "GET")).upper()
        path = str(endpoint_info.get("path", "/"))
        raw_tags = endpoint_info.get("tags")
        endpoint_tags = raw_tags if isinstance(raw_tags, list) else None
        request_schema = dict(endpoint_info.get("request_schema") or {})
        response_schema = dict(endpoint_info.get("response_schema") or {})
        coverage_level = str(mock_context.get("coverage_level") or "standard")
        raw_strategies = mock_context.get("strategies") or [
            "positive",
            "boundary",
            "negative",
            "security",
        ]
        strategies: list[CaseType] = [
            cast(CaseType, s)
            for s in raw_strategies
            if s in {"positive", "boundary", "negative", "security"}
        ]
    else:
        method, path, strategies = _parse_context_from_messages(messages)
        request_schema = {}
        response_schema = {}

    cases = _build_target_app_mock_cases(method, path, strategies)
    if cases is None:
        cases = _build_generic_mock_cases(
            method,
            path,
            request_schema,
            response_schema,
            strategies,
            coverage_level=coverage_level,
        )
    elif (
        coverage_level == "exhaustive"
        and "security" in strategies
        and request_schema.get("security")
    ):
        cases = list(cases)
        cases.append(
            {
                "name": f"{method} {path} - 安全 - 篡改Invalid Token拦截",
                "case_type": "security",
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

    return json.dumps(
        {"cases": _enrich_mock_eight_elements(cases, tags=endpoint_tags)},
        ensure_ascii=False,
    )


class LLMClient:
    """Unified async LLM client supporting mock and OpenAI-compatible backends."""

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        transport: ChatTransport | None = None,
        mock_handler: MockHandler | None = None,
        client_factory: AsyncClientFactory | None = None,
    ) -> None:
        self._settings = settings
        self._transport = transport
        self._mock_handler = mock_handler
        self._client_factory = client_factory

    @property
    def has_custom_transport(self) -> bool:
        """Return True when a custom in-memory transport hook is injected."""
        return self._transport is not None

    async def chat_completion(
        self,
        db: Session,
        messages: list[dict[str, str]],
        *,
        llm_config_id: int | None = None,
        temperature: float = 0.2,
        max_tokens: int | None = None,
        mock_context: dict[str, Any] | None = None,
    ) -> LLMCompletionResult:
        """Execute a chat completion using resolved DB/.env config and configured mode."""
        active_settings = self._settings or get_settings()
        resolved = resolve_llm_config(
            db,
            llm_config_id=llm_config_id,
            settings=active_settings,
        )
        return await self.complete_with_config(
            resolved,
            messages,
            temperature=temperature,
            max_tokens=max_tokens,
            mock_context=mock_context,
        )

    async def complete_with_config(
        self,
        resolved: ResolvedLLMConfig,
        messages: list[dict[str, str]],
        *,
        temperature: float = 0.2,
        max_tokens: int | None = None,
        mock_context: dict[str, Any] | None = None,
    ) -> LLMCompletionResult:
        """Execute a chat completion with an already-resolved LLM config (DB-free)."""
        active_settings = self._settings or get_settings()

        if self._transport is not None:
            raw_reply = self._transport(messages, resolved)
            content = await raw_reply if inspect.isawaitable(raw_reply) else raw_reply
            if not isinstance(content, str) or not content.strip():
                raise LLMInvocationError("Custom LLM transport returned empty content")
            return LLMCompletionResult(
                content=content,
                config=resolved,
                mode=active_settings.llm_mode,
            )

        if active_settings.llm_mode == "mock":
            if self._mock_handler is not None:
                raw_mock = self._mock_handler(messages, resolved, mock_context)
                content = await raw_mock if inspect.isawaitable(raw_mock) else raw_mock
            else:
                content = generate_mock_completion(
                    messages,
                    resolved,
                    mock_context=mock_context,
                )
            if not isinstance(content, str) or not content.strip():
                raise LLMInvocationError("Mock LLM handler returned empty content")
            return LLMCompletionResult(
                content=content,
                config=resolved,
                mode="mock",
            )

        if active_settings.llm_mode != "openai_compatible":
            raise LLMInvocationError(f"Unsupported llm_mode: {active_settings.llm_mode}")

        content = await self._call_openai_compatible(
            resolved,
            messages,
            temperature=temperature,
            max_tokens=max_tokens,
        )
        return LLMCompletionResult(
            content=content,
            config=resolved,
            mode="openai_compatible",
        )

    async def _call_openai_compatible(
        self,
        resolved: ResolvedLLMConfig,
        messages: list[dict[str, str]],
        *,
        temperature: float,
        max_tokens: int | None,
    ) -> str:
        created_client = False
        if self._client_factory is not None:
            client = self._client_factory(resolved)
        else:
            client = AsyncOpenAI(
                api_key=resolved.api_key,
                base_url=resolved.base_url,
                timeout=resolved.timeout_seconds,
            )
            created_client = True

        kwargs: dict[str, Any] = {
            "model": resolved.model,
            "messages": messages,
            "temperature": temperature,
        }
        if max_tokens is not None:
            kwargs["max_tokens"] = max_tokens

        try:
            response = await client.chat.completions.create(**kwargs)
        except Exception as exc:
            raise LLMInvocationError(
                f"LLM completion failed ({resolved.provider}/{resolved.model}): {exc}"
            ) from exc
        finally:
            if created_client and hasattr(client, "close") and callable(client.close):
                close_res = client.close()
                if inspect.isawaitable(close_res):
                    await close_res

        choices = getattr(response, "choices", None)
        if not choices:
            raise LLMInvocationError(
                f"LLM completion returned no choices ({resolved.provider}/{resolved.model})"
            )
        message = getattr(choices[0], "message", None)
        content = getattr(message, "content", None)
        if not isinstance(content, str) or not content.strip():
            raise LLMInvocationError(
                f"LLM completion returned empty content ({resolved.provider}/{resolved.model})"
            )
        return content
