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
_ALLOWED_STRATS = frozenset(
    {"positive", "boundary", "negative", "security", "performance", "idempotency"}
)
_AUTH_HDR = {"Authorization": "Bearer {{auth_token}}"}
_TICKET_HDR = {"Authorization": "Bearer {{ticket_token}}"}
_EMPTY_AUTH = {"Authorization": ""}
_OK_200 = ("status_code", "", 200)
_CODE_0 = ("jsonpath_eq", "$.code", 0)
_RT_2S = ("response_time_lt", "", 2000)


def _a(rule_type: str, target: str = "", expected: Any = None) -> dict[str, Any]:
    return {"type": rule_type, "target": target, "expected": expected}


def _e(var_name: str, jsonpath: str) -> dict[str, str]:
    return {"var_name": var_name, "jsonpath": jsonpath}


def _req(
    method: str,
    path: str,
    headers: dict[str, Any] | None = None,
    query: dict[str, Any] | None = None,
    body: Any = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "method": method, "path": path,
        "headers": dict(headers) if headers else {},
        "query": dict(query) if query else {},
        "json_body": body,
    }
    if extra:
        out.update(extra)
    return out


def _c(
    name: str,
    case_type: str,
    method: str,
    path: str,
    assertions: Sequence[tuple[str, str, Any] | int | list[int]],
    headers: dict[str, Any] | None = None,
    query: dict[str, Any] | None = None,
    body: Any = None,
    extract: Sequence[tuple[str, str]] = (),
    coverage_points: Sequence[str] | None = None,
    phase: str | None = None,
    auth_profile: str | None = None,
    load_profile: dict[str, Any] | None = None,
    req_extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    # 断言支持简写：int/list[int] 等价于 status_code 断言，三元组直接展开为 dict。
    item: dict[str, Any] = {"name": name, "case_type": case_type}
    for k, v in (
        ("phase", phase),
        ("auth_profile", auth_profile),
        ("coverage_points", list(coverage_points) if coverage_points is not None else None),
        ("load_profile", load_profile),
    ):
        if v is not None:
            item[k] = v
    item["request"] = _req(method, path, headers, query, body, req_extra)
    item["extract"] = [_e(k, p) for k, p in extract]
    item["assertions"] = [
        _a("status_code", "", r) if isinstance(r, (int, list)) else _a(*r) for r in assertions
    ]
    return item


def _row_to_case(row: tuple[Any, ...]) -> dict[str, Any]:
    # 紧凑用例行: (name, case_type, method, path, assertions, opts_dict?)
    opts = row[5] if len(row) > 5 else {}
    return _c(row[0], row[1], row[2], row[3], row[4], **opts)


def _lookup_table(
    table: dict[tuple[str, str], dict[CaseType, tuple[Any, ...]]],
    method: str,
    path: str,
    strategies: Sequence[CaseType],
) -> list[dict[str, Any]] | None:
    by_s = table.get((method.upper(), path))
    if by_s is None:
        return None
    return [_row_to_case(by_s[s]) for s in strategies if s in by_s]


_REG_BODY = {
    "username": "user_{{$random_str}}", "password": "TestPass123!", "email": "{{$random_email}}"
}
_TARGET_APP_TABLE: dict[tuple[str, str], dict[CaseType, tuple[Any, ...]]] = {
    ("GET", "/health"): {
        "positive": (
            "GET /health - 正向 - 服务健康检查", "positive", "GET", "/health",
            [_OK_200, _CODE_0, ("jsonpath_eq", "$.data.status", "ok")],
        ),
        "boundary": (
            "GET /health - 边界 - 冗余查询参数容错", "boundary", "GET", "/health",
            [_OK_200, _RT_2S], {"query": {"probe": ""}},
        ),
        "negative": ("GET /health - 异常 - 不支持POST方法", "negative", "POST", "/health", [405]),
        "security": (
            "GET /health - 安全 - 非法Bearer头不影响公开健康接口", "security", "GET", "/health",
            [_OK_200, ("jsonpath_exists", "$.data.product_count", True)],
            {"headers": {"Authorization": "Bearer invalid.jwt.token"}},
        ),
    },
    ("POST", "/auth/register"): {
        "positive": (
            "POST /auth/register - 正向 - 正常注册用户", "positive", "POST", "/auth/register",
            [201, _CODE_0, ("jsonpath_exists", "$.data.id", True)],
            {"body": _REG_BODY, "extract": [
                ("registered_username", "$.data.username"), ("user_id", "$.data.id")
            ]},
        ),
        "boundary": (
            "POST /auth/register - 边界 - 用户名长度低于最小限制", "boundary",
            "POST", "/auth/register", [422],
            {"body": {"username": "ab", "password": "TestPass123!", "email": "{{$random_email}}"}},
        ),
        "negative": (
            "POST /auth/register - 异常 - 缺少必填邮箱字段", "negative",
            "POST", "/auth/register", [422],
            {"body": {"username": "user_{{$random_str}}", "password": "TestPass123!"}},
        ),
        "security": (
            "POST /auth/register - 安全 - 空密码拒绝注册", "security",
            "POST", "/auth/register", [[400, 422]],
            {"body": {
                "username": "sec_{{$random_str}}", "password": "", "email": "{{$random_email}}"
            }},
        ),
    },
    ("POST", "/auth/login"): {
        "positive": (
            "POST /auth/login - 正向 - 登录签发JWT", "positive", "POST", "/auth/login",
            [_OK_200, _CODE_0, ("jsonpath_exists", "$.data.access_token", True)],
            {"body": {"username": "{{registered_username}}", "password": "TestPass123!"},
             "extract": [("auth_token", "$.data.access_token")]},
        ),
        "boundary": (
            "POST /auth/login - 边界 - 空密码校验失败", "boundary", "POST", "/auth/login", [422],
            {"body": {"username": "nobody", "password": ""}},
        ),
        "negative": (
            "POST /auth/login - 异常 - 错误密码拒绝登录", "negative", "POST", "/auth/login", [401],
            {"body": {"username": "nonexistent_user", "password": "wrong-password"}},
        ),
        "security": (
            "POST /auth/login - 安全 - SQL注入载荷认证拦截", "security",
            "POST", "/auth/login", [401],
            {"body": {"username": "' OR '1'='1", "password": "' OR '1'='1"}},
        ),
    },
    ("GET", "/products"): {
        "positive": (
            "GET /products - 正向 - 获取商品列表并提取商品ID", "positive", "GET", "/products",
            [_OK_200, _CODE_0, ("jsonpath_exists", "$.data.items[0].id", True)],
            {"extract": [("product_id", "$.data.items[0].id")]},
        ),
        "boundary": (
            "GET /products - 边界 - 空关键字过滤返回全部商品", "boundary", "GET", "/products",
            [_OK_200, _CODE_0], {"query": {"keyword": ""}},
        ),
        "negative": (
            "GET /products - 异常 - 不存在的分类返回空列表", "negative", "GET", "/products",
            [_OK_200, ("jsonpath_eq", "$.data.total", 0)],
            {"query": {"category": "nonexistent_category"}},
        ),
        "security": (
            "GET /products - 安全 - 关键字XSS载荷安全过滤", "security", "GET", "/products",
            [_OK_200, ("jsonpath_eq", "$.data.total", 0)],
            {"query": {"keyword": "<script>alert(1)</script>"}},
        ),
    },
    ("GET", "/products/{product_id}"): {
        "positive": (
            "GET /products/{product_id} - 正向 - 查询商品详情", "positive",
            "GET", "/products/{product_id}",
            [_OK_200, _CODE_0, ("jsonpath_exists", "$.data.id", True)],
        ),
        "boundary": (
            "GET /products/{product_id} - 边界 - 最小合法商品ID=1", "boundary",
            "GET", "/products/1", [_OK_200, ("jsonpath_eq", "$.data.id", 1)],
        ),
        "negative": (
            "GET /products/{product_id} - 异常 - 商品不存在返回404", "negative",
            "GET", "/products/999999", [404],
        ),
        "security": (
            "GET /products/{product_id} - 安全 - 非法字符串路径参数校验", "security",
            "GET", "/products/invalid_id", [422],
        ),
    },
    ("POST", "/orders"): {
        "positive": (
            "POST /orders - 正向 - 正常下单并提取订单ID", "positive", "POST", "/orders",
            [201, _CODE_0, ("jsonpath_exists", "$.data.id", True)],
            {"headers": _AUTH_HDR, "body": {"product_id": 1, "quantity": 1},
             "extract": [("order_id", "$.data.id")], "coverage_points": ["positive:valid"]},
        ),
        "boundary": (
            "POST /orders - 边界 - 购买数量为0应被校验拒绝", "boundary", "POST", "/orders",
            [[400, 422]], {"headers": _AUTH_HDR, "body": {"product_id": 1, "quantity": 0},
                           "coverage_points": ["boundary:non_positive:body.quantity"]},
        ),
        "negative": (
            "POST /orders - 异常 - 负数购买数量应被校验拒绝", "negative", "POST", "/orders",
            [[400, 422]], {"headers": _AUTH_HDR, "body": {"product_id": 1, "quantity": -2},
                           "coverage_points": ["negative:method_or_payload", "error_code:422"]},
        ),
        "security": (
            "POST /orders - 安全 - 未携带Token创建订单返回401", "security", "POST", "/orders",
            [401], {"body": {"product_id": 1, "quantity": 1},
                    "coverage_points": ["security:missing_auth"]},
        ),
    },
    ("GET", "/orders"): {
        "positive": (
            "GET /orders - 正向 - 查询当前用户订单列表", "positive", "GET", "/orders",
            [_OK_200, _CODE_0, ("jsonpath_exists", "$.data.items", True)], {"headers": _AUTH_HDR},
        ),
        "boundary": (
            "GET /orders - 边界 - 无筛选参数响应时间校验", "boundary", "GET", "/orders",
            [_OK_200, _RT_2S], {"headers": _AUTH_HDR},
        ),
        "negative": (
            "GET /orders - 异常 - 未认证访问订单列表返回401", "negative", "GET", "/orders", [401]
        ),
        "security": (
            "GET /orders - 安全 - 越权传入他人user_id查询应被拒绝", "security", "GET", "/orders",
            [[403, 404]], {"headers": _AUTH_HDR, "query": {"user_id": 999}},
        ),
    },
    ("GET", "/orders/{order_id}"): {
        "positive": (
            "GET /orders/{order_id} - 正向 - 查询订单详情", "positive",
            "GET", "/orders/{order_id}",
            [_OK_200, _CODE_0, ("jsonpath_exists", "$.data.id", True)], {"headers": _AUTH_HDR},
        ),
        "boundary": (
            "GET /orders/{order_id} - 边界 - 订单ID为0返回404", "boundary",
            "GET", "/orders/0", [[400, 404, 422]], {"headers": _AUTH_HDR},
        ),
        "negative": (
            "GET /orders/{order_id} - 异常 - 订单不存在返回404", "negative",
            "GET", "/orders/999999", [404], {"headers": _AUTH_HDR},
        ),
        "security": (
            "GET /orders/{order_id} - 安全 - 未鉴权查询订单返回401", "security",
            "GET", "/orders/1", [401],
        ),
    },
}

_TICKETING_TABLE: dict[tuple[str, str], dict[CaseType, tuple[Any, ...]]] = {
    ("POST", "/tickets/auth/login"): {
        "positive": (
            "POST /tickets/auth/login - 正向 - 获取工单 Token", "positive",
            "POST", "/tickets/auth/login", [200],
            {"body": {"username": "alice", "password": "TicketPass123!"},
             "extract": [("ticket_token", "$.data.access_token")]},
        ),
        "negative": (
            "POST /tickets/auth/login - 异常 - 错误密码拒绝登录", "negative",
            "POST", "/tickets/auth/login", [401],
            {"body": {"username": "alice", "password": "wrong-password"}},
        ),
    },
    ("POST", "/tickets"): {
        "boundary": (
            "POST /tickets - 边界 - 非正数预计工时应拒绝", "boundary", "POST", "/tickets",
            [[400, 422]], {"headers": _TICKET_HDR, "body": {
                "title": "非正工时校验测试", "priority": "medium", "estimated_hours": -2
            }},
        ),
        "security": (
            "POST /tickets - 安全 - 未携带凭据禁止创建工单", "security", "POST", "/tickets",
            [[401, 403]], {"headers": _EMPTY_AUTH, "body": {
                "title": "未授权创建工单", "priority": "medium", "estimated_hours": 3
            }},
        ),
    },
    ("GET", "/tickets"): {
        "security": (
            "GET /tickets - 安全 - 未携带凭据禁止查询列表", "security", "GET", "/tickets",
            [[401, 403]], {"headers": _EMPTY_AUTH},
        ),
    },
    ("GET", "/tickets/{ticket_id}"): {
        "boundary": (
            "GET /tickets/{ticket_id} - 边界 - 不存在工单ID返回404", "boundary",
            "GET", "/tickets/99999", [[400, 404, 422]], {"headers": _TICKET_HDR},
        ),
    },
    ("POST", "/tickets/{ticket_id}/transition"): {
        "negative": (
            "POST /tickets/{ticket_id}/transition - 异常 - closed终态禁止回退", "negative",
            "POST", "/tickets/1/transition", [409],
            {"headers": _TICKET_HDR, "body": {"target_status": "in_progress"}},
        ),
    },
}

_RBAC_TABLE: dict[tuple[str, str], dict[CaseType, tuple[Any, ...]]] = {
    ("POST", "/workspace/auth/login"): {
        "negative": (
            "POST /workspace/auth/login - 异常 - 错误凭据拒绝登录", "negative",
            "POST", "/workspace/auth/login", [401],
            {"body": {"username": "member_a", "credential": "wrong-cred"},
             "auth_profile": "none"},
        ),
    },
    ("POST", "/workspace/docs"): {
        "security": (
            "POST /workspace/docs - 安全 - 匿名用户禁止创建文档", "security",
            "POST", "/workspace/docs", [[401, 403]],
            {"body": {"title": "匿名越权文档", "content": "unauth"}, "auth_profile": "none"},
        ),
    },
    ("GET", "/workspace/docs/{doc_id}"): {
        "security": (
            "GET /workspace/docs/{doc_id} - 安全 - member_b 禁止越权读取文档 #1", "security",
            "GET", "/workspace/docs/1", [[403, 404]], {"auth_profile": "member_b"},
        ),
    },
    ("DELETE", "/workspace/audit-logs/{log_id}"): {
        "security": (
            "DELETE /workspace/audit-logs/{log_id} - 安全 - member_a 禁止删除审计日志", "security",
            "DELETE", "/workspace/audit-logs/1", [403],
        ),
    },
}


def _build_target_app_mock_cases(
    method: str, path: str, strategies: Sequence[CaseType]
) -> list[dict[str, Any]] | None:
    """Return deterministic, target_app-aware cases including deliberate defect probes."""
    return _lookup_table(_TARGET_APP_TABLE, method, path, strategies)


def _domain_ctx_has_closed_transition_rule(
    ep_description: str | None,
    domain_ctx: dict[str, Any] | None,
) -> bool:
    """判断接口文档或持久化领域上下文是否明确声明了 closed 终态不可回退规则。"""
    if isinstance(ep_description, str) and "closed" in ep_description.lower():
        return True
    if not isinstance(domain_ctx, dict):
        return False
    for sm in domain_ctx.get("state_machines") or []:
        if isinstance(sm, dict) and sm.get("forbidden_transitions"):
            joined = " ".join(str(x) for x in sm["forbidden_transitions"]).lower()
            if "closed" in joined:
                return True
    for rule in domain_ctx.get("business_rules") or []:
        if "closed" in str(rule).lower():
            return True
    return False


def _build_ticketing_mock_cases(
    method: str,
    path: str,
    strategies: Sequence[CaseType],
    *,
    ep_description: str | None = None,
    domain_context: dict[str, Any] | None = None,
) -> list[dict[str, Any]] | None:
    """为 ticketing 工单评测靶标提供离线确定性用例模板（无规则文档缺失时客观漏测状态机终态）。"""
    key = (method.upper(), path)
    if key == ("POST", "/tickets/{ticket_id}/transition") and not (
        _domain_ctx_has_closed_transition_rule(ep_description, domain_context)
    ):
        # 模拟 OpenAPI 缺少状态机说明且无持久化领域规则时的真实漏测（仅发 404 探测）
        if "negative" in strategies:
            return [
                _c(
                    "POST /tickets/{ticket_id}/transition - 异常 - 不存在工单返回404",
                    "negative",
                    "POST",
                    "/tickets/99999/transition",
                    [404],
                    headers=_TICKET_HDR,
                    body={"target_status": "in_progress"},
                )
            ]
        return []
    return _lookup_table(_TICKETING_TABLE, method, path, strategies)


def _build_rbac_mock_cases(
    method: str, path: str, strategies: Sequence[CaseType]
) -> list[dict[str, Any]] | None:
    """为多角色 RBAC/IDOR 评测靶标提供离线确定性用例模板（演练 auth_profiles）。"""
    return _lookup_table(_RBAC_TABLE, method, path, strategies)


def _sample_param_map(params: dict[str, Any], *, stringify: bool = False) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, meta in params.items():
        schema = meta.get("schema", {}) if isinstance(meta, dict) else {}
        val = sample_valid_value(schema, field_name=str(name))
        out[str(name)] = str(val) if stringify else val
    return out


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
        p_schema = param_meta.get("schema", {}) if isinstance(param_meta, dict) else {}
        sample = sample_valid_value(p_schema, field_name=str(param_name))
        positive_path = positive_path.replace(f"{{{param_name}}}", str(sample))

    positive_headers = _sample_param_map(header_params, stringify=True)
    for sec in request_schema.get("security") or []:
        if not isinstance(sec, dict):
            continue
        sec_t, sec_s = str(sec.get("type", "")).lower(), str(sec.get("scheme", "")).lower()
        if sec_t == "http" and sec_s == "bearer":
            positive_headers.setdefault("Authorization", "Bearer {{auth_token}}")
        elif sec_t == "apikey" and str(sec.get("in", "")).lower() == "header":
            h_name = sec.get("name")
            if isinstance(h_name, str) and h_name:
                positive_headers.setdefault(h_name, "{{api_key}}")
    positive_query = _sample_param_map(query_params)
    positive_body = (
        sample_valid_value(body_schema) if isinstance(body_schema, dict) and body_schema else None
    )
    expected_ok = extract_primary_2xx_status(upper_method, response_schema)
    prefix = f"{upper_method} {path}"
    cases: list[dict[str, Any]] = []

    for strategy in strategies:
        if strategy == "positive":
            cases.append(_c(
                f"{prefix} - 正向 - 正常请求", "positive", upper_method, positive_path,
                [expected_ok, ("response_time_lt", "", 3000)],
                positive_headers, positive_query, positive_body,
            ))
        elif strategy == "boundary":
            b_query = {str(k): "" for k in query_params} if query_params else positive_query
            b_body = dict(positive_body) if isinstance(positive_body, dict) else positive_body
            if isinstance(b_body, dict) and b_body:
                k0 = next(iter(b_body))
                if isinstance(b_body[k0], int):
                    b_body[k0] = 0
                elif isinstance(b_body[k0], str):
                    b_body[k0] = ""
            cases.append(_c(
                f"{prefix} - 边界 - 边界值测试", "boundary", upper_method, positive_path,
                [[expected_ok, 400, 422]], positive_headers, b_query, b_body,
            ))
        elif strategy == "negative":
            neg_body = dict(positive_body) if isinstance(positive_body, dict) else None
            if isinstance(neg_body, dict) and neg_body:
                neg_body.pop(next(iter(neg_body)), None)
            neg_path = (
                path.replace(f"{{{next(iter(path_params))}}}", "999999")
                if path_params else positive_path
            )
            cases.append(_c(
                f"{prefix} - 异常 - 异常参数测试", "negative", upper_method, neg_path,
                [[400, 404, 422]], positive_headers, None, neg_body,
            ))
        elif strategy == "security":
            sec_h = {k: v for k, v in positive_headers.items() if k != "Authorization"}
            sec_q = dict(positive_query)
            if not isinstance(positive_body, dict):
                sec_q["probe"] = "' OR '1'='1"
            cases.append(_c(
                f"{prefix} - 安全 - 安全与越权检查", "security", upper_method, positive_path,
                [[400, 401, 403, 422, expected_ok]], sec_h, sec_q, positive_body,
            ))
            if coverage_level == "exhaustive" and request_schema.get("security"):
                t_hdrs = dict(positive_headers)
                if "Authorization" in t_hdrs:
                    t_hdrs["Authorization"] = "Bearer invalid.tampered.token"
                cases.append(_c(
                    f"{prefix} - 安全 - 无效Token认证拦截", "security", upper_method,
                    positive_path, [[401, 403]], t_hdrs, positive_query, positive_body,
                ))
        elif strategy == "performance":
            is_read = upper_method in {"GET", "HEAD", "OPTIONS"}
            lp = dict(load_profile) if load_profile else {
                "concurrency": 5 if is_read else 3,
                "total_requests": 20 if is_read else 6,
                "timeout_seconds": 15.0,
            }
            cases.append(_c(
                f"{prefix} - 性能 - 并发压测与P95耗时", "performance", upper_method,
                positive_path,
                [("error_rate_lt", "", 0.05), ("p95_latency_lt", "", 2000), ("rps_gt", "", 1)],
                positive_headers, positive_query, positive_body,
                coverage_points=["performance:load", "performance:latency"], load_profile=lp,
            ))
        elif strategy == "idempotency":
            if upper_method in {"GET", "HEAD", "OPTIONS"}:
                rep_exp: list[Any] = [expected_ok, expected_ok]
            elif upper_method == "DELETE":
                rep_exp = [expected_ok, [expected_ok, 204, 404]]
            else:
                rep_exp = [expected_ok, [expected_ok, 400, 409, 422]]
            cases.append(_c(
                f"{prefix} - 幂等 - 重复重放校验", "idempotency", upper_method, positive_path,
                [("repeat_statuses_eq", "", rep_exp)],
                positive_headers, positive_query, positive_body,
                coverage_points=["idempotency:replay"],
                req_extra={"repeat": 2, "repeat_rerender": False},
            ))

    if coverage_level == "exhaustive" and "negative" in strategies:
        covered: set[int] = set()
        for c in cases:
            for rule in c.get("assertions") or []:
                if rule.get("type") == "status_code":
                    exp = rule.get("expected")
                    if isinstance(exp, int):
                        covered.add(exp)
                    elif isinstance(exp, list):
                        covered.update(x for x in exp if isinstance(x, int))
        for raw_c in response_schema.get("error_codes") or []:
            if not (str(raw_c).isdigit() and int(raw_c) >= 400):
                continue
            err_code = int(raw_c)
            if err_code in covered:
                continue
            is_auth = err_code in {401, 403}
            e_hdrs = {
                k: v for k, v in positive_headers.items() if not (is_auth and k == "Authorization")
            }
            cases.append(_c(
                f"{prefix} - 错误码 - 触发HTTP {err_code}",
                "security" if is_auth else "negative", upper_method, positive_path,
                [[err_code, 400, 401, 403, 404, 422]], e_hdrs, positive_query,
                None if err_code in {400, 422} else positive_body,
            ))
    return cases


def _parse_context_from_messages(
    messages: list[dict[str, str]],
) -> tuple[str, str, list[CaseType]]:
    """Fallback parser extracting method, path, and strategies from prompt text."""
    combined = "\n".join(msg.get("content", "") for msg in messages if msg.get("role") == "user")
    match = _ENDPOINT_LINE_RE.search(combined)
    method, path = (
        (match.group("method").upper(), match.group("path").strip())
        if match else ("GET", "/health")
    )
    strategies: list[CaseType] = ["positive", "boundary", "negative", "security"]
    strat_match = _STRATEGIES_LINE_RE.search(combined)
    if strat_match:
        parsed = [
            cast(CaseType, item.strip().strip("\"'[]"))
            for item in strat_match.group("strategies").split(",")
            if item.strip().strip("\"'[]") in _ALLOWED_STRATS
        ]
        if parsed:
            strategies = parsed
    return method, path, strategies


def _is_non_positive_num(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and val <= 0


def _diag_resp(
    category: str,
    confidence: float,
    is_repairable: bool,
    root_cause: str,
    evidence_parts: list[str],
    suggestion: str,
) -> str:
    return json.dumps({
        "category": category, "confidence": confidence,
        "is_repairable_by_case_update": is_repairable, "root_cause": root_cause,
        "evidence": " | ".join(p for p in evidence_parts if p), "suggestion": suggestion,
    }, ensure_ascii=False)


def _generate_mock_diagnosis(mock_context: dict[str, Any]) -> str:
    """Deterministic offline diagnosis response for failure root-cause analysis."""
    case_name = str(mock_context.get("case_name", "unknown case"))
    case_type = str(mock_context.get("case_type", "positive")).lower()
    case_status = str(mock_context.get("status", "failed")).lower()
    error_msg = str(mock_context.get("error_msg") or "assertion failed")
    ep_info = mock_context.get("endpoint") or {}
    act_req = mock_context.get("actual_request") or {}
    act_resp = mock_context.get("actual_response") or {}
    assert_res = mock_context.get("assertion_results") or []

    method = str(act_req.get("method") or ep_info.get("method") or "UNKNOWN").upper()
    path = str(act_req.get("path") or ep_info.get("path") or act_req.get("url") or "unknown")
    sc = act_resp.get("status_code", "unknown")
    req_body = act_req["json_body"] if isinstance(act_req.get("json_body"), dict) else {}
    req_query = act_req["query"] if isinstance(act_req.get("query"), dict) else {}
    resp_json = act_resp["json"] if isinstance(act_resp.get("json"), dict) else {}
    resp_data = resp_json["data"] if isinstance(resp_json.get("data"), dict) else {}

    failed = [
        str(x["error"]) for x in assert_res
        if isinstance(x, dict) and not x.get("passed") and x.get("error")
    ]
    ev = [error_msg] + (["; ".join(failed)] if failed and error_msg not in failed[0] else [])
    qty, rem = req_body.get("quantity"), resp_data.get("remaining_stock")
    low_name, trim_path = case_name.lower(), path.rstrip("/")
    unresolved = act_req.get("unresolved_vars")
    has_unres = isinstance(unresolved, list) and len(unresolved) > 0
    prefix = f"接口 {method} {path}（「{case_name}」）"

    if case_status == "error" or "HTTP request failed" in error_msg:
        return _diag_resp(
            "network_error", 0.9, False,
            f"用例「{case_name}」({method} {path}) 执行期间发生请求异常：HTTP {sc}；{error_msg}。",
            ev, "请检查目标服务可用性、环境 base_url 配置、网络连通性及请求超时时间设置。",
        )
    if method == "GET" and "/workspace/docs/" in path and sc == 200:
        return _diag_resp(
            "real_bug", 0.96, False,
            f"{prefix}存在水平越权（IDOR）缺陷：其他普通成员可读取非本人私有文档"
            "（返回 HTTP 200）。",
            [*ev, f"path={path}, HTTP 200"],
            "请在文档详情接口校验 owner == current_user 或管理员角色，否则返回 HTTP 403。",
        )
    if method == "DELETE" and "/workspace/audit-logs/" in path and sc == 200:
        return _diag_resp(
            "real_bug", 0.97, False,
            f"{prefix}存在垂直越权缺陷：非管理员角色可删除审计日志（返回 HTTP 200）。",
            [*ev, f"path={path}, HTTP 200"],
            "请在审计日志删除接口强制校验 admin 角色，否则返回 HTTP 403 Forbidden。",
        )
    if (
        method == "POST" and trim_path.endswith("/tickets")
        and _is_non_positive_num(req_body.get("estimated_hours")) and sc == 201
    ):
        est_h = req_body["estimated_hours"]
        return _diag_resp(
            "real_bug", 0.96, False,
            f"{prefix}缺少输入校验：服务端返回 HTTP {sc} 并允许 estimated_hours={est_h} 创建工单。",
            [*ev, f"actual_request.json_body.estimated_hours={est_h}, HTTP 201"],
            "请在创建工单入参校验中要求 estimated_hours > 0 并返回 HTTP 422。",
        )
    if method == "POST" and "/tickets/" in path and trim_path.endswith("/transition") and sc == 200:
        ts = req_body.get("target_status")
        ep_desc = ep_info.get("description") if isinstance(ep_info, dict) else None
        dom_ctx = mock_context.get("domain_context") if isinstance(mock_context, dict) else None
        if not _domain_ctx_has_closed_transition_rule(ep_desc, dom_ctx):
            # 复现 DOGFOODING_REPORT F3：文档缺失且无持久化领域规则时易将状态机缺陷误判为数据问题
            return _diag_resp(
                "invalid_test_data", 0.68, True,
                f"{prefix}缺少状态机文档依据，服务端返回 HTTP 200 允许流转至 {ts}，"
                "疑似测试数据前置状态与预期不符。",
                [*ev, f"target_status={ts}, HTTP 200"],
                "请核实目标工单前置状态并更新测试用例预期。",
            )
        return _diag_resp(
            "real_bug", 0.95, False,
            f"{prefix}状态机校验缺失：根据领域状态机规范，禁止 closed 终态工单回退为 {ts}"
            "（服务端返回 HTTP 200）。",
            [*ev, f"target_status={ts}, HTTP 200"],
            "请在状态流转接口拦截终态回退并返回 HTTP 409 Conflict。",
        )
    if (
        method == "POST" and trim_path.endswith("/orders")
        and _is_non_positive_num(qty) and sc == 201
    ):
        return _diag_resp(
            "real_bug", 0.96, False,
            f"{prefix}缺少输入参数校验：服务端返回 HTTP {sc} 并允许使用非正数 quantity={qty} "
            "创建订单，未按预期以 400/422 拒绝非法下单请求。",
            [*ev, f"请求体 actual_request.json_body.quantity={qty}，实际响应 HTTP {sc}"],
            "请在下单入参校验中强制要求 quantity > 0（例如使用 Pydantic Field(gt=0) "
            "或显式校验并返回 HTTP 400/422），避免生成非法订单。",
        )
    if method == "POST" and trim_path.endswith("/orders") and (
        (isinstance(rem, (int, float)) and not isinstance(rem, bool) and rem < 0)
        or "stock" in low_name or "库存" in case_name or "oversell" in error_msg.lower()
    ):
        return _diag_resp(
            "real_bug", 0.95, False,
            f"{prefix}缺少库存充足性校验：服务端返回 HTTP {sc}；请求下单数量 quantity={qty} "
            f"已超过可用库存（stock 不足，导致 remaining_stock={rem}），"
            "触发超卖（overselling）缺陷。",
            [*ev, f"quantity={qty}, remaining_stock={rem}, 实际响应 HTTP {sc}"],
            "请在原子锁或数据库事务内校验 payload.quantity <= product.stock，"
            "库存不足时拦截请求并返回 HTTP 400/409。",
        )
    if method == "GET" and "/orders" in path and sc == 200 and any((
        "user_id" in req_query, "越权" in case_name, "idor" in low_name,
        "unauthorized" in low_name, "other" in low_name,
    )):
        return _diag_resp(
            "real_bug", 0.95, False,
            f"{prefix}存在水平越权缺陷（IDOR / broken authorization）：服务端返回 HTTP {sc} "
            "而非预期的 403/404，未校验订单资源归属与 current_user 是否一致。",
            [*ev, f"请求查询参数 query={json.dumps(req_query, ensure_ascii=False)}，"
                  f"实际响应 HTTP {sc}"],
            "请在服务端强制执行资源归属权校验（user_id == current_user.id / "
            "order.user_id == current_user.id），越权访问时返回 HTTP 403 或 404。",
        )
    if has_unres:
        return _diag_resp(
            "invalid_test_data", 0.88, True,
            f"用例「{case_name}」存在未解析的模板变量 {unresolved}，导致实际发送的请求参数无效。",
            ev, "请检查并修复前置用例的 extract 提取规则，或替换测试数据中未定义的变量占位符。",
        )
    if bool(mock_context.get("contract_drift", False)) or (
        case_type == "positive" and sc in {400, 422} and ep_info.get("known")
    ):
        return _diag_resp(
            "contract_change", 0.85, True,
            f"{prefix}疑似发生 OpenAPI 契约漂移或缺少必填请求字段："
            f"实际返回 HTTP {sc}；{error_msg}。",
            ev, "请对照最新 OpenAPI Schema 同步请求体/请求参数与断言规则。",
        )
    if case_type == "positive" and sc in {200, 201} and any(
        isinstance(a, dict) and not a.get("passed")
        and str(a.get("type", "")).startswith("jsonpath_") for a in assert_res
    ):
        return _diag_resp(
            "outdated_case", 0.82, True,
            f"{prefix}存在过时的断言预期：接口请求已返回 HTTP {sc}，但 JSONPath 断言校验未通过。",
            ev, "请根据当前接口返回结构更新过时的 JSONPath 提取路径或期望值。",
        )
    return _diag_resp(
        "indeterminate", 0.65, False,
        f"用例「{case_name}」({method} {path}) 离线诊断：实际返回 HTTP {sc}；{error_msg}。",
        ev, "请结合接口契约核查请求参数校验、权限控制及响应 Schema 是否一致。",
    )


def _generate_mock_repair_patch(mock_context: dict[str, Any]) -> str:
    """离线 Mock 生成受控的增量修复补丁（支持补齐新增必填字段或修正过时 JSONPath 断言）。"""
    target_scope = str(mock_context.get("target_scope") or "case_spec")
    req_schema = (mock_context.get("endpoint") or {}).get("request_schema") or {}
    resp_json = (mock_context.get("actual_response") or {}).get("json")
    assert_res = mock_context.get("assertion_results") or []
    body_schema = (req_schema.get("body") or {}).get("schema") or {}

    def _fill_required_body(target: dict[str, Any]) -> list[str]:
        filled: list[str] = []
        if isinstance(body_schema, dict):
            props = body_schema.get("properties") or {}
            for req_field in body_schema.get("required") or []:
                if req_field not in target and req_field in props:
                    target[req_field] = sample_valid_value(
                        props[req_field], field_name=str(req_field)
                    )
                    filled.append(str(req_field))
        return filled

    if target_scope == "data_file":
        row = dict(mock_context.get("dataset_row") or {})
        _fill_required_body(row)
        return json.dumps({
            "summary": "Mock 自动补齐 DDT 数据行缺失或非法字段", "dataset_row_patch": row
        }, ensure_ascii=False)

    case_spec = dict(mock_context.get("case_spec") or {})
    request = dict(case_spec.get("request") or {})
    assertions = [dict(a) for a in (case_spec.get("assertions") or []) if isinstance(a, dict)]
    changes: list[str] = []

    if isinstance(body_schema, dict) and isinstance(request.get("json_body"), dict):
        new_body = dict(request["json_body"])
        changes.extend(f"补齐新增必填字段 '{f}'" for f in _fill_required_body(new_body))
        request["json_body"] = new_body

    query_params = req_schema.get("query_params") or {}
    if isinstance(query_params, dict):
        new_query = dict(request.get("query") or {})
        for qname, qmeta in query_params.items():
            if isinstance(qmeta, dict) and qmeta.get("required") and qname not in new_query:
                new_query[qname] = sample_valid_value(
                    qmeta.get("schema") or {}, field_name=str(qname)
                )
                changes.append(f"补齐必填查询参数 '{qname}'")
        request["query"] = new_query

    if isinstance(resp_json, dict):
        for ar in assert_res:
            if not isinstance(ar, dict) or ar.get("passed"):
                continue
            target = str(ar.get("target") or "")
            if (
                ar.get("type") == "jsonpath_eq" and target.startswith("$.")
                and target[2:] in resp_json
            ):
                key = target[2:]
                for rule in assertions:
                    if rule.get("type") == "jsonpath_eq" and rule.get("target") == target:
                        rule["expected"] = resp_json[key]
                        changes.append(f"同步过时断言 {target} 预期值为 {resp_json[key]!r}")

    case_spec["request"], case_spec["assertions"] = request, assertions
    return json.dumps({
        "summary": "；".join(changes) or "根据最新契约同步请求体与断言定义",
        "patched_case": case_spec,
    }, ensure_ascii=False)


def _build_mock_flow_cases(
    endpoints: list[dict[str, Any]],
    *,
    flow_mode: str = "functional",
    include_defect_probes: bool = False,
) -> list[dict[str, Any]]:
    """Build an ordered, variable-chained sequence of mock TestCaseSpec dicts."""
    ep_keys = {(str(ep.get("method", "GET")).upper(), str(ep.get("path", "/"))) for ep in endpoints}
    if ("POST", "/workspace/docs") in ep_keys and (
        "DELETE", "/workspace/audit-logs/{log_id}"
    ) in ep_keys:
        return [_row_to_case(r) for r in (
            ("RBAC流-1: member_a 创建私有文档", "positive", "POST", "/workspace/docs",
             [201, ("jsonpath_eq", "$.data.owner", "member_a")],
             {"body": {"title": "私有文档_{{$random_str(6)}}", "content": "owner-only"},
              "extract": [("created_doc_id", "$.data.id")]}),
            ("RBAC流-2: member_a 读取本人文档", "positive", "GET",
             "/workspace/docs/{{created_doc_id}}",
             [200, ("jsonpath_eq", "$.data.owner", "member_a")]),
            ("RBAC流-3: admin 角色删除预设审计日志 #2", "positive", "DELETE",
             "/workspace/audit-logs/2",
             [200, ("jsonpath_eq", "$.data.deleted_id", 2)], {"auth_profile": "admin"}),
        )]
    if ("POST", "/tickets/auth/login") in ep_keys and ("POST", "/tickets") in ep_keys:
        return [_row_to_case(r) for r in (
            ("工单流-1: 登录获取 Bearer Token", "positive", "POST", "/tickets/auth/login",
             [200, ("jsonpath_exists", "$.data.access_token", True)],
             {"body": {"username": "alice", "password": "TicketPass123!"},
              "extract": [("ticket_token", "$.data.access_token")], "phase": "setup"}),
            ("工单流-2: 创建合法工单并提取 ID", "positive", "POST", "/tickets", [201, _CODE_0],
             {"headers": _TICKET_HDR, "body": {
                 "title": "工单流程测试_{{$random_str(6)}}",
                 "priority": "high", "estimated_hours": 4,
             }, "extract": [("created_ticket_id", "$.data.id")]}),
            ("工单流-3: 查询工单详情", "positive", "GET", "/tickets/{{created_ticket_id}}",
             [200, ("jsonpath_eq", "$.data.status", "open")], {"headers": _TICKET_HDR}),
        )]
    if (
        flow_mode == "security_idor"
        and ("POST", "/auth/register") in ep_keys
        and ("POST", "/auth/login") in ep_keys
    ):
        rows: list[tuple[Any, ...]] = [
            ("IDOR-1: 用户A注册账号", "positive", "POST", "/auth/register", [201],
             {"body": {"username": "user_a_{{$random_str}}", "password": "TestPass123!",
                       "email": "{{$random_email}}"},
              "extract": [("user_a_name", "$.data.username")], "phase": "setup"}),
            ("IDOR-2: 用户A登录获取Token", "positive", "POST", "/auth/login", [200],
             {"body": {"username": "{{user_a_name}}", "password": "TestPass123!"},
              "extract": [("user_a_token", "$.data.access_token")], "phase": "setup"}),
        ]
        if ("POST", "/orders") in ep_keys:
            rows.append((
                "IDOR-3: 用户A创建私有订单", "positive", "POST", "/orders", [201],
                {"headers": {"Authorization": "Bearer {{user_a_token}}"},
                 "body": {"product_id": 1, "quantity": 1},
                 "extract": [("user_a_order_id", "$.data.id")], "phase": "setup"},
            ))
        target_idor_path = (
            "/orders/{{user_a_order_id}}"
            if ("GET", "/orders/{order_id}") in ep_keys and ("POST", "/orders") in ep_keys
            else ("/orders/1" if ("GET", "/orders/{order_id}") in ep_keys else "/orders")
        )
        rows.extend([
            ("IDOR-4: 用户B注册账号", "positive", "POST", "/auth/register", [201],
             {"body": {"username": "user_b_{{$random_str}}", "password": "TestPass123!",
                       "email": "{{$random_email}}"},
              "extract": [("user_b_name", "$.data.username")], "phase": "setup"}),
            ("IDOR-5: 用户B登录获取Token", "positive", "POST", "/auth/login", [200],
             {"body": {"username": "{{user_b_name}}", "password": "TestPass123!"},
              "extract": [("user_b_token", "$.data.access_token")], "phase": "setup"}),
            ("IDOR-6: 用户B越权访问用户A订单资源应被拒绝", "security", "GET", target_idor_path,
             [[403, 404]],
             {"headers": {"Authorization": "Bearer {{user_b_token}}"}, "phase": "main"}),
        ])
        return [_row_to_case(r) for r in rows]

    flow_cases: list[dict[str, Any]] = []
    extracted_vars: list[str] = []
    for idx, ep in enumerate(endpoints, start=1):
        method, path = str(ep.get("method", "GET")).upper(), str(ep.get("path", "/"))
        req_s = dict(ep.get("request_schema") or {})
        resp_s = dict(ep.get("response_schema") or {})
        target_cases = _build_target_app_mock_cases(method, path, ["positive"])
        if target_cases is not None:
            case = dict(target_cases[0])
            flow_cases.append(case)
            extracted_vars.extend(
                ext["var_name"] for ext in (case.get("extract") or [])
                if isinstance(ext, dict) and isinstance(ext.get("var_name"), str)
            )
            continue

        generic = _build_generic_mock_cases(method, path, req_s, resp_s, ["positive"])[0]
        req = dict(generic["request"])
        path_params = req_s.get("path_params") or {}
        if path_params and extracted_vars:
            first_param = next(iter(path_params))
            req["path"] = path.replace(f"{{{first_param}}}", f"{{{{{extracted_vars[-1]}}}}}")
        generic["request"], generic["name"] = req, f"步骤 {idx}: {method} {path} - 正向请求"
        r_schema = resp_s.get("schema")
        resp_props = r_schema.get("properties") if isinstance(r_schema, dict) else None
        if isinstance(resp_props, dict) and ("id" in resp_props or "data" in resp_props):
            var_name = f"step_{idx}_id"
            generic["extract"] = [_e(var_name, "$.id" if "id" in resp_props else "$.data.id")]
            extracted_vars.append(var_name)
        flow_cases.append(generic)

    if include_defect_probes:
        probe_map: dict[tuple[str, str], list[CaseType]] = {
            ("POST", "/orders"): ["boundary", "negative"], ("GET", "/orders"): ["security"]
        }
        seen: set[tuple[str, str]] = set()
        for ep in endpoints:
            key = (str(ep.get("method", "GET")).upper(), str(ep.get("path", "/")))
            if key not in seen and key in probe_map:
                seen.add(key)
                flow_cases.extend(
                    _build_target_app_mock_cases(key[0], key[1], probe_map[key]) or []
                )

    if flow_mode == "resilience":
        replay_src = next(
            (c for c in flow_cases if isinstance(c.get("request"), dict)
             and str(c["request"].get("method", "")).upper() in {"POST", "PUT", "PATCH", "GET"}),
            None,
        )
        if replay_src is not None:
            src_req = dict(replay_src["request"])
            src_m = str(src_req.get("method", "GET")).upper()
            ok_c = 201 if src_m == "POST" else 200
            rep_seq: list[Any] = (
                [ok_c, ok_c] if src_m in {"GET", "HEAD", "OPTIONS"}
                else [ok_c, [ok_c, 400, 409, 422]]
            )
            src_req.update({"repeat": 2, "repeat_rerender": False})
            flow_cases.append({
                "name": f"Resilience: {src_m} {src_req.get('path', '/')} - 幂等重放校验",
                "case_type": "idempotency", "phase": "main",
                "coverage_points": ["idempotency:replay"],
                "request": src_req, "extract": [],
                "assertions": [_a("repeat_statuses_eq", "", rep_seq)],
            })
        for ep in endpoints:
            method, path = str(ep.get("method", "GET")).upper(), str(ep.get("path", "/"))
            if method == "DELETE":
                t_path = path
                if "{" in path and extracted_vars:
                    pm = re.search(r"\{([^{}]+)\}", path)
                    if pm:
                        t_path = path.replace(f"{{{pm.group(1)}}}", f"{{{{{extracted_vars[-1]}}}}}")
                hdrs = _AUTH_HDR if (ep.get("request_schema") or {}).get("security") else None
                flow_cases.append(_c(
                    f"Teardown: {method} {path} - 清理测试资源", "positive", "DELETE", t_path,
                    [[200, 204, 404]], hdrs, phase="teardown",
                ))
                break
    return flow_cases


def _enrich_mock_eight_elements(
    cases: list[dict[str, Any]], *, tags: Sequence[str] | None = None
) -> list[dict[str, Any]]:
    """Ensure every offline mock case includes complete 8 QA elements via TestCaseSpec."""
    enriched: list[dict[str, Any]] = []
    for idx, raw in enumerate(cases, start=1):
        item = dict(raw)
        req: dict[str, Any] = item["request"] if isinstance(item.get("request"), dict) else {}
        if not item.get("module"):
            item["module"] = infer_module_from_path(str(req.get("path", "/")), tags)
        if not item.get("case_code"):
            mod_slug = re.sub(r"[^A-Za-z0-9]+", "_", str(item["module"]).upper()).strip("_")
            item["case_code"] = f"TC_{mod_slug[:12] or 'API'}_{idx:03d}"
        enriched.append(TestCaseSpec.model_validate(item).model_dump())
    return enriched


def _build_graphql_mock_cases(
    req_schema: dict[str, Any],
    strategies: Sequence[CaseType],
) -> list[dict[str, Any]] | None:
    """为 GraphQL 契约端点生成离线确定性测试用例（默认正向查 $.errors 不存在，负向查错误结构）。"""
    if req_schema.get("protocol") != "graphql" or not isinstance(req_schema.get("graphql"), dict):
        return None
    gql_meta = req_schema["graphql"]
    ep_path = str(gql_meta.get("endpoint_path") or "/graphql")
    op_type = str(gql_meta.get("operation_type") or "query")
    field_name = str(gql_meta.get("field_name") or gql_meta.get("operation_name") or "operation")
    op_name = str(gql_meta.get("operation_name") or field_name)
    default_query = str(gql_meta.get("default_query") or f"{op_type} {{ {field_name} }}")
    raw_args = gql_meta.get("arguments")
    valid_vars: dict[str, Any] = {}
    first_req_arg: str | None = None
    if isinstance(raw_args, dict):
        for arg_name, arg_info in raw_args.items():
            if not isinstance(arg_info, dict):
                continue
            arg_schema = arg_info.get("schema") if isinstance(arg_info.get("schema"), dict) else {}
            valid_vars[str(arg_name)] = sample_valid_value(arg_schema, field_name=str(arg_name))
            if arg_info.get("required") and first_req_arg is None:
                first_req_arg = str(arg_name)

    def _gql_req(
        *,
        query: str = default_query,
        variables: dict[str, Any] | None = None,
        headers: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return _req(
            "POST",
            ep_path,
            headers=headers,
            extra={
                "graphql": {
                    "query": query,
                    "variables": dict(variables if variables is not None else valid_vars),
                    "operation_name": op_name,
                }
            },
        )

    out: list[dict[str, Any]] = []
    for strat in strategies:
        if strat == "positive":
            out.append(
                {
                    "name": f"GraphQL {op_type} {field_name} - 正向 - 正常执行且无 errors",
                    "case_type": "positive",
                    "coverage_points": ["positive:valid"],
                    "request": _gql_req(),
                    "extract": [],
                    "assertions": [
                        _a("status_code", "", 200),
                        _a("jsonpath_exists", "$.errors", False),
                        _a("jsonpath_exists", f"$.data.{field_name}", True),
                    ],
                }
            )
        elif strat == "boundary":
            bad_vars = dict(valid_vars)
            if first_req_arg is not None:
                bad_vars[first_req_arg] = 0 if isinstance(bad_vars[first_req_arg], int) else ""
            out.append(
                {
                    "name": f"GraphQL {op_type} {field_name} - 边界 - 参数边界值探测",
                    "case_type": "boundary",
                    "request": _gql_req(variables=bad_vars),
                    "extract": [],
                    "assertions": [
                        _a("status_code", "", [200, 400, 422]),
                        _a("jsonpath_exists", "$.errors", True),
                    ],
                }
            )
        elif strat == "negative":
            neg_vars = {k: v for k, v in valid_vars.items() if k != first_req_arg}
            neg_query = (
                default_query
                if first_req_arg is not None
                else f"{op_type} {op_name} {{ __nonExistentField }}"
            )
            out.append(
                {
                    "name": (
                        f"GraphQL {op_type} {field_name} - 异常 - 缺失变量或非法字段返回错误"
                    ),
                    "case_type": "negative",
                    "request": _gql_req(query=neg_query, variables=neg_vars),
                    "extract": [],
                    "assertions": [
                        _a("status_code", "", [200, 400]),
                        _a("jsonpath_exists", "$.errors", True),
                        _a("jsonpath_exists", "$.errors[0].message", True),
                    ],
                }
            )
        elif strat == "security":
            out.append(
                {
                    "name": f"GraphQL {op_type} {field_name} - 安全 - 未授权访问错误响应校验",
                    "case_type": "security",
                    "request": _gql_req(headers=_EMPTY_AUTH),
                    "extract": [],
                    "assertions": [
                        _a("status_code", "", [200, 401, 403]),
                        _a("jsonpath_exists", "$.errors", True),
                    ],
                }
            )
    return out


def generate_mock_completion(
    messages: list[dict[str, str]],
    resolved: Any,
    *,
    mock_context: dict[str, Any] | None = None,
) -> str:
    """Produce a deterministic offline response for mock mode (zero network calls)."""
    _ = resolved
    task = mock_context.get("task") if mock_context else None
    if task == "diagnose_case" and mock_context:
        return _generate_mock_diagnosis(mock_context)
    if task == "repair_case" and mock_context:
        return _generate_mock_repair_patch(mock_context)
    if task == "generate_flow" and mock_context:
        flow_cases = _build_mock_flow_cases(
            list(mock_context.get("endpoints") or []),
            flow_mode=str(mock_context.get("flow_mode") or "functional"),
            include_defect_probes=bool(mock_context.get("include_defect_probes", False)),
        )
        raw_max = mock_context.get("max_cases")
        if isinstance(raw_max, int) and 0 < raw_max < len(flow_cases):
            flow_cases = flow_cases[:raw_max]
        return json.dumps({"cases": _enrich_mock_eight_elements(flow_cases)}, ensure_ascii=False)

    ep_tags: Sequence[str] | None = None
    ep_desc_val: str | None = None
    cov_level, req_max, load_prof = "standard", None, None
    biz_rules: list[str] = []
    role_matrix: list[str] = []
    domain_ctx_val: dict[str, Any] | None = None
    if task == "generate_cases" and mock_context:
        ep = mock_context.get("endpoint") or {}
        method, path = str(ep.get("method", "GET")).upper(), str(ep.get("path", "/"))
        raw_tags = ep.get("tags")
        ep_tags = raw_tags if isinstance(raw_tags, list) else None
        raw_ep_desc = ep.get("description")
        ep_desc_val = str(raw_ep_desc) if isinstance(raw_ep_desc, str) else None
        req_s = dict(ep.get("request_schema") or {})
        resp_s = dict(ep.get("response_schema") or {})
        cov_level = str(mock_context.get("coverage_level") or "standard")
        raw_mc = mock_context.get("max_cases")
        req_max = raw_mc if isinstance(raw_mc, int) and raw_mc > 0 else None
        raw_lp = mock_context.get("load_profile")
        load_prof = dict(raw_lp) if isinstance(raw_lp, dict) else None
        biz_rules = [str(r) for r in (mock_context.get("business_rules") or []) if str(r).strip()]
        role_matrix = [str(r) for r in (mock_context.get("role_matrix") or []) if str(r).strip()]
        raw_dom = mock_context.get("domain_context")
        domain_ctx_val = dict(raw_dom) if isinstance(raw_dom, dict) and raw_dom else None
        raw_s = mock_context.get("strategies") or ["positive", "boundary", "negative", "security"]
        strategies: list[CaseType] = [cast(CaseType, s) for s in raw_s if s in _ALLOWED_STRATS]
    else:
        method, path, strategies = _parse_context_from_messages(messages)
        req_s, resp_s = {}, {}

    ticketing_cases = _build_ticketing_mock_cases(
        method,
        path,
        strategies,
        ep_description=ep_desc_val,
        domain_context=domain_ctx_val,
    )
    is_ticketing_ep = ticketing_cases is not None
    cases = (
        _build_graphql_mock_cases(req_s, strategies)
        or _build_target_app_mock_cases(method, path, strategies)
        or ticketing_cases
        or _build_rbac_mock_cases(method, path, strategies)
    )
    if cases is None:
        cases = _build_generic_mock_cases(
            method, path, req_s, resp_s, strategies,
            coverage_level=cov_level, load_profile=load_prof,
        )
    else:
        cases = list(cases)
        extra_s = [s for s in strategies if s in {"performance", "idempotency"}]
        if extra_s:
            cases.extend(_build_generic_mock_cases(
                method, path, req_s, resp_s, extra_s,
                coverage_level=cov_level, load_profile=load_prof,
            ))
        if cov_level == "exhaustive" and "security" in strategies and req_s.get("security"):
            cases.append(_c(
                f"{method} {path} - 安全 - 篡改Invalid Token拦截", "security", method,
                path.replace("{order_id}", "1"), [[401, 403]],
                {"Authorization": "Bearer invalid.tampered.token"},
                body={"product_id": 1, "quantity": 1} if method == "POST" else None,
                coverage_points=["security:invalid_token"],
            ))

    if (biz_rules or role_matrix) and not is_ticketing_ep:
        tpl_req = dict(cases[0]["request"]) if cases else _req(method, path)
        ok_code = extract_primary_2xx_status(method, resp_s)
        for idx, rule_text in enumerate(biz_rules, start=1):
            cases.append({
                "name": f"{method} {path} - 业务规则#{idx}: {rule_text[:36]}",
                "case_type": "negative", "coverage_points": [f"business:rule_{idx}"],
                "request": dict(tpl_req), "extract": [],
                "assertions": [_a("status_code", "", [ok_code, 400, 409, 422])],
            })
        if role_matrix:
            rbac_req = dict(tpl_req)
            rbac_req["headers"] = {
                **dict(rbac_req.get("headers") or {}),
                "Authorization": "Bearer {{low_privilege_token}}",
            }
            cases.append({
                "name": f"{method} {path} - 安全 - 垂直越权RBAC ({role_matrix[0][:24]})",
                "case_type": "security", "coverage_points": ["security:vertical_rbac"],
                "request": rbac_req, "extract": [],
                "assertions": [_a("status_code", "", [401, 403])],
            })

    cap = req_max if req_max is not None else (
        min(8, max(4, len(strategies) * 2)) if cov_level == "fast" else None
    )
    if cap is not None and 0 < cap < len(cases):
        cases = cases[:cap]
    return json.dumps(
        {"cases": _enrich_mock_eight_elements(cases, tags=ep_tags)}, ensure_ascii=False
    )
