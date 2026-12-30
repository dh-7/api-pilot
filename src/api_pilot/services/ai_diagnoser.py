"""AI root-cause diagnosis service with 7-category classification and real_bug guardrails."""

from __future__ import annotations

import asyncio
import json
import re
from dataclasses import dataclass, field
from typing import Any, Literal
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.core.config import get_settings
from api_pilot.core.db import session_factory_from_db
from api_pilot.core.llm_client import (
    LLMClient,
    LLMClientError,
    LLMQuotaExceededError,
    LLMServiceUnavailableError,
    check_daily_token_quota,
)
from api_pilot.core.sec.redact import (
    is_placeholder_auth_or_token,
    is_sensitive_key_name,
    redact_openapi_schema_for_prompt,
    redact_prompt_context,
)
from api_pilot.engine.extractor import find_unresolved_placeholders
from api_pilot.models import ApiEndpoint, CaseResult, Environment, Project, TestCase, TestRun
from api_pilot.services.domain_context import merge_and_render_domain_context
from api_pilot.services.runner_service import TestRunNotFoundError
from api_pilot.specs.schema_utils import prune_schema_for_prompt, serialize_bounded_json

DIAGNOSIS_CATEGORIES = frozenset(
    {
        "real_bug",
        "outdated_case",
        "invalid_test_data",
        "env_issue",
        "network_error",
        "contract_change",
        "indeterminate",
    }
)
REPAIRABLE_CATEGORIES = frozenset({"outdated_case", "contract_change", "invalid_test_data"})
NON_REPAIRABLE_CATEGORIES = frozenset({"real_bug", "env_issue", "network_error", "indeterminate"})

_DIAGNOSIS_SYSTEM_PROMPT = """你是一名资深的后端 API 与 QA 可靠性工程师。
请对比 OpenAPI 接口契约、预期测试断言、实际 HTTP 请求、实际 HTTP 响应、
历史执行记录及断言报错详情，对失败的 API 测试执行结果进行根因分析。

在将失败归因于服务端鉴权或业务逻辑之前，务必先排查用例自身或串联干扰因素：
- 若 actual_request 中存在未解析的 {{var_name}} 占位符，
  通常说明上游变量提取失败或使用了未定义的变量名。
- 若请求体缺少具有显式 "example"/"default" 的 Schema 字段或发生契约漂移，
  可能导致非预期的 422/404/400 响应。
- 当失败属于真实服务端缺陷（"real_bug"）、环境配置问题（"env_issue"）
  或网络故障（"network_error"）时，严禁建议放宽断言或修改测试用例来掩盖问题。

real_bug 与 outdated_case / invalid_test_data 的严格分界铁律：
- 满足以下三要素时**必须归类为 "real_bug"**（且 is_repairable_by_case_update=false，严禁判为
  "invalid_test_data" 或 "outdated_case"）：
  1. actual_request 无未解析的 {{var_name}} 占位符，且无网络/环境故障；
  2. 接口文档/契约或持久化领域业务上下文（Domain Knowledge Context）明确禁止该行为
     （如仅限管理员、仅限资源属主、要求正数/范围约束、状态机终态或 forbidden_transitions
     禁止流转、或未授权禁止访问）；
  3. 服务端返回 2xx 业务成功并实质执行了被禁止的读取、修改、状态流转或删除操作
     （结合 "Auth Profile"、"Environment Auth Roles" 与 "领域业务上下文" 确认身份与约束）。
  4. 按主键路径 ID 访问或操作资源（如 GET/DELETE /resource/{id}）且传入 0 或负整数时，
     若服务端返回 2xx 且响应 JSON 呈现零值/默认结构体逃逸（如 id=0、空标识字段或
     0001-01-01 零值时间），必须归类为 "real_bug"（is_repairable_by_case_update=false）。
- 显式豁免与防放宽护栏：
  * 批量赋值探测附加未知字段后服务端静默忽略（特权字段未生效）返回 2xx → 归为 "outdated_case"；
  * 用例对文档未声明限制的普通非主键字段或合法临界值误写 4xx 断言 → 归为 "outdated_case"；
  * 对 OpenAPI 响应契约已显式声明 404（或 400）的主键按 ID 操作接口，若边界/负向用例传入
    id=0 或负整数主键却返回 2xx 空响应（且文档未声明“删除不存在资源幂等返回 200”），
    严禁草率归为 "outdated_case" 诱导将断言放宽为 200；无明确证据证明刻意幂等时应归为
    "indeterminate"（is_repairable_by_case_update=false）或 "real_bug"；
  * "invalid_test_data" 仅适用于正向用例/前置依赖数据错误、存在未解析占位符或无关背景字段
    写错导致非预期 4xx 报错的场景。

请将根因严格归类为以下 7 个枚举之一：
- real_bug: 真实的服务端业务逻辑、参数校验、权限控制或数据一致性缺陷
- outdated_case: 测试用例的预期状态码、路径或断言规则已过时
- invalid_test_data: 测试数据载荷、DDT 数据行或缺失/未解析的串联变量无效
- env_issue: 环境配置错误、base_url 异常、环境密钥过期或目标服务未就绪
- network_error: 请求超时、连接被拒绝、DNS 解析或传输层网络故障
- contract_change: OpenAPI 接口契约已变更，导致与现有测试用例不一致
- indeterminate: 现有上下文证据不足，无法准确判定根因

输出格式与语言要求（必须严格遵守）：
1. 仅返回无 Markdown 代码块围栏的原始 JSON，包含键：
   "category"、"confidence"（0.0-1.0 浮点数）、"is_repairable_by_case_update"（布尔值）、
   "root_cause"、"evidence"、"suggestion"。
2. 语言硬性约束："root_cause"、"evidence"、"suggestion" 的分析说明必须全部使用简体中文
   （仅 JSON 键名、"category" 枚举值、接口路径、HTTP 状态码、字段名、JSONPath
   与原始报错片段保留原样）。
3. "evidence" 优先输出清晰简洁的简体中文说明字符串或简体中文要点字符串数组。
4. 严禁输出任何可执行代码或 Shell 命令。"""

_DIAGNOSABLE_STATUSES = frozenset({"failed", "error"})


class CaseResultNotFoundError(LookupError):
    """Raised when the target CaseResult ID does not exist."""


class InvalidCaseDiagnosisStateError(ValueError):
    """Raised when diagnosis is requested for a case result that is not failed/error."""


class RunNotDiagnosableStateError(ValueError):
    """Raised when batch diagnosis is requested while a run is still in progress."""


@dataclass(slots=True, frozen=True)
class BatchDiagnoseResult:
    """Result summary returned after diagnosing all failed cases of a test run."""

    run_id: int
    total_failed: int
    diagnosed: int
    skipped: int
    failed_diagnoses: list[dict[str, Any]]
    case_results: list[CaseResult]


@dataclass(slots=True, frozen=True)
class DiagnosisContext:
    """Aggregated endpoint contract, test case expectation, history, and execution snapshot."""

    case_result_id: int
    run_id: int
    case_id: int | None
    endpoint_id: int | None
    case_code: str
    module: str
    case_name: str
    case_type: str
    priority: str
    preconditions: list[str]
    expected_result: str
    status: str
    endpoint_known: bool
    endpoint_method: str
    endpoint_path: str
    endpoint_summary: str
    request_schema: dict[str, Any]
    response_schema: dict[str, Any]
    expected_assertions: list[dict[str, Any]]
    actual_request: dict[str, Any]
    actual_response: dict[str, Any]
    assertion_results: list[dict[str, Any]]
    error_msg: str | None
    attempts: int = 1
    contract_drift: bool = False
    recent_history: list[dict[str, Any]] = field(default_factory=list)
    endpoint_description: str | None = None
    contract_verified_unchanged: bool = False
    auth_profile: str | None = None
    env_auth_summary: str | None = None
    domain_context_text: str | None = None
    domain_context_structured: dict[str, Any] = field(default_factory=dict)


_PUBLIC_IDENTITY_KEYS = ("username", "user", "account", "email", "role", "login_id")


def _extract_public_auth_identity(cfg: dict[str, Any]) -> str | None:
    """仅从登录体白名单字段提取公开身份标识，绝不触碰密码、密钥或模板占位符。"""
    found: list[str] = []
    for body_key in ("json_body", "form_body"):
        body = cfg.get(body_key)
        if not isinstance(body, dict):
            continue
        for id_key in _PUBLIC_IDENTITY_KEYS:
            if id_key not in body:
                continue
            val = body[id_key]
            if not isinstance(val, str):
                continue
            cleaned = val.strip()
            if not cleaned or "{{" in cleaned or len(cleaned) > 64:
                continue
            found.append(f"{id_key}:{cleaned}")
            if len(found) >= 2:
                return ", ".join(found)
    return ", ".join(found) if found else None


def _fallback_assertions_from_results(
    assertion_results: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Reconstruct expected assertion rules from snapshot when TestCase is missing."""
    reconstructed: list[dict[str, Any]] = []
    for item in assertion_results:
        if isinstance(item, dict) and "type" in item:
            reconstructed.append(
                {
                    "type": item.get("type"),
                    "target": item.get("target", ""),
                    "expected": item.get("expected"),
                }
            )
    return reconstructed


def build_diagnosis_context(db: Session, case_result: CaseResult) -> DiagnosisContext:
    """Aggregate endpoint doc, case metadata, recent history, request/response, and assertions."""
    test_case = (
        db.get(TestCase, case_result.case_id)
        if case_result.case_id is not None
        else None
    )
    endpoint = (
        db.get(ApiEndpoint, test_case.endpoint_id)
        if (test_case is not None and test_case.endpoint_id is not None)
        else None
    )

    actual_request = dict(case_result.actual_request or {})
    actual_response = dict(case_result.actual_response or {})
    assertion_results = list(case_result.assertion_results or [])

    if endpoint is not None:
        endpoint_known = True
        endpoint_id: int | None = endpoint.id
        endpoint_method = endpoint.method.upper()
        endpoint_path = endpoint.path
        endpoint_summary = endpoint.summary or "(none)"
        raw_ep_desc = getattr(endpoint, "description", None)
        endpoint_description = (
            raw_ep_desc.strip()[:1500]
            if isinstance(raw_ep_desc, str) and raw_ep_desc.strip()
            else None
        )
        request_schema = dict(endpoint.request_schema or {})
        response_schema = dict(endpoint.response_schema or {})
    else:
        endpoint_known = False
        endpoint_id = None
        fallback_req = test_case.request_data if (test_case and test_case.request_data) else {}
        endpoint_method = str(
            actual_request.get("method")
            or fallback_req.get("method")
            or "UNKNOWN"
        ).upper()
        endpoint_path = str(
            actual_request.get("path")
            or fallback_req.get("path")
            or actual_request.get("url")
            or "未知路径（来自实际请求快照）"
        )
        endpoint_summary = "未知（无关联接口定义，上下文源自实际请求快照）"
        endpoint_description = None
        request_schema = {}
        response_schema = {}

    if test_case is not None:
        case_code = test_case.case_code or ""
        module = test_case.module or "default"
        case_type = test_case.case_type
        priority = test_case.priority or "P1"
        preconditions = list(test_case.preconditions or [])
        expected_result = test_case.expected_result or ""
        expected_assertions = list(test_case.assertions or [])
    else:
        case_code = ""
        module = "default"
        case_type = "unknown"
        priority = "P1"
        preconditions = []
        expected_result = ""
        expected_assertions = _fallback_assertions_from_results(assertion_results)

    contract_drift = bool(
        test_case is not None
        and endpoint is not None
        and test_case.contract_fingerprint
        and endpoint.contract_hash
        and test_case.contract_fingerprint != endpoint.contract_hash
    )
    contract_verified_unchanged = bool(
        test_case is not None
        and endpoint is not None
        and test_case.contract_fingerprint
        and endpoint.contract_hash
        and test_case.contract_fingerprint == endpoint.contract_hash
    )

    recent_history: list[dict[str, Any]] = []
    auth_profile = (
        str(getattr(test_case, "auth_profile", None) or "").strip() or None
        if test_case is not None
        else None
    )
    env_auth_summary: str | None = None
    run_row = db.get(TestRun, case_result.run_id)
    project_id_for_ctx: int | None = None
    if endpoint is not None:
        project_id_for_ctx = endpoint.project_id
    elif test_case is not None:
        project_id_for_ctx = test_case.project_id
    elif run_row is not None and run_row.suite is not None:
        project_id_for_ctx = run_row.suite.project_id
    project_row = db.get(Project, project_id_for_ctx) if project_id_for_ctx is not None else None
    merged_domain = merge_and_render_domain_context(
        project_context=getattr(project_row, "domain_context", None) if project_row else None,
        endpoint_contexts=[getattr(endpoint, "domain_context", None)] if endpoint else (),
        purpose="diagnose",
    )
    env_row = (
        db.get(Environment, run_row.env_id)
        if (run_row is not None and run_row.env_id is not None)
        else None
    )
    if env_row is not None:
        summary_parts: list[str] = []
        raw_auth = getattr(env_row, "auth_config", None)
        if isinstance(raw_auth, dict) and str(raw_auth.get("type") or "").strip():
            a_type = str(raw_auth.get("type") or "").strip()
            a_hdr = str(raw_auth.get("inject_header") or "Authorization").strip() or "Authorization"
            a_var = str(raw_auth.get("export_var") or "").strip()
            var_part = f", export_var={a_var}" if a_var else ""
            id_text = _extract_public_auth_identity(raw_auth)
            id_part = f", identity={id_text}" if id_text else ""
            summary_parts.append(f"default_auth={a_type}(inject_header={a_hdr}{var_part}{id_part})")
        raw_profiles = getattr(env_row, "auth_profiles", None)
        if isinstance(raw_profiles, dict) and raw_profiles:
            rendered_profiles: list[str] = []
            for raw_name in sorted(raw_profiles.keys(), key=lambda k: str(k)):
                p_name = str(raw_name).strip()
                if not p_name:
                    continue
                p_cfg = raw_profiles[raw_name]
                p_id = _extract_public_auth_identity(p_cfg) if isinstance(p_cfg, dict) else None
                rendered_profiles.append(f"{p_name}({p_id})" if p_id else p_name)
            if rendered_profiles:
                summary_parts.append(f"auth_profiles=[{', '.join(rendered_profiles)}]")
        if summary_parts:
            env_auth_summary = "; ".join(summary_parts)

    if case_result.case_id is not None:
        hist_rows = list(
            db.scalars(
                select(CaseResult)
                .where(
                    CaseResult.case_id == case_result.case_id,
                    CaseResult.id != case_result.id,
                )
                .order_by(CaseResult.id.desc())
                .limit(5)
            ).all()
        )
        recent_history = [
            {
                "case_result_id": row.id,
                "run_id": row.run_id,
                "status": row.status,
                "attempts": row.attempts,
                "duration_ms": row.duration_ms,
                "error_msg": (row.error_msg or "")[:200],
            }
            for row in hist_rows
        ]

    return DiagnosisContext(
        case_result_id=case_result.id,
        run_id=case_result.run_id,
        case_id=case_result.case_id,
        endpoint_id=endpoint_id,
        case_code=case_code,
        module=module,
        case_name=case_result.case_name,
        case_type=case_type,
        priority=priority,
        preconditions=preconditions,
        expected_result=expected_result,
        status=case_result.status,
        endpoint_known=endpoint_known,
        endpoint_method=endpoint_method,
        endpoint_path=endpoint_path,
        endpoint_summary=endpoint_summary,
        request_schema=request_schema,
        response_schema=response_schema,
        expected_assertions=expected_assertions,
        actual_request=actual_request,
        actual_response=actual_response,
        assertion_results=assertion_results,
        error_msg=case_result.error_msg,
        attempts=int(getattr(case_result, "attempts", 1) or 1),
        contract_drift=contract_drift,
        recent_history=recent_history,
        endpoint_description=endpoint_description,
        contract_verified_unchanged=contract_verified_unchanged,
        auth_profile=auth_profile,
        env_auth_summary=env_auth_summary,
        domain_context_text=merged_domain.prompt_text,
        domain_context_structured=merged_domain.structured_payload,
    )


def _collect_sensitive_assertion_values(assertions: Any) -> list[str]:
    """提取敏感目标断言中的明文 expected，防止静态凭据随断言外发。"""
    values: list[str] = []
    if not isinstance(assertions, list):
        return values
    for rule in assertions:
        if not isinstance(rule, dict):
            continue
        target = rule.get("target")
        if not isinstance(target, str) or not is_sensitive_key_name(target):
            continue
        expected = rule.get("expected")
        candidates = expected if isinstance(expected, list) else [expected]
        for candidate in candidates:
            if (
                isinstance(candidate, str)
                and candidate.strip()
                and not is_placeholder_auth_or_token(candidate)
            ):
                values.append(candidate)
    return values


def build_diagnosis_messages(context: DiagnosisContext) -> list[dict[str, str]]:
    """Build structured system and user messages for 7-category root-cause diagnosis."""
    endpoint_source_note = (
        f"关联接口定义 (endpoint_id={context.endpoint_id})"
        if context.endpoint_known
        else "未知接口文档（未关联 ApiEndpoint，方法与路径来自实际请求快照）"
    )
    case_source_note = (
        f"case_id={context.case_id}"
        if context.case_id is not None
        else "无关联 TestCase（基于执行快照诊断）"
    )

    safe_req_schema = redact_openapi_schema_for_prompt(
        prune_schema_for_prompt(context.request_schema, max_chars=8000)
    )
    safe_resp_schema = redact_openapi_schema_for_prompt(
        prune_schema_for_prompt(context.response_schema, max_chars=8000)
    )
    req_schema_json = json.dumps(safe_req_schema, ensure_ascii=False, indent=2)
    resp_schema_json = json.dumps(safe_resp_schema, ensure_ascii=False, indent=2)
    unresolved_vars = context.actual_request.get("unresolved_vars")
    if not isinstance(unresolved_vars, list) or not unresolved_vars:
        unresolved_vars = find_unresolved_placeholders(context.actual_request)
    unresolved_line = (
        f"- Unresolved Template Variables Detected: {', '.join(str(v) for v in unresolved_vars)}\n"
        if unresolved_vars
        else ""
    )
    auth_profile_line = (
        f"- Auth Profile: {context.auth_profile or 'default (环境默认鉴权)'}\n"
    )
    env_auth_line = (
        f"- Environment Auth Roles: {context.env_auth_summary}\n"
        if context.env_auth_summary
        else ""
    )
    drift_line = (
        "- Contract Drift Detected: True (endpoint contract_hash changed since case baseline)\n"
        if context.contract_drift
        else ""
    )
    assertion_secret_values = _collect_sensitive_assertion_values(context.expected_assertions)
    safe_history = redact_prompt_context(context.recent_history)
    safe_case_name = str(redact_prompt_context(context.case_name or ""))
    safe_summary = str(redact_prompt_context(context.endpoint_summary or ""))
    safe_desc = str(redact_prompt_context(context.endpoint_description or ""))
    safe_domain_text = str(redact_prompt_context(context.domain_context_text or ""))
    safe_preconditions = redact_prompt_context(context.preconditions)
    safe_expected_result = str(redact_prompt_context(context.expected_result or ""))
    safe_expected_assertions = redact_prompt_context(
        context.expected_assertions,
        sensitive_values=assertion_secret_values,
    )
    history_section = (
        "## 6. 最近历史执行记录 (最近 5 次)\n"
        f"{json.dumps(safe_history, ensure_ascii=False, indent=2)}\n\n"
        if context.recent_history
        else ""
    )
    desc_line = (
        f"- Description: {safe_desc}\n"
        if context.endpoint_description
        else ""
    )
    domain_section = (
        "## 1.5 领域业务上下文 (Domain Knowledge Context — 持久化业务/状态机/权限规则)\n"
        f"{safe_domain_text}\n\n"
        if context.domain_context_text
        else ""
    )
    safe_actual_req = redact_prompt_context(context.actual_request)
    safe_actual_resp = redact_prompt_context(context.actual_response)
    safe_assertions = redact_prompt_context(context.assertion_results)
    safe_err_msg = (
        redact_prompt_context(context.error_msg)
        if context.error_msg
        else "(none)"
    )
    user_content = (
        "请对以下失败的 API 测试用例执行结果进行 7 类归因根因诊断：\n\n"
        f"## 1. 接口文档定义（{endpoint_source_note}）\n"
        f"- Method: {context.endpoint_method}\n"
        f"- Path: {context.endpoint_path}\n"
        f"- Summary: {safe_summary}\n"
        f"{desc_line}"
        f"- Request Schema:\n{req_schema_json}\n"
        f"- Response Schema:\n{resp_schema_json}\n\n"
        f"{domain_section}"
        f"## 2. 用例基本信息（{case_source_note}）\n"
        f"- Case Code: {context.case_code or '(none)'} | "
        f"Module: {context.module} | Priority: {context.priority}\n"
        f"- Case Name: {safe_case_name}\n"
        f"- Case Type: {context.case_type}\n"
        f"- Preconditions: {json.dumps(safe_preconditions, ensure_ascii=False)}\n"
        f"- Expected Result Summary: {safe_expected_result or '(none)'}\n"
        f"- Execution Status: {context.status} (attempts={context.attempts})\n"
        f"{auth_profile_line}"
        f"{env_auth_line}"
        f"{unresolved_line}"
        f"{drift_line}"
        f"- Expected Assertions:\n"
        f"{json.dumps(safe_expected_assertions, ensure_ascii=False, indent=2)}\n\n"
        "## 3. 实际请求报文 (actual_request)\n"
        f"{serialize_bounded_json(safe_actual_req, max_chars=6000)}\n\n"
        "## 4. 实际响应报文 (actual_response)\n"
        f"{serialize_bounded_json(safe_actual_resp, max_chars=8000)}\n\n"
        "## 5. 断言失败详情与错误信息\n"
        f"- Error Message: {safe_err_msg}\n"
        f"- Assertion Results:\n"
        f"{serialize_bounded_json(safe_assertions, max_chars=6000)}\n\n"
        f"{history_section}"
        "请严格按照 7 类归因枚举输出原始 JSON（包含 category, confidence, "
        "is_repairable_by_case_update, root_cause, evidence, suggestion），"
        "其中 root_cause、evidence、suggestion 必须使用简体中文输出。"
    )
    return [
        {"role": "system", "content": _DIAGNOSIS_SYSTEM_PROMPT},
        {"role": "user", "content": user_content},
    ]


def _build_mock_context(context: DiagnosisContext) -> dict[str, Any]:
    """Build structured mock_context payload for LLMClient offline diagnosis."""
    safe_case_name = str(redact_prompt_context(context.case_name or ""))
    return {
        "task": "diagnose_case",
        "case_result_id": context.case_result_id,
        "case_name": safe_case_name,
        "case_type": context.case_type,
        "status": context.status,
        "attempts": context.attempts,
        "contract_drift": context.contract_drift,
        "recent_history": redact_prompt_context(context.recent_history),
        "endpoint": {
            "id": context.endpoint_id,
            "known": context.endpoint_known,
            "method": context.endpoint_method,
            "path": context.endpoint_path,
            "summary": redact_prompt_context(context.endpoint_summary),
            "description": redact_prompt_context(context.endpoint_description),
            "request_schema": redact_openapi_schema_for_prompt(context.request_schema),
            "response_schema": redact_openapi_schema_for_prompt(context.response_schema),
        },
        "expected_assertions": redact_prompt_context(
            context.expected_assertions,
            sensitive_values=_collect_sensitive_assertion_values(context.expected_assertions),
        ),
        "actual_request": redact_prompt_context(context.actual_request),
        "actual_response": redact_prompt_context(context.actual_response),
        "assertion_results": redact_prompt_context(context.assertion_results),
        "error_msg": redact_prompt_context(context.error_msg),
        "domain_context": redact_prompt_context(context.domain_context_structured),
    }


def _clean_diagnosis_content(raw_content: str) -> str:
    """Strip surrounding Markdown code fences and ensure non-empty diagnosis text."""
    diagnosis_text = raw_content.strip()
    if diagnosis_text.startswith("```") and diagnosis_text.endswith("```"):
        lines = diagnosis_text.splitlines()
        if len(lines) >= 3:
            unwrapped = "\n".join(lines[1:-1]).strip()
            if unwrapped:
                diagnosis_text = unwrapped
    if not diagnosis_text:
        raise LLMClientError("LLM returned empty diagnosis content")
    return diagnosis_text


_DIAGNOSIS_TOP_KEYS = frozenset(
    {
        "category",
        "confidence",
        "is_repairable_by_case_update",
        "root_cause",
        "evidence",
        "suggestion",
    }
)
_TOP_KEY_LOOKAHEAD_RE = re.compile(
    r'"(' + "|".join(sorted(_DIAGNOSIS_TOP_KEYS)) + r')"\s*:'
)


def _repair_diagnosis_json_syntax(text: str) -> str | None:
    """字符串/括号感知单遍修复常见 JSON 语法小错（尾随逗号、数组漏闭合 ]、轻微截断）。"""
    out: list[str] = []
    stack: list[str] = []
    in_string = False
    escape = False
    n = len(text)
    i = 0

    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            i += 1
            continue

        # 仅在字符串外部执行语法修复，避免误伤诊断说明文案
        if ch == '"' and stack == ["{", "["] and _TOP_KEY_LOOKAHEAD_RE.match(text, i):
            # 识别 "evidence": ["a", "b", "suggestion": "..." 与无逗号紧跟顶层键两种形态
            j = len(out) - 1
            while j >= 0 and out[j] in " \t\r\n":
                j -= 1
            if j >= 0 and out[j] == ",":
                out[j] = "]"
                out.append(", ")
            else:
                out.append("], ")
            stack.pop()
            in_string = True
            out.append(ch)
            i += 1
            continue

        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue

        if ch == ",":
            # 跳过紧跟在 } 或 ] 前的尾随逗号
            k = i + 1
            while k < n and text[k] in " \t\r\n":
                k += 1
            if k < n and text[k] in "}]":
                i += 1
                continue
            out.append(ch)
            i += 1
            continue

        if ch in "{[":
            stack.append(ch)
            out.append(ch)
            i += 1
            continue

        if ch == "}":
            if stack == ["{", "["]:
                out.append("]")
                stack.pop()
            if stack and stack[-1] == "{":
                stack.pop()
            out.append(ch)
            i += 1
            continue

        if ch == "]":
            if stack and stack[-1] == "[":
                stack.pop()
            out.append(ch)
            i += 1
            continue

        out.append(ch)
        i += 1

    if in_string:
        return None
    while stack:
        opener = stack.pop()
        out.append("}" if opener == "{" else "]")
    candidate = "".join(out)
    try:
        parsed = json.loads(candidate)
    except json.JSONDecodeError:
        return None
    return candidate if isinstance(parsed, dict) else None


def _try_parse_diagnosis_dict(raw_content: str) -> tuple[dict[str, Any] | None, str, str | None]:
    """容错解析诊断 JSON 对象；返回 (dict 或 None, 清洗文本, 语法错误说明或 None)。"""
    cleaned = _clean_diagnosis_content(raw_content)
    candidates: list[str] = [cleaned]
    first_brace = cleaned.find("{")
    last_brace = cleaned.rfind("}")
    if first_brace != -1 and last_brace > first_brace:
        sliced = cleaned[first_brace : last_brace + 1]
        if sliced != cleaned:
            candidates.append(sliced)

    last_err: str | None = None
    for cand in candidates:
        try:
            parsed = json.loads(cand)
        except json.JSONDecodeError as exc:
            last_err = f"JSON decode error at line {exc.lineno}, column {exc.colno}: {exc.msg}"
            continue
        if isinstance(parsed, list) and len(parsed) == 1 and isinstance(parsed[0], dict):
            return parsed[0], cleaned, None
        if isinstance(parsed, dict):
            return parsed, cleaned, None
        return None, cleaned, "JSON root is not an object"

    for cand in candidates:
        repaired = _repair_diagnosis_json_syntax(cand)
        if repaired is not None:
            parsed_repaired = json.loads(repaired)
            if isinstance(parsed_repaired, dict):
                return parsed_repaired, repaired, None
    return None, cleaned, last_err or "Invalid JSON diagnosis output"


_ID_PARAM_NAME_RE = re.compile(r"^(?:id|.+_id|.+Id)$")
_INT_LITERAL_RE = re.compile(r"^-?\d+$")
_ZERO_TIME_PREFIX = "0001-01-01"


def _response_schema_declares_status(response_schema: dict[str, Any] | None, code: str) -> bool:
    if not isinstance(response_schema, dict):
        return False
    for key in ("responses", "error_responses"):
        mapping = response_schema.get(key)
        if isinstance(mapping, dict) and any(str(k).strip() == code for k in mapping):
            return True
    err_codes = response_schema.get("error_codes")
    if isinstance(err_codes, list) and any(str(c).strip() == code for c in err_codes):
        return True
    return False


def _detect_non_positive_id_2xx_anomaly(
    context: DiagnosisContext,
) -> Literal["real_bug", "indeterminate"] | None:
    """检测主键路径参数 <= 0 却返回 2xx 的异常（区分零值对象逃逸与契约含 404 空响应）。"""
    if not context.endpoint_known:
        return None
    unresolved = context.actual_request.get("unresolved_vars")
    if isinstance(unresolved, list) and unresolved:
        return None
    if find_unresolved_placeholders(context.actual_request):
        return None

    status_code = context.actual_response.get("status_code")
    if not isinstance(status_code, int) or isinstance(status_code, bool):
        return None
    if not (200 <= status_code < 300):
        return None

    def _parse_expected_code(val: Any) -> int | None:
        if isinstance(val, int) and not isinstance(val, bool):
            return val
        if isinstance(val, str) and val.strip().isdigit():
            return int(val.strip())
        return None

    expected_codes: list[int] = []
    for rule in context.expected_assertions:
        if not isinstance(rule, dict) or rule.get("type") != "status_code":
            continue
        exp = rule.get("expected")
        parsed_single = _parse_expected_code(exp)
        if parsed_single is not None:
            expected_codes.append(parsed_single)
        elif isinstance(exp, list):
            for x in exp:
                parsed_item = _parse_expected_code(x)
                if parsed_item is not None:
                    expected_codes.append(parsed_item)
    if not expected_codes or not all(400 <= c < 500 for c in expected_codes):
        return None

    raw_actual_path = context.actual_request.get("path")
    if not isinstance(raw_actual_path, str) or not raw_actual_path.strip():
        raw_url = context.actual_request.get("url")
        if isinstance(raw_url, str) and raw_url.strip():
            raw_actual_path = urlsplit(raw_url).path
        else:
            return None
    # 剥离 @service_alias 前缀并兼容 base_url 带路径前缀（如 /api/v1）的后缀对齐
    cleaned_actual = raw_actual_path.split("?", 1)[0].strip()
    if cleaned_actual.startswith("@") and "/" in cleaned_actual:
        cleaned_actual = cleaned_actual.split("/", 1)[1]
    actual_path = cleaned_actual.strip("/")
    template_path = context.endpoint_path.strip("/")
    actual_segs = actual_path.split("/") if actual_path else []
    template_segs = template_path.split("/") if template_path else []
    if not template_segs or len(actual_segs) < len(template_segs):
        return None
    aligned_actual_segs = actual_segs[-len(template_segs) :]

    has_non_positive_id = False
    for tpl_seg, act_seg in zip(template_segs, aligned_actual_segs, strict=True):
        if tpl_seg.startswith("{") and tpl_seg.endswith("}"):
            param_name = tpl_seg[1:-1].strip()
            if _ID_PARAM_NAME_RE.match(param_name) and _INT_LITERAL_RE.match(act_seg):
                if int(act_seg) <= 0:
                    has_non_positive_id = True
        elif tpl_seg != act_seg:
            # 静态路径段必须精确一致，防止误命中其他接口
            return None
    if not has_non_positive_id:
        return None

    def _has_zero_entity_signal(node: Any, depth: int = 0) -> bool:
        if depth > 4 or not isinstance(node, dict):
            return False
        raw_id = node.get("id")
        if raw_id == 0 and isinstance(raw_id, int) and not isinstance(raw_id, bool):
            return True
        if any(isinstance(v, str) and v.startswith(_ZERO_TIME_PREFIX) for v in node.values()):
            return True
        for key in ("data", "result", "item", "payload", "record", "object"):
            child = node.get(key)
            if isinstance(child, dict) and _has_zero_entity_signal(child, depth + 1):
                return True
        return False

    resp_json = context.actual_response.get("json")
    if _has_zero_entity_signal(resp_json):
        return "real_bug"

    if context.case_type in {"boundary", "negative"} and (
        _response_schema_declares_status(context.response_schema, "404")
        or _response_schema_declares_status(context.response_schema, "400")
    ):
        doc_text = f"{context.endpoint_summary or ''} {context.endpoint_description or ''}"
        if "idempotent" not in doc_text.lower() and "幂等" not in doc_text:
            return "indeterminate"
    return None


_TRANSITION_PAIR_RE = re.compile(
    r"([a-zA-Z0-9_\-]+)\s*(?:->|→|=>)\s*([a-zA-Z0-9_\-]+)",
)
_STATUS_BODY_KEYS = (
    "target_status",
    "next_status",
    "to_status",
    "target_state",
    "status",
    "state",
)


def _detect_domain_state_machine_2xx_violation(context: DiagnosisContext) -> str | None:
    """确定性状态机护栏：请求命中持久化 forbidden_transitions 且服务端返 2xx 时返回命中规则文本。"""
    domain_struct = context.domain_context_structured or {}
    state_machines = domain_struct.get("state_machines")
    if not isinstance(state_machines, list) or not state_machines:
        return None
    unresolved = context.actual_request.get("unresolved_vars")
    if isinstance(unresolved, list) and unresolved:
        return None
    if find_unresolved_placeholders(context.actual_request):
        return None
    status_code = context.actual_response.get("status_code")
    if not isinstance(status_code, int) or isinstance(status_code, bool):
        return None
    if not (200 <= status_code < 300):
        return None

    expected_codes: list[int] = []
    for rule in context.expected_assertions:
        if not isinstance(rule, dict) or rule.get("type") != "status_code":
            continue
        exp = rule.get("expected")
        if isinstance(exp, int) and not isinstance(exp, bool):
            expected_codes.append(exp)
        elif isinstance(exp, list):
            expected_codes.extend(
                int(c) for c in exp if isinstance(c, int) and not isinstance(c, bool)
            )
    if not expected_codes or not all(400 <= c < 500 for c in expected_codes):
        return None

    req_body = context.actual_request.get("json_body")
    req_query = context.actual_request.get("query")
    req_status_val: str | None = None
    for src in (req_body, req_query):
        if not isinstance(src, dict):
            continue
        for k in _STATUS_BODY_KEYS:
            val = src.get(k)
            if isinstance(val, str) and val.strip():
                req_status_val = val.strip().lower()
                break
        if req_status_val:
            break
    if not req_status_val:
        return None

    case_signal = " ".join(
        [
            context.case_name or "",
            context.expected_result or "",
            " ".join(context.preconditions or ()),
            context.endpoint_path or "",
        ]
    ).lower()

    for sm in state_machines:
        if not isinstance(sm, dict):
            continue
        entity = str(sm.get("entity") or "").strip()
        for raw_ft in sm.get("forbidden_transitions") or []:
            ft_text = str(raw_ft or "").strip()
            for match in _TRANSITION_PAIR_RE.finditer(ft_text):
                src_state = match.group(1).strip().lower()
                dst_state = match.group(2).strip().lower()
                if dst_state == req_status_val and (
                    src_state in case_signal
                    or (entity and entity.lower() in case_signal)
                    or "transition" in (context.endpoint_path or "").lower()
                ):
                    return f"{entity or 'entity'}: {src_state} -> {dst_state}"
    return None


def _normalize_diagnosis_output(
    raw_content: str,
    *,
    contract_verified_unchanged: bool = False,
    non_positive_id_anomaly: Literal["real_bug", "indeterminate"] | None = None,
    forbidden_transition_hit: str | None = None,
) -> tuple[str, str]:
    """规范化诊断输出并强制执行 real_bug/非自修类别、契约未变更与非正主键边界护栏。"""
    parsed, cleaned, parse_err = _try_parse_diagnosis_dict(raw_content)
    if parse_err is not None or parsed is None:
        return cleaned, "indeterminate"

    raw_cat = parsed.get("category")
    if not isinstance(raw_cat, str) or raw_cat.strip() not in DIAGNOSIS_CATEGORIES:
        # 向下兼容旧版 LLM 仅返回 root_cause/evidence/suggestion 的格式：不报错，归为 indeterminate
        return cleaned, "indeterminate"

    category = raw_cat.strip()

    def _append_guardrail_note(note: str) -> None:
        orig_root = str(parsed.get("root_cause") or "").strip()
        parsed["root_cause"] = f"{orig_root} {note}".strip()
        orig_evidence = parsed.get("evidence")
        if isinstance(orig_evidence, list):
            parsed["evidence"] = [*orig_evidence, note]
        elif isinstance(orig_evidence, str) and orig_evidence.strip():
            parsed["evidence"] = f"{orig_evidence.strip()}\n{note}"
        else:
            parsed["evidence"] = note

    # 确定性护栏：用例基线指纹与当前契约哈希一致时，契约未变更，不得误判为 contract_change
    if category == "contract_change" and contract_verified_unchanged:
        category = "outdated_case"
        parsed["category"] = "outdated_case"
        _append_guardrail_note(
            "[系统护栏改判] 用例 contract_fingerprint 与接口当前 contract_hash 一致，"
            "OpenAPI 契约未发生变更，已由 contract_change 改判为 outdated_case。"
        )

    # 确定性护栏：非正主键路径参数返回 2xx（防止零值逃逸漏报或诱导自动放宽边界断言为 200）
    if non_positive_id_anomaly == "real_bug" and category != "real_bug":
        prev_cat = category
        category = "real_bug"
        parsed["category"] = "real_bug"
        parsed["is_repairable_by_case_update"] = False
        _append_guardrail_note(
            "[系统护栏改判] 检测到路径主键 ID <= 0 且期望 4xx 时服务端返回 2xx 零值对象逃逸"
            f"（如 id=0 或 0001-01-01 零值时间），已由 {prev_cat} 改判为 real_bug 并禁止自修。"
        )
    elif (
        non_positive_id_anomaly == "indeterminate"
        and category in {"outdated_case", "contract_change"}
    ):
        prev_cat = category
        category = "indeterminate"
        parsed["category"] = "indeterminate"
        parsed["is_repairable_by_case_update"] = False
        _append_guardrail_note(
            "[系统护栏改判] 契约显式声明 404 且未注明幂等删除，路径主键 ID <= 0 边界返回 2xx，"
            f"已由 {prev_cat} 改判为 indeterminate 并禁止自动放宽断言为 200，请人工核实。"
        )

    # 确定性领域状态机护栏：forbidden_transitions 禁止流转被服务端 2xx 放行，必判 real_bug
    if forbidden_transition_hit and category != "real_bug":
        prev_cat = category
        category = "real_bug"
        parsed["category"] = "real_bug"
        parsed["is_repairable_by_case_update"] = False
        _append_guardrail_note(
            f"[领域规则护栏改判] 持久化领域状态机明确禁止流转（{forbidden_transition_hit}），"
            f"用例期望 4xx 而服务端返 2xx，已由 {prev_cat} 改判为 real_bug 并禁止自动自修。"
        )

    # 强制护栏：real_bug / env_issue / network_error / indeterminate 严禁自动修改用例
    if category in NON_REPAIRABLE_CATEGORIES:
        parsed["is_repairable_by_case_update"] = False
    else:
        parsed["is_repairable_by_case_update"] = bool(
            parsed.get("is_repairable_by_case_update", True)
        )

    raw_conf = parsed.get("confidence")
    if isinstance(raw_conf, (int, float)) and not isinstance(raw_conf, bool):
        parsed["confidence"] = round(max(0.0, min(1.0, float(raw_conf))), 2)
    else:
        parsed["confidence"] = 0.7

    return json.dumps(parsed, ensure_ascii=False), category


async def _complete_and_normalize_diagnosis(
    db: Session,
    *,
    active_client: LLMClient,
    messages: list[dict[str, str]],
    llm_config_id: int | None,
    mock_context: dict[str, Any],
    operation_type: str,
    project_id: int | None,
    user_id: int | None,
    contract_verified_unchanged: bool,
    non_positive_id_anomaly: Literal["real_bug", "indeterminate"] | None = None,
    forbidden_transition_hit: str | None = None,
) -> tuple[str, str]:
    """调用 LLM 诊断并执行单次精简 JSON 语法修复重试（仅在语法损坏且非 mock 时触发）。"""
    completion = await active_client.chat_completion(
        db,
        messages,
        llm_config_id=llm_config_id,
        task_type="diagnose",
        mock_context=mock_context,
        operation_type=operation_type,
        project_id=project_id,
        user_id=user_id,
    )
    parsed, _cleaned, parse_err = _try_parse_diagnosis_dict(completion.content)
    if parse_err is None and parsed is not None:
        return _normalize_diagnosis_output(
            completion.content,
            contract_verified_unchanged=contract_verified_unchanged,
            non_positive_id_anomaly=non_positive_id_anomaly,
            forbidden_transition_hit=forbidden_transition_hit,
        )

    if completion.mode != "mock":
        repair_messages = [
            {
                "role": "system",
                "content": (
                    "你是 JSON 语法修复器。仅修复下方诊断文本的 JSON 语法错误，"
                    "严禁更改原诊断结论、证据或字段语义；仅输出包含 "
                    "category、confidence、is_repairable_by_case_update、"
                    "root_cause、evidence、suggestion 的合法 JSON 对象。"
                ),
            },
            {
                "role": "user",
                "content": (
                    f"解析报错：{parse_err}\n"
                    f"待修复原文：\n{completion.content.strip()[:6000]}"
                ),
            },
        ]
        try:
            repaired_completion = await active_client.chat_completion(
                db,
                repair_messages,
                llm_config_id=llm_config_id,
                task_type="diagnose",
                operation_type=f"{operation_type}_repair",
                project_id=project_id,
                user_id=user_id,
                max_retries_override=0,
            )
            repaired_parsed, _, repaired_err = _try_parse_diagnosis_dict(
                repaired_completion.content
            )
            if repaired_err is None and repaired_parsed is not None:
                return _normalize_diagnosis_output(
                    repaired_completion.content,
                    contract_verified_unchanged=contract_verified_unchanged,
                    non_positive_id_anomaly=non_positive_id_anomaly,
                    forbidden_transition_hit=forbidden_transition_hit,
                )
        except asyncio.CancelledError:
            raise
        except Exception:
            # 修复重试失败（如 429 配额耗尽/502/超时）时保留首轮结果降级，绝不中断诊断流程
            pass

    return _normalize_diagnosis_output(
        completion.content,
        contract_verified_unchanged=contract_verified_unchanged,
        non_positive_id_anomaly=non_positive_id_anomaly,
        forbidden_transition_hit=forbidden_transition_hit,
    )


async def diagnose_case_result(
    db: Session,
    crid: int,
    *,
    llm_config_id: int | None = None,
    llm_client: LLMClient | None = None,
    user_id: int | None = None,
) -> CaseResult:
    """Diagnose a failed/error CaseResult using LLMClient and persist ai_diagnosis & category."""
    case_result = db.get(CaseResult, crid)
    if case_result is None:
        raise CaseResultNotFoundError(f"Case result {crid} not found")

    if case_result.status == "passed" or case_result.status not in _DIAGNOSABLE_STATUSES:
        raise InvalidCaseDiagnosisStateError(
            f"Case result {crid} has status '{case_result.status}'; "
            "only 'failed' or 'error' case results can be diagnosed"
        )

    context = build_diagnosis_context(db, case_result)
    messages = build_diagnosis_messages(context)
    mock_context = _build_mock_context(context)

    project_id_val: int | None = None
    if case_result.case_id is not None:
        tc_row = db.get(TestCase, case_result.case_id)
        if tc_row is not None:
            project_id_val = tc_row.project_id
    if project_id_val is None:
        run_row = db.get(TestRun, case_result.run_id)
        if run_row is not None and run_row.suite is not None:
            project_id_val = run_row.suite.project_id

    active_client = llm_client or LLMClient()
    if db.in_transaction():
        db.commit()
    diagnosis_text, category = await _complete_and_normalize_diagnosis(
        db,
        active_client=active_client,
        messages=messages,
        llm_config_id=llm_config_id,
        mock_context=mock_context,
        operation_type="diagnose",
        project_id=project_id_val,
        user_id=user_id,
        contract_verified_unchanged=context.contract_verified_unchanged,
        non_positive_id_anomaly=_detect_non_positive_id_2xx_anomaly(context),
        forbidden_transition_hit=_detect_domain_state_machine_2xx_violation(context),
    )
    case_result.ai_diagnosis = diagnosis_text
    case_result.diagnosis_category = category
    db.add(case_result)
    db.commit()
    db.refresh(case_result)
    return case_result


async def diagnose_run_failed_cases(
    db: Session,
    run_id: int,
    *,
    llm_config_id: int | None = None,
    force: bool = False,
    llm_client: LLMClient | None = None,
    concurrency: int = 3,
    user_id: int | None = None,
) -> BatchDiagnoseResult:
    """Diagnose all failed/error CaseResults in a finished TestRun with bounded concurrency."""
    test_run = db.get(TestRun, run_id)
    if test_run is None:
        raise TestRunNotFoundError(f"Test run {run_id} not found")
    if test_run.status in {"pending", "running"}:
        raise RunNotDiagnosableStateError(
            f"Test run {run_id} is currently '{test_run.status}'; "
            "wait for completion or cancel first"
        )

    active_client = llm_client or LLMClient()
    active_settings = active_client._settings or get_settings()

    failed_results = list(
        db.scalars(
            select(CaseResult)
            .where(
                CaseResult.run_id == run_id,
                CaseResult.status.in_(sorted(_DIAGNOSABLE_STATUSES)),
            )
            .order_by(CaseResult.id)
        ).all()
    )

    if not failed_results:
        return BatchDiagnoseResult(
            run_id=run_id,
            total_failed=0,
            diagnosed=0,
            skipped=0,
            failed_diagnoses=[],
            case_results=[],
        )

    targets: list[tuple[CaseResult, DiagnosisContext, list[dict[str, str]], dict[str, Any]]] = []
    skipped = 0
    for item in failed_results:
        if not force and item.ai_diagnosis and item.ai_diagnosis.strip():
            skipped += 1
            continue
        context = build_diagnosis_context(db, item)
        targets.append(
            (item, context, build_diagnosis_messages(context), _build_mock_context(context))
        )

    if not targets:
        return BatchDiagnoseResult(
            run_id=run_id,
            total_failed=len(failed_results),
            diagnosed=0,
            skipped=skipped,
            failed_diagnoses=[],
            case_results=failed_results,
        )

    batch_project_id = test_run.suite.project_id if test_run.suite is not None else None
    check_daily_token_quota(db, project_id=batch_project_id, settings=active_settings)

    item_session_factory = session_factory_from_db(db)
    # 并发调用外部 LLM 前释放请求级数据库连接池事务，防止长耗时 IDLE IN TRANSACTION
    if db.in_transaction():
        db.commit()
    semaphore = asyncio.Semaphore(max(1, concurrency))

    async def _run_one(
        case_result: CaseResult,
        context: DiagnosisContext,
        messages: list[dict[str, str]],
        mock_context: dict[str, Any],
    ) -> tuple[CaseResult, str | None, str | None, Exception | None]:
        async with semaphore:
            try:
                with item_session_factory() as item_db:
                    norm_text, cat = await _complete_and_normalize_diagnosis(
                        item_db,
                        active_client=active_client,
                        messages=messages,
                        llm_config_id=llm_config_id,
                        mock_context=mock_context,
                        operation_type="diagnose_batch",
                        project_id=batch_project_id,
                        user_id=user_id,
                        contract_verified_unchanged=context.contract_verified_unchanged,
                        non_positive_id_anomaly=_detect_non_positive_id_2xx_anomaly(context),
                        forbidden_transition_hit=_detect_domain_state_machine_2xx_violation(
                            context
                        ),
                    )
                return case_result, norm_text, cat, None
            except Exception as exc:
                return case_result, None, None, exc

    outcomes = await asyncio.gather(
        *[_run_one(cr, ctx, msgs, mctx) for cr, ctx, msgs, mctx in targets]
    )

    diagnosed_count = 0
    failed_diagnoses: list[dict[str, Any]] = []
    first_fatal_exc: Exception | None = None
    for case_result, diagnosis_text, category, item_exc in outcomes:
        if diagnosis_text is not None:
            case_result.ai_diagnosis = diagnosis_text
            case_result.diagnosis_category = category or "indeterminate"
            db.add(case_result)
            diagnosed_count += 1
        else:
            if first_fatal_exc is None and isinstance(
                item_exc, (LLMQuotaExceededError, LLMServiceUnavailableError, LLMClientError)
            ):
                first_fatal_exc = item_exc
            err_msg = str(item_exc) if item_exc is not None else "Unknown diagnosis error"
            failed_diagnoses.append(
                {
                    "case_result_id": case_result.id,
                    "case_name": case_result.case_name,
                    "error": err_msg,
                }
            )

    if diagnosed_count > 0:
        db.commit()
        for cr, diagnosis_text, _cat, _exc in outcomes:
            if diagnosis_text is not None:
                db.refresh(cr)
    elif failed_diagnoses:
        if first_fatal_exc is not None:
            raise first_fatal_exc
        raise LLMClientError(
            f"Failed to diagnose all {len(failed_diagnoses)} case(s): "
            f"{failed_diagnoses[0]['error']}"
        )

    return BatchDiagnoseResult(
        run_id=run_id,
        total_failed=len(failed_results),
        diagnosed=diagnosed_count,
        skipped=skipped,
        failed_diagnoses=failed_diagnoses,
        case_results=failed_results,
    )
