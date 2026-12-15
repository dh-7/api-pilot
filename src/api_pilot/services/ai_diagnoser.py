"""AI root-cause diagnosis service with 7-category classification and real_bug guardrails."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.core.config import get_settings
from api_pilot.core.llm_client import (
    LLMClient,
    LLMClientError,
    check_daily_token_quota,
    record_llm_usage,
    resolve_llm_config,
)
from api_pilot.engine.extractor import find_unresolved_placeholders
from api_pilot.models import ApiEndpoint, CaseResult, TestCase, TestRun
from api_pilot.services.runner_service import TestRunNotFoundError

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
    )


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

    req_schema_json = json.dumps(context.request_schema, ensure_ascii=False, indent=2)
    resp_schema_json = json.dumps(context.response_schema, ensure_ascii=False, indent=2)
    unresolved_vars = context.actual_request.get("unresolved_vars")
    if not isinstance(unresolved_vars, list) or not unresolved_vars:
        unresolved_vars = find_unresolved_placeholders(context.actual_request)
    unresolved_line = (
        f"- Unresolved Template Variables Detected: {', '.join(str(v) for v in unresolved_vars)}\n"
        if unresolved_vars
        else ""
    )
    drift_line = (
        "- Contract Drift Detected: True (endpoint contract_hash changed since case baseline)\n"
        if context.contract_drift
        else ""
    )
    history_section = (
        "## 6. 最近历史执行记录 (最近 5 次)\n"
        f"{json.dumps(context.recent_history, ensure_ascii=False, indent=2)}\n\n"
        if context.recent_history
        else ""
    )
    desc_line = (
        f"- Description: {context.endpoint_description}\n"
        if context.endpoint_description
        else ""
    )
    user_content = (
        "请对以下失败的 API 测试用例执行结果进行 7 类归因根因诊断：\n\n"
        f"## 1. 接口文档定义（{endpoint_source_note}）\n"
        f"- Method: {context.endpoint_method}\n"
        f"- Path: {context.endpoint_path}\n"
        f"- Summary: {context.endpoint_summary}\n"
        f"{desc_line}"
        f"- Request Schema:\n{req_schema_json}\n"
        f"- Response Schema:\n{resp_schema_json}\n\n"
        f"## 2. 用例基本信息（{case_source_note}）\n"
        f"- Case Code: {context.case_code or '(none)'} | "
        f"Module: {context.module} | Priority: {context.priority}\n"
        f"- Case Name: {context.case_name}\n"
        f"- Case Type: {context.case_type}\n"
        f"- Preconditions: {json.dumps(context.preconditions, ensure_ascii=False)}\n"
        f"- Expected Result Summary: {context.expected_result or '(none)'}\n"
        f"- Execution Status: {context.status} (attempts={context.attempts})\n"
        f"{unresolved_line}"
        f"{drift_line}"
        f"- Expected Assertions:\n"
        f"{json.dumps(context.expected_assertions, ensure_ascii=False, indent=2)}\n\n"
        "## 3. 实际请求报文 (actual_request)\n"
        f"{json.dumps(context.actual_request, ensure_ascii=False, indent=2)}\n\n"
        "## 4. 实际响应报文 (actual_response)\n"
        f"{json.dumps(context.actual_response, ensure_ascii=False, indent=2)}\n\n"
        "## 5. 断言失败详情与错误信息\n"
        f"- Error Message: {context.error_msg or '(none)'}\n"
        f"- Assertion Results:\n"
        f"{json.dumps(context.assertion_results, ensure_ascii=False, indent=2)}\n\n"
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
    return {
        "task": "diagnose_case",
        "case_result_id": context.case_result_id,
        "case_name": context.case_name,
        "case_type": context.case_type,
        "status": context.status,
        "attempts": context.attempts,
        "contract_drift": context.contract_drift,
        "recent_history": context.recent_history,
        "endpoint": {
            "id": context.endpoint_id,
            "known": context.endpoint_known,
            "method": context.endpoint_method,
            "path": context.endpoint_path,
            "summary": context.endpoint_summary,
            "description": context.endpoint_description,
            "request_schema": context.request_schema,
            "response_schema": context.response_schema,
        },
        "expected_assertions": context.expected_assertions,
        "actual_request": context.actual_request,
        "actual_response": context.actual_response,
        "assertion_results": context.assertion_results,
        "error_msg": context.error_msg,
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


def _normalize_diagnosis_output(
    raw_content: str,
    *,
    contract_verified_unchanged: bool = False,
) -> tuple[str, str]:
    """规范化诊断输出并强制执行 real_bug/非自修类别护栏及契约未变更防误判护栏。"""
    cleaned = _clean_diagnosis_content(raw_content)
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError:
        return cleaned, "indeterminate"

    if not isinstance(parsed, dict):
        return cleaned, "indeterminate"

    raw_cat = parsed.get("category")
    if not isinstance(raw_cat, str) or raw_cat.strip() not in DIAGNOSIS_CATEGORIES:
        # 向下兼容旧版 LLM 仅返回 root_cause/evidence/suggestion 的格式：不报错，归为 indeterminate
        return cleaned, "indeterminate"

    category = raw_cat.strip()
    # 确定性护栏：用例基线指纹与当前契约哈希一致时，契约未变更，不得误判为 contract_change
    if category == "contract_change" and contract_verified_unchanged:
        category = "outdated_case"
        parsed["category"] = "outdated_case"
        note = (
            "[系统护栏改判] 用例 contract_fingerprint 与接口当前 contract_hash 一致，"
            "OpenAPI 契约未发生变更，已由 contract_change 改判为 outdated_case。"
        )
        orig_root = str(parsed.get("root_cause") or "").strip()
        parsed["root_cause"] = f"{orig_root} {note}".strip()
        orig_evidence = parsed.get("evidence")
        if isinstance(orig_evidence, list):
            parsed["evidence"] = [*orig_evidence, note]
        elif isinstance(orig_evidence, str) and orig_evidence.strip():
            parsed["evidence"] = f"{orig_evidence.strip()}\n{note}"
        else:
            parsed["evidence"] = note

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
    completion = await active_client.chat_completion(
        db,
        messages,
        llm_config_id=llm_config_id,
        mock_context=mock_context,
        operation_type="diagnose",
        project_id=project_id_val,
        user_id=user_id,
    )

    diagnosis_text, category = _normalize_diagnosis_output(
        completion.content,
        contract_verified_unchanged=context.contract_verified_unchanged,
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
    resolved_config = resolve_llm_config(
        db,
        llm_config_id=llm_config_id,
        settings=active_client._settings or get_settings(),
    )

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
    check_daily_token_quota(db, project_id=batch_project_id)

    semaphore = asyncio.Semaphore(max(1, concurrency))

    async def _run_one(
        case_result: CaseResult,
        context: DiagnosisContext,
        messages: list[dict[str, str]],
        mock_context: dict[str, Any],
    ) -> tuple[CaseResult, str | None, str | None, str | None, Any]:
        async with semaphore:
            try:
                completion = await active_client.complete_with_config(
                    resolved_config,
                    messages,
                    mock_context=mock_context,
                )
                norm_text, cat = _normalize_diagnosis_output(
                    completion.content,
                    contract_verified_unchanged=context.contract_verified_unchanged,
                )
                return case_result, norm_text, cat, None, completion
            except Exception as exc:
                return case_result, None, None, str(exc), None

    outcomes = await asyncio.gather(
        *[_run_one(cr, ctx, msgs, mctx) for cr, ctx, msgs, mctx in targets]
    )

    diagnosed_count = 0
    failed_diagnoses: list[dict[str, Any]] = []
    for case_result, diagnosis_text, category, err_msg, completion_obj in outcomes:
        if diagnosis_text is not None:
            case_result.ai_diagnosis = diagnosis_text
            case_result.diagnosis_category = category or "indeterminate"
            db.add(case_result)
            diagnosed_count += 1
            if completion_obj is not None:
                record_llm_usage(
                    db,
                    resolved=resolved_config,
                    operation_type="diagnose_batch",
                    project_id=batch_project_id,
                    user_id=user_id,
                    prompt_tokens=completion_obj.prompt_tokens,
                    completion_tokens=completion_obj.completion_tokens,
                    total_tokens=completion_obj.total_tokens,
                    latency_ms=completion_obj.latency_ms,
                    status="success",
                )
        else:
            record_llm_usage(
                db,
                resolved=resolved_config,
                operation_type="diagnose_batch",
                project_id=batch_project_id,
                user_id=user_id,
                status="error",
                error_msg=err_msg,
            )
            failed_diagnoses.append(
                {
                    "case_result_id": case_result.id,
                    "case_name": case_result.case_name,
                    "error": err_msg or "Unknown diagnosis error",
                }
            )

    if diagnosed_count > 0:
        db.commit()
        for cr, diagnosis_text, _cat, _err, _comp in outcomes:
            if diagnosis_text is not None:
                db.refresh(cr)
    elif failed_diagnoses:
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
