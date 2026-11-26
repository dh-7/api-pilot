"""AI root-cause diagnosis service for failed or errored test case results."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.core.config import get_settings
from api_pilot.core.llm_client import LLMClient, LLMClientError, resolve_llm_config
from api_pilot.engine.extractor import find_unresolved_placeholders
from api_pilot.models import ApiEndpoint, CaseResult, TestCase, TestRun
from api_pilot.services.runner_service import TestRunNotFoundError

_DIAGNOSIS_SYSTEM_PROMPT = """You are a senior API backend & QA reliability engineer.
Analyze the failed API test execution by comparing the OpenAPI endpoint contract,
expected test assertions, actual HTTP request, actual HTTP response, and assertion errors.

Check carefully for confounding test-case or chaining issues before attributing a failure
solely to server auth or business logic:
- Unresolved {{var_name}} placeholders in actual_request indicate an upstream extraction
  failure or an invented undefined placeholder.
- Missing schema fields with explicit "example"/"default" (e.g., an optional "id" field) or
  partial OR-alternative security headers may explain unexpected 500 or 200 responses.

Provide a clear, actionable root-cause diagnosis as raw JSON (without markdown code fences)
with keys "root_cause", "evidence", and "suggestion".
Never output executable code or shell commands."""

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
    """Aggregated endpoint contract, test case expectation, and execution snapshot."""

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
    """Aggregate endpoint doc, case metadata, request/response, and assertion details."""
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
    )


def build_diagnosis_messages(context: DiagnosisContext) -> list[dict[str, str]]:
    """Build structured system and user messages for root-cause diagnosis."""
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
    user_content = (
        "请对以下失败的 API 测试用例执行结果进行根因诊断：\n\n"
        f"## 1. 接口文档定义（{endpoint_source_note}）\n"
        f"- Method: {context.endpoint_method}\n"
        f"- Path: {context.endpoint_path}\n"
        f"- Summary: {context.endpoint_summary}\n"
        f"- Request Schema:\n{req_schema_json}\n"
        f"- Response Schema:\n{resp_schema_json}\n\n"
        f"## 2. 用例基本信息（{case_source_note}）\n"
        f"- Case Code: {context.case_code or '(none)'} | "
        f"Module: {context.module} | Priority: {context.priority}\n"
        f"- Case Name: {context.case_name}\n"
        f"- Case Type: {context.case_type}\n"
        f"- Preconditions: {json.dumps(context.preconditions, ensure_ascii=False)}\n"
        f"- Expected Result Summary: {context.expected_result or '(none)'}\n"
        f"- Execution Status: {context.status}\n"
        f"{unresolved_line}"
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
        "请指出根本原因（业务缺陷、校验缺失、鉴权越权、环境故障或用例预期偏差）、关键证据与修复建议。"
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
        "endpoint": {
            "id": context.endpoint_id,
            "known": context.endpoint_known,
            "method": context.endpoint_method,
            "path": context.endpoint_path,
            "summary": context.endpoint_summary,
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


async def diagnose_case_result(
    db: Session,
    crid: int,
    *,
    llm_config_id: int | None = None,
    llm_client: LLMClient | None = None,
) -> CaseResult:
    """Diagnose a failed/error CaseResult using LLMClient and persist ai_diagnosis."""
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

    active_client = llm_client or LLMClient()
    completion = await active_client.chat_completion(
        db,
        messages,
        llm_config_id=llm_config_id,
        mock_context=mock_context,
    )

    diagnosis_text = _clean_diagnosis_content(completion.content)
    case_result.ai_diagnosis = diagnosis_text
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

    targets: list[tuple[CaseResult, list[dict[str, str]], dict[str, Any]]] = []
    skipped = 0
    for item in failed_results:
        if not force and item.ai_diagnosis and item.ai_diagnosis.strip():
            skipped += 1
            continue
        context = build_diagnosis_context(db, item)
        targets.append((item, build_diagnosis_messages(context), _build_mock_context(context)))

    if not targets:
        return BatchDiagnoseResult(
            run_id=run_id,
            total_failed=len(failed_results),
            diagnosed=0,
            skipped=skipped,
            failed_diagnoses=[],
            case_results=failed_results,
        )

    semaphore = asyncio.Semaphore(max(1, concurrency))

    async def _run_one(
        case_result: CaseResult,
        messages: list[dict[str, str]],
        mock_context: dict[str, Any],
    ) -> tuple[CaseResult, str | None, str | None]:
        async with semaphore:
            try:
                completion = await active_client.complete_with_config(
                    resolved_config,
                    messages,
                    mock_context=mock_context,
                )
                return case_result, _clean_diagnosis_content(completion.content), None
            except Exception as exc:
                return case_result, None, str(exc)

    outcomes = await asyncio.gather(
        *[_run_one(cr, msgs, mctx) for cr, msgs, mctx in targets]
    )

    diagnosed_count = 0
    failed_diagnoses: list[dict[str, Any]] = []
    for case_result, diagnosis_text, err_msg in outcomes:
        if diagnosis_text is not None:
            case_result.ai_diagnosis = diagnosis_text
            db.add(case_result)
            diagnosed_count += 1
        else:
            failed_diagnoses.append(
                {
                    "case_result_id": case_result.id,
                    "case_name": case_result.case_name,
                    "error": err_msg or "Unknown diagnosis error",
                }
            )

    if diagnosed_count > 0:
        db.commit()
        for cr, diagnosis_text, _err in outcomes:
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
