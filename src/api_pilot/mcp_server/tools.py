"""10 个核心 MCP Tools 业务逻辑与严格安全护栏实现（绝不自动 apply 修复）。"""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any

from mcp.types import CallToolResult, TextContent

from api_pilot.mcp_server.client import ApiPilotApiError, ApiPilotHttpClient
from api_pilot.mcp_server.schemas import (
    DebugCaseInput,
    DiagnoseCaseResultInput,
    GetRunSummaryInput,
    ImportOrDiffOpenApiInput,
    ImportRecordedHarInput,
    ListProjectEndpointsInput,
    ListProjectResourcesInput,
    ProposeAndVerifyRepairInput,
    RunSuiteInput,
    SyncDomainContextInput,
    summarize_endpoint,
    summarize_environment,
    summarize_failed_case_result,
    summarize_suite,
    truncate_for_context,
)

# 与服务端 ai_diagnoser 保持严格同步的 7 类归因边界
REPAIRABLE_CATEGORIES: frozenset[str] = frozenset(
    {"outdated_case", "contract_change", "invalid_test_data"}
)
NON_REPAIRABLE_CATEGORIES: frozenset[str] = frozenset(
    {"real_bug", "env_issue", "network_error", "indeterminate"}
)
_TERMINAL_RUN_STATUSES: frozenset[str] = frozenset(
    {"completed", "failed", "cancelled", "timed_out", "interrupted"}
)


def _ok_result(client: ApiPilotHttpClient, payload: dict[str, Any]) -> CallToolResult:
    safe_payload = client.sanitize({"ok": True, **payload})
    text = json.dumps(safe_payload, ensure_ascii=False, indent=2)
    structured = safe_payload if isinstance(safe_payload, dict) else {"result": safe_payload}
    return CallToolResult(
        is_error=False,
        content=[TextContent(type="text", text=text)],
        structured_content=structured,
    )


def _error_result(
    client: ApiPilotHttpClient,
    *,
    error_code: str,
    message: str,
    hint: str,
    http_status: int | None = None,
    detail: Any = None,
) -> CallToolResult:
    err = ApiPilotApiError(
        error_code=error_code,
        message=str(client.sanitize(message)),
        hint=hint,
        http_status=http_status,
        detail=client.sanitize(detail) if detail is not None else None,
    )
    payload = client.sanitize(err.to_payload())
    text = json.dumps(payload, ensure_ascii=False, indent=2)
    return CallToolResult(
        is_error=True,
        content=[TextContent(type="text", text=text)],
        structured_content=payload if isinstance(payload, dict) else {"ok": False},
    )


def _resolve_project_id(client: ApiPilotHttpClient, project_id: int | None) -> int:
    resolved = project_id if project_id is not None else client.config.default_project_id
    if resolved is None:
        raise ApiPilotApiError(
            error_code="MISSING_PROJECT_ID",
            message="未指定 project_id 且服务端未配置默认 APIPILOT_PROJECT_ID。",
            hint=(
                "请在工具入参中传入 project_id，"
                "或启动时通过 --project-id / APIPILOT_PROJECT_ID 指定。"
            ),
        )
    return resolved


def _parse_diagnosis_blob(raw_diag: Any) -> dict[str, Any]:
    if isinstance(raw_diag, dict):
        return raw_diag
    if isinstance(raw_diag, str) and raw_diag.strip():
        try:
            parsed = json.loads(raw_diag)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            return {"raw_diagnosis": raw_diag.strip()}
    return {}


async def _build_run_summary_payload(
    client: ApiPilotHttpClient,
    run_id: int,
    *,
    failed_limit: int = 20,
    failed_offset: int = 0,
    keyword: str | None = None,
) -> dict[str, Any]:
    run_data = await client.get_run(run_id, include_results=False)
    failed_rows, failed_total = await client.list_run_case_results(
        run_id,
        status="failed,error",
        keyword=keyword,
        include_payload=False,
        limit=failed_limit,
        offset=failed_offset,
    )
    total = int(run_data.get("total") or 0)
    passed = int(run_data.get("passed") or 0)
    failed = int(run_data.get("failed") or 0)
    skipped = int(run_data.get("skipped") or 0)
    pass_rate = round((passed / total) * 100.0, 2) if total > 0 else 0.0
    summarized_failures = [summarize_failed_case_result(row) for row in failed_rows]
    next_offset = (
        failed_offset + len(summarized_failures)
        if failed_total > failed_offset + len(summarized_failures)
        else None
    )
    return {
        "run": {
            "run_id": run_data.get("id", run_id),
            "suite_id": run_data.get("suite_id"),
            "env_id": run_data.get("env_id"),
            "status": run_data.get("status"),
            "total": total,
            "passed": passed,
            "failed": failed,
            "skipped": skipped,
            "pass_rate": pass_rate,
            "duration_ms": run_data.get("duration_ms", 0),
            "trigger_source": run_data.get("trigger_source"),
            "started_at": run_data.get("started_at"),
            "finished_at": run_data.get("finished_at"),
        },
        "failed_cases": {
            "total": failed_total,
            "count": len(summarized_failures),
            "offset": failed_offset,
            "has_more": next_offset is not None,
            "next_offset": next_offset,
            "items": summarized_failures,
        },
    }


async def tool_list_project_resources(
    client: ApiPilotHttpClient,
    params: ListProjectResourcesInput,
) -> CallToolResult:
    """列出项目的可用测试环境（脱敏摘要）与测试集清单。"""
    try:
        pid = _resolve_project_id(client, params.project_id)
        result: dict[str, Any] = {"project_id": pid}
        if params.resource_type in {"all", "environments"}:
            envs = await client.list_environments(pid)
            result["environments"] = [summarize_environment(item) for item in envs]
        if params.resource_type in {"all", "suites"}:
            suites, total_suites = await client.list_suites(
                pid,
                limit=params.limit,
                offset=params.offset,
            )
            items = [summarize_suite(item) for item in suites]
            next_offset = (
                params.offset + len(items) if total_suites > params.offset + len(items) else None
            )
            result["suites"] = {
                "total": total_suites,
                "count": len(items),
                "offset": params.offset,
                "has_more": next_offset is not None,
                "next_offset": next_offset,
                "items": items,
            }
        return _ok_result(client, result)
    except ApiPilotApiError as exc:
        return _error_result(
            client,
            error_code=exc.error_code,
            message=exc.message,
            hint=exc.hint,
            http_status=exc.http_status,
            detail=exc.detail,
        )


async def tool_list_project_endpoints(
    client: ApiPilotHttpClient,
    params: ListProjectEndpointsInput,
) -> CallToolResult:
    """分页查询项目接口资产，默认返回精简摘要避免撑爆上下文。"""
    try:
        pid = _resolve_project_id(client, params.project_id)
        rows, total = await client.list_endpoints(
            pid,
            method=params.method.upper() if params.method else None,
            tag=params.tag,
            keyword=params.keyword,
            limit=params.limit,
            offset=params.offset,
        )
        items = [summarize_endpoint(ep, include_schemas=params.include_schemas) for ep in rows]
        next_offset = params.offset + len(items) if total > params.offset + len(items) else None
        return _ok_result(
            client,
            {
                "project_id": pid,
                "total": total,
                "count": len(items),
                "offset": params.offset,
                "has_more": next_offset is not None,
                "next_offset": next_offset,
                "endpoints": items,
            },
        )
    except ApiPilotApiError as exc:
        return _error_result(
            client,
            error_code=exc.error_code,
            message=exc.message,
            hint=exc.hint,
            http_status=exc.http_status,
            detail=exc.detail,
        )


async def tool_import_or_diff_openapi(
    client: ApiPilotHttpClient,
    params: ImportOrDiffOpenApiInput,
) -> CallToolResult:
    """执行 OpenAPI 契约 Diff 影响分析或增量导入（严禁暴露删除参数与服务端文件路径）。"""
    try:
        pid = _resolve_project_id(client, params.project_id)
        if params.mode == "diff":
            if params.spec_content and params.spec_content.strip():
                raw = await client.diff_openapi_content(
                    pid,
                    params.spec_content,
                    filename=params.filename,
                )
            else:
                assert params.spec_url is not None
                raw = await client.diff_openapi_url(
                    pid,
                    params.spec_url,
                    headers=params.headers,
                    timeout_seconds=params.timeout_seconds,
                )
            return _ok_result(
                client,
                {
                    "project_id": pid,
                    "mode": "diff",
                    "total_incoming": raw.get("total_incoming", 0),
                    "unchanged_count": raw.get("unchanged_count", 0),
                    "added": (raw.get("added") or [])[:50],
                    "changed": (raw.get("changed") or [])[:50],
                    "deprecated": (raw.get("deprecated") or [])[:50],
                    "impact_analysis": truncate_for_context(
                        raw.get("impact_analysis"), max_chars=8000
                    ),
                },
            )

        if params.spec_content and params.spec_content.strip():
            raw = await client.import_openapi_content(
                pid,
                params.spec_content,
                filename=params.filename,
                sync_deprecated=params.sync_deprecated,
            )
        else:
            assert params.spec_url is not None
            raw = await client.import_openapi_url(
                pid,
                params.spec_url,
                headers=params.headers,
                timeout_seconds=params.timeout_seconds,
                sync_deprecated=params.sync_deprecated,
            )
        endpoints_preview = [
            summarize_endpoint(ep, include_schemas=False)
            for ep in (raw.get("endpoints") or [])[:30]
            if isinstance(ep, dict)
        ]
        return _ok_result(
            client,
            {
                "project_id": pid,
                "mode": "import",
                "total": raw.get("total", 0),
                "created": raw.get("created", 0),
                "updated": raw.get("updated", 0),
                "deprecated": raw.get("deprecated", 0),
                "removed": 0,
                "endpoints_preview": endpoints_preview,
            },
        )
    except ApiPilotApiError as exc:
        return _error_result(
            client,
            error_code=exc.error_code,
            message=exc.message,
            hint=exc.hint,
            http_status=exc.http_status,
            detail=exc.detail,
        )


async def tool_import_recorded_har(
    client: ApiPilotHttpClient,
    params: ImportRecordedHarInput,
) -> CallToolResult:
    """将内联 HAR 1.2 录制文本导入为测试用例或项目契约 Mock 桩。"""
    try:
        pid = _resolve_project_id(client, params.project_id)
        if params.target == "mocks":
            raw = await client.import_har_mocks(
                pid,
                params.har_json,
                preserve_existing_metadata=True,
            )
            stubs = raw.get("stubs")
            stub_items = stubs if isinstance(stubs, list) else []
            return _ok_result(
                client,
                {
                    "project_id": pid,
                    "target": "mocks",
                    "created": int(raw.get("created", 0) or 0),
                    "updated": int(raw.get("updated", 0) or 0),
                    "skipped": int(raw.get("skipped", 0) or 0),
                    "stub_count": len(stub_items),
                    "stubs_preview": stub_items[:30],
                },
            )

        raw = await client.import_har_cases(
            pid,
            params.har_json,
            preserve_existing_metadata=True,
        )
        cases = raw.get("cases")
        case_items = cases if isinstance(cases, list) else []
        return _ok_result(
            client,
            {
                "project_id": pid,
                "target": "cases",
                "preserve_existing_metadata": True,
                "archive_title": raw.get("archive_title"),
                "endpoints_created": int(raw.get("endpoints_created", 0) or 0),
                "endpoints_updated": int(raw.get("endpoints_updated", 0) or 0),
                "cases_created": int(raw.get("cases_created", 0) or 0),
                "suite": raw.get("suite"),
                "cases_preview": case_items[:30],
            },
        )
    except ApiPilotApiError as exc:
        return _error_result(
            client,
            error_code=exc.error_code,
            message=exc.message,
            hint=exc.hint,
            http_status=exc.http_status,
            detail=exc.detail,
        )


async def tool_sync_domain_context(
    client: ApiPilotHttpClient,
    params: SyncDomainContextInput,
) -> CallToolResult:
    """将结构化领域上下文幂等同步到项目级或指定端点级。"""
    try:
        if params.endpoint_id is not None:
            raw = await client.put_endpoint_domain_context(
                params.endpoint_id,
                params.domain_context,
            )
            return _ok_result(
                client,
                {
                    "scope": "endpoint",
                    "endpoint_id": raw.get("endpoint_id", params.endpoint_id),
                    "project_id": raw.get("project_id", params.project_id),
                    "domain_context": raw.get("domain_context", params.domain_context),
                    "stats": raw.get("stats"),
                    "budget_preview": raw.get("budget_preview"),
                },
            )
        pid = _resolve_project_id(client, params.project_id)
        raw = await client.put_project_domain_context(pid, params.domain_context)
        return _ok_result(
            client,
            {
                "scope": "project",
                "project_id": raw.get("project_id", pid),
                "domain_context": raw.get("domain_context", params.domain_context),
                "stats": raw.get("stats"),
            },
        )
    except ApiPilotApiError as exc:
        return _error_result(
            client,
            error_code=exc.error_code,
            message=exc.message,
            hint=exc.hint,
            http_status=exc.http_status,
            detail=exc.detail,
        )


async def tool_debug_case(
    client: ApiPilotHttpClient,
    params: DebugCaseInput,
) -> CallToolResult:
    """复用服务端隔离子进程 /cases/debug 即时试跑单用例或草稿。"""
    try:
        pid = _resolve_project_id(client, params.project_id)
        req_body: dict[str, Any] = {
            "env_id": params.env_id,
            "override_vars": dict(params.override_vars),
            "prerequisite_case_ids": list(params.prerequisite_case_ids),
            "persist_cookies": params.persist_cookies,
            "dataset_row_index": params.dataset_row_index,
            "run_data_checks": False,
        }
        if params.case_id is not None:
            req_body["case_id"] = params.case_id
        if params.draft_case is not None:
            draft_dump = params.draft_case.model_dump(exclude_none=True)
            req_dump = draft_dump.get("request")
            if isinstance(req_dump, dict) and isinstance(req_dump.get("method"), str):
                req_dump["method"] = req_dump["method"].upper()
            req_body["draft_case"] = draft_dump

        raw = await client.debug_case(pid, req_body)
        return _ok_result(
            client,
            {
                "project_id": pid,
                "status": raw.get("status"),
                "duration_ms": raw.get("duration_ms", 0),
                "attempts": raw.get("attempts", 1),
                "error_msg": raw.get("error_msg"),
                "assertion_results": raw.get("assertion_results") or [],
                "extracted_vars": raw.get("extracted_vars") or {},
                "prerequisite_results": raw.get("prerequisite_results") or [],
                "actual_request": truncate_for_context(raw.get("actual_request") or {}),
                "actual_response": truncate_for_context(raw.get("actual_response") or {}),
                "curl_command": raw.get("curl_command") or "",
                "dataset_total_rows": raw.get("dataset_total_rows", 0),
                "executed_row_index": raw.get("executed_row_index"),
            },
        )
    except ApiPilotApiError as exc:
        return _error_result(
            client,
            error_code=exc.error_code,
            message=exc.message,
            hint=exc.hint,
            http_status=exc.http_status,
            detail=exc.detail,
        )


async def tool_run_suite(
    client: ApiPilotHttpClient,
    params: RunSuiteInput,
) -> CallToolResult:
    """触发测试集执行，支持同步轮询终态并自动聚合失败精简摘要。"""
    try:
        accepted = await client.run_suite(
            params.suite_id,
            env_id=params.env_id,
            include_draft=params.include_draft,
        )
        run_id = int(accepted["run_id"])
        if not params.wait:
            return _ok_result(
                client,
                {
                    "run_id": run_id,
                    "suite_id": accepted.get("suite_id", params.suite_id),
                    "env_id": accepted.get("env_id", params.env_id),
                    "status": accepted.get("status", "pending"),
                    "waited": False,
                    "next_step": f"可稍后调用 get_run_summary(run_id={run_id}) 查看结果。",
                },
            )

        deadline = time.monotonic() + params.timeout_seconds
        last_status = str(accepted.get("status") or "pending")
        while True:
            run_snapshot = await client.get_run(run_id, include_results=False)
            last_status = str(run_snapshot.get("status") or "pending")
            if last_status in _TERMINAL_RUN_STATUSES:
                summary = await _build_run_summary_payload(
                    client,
                    run_id,
                    failed_limit=params.failed_limit,
                    failed_offset=0,
                )
                return _ok_result(
                    client,
                    {
                        **summary,
                        "waited": True,
                        "timed_out_waiting": False,
                    },
                )
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return _ok_result(
                    client,
                    {
                        "run": {
                            "run_id": run_id,
                            "suite_id": run_snapshot.get("suite_id", params.suite_id),
                            "env_id": run_snapshot.get("env_id", params.env_id),
                            "status": last_status,
                            "total": run_snapshot.get("total", 0),
                            "passed": run_snapshot.get("passed", 0),
                            "failed": run_snapshot.get("failed", 0),
                            "skipped": run_snapshot.get("skipped", 0),
                        },
                        "waited": True,
                        "timed_out_waiting": True,
                        "next_step": (
                            f"运行 #{run_id} 在等待窗口内仍处于 '{last_status}'，"
                            f"请稍后调用 get_run_summary(run_id={run_id}) 继续查看。"
                        ),
                    },
                )
            await asyncio.sleep(min(params.poll_interval_seconds, remaining))
    except ApiPilotApiError as exc:
        return _error_result(
            client,
            error_code=exc.error_code,
            message=exc.message,
            hint=exc.hint,
            http_status=exc.http_status,
            detail=exc.detail,
        )


async def tool_get_run_summary(
    client: ApiPilotHttpClient,
    params: GetRunSummaryInput,
) -> CallToolResult:
    """获取批次四态汇总与失败/异常用例精简摘要。"""
    try:
        summary = await _build_run_summary_payload(
            client,
            params.run_id,
            failed_limit=params.failed_limit,
            failed_offset=params.failed_offset,
            keyword=params.keyword,
        )
        return _ok_result(client, summary)
    except ApiPilotApiError as exc:
        return _error_result(
            client,
            error_code=exc.error_code,
            message=exc.message,
            hint=exc.hint,
            http_status=exc.http_status,
            detail=exc.detail,
        )


async def tool_diagnose_case_result(
    client: ApiPilotHttpClient,
    params: DiagnoseCaseResultInput,
) -> CallToolResult:
    """读取已有诊断或触发 7 类归因 AI 根因诊断。"""
    try:
        current = await client.get_case_result(params.case_result_id)
        triggered = False
        has_existing = bool(current.get("diagnosis_category") or current.get("ai_diagnosis"))
        if params.force or (not has_existing and params.trigger_if_missing):
            current = await client.diagnose_case_result(
                params.case_result_id,
                llm_config_id=params.llm_config_id,
            )
            triggered = True

        diag_obj = _parse_diagnosis_blob(current.get("ai_diagnosis"))
        category = str(
            current.get("diagnosis_category") or diag_obj.get("category") or "indeterminate"
        ).strip()
        is_repairable = category in REPAIRABLE_CATEGORIES
        guidance = (
            "判定为真实服务端缺陷（real_bug）：严禁自动修改或放宽测试用例，请定位并修复被测后端业务代码。"
            if category == "real_bug"
            else (
                "该失败归因允许生成受控修复提案，可调用 propose_and_verify_repair "
                "预览 Diff 并在沙箱验证（不会自动应用）。"
                if is_repairable
                else (
                    f"归因 '{category}' 属于非用例自修类别，禁止自动修用例，"
                    "请先排查环境、网络或人工研判。"
                )
            )
        )
        actual_resp = current.get("actual_response") or {}
        resp_status = actual_resp.get("status_code") if isinstance(actual_resp, dict) else None
        return _ok_result(
            client,
            {
                "case_result_id": current.get("id", params.case_result_id),
                "run_id": current.get("run_id"),
                "case_id": current.get("case_id"),
                "case_name": current.get("case_name"),
                "status": current.get("status"),
                "response_status_code": resp_status,
                "triggered_new_diagnosis": triggered,
                "diagnosis_category": category,
                "is_repairable": is_repairable,
                "diagnosis": diag_obj,
                "error_msg": current.get("error_msg"),
                "failed_assertions": summarize_failed_case_result(current)["failed_assertions"],
                "guidance": guidance,
            },
        )
    except ApiPilotApiError as exc:
        return _error_result(
            client,
            error_code=exc.error_code,
            message=exc.message,
            hint=exc.hint,
            http_status=exc.http_status,
            detail=exc.detail,
        )


async def tool_propose_and_verify_repair(
    client: ApiPilotHttpClient,
    params: ProposeAndVerifyRepairInput,
) -> CallToolResult:
    """生成受控增量修复提案并可选隔离沙箱验证；硬锁 real_bug 且严禁自动 apply。"""
    try:
        case_result = await client.get_case_result(params.case_result_id)
        diag_obj = _parse_diagnosis_blob(case_result.get("ai_diagnosis"))
        category = str(
            case_result.get("diagnosis_category") or diag_obj.get("category") or ""
        ).strip()
        if not category:
            return _error_result(
                client,
                error_code="DIAGNOSIS_REQUIRED",
                message=f"用例结果 #{params.case_result_id} 尚未完成根因诊断，无法生成修复提案。",
                hint=f"请先调用 diagnose_case_result(case_result_id={params.case_result_id})。",
            )
        if category in NON_REPAIRABLE_CATEGORIES or category not in REPAIRABLE_CATEGORIES:
            return _error_result(
                client,
                error_code="REPAIR_FORBIDDEN_BY_GUARDRAIL",
                message=(
                    f"安全护栏拦截：诊断归因为 '{category}'，"
                    "严禁为 real_bug / env_issue / network_error / indeterminate "
                    "自动生成或应用用例修复。"
                ),
                hint=(
                    "若为 real_bug，请修复被测服务代码并重新运行验证；"
                    "仅 outdated_case / contract_change / invalid_test_data 允许生成修复提案。"
                ),
            )

        risk_level = "none"
        risk_reasons: list[str] = []
        linked_case_id = case_result.get("case_id")
        if isinstance(linked_case_id, int) and linked_case_id > 0:
            try:
                linked_case = await client.get_case(linked_case_id)
                risk_level = str(linked_case.get("risk_level") or "none")
                raw_reasons = linked_case.get("risk_reasons")
                if isinstance(raw_reasons, list):
                    risk_reasons = [str(r) for r in raw_reasons]
            except ApiPilotApiError:
                # 风险标签读取失败不阻断提案生成，但保留保守人工审核要求
                risk_level = "unknown"

        proposal = await client.create_repair_proposal(
            params.case_result_id,
            llm_config_id=params.llm_config_id,
        )
        proposal_id = int(proposal["id"])
        verified_ran = False
        if params.run_verify and params.verify_env_id is not None:
            proposal = await client.verify_repair_proposal(
                proposal_id,
                env_id=params.verify_env_id,
                override_vars=params.override_vars,
                replay_prerequisites=params.replay_prerequisites,
            )
            verified_ran = True

        verification_raw = proposal.get("verification_result")
        verification_summary: dict[str, Any] | None = None
        if isinstance(verification_raw, dict):
            verification_summary = {
                "env_id": verification_raw.get("env_id"),
                "target_passed": bool(verification_raw.get("target_passed", False)),
                "prerequisites_replayed": verification_raw.get("prerequisites_replayed", 0),
                "total": verification_raw.get("total", 0),
                "passed": verification_raw.get("passed", 0),
                "failed": verification_raw.get("failed", 0),
                "duration_ms": verification_raw.get("duration_ms", 0),
            }

        high_risk_warning = (
            "高危破坏性写操作用例：即便沙箱验证通过，人工应用前也必须复核变更范围并显式确认隔离测试环境。"
            if risk_level == "high"
            else None
        )
        return _ok_result(
            client,
            {
                "proposal_id": proposal_id,
                "case_id": proposal.get("case_id"),
                "case_result_id": proposal.get("case_result_id", params.case_result_id),
                "diagnosis_category": proposal.get("diagnosis_category", category),
                "status": proposal.get("status"),
                "target_scope": proposal.get("target_scope"),
                "summary": proposal.get("summary"),
                "unified_diff": proposal.get("unified_diff") or "",
                "verified_in_sandbox": verified_ran,
                "verification_summary": verification_summary,
                "case_risk_level": risk_level,
                "case_risk_reasons": risk_reasons,
                "high_risk_warning": high_risk_warning,
                # MCP 契约不变量：绝不自动 apply，永远交由人类审阅确认
                "applied": False,
                "human_review_required": True,
                "next_step": (
                    "请人工审阅上述 unified_diff；确认无误后请在 ApiPilot Web 控制台或通过 "
                    f"POST /api/v1/repair-proposals/{proposal_id}/apply 手动应用。"
                ),
            },
        )
    except ApiPilotApiError as exc:
        return _error_result(
            client,
            error_code=exc.error_code,
            message=exc.message,
            hint=exc.hint,
            http_status=exc.http_status,
            detail=exc.detail,
        )
