"""R2-C1d 回归：H13/H14、覆盖率隐式匹配、风险评级、状态机诊断与 LLM 用量口径。"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy.orm import Session

from api_pilot.core.config import Settings
from api_pilot.core.llm_client import LLMQuotaExceededError, check_daily_token_quota
from api_pilot.models import LLMUsageLog, Project, TestCase
from api_pilot.schemas.test_case import AssertionRule, RequestSpec, TestCaseSpec
from api_pilot.services.ai_diagnoser import (
    DiagnosisContext,
    _detect_domain_state_machine_2xx_violation,
)
from api_pilot.services.case_hygiene import apply_pre_grounding_hygiene
from api_pilot.services.case_risk import assess_case_risk
from api_pilot.services.coverage.evaluator import (
    extract_case_coverage_signals,
    match_case_against_point,
)
from api_pilot.services.coverage.models import PlannedCoveragePoint
from api_pilot.services.llm_usage_service import get_llm_usage_summary


def _point(
    key: str,
    category: str,
    expected_statuses: list[int] | None = None,
) -> PlannedCoveragePoint:
    return PlannedCoveragePoint(
        key=key,
        category=category,
        title=key,
        description=key,
        expected_statuses=expected_statuses or [],
    )


def _case(
    *,
    case_type: str = "negative",
    request_data: dict[str, Any],
) -> TestCase:
    return TestCase(
        id=1,
        project_id=1,
        case_code="TC_R2_C1D",
        module="m",
        name="r2c1d case",
        case_type=case_type,
        priority="P1",
        request_data=request_data,
        assertions=[{"type": "status_code", "target": "", "expected": 422}],
    )


def _matched(point: PlannedCoveragePoint, case: TestCase, **kwargs: Any) -> bool:
    signal = extract_case_coverage_signals(case)
    return bool(match_case_against_point(point, [signal], **kwargs))


def test_final_p2_041_h13_preserves_false_like_jsonpath_exists() -> None:
    spec = TestCaseSpec(
        case_code="TC_204_EXISTS",
        module="m",
        name="204 无体响应保留反义 exists 断言",
        case_type="positive",
        priority="P1",
        preconditions=[],
        steps=["GET /ack"],
        expected_result="204",
        request=RequestSpec(method="GET", path="/ack"),
        assertions=[
            AssertionRule(type="status_code", target="", expected=204),
            AssertionRule(type="jsonpath_exists", target="$.a", expected="false"),
            AssertionRule(type="jsonpath_exists", target="$.b", expected="0"),
            AssertionRule(type="jsonpath_exists", target="$.c", expected=0),
            AssertionRule(type="jsonpath_exists", target="$.d", expected=False),
            AssertionRule(type="jsonpath_exists", target="$.e", expected=True),
        ],
    )
    cleaned, warnings = apply_pre_grounding_hygiene([spec], None)
    assert len(cleaned) == 1
    assert [(a.type, a.target, a.expected) for a in cleaned[0].assertions] == [
        ("status_code", "", 204),
        ("jsonpath_exists", "$.a", False),
        ("jsonpath_exists", "$.b", False),
        ("jsonpath_exists", "$.c", False),
        ("jsonpath_exists", "$.d", False),
    ]
    assert any(w.rule == "H13_no_body_status_guard" for w in warnings)


def test_final_p2_042_missing_auth_nested_missing_and_schema_boundaries() -> None:
    missing_auth = _point("security:missing_auth", "security", [401, 403])
    empty_auth = _case(
        case_type="security",
        request_data={
            "method": "GET",
            "path": "/api/orders",
            "headers": {"Authorization": ""},
        },
    )
    assert extract_case_coverage_signals(empty_auth)["has_missing_auth"] is True
    assert _matched(missing_auth, empty_auth)

    empty_api_key = _case(
        case_type="security",
        request_data={
            "method": "GET",
            "path": "/api/orders",
            "headers": {"X-API-Key": ""},
        },
    )
    assert _matched(missing_auth, empty_api_key)

    bearer_case = _case(
        case_type="security",
        request_data={
            "method": "GET",
            "path": "/api/orders",
            "headers": {"Authorization": "Bearer real-token"},
        },
    )
    assert extract_case_coverage_signals(bearer_case)["has_missing_auth"] is False
    assert not _matched(missing_auth, bearer_case)

    body_point = _point("param:missing:body.name", "param_validation", [400, 422])
    empty_body = _case(request_data={"method": "POST", "path": "/w", "json_body": {}})
    assert _matched(body_point, empty_body)

    nested_point = _point("param:missing:body.user.email", "param_validation", [400, 422])
    user_missing = _case(
        request_data={"method": "POST", "path": "/w", "json_body": {}}
    )
    email_missing = _case(
        request_data={
            "method": "POST",
            "path": "/w",
            "json_body": {"user": {"name": "alice"}},
        }
    )
    email_present = _case(
        request_data={
            "method": "POST",
            "path": "/w",
            "json_body": {"user": {"email": "alice@example.com"}},
        }
    )
    assert _matched(nested_point, user_missing)
    assert _matched(nested_point, email_missing)
    assert not _matched(nested_point, email_present)

    query_point = _point("param:missing:query.page", "param_validation", [400, 422])
    empty_query = _case(request_data={"method": "GET", "path": "/items", "query": {}})
    assert _matched(query_point, empty_query)

    schema: dict[str, Any] = {
        "body": {
            "content_type": "application/json",
            "schema": {
                "type": "object",
                "properties": {
                    "count": {"type": "integer", "minimum": 5, "maximum": 10},
                    "name": {"type": "string", "minLength": 10, "maxLength": 20},
                },
            },
        }
    }
    below_point = _point("boundary:below_min:body.count", "boundary", [400, 422])
    below_case = _case(
        case_type="boundary",
        request_data={"method": "POST", "path": "/w", "json_body": {"count": 4}},
    )
    on_point_case = _case(
        case_type="boundary",
        request_data={"method": "POST", "path": "/w", "json_body": {"count": 5}},
    )
    above_case = _case(
        case_type="boundary",
        request_data={"method": "POST", "path": "/w", "json_body": {"count": 11}},
    )
    above_point = _point("boundary:above_max:body.count", "boundary", [400, 422])
    assert _matched(below_point, below_case, request_schema=schema)
    assert not _matched(below_point, on_point_case, request_schema=schema)
    assert _matched(above_point, above_case, request_schema=schema)

    str_point = _point("boundary:string_len:body.name", "boundary", [400, 422])
    short_case = _case(
        case_type="boundary",
        request_data={"method": "POST", "path": "/w", "json_body": {"name": "a" * 9}},
    )
    valid_len_case = _case(
        case_type="boundary",
        request_data={"method": "POST", "path": "/w", "json_body": {"name": "a" * 10}},
    )
    assert _matched(str_point, short_case, request_schema=schema)
    assert not _matched(str_point, valid_len_case, request_schema=schema)

    fallback_case = _case(
        case_type="boundary",
        request_data={"method": "POST", "path": "/w", "json_body": {"count": 0}},
    )
    assert _matched(below_point, fallback_case)


def test_final_p2_050_risk_rules_cover_query_multipart_admin_and_teardown() -> None:
    query_patch = {
        "name": "PATCH /users/1?role=admin",
        "request": {
            "method": "PATCH",
            "path": "/users/1",
            "query": {"role": "admin"},
        },
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    assert "R2_account_mutation" in assess_case_risk(query_patch).matched_rules

    multipart_case = {
        "name": "POST /files",
        "request": {
            "method": "POST",
            "path": "/files",
            "multipart_body": {"password": "secret"},
        },
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    assert "R1_credential_mutation" in assess_case_risk(multipart_case).matched_rules

    graphql_case = {
        "name": "POST /graphql",
        "request": {
            "method": "POST",
            "path": "/graphql",
            "graphql": {
                "query": "mutation($password: String) { reset(password: $password) }",
                "variables": {"password": "secret"},
            },
        },
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    assert "R1_credential_mutation" in assess_case_risk(graphql_case).matched_rules

    admin_role = {
        "name": "PUT /admin/1/role",
        "request": {"method": "PUT", "path": "/admin/1/role", "json_body": {}},
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    assert "R2_account_mutation" in assess_case_risk(admin_role).matched_rules

    patch_reset = {
        "name": "PATCH /orders/reset",
        "request": {"method": "PATCH", "path": "/orders/reset"},
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    assert "R3_destructive_seed_mutation" in assess_case_risk(patch_reset).matched_rules

    teardown_del = {
        "name": "DELETE /orders/ord-seed-001",
        "phase": "teardown",
        "request": {"method": "DELETE", "path": "/orders/ord-seed-001"},
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    assert "R3_destructive_seed_mutation" in assess_case_risk(teardown_del).matched_rules

    teardown_dep_del = {**teardown_del, "depends_on": ["TC_CREATE_ORDER"]}
    assert assess_case_risk(teardown_dep_del).risk_level == "none"

    sign_in_case = {
        "name": "POST /auth/sign_in",
        "request": {
            "method": "POST",
            "path": "/auth/sign_in",
            "json_body": {"username": "alice", "password": "secret"},
        },
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    assert assess_case_risk(sign_in_case).risk_level == "none"


def _diagnosis_context(case_name: str, preconditions: list[str]) -> DiagnosisContext:
    return DiagnosisContext(
        case_result_id=1,
        run_id=1,
        case_id=1,
        endpoint_id=1,
        case_code="TC_SM",
        module="tickets",
        case_name=case_name,
        case_type="negative",
        priority="P0",
        preconditions=preconditions,
        expected_result="返回 409",
        status="failed",
        endpoint_known=True,
        endpoint_method="POST",
        endpoint_path="/tickets/{ticket_id}/transition",
        endpoint_summary="",
        request_schema={},
        response_schema={},
        expected_assertions=[{"type": "status_code", "expected": 409}],
        actual_request={
            "method": "POST",
            "path": "/tickets/1/transition",
            "json_body": {"target_status": "in_progress"},
        },
        actual_response={"status_code": 200, "json": {"id": 1}},
        assertion_results=[],
        error_msg=None,
        domain_context_structured={
            "state_machines": [
                {
                    "entity": "ticket",
                    "states": ["open", "in_progress", "closed"],
                    "transitions": ["open -> in_progress"],
                    "forbidden_transitions": ["closed -> in_progress (HTTP 409)"],
                }
            ]
        },
    )


def test_final_p2_052_state_machine_guard_requires_explicit_src_state() -> None:
    open_case_ctx = _diagnosis_context(
        "流转工单-open 到 in_progress",
        ["工单处于 open 状态"],
    )
    assert _detect_domain_state_machine_2xx_violation(open_case_ctx) is None

    closed_case_ctx = _diagnosis_context(
        "流转工单-closed 终态退回 in_progress",
        ["工单处于 closed 状态"],
    )
    assert (
        _detect_domain_state_machine_2xx_violation(closed_case_ctx)
        == "ticket: closed -> in_progress"
    )


def _add_usage(
    db: Session,
    project_id: int,
    *,
    status: str,
    tokens: int,
    created_at: datetime,
    operation_type: str = "generate",
) -> LLMUsageLog:
    row = LLMUsageLog(
        project_id=project_id,
        provider="mock",
        model="mock",
        operation_type=operation_type,
        prompt_tokens=tokens,
        completion_tokens=0,
        total_tokens=tokens,
        latency_ms=10,
        status=status,
        created_at=created_at,
    )
    db.add(row)
    return row


def test_final_p2_055_usage_summary_sql_aggregation_and_quota_alignment(
    db_session: Session,
) -> None:
    project = Project(name="R2C1dUsage")
    db_session.add(project)
    db_session.flush()
    now = datetime.now(UTC).replace(tzinfo=None)
    stale_ts = now - timedelta(seconds=10_000)
    abandoned_row = _add_usage(
        db_session, project.id, status="abandoned", tokens=30, created_at=now
    )
    _add_usage(db_session, project.id, status="success", tokens=100, created_at=now)
    _add_usage(db_session, project.id, status="error", tokens=50, created_at=now)
    _add_usage(db_session, project.id, status="pending", tokens=40, created_at=stale_ts)
    _add_usage(db_session, project.id, status="pending", tokens=20, created_at=now)
    db_session.commit()

    settings = Settings(
        llm_timeout_seconds=60,
        llm_max_retries=0,
        llm_daily_token_quota=170,
        redis_url="",
    )
    summary = get_llm_usage_summary(db_session, project_id=project.id, settings=settings)
    assert summary.total_calls == 5
    assert summary.success_calls == 1
    assert summary.error_calls == 1
    assert summary.prompt_tokens == 240
    assert summary.total_tokens == 240
    assert summary.today_tokens == 170
    assert summary.avg_latency_ms == 10.0
    assert [item.operation_type for item in summary.by_operation] == ["generate"]
    assert summary.by_operation[0].call_count == 5
    assert summary.by_operation[0].total_tokens == 240
    assert len(summary.recent_logs) == 5

    # 真实回收的 abandoned 行 Token 已归零，today_tokens 与配额准入严格一致
    abandoned_row.total_tokens = 0
    db_session.commit()
    assert (
        get_llm_usage_summary(
            db_session, project_id=project.id, settings=settings
        ).today_tokens
        == 170
    )
    with pytest.raises(LLMQuotaExceededError):
        check_daily_token_quota(db_session, project_id=project.id, settings=settings)
    relaxed_settings = Settings(
        llm_timeout_seconds=60,
        llm_max_retries=0,
        llm_daily_token_quota=171,
        redis_url="",
    )
    check_daily_token_quota(
        db_session, project_id=project.id, settings=relaxed_settings
    )
