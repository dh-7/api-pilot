"""R1-WP11a 回归测试：H5/H9/H12 全头清零、H1 安全载荷豁免与持久化锁注入。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.orm import Session

from api_pilot.core.config import Settings
from api_pilot.core.llm_client import LLMClient
from api_pilot.models import ApiEndpoint, Project
from api_pilot.schemas.test_case import AssertionRule, RequestSpec, TestCaseSpec
from api_pilot.services.ai_gen.single_endpoint import generate_test_cases_for_endpoint
from api_pilot.services.case_hygiene import (
    apply_case_hygiene,
    apply_pre_grounding_hygiene,
)


def _make_spec(
    *,
    case_code: str,
    name: str,
    case_type: str = "security",
    auth_profile: str | None = None,
    method: str = "GET",
    path: str = "/api/admin/users",
    headers: dict[str, Any] | None = None,
    json_body: dict[str, Any] | None = None,
    expected: Any = 401,
    coverage_points: list[str] | None = None,
) -> TestCaseSpec:
    return TestCaseSpec(
        case_code=case_code,
        module="安全模块",
        name=name,
        case_type=case_type,  # type: ignore[arg-type]
        auth_profile=auth_profile,
        coverage_points=coverage_points or [],
        request=RequestSpec(
            method=method,
            path=path,
            headers=headers or {},
            json_body=json_body,
        ),
        assertions=[AssertionRule(type="status_code", target="", expected=expected)],
    )


# ---------------------------------------------------------------------------
# 1. FINAL-P1-58：H5 / H9 / H12 全托管鉴权头清零
# ---------------------------------------------------------------------------


def test_h5_clears_all_managed_headers_for_none_and_403_cases() -> None:
    managed = {"Authorization", "X-Custom-Auth"}
    specs = [
        _make_spec(
            case_code="TC_SEC_NONE",
            name="未携带凭据访问管理接口返回 403",
            auth_profile="none",
            headers={
                "Authorization": "Bearer {{auth_token}}",
                "X-Custom-Auth": "static-secret",
                "X-Trace-Id": "keep-me",
            },
            expected=403,
            coverage_points=["security:missing_auth"],
        ),
        _make_spec(
            case_code="TC_SEC_403",
            name="缺少认证凭据访问受保护接口返回 403",
            headers={
                "Authorization": "Bearer live-token",
                "X-Custom-Auth": "static-secret",
            },
            expected=[403],
        ),
    ]

    cleaned, warnings = apply_case_hygiene(
        specs,
        None,
        managed_auth_headers=managed,
    )

    for spec in cleaned:
        headers = spec.request.headers
        assert headers.get("Authorization") == ""
        assert headers.get("X-Custom-Auth") == ""
    assert cleaned[0].request.headers.get("X-Trace-Id") == "keep-me"
    assert (
        sum(
            1
            for w in warnings
            if w.rule == "H5_unauth_header_guard" and w.auto_fixed
        )
        == 2
    )


def test_h9_public_endpoint_clears_all_managed_headers() -> None:
    ep = ApiEndpoint(
        id=1,
        project_id=1,
        method="GET",
        path="/api/public/info",
        request_schema={},
        response_schema={"status_code": "200", "responses": {"200": {"schema": {}}}},
    )
    spec = _make_spec(
        case_code="TC_PUB_HDR",
        name="获取公开信息-未携带认证凭据",
        headers={
            "Authorization": "Bearer {{auth_token}}",
            "X-Custom-Auth": "static-secret",
            "X-Trace-Id": "keep-me",
        },
        expected=[401, 403],
        coverage_points=["security:missing_auth"],
    )

    cleaned, warnings = apply_pre_grounding_hygiene(
        [spec],
        ep,
        mode="single",
        auth_posture="public",
        inject_header="Authorization",
        managed_auth_headers={"Authorization", "X-Custom-Auth"},
    )

    headers = cleaned[0].request.headers
    assert headers.get("Authorization") == ""
    assert headers.get("X-Custom-Auth") == ""
    assert headers.get("X-Trace-Id") == "keep-me"
    assert any(
        w.rule == "H9_public_endpoint_auth" and w.auto_fixed for w in warnings
    )


def test_h12_cleans_none_profile_redundant_headers_via_map_and_fallback() -> None:
    spec = _make_spec(
        case_code="TC_H12_NONE",
        name="匿名查询公开接口",
        case_type="positive",
        auth_profile="none",
        headers={
            "Authorization": "Bearer {{auth_token}}",
            "X-Trace-Id": "keep-me",
        },
        expected=200,
    )

    cleaned_map, warns_map = apply_case_hygiene(
        [spec],
        None,
        profile_managed_headers={"none": {"Authorization"}},
    )
    assert "Authorization" not in cleaned_map[0].request.headers
    assert cleaned_map[0].request.headers.get("X-Trace-Id") == "keep-me"
    assert any(
        w.rule == "H12_env_managed_auth_header" and w.auto_fixed
        for w in warns_map
    )

    cleaned_fallback, warns_fallback = apply_case_hygiene(
        [spec],
        None,
        managed_auth_headers={"Authorization"},
    )
    assert "Authorization" not in cleaned_fallback[0].request.headers
    assert any(
        w.rule == "H12_env_managed_auth_header" and w.auto_fixed
        for w in warns_fallback
    )


# ---------------------------------------------------------------------------
# 2. FINAL-P1-60：H1 跳过 security 用例载荷
# ---------------------------------------------------------------------------


def test_h1_preserves_security_payloads_and_randomizes_positive() -> None:
    ep = ApiEndpoint(
        id=1,
        project_id=1,
        method="POST",
        path="/api/users",
        request_schema={
            "body": {
                "content_type": "application/json",
                "schema": {
                    "type": "object",
                    "properties": {
                        "email": {"type": "string", "format": "email"},
                        "username": {
                            "type": "string",
                            "minLength": 3,
                            "maxLength": 32,
                        },
                    },
                },
            }
        },
        response_schema={"status_code": "201"},
    )
    payload = {
        "email": "' OR '1'='1",
        "username": "<script>alert(1)</script>",
    }
    sec = _make_spec(
        case_code="TC_H1_SEC",
        name="创建用户-注入载荷安全校验",
        case_type="security",
        method="POST",
        path="/api/users",
        json_body=dict(payload),
        expected=201,
    )
    pos = _make_spec(
        case_code="TC_H1_POS",
        name="创建用户-合法参数正常创建",
        case_type="positive",
        method="POST",
        path="/api/users",
        json_body=dict(payload),
        expected=201,
    )

    cleaned, warnings = apply_case_hygiene([sec, pos], ep, mode="single")

    assert cleaned[0].request.json_body == payload
    assert not any(
        w.rule == "H1_unique_literal" and w.case_code == "TC_H1_SEC"
        for w in warnings
    )
    pos_body = cleaned[1].request.json_body
    assert pos_body["email"] == "{{$random_email}}"
    assert pos_body["username"].startswith("{{$random_str(")


# ---------------------------------------------------------------------------
# 3. FINAL-P1-47：single_endpoint 默认注入分布式持久化锁
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_single_endpoint_auto_injects_distributed_persist_lock(
    db_session: Session,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    proj = Project(name="persist_lock_proj")
    db_session.add(proj)
    db_session.commit()
    db_session.refresh(proj)
    ep = ApiEndpoint(
        project_id=proj.id,
        method="GET",
        path="/api/lock-check",
        response_schema={"status_code": "200"},
    )
    db_session.add(ep)
    db_session.commit()
    db_session.refresh(ep)

    events: list[tuple[str, int]] = []
    lock_kwargs: dict[str, Any] = {}

    class _SpyPersistLock:
        def __init__(self, project_id: int, settings: Settings | None = None) -> None:
            lock_kwargs["project_id"] = project_id
            lock_kwargs["settings"] = settings
            self.project_id = project_id
            events.append(("init", project_id))

        async def __aenter__(self) -> None:
            events.append(("enter", self.project_id))

        async def __aexit__(self, *_exc: object) -> None:
            events.append(("exit", self.project_id))

    monkeypatch.setattr(
        "api_pilot.services.ai_gen.single_endpoint._DistributedProjectPersistLock",
        _SpyPersistLock,
    )

    def _transport(messages: list[dict[str, str]], _cfg: Any) -> str:
        return json.dumps(
            {
                "cases": [
                    {
                        "case_code": "TC_LOCK_001",
                        "module": "锁验证",
                        "name": "查询接口正常返回",
                        "case_type": "positive",
                        "priority": "P0",
                        "preconditions": ["服务正常"],
                        "steps": ["发送 GET /api/lock-check"],
                        "expected_result": "返回 200",
                        "request": {
                            "method": "GET",
                            "path": "/api/lock-check",
                            "headers": {},
                            "query": {},
                        },
                        "extract": [],
                        "assertions": [
                            {"type": "status_code", "target": "", "expected": 200}
                        ],
                    }
                ]
            },
            ensure_ascii=False,
        )

    settings = Settings(llm_mode="mock")
    result = await generate_test_cases_for_endpoint(
        db_session,
        ep,
        strategies=["positive"],
        coverage_level="standard",
        probe=False,
        save=True,
        persist_lock=None,
        cases_dir=tmp_path / "cases",
        llm_client=LLMClient(transport=_transport),
        settings=settings,
    )

    assert result.saved is True
    assert lock_kwargs["project_id"] == proj.id
    assert lock_kwargs["settings"] is settings
    assert events == [
        ("init", proj.id),
        ("enter", proj.id),
        ("exit", proj.id),
    ]
