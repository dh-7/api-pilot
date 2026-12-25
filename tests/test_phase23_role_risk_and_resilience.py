"""Phase 23（V014）专项回归测试：多角色自动推断、高危写操作防护与套件容错隔离。"""

from __future__ import annotations

import io
import json
import subprocess
import sys
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

import httpx
import pytest
from alembic.config import Config as AlembicConfig
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.orm import Session

from alembic import command as alembic_command
from api_pilot.core.config import get_settings
from api_pilot.core.migrations import HEAD_MIGRATION_VERSION, run_migrations
from api_pilot.engine.test_executor import (
    _extract_referenced_vars,
    _is_stateless_independent,
    execute_run,
)
from api_pilot.models import ApiEndpoint, Environment, Project, TestCase, TestSuite
from api_pilot.schemas.test_case import (
    AssertionRule,
    RequestSpec,
    TestCaseRead,
    TestCaseSpec,
)
from api_pilot.services.ai_gen.auth_posture import (
    infer_endpoint_auth_profile,
    resolve_profile_inject_header,
    resolve_profile_managed_auth_headers,
)
from api_pilot.services.case_hygiene import apply_case_hygiene
from api_pilot.services.case_risk import assess_case_risk
from api_pilot.services.coverage_planner import (
    synthesize_ddt_matrices,
    synthesize_protocol_and_non_functional_cases,
)
from api_pilot.services.portable_yaml import (
    PortableYamlError,
    export_suites_yaml,
    import_suites_yaml,
)
from api_pilot.services.pytest_exporter import export_suite_as_pytest_zip
from api_pilot.services.response_probe import probe_endpoints


def _make_local_server(
    handler_cls: type[BaseHTTPRequestHandler],
) -> tuple[ThreadingHTTPServer, str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    host, port = server.server_address[:2]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://{host}:{port}"


def _make_env_ns() -> SimpleNamespace:
    return SimpleNamespace(
        id=1,
        auth_config={
            "type": "http_login",
            "method": "POST",
            "path_or_url": "/api/auth/login",
            "export_var": "access_token",
            "inject_header": "Authorization",
        },
        auth_profiles={
            "admin": {
                "type": "http_login",
                "method": "POST",
                "path_or_url": "/api/admin/custom-auth",
                "export_var": "admin_token",
                "inject_header": "X-Admin-Token",
            },
            "auditor": {
                "type": "http_login",
                "method": "POST",
                "path_or_url": "/api/auditor/signin",
                "export_var": "auditor_token",
                "inject_header": "Authorization",
            },
        },
        default_headers={"X-Tenant": "t1"},
    )


# ---------------------------------------------------------------------------
# 短板 1：命名 auth_profile 自动推断、DDT/SEC 绑定、探测、H12 兼容、401 刷新
# ---------------------------------------------------------------------------


def test_infer_endpoint_auth_profile_rules_and_exclusions() -> None:
    env = _make_env_ns()

    ep_admin = SimpleNamespace(
        method="GET",
        path="/api/admin/users",
        tags=["Users"],
        summary="List users",
        description="",
    )
    assert infer_endpoint_auth_profile(ep_admin, env, auth_posture="protected") == "admin"

    # P0-1: 登录/注册/认证端点硬排除
    ep_admin_login = SimpleNamespace(
        method="POST",
        path="/api/admin/login",
        tags=["Admin"],
        summary="Admin login",
        description="",
    )
    assert infer_endpoint_auth_profile(ep_admin_login, env, auth_posture="protected") is None

    ep_custom_auth = SimpleNamespace(
        method="POST",
        path="/api/admin/custom-auth",
        tags=["Admin"],
        summary="Custom login",
        description="",
    )
    assert infer_endpoint_auth_profile(ep_custom_auth, env, auth_posture="protected") is None

    # 公开接口不绑定
    assert infer_endpoint_auth_profile(ep_admin, env, auth_posture="public") is None

    # 单层多槽位歧义返回 None
    ep_ambig = SimpleNamespace(
        method="GET",
        path="/api/admin/auditor/report",
        tags=[],
        summary="",
        description="",
    )
    assert infer_endpoint_auth_profile(ep_ambig, env, auth_posture="protected") is None

    # L2 tags 匹配
    ep_tag = SimpleNamespace(
        method="GET",
        path="/api/reports/daily",
        tags=["Auditor"],
        summary="Daily report",
        description="",
    )
    assert infer_endpoint_auth_profile(ep_tag, env, auth_posture="protected") == "auditor"

    # P0-1: 联合放行 "owner or admin" 与否定/403 语境严禁绑定 admin
    ep_joint = SimpleNamespace(
        method="GET",
        path="/workspace/docs/{doc_id}",
        tags=[],
        summary="Get document",
        description="Accessible only to its owner or an admin.",
    )
    assert infer_endpoint_auth_profile(ep_joint, env, auth_posture="protected") is None

    ep_403 = SimpleNamespace(
        method="DELETE",
        path="/workspace/items/{id}",
        tags=[],
        summary="Delete item",
        description="Non-admin receives 403.",
    )
    assert infer_endpoint_auth_profile(ep_403, env, auth_posture="protected") is None

    # L3 排他语境匹配
    ep_excl = SimpleNamespace(
        method="GET",
        path="/api/settings/global",
        tags=[],
        summary="Global settings",
        description="仅管理员可访问的全局配置。",
    )
    assert infer_endpoint_auth_profile(ep_excl, env, auth_posture="protected") == "admin"

    # 解析自定义头
    assert resolve_profile_inject_header(env, "admin") == "X-Admin-Token"
    assert resolve_profile_inject_header(env, "none") is None
    assert resolve_profile_managed_auth_headers(env, "admin") == frozenset(
        {"x-tenant", "x-admin-token"}
    )
    assert resolve_profile_managed_auth_headers(env, "none") == frozenset({"x-tenant"})


def test_ddt_and_sec_ddt_bind_profile_and_custom_header() -> None:
    ep = ApiEndpoint(
        id=42,
        project_id=1,
        method="PUT",
        path="/api/admin/items/{id}",
        summary="Update admin item",
        tags=["Admin"],
        request_schema={
            "security": [{"type": "http", "scheme": "bearer"}],
            "path_params": {"id": {"schema": {"type": "integer"}}},
            "body": {
                "content_type": "application/json",
                "schema": {
                    "type": "object",
                    "required": ["name"],
                    "properties": {"name": {"type": "string", "minLength": 2}},
                },
            },
        },
        response_schema={"responses": {"200": {"description": "ok"}}},
    )
    matrices = synthesize_ddt_matrices(
        ep,
        strategies=["negative", "boundary", "positive"],
        auth_profile="admin",
    )
    assert matrices
    assert all(m.case_spec.auth_profile == "admin" for m in matrices)

    extras = synthesize_protocol_and_non_functional_cases(
        ep,
        strategies=["negative", "security", "performance", "idempotency"],
        sibling_methods=["PUT"],
        auth_profile="admin",
        profile_inject_header="X-Admin-Token",
    )
    assert extras
    assert all(c.auth_profile == "admin" for c in extras)
    sec_case = next(c for c in extras if c.case_type == "security")
    assert "X-Admin-Token" in sec_case.request.headers
    missing_row = next(
        r for r in sec_case.parameters if r.get("probe_point") == "security:missing_auth"
    )
    assert missing_row["h_X_Admin_Token"] == ""
    tampered_row = next(
        r for r in sec_case.parameters if r.get("probe_point") == "security:invalid_token"
    )
    assert tampered_row["h_X_Admin_Token"] == "invalid_apipilot_token_000"
    expired_row = next(
        r for r in sec_case.parameters if "过期JWT" in str(r.get("row_name") or "")
    )
    assert expired_row["h_X_Admin_Token"] == ""


def test_h12_respects_optional_profile_managed_headers() -> None:
    spec = TestCaseSpec(
        case_code="TC_H12_PROFILE_1",
        module="admin",
        name="GET /api/admin/stats",
        case_type="positive",
        priority="P1",
        preconditions=["ready"],
        steps=["1. send request"],
        test_data={},
        expected_result="200",
        auth_profile="admin",
        request=RequestSpec(
            method="GET",
            path="/api/admin/stats",
            headers={"Authorization": "Bearer {{auth_token}}", "X-Admin-Token": "{{auth_token}}"},
        ),
        assertions=[AssertionRule(type="status_code", target="", expected=200)],
    )
    # 未传 profile_managed_headers 时保持 Phase 21 向后兼容（不清洗）
    kept, _ = apply_case_hygiene([spec], None, managed_auth_headers={"authorization"})
    assert "Authorization" in kept[0].request.headers
    assert "X-Admin-Token" in kept[0].request.headers

    # 显式传入后仅清洗该槽位托管头
    cleaned, _ = apply_case_hygiene(
        [spec],
        None,
        managed_auth_headers={"authorization"},
        profile_managed_headers={"admin": frozenset({"x-admin-token"})},
    )
    assert "Authorization" in cleaned[0].request.headers
    assert "X-Admin-Token" not in cleaned[0].request.headers


def test_sec_ddt_missing_auth_401_does_not_trigger_refresh_and_normal_row_does() -> None:
    counters = {"login": 0, "data_calls": 0}

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, _fmt: str, *_args: Any) -> None:
            return

        def _send(self, code: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:
            if self.path == "/admin-login":
                counters["login"] += 1
                self._send(200, {"token": f"adm_tok_{counters['login']}"})
                return
            self._send(404, {"error": "not found"})

        def do_GET(self) -> None:
            if self.path == "/api/admin/check":
                counters["data_calls"] += 1
                tok = self.headers.get("X-Admin-Token", "")
                if not tok or tok == "invalid_tok":
                    self._send(401, {"error": "unauth"})
                    return
                if tok == "adm_tok_1":
                    self._send(401, {"error": "expired"})
                    return
                self._send(200, {"ok": True})
                return
            self._send(404, {"error": "not found"})

    server, base_url = _make_local_server(_Handler)
    try:
        res = execute_run(
            {
                "run_id": 1,
                "base_url": base_url,
                "allow_private_network_urls": True,
                "auth_profiles": {
                    "admin": {
                        "type": "http_login",
                        "method": "POST",
                        "path_or_url": "/admin-login",
                        "extract_source": "json",
                        "extract_expr": "$.token",
                        "export_var": "admin_token",
                        "inject_header": "X-Admin-Token",
                        "token_prefix": "",
                        "refresh_on_401": True,
                    }
                },
                "cases": [
                    {
                        "case_id": 1,
                        "case_code": "TC_SEC_ADMIN_DDT",
                        "name": "SEC DDT",
                        "phase": "main",
                        "auth_profile": "admin",
                        "request": {
                            "method": "GET",
                            "path": "/api/admin/check",
                            "headers": {"X-Admin-Token": "{{h_admin}}"},
                        },
                        "assertions": [
                            {
                                "type": "status_code",
                                "target": "",
                                "expected": "{{expected_status}}",
                            }
                        ],
                        "dataset_rows": [
                            {"row_name": "missing", "h_admin": "", "expected_status": 401},
                            {
                                "row_name": "invalid",
                                "h_admin": "invalid_tok",
                                "expected_status": 401,
                            },
                            {
                                "row_name": "normal_refresh",
                                "h_admin": "__APIPILOT_OMIT__",
                                "expected_status": 200,
                            },
                        ],
                    }
                ],
            }
        )
        assert res["passed"] == 3, res
        assert counters["login"] == 2  # 仅 normal_refresh 行触发 1 次刷新
    finally:
        server.shutdown()
        server.server_close()


async def test_default_auth_profile_validation_and_probe_mixed_profiles(
    client: httpx.AsyncClient,
    db_session: Session,
) -> None:
    proj = Project(name="P23_Role_Proj", description="phase23")
    db_session.add(proj)
    db_session.commit()
    db_session.refresh(proj)

    ep_pub = ApiEndpoint(
        project_id=proj.id,
        method="GET",
        path="/api/public/ping",
        summary="Public ping",
        request_schema={},
        response_schema={"responses": {"200": {"description": "ok"}}},
    )
    ep_adm = ApiEndpoint(
        project_id=proj.id,
        method="GET",
        path="/api/admin/secret",
        summary="Admin secret",
        tags=["Admin"],
        request_schema={"security": [{"type": "http", "scheme": "bearer"}]},
        response_schema={"responses": {"200": {"description": "ok"}}},
    )
    db_session.add_all([ep_pub, ep_adm])
    db_session.commit()
    db_session.refresh(ep_pub)
    db_session.refresh(ep_adm)

    # 校验无 env_id 传入 default_auth_profile 返回 400
    r_no_env = await client.post(
        f"/api/v1/endpoints/{ep_adm.id}/generate-cases",
        json={"default_auth_profile": "admin", "save": False},
    )
    assert r_no_env.status_code == 400

    r_batch_bad = await client.post(
        f"/api/v1/projects/{proj.id}/ai-jobs/batch-generate",
        json={"endpoint_ids": [ep_adm.id], "default_auth_profile": "admin", "save": False},
    )
    assert r_batch_bad.status_code == 400

    seen_headers: dict[str, str] = {}

    class _ProbeHandler(BaseHTTPRequestHandler):
        def log_message(self, _fmt: str, *_args: Any) -> None:
            return

        def _send(self, code: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:
            if self.path == "/admin-login":
                self._send(200, {"token": "real_admin_tok"})
                return
            self._send(404, {})

        def do_GET(self) -> None:
            seen_headers[self.path] = self.headers.get("X-Admin-Token", "")
            if self.path == "/api/public/ping":
                self._send(200, {"pong": True})
                return
            if self.path == "/api/admin/secret":
                if self.headers.get("X-Admin-Token") == "real_admin_tok":
                    self._send(200, {"secret": "ok"})
                else:
                    self._send(403, {"error": "forbidden"})
                return
            self._send(404, {})

    server, base_url = _make_local_server(_ProbeHandler)
    try:
        env = Environment(
            project_id=proj.id,
            name="probe_env",
            base_url=base_url,
            auth_profiles={
                "admin": {
                    "type": "http_login",
                    "method": "POST",
                    "path_or_url": "/admin-login",
                    "extract_source": "json",
                    "extract_expr": "$.token",
                    "export_var": "admin_token",
                    "inject_header": "X-Admin-Token",
                    "token_prefix": "",
                }
            },
        )
        db_session.add(env)
        db_session.commit()
        db_session.refresh(env)

        obs = await probe_endpoints(
            [ep_pub, ep_adm],
            env,
            endpoint_auth_profiles={ep_adm.id: "admin"},
            settings=get_settings(),
        )
        assert obs[ep_pub.id].status_code == 200
        assert obs[ep_adm.id].status_code == 200
        assert seen_headers["/api/public/ping"] == ""
        assert seen_headers["/api/admin/secret"] == "real_admin_tok"

        # 槽位不存在返回 400
        r_unknown = await client.post(
            f"/api/v1/endpoints/{ep_adm.id}/generate-cases",
            json={"env_id": env.id, "default_auth_profile": "ghost", "save": False},
        )
        assert r_unknown.status_code == 400
        # 合法 'none' 放行
        r_none = await client.post(
            f"/api/v1/endpoints/{ep_pub.id}/generate-cases",
            json={"env_id": env.id, "default_auth_profile": "none", "save": False},
        )
        assert r_none.status_code == 200
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# 短板 2：高危破坏性写操作识别、H17、409 门禁与禁自动转正
# ---------------------------------------------------------------------------


def test_case_risk_rules_and_exemptions() -> None:
    # R1: 改密即便预期 400 也不豁免
    pwd_neg = {
        "name": "PUT /api/user/password - weak password",
        "request": {"method": "PUT", "path": "/api/user/password", "json_body": {"new": "123"}},
        "assertions": [{"type": "status_code", "target": "", "expected": 400}],
    }
    assert "R1_credential_mutation" in assess_case_risk(pwd_neg).matched_rules

    # DDT {{req_path}} + data_file 仍可识别改密
    pwd_ddt = {
        "name": "PUT /api/user/password - DDT matrix",
        "data_file": "data/put_api_user_password_negative_matrix.yaml",
        "request": {"method": "PUT", "path": "{{req_path}}", "json_body": "{{body_payload}}"},
        "assertions": [{"type": "status_code", "target": "", "expected": "{{expected_status}}"}],
    }
    assert assess_case_risk(pwd_ddt).risk_level == "high"

    # R1/R2 豁免：GET / 无鉴权 401 / 畸形 415 / 405
    get_pwd = {
        "name": "GET /api/user/password",
        "request": {"method": "GET", "path": "/api/user/password"},
        "assertions": [{"type": "status_code", "target": "", "expected": 405}],
    }
    assert assess_case_risk(get_pwd).risk_level == "none"

    unauth_pwd = {
        "name": "PUT /api/user/password - unauth",
        "auth_profile": "none",
        "request": {"method": "PUT", "path": "/api/user/password"},
        "assertions": [{"type": "status_code", "target": "", "expected": [401, 403]}],
    }
    assert assess_case_risk(unauth_pwd).risk_level == "none"

    malformed_pwd = {
        "name": "PUT /api/user/password - malformed",
        "request": {
            "method": "PUT",
            "path": "/api/user/password",
            "headers": {"Content-Type": "text/plain"},
            "raw_body": "not json",
        },
        "assertions": [{"type": "status_code", "target": "", "expected": 415}],
    }
    assert assess_case_risk(malformed_pwd).risk_level == "none"

    # R2: /api/admin/articles/{id} 不得误判为账号资源（无前置模板删种子仍命中 R3）
    adm_art_del = {
        "name": "DELETE /api/admin/articles/{{draft_article_id}}",
        "request": {"method": "DELETE", "path": "/api/admin/articles/{{draft_article_id}}"},
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    adm_art_res = assess_case_risk(adm_art_del)
    assert adm_art_res.risk_level == "high"
    assert "R2_account_mutation" not in adm_art_res.matched_rules
    assert "R3_destructive_seed_mutation" in adm_art_res.matched_rules

    # 自建 POST 变量 + depends_on 的删除豁免
    self_clean_del = {
        "name": "DELETE /api/articles/{{new_art_id}}",
        "depends_on": ["TC_CREATE_ART"],
        "request": {"method": "DELETE", "path": "/api/articles/{{new_art_id}}"},
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    assert (
        assess_case_risk(self_clean_del, upstream_extracted_vars={"new_art_id"}).risk_level
        == "none"
    )

    # H17 仅告警不修改用例
    spec = TestCaseSpec(
        case_code="TC_PWD_1",
        module="user",
        name="PUT /api/user/password",
        case_type="positive",
        priority="P1",
        preconditions=["logged in"],
        steps=["1. change pwd"],
        test_data={},
        expected_result="200",
        request=RequestSpec(
            method="PUT",
            path="/api/user/password",
            json_body={"oldPassword": "a", "newPassword": "b"},
        ),
        assertions=[AssertionRule(type="status_code", target="", expected=200)],
    )
    cleaned, warns = apply_case_hygiene([spec], None)
    assert len(cleaned) == 1
    assert any(w.rule == "H17_high_risk_mutation" and not w.auto_fixed for w in warns)


async def test_review_409_gate_update_bypass_and_auto_approve_block(
    client: httpx.AsyncClient,
    db_session: Session,
) -> None:
    proj = Project(name="P23_Risk_Proj", description="risk", auto_approve_on_trial_pass=True)
    db_session.add(proj)
    db_session.commit()
    db_session.refresh(proj)

    safe_tc = TestCase(
        project_id=proj.id,
        case_code="TC_SAFE_GET",
        module="ping",
        name="GET /api/ping",
        case_type="positive",
        priority="P0",
        request_data={"method": "GET", "path": "/api/ping"},
        assertions=[{"type": "status_code", "target": "", "expected": 200}],
        review_status="draft",
    )
    risky_tc = TestCase(
        project_id=proj.id,
        case_code="TC_RISKY_PWD",
        module="user",
        name="PUT /api/user/password",
        case_type="negative",
        priority="P1",
        request_data={
            "method": "PUT",
            "path": "/api/user/password",
            "json_body": {"new_password": "x"},
        },
        assertions=[{"type": "status_code", "target": "", "expected": 400}],
        review_status="draft",
    )
    db_session.add_all([safe_tc, risky_tc])
    db_session.commit()
    db_session.refresh(safe_tc)
    db_session.refresh(risky_tc)

    # TestCaseRead 纯内存派生 risk_level / risk_reasons
    safe_read = TestCaseRead.model_validate(safe_tc)
    risky_read = TestCaseRead.model_validate(risky_tc)
    assert safe_read.risk_level == "none"
    assert risky_read.risk_level == "high"
    assert risky_read.risk_reasons

    # batch-review 未确认高危 -> 409
    r_block = await client.post(
        f"/api/v1/projects/{proj.id}/cases/batch-review",
        json={"case_ids": [safe_tc.id, risky_tc.id], "review_status": "approved"},
    )
    assert r_block.status_code == 409
    detail = r_block.json()["detail"]
    assert detail["code"] == "HIGH_RISK_CASES_REQUIRE_ACK"
    assert [c["id"] for c in detail["high_risk_cases"]] == [risky_tc.id]

    # PUT /cases/{cid} 跃迁 approved 同样拦截
    r_put_block = await client.put(
        f"/api/v1/cases/{risky_tc.id}",
        json={"review_status": "approved"},
    )
    assert r_put_block.status_code == 409
    assert r_put_block.json()["detail"]["code"] == "HIGH_RISK_CASES_REQUIRE_ACK"

    # auto_approve_on_trial_pass 跳过高危草稿，仅转正安全草稿
    from api_pilot.models import CaseResult, TestRun
    from api_pilot.services.runner.finalize import _auto_approve_trial_cases_in_session

    env = Environment(project_id=proj.id, name="e", base_url="http://127.0.0.1:9999")
    suite = TestSuite(project_id=proj.id, name="s", case_ids=[safe_tc.id, risky_tc.id])
    db_session.add_all([env, suite])
    db_session.commit()
    run = TestRun(suite_id=suite.id, env_id=env.id, status="completed", allow_draft=True)
    db_session.add(run)
    db_session.commit()
    db_session.add_all(
        [
            CaseResult(run_id=run.id, case_id=safe_tc.id, case_name="s", status="passed"),
            CaseResult(run_id=run.id, case_id=risky_tc.id, case_name="r", status="passed"),
        ]
    )
    db_session.commit()
    promoted = _auto_approve_trial_cases_in_session(db_session, run)
    db_session.commit()
    assert promoted == 1
    db_session.refresh(safe_tc)
    db_session.refresh(risky_tc)
    assert safe_tc.review_status == "approved"
    assert risky_tc.review_status == "draft"

    # 显式 acknowledge_high_risk=True 放行 PUT 与常规编辑放行
    r_put_ok = await client.put(
        f"/api/v1/cases/{risky_tc.id}",
        json={"review_status": "approved", "acknowledge_high_risk": True},
    )
    assert r_put_ok.status_code == 200
    assert r_put_ok.json()["review_status"] == "approved"

    # 已 approved 用例常规编辑不重复拦 409
    r_edit_approved = await client.put(
        f"/api/v1/cases/{risky_tc.id}",
        json={"name": "PUT /api/user/password - renamed", "review_status": "approved"},
    )
    assert r_edit_approved.status_code == 200


# ---------------------------------------------------------------------------
# 短板 3：默认槽位故障隔离、命名 DDT 折叠、dependents_only、V014 与全入口透传
# ---------------------------------------------------------------------------


def test_default_auth_failure_isolated_and_named_ddt_skips_rest() -> None:
    hits = {"default_login": 0, "admin_login": 0, "broken_login": 0}

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, _fmt: str, *_args: Any) -> None:
            return

        def _send(self, code: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:
            if self.path == "/login-default":
                hits["default_login"] += 1
                self._send(401, {"error": "bad creds"})
            elif self.path == "/login-admin":
                hits["admin_login"] += 1
                self._send(200, {"token": "adm_ok"})
            elif self.path == "/login-broken":
                hits["broken_login"] += 1
                self._send(500, {"error": "boom"})
            else:
                self._send(404, {})

        def do_GET(self) -> None:
            if self.path == "/public":
                self._send(200, {"ok": True})
            elif self.path == "/admin":
                if self.headers.get("Authorization") == "Bearer adm_ok":
                    self._send(200, {"ok": True})
                else:
                    self._send(403, {})
            else:
                self._send(404, {})

    server, base_url = _make_local_server(_Handler)
    try:
        res = execute_run(
            {
                "run_id": 2,
                "base_url": base_url,
                "parallelism": 3,
                "allow_private_network_urls": True,
                "auth_config": {
                    "type": "http_login",
                    "method": "POST",
                    "path_or_url": "/login-default",
                    "extract_source": "json",
                    "extract_expr": "$.token",
                },
                "auth_profiles": {
                    "admin": {
                        "type": "http_login",
                        "method": "POST",
                        "path_or_url": "/login-admin",
                        "extract_source": "json",
                        "extract_expr": "$.token",
                    },
                    "broken": {
                        "type": "http_login",
                        "method": "POST",
                        "path_or_url": "/login-broken",
                        "extract_source": "json",
                        "extract_expr": "$.token",
                    },
                },
                "cases": [
                    {
                        "case_id": 1,
                        "case_code": "PRE_SKIP",
                        "name": "draft skipped",
                        "phase": "main",
                        "pre_skip_reason": "draft",
                        "request": {"method": "GET", "path": "/default-skipped"},
                        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                    },
                    {
                        "case_id": 2,
                        "case_code": "PUB_OK",
                        "name": "public ok",
                        "phase": "main",
                        "auth_profile": "none",
                        "request": {"method": "GET", "path": "/public"},
                        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                    },
                    {
                        "case_id": 3,
                        "case_code": "ADM_OK",
                        "name": "admin ok",
                        "phase": "main",
                        "auth_profile": "admin",
                        "request": {"method": "GET", "path": "/admin"},
                        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                    },
                    {
                        "case_id": 4,
                        "case_code": "DEF_1",
                        "name": "default 1",
                        "phase": "main",
                        "request": {"method": "GET", "path": "/def1"},
                        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                    },
                    {
                        "case_id": 5,
                        "case_code": "BROKEN_DDT",
                        "name": "broken named ddt",
                        "phase": "main",
                        "auth_profile": "broken",
                        "request": {"method": "GET", "path": "/x"},
                        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                        "dataset_rows": [
                            {"row_name": "r1"},
                            {"row_name": "r2"},
                            {"row_name": "r3"},
                        ],
                    },
                    {
                        "case_id": 6,
                        "case_code": "TD_DEF",
                        "name": "teardown default",
                        "phase": "teardown",
                        "request": {"method": "GET", "path": "/td"},
                        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                    },
                ],
            }
        )
        by_name = {item["case_name"]: item for item in res["case_results"]}
        assert by_name["draft skipped"]["status"] == "skipped"
        assert by_name["public ok"]["status"] == "passed"
        assert by_name["admin ok"]["status"] == "passed"
        assert by_name["default 1"]["status"] == "error"
        assert by_name["teardown default"]["status"] == "skipped"
        assert by_name["broken named ddt [r1]"]["status"] == "error"
        assert by_name["broken named ddt [r2]"]["status"] == "skipped"
        assert by_name["broken named ddt [r3]"]["status"] == "skipped"
        # 默认登录与 broken 登录各自仅发 1 次（锁内缓存）
        assert hits["default_login"] == 1
        assert hits["admin_login"] == 1
        assert hits["broken_login"] == 1
    finally:
        server.shutdown()
        server.server_close()


def test_dependents_only_precise_var_refs_and_transitive_closure() -> None:
    # 短变量名 id 不因 JSON 键名误触发依赖
    indep_case = {
        "request": {"method": "POST", "path": "/items", "json_body": {"id": 1, "code": "abc"}},
        "assertions": [{"type": "jsonpath_eq", "target": "$.id", "expected": 1}],
    }
    assert _extract_referenced_vars(indep_case) == set()
    assert _is_stateless_independent(indep_case, {"id", "code"}) is True

    # data_checks 中含 extract 禁止并发
    dc_case = {
        "request": {"method": "GET", "path": "/items"},
        "data_checks": [{"name": "c", "source": "db", "extract": [{"var_name": "v"}]}],
    }
    assert _is_stateless_independent(dc_case, set()) is False

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, _fmt: str, *_args: Any) -> None:
            return

        def _send(self, code: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            path_only = urlsplit(self.path).path
            if path_only == "/fail":
                self._send(500, {"err": True})
            elif path_only in {"/ok", "/td"}:
                self._send(200, {"ok": True})
            else:
                self._send(404, {})

    server, base_url = _make_local_server(_Handler)
    try:
        res = execute_run(
            {
                "run_id": 3,
                "base_url": base_url,
                "setup_failure_policy": "dependents_only",
                "allow_private_network_urls": True,
                "cases": [
                    {
                        "case_id": 1,
                        "case_code": "S_FAIL",
                        "name": "setup fail",
                        "phase": "setup",
                        "request": {"method": "GET", "path": "/fail"},
                        "extract": [{"var_name": "id", "source": "json", "expression": "$.id"}],
                        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                    },
                    {
                        "case_id": 2,
                        "case_code": "M_INDEP",
                        "name": "main indep",
                        "phase": "main",
                        "request": {"method": "GET", "path": "/ok", "query": {"id": 99}},
                        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                    },
                    {
                        "case_id": 3,
                        "case_code": "M_DEP_VAR",
                        "name": "main dep var",
                        "phase": "main",
                        "request": {"method": "GET", "path": "/ok/{{id}}"},
                        "extract": [
                            {"var_name": "child_tok", "source": "json", "expression": "$.t"}
                        ],
                        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                    },
                    {
                        "case_id": 4,
                        "case_code": "M_TRANS",
                        "name": "main transitive",
                        "phase": "main",
                        "request": {"method": "GET", "path": "/ok/{{child_tok}}"},
                        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                    },
                    {
                        "case_id": 5,
                        "case_code": "TD_ALWAYS",
                        "name": "teardown ok",
                        "phase": "teardown",
                        "request": {"method": "GET", "path": "/td"},
                        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                    },
                ],
            }
        )
        by_name = {item["case_name"]: item["status"] for item in res["case_results"]}
        assert by_name == {
            "setup fail": "failed",
            "main indep": "passed",
            "main dep var": "skipped",
            "main transitive": "skipped",
            "teardown ok": "passed",
        }
    finally:
        server.shutdown()
        server.server_close()


def test_v014_migration_yaml_and_pytest_export(tmp_path: Path, db_session: Session) -> None:
    # 真实旧表 V013（无 setup_failure_policy 列）-> V014 Alembic 升级验证
    mig_db = tmp_path / "mig_v014.db"
    db_url = f"sqlite:///{mig_db.as_posix()}"
    cfg = AlembicConfig(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    alembic_command.upgrade(cfg, "V013")
    eng = create_engine(db_url)
    try:
        with eng.begin() as conn:
            conn.execute(text("ALTER TABLE test_suites DROP COLUMN setup_failure_policy"))
        cols_before = {c["name"] for c in inspect(eng).get_columns("test_suites")}
        assert "setup_failure_policy" not in cols_before
        run_migrations(eng)
        cols_after = {c["name"] for c in inspect(eng).get_columns("test_suites")}
        assert "setup_failure_policy" in cols_after
        assert HEAD_MIGRATION_VERSION == "V014"
    finally:
        eng.dispose()

    # YAML 导出导入与非法枚举拒绝
    proj = Project(name="P23_Yaml_Proj", description="yaml")
    db_session.add(proj)
    db_session.commit()
    tc_setup = TestCase(
        project_id=proj.id,
        case_code="EXP_S1",
        module="m",
        name="setup fail",
        case_type="positive",
        priority="P0",
        phase="setup",
        request_data={"method": "GET", "path": "/fail"},
        extract_rules=[{"var_name": "tok", "source": "json", "expression": "$.tok"}],
        assertions=[{"type": "status_code", "target": "", "expected": 200}],
    )
    tc_indep = TestCase(
        project_id=proj.id,
        case_code="EXP_M1",
        module="m",
        name="main indep",
        case_type="positive",
        priority="P0",
        phase="main",
        request_data={"method": "GET", "path": "/ok"},
        assertions=[{"type": "status_code", "target": "", "expected": 200}],
    )
    tc_dep = TestCase(
        project_id=proj.id,
        case_code="EXP_M2",
        module="m",
        name="main dep",
        case_type="positive",
        priority="P0",
        phase="main",
        depends_on=["EXP_S1"],
        request_data={"method": "GET", "path": "/dep/{{tok}}"},
        assertions=[{"type": "status_code", "target": "", "expected": 200}],
    )
    db_session.add_all([tc_setup, tc_indep, tc_dep])
    db_session.commit()
    suite = TestSuite(
        project_id=proj.id,
        name="P23_Suite",
        case_ids=[tc_setup.id, tc_indep.id, tc_dep.id],
        setup_failure_policy="dependents_only",
    )
    db_session.add(suite)
    db_session.commit()

    exported_yaml = export_suites_yaml(db_session, proj.id)
    assert "dependents_only" in exported_yaml
    with pytest.raises(PortableYamlError):
        import_suites_yaml(
            db_session,
            proj.id,
            b"suites:\n  - name: bad\n    case_codes: []\n    setup_failure_policy: invalid_x\n",
        )
    import_suites_yaml(db_session, proj.id, exported_yaml.encode("utf-8"))
    reloaded = db_session.scalar(
        select(TestSuite).where(TestSuite.project_id == proj.id, TestSuite.name == "P23_Suite")
    )
    assert reloaded is not None and reloaded.setup_failure_policy == "dependents_only"

    # 导出 Pytest ZIP 并真实子进程执行验证 dependents_only
    class _H(BaseHTTPRequestHandler):
        def log_message(self, _fmt: str, *_args: Any) -> None:
            return

        def do_GET(self) -> None:
            code = 500 if self.path == "/fail" else 200
            raw = b'{"ok": true}'
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    server, base_url = _make_local_server(_H)
    try:
        env = Environment(project_id=proj.id, name="exp_env", base_url=base_url)
        db_session.add(env)
        db_session.commit()
        zip_bytes, _ = export_suite_as_pytest_zip(db_session, suite, env=env)
        out_dir = tmp_path / "exported_pytest"
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
            zf.extractall(out_dir)
        cfg_json = json.loads((out_dir / "config.json").read_text(encoding="utf-8"))
        assert cfg_json["setup_failure_policy"] == "dependents_only"
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-v"],
            cwd=str(out_dir),
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert "1 failed, 1 passed, 1 skipped" in proc.stdout, proc.stdout + proc.stderr
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# Phase 23.1 安全 P0 止血与高危防线/导出/SPA/日志收口回归测试
# ---------------------------------------------------------------------------


def test_data_checker_blocks_pg_escape_literals_platform_targets_and_uses_readonly(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    import sqlite3

    from api_pilot.engine.data_checker import (
        DataCheckError,
        _execute_postgres_check,
        _execute_redis_check,
        _execute_sqlite_check,
        validate_readonly_sql,
    )

    # 1. 拒绝 PG E'...' / e'...' / U&'...' / U&"..." 扩展字面量绕过与扩展黑名单函数
    with pytest.raises(DataCheckError, match="E'\\.\\.\\.'"):
        validate_readonly_sql(
            "SELECT E'\\' '; DELETE FROM users; -- '",
            dialect="postgres",
        )
    with pytest.raises(DataCheckError, match="E'\\.\\.\\.'"):
        validate_readonly_sql("SELECT e'abc'", dialect="postgres")
    with pytest.raises(DataCheckError, match="unicode"):
        validate_readonly_sql("SELECT U&'abc'", dialect="postgres")
    with pytest.raises(DataCheckError, match="unicode"):
        validate_readonly_sql('SELECT U&"pg_read_file"(\'/etc/passwd\')', dialect="postgres")
    # 合法以 e/u 结尾的关键字紧接普通字符串不应误杀
    assert validate_readonly_sql("SELECT id FROM t WHERE name='alice'", dialect="postgres")
    for fn in ("lo_from_bytea", "current_setting", "table_to_xml", "pg_advisory_lock"):
        with pytest.raises(DataCheckError, match="Disallowed PostgreSQL function"):
            validate_readonly_sql(f"SELECT {fn}('x')", dialect="postgres")

    # 2. 验证 PG 连接注入会话级强只读 options + conn.read_only=True 且禁止手工 BEGIN
    captured: dict[str, Any] = {"executed": [], "read_only": None, "kwargs": {}}

    class _FakeCursor:
        def __enter__(self) -> _FakeCursor:
            return self

        def __exit__(self, *_args: Any) -> None:
            return None

        def execute(self, sql: str, params: Any = None) -> None:
            captured["executed"].append((sql, params))

        def fetchmany(self, _size: int) -> list[dict[str, Any]]:
            return [{"id": 1}]

    class _FakeConn:
        def __init__(self) -> None:
            self.read_only = False

        def __enter__(self) -> _FakeConn:
            return self

        def __exit__(self, *_args: Any) -> None:
            return None

        def cursor(self) -> _FakeCursor:
            captured["read_only"] = self.read_only
            return _FakeCursor()

        def rollback(self) -> None:
            return None

    import psycopg

    def _fake_connect(**kwargs: Any) -> _FakeConn:
        captured["kwargs"] = kwargs
        return _FakeConn()

    monkeypatch.setattr(psycopg, "connect", _fake_connect)
    pg_res = _execute_postgres_check(
        "postgresql://biz:pwd@127.0.0.1:5432/biz_db",
        "SELECT id FROM orders WHERE id = :oid",
        {"oid": 1},
        timeout_ms=1500,
        allow_private_networks=True,
        allowed_target_hosts=(),
        platform_db_url="postgresql+psycopg://app:pwd@127.0.0.1:5432/apipilot_db",
    )
    assert pg_res["row_count"] == 1
    assert captured["read_only"] is True
    opts = str(captured["kwargs"].get("options") or "")
    assert "default_transaction_read_only=on" in opts
    assert "standard_conforming_strings=on" in opts
    assert "statement_timeout=1500" in opts
    assert all("BEGIN" not in sql.upper() for sql, _ in captured["executed"])

    # 3. 禁止目标 PG / Redis DSN 指向平台自身库
    with pytest.raises(DataCheckError, match="platform database"):
        _execute_postgres_check(
            "postgresql://biz:pwd@localhost:5432/apipilot_db",
            "SELECT 1",
            {},
            timeout_ms=1000,
            allow_private_networks=True,
            allowed_target_hosts=(),
            platform_db_url="postgresql+psycopg://app:pwd@127.0.0.1:5432/apipilot_db",
        )
    with pytest.raises(DataCheckError, match="platform Redis"):
        _execute_redis_check(
            "redis://localhost:6379/0",
            "GET",
            ["k"],
            timeout_ms=1000,
            allow_private_networks=True,
            allowed_target_hosts=(),
            platform_redis_url="redis://:secret@127.0.0.1:6379/0",
        )

    # 4. SQLite 慢查询（笛卡尔积）超时中断保护（set_progress_handler）
    sandbox = tmp_path / "sqlite_ro"
    sandbox.mkdir()
    db_path = sandbox / "target.db"
    sconn = sqlite3.connect(str(db_path))
    sconn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY)")
    sconn.executemany("INSERT INTO t (id) VALUES (?)", [(i,) for i in range(1, 501)])
    sconn.commit()
    sconn.close()
    with pytest.raises(DataCheckError, match="exceeded timeout"):
        _execute_sqlite_check(
            f"sqlite:///{db_path.as_posix()}",
            "SELECT count(*) FROM t a, t b, t c",
            {},
            timeout_ms=500,
            sqlite_root=str(sandbox),
            platform_db_path=None,
        )


def test_nested_template_function_error_and_unresolved_vars_never_leak_secrets() -> None:
    from api_pilot.core.sec.redact import sanitize_request_snapshot
    from api_pilot.engine.extraction.templates import (
        find_unresolved_placeholders,
        render_template,
    )

    secret_val = "SUPER_TOP_SECRET_DB_PWD_987654"
    errors: list[str] = []
    # 内层 {{db_password}} 先展开，外层 $hmac_sha256 缺参数必然失败
    rendered = render_template(
        "{{$hmac_sha256({{db_password}})}}",
        context_vars={},
        global_vars={"db_password": secret_val},
        render_errors=errors,
    )
    assert secret_val not in str(rendered)
    assert "<fn_error:$hmac_sha256>" in str(rendered)
    unresolved = find_unresolved_placeholders(rendered)
    assert all(secret_val not in item for item in unresolved)

    # 纵深防御：即使 unresolved_vars 中直接混入明文密钥，sanitize_request_snapshot 也必须擦除
    snap = sanitize_request_snapshot(
        {
            "method": "GET",
            "path": "/ping",
            "headers": {},
            "unresolved_vars": ["missing_var", f"$hmac_sha256({secret_val})"],
        },
        mask_headers=True,
        sensitive_values=[secret_val],
    )
    assert snap["unresolved_vars"][0] == "missing_var"
    assert secret_val not in snap["unresolved_vars"][1]


def test_tabular_ddt_blocks_yaml_bomb_and_xlsx_zip_bomb() -> None:
    from api_pilot.services.tabular_ddt import TabularDdtError, parse_tabular_ddt_bytes

    # 1. YAML 别名指数放大炸弹被有界解析器拦截
    yaml_bomb = (
        b"a: &a [1, 1, 1, 1, 1, 1, 1, 1, 1, 1]\n"
        b"b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]\n"
        b"c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]\n"
        b"d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]\n"
        b"e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d, *d]\n"
    )
    with pytest.raises(TabularDdtError):
        parse_tabular_ddt_bytes(yaml_bomb, "bomb.yaml")

    # 2. 高压缩比 .xlsx Zip Bomb（sharedStrings.xml 超 10 MiB）在进入 openpyxl 前流式拦截
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/sharedStrings.xml", b"A" * (11 * 1024 * 1024))
    with pytest.raises(TabularDdtError, match="安全上限"):
        parse_tabular_ddt_bytes(buf.getvalue(), "bomb.xlsx")


def test_production_webhook_secret_gate_and_logging_level(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import logging

    from api_pilot.core.config import Settings
    from api_pilot.core.observability import configure_logging
    from api_pilot.main import validate_production_baseline

    base_kwargs: dict[str, Any] = {
        "app_env": "prod",
        "auth_enabled": True,
        "apipilot_secret_key": "x" * 48,
        "apipilot_encryption_key": "y" * 48,
        "initial_admin_password": "StrongPassword2026",
        "metrics_auth_token": "m" * 32,
        "cors_allowed_origins": "https://apipilot.example.com",
    }
    with pytest.raises(RuntimeError, match="WEBHOOK_SECRET"):
        validate_production_baseline(
            Settings(**base_kwargs, webhook_secret="too-short"),
            db_has_superadmin=True,
        )
    with pytest.raises(RuntimeError, match="WEBHOOK_SECRET"):
        validate_production_baseline(
            Settings(**base_kwargs, webhook_secret="CHANGE_ME_" + "z" * 32),
            db_has_superadmin=True,
        )
    validate_production_baseline(
        Settings(**base_kwargs, webhook_secret="w" * 40),
        db_has_superadmin=True,
    )

    root_logger = logging.getLogger()
    orig_level = root_logger.level
    orig_handlers = list(root_logger.handlers)
    try:
        root_logger.setLevel(logging.WARNING)
        monkeypatch.delenv("LOG_LEVEL", raising=False)
        configure_logging(app_env="prod")
        assert root_logger.level == logging.INFO
    finally:
        root_logger.setLevel(orig_level)
        root_logger.handlers[:] = orig_handlers


async def test_spa_missing_asset_returns_404_and_cache_headers(
    tmp_path: Path,
) -> None:
    from api_pilot.core.config import Settings, get_settings
    from api_pilot.main import app

    dist_dir = tmp_path / "dist"
    (dist_dir / "assets").mkdir(parents=True)
    (dist_dir / "index.html").write_text("<html><body>SPA</body></html>", encoding="utf-8")
    (dist_dir / "assets" / "app-abc123.js").write_text("console.log(1);", encoding="utf-8")

    override_settings = Settings(
        auth_enabled=False,
        frontend_dist_dir=str(dist_dir),
    )
    app.dependency_overrides[get_settings] = lambda: override_settings
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
            r_index = await ac.get("/projects/1/cases")
            assert r_index.status_code == 200
            assert "no-cache" in r_index.headers.get("cache-control", "")

            r_ok_asset = await ac.get("/assets/app-abc123.js")
            assert r_ok_asset.status_code == 200
            assert "immutable" in r_ok_asset.headers.get("cache-control", "")

            r_miss_asset = await ac.get("/assets/old-chunk-deadbeef.js")
            assert r_miss_asset.status_code == 404
            r_miss_ico = await ac.get("/favicon.ico")
            assert r_miss_ico.status_code == 404
    finally:
        app.dependency_overrides.pop(get_settings, None)


async def test_phase23_all_409_bypass_paths_db_risk_consistency_and_login_var_guard(
    client: httpx.AsyncClient,
    db_session: Session,
) -> None:
    from api_pilot.models import ProjectDataFile

    proj = Project(name="P23_AntiBypass_Proj", description="hardening")
    db_session.add(proj)
    db_session.commit()
    db_session.refresh(proj)

    # 1. POST /cases 直接创建 approved 高危用例被 409 拦截，显式 ack 放行
    risky_payload = {
        "case_code": "TC_DIRECT_PWD",
        "module": "user",
        "name": "直接改密",
        "case_type": "positive",
        "priority": "P1",
        "preconditions": ["ok"],
        "steps": ["1. put password"],
        "expected_result": "200",
        "request": {
            "method": "PUT",
            "path": "/api/user/profile",
            "json_body": {"user": {"password": "NewPassword123"}},
        },
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    r_create_409 = await client.post(f"/api/v1/projects/{proj.id}/cases", json=risky_payload)
    assert r_create_409.status_code == 409
    assert r_create_409.json()["detail"]["code"] == "HIGH_RISK_CASES_REQUIRE_ACK"

    r_create_draft = await client.post(
        f"/api/v1/projects/{proj.id}/cases",
        json={**risky_payload, "review_status": "draft"},
    )
    assert r_create_draft.status_code == 201
    assert r_create_draft.json()["risk_level"] == "high"

    r_create_ack = await client.post(
        f"/api/v1/projects/{proj.id}/cases",
        json={**risky_payload, "case_code": "TC_DIRECT_PWD_ACK", "acknowledge_high_risk": True},
    )
    assert r_create_ack.status_code == 201

    # 2. PUT /cases/{cid} 安全 approved 用例变异为高危（不改 review_status）被 409 拦截
    r_safe = await client.post(
        f"/api/v1/projects/{proj.id}/cases",
        json={
            "case_code": "TC_MUTATE_SAFE",
            "module": "misc",
            "name": "GET /ping",
            "case_type": "positive",
            "priority": "P1",
            "preconditions": ["ok"],
            "steps": ["1. ping"],
            "expected_result": "200",
            "request": {"method": "GET", "path": "/api/ping"},
            "assertions": [{"type": "status_code", "target": "", "expected": 200}],
        },
    )
    assert r_safe.status_code == 201
    safe_id = r_safe.json()["id"]

    r_mutate_409 = await client.put(
        f"/api/v1/cases/{safe_id}",
        json={
            "request": {
                "method": "DELETE",
                "path": "/api/v1/tokens/100001",
            }
        },
    )
    assert r_mutate_409.status_code == 409

    # 3. batch-update 修改 auth_profile 将豁免用例升级为高危时返回 409
    r_unauth_del = await client.post(
        f"/api/v1/projects/{proj.id}/cases",
        json={
            "case_code": "TC_UNAUTH_DEL",
            "module": "user",
            "name": "DELETE /api/users/100001 unauth",
            "case_type": "security",
            "priority": "P1",
            "preconditions": ["ok"],
            "steps": ["1. delete unauth"],
            "expected_result": "401",
            "auth_profile": "none",
            "request": {"method": "DELETE", "path": "/api/users/100001"},
            "assertions": [{"type": "status_code", "target": "", "expected": 401}],
        },
    )
    assert r_unauth_del.status_code == 201
    unauth_del_id = r_unauth_del.json()["id"]
    r_batch_upd_409 = await client.post(
        f"/api/v1/projects/{proj.id}/cases/batch-update",
        json={"case_ids": [unauth_del_id], "auth_profile": "admin"},
    )
    assert r_batch_upd_409.status_code == 409

    # 4. import-yaml 未确认高危自动降级为 draft，且保留显式 draft 状态
    yaml_bytes = (
        "cases:\n"
        "  - case_code: TC_IMP_RISKY\n"
        "    module: sec\n"
        "    name: 删除种子 UUID\n"
        "    case_type: positive\n"
        "    priority: P1\n"
        "    preconditions: ['ok']\n"
        "    steps: ['delete uuid']\n"
        "    expected_result: '200'\n"
        "    request:\n"
        "      method: DELETE\n"
        "      path: /api/orders/550e8400-e29b-41d4-a716-446655440000\n"
        "    assertions:\n"
        "      - type: status_code\n"
        "        target: ''\n"
        "        expected: 200\n"
        "  - case_code: TC_IMP_DRAFT\n"
        "    module: sec\n"
        "    name: 普通草稿\n"
        "    case_type: positive\n"
        "    priority: P1\n"
        "    review_status: draft\n"
        "    preconditions: ['ok']\n"
        "    steps: ['get']\n"
        "    expected_result: '200'\n"
        "    request:\n"
        "      method: GET\n"
        "      path: /api/items\n"
        "    assertions:\n"
        "      - type: status_code\n"
        "        target: ''\n"
        "        expected: 200\n"
    ).encode()
    r_imp = await client.post(
        f"/api/v1/projects/{proj.id}/cases/import-yaml",
        files={"file": ("cases.yaml", yaml_bytes, "text/yaml")},
    )
    assert r_imp.status_code == 201
    imp_by_code = {c["case_code"]: c for c in r_imp.json()["cases"]}
    assert imp_by_code["TC_IMP_RISKY"]["review_status"] == "draft"
    assert imp_by_code["TC_IMP_RISKY"]["risk_level"] == "high"
    assert imp_by_code["TC_IMP_DRAFT"]["review_status"] == "draft"

    # 5. GET /cases 列表 DB 风险标签与 409 一致（含 data_file DDT 与 POST /login 变量不误豁免）
    df = ProjectDataFile(
        project_id=proj.id,
        filename="hidden_del.yaml",
        rows_json=[{"req_path": "/api/users/100002"}],
    )
    login_tc = TestCase(
        project_id=proj.id,
        case_code="SETUP_LOGIN",
        module="auth",
        name="登录",
        case_type="positive",
        priority="P0",
        request_data={"method": "POST", "path": "/api/auth/login"},
        extract_rules=[{"var_name": "current_uid", "source": "json", "expression": "$.uid"}],
        assertions=[{"type": "status_code", "target": "", "expected": 200}],
        review_status="approved",
    )
    ddt_hidden_tc = TestCase(
        project_id=proj.id,
        case_code="TC_HIDDEN_DDT",
        module="m",
        name="通用矩阵用例",
        case_type="negative",
        priority="P1",
        data_file="data/hidden_del.yaml",
        request_data={"method": "DELETE", "path": "{{req_path}}"},
        assertions=[{"type": "status_code", "target": "", "expected": 200}],
        review_status="draft",
    )
    dep_login_pwd = TestCase(
        project_id=proj.id,
        case_code="TC_DEP_LOGIN_PWD",
        module="user",
        name="依赖登录改密",
        case_type="positive",
        priority="P1",
        depends_on=["SETUP_LOGIN"],
        request_data={
            "method": "PUT",
            "path": "/api/users/{{current_uid}}/password",
            "json_body": {"new_password": "Changed123"},
        },
        assertions=[{"type": "status_code", "target": "", "expected": 200}],
        review_status="draft",
    )
    db_session.add_all([df, login_tc, ddt_hidden_tc, dep_login_pwd])
    db_session.commit()

    r_list = await client.get(f"/api/v1/projects/{proj.id}/cases")
    assert r_list.status_code == 200
    listed_by_code = {c["case_code"]: c for c in r_list.json()}
    assert listed_by_code["TC_HIDDEN_DDT"]["risk_level"] == "high"
    assert listed_by_code["TC_DEP_LOGIN_PWD"]["risk_level"] == "high"


def test_pytest_exporter_auth_failure_triggers_setup_policy_and_skips_same_profile(
    tmp_path: Path,
    db_session: Session,
) -> None:
    proj = Project(name="P23_ExpAuth_Proj", description="exp auth")
    db_session.add(proj)
    db_session.commit()

    tc_setup = TestCase(
        project_id=proj.id,
        case_code="AUTH_S1",
        module="m",
        name="setup needs broken auth",
        case_type="positive",
        priority="P0",
        phase="setup",
        request_data={"method": "GET", "path": "/ok"},
        extract_rules=[{"var_name": "item_id", "source": "json", "expression": "$.id"}],
        assertions=[{"type": "status_code", "target": "", "expected": 200}],
    )
    tc_pub = TestCase(
        project_id=proj.id,
        case_code="AUTH_PUB",
        module="m",
        name="public indep",
        case_type="positive",
        priority="P0",
        phase="main",
        auth_profile="none",
        request_data={"method": "GET", "path": "/ok"},
        assertions=[{"type": "status_code", "target": "", "expected": 200}],
    )
    tc_dep = TestCase(
        project_id=proj.id,
        case_code="AUTH_DEP",
        module="m",
        name="depends on setup var",
        case_type="positive",
        priority="P0",
        phase="main",
        auth_profile="none",
        request_data={"method": "GET", "path": "/items/{{item_id}}"},
        assertions=[{"type": "status_code", "target": "", "expected": 200}],
    )
    tc_same_bad = TestCase(
        project_id=proj.id,
        case_code="AUTH_BAD2",
        module="m",
        name="second default auth case",
        case_type="positive",
        priority="P0",
        phase="main",
        request_data={"method": "GET", "path": "/ok"},
        assertions=[{"type": "status_code", "target": "", "expected": 200}],
    )
    db_session.add_all([tc_setup, tc_pub, tc_dep, tc_same_bad])
    db_session.commit()

    suite = TestSuite(
        project_id=proj.id,
        name="P23_AuthExpSuite",
        case_ids=[tc_setup.id, tc_pub.id, tc_dep.id, tc_same_bad.id],
        setup_failure_policy="dependents_only",
    )
    db_session.add(suite)
    db_session.commit()

    login_calls = {"count": 0}

    class _H(BaseHTTPRequestHandler):
        def log_message(self, _fmt: str, *_args: Any) -> None:
            return

        def do_POST(self) -> None:
            login_calls["count"] += 1
            raw = b'{"error": "bad creds"}'
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            raw = b'{"ok": true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    server, base_url = _make_local_server(_H)
    try:
        env = Environment(
            project_id=proj.id,
            name="broken_auth_env",
            base_url=base_url,
            auth_config={
                "type": "http_login",
                "method": "POST",
                "path_or_url": "/login",
                "extract_source": "json",
                "extract_expr": "$.token",
            },
        )
        db_session.add(env)
        db_session.commit()

        zip_bytes, _ = export_suite_as_pytest_zip(db_session, suite, env=env)
        out_dir = tmp_path / "exported_auth_pytest"
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
            zf.extractall(out_dir)
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-v"],
            cwd=str(out_dir),
            capture_output=True,
            text=True,
            timeout=30,
        )
        # AUTH_S1 鉴权失败 (1 failed)，AUTH_PUB 通过 (1 passed)，AUTH_DEP/AUTH_BAD2 跳过 (2 skipped)
        assert "1 failed, 1 passed, 2 skipped" in proc.stdout, proc.stdout + proc.stderr
        assert login_calls["count"] == 1
    finally:
        server.shutdown()
        server.server_close()
