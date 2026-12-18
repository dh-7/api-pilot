"""Phase 15 (ADR-027) 极致测试 UX 体验跃迁：单用例调试、鉴权自检、克隆与模块树回归测试。"""

from __future__ import annotations

import json
import subprocess
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, get_db, init_db
from api_pilot.core.observability import metrics_registry
from api_pilot.core.redis_coord import reset_coordinator
from api_pilot.core.security import hash_password, rate_limiter
from api_pilot.main import app
from api_pilot.models import ApiEndpoint, ProjectMember, User
from api_pilot.services.auth_service import create_access_token, ensure_initial_admin
from api_pilot.services.debug_service import build_sanitized_curl_command


def _make_settings(tmp_path: Path, *, auth_enabled: bool = False) -> Settings:
    db_path = (tmp_path / "phase15.db").as_posix()
    return Settings(
        app_env="dev",
        database_url=f"sqlite:///{db_path}",
        llm_mode="mock",
        secret_key="phase15-secret-key-at-least-32-bytes-long",
        auth_enabled=auth_enabled,
        allow_private_network_urls=True,
        rate_limit_debug_per_minute=20,
        cases_dir=str(tmp_path / "cases"),
        runs_dir=str(tmp_path / "runs"),
    )


def _setup_test_app(
    tmp_path: Path,
    *,
    auth_enabled: bool = False,
) -> tuple[Settings, sessionmaker[Session], TestClient, Any]:
    rate_limiter.reset()
    metrics_registry.reset()
    reset_coordinator()
    settings = _make_settings(tmp_path, auth_enabled=auth_enabled)
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    factory = sessionmaker(
        bind=engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    with factory() as db:
        ensure_initial_admin(db, settings=settings)

    def _override_db() -> Iterator[Session]:
        sess = factory()
        try:
            yield sess
        finally:
            sess.close()

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: settings
    client = TestClient(app)
    return settings, factory, client, engine


class _LocalUxMockServer:
    """本地轻量 HTTP 靶场：支持鉴权、Cookie、提取与 Echo。"""

    def __init__(self) -> None:
        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _read_body(self) -> bytes:
                length = int(self.headers.get("Content-Length") or "0")
                return self.rfile.read(length) if length > 0 else b""

            def _send_json(
                self,
                status_code: int,
                payload: Any,
                *,
                extra_headers: dict[str, str] | None = None,
            ) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(status_code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self) -> None:  # noqa: N802
                raw = self._read_body().decode("utf-8", errors="replace")
                if self.path == "/login":
                    body = json.loads(raw or "{}")
                    if body.get("password") == "s3cr3t_pw":
                        self._send_json(
                            200,
                            {"code": 0, "token": "tk_live_987654321", "short_pin": "xy"},
                            extra_headers={"Set-Cookie": "sid=cookie_abc123; Path=/"},
                        )
                    else:
                        self._send_json(401, {"detail": "invalid credentials"})
                    return
                if self.path == "/oauth/token":
                    if "client_secret=oa_sec_123" in raw:
                        self._send_json(200, {"access_token": "oauth_tok_abc999"})
                    else:
                        self._send_json(401, {"error": "invalid_client"})
                    return
                if self.path == "/orders":
                    self._send_json(
                        201,
                        {
                            "id": 1001,
                            "order_no": "20260001",
                            "items": ["a", "b"],
                            "secret_flag": "s1",
                        },
                        extra_headers={"X-Trace-Id": "tr-999"},
                    )
                    return
                self._send_json(404, {"detail": "not found"})

            def do_GET(self) -> None:  # noqa: N802
                if self.path.startswith("/profile"):
                    auth_h = self.headers.get("Authorization", "")
                    cookie_h = self.headers.get("Cookie", "")
                    if "tk_live_987654321" in auth_h or "sid=cookie_abc123" in cookie_h:
                        self._send_json(
                            200,
                            {
                                "user": "qa_tester",
                                "pin": "99",
                                "cookie": cookie_h,
                                "echo_q": self.path,
                            },
                        )
                    else:
                        self._send_json(403, {"detail": "forbidden"})
                    return
                if self.path.startswith("/echo"):
                    self._send_json(200, {"path": self.path, "ok": True})
                    return
                self._send_json(404, {"detail": "not found"})

        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.base_url = f"http://127.0.0.1:{self._srv.server_port}"
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def __enter__(self) -> _LocalUxMockServer:
        self._thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._srv.shutdown()
        self._srv.server_close()


def test_build_sanitized_curl_command_variants() -> None:
    """校验 cURL 构造对查询合并、Cookie 去重、Multipart 与强制脱敏的完备性。"""
    assert build_sanitized_curl_command({}) == ""
    cmd = build_sanitized_curl_command(
        {
            "method": "POST",
            "url": "https://api.example.com/upload?mode=fast",
            "query": {"page": 2, "skip_none": None},
            "headers": {"Authorization": "Bearer secret_plaintext_tok", "Cookie": "sid=1"},
            "cookies": {"sid": "1"},
            "multipart_body": {
                "doc": {"filename": "a.txt", "content_type": "text/plain", "size_bytes": 5},
                "files": [
                    {"filename": "b.png", "content_type": "image/png", "size_bytes": 10},
                ],
                "note": "hello",
            },
        },
        sensitive_values=("secret_plaintext_tok",),
    )
    assert "mode=fast" in cmd
    assert "page=2" in cmd
    assert "skip_none" not in cmd
    assert "secret_plaintext_tok" not in cmd
    assert "doc=@a.txt" in cmd
    assert "files=@b.png" in cmd
    assert "note=hello" in cmd
    assert " -b " not in cmd


def test_phase15_debug_draft_prereq_masking_and_ddt(tmp_path: Path) -> None:
    """验证单用例草稿调试、前置链路、Cookie 保持、4重提取脱敏、DDT 单行、for_each 与超时控制。"""
    _settings, factory, client, engine = _setup_test_app(tmp_path)
    try:
        with _LocalUxMockServer() as target:
            proj = client.post("/api/v1/projects", json={"name": "UX-Demo"}).json()
            pid = proj["id"]
            env = client.post(
                f"/api/v1/projects/{pid}/environments",
                json={
                    "name": "local",
                    "base_url": target.base_url,
                    "secret_vars": {"login_pw": "s3cr3t_pw", "tiny_sec": "ab"},
                },
            ).json()

            # 创建一条 main phase 的前置登录用例（验证 debug 会强制前置先跑而非按 phase 颠倒）
            prereq_resp = client.post(
                f"/api/v1/projects/{pid}/cases",
                json={
                    "name": "前置登录获取token",
                    "case_type": "positive",
                    "phase": "main",
                    "request": {
                        "method": "POST",
                        "path": "/login",
                        "json_body": {"password": "{{login_pw}}"},
                    },
                    "extract": [
                        {"var_name": "api_token", "source": "json", "expression": "$.token"},
                        {
                            "var_name": "short_pin",
                            "source": "json",
                            "expression": "$.short_pin",
                            "sensitive": True,
                        },
                    ],
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                },
            )
            assert prereq_resp.status_code == 201, prereq_resp.text
            prereq = prereq_resp.json()

            # 1. 目标是 phase=setup 的草稿用例，带前置 + persist_cookies + 脱敏校验
            dbg_resp = client.post(
                f"/api/v1/projects/{pid}/cases/debug",
                json={
                    "env_id": env["id"],
                    "prerequisite_case_ids": [prereq["id"]],
                    "persist_cookies": True,
                    "draft_case": {
                        "name": "",
                        "request": {
                            "method": "GET",
                            "path": "/profile",
                            "headers": {"Authorization": "Bearer {{api_token}}"},
                        },
                        "extract": [
                            {"var_name": "qa_user", "source": "json", "expression": "$.user"},
                            {
                                "var_name": "x_tiny",
                                "source": "json",
                                "expression": "$.pin",
                                "sensitive": True,
                            },
                            {"var_name": "tiny_sec", "source": "text", "expression": ""},
                        ],
                        "assertions": [
                            {"type": "status_code", "target": "", "expected": 200},
                            {"type": "jsonpath_eq", "target": "$.user", "expected": "qa_tester"},
                        ],
                    },
                },
            )
            assert dbg_resp.status_code == 200, dbg_resp.text
            assert dbg_resp.headers.get("cache-control") == "no-store"
            body = dbg_resp.json()
            assert body["status"] == "passed"
            assert len(body["prerequisite_results"]) == 1
            assert body["prerequisite_results"][0]["status"] == "passed"
            # 普通提取变量可见
            assert body["extracted_vars"]["qa_user"]["value"] == "qa_tester"
            assert body["extracted_vars"]["qa_user"]["masked"] is False
            # 敏感变量（包括 <4 字符短密钥与敏感键名与 sensitive=True）必须强制脱敏
            assert body["extracted_vars"]["short_pin"]["masked"] is True
            assert body["extracted_vars"]["short_pin"]["value"] == "***"
            assert body["extracted_vars"]["x_tiny"]["value"] == "***"
            assert body["extracted_vars"]["tiny_sec"]["value"] == "***"
            assert body["extracted_vars"]["api_token"]["masked"] is True
            # 严禁混入环境变量
            assert "login_pw" not in body["extracted_vars"]
            # cURL 脱敏且不含真实 token 或密码
            assert "tk_live_987654321" not in body["curl_command"]
            assert "s3cr3t_pw" not in body["curl_command"]

            # 2. DDT 单行调试 & 越界报错
            ddt_resp = client.post(
                f"/api/v1/projects/{pid}/cases/debug",
                json={
                    "env_id": env["id"],
                    "dataset_row_index": 1,
                    "draft_case": {
                        "parameters": [{"q": "first"}, {"q": "second"}],
                        "request": {"method": "GET", "path": "/echo", "query": {"q": "{{q}}"}},
                        "assertions": [
                            {
                                "type": "jsonpath_contains",
                                "target": "$.path",
                                "expected": "second",
                            }
                        ],
                    },
                },
            )
            assert ddt_resp.status_code == 200
            ddt_json = ddt_resp.json()
            assert ddt_json["status"] == "passed"
            assert ddt_json["dataset_total_rows"] == 2
            assert ddt_json["executed_row_index"] == 1

            bad_row = client.post(
                f"/api/v1/projects/{pid}/cases/debug",
                json={
                    "env_id": env["id"],
                    "dataset_row_index": 9,
                    "draft_case": {
                        "parameters": [{"q": "only"}],
                        "request": {"method": "GET", "path": "/echo"},
                    },
                },
            )
            assert bad_row.status_code == 400

            # 3. 拦截 load_profile 与目标 repeat > 5
            lp_resp = client.post(
                f"/api/v1/projects/{pid}/cases/debug",
                json={
                    "env_id": env["id"],
                    "draft_case": {
                        "load_profile": {"concurrency": 2, "total_requests": 4},
                        "request": {"method": "GET", "path": "/echo"},
                    },
                },
            )
            assert lp_resp.status_code == 422

            rep_resp = client.post(
                f"/api/v1/projects/{pid}/cases/debug",
                json={
                    "env_id": env["id"],
                    "draft_case": {"request": {"method": "GET", "path": "/echo", "repeat": 10}},
                },
            )
            assert rep_resp.status_code == 422

            # 前置用例包含 load_profile 也必须被 422 拦截，防止通过前置绕过调试放大保护
            lp_prereq = client.post(
                f"/api/v1/projects/{pid}/cases",
                json={
                    "name": "前置压测拦截验证",
                    "case_type": "performance",
                    "load_profile": {"concurrency": 2, "total_requests": 4},
                    "request": {"method": "GET", "path": "/echo"},
                },
            ).json()
            prereq_lp_resp = client.post(
                f"/api/v1/projects/{pid}/cases/debug",
                json={
                    "env_id": env["id"],
                    "prerequisite_case_ids": [lp_prereq["id"]],
                    "draft_case": {"request": {"method": "GET", "path": "/echo"}},
                },
            )
            assert prereq_lp_resp.status_code == 422

            # 4. for_each 提取变量合并
            fe_resp = client.post(
                f"/api/v1/projects/{pid}/cases/debug",
                json={
                    "env_id": env["id"],
                    "override_vars": {"loop_list": ["one", "two"]},
                    "draft_case": {
                        "for_each": {"items_var": "loop_list", "item_alias": "cur"},
                        "request": {"method": "GET", "path": "/echo?k={{cur}}"},
                        "extract": [
                            {"var_name": "echo_path", "source": "json", "expression": "$.path"}
                        ],
                        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                    },
                },
            )
            assert fe_resp.status_code == 200
            assert "two" in str(fe_resp.json()["extracted_vars"]["echo_path"]["value"])
    finally:
        client.close()
        app.dependency_overrides.clear()
        engine.dispose()


def test_phase15_environment_test_auth_and_masked_secret_preservation(tmp_path: Path) -> None:
    """验证环境 test-auth：http_login 掩码密钥保留、OAuth2、失败状态码与不漏明文 Token。"""
    _settings, _factory, client, engine = _setup_test_app(tmp_path)
    try:
        with _LocalUxMockServer() as target:
            proj = client.post("/api/v1/projects", json={"name": "EnvAuth-Proj"}).json()
            pid = proj["id"]

            # 1. 新建环境（尚未保存）直接先测 http_login
            pre_save_ok = client.post(
                f"/api/v1/projects/{pid}/environments/test-auth",
                json={
                    "base_url": target.base_url,
                    "secret_vars": {"login_pw": "s3cr3t_pw"},
                    "auth_config": {
                        "type": "http_login",
                        "method": "POST",
                        "path_or_url": "/login",
                        "json_body": {"password": "{{login_pw}}"},
                        "extract_source": "json",
                        "extract_expr": "$.token",
                    },
                },
            )
            assert pre_save_ok.status_code == 200
            assert pre_save_ok.headers.get("cache-control") == "no-store"
            ok_data = pre_save_ok.json()
            assert ok_data["ok"] is True
            assert ok_data["status_code"] == 200
            assert ok_data["token_preview"].startswith("*** (len=")
            assert "tk_live_987654321" not in json.dumps(ok_data)

            # 2. 保存 OAuth2 环境（前端编辑态回显的是掩码，验证 test-auth 不被掩码覆盖）
            saved_env = client.post(
                f"/api/v1/projects/{pid}/environments",
                json={
                    "name": "oauth-env",
                    "base_url": target.base_url,
                    "secret_vars": {"oa_sec": "oa_sec_123"},
                    "auth_config": {
                        "type": "oauth2_client_credentials",
                        "token_url": "/oauth/token",
                        "client_id": "cli1",
                        "client_secret_key": "oa_sec",
                    },
                },
            ).json()
            masked_val = saved_env["secret_vars_masked"]["oa_sec"]

            masked_test = client.post(
                f"/api/v1/projects/{pid}/environments/test-auth",
                json={
                    "env_id": saved_env["id"],
                    "base_url": target.base_url,
                    "secret_vars": {"oa_sec": masked_val},
                },
            )
            assert masked_test.status_code == 200
            assert masked_test.json()["ok"] is True
            assert masked_test.json()["auth_type"] == "oauth2_client_credentials"
            assert "oauth_tok_abc999" not in masked_test.text

            # 3. 密码错误时返回 ok=False 与真实 401 status_code
            fail_test = client.post(
                f"/api/v1/projects/{pid}/environments/test-auth",
                json={
                    "base_url": target.base_url,
                    "secret_vars": {"login_pw": "wrong_pw"},
                    "auth_config": {
                        "type": "http_login",
                        "method": "POST",
                        "path_or_url": "/login",
                        "json_body": {"password": "{{login_pw}}"},
                        "extract_source": "json",
                        "extract_expr": "$.token",
                    },
                },
            )
            assert fail_test.status_code == 200
            fail_json = fail_test.json()
            assert fail_json["ok"] is False
            assert fail_json["status_code"] == 401

            # 4. 关闭私网放行时，test-auth 静态 SSRF 预检直接阻断私网地址并返回 400
            _settings.allow_private_network_urls = False
            try:
                ssrf_resp = client.post(
                    f"/api/v1/projects/{pid}/environments/test-auth",
                    json={
                        "base_url": "http://127.0.0.1:8001",
                        "auth_config": {
                            "type": "oauth2_client_credentials",
                            "token_url": "/oauth/token",
                            "client_id": "c1",
                            "client_secret_key": "oa_sec",
                        },
                    },
                )
                assert ssrf_resp.status_code == 400
            finally:
                _settings.allow_private_network_urls = True
    finally:
        client.close()
        app.dependency_overrides.clear()
        engine.dispose()


def test_phase15_clone_module_tree_rbac_idor_and_rate_limit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证一键克隆（不删原 YAML）、模块聚合与精确筛选、RBAC 防越权与 IDOR 404 以及限流 429。"""
    settings, factory, client, engine = _setup_test_app(tmp_path, auth_enabled=True)
    try:
        with factory() as db:
            admin = User(
                username="qa_admin",
                email="qa_admin@example.com",
                password_hash=hash_password("Admin@123456"),
                is_superadmin=True,
                is_active=True,
                must_change_password=False,
            )
            viewer = User(
                username="qa_viewer",
                email="qa_viewer@example.com",
                password_hash=hash_password("Viewer@123456"),
                is_superadmin=False,
                is_active=True,
                must_change_password=False,
            )
            db.add_all([admin, viewer])
            db.commit()
            db.refresh(admin)
            db.refresh(viewer)
            admin_token, _ = create_access_token(admin, settings=settings)
            viewer_token, _ = create_access_token(viewer, settings=settings)

        admin_h = {"Authorization": f"Bearer {admin_token}"}
        viewer_h = {"Authorization": f"Bearer {viewer_token}"}

        p1 = client.post("/api/v1/projects", json={"name": "P1"}, headers=admin_h).json()["id"]
        p2 = client.post("/api/v1/projects", json={"name": "P2"}, headers=admin_h).json()["id"]
        with factory() as db:
            viewer_row = db.query(User).filter_by(username="qa_viewer").one()
            db.add(ProjectMember(project_id=p1, user_id=viewer_row.id, role="viewer"))
            db.commit()

        env1 = client.post(
            f"/api/v1/projects/{p1}/environments",
            json={"name": "e1", "base_url": "http://127.0.0.1:9001"},
            headers=admin_h,
        ).json()
        env2 = client.post(
            f"/api/v1/projects/{p2}/environments",
            json={"name": "e2", "base_url": "http://127.0.0.1:9002"},
            headers=admin_h,
        ).json()

        orig = client.post(
            f"/api/v1/projects/{p1}/cases",
            json={
                "case_code": "ORD-001",
                "module": "orders",
                "name": "创建订单",
                "case_type": "positive",
                "request": {"method": "POST", "path": "/orders"},
            },
            headers=admin_h,
        ).json()
        assert orig["yaml_path"]
        orig_yaml_file = Path(orig["yaml_path"])
        assert orig_yaml_file.is_file()

        # Viewer 禁 debug / test-auth / clone，允许读 modules
        assert (
            client.get(f"/api/v1/projects/{p1}/cases/modules", headers=viewer_h).status_code == 200
        )
        assert (
            client.post(
                f"/api/v1/projects/{p1}/cases/debug",
                json={
                    "env_id": env1["id"],
                    "draft_case": {"request": {"method": "GET", "path": "/x"}},
                },
                headers=viewer_h,
            ).status_code
            == 403
        )
        assert (
            client.post(
                f"/api/v1/projects/{p1}/environments/test-auth",
                json={"base_url": "http://127.0.0.1:9001"},
                headers=viewer_h,
            ).status_code
            == 403
        )
        assert client.post(f"/api/v1/cases/{orig['id']}/clone", headers=viewer_h).status_code == 403

        # 跨项目 IDOR（p1 用 p2 的 env）返回 404
        assert (
            client.post(
                f"/api/v1/projects/{p1}/cases/debug",
                json={
                    "env_id": env2["id"],
                    "draft_case": {"request": {"method": "GET", "path": "/x"}},
                },
                headers=admin_h,
            ).status_code
            == 404
        )
        assert (
            client.post(
                f"/api/v1/projects/{p1}/environments/test-auth",
                json={"env_id": env2["id"]},
                headers=admin_h,
            ).status_code
            == 404
        )

        # 克隆用例：不删原 YAML、生成唯一编号且状态重置为 draft
        cloned = client.post(f"/api/v1/cases/{orig['id']}/clone", headers=admin_h)
        assert cloned.status_code == 201, cloned.text
        c_data = cloned.json()
        assert c_data["id"] != orig["id"]
        assert c_data["case_code"] != orig["case_code"]
        assert c_data["name"].endswith("(副本)")
        assert c_data["review_status"] == "draft"
        assert c_data["yaml_path"] != orig["yaml_path"]
        assert orig_yaml_file.is_file()
        assert Path(c_data["yaml_path"]).is_file()

        # 模块计数与过滤
        mods = client.get(f"/api/v1/projects/{p1}/cases/modules", headers=admin_h).json()
        assert mods == [
            {
                "module": "orders",
                "count": 2,
                "draft_count": 1,
                "approved_count": 1,
                "rejected_count": 0,
            }
        ]
        filtered = client.get(
            f"/api/v1/projects/{p1}/cases",
            params={"module": "orders", "hydrate_yaml": "false"},
            headers=admin_h,
        ).json()
        assert len(filtered) == 2

        # 子进程超时返回 504
        async def _timeout_exec(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
            raise subprocess.TimeoutExpired(["pytest"], 45.0)

        monkeypatch.setattr("api_pilot.services.debug_service.run_isolated_executor", _timeout_exec)
        timeout_resp = client.post(
            f"/api/v1/projects/{p1}/cases/debug",
            json={"env_id": env1["id"], "draft_case": {"request": {"method": "GET", "path": "/x"}}},
            headers=admin_h,
        )
        assert timeout_resp.status_code == 504

        # 高频限流 429
        settings.rate_limit_debug_per_minute = 1
        reset_coordinator()
        r1 = client.post(
            f"/api/v1/projects/{p1}/cases/debug",
            json={"env_id": env1["id"], "draft_case": {"request": {"method": "GET", "path": "/x"}}},
            headers=admin_h,
        )
        assert r1.status_code in {200, 504}
        r2 = client.post(
            f"/api/v1/projects/{p1}/cases/debug",
            json={"env_id": env1["id"], "draft_case": {"request": {"method": "GET", "path": "/x"}}},
            headers=admin_h,
        )
        assert r2.status_code == 429
    finally:
        client.close()
        app.dependency_overrides.clear()
        engine.dispose()


def test_phase15_1_curl_variants_and_auto_content_type() -> None:
    json_curl = build_sanitized_curl_command(
        {
            "method": "POST",
            "url": "https://api.example.com/orders",
            "headers": {"X-Trace": "1"},
            "json_body": {"sku": "A1"},
        }
    )
    assert "Content-Type: application/json" in json_curl
    assert json_curl.count("Content-Type") == 1

    # 已有 Content-Type（大小写不敏感）时不得重复追加
    json_curl_custom_ct = build_sanitized_curl_command(
        {
            "method": "POST",
            "url": "https://api.example.com/orders",
            "headers": {"content-type": "application/vnd.api+json"},
            "json_body": {"sku": "A1"},
        }
    )
    assert "application/vnd.api+json" in json_curl_custom_ct
    assert "application/json" not in json_curl_custom_ct

    form_curl = build_sanitized_curl_command(
        {
            "method": "POST",
            "url": "https://api.example.com/login",
            "form_body": {"user": "qa", "role": "tester"},
            "cookies": {"sid": "s1"},
        }
    )
    assert "-b " in form_curl
    assert "sid=***" in form_curl
    assert "s1" not in form_curl
    assert "user=qa&role=tester" in form_curl

    raw_curl = build_sanitized_curl_command(
        {
            "method": "POST",
            "url": "https://api.example.com/raw",
            "raw_body": "{malformed",
        }
    )
    assert "-d " in raw_curl
    assert "{malformed" in raw_curl


def test_phase15_1_debug_contracts_oauth2_templates_and_clone_sequence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings, session_local, client, engine = _setup_test_app(tmp_path, auth_enabled=True)
    with session_local() as db:
        admin = User(
            username="p15_1_admin",
            email="p15_1_admin@example.com",
            password_hash=hash_password("Admin@123456"),
            is_superadmin=True,
            is_active=True,
            must_change_password=False,
        )
        db.add(admin)
        db.commit()
        db.refresh(admin)
        admin_token, _ = create_access_token(admin, settings=settings)

    oauth_received: list[str] = []

    class _OAuthHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, code: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(length).decode("utf-8", errors="replace")
            oauth_received.append(f"{self.path}|{raw}")
            if (
                self.path == "/v2/oauth/token"
                and "scope=read+write" in raw
                and "audience=api-core" in raw
            ):
                self._send_json(200, {"access_token": "oa_tmpl_token_12345"})
                return
            self._send_json(400, {"error": "bad_request"})

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/fail":
                self._send_json(500, {"error": "boom"})
                return
            self._send_json(200, {"ok": True, "path": self.path})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _OAuthHandler)
    srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
    srv_thread.start()
    mock_url = f"http://127.0.0.1:{srv.server_port}"

    try:
        reset_coordinator()
        hdrs = {"Authorization": f"Bearer {admin_token}"}

        p1 = client.post("/api/v1/projects", json={"name": "p15-1-a"}, headers=hdrs).json()["id"]
        p2 = client.post("/api/v1/projects", json={"name": "p15-1-b"}, headers=hdrs).json()["id"]

        env1 = client.post(
            f"/api/v1/projects/{p1}/environments",
            json={
                "name": "env1",
                "base_url": mock_url,
                "global_vars": {
                    "auth_ver": "v2",
                    "oauth_scope": "read write",
                    "oauth_aud": "api-core",
                },
                "secret_vars": {"oa_sec": "top_secret_val_999"},
                "service_urls": {"auth": mock_url},
            },
            headers=hdrs,
        ).json()
        with session_local() as db:
            ep1_row = ApiEndpoint(
                project_id=p1,
                method="GET",
                path="/ok",
                summary="ok",
                response_schema={
                    "200": {
                        "content_type": "application/json",
                        "schema": {
                            "type": "object",
                            "required": ["must_exist"],
                            "properties": {"must_exist": {"type": "string"}},
                        },
                    }
                },
            )
            ep2_row = ApiEndpoint(
                project_id=p2,
                method="GET",
                path="/other",
                summary="other",
                response_schema={},
            )
            db.add_all([ep1_row, ep2_row])
            db.commit()
            db.refresh(ep1_row)
            db.refresh(ep2_row)
            ep1_id = ep1_row.id
            ep2_id = ep2_row.id

        case2_resp = client.post(
            f"/api/v1/projects/{p2}/cases",
            json={
                "name": "p2-case",
                "case_type": "positive",
                "request": {"method": "GET", "path": "/ok"},
                "assertions": [{"type": "status_code", "target": "", "expected": 200}],
            },
            headers=hdrs,
        )
        assert case2_resp.status_code == 201, case2_resp.text
        case2 = case2_resp.json()

        fail_pre_resp = client.post(
            f"/api/v1/projects/{p1}/cases",
            json={
                "name": "failing-prereq",
                "case_type": "positive",
                "request": {"method": "GET", "path": "/fail"},
                "assertions": [{"type": "status_code", "target": "", "expected": 200}],
            },
            headers=hdrs,
        )
        assert fail_pre_resp.status_code == 201, fail_pre_resp.text
        fail_pre = fail_pre_resp.json()

        ok_case_resp = client.post(
            f"/api/v1/projects/{p1}/cases",
            json={
                "name": "ok-case",
                "case_type": "positive",
                "endpoint_id": None,
                "request": {"method": "GET", "path": "/ok"},
                "assertions": [{"type": "status_code", "target": "", "expected": 200}],
            },
            headers=hdrs,
        )
        assert ok_case_resp.status_code == 201, ok_case_resp.text
        ok_case = ok_case_resp.json()

        # 1. 仅传 case_id 调试
        dbg_only_id = client.post(
            f"/api/v1/projects/{p1}/cases/debug",
            json={"env_id": env1["id"], "case_id": ok_case["id"]},
            headers=hdrs,
        )
        assert dbg_only_id.status_code == 200, dbg_only_id.text
        assert dbg_only_id.json()["status"] == "passed"

        # 2. 草稿显式 endpoint_id=None 不应回退加载 linked_case 原关联 ep1 的严格 response_schema
        linked_case_resp = client.post(
            f"/api/v1/projects/{p1}/cases",
            json={
                "name": "linked-case",
                "case_type": "positive",
                "endpoint_id": ep1_id,
                "request": {"method": "GET", "path": "/ok"},
                "assertions": [{"type": "status_code", "target": "", "expected": 200}],
            },
            headers=hdrs,
        )
        assert linked_case_resp.status_code == 201, linked_case_resp.text
        linked_case = linked_case_resp.json()
        dbg_clear_ep = client.post(
            f"/api/v1/projects/{p1}/cases/debug",
            json={
                "env_id": env1["id"],
                "case_id": linked_case["id"],
                "draft_case": {
                    "endpoint_id": None,
                    "request": {"method": "GET", "path": "/ok"},
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": 200},
                        {"type": "json_schema", "target": "", "expected": {}},
                    ],
                },
            },
            headers=hdrs,
        )
        assert dbg_clear_ep.status_code == 200, dbg_clear_ep.text
        clear_ep_data = dbg_clear_ep.json()
        # 若错误回退到 ep1，此处会校验 required=["must_exist"] 而非提示无 response_schema
        assert clear_ep_data["status"] == "failed"
        assert "No response_schema available" in (clear_ep_data["error_msg"] or "")
        assert "must_exist" not in (clear_ep_data["error_msg"] or "")

        # 3. for_each + parameters 返回 422
        conflict_resp = client.post(
            f"/api/v1/projects/{p1}/cases/debug",
            json={
                "env_id": env1["id"],
                "draft_case": {
                    "request": {"method": "GET", "path": "/ok"},
                    "for_each": {"items_var": "items"},
                    "parameters": [{"a": 1}],
                },
            },
            headers=hdrs,
        )
        assert conflict_resp.status_code == 422

        # 4. 前置失败 -> 主用例 skipped 且 cURL 为空
        pre_fail_resp = client.post(
            f"/api/v1/projects/{p1}/cases/debug",
            json={
                "env_id": env1["id"],
                "prerequisite_case_ids": [fail_pre["id"]],
                "draft_case": {"request": {"method": "GET", "path": "/ok"}},
            },
            headers=hdrs,
        )
        assert pre_fail_resp.status_code == 200, pre_fail_resp.text
        pf_data = pre_fail_resp.json()
        assert pf_data["status"] == "skipped"
        assert pf_data["curl_command"] == ""

        # 5. 跨项目 IDOR（case_id / endpoint_id / prerequisite_case_ids）均返回 404
        assert (
            client.post(
                f"/api/v1/projects/{p1}/cases/debug",
                json={"env_id": env1["id"], "case_id": case2["id"]},
                headers=hdrs,
            ).status_code
            == 404
        )
        assert (
            client.post(
                f"/api/v1/projects/{p1}/cases/debug",
                json={
                    "env_id": env1["id"],
                    "draft_case": {
                        "endpoint_id": ep2_id,
                        "request": {"method": "GET", "path": "/ok"},
                    },
                },
                headers=hdrs,
            ).status_code
            == 404
        )
        assert (
            client.post(
                f"/api/v1/projects/{p1}/cases/debug",
                json={
                    "env_id": env1["id"],
                    "prerequisite_case_ids": [case2["id"]],
                    "draft_case": {"request": {"method": "GET", "path": "/ok"}},
                },
                headers=hdrs,
            ).status_code
            == 404
        )

        # 6. test-auth：auth_config=None 与 @alias/path + OAuth2 模板渲染 + 未解析占位符
        no_auth = client.post(
            f"/api/v1/projects/{p1}/environments/test-auth",
            json={"env_id": env1["id"], "auth_config": None},
            headers=hdrs,
        )
        assert no_auth.status_code == 200
        assert no_auth.json()["ok"] is False

        oauth_ok = client.post(
            f"/api/v1/projects/{p1}/environments/test-auth",
            json={
                "env_id": env1["id"],
                "auth_config": {
                    "type": "oauth2_client_credentials",
                    "token_url": "@auth/{{auth_ver}}/oauth/token",
                    "client_id": "cli-1",
                    "client_secret_key": "oa_sec",
                    "scope": "{{oauth_scope}}",
                    "audience": "{{oauth_aud}}",
                },
            },
            headers=hdrs,
        )
        assert oauth_ok.status_code == 200, oauth_ok.text
        assert oauth_ok.json()["ok"] is True
        assert oauth_received

        oauth_unresolved = client.post(
            f"/api/v1/projects/{p1}/environments/test-auth",
            json={
                "env_id": env1["id"],
                "auth_config": {
                    "type": "oauth2_client_credentials",
                    "token_url": "/v2/oauth/token",
                    "client_id": "cli-1",
                    "client_secret_key": "oa_sec",
                    "audience": "{{missing_aud}}",
                },
            },
            headers=hdrs,
        )
        assert oauth_unresolved.status_code == 200
        assert oauth_unresolved.json()["ok"] is False
        assert "unresolved" in (oauth_unresolved.json()["error_msg"] or "").lower()

        # 7. 连续克隆命名与 255 字符边界截断
        c1 = client.post(f"/api/v1/cases/{ok_case['id']}/clone", headers=hdrs).json()
        c2 = client.post(f"/api/v1/cases/{ok_case['id']}/clone", headers=hdrs).json()
        c3 = client.post(f"/api/v1/cases/{c2['id']}/clone", headers=hdrs).json()
        assert c1["name"] == "ok-case (副本)"
        assert c2["name"] == "ok-case (副本 2)"
        assert c3["name"] == "ok-case (副本 3)"

        long_name = "L" * 255
        long_case_resp = client.post(
            f"/api/v1/projects/{p1}/cases",
            json={
                "name": long_name,
                "case_type": "positive",
                "request": {"method": "GET", "path": "/ok"},
            },
            headers=hdrs,
        )
        assert long_case_resp.status_code == 201, long_case_resp.text
        long_case = long_case_resp.json()
        lc1 = client.post(f"/api/v1/cases/{long_case['id']}/clone", headers=hdrs).json()
        lc2 = client.post(f"/api/v1/cases/{long_case['id']}/clone", headers=hdrs).json()
        assert len(lc1["name"]) <= 255 and lc1["name"].endswith("(副本)")
        assert len(lc2["name"]) <= 255 and lc2["name"].endswith("(副本 2)")

        # 8. 子进程 RuntimeError 返回安全 502 且不泄露 stderr/secret
        async def _boom_exec(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
            raise RuntimeError("stderr: top_secret_val_999 Traceback secret path C:/internal")

        monkeypatch.setattr("api_pilot.services.debug_service.run_isolated_executor", _boom_exec)
        boom_dbg = client.post(
            f"/api/v1/projects/{p1}/cases/debug",
            json={
                "env_id": env1["id"],
                "draft_case": {"request": {"method": "GET", "path": "/ok"}},
            },
            headers=hdrs,
        )
        assert boom_dbg.status_code == 502
        assert "top_secret_val_999" not in boom_dbg.text
        assert "Traceback" not in boom_dbg.text
        assert "单用例调试子进程异常退出" in boom_dbg.text

        boom_auth = client.post(
            f"/api/v1/projects/{p1}/environments/test-auth",
            json={"env_id": env1["id"]},
            headers=hdrs,
        )
        assert boom_auth.status_code == 502
        assert "top_secret_val_999" not in boom_auth.text
        assert "Traceback" not in boom_auth.text
        assert "环境自动鉴权子进程异常退出" in boom_auth.text
    finally:
        srv.shutdown()
        srv.server_close()
        client.close()
        app.dependency_overrides.clear()
        engine.dispose()


def test_phase16_cases_ids_module_prefix_and_normalization(tmp_path: Path) -> None:
    """验证 ids 批量查询边界、module_prefix 跨库通配符转义与 module 路径归一化。"""
    _settings, _factory, client, engine = _setup_test_app(tmp_path)
    try:
        p1 = client.post("/api/v1/projects", json={"name": "P16-P1"}).json()["id"]
        p2 = client.post("/api/v1/projects", json={"name": "P16-P2"}).json()["id"]

        def _create(pid: int, name: str, module: str) -> dict[str, Any]:
            resp = client.post(
                f"/api/v1/projects/{pid}/cases",
                json={
                    "name": name,
                    "module": module,
                    "case_type": "positive",
                    "request": {"method": "GET", "path": "/health"},
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                },
            )
            assert resp.status_code == 201, resp.text
            return resp.json()

        c_root = _create(p1, "根订单", "orders")
        c_create = _create(p1, "下单", "/orders\\create/")
        c_create_v2 = _create(p1, "下单V2", "orders/create/v2")
        c_other = _create(p1, "非前缀订单2", "orders2")
        c_special = _create(p1, "特殊字符", "a_b/100%")
        c_special_decoy = _create(p1, "通配诱饵", "axb/1009/sub")
        c_empty_norm = _create(p1, "空斜杠归一", "///")
        c_p2 = _create(p2, "跨项目用例", "orders")

        assert c_create["module"] == "orders/create"
        assert c_empty_norm["module"] == "health"

        # 1. ids 批量查询（含空格、去重、跨项目与不存在 ID 静默过滤）
        raw_ids = (
            f" {c_create['id']} , {c_root['id']}, {c_create['id']}, {c_p2['id']}, 999999 "
        )
        ids_resp = client.get(
            f"/api/v1/projects/{p1}/cases",
            params={"ids": raw_ids},
        )
        assert ids_resp.status_code == 200
        assert [row["id"] for row in ids_resp.json()] == [c_root["id"], c_create["id"]]
        assert ids_resp.headers.get("x-total-count") == "2"

        # 2. ids 非法边界统一返回 422
        too_many_ids = ",".join(str(i) for i in range(1, 202))
        for bad_ids in ["", "   ,  ", "abc", "0", "-1", "2147483648", too_many_ids]:
            bad_resp = client.get(f"/api/v1/projects/{p1}/cases", params={"ids": bad_ids})
            assert bad_resp.status_code == 422, (
                f"Expected 422 for ids={bad_ids!r}, got {bad_resp.status_code}"
            )

        # 3. module_prefix 精确 + '/' 前缀匹配，防 orders2 误命中，且兼容 %/_ 转义
        pref_resp = client.get(
            f"/api/v1/projects/{p1}/cases",
            params={"module": "orders", "module_prefix": "true"},
        )
        assert pref_resp.status_code == 200
        assert {row["id"] for row in pref_resp.json()} == {
            c_root["id"],
            c_create["id"],
            c_create_v2["id"],
        }
        assert c_other["id"] not in {row["id"] for row in pref_resp.json()}

        exact_resp = client.get(
            f"/api/v1/projects/{p1}/cases",
            params={"module": "/orders/", "module_prefix": "false"},
        )
        assert exact_resp.status_code == 200
        assert [row["id"] for row in exact_resp.json()] == [c_root["id"]]

        spec_resp = client.get(
            f"/api/v1/projects/{p1}/cases",
            params={"module": "a_b/100%", "module_prefix": "true"},
        )
        assert spec_resp.status_code == 200
        assert [row["id"] for row in spec_resp.json()] == [c_special["id"]]
        assert c_special_decoy["id"] not in [row["id"] for row in spec_resp.json()]

        # 4. 更新接口归一化与 >100 字符拒绝（对齐 V011 VARCHAR(100)）
        upd_resp = client.put(
            f"/api/v1/cases/{c_create['id']}",
            json={"module": " /orders\\new/ "},
        )
        assert upd_resp.status_code == 200
        assert upd_resp.json()["module"] == "orders/new"

        too_long = client.post(
            f"/api/v1/projects/{p1}/cases",
            json={
                "name": "超长模块",
                "module": "a" * 101,
                "case_type": "positive",
                "request": {"method": "GET", "path": "/health"},
            },
        )
        assert too_long.status_code == 422

        # 5. list_case_modules 对归一化路径二次合并（不重复）
        mods_resp = client.get(f"/api/v1/projects/{p1}/cases/modules")
        assert mods_resp.status_code == 200
        mod_names = [item["module"] for item in mods_resp.json()]
        assert len(mod_names) == len(set(mod_names))
    finally:
        client.close()
        app.dependency_overrides.clear()
        engine.dispose()
