"""Phase 27 阶段 A 专项测试：薄层原生 MCP Server 架构隔离、安全脱敏、鉴权与 8 工具全链路。"""

from __future__ import annotations

import ast
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import anyio
import httpx
import pytest
from httpx import ASGITransport
from mcp.client.session import ClientSession
from mcp.shared.memory import create_client_server_memory_streams
from sqlalchemy import Engine
from sqlalchemy.orm import sessionmaker

from api_pilot.cli import EXIT_CONFIG_ERROR, main as cli_main
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db
from api_pilot.core.sec.crypto import encrypt_secret_dict
from api_pilot.main import app
from api_pilot.mcp_server import (
    ApiPilotHttpClient,
    McpConfigError,
    McpServerConfig,
    SecretToken,
    build_mcp_config,
    build_transport_security_settings,
    create_mcp_server,
    validate_apipilot_server_url,
    validate_http_bind_host,
)
from api_pilot.models import (
    CaseResult,
    Environment,
    Project,
    ProjectMember,
    TestCase,
    TestRun,
    TestSuite,
)
from api_pilot.services.auth_service import (
    ensure_initial_admin,
    issue_project_api_token,
)
from target_app.main import app as target_app


def test_mcp_server_strict_thin_wrapper_no_db_or_apply_imports() -> None:
    """静态架构守卫：MCP Server 严禁导入 DB/ORM/SQLAlchemy，且严禁封装 repair /apply。"""
    mcp_dir = Path(__file__).resolve().parents[1] / "src" / "api_pilot" / "mcp_server"
    forbidden_prefixes = (
        "sqlalchemy",
        "api_pilot.core.db",
        "api_pilot.models",
        "api_pilot.services",
    )
    py_files = sorted(mcp_dir.glob("*.py"))
    assert py_files, "mcp_server 包不能为空"

    for py_file in py_files:
        source = py_file.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith(forbidden_prefixes), (
                        f"{py_file.name} 违规导入 {alias.name}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.startswith(forbidden_prefixes), (
                    f"{py_file.name} 违规从 {node.module} 导入"
                )
        # 通过 AST 校验客户端与工具层绝不封装 repair /apply 或 DELETE HTTP 调用
        if py_file.name == "client.py":
            method_names = {
                node.name for node in ast.walk(tree) if isinstance(node, ast.AsyncFunctionDef)
            }
            assert not any("apply" in name or "delete" in name for name in method_names)
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    if node.func.attr == "_request_json" and len(node.args) >= 2:
                        if isinstance(node.args[0], ast.Constant):
                            assert str(node.args[0].value).upper() != "DELETE"
                        if isinstance(node.args[1], ast.Constant):
                            assert "/apply" not in str(node.args[1].value)


def test_mcp_config_security_and_url_validation() -> None:
    """校验基址合法性、云元数据硬拦截、默认 Token 强约束、回环绑定与 SecretToken 零回显。"""
    assert (
        validate_apipilot_server_url("http://127.0.0.1:8000/subpath/")
        == "http://127.0.0.1:8000/subpath"
    )
    for bad_url in (
        "",
        "file:///etc/passwd",
        "ftp://127.0.0.1/api",
        "http://user:pass@127.0.0.1:8000",
        "http://127.0.0.1:8000?token=abc",
        "http://127.0.0.1:8000#frag",
        "http://169.254.169.254/latest/meta-data",
        "http://100.100.100.200/latest/meta-data",
        "http://metadata.google.internal",
        "http://[fd00:ec2::254]",
    ):
        with pytest.raises(McpConfigError):
            validate_apipilot_server_url(bad_url)

    # 默认无 Token 时 Fail-Fast，仅显式 allow_anonymous 放行
    with pytest.raises(McpConfigError, match="API Token"):
        build_mcp_config(server="http://127.0.0.1:8000", environ={})

    anon_cfg = build_mcp_config(
        server="http://127.0.0.1:8000",
        allow_anonymous=True,
        environ={},
    )
    assert anon_cfg.api_token is None

    # Token 包装对象严禁通过 str/repr 泄露明文
    raw_secret = "ap_live_super_secret_token_987654321"
    tok = SecretToken(raw_secret)
    assert raw_secret not in str(tok)
    assert raw_secret not in repr(tok)
    assert tok.is_project_live_token

    # Streamable HTTP 默认禁止非回环绑定，开启后附带 DNS Rebinding 防护
    with pytest.raises(McpConfigError, match="回环地址"):
        validate_http_bind_host("0.0.0.0", allow_remote_bind=False)
    assert validate_http_bind_host("127.0.0.1") == "127.0.0.1"
    assert validate_http_bind_host("0.0.0.0", allow_remote_bind=True) == "0.0.0.0"

    http_cfg = build_mcp_config(
        server="http://127.0.0.1:8000",
        api_token=raw_secret,
        transport="streamable-http",
        host="127.0.0.1",
        port=8091,
        environ={},
    )
    sec = build_transport_security_settings(http_cfg)
    assert sec.enable_dns_rebinding_protection is True
    assert "127.0.0.1:8091" in sec.allowed_hosts

    # CLI 缺少 server / token 返回退出码 2
    assert cli_main(["mcp", "--server", "http://169.254.169.254"]) == EXIT_CONFIG_ERROR


async def test_mcp_http_client_redaction_redirect_block_and_error_mapping() -> None:
    """验证 3xx 防重定向泄露、响应体积上限、HTTP 状态码映射及全量 Token/密钥脱敏。"""
    token_raw = "ap_live_leak_probe_token_abcdef123456"
    env_secret = "sk-deepseek-env-secret-99998888"

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/projects/1/endpoints":
            # 模拟上游返回 401 且错误体意外回显 Token 与环境密钥
            return httpx.Response(
                401,
                json={
                    "detail": (
                        f"Invalid token {token_raw} with key {env_secret} "
                        "and Bearer eyJhbGciOiJIUzI1NiJ9.abcdef123456"
                    )
                },
            )
        if request.url.path == "/api/v1/projects/2/endpoints":
            return httpx.Response(302, headers={"Location": "https://evil.example/steal"})
        if request.url.path == "/api/v1/projects/3/endpoints":
            return httpx.Response(429, json={"detail": "Daily LLM quota exceeded"})
        if request.url.path == "/api/v1/projects/4/endpoints":
            return httpx.Response(200, content=b"x" * 2048)
        return httpx.Response(502, text=f"Upstream error leaked {token_raw}")

    cfg = McpServerConfig(
        server_url="http://127.0.0.1:8000",
        api_token=SecretToken(token_raw),
        max_response_bytes=1024,
        extra_redacted_values=(token_raw, env_secret),
    )
    server, http_client = create_mcp_server(cfg, http_transport=httpx.MockTransport(_handler))
    try:
        # 1) 401 错误映射 + 绝对零明文 Token/环境密钥回显
        res_401 = await server.call_tool("list_project_endpoints", {"params": {"project_id": 1}})
        assert res_401.is_error is True
        text_401 = res_401.content[0].text  # type: ignore[union-attr]
        assert token_raw not in text_401
        assert env_secret not in text_401
        assert "eyJhbGciOiJIUzI1NiJ9" not in text_401
        parsed_401 = json.loads(text_401)
        assert parsed_401["error_code"] == "UNAUTHORIZED"
        assert parsed_401["http_status"] == 401

        # 2) 3xx 重定向直接阻断（不跟随跳转泄露 Bearer Token）
        res_302 = await server.call_tool("list_project_endpoints", {"params": {"project_id": 2}})
        assert res_302.is_error is True
        parsed_302 = json.loads(res_302.content[0].text)  # type: ignore[union-attr]
        assert parsed_302["error_code"] == "REDIRECT_BLOCKED"

        # 3) 429 配额/限流映射
        res_429 = await server.call_tool("list_project_endpoints", {"params": {"project_id": 3}})
        assert res_429.is_error is True
        parsed_429 = json.loads(res_429.content[0].text)  # type: ignore[union-attr]
        assert parsed_429["error_code"] == "RATE_OR_QUOTA_LIMITED"

        # 4) 超大响应体拦截
        res_big = await server.call_tool("list_project_endpoints", {"params": {"project_id": 4}})
        assert res_big.is_error is True
        parsed_big = json.loads(res_big.content[0].text)  # type: ignore[union-attr]
        assert parsed_big["error_code"] == "RESPONSE_TOO_LARGE"
    finally:
        await http_client.aclose()


async def test_mcp_server_end_to_end_protocol_rbac_tools_and_repair_guardrails(
    db_engine: Engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    live_target_base_url: str,
) -> None:
    """离线端到端走真实 MCP 协议会话 + FastAPI AUTH_ENABLED=true + ap_live_ Token 验证全 8 工具。"""
    runs_dir = tmp_path / "runs"
    cases_dir = tmp_path / "cases"
    monkeypatch.setenv("RUNS_DIR", str(runs_dir))
    monkeypatch.setenv("CASES_DIR", str(cases_dir))
    monkeypatch.setenv("LLM_MODE", "mock")
    monkeypatch.setenv("AUTH_ENABLED", "true")
    monkeypatch.setenv("ALLOW_PRIVATE_NETWORK_URLS", "true")
    get_settings.cache_clear()

    factory = sessionmaker(
        bind=db_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    active_settings = Settings(
        runs_dir=str(runs_dir),
        cases_dir=str(cases_dir),
        llm_mode="mock",
        auth_enabled=True,
        allow_private_network_urls=True,
    )

    # 初始化双项目、带加密 secret_vars 的测试环境与项目级 maintainer / viewer ap_live_ Token
    env_secret_plain = "super_secret_env_api_key_998877"
    with factory() as db:
        admin = ensure_initial_admin(db, settings=active_settings)
        proj_a = Project(name="MCP Project A", description="Primary target")
        proj_b = Project(name="MCP Project B", description="Isolated project")
        db.add_all([proj_a, proj_b])
        db.commit()
        db.refresh(proj_a)
        db.refresh(proj_b)

        db.add(ProjectMember(project_id=proj_a.id, user_id=admin.id, role="admin"))
        db.commit()

        env_a = Environment(
            project_id=proj_a.id,
            name="Local Target",
            base_url=live_target_base_url,
            global_vars={"tenant": "qa"},
            secret_vars=encrypt_secret_dict({"service_secret": env_secret_plain}, force=True),
        )
        db.add(env_a)
        db.commit()
        db.refresh(env_a)

        # 构造 1 条通过用例、1 条可自修失败用例（状态码过时 201 vs 200）
        case_ok = TestCase(
            project_id=proj_a.id,
            case_code="TC_MCP_OK",
            module="products",
            name="查询商品列表正常",
            case_type="positive",
            priority="P0",
            preconditions=["靶场就绪"],
            steps=["GET /products"],
            test_data={"headers": {}, "query": {}, "json_body": None},
            expected_result="HTTP 200",
            request_data={"method": "GET", "path": "/products", "headers": {}, "query": {}},
            extract_rules=[],
            assertions=[{"type": "status_code", "target": "", "expected": 200}],
            review_status="approved",
        )
        case_outdated = TestCase(
            project_id=proj_a.id,
            case_code="TC_MCP_OUTDATED",
            module="products",
            name="商品列表过时断言",
            case_type="positive",
            priority="P1",
            preconditions=["靶场就绪"],
            steps=["GET /products"],
            test_data={"headers": {}, "query": {}, "json_body": None},
            expected_result="HTTP 201",
            request_data={"method": "GET", "path": "/products", "headers": {}, "query": {}},
            extract_rules=[],
            assertions=[
                {"type": "status_code", "target": "", "expected": 201},
                {"type": "jsonpath_exists", "target": "$[0].id", "expected": True},
            ],
            review_status="approved",
        )
        db.add_all([case_ok, case_outdated])
        db.commit()
        db.refresh(case_ok)
        db.refresh(case_outdated)

        suite_a = TestSuite(
            project_id=proj_a.id,
            name="MCP Regression Suite",
            case_ids=[case_ok.id, case_outdated.id],
        )
        db.add(suite_a)
        db.commit()
        db.refresh(suite_a)

        # 预置一条已判定为 real_bug 的失败结果用于验证 MCP 硬锁禁修护栏
        hist_run = TestRun(
            suite_id=suite_a.id,
            env_id=env_a.id,
            status="completed",
            total=1,
            passed=0,
            failed=1,
            skipped=0,
            duration_ms=25,
        )
        db.add(hist_run)
        db.commit()
        db.refresh(hist_run)

        real_bug_cr = CaseResult(
            run_id=hist_run.id,
            case_id=case_outdated.id,
            case_name="订单负数量真实缺陷",
            status="failed",
            duration_ms=12,
            actual_request={"method": "POST", "path": "/orders"},
            actual_response={"status_code": 200, "json": {"id": 1}},
            assertion_results=[
                {
                    "type": "status_code",
                    "target": "",
                    "expected": [400, 422],
                    "actual": 200,
                    "passed": False,
                    "message": "expected 4xx got 200",
                }
            ],
            diagnosis_category="real_bug",
            ai_diagnosis=json.dumps(
                {
                    "category": "real_bug",
                    "root_cause": "后端未校验 quantity <= 0",
                    "suggestion": "修复后端订单校验逻辑",
                },
                ensure_ascii=False,
            ),
        )
        db.add(real_bug_cr)
        db.commit()
        db.refresh(real_bug_cr)

        _, maintainer_token = issue_project_api_token(
            db,
            project_id=proj_a.id,
            user_id=admin.id,
            name="mcp-maintainer",
            role="maintainer",
        )
        _, viewer_token = issue_project_api_token(
            db,
            project_id=proj_a.id,
            user_id=admin.id,
            name="mcp-viewer",
            role="viewer",
        )

        pid_a, pid_b = proj_a.id, proj_b.id
        env_a_id, suite_a_id = env_a.id, suite_a.id
        case_outdated_id, real_bug_cr_id = case_outdated.id, real_bug_cr.id

    def _override_get_db() -> Iterator[Any]:
        db = factory()
        try:
            yield db
        finally:
            db.close()

    def _override_get_settings() -> Settings:
        return active_settings

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_settings] = _override_get_settings
    try:
        cfg_maint = McpServerConfig(
            server_url="http://test",
            api_token=SecretToken(maintainer_token),
            default_project_id=pid_a,
            extra_redacted_values=(maintainer_token,),
        )
        mcp_srv, http_client = create_mcp_server(cfg_maint, http_transport=ASGITransport(app=app))

        # 通过官方 MCP 内存双工流建立真实 ClientSession 验证协议握手与全部 8 个工具
        async with create_client_server_memory_streams() as (client_streams, server_streams):
            client_read, client_write = client_streams
            server_read, server_write = server_streams

            async def _run_server() -> None:
                await mcp_srv._lowlevel_server.run(
                    server_read,
                    server_write,
                    mcp_srv._lowlevel_server.create_initialization_options(),
                )

            async with anyio.create_task_group() as tg:
                tg.start_soon(_run_server)
                async with ClientSession(client_read, client_write) as session:
                    await session.initialize()

                    # 1) 验证全部 10 个工具注册与注解
                    tools_resp = await session.list_tools()
                    tool_names = {t.name for t in tools_resp.tools}
                    assert tool_names == {
                        "list_project_resources",
                        "list_project_endpoints",
                        "import_or_diff_openapi",
                        "import_recorded_har",
                        "debug_case",
                        "run_suite",
                        "get_run_summary",
                        "diagnose_case_result",
                        "propose_and_verify_repair",
                        "sync_domain_context",
                    }

                    # 2) list_project_resources：发现环境与套件且绝不泄露 secret_vars 明文
                    res_resources = await session.call_tool(
                        "list_project_resources", {"params": {}}
                    )
                    assert not res_resources.is_error
                    res_text = res_resources.content[0].text  # type: ignore[union-attr]
                    assert env_secret_plain not in res_text
                    assert maintainer_token not in res_text
                    data_resources = json.loads(res_text)
                    assert data_resources["environments"][0]["id"] == env_a_id
                    assert "service_secret" in data_resources["environments"][0]["secret_keys"]
                    assert data_resources["suites"]["items"][0]["id"] == suite_a_id
                    assert data_resources["suites"]["items"][0]["persist_cookies"] is False

                    # 3) 跨项目越权必须被服务端 RBAC 拦截返回 FORBIDDEN
                    res_cross = await session.call_tool(
                        "list_project_endpoints",
                        {"params": {"project_id": pid_b}},
                    )
                    assert res_cross.is_error is True
                    cross_err = json.loads(res_cross.content[0].text)  # type: ignore[union-attr]
                    assert cross_err["error_code"] == "FORBIDDEN"

                    # 4) import_or_diff_openapi（先 import 再 diff）
                    openapi_json = json.dumps(target_app.openapi(), ensure_ascii=False)
                    res_imp = await session.call_tool(
                        "import_or_diff_openapi",
                        {
                            "params": {
                                "mode": "import",
                                "spec_content": openapi_json,
                                "filename": "target.json",
                            }
                        },
                    )
                    assert not res_imp.is_error
                    imp_data = json.loads(res_imp.content[0].text)  # type: ignore[union-attr]
                    assert imp_data["created"] >= 5
                    assert imp_data["removed"] == 0

                    res_diff = await session.call_tool(
                        "import_or_diff_openapi",
                        {
                            "params": {
                                "mode": "diff",
                                "spec_content": openapi_json,
                                "filename": "target.json",
                            }
                        },
                    )
                    assert not res_diff.is_error
                    diff_data = json.loads(res_diff.content[0].text)  # type: ignore[union-attr]
                    assert diff_data["mode"] == "diff"
                    assert diff_data["unchanged_count"] >= 5

                    # 5) list_project_endpoints 分页检索
                    res_eps = await session.call_tool(
                        "list_project_endpoints",
                        {"params": {"method": "GET", "limit": 2, "offset": 0}},
                    )
                    assert not res_eps.is_error
                    eps_data = json.loads(res_eps.content[0].text)  # type: ignore[union-attr]
                    assert eps_data["count"] <= 2
                    assert eps_data["total"] >= 2
                    assert all(ep["method"] == "GET" for ep in eps_data["endpoints"])

                    # 6) debug_case 试跑草稿（走服务端隔离子进程）
                    res_dbg = await session.call_tool(
                        "debug_case",
                        {
                            "params": {
                                "env_id": env_a_id,
                                "draft_case": {
                                    "name": "MCP 试跑商品列表",
                                    "request": {"method": "GET", "path": "/products"},
                                    "assertions": [
                                        {"type": "status_code", "target": "", "expected": 200}
                                    ],
                                },
                            }
                        },
                    )
                    assert not res_dbg.is_error
                    dbg_data = json.loads(res_dbg.content[0].text)  # type: ignore[union-attr]
                    assert dbg_data["status"] == "passed"
                    assert env_secret_plain not in res_dbg.content[0].text  # type: ignore[union-attr]

                    # 7) run_suite (wait=True) + get_run_summary
                    res_run = await session.call_tool(
                        "run_suite",
                        {
                            "params": {
                                "suite_id": suite_a_id,
                                "env_id": env_a_id,
                                "wait": True,
                                "timeout_seconds": 60,
                                "poll_interval_seconds": 0.1,
                            }
                        },
                    )
                    assert not res_run.is_error
                    run_data = json.loads(res_run.content[0].text)  # type: ignore[union-attr]
                    assert run_data["run"]["status"] == "completed"
                    assert run_data["run"]["passed"] == 1
                    assert run_data["run"]["failed"] == 1
                    run_id = int(run_data["run"]["run_id"])
                    failed_cr_id = int(run_data["failed_cases"]["items"][0]["case_result_id"])

                    res_sum = await session.call_tool(
                        "get_run_summary",
                        {"params": {"run_id": run_id, "failed_limit": 10}},
                    )
                    assert not res_sum.is_error
                    sum_data = json.loads(res_sum.content[0].text)  # type: ignore[union-attr]
                    assert sum_data["failed_cases"]["total"] == 1
                    assert sum_data["failed_cases"]["items"][0]["case_result_id"] == failed_cr_id
                    assert len(sum_data["failed_cases"]["items"][0]["failed_assertions"]) >= 1

                    # 8) diagnose_case_result 触发 7 类归因诊断
                    res_diag = await session.call_tool(
                        "diagnose_case_result",
                        {"params": {"case_result_id": failed_cr_id}},
                    )
                    assert not res_diag.is_error
                    diag_data = json.loads(res_diag.content[0].text)  # type: ignore[union-attr]
                    assert diag_data["triggered_new_diagnosis"] is True
                    assert diag_data["diagnosis_category"] in {
                        "outdated_case",
                        "contract_change",
                        "invalid_test_data",
                        "real_bug",
                        "env_issue",
                        "network_error",
                        "indeterminate",
                    }

                    # 9) propose_and_verify_repair 护栏一：real_bug 严禁自修
                    res_rb = await session.call_tool(
                        "propose_and_verify_repair",
                        {
                            "params": {
                                "case_result_id": real_bug_cr_id,
                                "verify_env_id": env_a_id,
                            }
                        },
                    )
                    assert res_rb.is_error is True
                    rb_data = json.loads(res_rb.content[0].text)  # type: ignore[union-attr]
                    assert rb_data["error_code"] == "REPAIR_FORBIDDEN_BY_GUARDRAIL"

                    # 设为可自修归因 outdated_case，验证生成 Diff + 沙箱验证且绝不自动 apply
                    with factory() as db:
                        cr_row = db.get(CaseResult, failed_cr_id)
                        assert cr_row is not None
                        cr_row.diagnosis_category = "outdated_case"
                        db.commit()

                    res_rep = await session.call_tool(
                        "propose_and_verify_repair",
                        {
                            "params": {
                                "case_result_id": failed_cr_id,
                                "verify_env_id": env_a_id,
                                "run_verify": True,
                            }
                        },
                    )
                    assert not res_rep.is_error
                    rep_data = json.loads(res_rep.content[0].text)  # type: ignore[union-attr]
                    assert rep_data["applied"] is False
                    assert rep_data["human_review_required"] is True
                    assert rep_data["verified_in_sandbox"] is True
                    assert isinstance(rep_data["unified_diff"], str) and rep_data["unified_diff"]
                    assert rep_data["verification_summary"] is not None

                    # 核验数据库原用例绝未被自动修改
                    with factory() as db:
                        orig_tc = db.get(TestCase, case_outdated_id)
                        assert orig_tc is not None
                        assert orig_tc.version == 1
                        assert orig_tc.assertions[0]["expected"] == 201

                tg.cancel_scope.cancel()
        await http_client.aclose()

        # 10) viewer 角色 Token 调只读工具成功，调写/调试工具被 RBAC 403 拦截
        cfg_viewer = McpServerConfig(
            server_url="http://test",
            api_token=SecretToken(viewer_token),
            default_project_id=pid_a,
            extra_redacted_values=(viewer_token,),
        )
        viewer_srv, viewer_client = create_mcp_server(
            cfg_viewer, http_transport=ASGITransport(app=app)
        )
        try:
            v_ok = await viewer_srv.call_tool("list_project_endpoints", {"params": {"limit": 5}})
            assert v_ok.is_error is False
            v_denied = await viewer_srv.call_tool(
                "debug_case",
                {
                    "params": {
                        "env_id": env_a_id,
                        "draft_case": {
                            "request": {"method": "GET", "path": "/products"},
                        },
                    }
                },
            )
            assert v_denied.is_error is True
            v_err = json.loads(v_denied.content[0].text)  # type: ignore[union-attr]
            assert v_err["error_code"] == "FORBIDDEN"
        finally:
            await viewer_client.aclose()
    finally:
        app.dependency_overrides.clear()
        get_settings.cache_clear()
        # 校验 ApiPilotHttpClient 公开 API 中不含任何 apply/delete 危险方法
        assert not hasattr(ApiPilotHttpClient, "apply_repair_proposal")


async def test_mcp_streamable_http_dns_rebinding_protection_and_forbid_file_path() -> None:
    """验证 Streamable HTTP DNS Rebinding 防护及 import_or_diff_openapi 拒绝本地文件路径。"""
    from pydantic import ValidationError

    from api_pilot.mcp_server.schemas import ImportOrDiffOpenApiInput

    # 禁止传入服务端本地文件路径（防远程 LFI）
    with pytest.raises(ValidationError):
        ImportOrDiffOpenApiInput.model_validate(
            {
                "mode": "diff",
                "spec_content": "openapi: 3.0.3",
                "spec_file_path": "/etc/passwd",
            }
        )

    cfg = McpServerConfig(
        server_url="http://127.0.0.1:8000",
        api_token=SecretToken("ap_live_streamable_http_test_token_123"),
        transport="streamable-http",
        host="127.0.0.1",
        port=8095,
    )
    mcp_srv, http_client = create_mcp_server(cfg)
    try:
        security = build_transport_security_settings(cfg)
        http_app = mcp_srv.streamable_http_app(
            streamable_http_path="/mcp",
            json_response=True,
            stateless_http=True,
            transport_security=security,
            host=cfg.host,
        )
        async with http_app.router.lifespan_context(http_app):
            async with httpx.AsyncClient(
                transport=ASGITransport(app=http_app),
                base_url="http://127.0.0.1:8095",
            ) as client:
                # 伪造恶意外域 Host / Origin 必须被 DNS Rebinding 中间件拦截
                evil_resp = await client.post(
                    "/mcp",
                    headers={
                        "Host": "evil.attacker.com",
                        "Origin": "https://evil.attacker.com",
                        "Content-Type": "application/json",
                        "Accept": "application/json, text/event-stream",
                    },
                    json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                )
                assert evil_resp.status_code in {403, 421}

                # 合法回环 Host + Origin 可正常进入 MCP JSON-RPC 握手
                ok_resp = await client.post(
                    "/mcp",
                    headers={
                        "Host": "127.0.0.1:8095",
                        "Origin": "http://127.0.0.1:8095",
                        "Content-Type": "application/json",
                        "Accept": "application/json, text/event-stream",
                    },
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-03-26",
                            "capabilities": {},
                            "clientInfo": {"name": "pytest", "version": "1.0"},
                        },
                    },
                )
                assert ok_resp.status_code == 200
                body = ok_resp.json()
                assert body["result"]["serverInfo"]["name"] == "apipilot_mcp"
    finally:
        await http_client.aclose()
