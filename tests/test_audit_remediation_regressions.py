"""全栈审计修复专项回归测试：覆盖 P0-1~P0-8 与高危 P1/P2 核心防线。"""

from __future__ import annotations

import asyncio
import contextlib
import io
import ipaddress
import json
import sqlite3
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from alembic.config import Config as AlembicConfig
from fastapi import HTTPException
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from alembic import command as alembic_command
from api_pilot.cli import main as cli_main
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.sec.crypto import (
    decrypt_secret_value,
    encrypt_secret_value,
    mask_secret_dict,
)
from api_pilot.core.sec.redact import mask_sensitive_value, redact_sensitive_payload
from api_pilot.core.sec.ssrf import (
    SSRFBlockedError,
    _extract_embedded_ipv4s,
    validate_outbound_url,
)
from api_pilot.core.sec.yaml_guard import safe_load_yaml_bounded
from api_pilot.engine.data_checker import (
    DataCheckError,
    _execute_postgres_check,
    run_data_checks,
    validate_readonly_sql,
)
from api_pilot.engine.env_auth import _EnvAuthManager
from api_pilot.engine.extraction.templates import _is_unsafe_regex_pattern
from api_pilot.engine.test_executor import _extract_referenced_vars
from api_pilot.models import (
    AiGenerationJob,
    ApiEndpoint,
    CaseRepairProposal,
    CaseResult,
    Environment,
    Project,
    ProjectMember,
    RegressionSchedule,
    TestCase,
    TestRun,
    TestSuite,
    User,
)
from api_pilot.models.base import utc_now
from api_pilot.services.ai_diagnoser import (
    DiagnosisContext,
    _detect_non_positive_id_2xx_anomaly,
)
from api_pilot.services.ai_gen.prompts import format_environment_context
from api_pilot.services.ai_job_service import (
    AiJobCancelConflictError,
    _finalize_ai_job,
    _mark_ai_job_running,
    _renew_ai_job_lease,
    cancel_ai_generation_job,
)
from api_pilot.services.ai_repairer import RepairNotAllowedError, verify_repair_proposal
from api_pilot.services.auth_service import AuthPrincipal, create_access_token
from api_pilot.services.import_service import import_curl_to_project, import_postman_to_project
from api_pilot.services.maintenance_service import rotate_encrypted_secrets
from api_pilot.services.mock_service import _sanitize_mock_response_headers
from api_pilot.services.portable_yaml import import_project_bundle_yaml
from api_pilot.services.response_probe import probe_endpoints
from api_pilot.services.runner.finalize import (
    _finalize_streamed_run,
    _ingest_stream_items,
    _mark_run_failed,
    _mark_run_running,
    _renew_run_lease,
)
from api_pilot.services.runner_service import _active_runs
from api_pilot.services.scheduler_service import (
    _dispatch_due_schedules_prepare,
    _run_deferred_embedded_dispatches,
    dispatch_due_schedules,
)
from api_pilot.specs.curl_parser import parse_curl_command
from api_pilot.specs.postman_parser import parse_postman_collection_bytes


def test_p0_1_pg_nested_block_comment_and_extended_query(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P0-1: 拦截嵌套块注释词法脱同步攻击，并强制 psycopg 走 Extended Query。"""
    attack_sql = (
        "SELECT /* /* */ ' */ 1; COMMIT; "
        "SET default_transaction_read_only = off; SELECT pg_read_file('/etc/passwd') -- '"
    )
    with pytest.raises(DataCheckError, match="Nested SQL block comments"):
        validate_readonly_sql(attack_sql, dialect="postgres")
    with pytest.raises(DataCheckError, match="Nested SQL block comments"):
        validate_readonly_sql("SELECT /* outer /* inner */ outer */ 1", dialect="sqlite")

    # 正常单层块注释放行
    assert validate_readonly_sql("SELECT /* normal note */ 1", dialect="postgres") == (
        "SELECT /* normal note */ 1"
    )

    captured: dict[str, Any] = {}

    class _FakeCursor:
        def __enter__(self) -> _FakeCursor:
            return self

        def __exit__(self, *_a: Any) -> None:
            return None

        def execute(self, sql: str, params: Any = None) -> None:
            captured["sql"] = sql
            captured["params"] = params

        def fetchmany(self, _n: int) -> list[dict[str, Any]]:
            return [{"ok": 1}]

    class _FakeConn:
        read_only = False

        def __enter__(self) -> _FakeConn:
            return self

        def __exit__(self, *_a: Any) -> None:
            return None

        def cursor(self) -> _FakeCursor:
            return _FakeCursor()

        def rollback(self) -> None:
            return None

    import psycopg

    def _fake_connect(**kwargs: Any) -> _FakeConn:
        captured["kwargs"] = kwargs
        return _FakeConn()

    monkeypatch.setattr(psycopg, "connect", _fake_connect)
    res = _execute_postgres_check(
        "postgresql://biz:pwd@127.0.0.1:5432/biz_db",
        "SELECT 1 AS ok",
        {},
        timeout_ms=1000,
        allow_private_networks=True,
        allowed_target_hosts=(),
    )
    assert res["row_count"] == 1
    assert captured["kwargs"].get("prepare_threshold") == 0


async def test_p0_2_embedded_scheduler_thread_dispatch_and_cleanup(
    db_engine: Engine,
    tmp_path: Path,
    live_target_base_url: str,
) -> None:
    """P0-2: embedded 模式线程池准备 + 主协程派发正常执行；无 loop 失败不留僵尸 pending。"""
    factory = sessionmaker(
        bind=db_engine, autocommit=False, autoflush=False, expire_on_commit=False
    )
    with factory() as db:
        proj = Project(name="Sched P0-2")
        db.add(proj)
        db.flush()
        env = Environment(project_id=proj.id, name="local", base_url=live_target_base_url)
        tc = TestCase(
            project_id=proj.id,
            case_code="TC_SCH_001",
            name="health check",
            case_type="positive",
            review_status="approved",
            request_data={"method": "GET", "path": "/health"},
            assertions=[{"type": "status_code", "target": "", "expected": 200}],
        )
        db.add_all([env, tc])
        db.flush()
        suite = TestSuite(project_id=proj.id, name="sched-suite", case_ids=[tc.id])
        db.add(suite)
        db.flush()
        sched = RegressionSchedule(
            project_id=proj.id,
            suite_id=suite.id,
            env_id=env.id,
            name="every-min",
            cron_expr="* * * * *",
            enabled=True,
            next_run_at=utc_now() - timedelta(minutes=2),
        )
        db.add(sched)
        db.commit()
        sched_id = sched.id

    run_settings = Settings(
        runs_dir=str(tmp_path / "runs"),
        cases_dir=str(tmp_path / "cases"),
        llm_mode="mock",
        run_dispatch_mode="embedded",
        allow_private_network_urls=True,
    )

    # 1. 模拟 scheduler_loop：线程池准备 + 主协程派发，零 RuntimeError 且成功完成
    run_ids, deferred = await asyncio.to_thread(
        _dispatch_due_schedules_prepare,
        factory,
        settings=run_settings,
    )
    assert len(run_ids) == 1
    assert len(deferred) == 1
    dispatched = _run_deferred_embedded_dispatches(run_ids, deferred)
    assert dispatched == run_ids

    rid = dispatched[0]
    for _ in range(150):
        with factory() as db:
            row = db.get(TestRun, rid)
            if row is not None and row.status in {"completed", "failed", "cancelled"}:
                break
        await asyncio.sleep(0.1)
    with factory() as db:
        final_row = db.get(TestRun, rid)
        assert final_row is not None and final_row.status == "completed"

    # 2. 在无 running loop 的工作线程调用 dispatch_due_schedules：不得滞留 pending 或泄漏句柄
    with factory() as db:
        s_row = db.get(RegressionSchedule, sched_id)
        assert s_row is not None
        s_row.next_run_at = utc_now() - timedelta(minutes=2)
        db.commit()

    def _run_in_bare_thread() -> list[int]:
        return dispatch_due_schedules(factory, settings=run_settings)

    failed_ids = await asyncio.to_thread(_run_in_bare_thread)
    assert failed_ids == []
    with factory() as db:
        pending_runs = db.query(TestRun).filter(TestRun.status == "pending").all()
        assert pending_runs == []
        assert all(rid_k not in _active_runs for rid_k in [r.id for r in db.query(TestRun).all()])


def test_p0_3_cas_prevents_cancelled_run_and_ai_job_resurrection(db_engine: Engine) -> None:
    """P0-3: TestRun 与 AiGenerationJob 终态 CAS 严禁将 cancelled 复活为 running 或插入脏结果。"""
    factory = sessionmaker(
        bind=db_engine, autocommit=False, autoflush=False, expire_on_commit=False
    )
    with factory() as db:
        proj = Project(name="CAS P0-3")
        db.add(proj)
        db.flush()
        env = Environment(project_id=proj.id, name="env", base_url="http://127.0.0.1:9")
        suite = TestSuite(project_id=proj.id, name="s", case_ids=[])
        db.add_all([env, suite])
        db.flush()
        run = TestRun(suite_id=suite.id, env_id=env.id, status="cancelled", worker_id="w1")
        job = AiGenerationJob(
            project_id=proj.id,
            job_type="endpoint",
            title="t",
            status="cancelled",
            worker_id="w1",
        )
        cancelling_job = AiGenerationJob(
            project_id=proj.id,
            job_type="endpoint",
            title="t2",
            status="running",
            worker_id="w1",
            cancel_requested_at=utc_now(),
        )
        db.add_all([run, job, cancelling_job])
        db.commit()
        run_id, job_id, cancelling_job_id = run.id, job.id, cancelling_job.id

    assert _mark_run_running(factory, run_id, worker_id="w1") is False
    assert _renew_run_lease(factory, run_id, worker_id="w1") is False
    assert _mark_run_failed(factory, run_id, worker_id="w1") is False
    assert (
        _ingest_stream_items(
            factory,
            run_id,
            [{"case_name": "dirty", "status": "passed", "duration_ms": 5}],
            worker_id="w1",
        )
        == -1
    )
    assert _finalize_streamed_run(factory, run_id, result_payload=None, worker_id="w1") is False

    assert _mark_ai_job_running(factory, job_id, worker_id="w1", lease_seconds=60) is False
    assert _renew_ai_job_lease(factory, job_id, worker_id="w1", lease_seconds=60) is False
    assert (
        _renew_ai_job_lease(factory, cancelling_job_id, worker_id="w1", lease_seconds=60) is False
    )
    assert (
        _finalize_ai_job(
            factory, job_id, status="completed", stage_message="done", expected_worker_id="w1"
        )
        is False
    )

    with factory() as db:
        assert db.get(TestRun, run_id).status == "cancelled"  # type: ignore[union-attr]
        assert db.query(CaseResult).filter(CaseResult.run_id == run_id).count() == 0
        assert db.get(AiGenerationJob, job_id).status == "cancelled"  # type: ignore[union-attr]


def test_p0_6_7_8_and_devops_hygiene_contracts(tmp_path: Path) -> None:
    """P0-6/7/8 & P1-22~26: 校验 CI 防注入、发版权限门禁、.gitignore、Compose/K8s 与离线迁移。"""
    repo_root = Path(__file__).resolve().parents[1]

    # P0-6: llm-eval.yml 脚本不得直接内联 ${{ github.event.inputs.* }}
    llm_eval_doc = yaml.safe_load((repo_root / ".github/workflows/llm-eval.yml").read_text("utf-8"))
    for step in llm_eval_doc["jobs"]["llm-golden-eval"]["steps"]:
        run_block = step.get("run") or ""
        assert "${{ github.event.inputs" not in run_block

    # P0-7: release.yml 顶层收敛为 contents: read，且推送前含审计/Trivy/集成门禁
    release_text = (repo_root / ".github/workflows/release.yml").read_text("utf-8")
    release_doc = yaml.safe_load(release_text)
    assert release_doc["permissions"] == {"contents": "read"}
    assert "pip-audit" in release_text
    assert "trivy-action" in release_text
    assert "test_pg_redis_integration.py" in release_text

    # P0-8: .gitignore 排除 .env.* 并放行示例文件
    gitignore_lines = [
        line.strip() for line in (repo_root / ".gitignore").read_text("utf-8").splitlines()
    ]
    assert ".env.*" in gitignore_lines
    assert "!.env.example" in gitignore_lines
    assert "!.env.production.example" in gitignore_lines

    # P1-23: docker-compose.yml 双写 $$ 与 noeviction
    compose_text = (repo_root / "docker-compose.yml").read_text("utf-8")
    assert "$${POSTGRES_USER:-apipilot}" in compose_text
    assert "--maxmemory-policy noeviction" in compose_text

    # P1-24: .env.production.example 纯 LF 且存在 .gitattributes
    assert b"\r\n" not in (repo_root / ".env.production.example").read_bytes()
    assert (repo_root / ".gitattributes").is_file()

    # P1-22 & P1-25: K8s worker liveness --heartbeat-only + 无 snippet /metrics 隔离 + netpol 限源
    worker_yaml = (repo_root / "deploy/k8s/worker-deployment.yaml").read_text("utf-8")
    assert "--heartbeat-only" in worker_yaml
    ingress_yaml = (repo_root / "deploy/k8s/ingress.yaml").read_text("utf-8")
    assert "configuration-snippet" not in ingress_yaml
    assert "apipilot.example.com" in ingress_yaml
    ingress_docs = [d for d in yaml.safe_load_all(ingress_yaml) if isinstance(d, dict)]
    metrics_ing = next(
        (
            d
            for d in ingress_docs
            if any(
                p.get("path") == "/metrics"
                for r in d.get("spec", {}).get("rules", [])
                for p in r.get("http", {}).get("paths", [])
            )
        ),
        None,
    )
    assert metrics_ing is not None
    metrics_ann = metrics_ing.get("metadata", {}).get("annotations", {})
    assert "nginx.ingress.kubernetes.io/whitelist-source-range" in metrics_ann
    assert "cert-manager.io/cluster-issuer" not in metrics_ann
    netpol_docs = list(
        yaml.safe_load_all((repo_root / "deploy/k8s/networkpolicy.yaml").read_text("utf-8"))
    )
    api_netpol = next(d for d in netpol_docs if d["metadata"]["name"] == "apipilot-api-netpol")
    assert "from" in api_netpol["spec"]["ingress"][0]

    # P1-8: Alembic 离线 --sql 脚本可直接在全新 SQLite 顺序执行零报错
    buf = io.StringIO()
    cfg = AlembicConfig(str(repo_root / "alembic.ini"))
    cfg.set_main_option("script_location", str(repo_root / "alembic"))
    cfg.set_main_option("sqlalchemy.url", f"sqlite:///{(tmp_path / 'off.db').as_posix()}")
    cfg.attributes["skip_logging_config"] = True
    with contextlib.redirect_stdout(buf):
        alembic_command.upgrade(cfg, "head", sql=True)
    mem_conn = sqlite3.connect(":memory:")
    mem_conn.executescript(buf.getvalue())
    tables = {
        r[0]
        for r in mem_conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    }
    assert {
        "projects",
        "test_cases",
        "ai_generation_jobs",
        "mock_stubs",
        "project_mock_tokens",
    } <= tables


async def test_p1_1_2_9_10_11_12_security_and_risk_guards(
    client: httpx.AsyncClient,
    db_session: Session,
    tmp_path: Path,
) -> None:
    """P1-1/2/9/10/11/12: 覆盖导入高危降级、掩码防覆写、脱敏防绕过、伪造密文前缀防轮转 DoS。"""
    # P1-9: 子串 {{x}} 不得绕过脱敏
    assert "real_secret_1234" not in mask_sensitive_value("Bearer real_secret_1234{{x}}")
    assert mask_sensitive_value("Bearer {{access_token}}") == "Bearer {{access_token}}"
    masked_dict = mask_secret_dict({"tok": encrypt_secret_value("sec{{x}}", force=True)})
    assert "sec{{x}}" not in masked_dict["tok"]
    redacted_payload = redact_sensitive_payload(
        {"Authorization": "Bearer real_secret_1234{{x}}", "nested": "sec{{x}}"},
        sensitive_values=["sec{{x}}"],
        mask_sensitive_keys=True,
    )
    assert "real_secret_1234" not in redacted_payload["Authorization"]
    assert "sec{{x}}" not in redacted_payload["nested"]

    # P1-10: Prompt 环境格式化脱敏 global_vars 敏感键 + cURL/Postman 占位符化凭据
    fake_env = Environment(
        project_id=1,
        name="staging",
        base_url="https://api.example.com",
        global_vars={"tenant_id": "t1", "api_token": "tok_plain_9999", "admin_password": "pw!"},
        secret_vars={},
    )
    ctx_text, _ = format_environment_context(fake_env)
    assert ctx_text is not None
    assert "tok_plain_9999" not in ctx_text
    assert "pw!" not in ctx_text
    assert "api_token=<redacted>" in ctx_text

    parsed_curl = parse_curl_command(
        "curl -X POST https://api.example.com/login -H 'Authorization: Bearer raw_tok_abc123' "
        '-d \'{"username":"u1","password":"plain_pw_123"}\''
    )
    assert "raw_tok_abc123" not in parsed_curl.headers["Authorization"]
    assert parsed_curl.json_body["password"] == "{{password}}"

    pm_doc = {
        "info": {"name": "Sec PM"},
        "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "live_pm_secret_xyz"}]},
        "item": [
            {
                "name": "Login",
                "request": {
                    "method": "POST",
                    "url": "https://api.example.com/login",
                    "body": {"mode": "raw", "raw": json.dumps({"password": "pm_secret_pw"})},
                },
            }
        ],
    }
    parsed_pm = parse_postman_collection_bytes(json.dumps(pm_doc).encode("utf-8"))
    assert "live_pm_secret_xyz" not in parsed_pm.items[0].headers["Authorization"]
    assert parsed_pm.items[0].json_body["password"] == "{{password}}"

    # P1-1: cURL / Postman / Bundle 导入高危删除用例自动降级 draft
    proj = Project(name="Risk Gate Proj")
    db_session.add(proj)
    db_session.commit()
    db_session.refresh(proj)

    curl_res = import_curl_to_project(
        db_session,
        proj.id,
        "curl -X DELETE https://api.example.com/users/1",
        cases_dir=tmp_path / "cases",
    )
    assert curl_res.case.review_status == "draft"

    pm_del = {
        "info": {"name": "Del PM"},
        "item": [
            {
                "name": "Delete User",
                "request": {"method": "DELETE", "url": "https://api.example.com/users/1"},
            }
        ],
    }
    pm_res = import_postman_to_project(
        db_session,
        proj.id,
        json.dumps(pm_del).encode("utf-8"),
        cases_dir=tmp_path / "cases",
    )
    assert pm_res.cases[0].review_status == "draft"

    bundle = {
        "project": {"name": "Bundle Risk Proj"},
        "cases": [
            {
                "name": "Danger delete user",
                "case_type": "positive",
                "review_status": "approved",
                "request": {"method": "DELETE", "path": "/users/1"},
                "assertions": [{"type": "status_code", "target": "", "expected": 200}],
            },
            {
                "name": "Rejected read",
                "case_type": "positive",
                "review_status": "rejected",
                "request": {"method": "GET", "path": "/items"},
                "assertions": [{"type": "status_code", "target": "", "expected": 200}],
            },
        ],
    }
    imported = import_project_bundle_yaml(
        db_session,
        yaml.safe_dump(bundle).encode("utf-8"),
        cases_dir=tmp_path / "cases",
    )
    imported_cases = (
        db_session.query(TestCase)
        .filter(TestCase.project_id == imported["project_id"])
        .order_by(TestCase.id)
        .all()
    )
    assert imported_cases[0].review_status == "draft"
    assert imported_cases[1].review_status == "rejected"

    # P1-2: PUT /api/v1/llm-configs/{cid} 拦截掩码占位符不覆盖原密钥
    created_cfg = (
        await client.post(
            "/api/v1/llm-configs",
            json={
                "name": "cfg1",
                "provider": "deepseek",
                "base_url": "http://127.0.0.1:9999/v1",
                "api_key": "sk-real-secret-998877",
                "model": "deepseek-chat",
            },
        )
    ).json()
    masked_val = created_cfg["api_key_masked"]
    for echo_val in (masked_val, "***", "****"):
        upd = await client.put(
            f"/api/v1/llm-configs/{created_cfg['id']}",
            json={"api_key": echo_val},
        )
        assert upd.status_code == 200
        assert upd.json()["api_key_masked"] == masked_val

    # P1-12: 伪造 enc:v2: 前缀写入 secret_vars 强制再加密，密钥轮转零报错
    forged_prefix_val = "enc:v2:" + ("A" * 44)
    env_resp = await client.post(
        f"/api/v1/projects/{proj.id}/environments",
        json={
            "name": "forged-env",
            "base_url": "http://127.0.0.1:9999",
            "secret_vars": {"FORGED": forged_prefix_val},
        },
    )
    assert env_resp.status_code == 201
    old_k = Settings().apipilot_secret_key
    new_k = "new-rotated-master-key-at-least-32-chars-long"
    rot = rotate_encrypted_secrets(db_session, old_key=old_k, new_key=new_k)
    assert rot["secret_entries"] >= 1
    db_session.expire_all()
    env_row = db_session.get(Environment, env_resp.json()["id"])
    assert env_row is not None
    assert decrypt_secret_value(env_row.secret_vars["FORGED"], secret_key=new_k, strict=True) == (
        forged_prefix_val
    )


async def test_p1_3_4_5_6_7_engine_and_diagnostics(tmp_path: Path) -> None:
    """P1-3/4/5/6/7: data_checks 回流脱敏、401 token 快照、dot 根变量、诊断护栏与探测限流。"""
    # P1-3: run_data_checks 提取变量与敏感值通过 extracted_out/sensitive_out 回流
    sandbox_dir = tmp_path / "ro_sql"
    sandbox_dir.mkdir()
    db_file = sandbox_dir / "biz.db"
    conn = sqlite3.connect(str(db_file))
    conn.execute("CREATE TABLE secrets (id INT, token TEXT)")
    conn.execute("INSERT INTO secrets VALUES (1, 'db_secret_tok_9876')")
    conn.commit()
    conn.close()

    local_ctx: dict[str, Any] = {}
    extracted_out: dict[str, Any] = {}
    sensitive_out: list[str] = []
    dc_asserts, dc_errs = run_data_checks(
        [
            {
                "name": "fetch_tok",
                "source": "biz_sqlite",
                "sql": "SELECT token FROM secrets WHERE id = 1",
                "extract": [
                    {
                        "var_name": "db_tok",
                        "jsonpath": "$.rows[0].token",
                        "sensitive": True,
                    }
                ],
                "assertions": [{"type": "jsonpath_eq", "target": "$.row_count", "expected": 1}],
            }
        ],
        {"biz_sqlite": {"type": "sqlite", "dsn": f"sqlite:///{db_file.as_posix()}"}},
        context_vars=local_ctx,
        global_vars={},
        sqlite_root=str(sandbox_dir),
        extracted_out=extracted_out,
        sensitive_out=sensitive_out,
    )
    assert dc_errs == []
    assert all(a["passed"] for a in dc_asserts)
    assert extracted_out == {"db_tok": "db_secret_tok_9876"}
    assert "db_secret_tok_9876" in sensitive_out

    # P1-4: 并行线程先刷新 current_token 后，should_refresh_for_case 通过 used_token 仍放行 401 重试
    mgr = _EnvAuthManager(
        {
            "type": "http_login",
            "method": "POST",
            "path_or_url": "/login",
            "inject_header": "Authorization",
            "token_prefix": "Bearer ",
            "export_var": "auth_token",
            "refresh_on_401": True,
        },
        client=httpx.Client(),
        base_url="http://127.0.0.1:9",
        service_urls={},
        global_vars={},
        context_vars={},
        sensitive_values=[],
        allow_private_networks=True,
        allowed_target_hosts=(),
        max_response_bytes=1024,
    )
    mgr.current_token = "tok_new_after_refresh"
    assert (
        mgr.should_refresh_for_case(
            {
                "method": "GET",
                "path": "/orders",
                "headers": {"Authorization": "Bearer {{auth_token}}"},
            },
            [{"type": "status_code", "expected": 200}],
            None,
            rendered_request={
                "method": "GET",
                "path": "/orders",
                "headers": {"Authorization": "Bearer tok_old_before_refresh"},
            },
            used_token="tok_old_before_refresh",
        )
        is True
    )

    # P1-5: for_each.items_var 与 skip_if.left dot 路径提取根标识符
    refs = _extract_referenced_vars(
        {
            "request": {"method": "GET", "path": "/items"},
            "for_each": {"items_var": "data.items"},
            "skip_if": {"left": "user.role", "operator": "eq", "right": "guest"},
        }
    )
    assert "data" in refs and "user" in refs

    # P1-6: 非正主键 2xx 护栏支持信封响应、前缀 URL、@alias、字符串状态码与静态段校验
    envelope_ctx = DiagnosisContext(
        case_result_id=1,
        run_id=1,
        case_id=1,
        endpoint_id=1,
        case_code="TC_ID_001",
        module="users",
        case_name="bad id",
        case_type="boundary",
        priority="P1",
        preconditions=[],
        expected_result="4xx",
        status="failed",
        endpoint_known=True,
        endpoint_method="GET",
        endpoint_path="/users/{id}",
        endpoint_summary="get user",
        endpoint_description=None,
        request_schema={},
        response_schema={"responses": {"400": {}}},
        actual_request={"method": "GET", "path": "@svc/api/v1/users/0"},
        actual_response={"status_code": 200, "json": {"code": 0, "data": {"id": 0}}},
        expected_assertions=[{"type": "status_code", "expected": ["400", "404"]}],
        assertion_results=[],
        error_msg=None,
    )
    assert _detect_non_positive_id_2xx_anomaly(envelope_ctx) == "real_bug"

    wrong_static_ctx = DiagnosisContext(
        case_result_id=2,
        run_id=1,
        case_id=2,
        endpoint_id=1,
        case_code="TC_ID_002",
        module="users",
        case_name="wrong path",
        case_type="boundary",
        priority="P1",
        preconditions=[],
        expected_result="404",
        status="failed",
        endpoint_known=True,
        endpoint_method="GET",
        endpoint_path="/users/{id}",
        endpoint_summary="",
        endpoint_description=None,
        request_schema={},
        response_schema={},
        actual_request={"method": "GET", "path": "/orders/0"},
        actual_response={"status_code": 200, "json": {"id": 0}},
        expected_assertions=[{"type": "status_code", "expected": 404}],
        assertion_results=[],
        error_msg=None,
    )
    assert _detect_non_positive_id_2xx_anomaly(wrong_static_ctx) is None

    # P1-7: 探测按实际入选只读接口数限流 + 截断哨兵不污染骨架
    ep_post = ApiEndpoint(
        id=101, project_id=1, method="POST", path="/items", request_schema={}, response_schema={}
    )
    ep_get = ApiEndpoint(
        id=102, project_id=1, method="GET", path="/items", request_schema={}, response_schema={}
    )
    env_probe = Environment(id=1, project_id=1, name="e", base_url="http://127.0.0.1:9")
    import api_pilot.services.response_probe as probe_mod

    orig_run = probe_mod.run_isolated_executor

    async def _fake_probe_exec(_payload: dict[str, Any], **_kw: Any) -> dict[str, Any]:
        return {
            "case_results": [
                {
                    "case_id": 102,
                    "actual_response": {
                        "status_code": 200,
                        "json": {"_truncated": True, "preview": '{"items": [1,2,3]}'},
                    },
                }
            ]
        }

    probe_mod.run_isolated_executor = _fake_probe_exec  # type: ignore[assignment]
    try:
        obs = await probe_endpoints(
            [ep_post, ep_get],
            env_probe,
            max_endpoints=1,
            allow_unsafe=False,
        )
    finally:
        probe_mod.run_isolated_executor = orig_run  # type: ignore[assignment]
    assert obs[101].status == "skipped"
    assert obs[102].status == "ok"
    assert obs[102].skeleton == {}
    assert obs[102].schema_conformance is None


async def test_p1_13_14_17_19_and_p2_hardening(
    db_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P1-13/14/17/19 & P2-2/3/8: YAML 环/深度、ReDoS、worker 基线、提案 CAS、SSRF 与头清洗。"""
    # P1-13: 深嵌套 & 循环锚点 YAML 均抛 ValueError 而非 RecursionError
    deep_yaml = "[" * 200 + "1" + "]" * 200
    with pytest.raises(ValueError, match="depth"):
        safe_load_yaml_bounded(deep_yaml)
    with pytest.raises(ValueError, match="Cyclic"):
        safe_load_yaml_bounded("&a [*a]")

    # P1-13: 有界嵌套量词 ReDoS 拦截，同时放行合法日期正则
    assert _is_unsafe_regex_pattern(r"(a+){1,25}b") is True
    assert _is_unsafe_regex_pattern(r"^\d{4}-\d{2}-\d{2}$") is False

    # P1-14: worker 启动强制校验生产安全基线（Fail-Fast）
    monkeypatch.setenv("APP_ENV", "prod")
    monkeypatch.setenv("RUN_DISPATCH_MODE", "worker")
    monkeypatch.setenv("DATABASE_URL", "sqlite:///tmp_bad_worker.db")
    monkeypatch.setenv("AUTH_ENABLED", "true")
    monkeypatch.setenv("APIPILOT_SECRET_KEY", "short")
    get_settings.cache_clear()
    rc = cli_main(["worker"])
    assert rc == 2
    monkeypatch.setenv("APP_ENV", "dev")
    monkeypatch.setenv("RUN_DISPATCH_MODE", "embedded")
    get_settings.cache_clear()

    # P1-17: cancel_ai_generation_job 终态返回冲突
    factory = sessionmaker(
        bind=db_engine, autocommit=False, autoflush=False, expire_on_commit=False
    )
    with factory() as db:
        proj = Project(name="P1-17-19")
        db.add(proj)
        db.flush()
        done_job = AiGenerationJob(
            project_id=proj.id, job_type="endpoint", title="done", status="completed"
        )
        env = Environment(project_id=proj.id, name="e", base_url="http://127.0.0.1:9")
        tc = TestCase(
            project_id=proj.id,
            case_code="TC_REP_001",
            name="rep",
            case_type="positive",
            request_data={"method": "GET", "path": "/health"},
            assertions=[{"type": "status_code", "target": "", "expected": 200}],
        )
        suite = TestSuite(project_id=proj.id, name="s", case_ids=[])
        db.add_all([done_job, env, tc, suite])
        db.flush()
        run = TestRun(suite_id=suite.id, env_id=env.id, status="failed")
        db.add(run)
        db.flush()
        cr = CaseResult(run_id=run.id, case_id=tc.id, case_name="rep", status="failed")
        db.add(cr)
        db.flush()
        prop = CaseRepairProposal(
            case_result_id=cr.id,
            case_id=tc.id,
            diagnosis_category="outdated_case",
            status="draft",
            target_scope="case_spec",
            summary="fix",
            patch_json={
                "patched_case": {
                    "case_code": "TC_REP_001",
                    "name": "rep",
                    "case_type": "positive",
                    "request": {"method": "GET", "path": "/health"},
                    "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                }
            },
            unified_diff="",
        )
        db.add(prop)
        db.commit()
        done_job_id, prop_id, env_id, tc_id = done_job.id, prop.id, env.id, tc.id

    with factory() as db:
        with pytest.raises(AiJobCancelConflictError):
            await cancel_ai_generation_job(db, done_job_id)

    # P1-19: verify_repair_proposal 沙箱验证期间提案被并发应用后，CAS 拒绝回退为 verified
    import api_pilot.services.ai_repairer as repairer_mod

    async def _concurrent_apply_fake_exec(_payload: dict[str, Any], **_kw: Any) -> dict[str, Any]:
        with factory() as other_db:
            row = other_db.get(CaseRepairProposal, prop_id)
            assert row is not None
            row.status = "applied"
            other_db.commit()
        return {
            "total": 1,
            "passed": 1,
            "failed": 0,
            "duration_ms": 5,
            "case_results": [{"case_id": tc_id, "status": "passed"}],
        }

    monkeypatch.setattr(
        repairer_mod, "_run_isolated_executor_subprocess", _concurrent_apply_fake_exec
    )
    with factory() as db:
        with pytest.raises(RepairNotAllowedError, match="terminal status 'applied'"):
            await verify_repair_proposal(db, prop_id, env_id=env_id)
        db.expire_all()
        assert db.get(CaseRepairProposal, prop_id).status == "applied"  # type: ignore[union-attr]

    # P2-2: 越界端口抛 SSRFBlockedError + SIIT / 本地 NAT64 IPv6 内嵌 IPv4 识别
    with pytest.raises(SSRFBlockedError, match="Invalid port"):
        validate_outbound_url("http://example.com:99999/test")
    siit_ips = _extract_embedded_ipv4s(ipaddress.IPv6Address("::ffff:0:127.0.0.1"))
    assert ipaddress.IPv4Address("127.0.0.1") in siit_ips
    nat64_local_ips = _extract_embedded_ipv4s(ipaddress.IPv6Address("64:ff9b:1::169.254.169.254"))
    assert ipaddress.IPv4Address("169.254.169.254") in nat64_local_ips

    # P2-3: Mock 响应头剥离 CR/LF 与非法头名
    cleaned_hdrs, _ = _sanitize_mock_response_headers(
        {"X-Safe": "ok\r\nSet-Cookie: evil=1", "Bad Header": "1", "X-Null": "a\x00b"}
    )
    assert "\r" not in cleaned_hdrs["X-Safe"] and "\n" not in cleaned_hdrs["X-Safe"]
    assert "Bad Header" not in cleaned_hdrs
    assert "\x00" not in cleaned_hdrs["X-Null"]

    # P2-8: _assert_run_project_access 在 suite 缺失时 Fail-Closed 返 404
    from api_pilot.api.runs import _assert_run_project_access

    with factory() as db:
        orphan_run = TestRun(suite_id=999999, env_id=None, status="completed")
        principal = AuthPrincipal(user_id=1, username="u", is_superadmin=False, auth_method="jwt")
        with pytest.raises(HTTPException) as exc_info:
            _assert_run_project_access(db, principal, orphan_run)
        assert exc_info.value.status_code == 404


async def test_p1_10_viewer_masks_global_vars_and_p1_11_webhook_auth_order(
    db_engine: Engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P1-10 & P1-11: viewer 读环境脱敏 global_vars；零权限调 webhook 先 403 不触发 DNS。"""
    from api_pilot.core.config import get_settings
    from api_pilot.core.db import get_db
    from api_pilot.main import app

    factory = sessionmaker(
        bind=db_engine, autocommit=False, autoflush=False, expire_on_commit=False
    )
    auth_settings = Settings(
        auth_enabled=True,
        allow_private_network_urls=False,
        runs_dir=str(tmp_path / "runs"),
        cases_dir=str(tmp_path / "cases"),
        llm_mode="mock",
    )
    with factory() as db:
        proj = Project(name="RBAC Env")
        viewer = User(
            username="v_user",
            email="v@e.com",
            password_hash="x",
            is_superadmin=False,
            is_active=True,
        )
        outsider = User(
            username="out_user",
            email="o@e.com",
            password_hash="x",
            is_superadmin=False,
            is_active=True,
        )
        db.add_all([proj, viewer, outsider])
        db.flush()
        db.add(ProjectMember(project_id=proj.id, user_id=viewer.id, role="viewer"))
        env = Environment(
            project_id=proj.id,
            name="prod-like",
            base_url="https://api.example.com",
            global_vars={"tenant": "acme", "api_token": "plain_secret_token_888"},
        )
        suite = TestSuite(project_id=proj.id, name="s1", case_ids=[])
        db.add_all([env, suite])
        db.commit()
        pid, sid = proj.id, suite.id
        viewer_tok, _ = create_access_token(viewer, settings=auth_settings)
        outsider_tok, _ = create_access_token(outsider, settings=auth_settings)

    def _override_db():
        s = factory()
        try:
            yield s
        finally:
            s.close()

    dns_called = False
    import api_pilot.api.webhooks as wh_mod

    async def _spy_validate_url(*_a: Any, **_kw: Any) -> Any:
        nonlocal dns_called
        dns_called = True
        raise AssertionError("DNS validation must not run before project RBAC check!")

    monkeypatch.setattr(wh_mod, "parse_and_validate_webhook_url_async", _spy_validate_url)
    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: auth_settings
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as ac:
            # P1-10: viewer 读取环境列表时敏感 global_vars 脱敏
            env_resp = await ac.get(
                f"/api/v1/projects/{pid}/environments",
                headers={"Authorization": f"Bearer {viewer_tok}"},
            )
            assert env_resp.status_code == 200
            gv = env_resp.json()[0]["global_vars"]
            assert gv["tenant"] == "acme"
            assert gv["api_token"] == "***"

            # P1-11: 零权限用户调 webhook 先 403，既不触发回调 DNS 解析也不泄露 project_id
            wh_resp = await ac.post(
                "/api/v1/webhooks/trigger",
                headers={"Authorization": f"Bearer {outsider_tok}"},
                json={
                    "suite_id": sid,
                    "env_id": 99999,
                    "callback_url": "http://internal.corp.lan/hook",
                },
            )
            assert wh_resp.status_code == 404
            assert dns_called is False
            assert f"project {pid}" not in wh_resp.text.lower()
    finally:
        app.dependency_overrides.clear()


def test_review_round2_redos_json_recursion_worker_cli_cron_and_ci_contracts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """二次复核回归：覆盖 ReDoS 绕过、深层 JSON 递归、worker 门禁、N/step 与 CI tmpfs。"""
    from api_pilot.services.cron_utils import parse_cron_expr
    from api_pilot.specs.openapi_parser import (
        OpenAPIParseError,
        parse_openapi_json,
        parse_swagger_or_openapi_bytes,
    )

    # 1. ReDoS 绕过拦截（(a?){25}、多层小有界堆叠、命名反向引用有界量词），且放行合法正则
    for evil_pat in (
        r"(a?){25}a{25}",
        r"(((a|aa){1,4}){1,4}){1,4}b",
        r"((a{1,4}){1,4}){1,4}b",
        r"(?P<x>a)(?P=x){1,10}",
    ):
        assert _is_unsafe_regex_pattern(evil_pat) is True, evil_pat
    for safe_pat in (
        r"^\d{4}-\d{2}-\d{2}$",
        r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
        r"^(\d{1,3}\.){3}\d{1,3}$",
    ):
        assert _is_unsafe_regex_pattern(safe_pat) is False, safe_pat

    # 2. 深层嵌套 JSON 抛 OpenAPIParseError（400）而非未捕获 RecursionError（500）
    deep_json = '{"openapi":"3.0.0","paths":' + '{"a":' * 5000 + "1" + "}" * 5000 + "}"
    with pytest.raises(OpenAPIParseError):
        parse_openapi_json(deep_json)
    with pytest.raises(OpenAPIParseError):
        parse_swagger_or_openapi_bytes(deep_json.encode("utf-8"))

    # 3. api-pilot worker 未设 RUN_DISPATCH_MODE 时，prod+sqlite 与缺 Redis 仍须 Fail-Fast
    monkeypatch.setenv("APP_ENV", "prod")
    monkeypatch.setenv("RUN_DISPATCH_MODE", "embedded")
    monkeypatch.setenv("AUTH_ENABLED", "true")
    monkeypatch.setenv("APIPILOT_SECRET_KEY", "s" * 40)
    monkeypatch.setenv("APIPILOT_ENCRYPTION_KEY", "e" * 40)
    monkeypatch.setenv("DATABASE_URL", "sqlite:///prod_forbidden_worker.db")
    monkeypatch.setenv("REDIS_URL", "redis://127.0.0.1:6379/0")
    get_settings.cache_clear()
    assert cli_main(["worker"]) == 2

    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://u:p@127.0.0.1:5432/db")
    monkeypatch.setenv("REDIS_URL", "")
    get_settings.cache_clear()
    assert cli_main(["worker"]) == 2

    monkeypatch.setenv("APP_ENV", "dev")
    monkeypatch.setenv("AUTH_ENABLED", "false")
    get_settings.cache_clear()

    # 4. Cron N/step 遵循 Vixie 标准递增至上界
    parsed = parse_cron_expr("5/15 * * * *")
    assert parsed.minutes == frozenset({5, 20, 35, 50})

    # 5. CI/Release read-only 冒烟对齐 Dockerfile /data/*，release 含 postgresql-client
    repo_root = Path(__file__).resolve().parents[1]
    ci_text = (repo_root / ".github/workflows/ci.yml").read_text("utf-8")
    rel_text = (repo_root / ".github/workflows/release.yml").read_text("utf-8")
    for wf_text in (ci_text, rel_text):
        assert "--tmpfs /data/runs:" in wf_text
        assert "--tmpfs /data/cases:" in wf_text
        assert "--tmpfs /data/backups:" in wf_text
        assert "--tmpfs /app/runs:" not in wf_text
    assert "postgresql-client" in rel_text


def test_review_round2_secret_sanitization_and_flaky_projection(db_engine: Engine) -> None:
    """二次复核回归：覆盖 cURL/Postman multipart、自定义 apikey、嵌套脱敏与 Flaky 投影。"""
    from api_pilot.api.environments import _mask_viewer_global_vars
    from api_pilot.services.analytics_service import get_project_flaky_cases

    # 1. cURL multipart 敏感字段占位符化 + origin 剥离 userinfo 密码
    parsed_curl = parse_curl_command(
        "curl -F password=my_upload_secret -F file=@/tmp/a.txt "
        "https://admin:url_pass_999@api.example.com:8443/upload"
    )
    assert parsed_curl.origin == "https://api.example.com:8443"
    assert "url_pass_999" not in (parsed_curl.origin or "")
    assert parsed_curl.multipart_body is not None
    assert parsed_curl.multipart_body["password"] == "{{password}}"
    assert isinstance(parsed_curl.multipart_body["file"], dict)

    # 2. Postman 自定义 apikey 头名与 formdata 敏感字段均占位符化
    pm_doc = {
        "info": {"name": "Custom Auth PM"},
        "auth": {
            "type": "apikey",
            "apikey": [
                {"key": "key", "value": "X-Gotify-Key"},
                {"key": "value", "value": "live_gotify_secret_12345"},
                {"key": "in", "value": "header"},
            ],
        },
        "item": [
            {
                "name": "Upload",
                "request": {
                    "method": "POST",
                    "url": "https://api.example.com/upload",
                    "body": {
                        "mode": "formdata",
                        "formdata": [
                            {"key": "password", "value": "form_secret_pw", "type": "text"},
                            {"key": "avatar", "src": "a.png", "type": "file"},
                        ],
                    },
                },
            }
        ],
    }
    parsed_pm = parse_postman_collection_bytes(json.dumps(pm_doc).encode("utf-8"))
    assert parsed_pm.items[0].headers["X-Gotify-Key"] == "{{api_key}}"
    assert parsed_pm.items[0].multipart_body is not None
    assert parsed_pm.items[0].multipart_body["password"] == "{{password}}"

    # 3. viewer global_vars 递归脱敏嵌套对象中的敏感字段
    masked_gv = _mask_viewer_global_vars(
        {"tenant": "acme", "auth": {"password": "nested_secret_pw", "user": "alice"}}
    )
    assert masked_gv["tenant"] == "acme"
    assert masked_gv["auth"]["password"] == "***"
    assert masked_gv["auth"]["user"] == "alice"

    # 4. Flaky 投影查询行为保持一致
    factory = sessionmaker(
        bind=db_engine, autocommit=False, autoflush=False, expire_on_commit=False
    )
    with factory() as db:
        proj = Project(name="Flaky Proj")
        db.add(proj)
        db.flush()
        suite = TestSuite(project_id=proj.id, name="s", case_ids=[])
        db.add(suite)
        db.flush()
        run = TestRun(suite_id=suite.id, env_id=None, status="completed")
        db.add(run)
        db.flush()
        db.add_all(
            [
                CaseResult(
                    run_id=run.id,
                    case_id=None,
                    case_name="flaky_c",
                    status="passed",
                    attempts=1,
                ),
                CaseResult(
                    run_id=run.id,
                    case_id=None,
                    case_name="flaky_c",
                    status="failed",
                    attempts=1,
                ),
                CaseResult(
                    run_id=run.id,
                    case_id=None,
                    case_name="flaky_c",
                    status="passed",
                    attempts=2,
                ),
            ]
        )
        db.commit()
        report = get_project_flaky_cases(db, proj.id, min_runs=2)
        assert report.analyzed_cases == 1
        assert report.flaky_count == 1
        assert report.cases[0].transitions == 2
        assert report.cases[0].retry_recovered_count == 1


async def test_review_round2_fault_injection_orphan_worker_llm_pool_and_executor_e2e(
    db_engine: Engine,
    tmp_path: Path,
    live_target_base_url: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """二次复核故障注入：孤儿 Worker 护栏、LLM 池取消回滚、200KB 同步回退与 data_checks。"""
    from types import SimpleNamespace

    import api_pilot.core.llm_client as llm_mod
    import api_pilot.services.isolated_executor as iso_mod
    import api_pilot.services.runner.background as bg_mod
    from api_pilot.core.llm_client import (
        LLMClient,
        LLMInvocationError,
        LLMServiceUnavailableError,
        ResolvedLLMConfig,
    )
    from api_pilot.services.runner.finalize import _mark_run_cancelled
    from api_pilot.services.runner.subprocess_exec import _ActiveRunHandle

    factory = sessionmaker(
        bind=db_engine, autocommit=False, autoflush=False, expire_on_commit=False
    )

    # 1. 孤儿 Worker A 不得取消 Worker B 持有的 running 批次，也不得误发 Webhook
    with factory() as db:
        proj = Project(name="Orphan Guard")
        db.add(proj)
        db.flush()
        env = Environment(project_id=proj.id, name="e", base_url=live_target_base_url)
        suite = TestSuite(project_id=proj.id, name="s", case_ids=[])
        db.add_all([env, suite])
        db.flush()
        run_b = TestRun(suite_id=suite.id, env_id=env.id, status="running", worker_id="worker-B")
        db.add(run_b)
        db.commit()
        run_b_id = run_b.id

    assert _mark_run_cancelled(factory, run_b_id, worker_id="worker-A") is False
    with factory() as db:
        assert db.get(TestRun, run_b_id).status == "running"  # type: ignore[union-attr]

    callback_hits: list[int] = []

    async def _spy_cb(_sf: Any, rid: int, *_a: Any, **_kw: Any) -> None:
        callback_hits.append(rid)

    monkeypatch.setattr(bg_mod, "_dispatch_run_callback", _spy_cb)
    orphan_handle = _ActiveRunHandle(run_id=run_b_id)
    await bg_mod._execute_run_in_background(
        run_id=run_b_id,
        input_path=tmp_path / "orphan_in.json",
        output_path=tmp_path / "orphan_out.json",
        session_factory=factory,
        handle=orphan_handle,
        timeout_seconds=10.0,
        callback_url="http://127.0.0.1:9/hook",
        worker_id="worker-A",
        use_local_semaphore=False,
    )
    assert callback_hits == []
    with factory() as db:
        assert db.get(TestRun, run_b_id).status == "running"  # type: ignore[union-attr]

    # 2. LLM 连接池淘汰期被取消时，新条目 in_flight 准确回滚至 0
    orig_max_pool = llm_mod._MAX_CLIENT_POOL_SIZE
    monkeypatch.setattr(llm_mod, "_MAX_CLIENT_POOL_SIZE", 1)

    class _CancelOnCloseClient:
        async def close(self) -> None:
            raise asyncio.CancelledError()

    class _NormalClient:
        async def close(self) -> None:
            return None

    created_seq = 0

    def _fake_create_client(**_kw: Any) -> Any:
        nonlocal created_seq
        created_seq += 1
        return _CancelOnCloseClient() if created_seq == 1 else _NormalClient()

    monkeypatch.setattr(llm_mod, "create_async_openai_client", _fake_create_client)
    try:
        cfg_a = ResolvedLLMConfig(
            config_id=None,
            name="a",
            provider="deepseek",
            base_url="https://a.example.com/v1",
            api_key="sk-a",
            model="m",
            timeout_seconds=10,
            source="env_fallback",
        )
        cfg_b = ResolvedLLMConfig(
            config_id=None,
            name="b",
            provider="deepseek",
            base_url="https://b.example.com/v1",
            api_key="sk-b",
            model="m",
            timeout_seconds=10,
            source="env_fallback",
        )
        await llm_mod._acquire_pooled_entry(
            cfg_a, allow_private_networks=True, allowed_hosts=(), increment_in_flight=False
        )
        with pytest.raises(asyncio.CancelledError):
            await llm_mod._acquire_pooled_entry(
                cfg_b, allow_private_networks=True, allowed_hosts=(), increment_in_flight=True
            )
        loop = asyncio.get_running_loop()
        pool = llm_mod._loop_client_pools.get(loop) or {}
        for entry in pool.values():
            assert entry.in_flight == 0
    finally:
        await llm_mod.aclose_cached_llm_clients()
        monkeypatch.setattr(llm_mod, "_MAX_CLIENT_POOL_SIZE", orig_max_pool)

    # 3. LLM 200 空 choices 不得误复位断路器；chat_completion 在无配额时不提前 commit 调用方脏事务
    llm_mod.reset_llm_circuit_breakers()
    cfg_cb = ResolvedLLMConfig(
        config_id=None,
        name="cb",
        provider="deepseek",
        base_url="https://cb.example.com/v1",
        api_key="sk-cb",
        model="m",
        timeout_seconds=10,
        source="env_fallback",
    )
    cb_settings = Settings(
        llm_mode="openai_compatible",
        llm_circuit_breaker_threshold=2,
        llm_circuit_breaker_cooldown_seconds=60,
        llm_max_retries=0,
    )
    assert cb_settings.llm_circuit_breaker_threshold == 2
    assert cb_settings.llm_circuit_breaker_cooldown_seconds == 60
    assert llm_mod._record_circuit_retryable_failure(cfg_cb, cb_settings) is False
    key_cb = llm_mod._circuit_key(cfg_cb)
    assert llm_mod._circuit_breakers[key_cb].consecutive_failures == 1

    class _EmptyChoicesClient:
        class _Completions:
            async def create(self, **_kw: Any) -> Any:
                return SimpleNamespace(choices=[])

        def __init__(self) -> None:
            self.chat = SimpleNamespace(completions=self._Completions())

    client_cb = LLMClient(settings=cb_settings, client_factory=lambda _r: _EmptyChoicesClient())
    with pytest.raises(LLMInvocationError, match="no choices"):
        await client_cb.complete_with_config(cfg_cb, [{"role": "user", "content": "hi"}])
    # 失败计数未被 200 空响应清零
    assert llm_mod._circuit_breakers[key_cb].consecutive_failures == 1

    # 第 2 次可重试失败达到阈值后打开断路器，后续调用 503 快失败且不触达下游客户端
    assert llm_mod._record_circuit_retryable_failure(cfg_cb, cb_settings) is True
    assert llm_mod._circuit_breakers[key_cb].consecutive_failures == 2
    downstream_calls: list[int] = []

    def _counting_factory(_resolved: Any) -> Any:
        downstream_calls.append(1)
        return _EmptyChoicesClient()

    fast_fail_client = LLMClient(settings=cb_settings, client_factory=_counting_factory)
    with pytest.raises(LLMServiceUnavailableError) as cb_fast_exc:
        await fast_fail_client.complete_with_config(
            cfg_cb, [{"role": "user", "content": "hi"}]
        )
    assert cb_fast_exc.value.status_code == 503
    assert downstream_calls == []
    llm_mod.reset_llm_circuit_breakers()

    with factory() as db:
        dirty_proj = Project(name="Uncommitted Caller Txn")
        db.add(dirty_proj)
        db.flush()
        saw_uncommitted = False

        def _check_transport(_msgs: Any, _res: Any) -> str:
            nonlocal saw_uncommitted
            # 另一独立连接在 LLM 请求期间不应提前看到调用方未提交事务
            with factory() as probe_db:
                saw_uncommitted = (
                    probe_db.query(Project)
                    .filter(Project.name == "Uncommitted Caller Txn")
                    .count()
                    == 0
                )
            return "ok"

        llm_tx = LLMClient(settings=Settings(llm_mode="mock"), transport=_check_transport)
        await llm_tx.chat_completion(db, [{"role": "user", "content": "ping"}])
        assert saw_uncommitted is True

    # 4. 端到端 isolated_executor 同步回退（>128KB 载荷）+ data_checks 下游变量透传与短敏感值脱敏
    sandbox_dir = tmp_path / "dc_e2e"
    sandbox_dir.mkdir()
    db_file = sandbox_dir / "biz.db"
    conn = sqlite3.connect(str(db_file))
    conn.execute("CREATE TABLE kv (k TEXT, v TEXT)")
    conn.execute("INSERT INTO kv VALUES ('health_path', '/health'), ('pin', '123')")
    conn.commit()
    conn.close()

    orig_create_sub = asyncio.create_subprocess_exec

    async def _force_sync_fallback(*_a: Any, **_kw: Any) -> Any:
        raise NotImplementedError("force _invoke_sync")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _force_sync_fallback)
    try:
        exec_res = await iso_mod.run_isolated_executor(
            {
                "run_id": 0,
                "base_url": live_target_base_url,
                "global_vars": {"big_pad": "P" * 160_000},
                "allow_private_network_urls": True,
                "data_sources": {
                    "biz": {"type": "sqlite", "dsn": f"sqlite:///{db_file.as_posix()}"}
                },
                "data_source_sqlite_root": str(sandbox_dir),
                "run_data_checks": True,
                "include_extracted_vars": True,
                "cases": [
                    {
                        "id": 1,
                        "case_code": "DC_E2E_1",
                        "name": "extract via data_checks",
                        "request": {"method": "GET", "path": "/health"},
                        "assertions": [{"type": "status_code", "expected": 200}],
                        "data_checks": [
                            {
                                "name": "read_kv",
                                "source": "biz",
                                "sql": "SELECT v FROM kv WHERE k = 'health_path'",
                                "extract": [{"var_name": "next_path", "jsonpath": "$.rows[0].v"}],
                            },
                            {
                                "name": "read_short_pin",
                                "source": "biz",
                                "sql": "SELECT v FROM kv WHERE k = 'pin'",
                                "extract": [
                                    {
                                        "var_name": "pin",
                                        "jsonpath": "$.rows[0].v",
                                        "sensitive": True,
                                    }
                                ],
                            },
                        ],
                    },
                    {
                        "id": 2,
                        "case_code": "DC_E2E_2",
                        "name": "consume data_checks var",
                        "request": {"method": "GET", "path": "{{next_path}}"},
                        "assertions": [{"type": "status_code", "expected": 200}],
                    },
                ],
            },
            timeout_seconds=20.0,
        )
    finally:
        monkeypatch.setattr(asyncio, "create_subprocess_exec", orig_create_sub)

    assert exec_res["total"] == 2
    assert exec_res["passed"] == 2
    assert exec_res["case_results"][0]["extracted_vars"]["pin"]["masked"] is True
    assert exec_res["case_results"][0]["extracted_vars"]["pin"]["value"] == "***"
    assert exec_res["case_results"][0]["extracted_vars"]["next_path"]["value"] == "/health"
    assert exec_res["case_results"][1]["status"] == "passed"
