"""Phase 13 (ADR-025) 反假修复审计发现的 10 项 P1 漏洞与绕过复现及闭环测试。"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
import yaml
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings
from api_pilot.core.db import create_db_engine, get_db, init_db
from api_pilot.core.llm_client import (
    LLMClient,
    LLMInvocationError,
    LLMServiceUnavailableError,
    ResolvedLLMConfig,
    aclose_cached_llm_clients,
    reset_llm_circuit_breakers,
)
from api_pilot.core.redis_coord import reset_coordinator
from api_pilot.core.security import redact_sensitive_payload
from api_pilot.engine.extractor import extract_variables
from api_pilot.engine.test_executor import execute_run
from api_pilot.main import app, validate_production_baseline
from api_pilot.models import User
from api_pilot.services import auth_service as auth_service_mod
from api_pilot.services.ai_diagnoser import DiagnosisContext, build_diagnosis_messages
from api_pilot.services.auth_service import ensure_initial_admin


def _make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    data: dict[str, Any] = {
        "database_url": f"sqlite:///{(tmp_path / 'anti_fake.db').as_posix()}",
        "runs_dir": str(tmp_path / "runs"),
        "cases_dir": str(tmp_path / "cases"),
        "backups_dir": str(tmp_path / "backups"),
        "llm_mode": "mock",
        "redis_url": "",
        "auth_enabled": True,
        "allow_private_network_urls": True,
        "apipilot_secret_key": "anti-fake-secret-key-at-least-32-bytes",
        "apipilot_encryption_key": "anti-fake-encrypt-key-at-least-32-bytes",
        "initial_admin_username": "admin",
        "initial_admin_password": "AdminPassword123!",
        "trusted_proxy_ips": "127.0.0.1/32",
    }
    data.update(overrides)
    return Settings(**data)


@pytest.fixture()
def af_env(tmp_path: Path) -> Iterator[tuple[Settings, sessionmaker[Session], Path]]:
    settings = _make_settings(tmp_path)
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    with factory() as db:
        ensure_initial_admin(db, settings=settings)

    def _override_db() -> Iterator[Session]:
        with factory() as db:
            yield db

    app.dependency_overrides[get_db] = _override_db
    from api_pilot.core.config import get_settings

    app.dependency_overrides[get_settings] = lambda: settings
    reset_coordinator()
    reset_llm_circuit_breakers()
    try:
        yield settings, factory, tmp_path
    finally:
        app.dependency_overrides.clear()
        reset_coordinator()
        reset_llm_circuit_breakers()
        engine.dispose()


async def _login(client: httpx.AsyncClient, username: str, password: str) -> str:
    resp = await client.post(
        "/api/v1/auth/login", json={"username": username, "password": password}
    )
    assert resp.status_code == 200, resp.text
    return str(resp.json()["access_token"])


def test_p1_fix1_ci_pip_audit_scans_exported_prod_deps() -> None:
    """Fix1: CI pip-audit 必须导出 uv.lock 依赖并传 -r 扫描，严禁裸跑 uvx pip-audit。"""
    repo_root = Path(__file__).resolve().parents[1]
    ci_doc = yaml.safe_load((repo_root / ".github" / "workflows" / "ci.yml").read_text("utf-8"))
    steps = ci_doc["jobs"]["security-and-manifests"]["steps"]
    audit_step = next(s for s in steps if s.get("name") == "Python dependency vulnerability audit")
    run_cmd = str(audit_step["run"])
    assert "uv export" in run_cmd
    assert "pip-audit -r" in run_cmd


async def test_p1_fix2_login_user_fail_blocks_valid_password_after_distributed_failures(
    af_env: tuple[Settings, sessionmaker[Session], Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fix2: 分布式撞库连续失败超限后，第 6 次换新 IP 用正确密码仍须直接 429 拦截。"""
    settings, _factory, _tmp = af_env
    tight_settings = settings.model_copy(update={"rate_limit_login_per_minute": 5})
    from api_pilot.core.config import get_settings

    app.dependency_overrides[get_settings] = lambda: tight_settings
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # 1. 先从 5 个不同 IP 连续输错 admin 密码，触发 login_user_fail(limit=5)
        for idx in range(5):
            r = await client.post(
                "/api/v1/auth/login",
                headers={"X-Forwarded-For": f"198.51.100.{idx + 1}"},
                json={"username": settings.initial_admin_username, "password": "WrongPassword9"},
            )
            assert r.status_code == 401

        # 2. 第 6 次从全新 IP 提交正确密码，必须预拦截返回 429 且不再消耗 scrypt CPU
        verify_called = 0
        orig_verify = auth_service_mod.verify_password

        def _spy_verify(pw: str, h: str) -> bool:
            nonlocal verify_called
            verify_called += 1
            return orig_verify(pw, h)

        monkeypatch.setattr(auth_service_mod, "verify_password", _spy_verify)
        blocked_resp = await client.post(
            "/api/v1/auth/login",
            headers={"X-Forwarded-For": "198.51.100.99"},
            json={
                "username": settings.initial_admin_username,
                "password": settings.initial_admin_password,
            },
        )
        assert blocked_resp.status_code == 429
        assert verify_called == 0


def test_p1_fix3_redact_inline_secrets_lists_history_and_teardown_errors() -> None:
    """Fix3: 脱敏支持内联 Bearer/token 字符串、敏感键列表、诊断历史及 Teardown 报错。"""
    raw_secret = "super_secret_token_12345"
    redacted_str = redact_sensitive_payload(
        f"Authorization: Bearer {raw_secret}",
        mask_sensitive_keys=True,
    )
    assert isinstance(redacted_str, str) and raw_secret not in redacted_str

    redacted_list = redact_sensitive_payload(
        {"tokens": ["secret_alpha_111", "secret_beta_222"]},
        mask_sensitive_keys=True,
    )
    assert redacted_list == {"tokens": ["***", "***"]}

    ctx = DiagnosisContext(
        case_result_id=1,
        run_id=1,
        case_id=1,
        endpoint_id=1,
        case_code="TC_1",
        module="m",
        case_name="c",
        case_type="positive",
        priority="P1",
        preconditions=[],
        expected_result="ok",
        status="failed",
        endpoint_known=True,
        endpoint_method="GET",
        endpoint_path="/x",
        endpoint_summary="s",
        endpoint_description="",
        request_schema={},
        response_schema={},
        expected_assertions=[],
        actual_request={},
        actual_response={},
        assertion_results=[],
        error_msg=f"Bearer {raw_secret}",
        attempts=1,
        contract_drift=False,
        recent_history=[{"error_msg": f"api_key={raw_secret}"}],
    )
    msgs = build_diagnosis_messages(ctx)
    assert raw_secret not in msgs[1]["content"]

    teardown_secret = "teardown-secret-xyz-98765"
    bad_teardown_out = execute_run(
        {
            "run_id": 1,
            "base_url": "http://127.0.0.1:9",
            "sensitive_values": [teardown_secret],
            "cases": [
                {
                    "case_id": 88,
                    "name": "td",
                    "phase": "teardown",
                    "coverage_points": None,
                    "request": f"invalid-non-dict-{teardown_secret}",
                }
            ],
        }
    )
    assert "Teardown execution failed" in str(bad_teardown_out["case_results"][0]["error_msg"])
    assert teardown_secret not in json.dumps(bad_teardown_out)


async def test_p1_fix4_quota_reservation_never_shares_request_session_across_threads(
    af_env: tuple[Settings, sessionmaker[Session], Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fix4: 配额预占子线程必须创建独立 Session，严禁把请求级 db 传入工作线程。"""
    settings, factory, _tmp = af_env
    quota_settings = settings.model_copy(update={"llm_daily_token_quota": 10_000})

    from api_pilot.core import llm_client as llm_mod

    seen_same_session: list[bool] = []
    orig_create = llm_mod._create_pending_quota_reservation

    def _spy_create(sub_db: Session, **kw: Any) -> Any:
        seen_same_session.append(sub_db is active_req_db)
        return orig_create(sub_db, **kw)

    monkeypatch.setattr(llm_mod, "_create_pending_quota_reservation", _spy_create)
    client = LLMClient(settings=quota_settings)
    with factory() as active_req_db:
        # 先在事件循环线程执行查询触发隐式事务
        assert active_req_db.query(User).count() >= 1
        res = await client.chat_completion(
            active_req_db,
            [{"role": "user", "content": "hello quota"}],
        )
        assert res.total_tokens > 0
    assert seen_same_session == [False]


async def test_p1_fix5_circuit_breaker_half_open_single_probe_and_pool_in_flight_protection(
    af_env: tuple[Settings, sessionmaker[Session], Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fix5: 断路器半开仅放行单个探针 + 连接池淘汰不得强杀仍在飞行的客户端。"""
    settings, factory, _tmp = af_env
    reset_llm_circuit_breakers()

    # 1. 半开单探针并发互斥验证
    fail_mode = True
    gate = asyncio.Event()
    calls = 0

    class _Err503(RuntimeError):
        status_code = 503

    class _GateComp:
        async def create(self, **_kw: Any) -> Any:
            nonlocal calls
            calls += 1
            if fail_mode:
                raise _Err503("boom")
            await gate.wait()
            return SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(content='{"cases": []}'))],
                usage=SimpleNamespace(prompt_tokens=1, completion_tokens=1, total_tokens=2),
            )

    cb_settings = settings.model_copy(
        update={
            "llm_mode": "openai_compatible",
            "llm_max_retries": 0,
            "llm_circuit_breaker_threshold": 2,
            "llm_circuit_breaker_cooldown_seconds": 0.08,
        }
    )
    client = LLMClient(
        settings=cb_settings,
        client_factory=lambda _c: SimpleNamespace(chat=SimpleNamespace(completions=_GateComp())),
    )
    from api_pilot.core.llm_client import resolve_llm_config

    with factory() as db:
        probe_resolved = resolve_llm_config(db, settings=cb_settings)
        for _ in range(2):
            with pytest.raises(LLMInvocationError):
                await client.chat_completion(db, [{"role": "user", "content": "x"}])
        assert calls == 2

    await asyncio.sleep(0.11)
    fail_mode = False

    async def _run_concurrent_call() -> Any:
        return await client.complete_with_config(probe_resolved, [{"role": "user", "content": "p"}])

    t1 = asyncio.create_task(_run_concurrent_call())
    await asyncio.sleep(0.02)
    t2 = asyncio.create_task(_run_concurrent_call())
    t3 = asyncio.create_task(_run_concurrent_call())
    try:
        r2, r3 = await asyncio.wait_for(
            asyncio.gather(t2, t3, return_exceptions=True),
            timeout=0.3,
        )
    except TimeoutError:
        gate.set()
        await asyncio.gather(t1, t2, t3, return_exceptions=True)
        pytest.fail("半开状态下并发请求未被单探针互斥拦截（雷群同时放行卡在下游）")
    gate.set()
    r1 = await t1
    assert isinstance(r2, LLMServiceUnavailableError)
    assert isinstance(r3, LLMServiceUnavailableError)
    assert calls == 3
    assert r1.content == '{"cases": []}'

    # 2. 连接池 LRU 淘汰时保护在途 in-flight 客户端直至请求结束再关闭
    from api_pilot.core import llm_client as llm_mod

    closed_ids: list[int] = []
    inflight_closed_prematurely: list[int] = []
    first_entered = asyncio.Event()
    release_first = asyncio.Event()

    class _FakePooledClient:
        def __init__(self, idx: int) -> None:
            self.idx = idx
            self.closed = False
            self.chat = SimpleNamespace(
                completions=SimpleNamespace(create=self._create)
            )

        async def _create(self, **_kw: Any) -> Any:
            if self.idx == 0:
                first_entered.set()
                await release_first.wait()
            if self.closed:
                inflight_closed_prematurely.append(self.idx)
                raise RuntimeError("Client closed while in-flight!")
            return SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(content='{"ok": true}'))],
                usage=SimpleNamespace(prompt_tokens=1, completion_tokens=1, total_tokens=2),
            )

        async def close(self) -> None:
            self.closed = True
            closed_ids.append(self.idx)

    seq = {"n": -1}

    def _fake_factory(**_kw: Any) -> _FakePooledClient:
        seq["n"] += 1
        return _FakePooledClient(seq["n"])

    monkeypatch.setattr(llm_mod, "create_async_openai_client", _fake_factory)
    monkeypatch.setattr(llm_mod, "_MAX_CLIENT_POOL_SIZE", 2)
    reset_llm_circuit_breakers()
    pool_client = LLMClient(
        settings=settings.model_copy(update={"llm_mode": "openai_compatible", "llm_max_retries": 0})
    )

    def _cfg(idx: int) -> ResolvedLLMConfig:
        return ResolvedLLMConfig(
            config_id=None,
            name=f"c{idx}",
            provider="deepseek",
            base_url=f"http://127.0.0.1:{18080 + idx}/v1",
            api_key=f"sk-pool-{idx}",
            model="m",
            timeout_seconds=10,
            source="env_fallback",
        )

    task0: asyncio.Task[Any] | None = None
    try:
        task0 = asyncio.create_task(
            pool_client.complete_with_config(_cfg(0), [{"role": "user", "content": "0"}])
        )
        await asyncio.wait_for(first_entered.wait(), timeout=2.0)
        await pool_client.complete_with_config(_cfg(1), [{"role": "user", "content": "1"}])
        # 第 3 个条目触发淘汰 idx=0，但 idx=0 仍在飞行，禁止立即关闭
        await pool_client.complete_with_config(_cfg(2), [{"role": "user", "content": "2"}])
        assert 0 not in closed_ids
        release_first.set()
        await task0
        assert 0 in closed_ids
        assert inflight_closed_prematurely == []
    finally:
        release_first.set()
        if task0 is not None and not task0.done():
            task0.cancel()
            await asyncio.gather(task0, return_exceptions=True)
        await aclose_cached_llm_clients()


def test_p1_fix6_ddt_load_profile_omitted_total_requests_blocked_and_case_id_preserved() -> None:
    """Fix6: 省略 total_requests 的 load_profile × 大 DDT 必须拦截，且保留 case_id。"""
    out = execute_run(
        {
            "run_id": 1,
            "base_url": "http://127.0.0.1:9",
            "cases": [
                {
                    "case_id": 42,
                    "name": "implicit-load-ddt",
                    "load_profile": {"concurrency": 50},
                    "dataset_rows": [{"i": idx} for idx in range(6)],
                    "request": {"method": "GET", "path": "/ping"},
                }
            ],
        }
    )
    assert out["failed"] == 1
    res = out["case_results"][0]
    assert res["case_id"] == 42
    assert "amplification" in str(res["error_msg"])


def test_p1_fix7_redos_blocks_overlapping_alternation_and_nested_groups() -> None:
    """Fix7: 正则提取拦截 (a|a)+$、(a|aa)+$、((a+)b)+$ 等 ReDoS 绕过并放行合法正则。"""
    for evil in (r"(a|a)+$", r"(a|aa)+$", r"((a+)b)+$"):
        ctx: dict[str, Any] = {}
        errs: list[str] = []
        extract_variables(
            None,
            [{"var_name": "evil", "source": "regex", "expression": evil, "required": True}],
            ctx,
            response_text="a" * 18 + "!",
            extraction_errors=errs,
        )
        assert "evil" not in ctx
        assert any("unsafe" in err for err in errs), f"未拦截 ReDoS {evil}: {errs}"

    ok_ctx: dict[str, Any] = {}
    ok_errs: list[str] = []
    extract_variables(
        None,
        [
            {
                "var_name": "tok",
                "source": "regex",
                "expression": r"token=(foo|bar)_([A-Za-z0-9]+)",
                "required": True,
            }
        ],
        ok_ctx,
        response_text="token=foo_abc123",
        extraction_errors=ok_errs,
    )
    assert ok_ctx["tok"] == "foo"
    assert ok_errs == []


async def test_p1_fix8_must_change_password_blocked_on_webhooks_and_metrics(
    af_env: tuple[Settings, sessionmaker[Session], Path],
) -> None:
    """Fix8: must_change_password=True 的用户 JWT 必须被 /webhooks/trigger 与 /metrics 拒绝。"""
    settings, factory, _tmp = af_env
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        with factory() as db:
            admin = db.query(User).filter(User.username == settings.initial_admin_username).first()
            assert admin is not None
            admin.must_change_password = True
            db.commit()

        tok = await _login(client, settings.initial_admin_username, settings.initial_admin_password)
        hdr = {"Authorization": f"Bearer {tok}"}
        wh_resp = await client.post("/api/v1/webhooks/trigger", headers=hdr, json={"suite_id": 1})
        assert wh_resp.status_code == 403
        m_resp = await client.get("/metrics", headers=hdr)
        assert m_resp.status_code == 403


def test_p1_fix9_prod_baseline_blocks_change_me_admin_password_and_metrics_token(
    tmp_path: Path,
) -> None:
    """Fix9: prod 基线校验必须拒绝 CHANGE_ME 超管密码占位符、弱密码及占位 Metrics Token。"""
    with pytest.raises(RuntimeError, match="INITIAL_ADMIN_PASSWORD"):
        validate_production_baseline(
            _make_settings(
                tmp_path,
                app_env="prod",
                initial_admin_password="CHANGE_ME_STRONG_ADMIN_PASSWORD",
            ),
            db_has_superadmin=False,
        )
    with pytest.raises(RuntimeError, match="INITIAL_ADMIN_PASSWORD"):
        validate_production_baseline(
            _make_settings(
                tmp_path,
                app_env="prod",
                initial_admin_password="weak",
            ),
            db_has_superadmin=False,
        )
    with pytest.raises(RuntimeError, match="METRICS_AUTH_TOKEN"):
        validate_production_baseline(
            _make_settings(
                tmp_path,
                app_env="prod",
                metrics_auth_token="CHANGE_ME_METRICS_SCRAPE_BEARER_TOKEN",
            ),
            db_has_superadmin=True,
        )


def test_p1_fix10_docker_compose_does_not_override_env_production_secrets() -> None:
    """Fix10: docker-compose.yml 不得用 environment 覆盖 .env.production 密码与连接池配置。"""
    repo_root = Path(__file__).resolve().parents[1]
    compose = yaml.safe_load((repo_root / "docker-compose.yml").read_text("utf-8"))
    services = compose["services"]
    for svc_name in ("postgres", "redis"):
        assert ".env.production" in (services[svc_name].get("env_file") or [])
    for svc_name in ("migrate", "api", "worker"):
        env_map = services[svc_name].get("environment") or {}
        for forbidden_key in ("DATABASE_URL", "REDIS_URL", "DB_POOL_SIZE", "DB_MAX_OVERFLOW"):
            assert forbidden_key not in env_map, f"{svc_name}.environment 覆盖了 {forbidden_key}"

    env_text = (repo_root / ".env.production.example").read_text("utf-8")
    for req_key in ("POSTGRES_PASSWORD=", "REDIS_PASSWORD=", "DATABASE_URL=", "DB_POOL_SIZE="):
        assert req_key in env_text
