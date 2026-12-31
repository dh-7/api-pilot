"""M5 与 M6 企业级安全、OIDC 单点登录、增强中文报告、集群可观测性与跨方言备份测试。"""

from __future__ import annotations

import json
import time
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from helpers import init_isolated_db, make_test_settings, override_app_env
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, get_db, init_db
from api_pilot.core.observability import metrics_registry
from api_pilot.core.redis_coord import get_coordinator
from api_pilot.main import app
from api_pilot.models import (
    ApiEndpoint,
    CaseResult,
    Environment,
    Project,
    TestCase,
    TestRun,
    TestSuite,
    User,
)
from api_pilot.services import oidc_service
from api_pilot.services.auth_service import ensure_initial_admin
from api_pilot.services.maintenance_service import (
    create_logical_snapshot_backup,
    restore_logical_snapshot_backup,
    verify_backup_archive,
)


def _make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    return make_test_settings(
        tmp_path,
        "m5_m6.db",
        {
            "redis_url": "",
            "auth_enabled": True,
            "allow_private_network_urls": True,
            "apipilot_secret_key": "test-m5-m6-enterprise-secret-key-32-bytes",
            "rate_limit_login_per_minute": 50,
            "rate_limit_llm_per_minute": 50,
        },
        **overrides,
    )


@pytest.fixture
def isolated_env(tmp_path: Path) -> Iterator[tuple[Settings, sessionmaker[Session], Path]]:
    settings = _make_settings(tmp_path)
    get_coordinator(settings).reset()
    metrics_registry.reset()
    db_engine, factory = init_isolated_db(settings, with_admin=True)
    with override_app_env(settings, factory):
        try:
            yield settings, factory, tmp_path
        finally:
            get_coordinator(settings).reset()
            metrics_registry.reset()
            db_engine.dispose()


@pytest.fixture
async def client(
    isolated_env: tuple[Settings, sessionmaker[Session], Path],
) -> AsyncIterator[httpx.AsyncClient]:
    _settings, _factory, _tmp = isolated_env
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
    ) as async_client:
        yield async_client


async def _login_admin(client: httpx.AsyncClient, settings: Settings) -> str:
    resp = await client.post(
        "/api/v1/auth/login",
        json={
            "username": settings.initial_admin_username,
            "password": settings.initial_admin_password,
        },
    )
    assert resp.status_code == 200, resp.text
    return str(resp.json()["access_token"])


def test_settings_secure_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    """清除测试夹具环境变量后，裸 Settings 应默认开启鉴权并默认禁止私有网段外呼。"""
    for key in (
        "AUTH_ENABLED",
        "ALLOW_PRIVATE_NETWORK_URLS",
        "APIPILOT_AUTH_ENABLED",
        "APIPILOT_ALLOW_PRIVATE_NETWORK_URLS",
    ):
        monkeypatch.delenv(key, raising=False)

    bare = Settings(_env_file=None)
    assert bare.auth_enabled is True
    assert bare.allow_private_network_urls is False


@pytest.mark.asyncio
async def test_oidc_pkce_rs256_sso_login_and_status(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证 OIDC Discovery + PKCE S256 + RS256 JWKS 验签、自动建号及防重放回调闭环。"""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    public_jwk["kid"] = "idp-key-1"
    public_jwk["use"] = "sig"
    public_jwk["alg"] = "RS256"

    issuer = "https://idp.example.com"
    client_id = "apipilot-enterprise-web"
    redirect_uri = "http://testserver/api/v1/auth/oidc/callback"
    oidc_settings = _make_settings(
        tmp_path,
        oidc_enabled=True,
        oidc_provider_name="Corp SSO",
        oidc_discovery_url=f"{issuer}/.well-known/openid-configuration",
        oidc_client_id=client_id,
        oidc_client_secret="idp-client-secret",
        oidc_redirect_uri=redirect_uri,
        oidc_auto_create_user=True,
    )
    get_coordinator(oidc_settings).reset()

    db_engine = create_db_engine(oidc_settings.database_url)
    init_db(db_engine)
    factory = sessionmaker(
        bind=db_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    with factory() as db:
        ensure_initial_admin(db, settings=oidc_settings)

    def _override_db() -> Iterator[Session]:
        session = factory()
        try:
            yield session
        finally:
            session.close()

    issued_nonce: dict[str, str] = {}

    async def _idp_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": issuer,
                    "authorization_endpoint": f"{issuer}/oauth2/authorize",
                    "token_endpoint": f"{issuer}/oauth2/token",
                    "jwks_uri": f"{issuer}/oauth2/jwks",
                },
            )
        if request.url.path == "/oauth2/token":
            now = int(time.time())
            id_token = jwt.encode(
                {
                    "iss": issuer,
                    "aud": client_id,
                    "sub": "sso-user-007",
                    "email": "alice.sso@corp.example.com",
                    "preferred_username": "alice_sso",
                    "nonce": issued_nonce.get("nonce", ""),
                    "iat": now,
                    "exp": now + 300,
                },
                private_key,
                algorithm="RS256",
                headers={"kid": "idp-key-1"},
            )
            return httpx.Response(200, json={"id_token": id_token, "token_type": "Bearer"})
        if request.url.path == "/oauth2/jwks":
            return httpx.Response(200, json={"keys": [public_jwk]})
        return httpx.Response(404)

    idp_transport = httpx.MockTransport(_idp_handler)
    real_async_client = httpx.AsyncClient

    def _patched_async_client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        if kwargs.get("transport") is None:
            kwargs["transport"] = idp_transport
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(oidc_service.httpx, "AsyncClient", _patched_async_client)
    monkeypatch.setattr(oidc_service, "validate_outbound_url", lambda url, **_kw: url)
    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: oidc_settings

    try:
        async with real_async_client(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as test_client:
            status_resp = await test_client.get("/api/v1/auth/status")
            assert status_resp.status_code == 200
            assert status_resp.json()["oidc_enabled"] is True
            assert status_resp.json()["oidc_provider_name"] == "Corp SSO"

            auth_resp = await test_client.get("/api/v1/auth/oidc/authorize?redirect=false")
            assert auth_resp.status_code == 200, auth_resp.text
            auth_data = auth_resp.json()
            auth_qs = parse_qs(urlparse(auth_data["authorize_url"]).query)
            assert auth_qs["code_challenge_method"] == ["S256"]
            assert len(auth_qs["code_challenge"][0]) >= 20
            issued_nonce["nonce"] = auth_qs["nonce"][0]
            state_val = auth_qs["state"][0]

            cb_resp = await test_client.get(
                f"/api/v1/auth/oidc/callback?code=auth-code-xyz&state={state_val}",
                follow_redirects=False,
            )
            assert cb_resp.status_code in (302, 307), cb_resp.text
            location = cb_resp.headers["location"]
            parsed_loc = urlparse(location)
            assert parsed_loc.path == "/login"
            assert "oidc_token" not in parsed_loc.query
            oidc_code = parse_qs(parsed_loc.query)["oidc_code"][0]

            exch_resp = await test_client.post(
                "/api/v1/auth/oidc/exchange",
                json={"code": oidc_code},
            )
            assert exch_resp.status_code == 200, exch_resp.text
            oidc_jwt = exch_resp.json()["access_token"]

            # 一次性交换码不可重放
            exch_replay = await test_client.post(
                "/api/v1/auth/oidc/exchange",
                json={"code": oidc_code},
            )
            assert exch_replay.status_code == 401

            me_resp = await test_client.get(
                "/api/v1/auth/me",
                headers={"Authorization": f"Bearer {oidc_jwt}"},
            )
            assert me_resp.status_code == 200, me_resp.text
            assert me_resp.json()["username"] == "alice_sso"

            replay_resp = await test_client.get(
                f"/api/v1/auth/oidc/callback?code=auth-code-xyz&state={state_val}",
                follow_redirects=False,
            )
            assert replay_resp.status_code == 401

        with factory() as verify_db:
            user = verify_db.scalar(select(User).where(User.username == "alice_sso"))
            assert user is not None
            assert user.auth_provider == "oidc"
            assert user.external_subject == "sso-user-007"
    finally:
        app.dependency_overrides.clear()
        get_coordinator(oidc_settings).reset()
        db_engine.dispose()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("overrides", "discovery_doc", "expect_callback"),
    [
        (
            {
                "oidc_discovery_url": "http://169.254.169.254/latest/meta-data/",
                "allow_private_network_urls": True,
            },
            {},
            False,
        ),
        (
            {
                "oidc_discovery_url": "http://127.0.0.1:18090/.well-known/openid-configuration",
                "allow_private_network_urls": False,
                "allowed_target_hosts": "127.0.0.1",
            },
            {
                "issuer": "http://127.0.0.1:18090",
                "authorization_endpoint": "http://127.0.0.1:18090/oauth2/authorize",
                "token_endpoint": "http://10.0.0.1/oauth2/token",
                "jwks_uri": "http://127.0.0.1:18090/oauth2/jwks",
            },
            True,
        ),
        (
            {
                "oidc_discovery_url": "http://127.0.0.1:18090/.well-known/openid-configuration",
                "allow_private_network_urls": True,
            },
            {
                "issuer": "http://127.0.0.1:18090",
                "authorization_endpoint": "http://127.0.0.1:18090/oauth2/authorize",
                "token_endpoint": "http://127.0.0.1:18090/oauth2/token",
                "jwks_uri": "http://169.254.169.254/latest/meta-data/",
            },
            True,
        ),
        (
            {
                "oidc_discovery_url": "http://127.0.0.1:18090/.well-known/openid-configuration",
                "allow_private_network_urls": True,
            },
            {
                "issuer": "http://127.0.0.1:18090",
                "authorization_endpoint": "http://127.0.0.1:18090/oauth2/authorize",
                "token_endpoint": "http://169.254.169.254/latest/meta-data/",
                "jwks_uri": "http://127.0.0.1:18090/oauth2/jwks",
            },
            True,
        ),
        (
            {
                "oidc_discovery_url": "http://127.0.0.1:18090/.well-known/openid-configuration",
                "allow_private_network_urls": False,
                "allowed_target_hosts": "127.0.0.1",
            },
            {
                "issuer": "http://127.0.0.1:18090",
                "authorization_endpoint": "http://127.0.0.1:18090/oauth2/authorize",
                "token_endpoint": "http://127.0.0.1:18090/oauth2/token",
                "jwks_uri": "http://10.0.0.1/oauth2/jwks",
            },
            True,
        ),
    ],
)
async def test_oidc_ssrf_blocks_metadata_and_private_targets(
    overrides: dict[str, Any],
    discovery_doc: dict[str, Any],
    expect_callback: bool,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """不旁路 validate_outbound_url：阻断元数据/私网 OIDC discovery 与 token/JWKS 目标。"""
    oidc_service.clear_oidc_caches()
    outbound_requests: list[str] = []
    client_builds: list[bool] = []
    real_async_client = httpx.AsyncClient

    async def _handler(request: httpx.Request) -> httpx.Response:
        outbound_requests.append(str(request.url))
        return httpx.Response(200, json=discovery_doc)

    def _patched_async_client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        client_builds.append(True)
        if kwargs.get("transport") is None:
            kwargs["transport"] = httpx.MockTransport(_handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(oidc_service.httpx, "AsyncClient", _patched_async_client)
    settings = _make_settings(
        tmp_path,
        oidc_enabled=True,
        oidc_client_id="apipilot-enterprise-web",
        oidc_redirect_uri="http://testserver/api/v1/auth/oidc/callback",
        **overrides,
    )
    get_coordinator(settings).reset()
    db_engine = create_db_engine(settings.database_url)
    init_db(db_engine)
    factory = sessionmaker(
        bind=db_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    with factory() as db:
        ensure_initial_admin(db, settings=settings)

    def _override_db() -> Iterator[Session]:
        session = factory()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: settings

    try:
        async with real_async_client(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as test_client:
            auth_resp = await test_client.get("/api/v1/auth/oidc/authorize")
            if not expect_callback:
                assert auth_resp.status_code == 400, auth_resp.text
                assert "Blocked OIDC" in auth_resp.json()["detail"]
                assert outbound_requests == []
                assert client_builds == []
            else:
                assert auth_resp.status_code == 200, auth_resp.text
                assert outbound_requests == [str(overrides["oidc_discovery_url"])]
                assert len(client_builds) == 1
                outbound_requests.clear()
                client_builds.clear()
                auth_qs = parse_qs(urlparse(auth_resp.json()["authorize_url"]).query)
                state_val = auth_qs["state"][0]
                cb_resp = await test_client.get(
                    f"/api/v1/auth/oidc/callback?code=ssrf-code&state={state_val}",
                    follow_redirects=False,
                )
                assert cb_resp.status_code == 400, cb_resp.text
                assert "Blocked OIDC" in cb_resp.json()["detail"]
                assert outbound_requests == []
                assert client_builds == []
    finally:
        app.dependency_overrides.clear()
        oidc_service.clear_oidc_caches()
        get_coordinator(settings).reset()
        db_engine.dispose()


@pytest.mark.asyncio
async def test_chinese_html_report_with_coverage_and_regression_diff(
    client: httpx.AsyncClient,
    isolated_env: tuple[Settings, sessionmaker[Session], Path],
) -> None:
    """验证 /runs/{rid}/compare 历史回归差异接口与升级版中文交互 HTML 报告。"""
    settings, factory, _tmp = isolated_env
    token = await _login_admin(client, settings)
    headers = {"Authorization": f"Bearer {token}"}

    with factory() as db:
        proj = Project(name="Enterprise Report Project", description="报告验证")
        db.add(proj)
        db.flush()
        ep = ApiEndpoint(
            project_id=proj.id,
            method="GET",
            path="/orders/<script>alert(1)</script>",
            summary="订单查询",
            response_schema={"200": {"description": "OK"}, "404": {"description": "Not Found"}},
        )
        db.add(ep)
        env = Environment(project_id=proj.id, name="prod-sim", base_url="http://localhost:9999")
        db.add(env)
        db.flush()

        cases = [
            TestCase(
                project_id=proj.id,
                endpoint_id=ep.id,
                case_code="C1",
                name="订单正常查询",
                coverage_points=["happy_path:200"],
                review_status="approved",
            ),
            TestCase(
                project_id=proj.id,
                endpoint_id=ep.id,
                case_code="C2",
                name="订单不存在校验",
                coverage_points=["missing_resource:404"],
                review_status="approved",
            ),
            TestCase(
                project_id=proj.id,
                endpoint_id=ep.id,
                case_code="C3",
                name="持续失败用例",
                review_status="approved",
            ),
            TestCase(
                project_id=proj.id,
                endpoint_id=ep.id,
                case_code="C4",
                name="新增用例",
                review_status="approved",
            ),
        ]
        db.add_all(cases)
        db.flush()
        suite = TestSuite(
            project_id=proj.id,
            name="回归核心套件",
            case_ids=[c.id for c in cases],
        )
        db.add(suite)
        db.flush()

        now = datetime.now(UTC).replace(tzinfo=None)
        run1 = TestRun(
            suite_id=suite.id,
            env_id=env.id,
            status="failed",
            total=3,
            passed=1,
            failed=2,
            skipped=0,
            duration_ms=100,
            started_at=now,
            finished_at=now,
        )
        run2 = TestRun(
            suite_id=suite.id,
            env_id=env.id,
            status="failed",
            total=4,
            passed=1,
            failed=2,
            skipped=1,
            duration_ms=145,
            started_at=now,
            finished_at=now,
        )
        db.add_all([run1, run2])
        db.flush()

        db.add_all(
            [
                CaseResult(
                    run_id=run1.id,
                    case_id=cases[0].id,
                    case_name=cases[0].name,
                    status="passed",
                    duration_ms=30,
                ),
                CaseResult(
                    run_id=run1.id,
                    case_id=cases[1].id,
                    case_name=cases[1].name,
                    status="failed",
                    duration_ms=40,
                ),
                CaseResult(
                    run_id=run1.id,
                    case_id=cases[2].id,
                    case_name=cases[2].name,
                    status="error",
                    duration_ms=30,
                ),
                CaseResult(
                    run_id=run2.id,
                    case_id=cases[0].id,
                    case_name=cases[0].name,
                    status="failed",
                    duration_ms=45,
                    ai_diagnosis="上游超时导致状态码非预期",
                    error_msg="<script>alert(1)</script>",
                ),
                CaseResult(
                    run_id=run2.id,
                    case_id=cases[1].id,
                    case_name=cases[1].name,
                    status="passed",
                    duration_ms=35,
                    coverage_points=["missing_resource:404"],
                ),
                CaseResult(
                    run_id=run2.id,
                    case_id=cases[2].id,
                    case_name=cases[2].name,
                    status="failed",
                    duration_ms=40,
                ),
                CaseResult(
                    run_id=run2.id,
                    case_id=cases[3].id,
                    case_name=cases[3].name,
                    status="skipped",
                    duration_ms=0,
                ),
            ]
        )
        db.commit()
        run1_id = run1.id
        run2_id = run2.id

    cmp_resp = await client.get(f"/api/v1/runs/{run2_id}/compare", headers=headers)
    assert cmp_resp.status_code == 200, cmp_resp.text
    cmp_data = cmp_resp.json()
    assert cmp_data["base_run_id"] == run1_id
    assert cmp_data["duration_delta_ms"] == 45
    assert cmp_data["regressed_count"] == 1
    assert cmp_data["fixed_count"] == 1
    assert cmp_data["persistent_failure_count"] == 1
    assert cmp_data["new_case_count"] == 1

    html_resp = await client.get(f"/api/v1/runs/{run2_id}/report/html", headers=headers)
    assert html_resp.status_code == 200
    body = html_resp.text
    assert "ApiPilot 自动化测试报告" in body
    assert "接口覆盖率与七态契约达成度" in body
    assert "历史回归对比" in body
    assert f"基准 Run #{run1_id}" in body
    assert "AI 根因诊断 (AI Root-Cause Diagnosis)" in body
    assert "Skipped (1)" in body
    assert "<script>alert(1)</script>" not in body


def test_cross_dialect_logical_snapshot_backup_and_restore(
    isolated_env: tuple[Settings, sessionmaker[Session], Path],
) -> None:
    """验证跨数据库方言逻辑快照备份、归档校验、dry-run 与全表恢复能力。"""
    settings, factory, tmp_path = isolated_env
    cases_dir = Path(settings.cases_dir)
    cases_dir.mkdir(parents=True, exist_ok=True)
    (cases_dir / "sample.yaml").write_text("case_code: SNAP-1\n", encoding="utf-8")

    with factory() as db:
        proj = Project(name="Snapshot Backup Project", description="跨方言恢复测试")
        db.add(proj)
        db.flush()
        tc = TestCase(project_id=proj.id, case_code="SNAP-1", name="快照用例")
        db.add(tc)
        db.commit()

        record = create_logical_snapshot_backup(db, settings=settings)
        archive_path = tmp_path / "backups" / record.filename
        assert archive_path.is_file()

        verified = verify_backup_archive(archive_path)
        assert verified["ok"] is True
        assert verified["backup_format"] == "logical_snapshot"

        # 清空业务数据并删除用例目录，模拟灾备恢复
        db.query(TestCase).delete()
        db.query(Project).delete()
        db.commit()
        (cases_dir / "sample.yaml").unlink()

        dry = restore_logical_snapshot_backup(db, archive_path, dry_run=True, settings=settings)
        assert dry["dry_run"] is True
        assert db.scalar(select(Project).where(Project.name == "Snapshot Backup Project")) is None

        restored = restore_logical_snapshot_backup(db, archive_path, settings=settings)
        assert restored["restored"] is True
        assert restored["restored_rows"] >= 2
        restored_proj = db.scalar(select(Project).where(Project.name == "Snapshot Backup Project"))
        assert restored_proj is not None
        restored_tc = db.scalar(select(TestCase).where(TestCase.case_code == "SNAP-1"))
        assert restored_tc is not None
        assert (cases_dir / "sample.yaml").is_file()


@pytest.mark.asyncio
async def test_health_ready_redis_probe_and_cluster_metrics(
    client: httpx.AsyncClient,
    isolated_env: tuple[Settings, sessionmaker[Session], Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证 /health/ready Redis 探活降级与 /metrics 集群指标输出。"""
    settings, factory, _tmp = isolated_env
    token = await _login_admin(client, settings)

    # 1. 默认内存模式应返回 mode=in_memory
    ready_mem = await client.get("/health/ready")
    assert ready_mem.status_code == 200
    assert ready_mem.json()["checks"]["redis"] == {"ok": True, "mode": "in_memory"}

    # 2. 插入 pending/running Run 与 draft 用例
    with factory() as db:
        proj = Project(name="Metrics Project")
        db.add(proj)
        db.flush()
        tc = TestCase(project_id=proj.id, name="待审核草稿用例", review_status="draft")
        db.add(tc)
        db.flush()
        suite = TestSuite(project_id=proj.id, name="Metrics Suite", case_ids=[tc.id])
        db.add(suite)
        db.flush()
        db.add_all(
            [
                TestRun(suite_id=suite.id, status="pending"),
                TestRun(suite_id=suite.id, status="running"),
            ]
        )
        db.commit()

    class _FakeCoord:
        mode = "redis"

        def __init__(self, *, ok: bool, workers: int) -> None:
            self._ok = ok
            self._workers = workers

        def ping(self) -> tuple[bool, float | None]:
            return (self._ok, 1.5 if self._ok else None)

        def count_online_workers(self) -> int:
            return self._workers

    redis_settings = settings.model_copy(update={"redis_url": "redis://127.0.0.1:6379/0"})
    app.dependency_overrides[get_settings] = lambda: redis_settings
    monkeypatch.setattr(
        "api_pilot.main.get_coordinator",
        lambda _s=None: _FakeCoord(ok=True, workers=3),
    )

    ready_ok = await client.get("/health/ready")
    assert ready_ok.status_code == 200
    assert ready_ok.json()["checks"]["redis"]["ok"] is True
    assert ready_ok.json()["checks"]["redis"]["mode"] == "redis"

    metrics_resp = await client.get(
        "/metrics",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert metrics_resp.status_code == 200
    assert "apipilot_queued_runs 1" in metrics_resp.text
    assert "apipilot_running_runs 1" in metrics_resp.text
    assert "apipilot_online_workers 3" in metrics_resp.text
    assert "apipilot_draft_cases_total 1" in metrics_resp.text

    # 3. Redis 不可用时 /health/ready 必须降级为 503
    monkeypatch.setattr(
        "api_pilot.main.get_coordinator",
        lambda _s=None: _FakeCoord(ok=False, workers=0),
    )
    ready_down = await client.get("/health/ready")
    assert ready_down.status_code == 503
    assert ready_down.json()["status"] == "degraded"
    assert ready_down.json()["checks"]["redis"]["ok"] is False
