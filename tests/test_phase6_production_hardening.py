"""Phase 6 (T27~T31) production hardening tests: RBAC, encryption, quota, backup, observability."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import tarfile
import threading
import time
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, get_db, init_db
from api_pilot.core.llm_client import LLMClient
from api_pilot.core.migrations import HEAD_MIGRATION_VERSION, MIGRATIONS
from api_pilot.core.redis_coord import reset_coordinator
from api_pilot.core.security import (
    SecretDecryptionError,
    decrypt_secret_value,
    encrypt_secret_value,
)
from api_pilot.main import app
from api_pilot.models import ApiToken, Environment, LLMConfig, LLMUsageLog, Project, TestRun
from api_pilot.services.auth_service import ensure_initial_admin
from api_pilot.services.maintenance_service import create_online_backup
from api_pilot.services.runner_service import _active_runs, _ActiveRunHandle, shutdown_active_runs


def _make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    db_file = tmp_path / "phase6.db"
    base: dict[str, Any] = {
        "database_url": f"sqlite:///{db_file.as_posix()}",
        "runs_dir": str(tmp_path / "runs"),
        "cases_dir": str(tmp_path / "cases"),
        "backups_dir": str(tmp_path / "backups"),
        "llm_mode": "mock",
        "auth_enabled": True,
        "apipilot_secret_key": "test-production-secret-key-at-least-32-bytes-long",
        "rate_limit_login_per_minute": 50,
        "rate_limit_llm_per_minute": 50,
        "llm_daily_token_quota": 0,
    }
    base.update(overrides)
    return Settings(**base)


@pytest.fixture
def isolated_env(tmp_path: Path) -> Iterator[tuple[Settings, sessionmaker[Session], Path]]:
    reset_coordinator()
    settings = _make_settings(tmp_path)
    db_engine = create_db_engine(settings.database_url)
    init_db(db_engine)
    factory = sessionmaker(
        bind=db_engine, autocommit=False, autoflush=False, expire_on_commit=False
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
        yield settings, factory, tmp_path
    finally:
        app.dependency_overrides.clear()
        reset_coordinator()
        db_engine.dispose()


@pytest.fixture
async def auth_client(
    isolated_env: tuple[Settings, sessionmaker[Session], Path],
) -> AsyncIterator[httpx.AsyncClient]:
    _settings, _factory, _tmp = isolated_env
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield client


async def _login(client: httpx.AsyncClient, username: str, password: str) -> str:
    resp = await client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return str(resp.json()["access_token"])


async def test_t27_auth_rbac_project_isolation_api_tokens_and_audit(
    auth_client: httpx.AsyncClient,
    isolated_env: tuple[Settings, sessionmaker[Session], Path],
) -> None:
    """Verify 401 unauthenticated, JWT login, viewer/maintainer/admin RBAC, PAT & audit logs."""
    settings, factory, _tmp = isolated_env

    # 1. Public status reports auth_enabled=True, unauthenticated
    status_resp = await auth_client.get("/api/v1/auth/status")
    assert status_resp.status_code == 200
    assert status_resp.json()["auth_enabled"] is True
    assert status_resp.json()["authenticated"] is False

    # 2. Protected routes reject unauthenticated requests with 401
    for path in ("/api/v1/projects", "/api/v1/llm-configs", "/api/v1/admin/backups"):
        r = await auth_client.get(path)
        assert r.status_code == 401, f"Expected 401 for {path}, got {r.status_code}"

    # 3. Superadmin logs in
    admin_token = await _login(
        auth_client,
        settings.initial_admin_username,
        settings.initial_admin_password,
    )
    admin_hdr = {"Authorization": f"Bearer {admin_token}"}
    me_resp = await auth_client.get("/api/v1/auth/me", headers=admin_hdr)
    assert me_resp.status_code == 200
    assert me_resp.json()["is_superadmin"] is True

    # 4. Superadmin creates viewer, maintainer, and outsider accounts
    for uname in ("viewer_u", "maint_u", "outsider_u"):
        u_resp = await auth_client.post(
            "/api/v1/users",
            headers=admin_hdr,
            json={"username": uname, "password": "Password123!", "is_superadmin": False},
        )
        assert u_resp.status_code == 201, u_resp.text

    viewer_hdr = {
        "Authorization": f"Bearer {await _login(auth_client, 'viewer_u', 'Password123!')}"
    }
    maint_hdr = {"Authorization": f"Bearer {await _login(auth_client, 'maint_u', 'Password123!')}"}
    outsider_hdr = {
        "Authorization": f"Bearer {await _login(auth_client, 'outsider_u', 'Password123!')}"
    }

    # 5. Superadmin creates Project A and Project B; assigns viewer_u and maint_u to Project A
    p_a = (
        await auth_client.post("/api/v1/projects", headers=admin_hdr, json={"name": "Project A"})
    ).json()["id"]
    p_b = (
        await auth_client.post("/api/v1/projects", headers=admin_hdr, json={"name": "Project B"})
    ).json()["id"]

    assert (
        await auth_client.post(
            f"/api/v1/projects/{p_a}/members",
            headers=admin_hdr,
            json={"username": "viewer_u", "role": "viewer"},
        )
    ).status_code == 201
    assert (
        await auth_client.post(
            f"/api/v1/projects/{p_a}/members",
            headers=admin_hdr,
            json={"username": "maint_u", "role": "maintainer"},
        )
    ).status_code == 201

    # 6. Project visibility & cross-project isolation
    assert [
        p["id"] for p in (await auth_client.get("/api/v1/projects", headers=outsider_hdr)).json()
    ] == []
    assert (
        await auth_client.get(f"/api/v1/projects/{p_a}", headers=outsider_hdr)
    ).status_code == 403
    assert [
        p["id"] for p in (await auth_client.get("/api/v1/projects", headers=viewer_hdr)).json()
    ] == [p_a]
    assert (await auth_client.get(f"/api/v1/projects/{p_b}", headers=viewer_hdr)).status_code == 403

    # 7. Viewer can read Project A but cannot mutate (403)
    assert (
        await auth_client.get(f"/api/v1/projects/{p_a}/cases", headers=viewer_hdr)
    ).status_code == 200
    assert (
        await auth_client.post(
            f"/api/v1/projects/{p_a}/environments",
            headers=viewer_hdr,
            json={"name": "dev", "base_url": "http://127.0.0.1:9999"},
        )
    ).status_code == 403
    assert (
        await auth_client.post(
            f"/api/v1/projects/{p_a}/cases",
            headers=viewer_hdr,
            json={
                "name": "Viewer Case",
                "case_type": "positive",
                "request": {"method": "GET", "path": "/health"},
                "assertions": [{"type": "status_code", "expected": 200}],
            },
        )
    ).status_code == 403

    # 8. Maintainer can mutate Project A resources, but cannot manage members or delete project
    env_resp = await auth_client.post(
        f"/api/v1/projects/{p_a}/environments",
        headers=maint_hdr,
        json={"name": "staging", "base_url": "http://127.0.0.1:9999"},
    )
    assert env_resp.status_code == 201
    env_id = env_resp.json()["id"]

    case_resp = await auth_client.post(
        f"/api/v1/projects/{p_a}/cases",
        headers=maint_hdr,
        json={
            "name": "Maintainer Case",
            "case_type": "positive",
            "request": {"method": "GET", "path": "/health"},
            "assertions": [{"type": "status_code", "expected": 200}],
        },
    )
    assert case_resp.status_code == 201
    case_id = case_resp.json()["id"]

    suite_resp = await auth_client.post(
        f"/api/v1/projects/{p_a}/suites",
        headers=maint_hdr,
        json={"name": "CI Suite", "case_ids": [case_id]},
    )
    assert suite_resp.status_code == 201
    suite_id = suite_resp.json()["id"]

    assert (
        await auth_client.delete(f"/api/v1/projects/{p_a}", headers=maint_hdr)
    ).status_code == 403
    assert (await auth_client.get("/api/v1/users", headers=maint_hdr)).status_code == 403
    assert (await auth_client.get("/api/v1/admin/backups", headers=maint_hdr)).status_code == 403

    # 9. Issue a Project-A scoped CI API Token and verify cross-project isolation + webhook trigger
    tok_resp = await auth_client.post(
        f"/api/v1/projects/{p_a}/tokens",
        headers=admin_hdr,
        json={"name": "GitHub Actions CI", "role": "maintainer", "expires_in_days": 30},
    )
    assert tok_resp.status_code == 201
    tok_data = tok_resp.json()
    raw_pat = tok_data["raw_token"]
    assert raw_pat.startswith("ap_live_")

    # Verify DB stores only SHA-256 hash, never raw token
    with factory() as db:
        db_tok = db.get(ApiToken, tok_data["id"])
        assert db_tok is not None
        assert db_tok.token_hash != raw_pat
        assert len(db_tok.token_hash) == 64

    pat_hdr = {"Authorization": f"Bearer {raw_pat}"}
    assert (
        await auth_client.get(f"/api/v1/projects/{p_a}/suites", headers=pat_hdr)
    ).status_code == 200
    assert (
        await auth_client.get(f"/api/v1/projects/{p_b}/suites", headers=pat_hdr)
    ).status_code == 403

    # Trigger webhook using PAT (wait=False returns 202)
    wh_resp = await auth_client.post(
        "/api/v1/webhooks/trigger",
        headers=pat_hdr,
        json={"suite_id": suite_id, "env_id": env_id, "wait": False},
    )
    assert wh_resp.status_code == 202, wh_resp.text

    # Revoke PAT -> immediate 401
    rev_resp = await auth_client.delete(
        f"/api/v1/projects/{p_a}/tokens/{tok_data['id']}",
        headers=admin_hdr,
    )
    assert rev_resp.status_code == 200
    assert (
        await auth_client.get(f"/api/v1/projects/{p_a}/suites", headers=pat_hdr)
    ).status_code == 401

    # 10. Audit logs capture key actions with real actor username & request_id
    audit_resp = await auth_client.get(f"/api/v1/projects/{p_a}/audit-logs", headers=viewer_hdr)
    assert audit_resp.status_code == 200
    actions = {item["action"] for item in audit_resp.json()}
    assert {
        "project.create",
        "project.member.upsert",
        "environment.create",
        "api_token.create",
        "api_token.revoke",
        "webhook.trigger",
    } <= actions
    assert all(item["request_id"] for item in audit_resp.json())

    # 11. Change password works and invalidates old password
    cp_resp = await auth_client.post(
        "/api/v1/auth/change-password",
        headers=viewer_hdr,
        json={"current_password": "Password123!", "new_password": "NewPassword456!"},
    )
    assert cp_resp.status_code == 200
    old_login = await auth_client.post(
        "/api/v1/auth/login",
        json={"username": "viewer_u", "password": "Password123!"},
    )
    assert old_login.status_code == 401
    new_tok = await _login(auth_client, "viewer_u", "NewPassword456!")
    assert new_tok


async def test_t28_encryption_at_rest_secret_vars_sanitization_and_rate_limit(
    auth_client: httpx.AsyncClient,
    isolated_env: tuple[Settings, sessionmaker[Session], Path],
) -> None:
    """Verify enc:v1 AEAD encryption, secret_vars isolation, input.json wipe & login rate limit."""
    settings, factory, tmp_path = isolated_env

    # 1. AEAD tamper detection unit test
    ct = encrypt_secret_value("my-secret-value", secret_key=settings.apipilot_secret_key)
    assert ct.startswith(("enc:v1:", "enc:v2:"))
    assert (
        decrypt_secret_value(ct, secret_key=settings.apipilot_secret_key, strict=True)
        == "my-secret-value"
    )
    tampered = ct[:-2] + ("AA" if ct[-2:] != "AA" else "BB")
    with pytest.raises(SecretDecryptionError):
        decrypt_secret_value(tampered, secret_key=settings.apipilot_secret_key, strict=True)

    admin_token = await _login(
        auth_client,
        settings.initial_admin_username,
        settings.initial_admin_password,
    )
    admin_hdr = {"Authorization": f"Bearer {admin_token}"}

    # 2. LLMConfig api_key stored encrypted at rest
    cfg_resp = await auth_client.post(
        "/api/v1/llm-configs",
        headers=admin_hdr,
        json={
            "name": "Prod DeepSeek",
            "provider": "deepseek",
            "base_url": "https://api.deepseek.com/v1",
            "api_key": "sk-live-supersecret-9876",
            "model": "deepseek-chat",
            "is_default": True,
        },
    )
    assert cfg_resp.status_code == 201
    cfg_id = cfg_resp.json()["id"]
    assert cfg_resp.json()["api_key_masked"] == "sk-****9876"
    with factory() as db:
        row = db.get(LLMConfig, cfg_id)
        assert row is not None
        assert row.api_key.startswith(("enc:v1:", "enc:v2:"))
        assert "supersecret" not in row.api_key
        assert row.decrypted_api_key == "sk-live-supersecret-9876"

    # 3. Start tiny local HTTP server that echoes X-Api-Secret header validation
    secret_val = "top-secret-token-xyz-999"

    class _EchoHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            got = self.headers.get("X-Api-Secret", "")
            code = 200 if got == secret_val else 403
            body = json.dumps({"ok": code == 200}).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return None

    server = HTTPServer(("127.0.0.1", 0), _EchoHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        pid = (
            await auth_client.post(
                "/api/v1/projects", headers=admin_hdr, json={"name": "SecretProj"}
            )
        ).json()["id"]

        env_resp = await auth_client.post(
            f"/api/v1/projects/{pid}/environments",
            headers=admin_hdr,
            json={
                "name": "local",
                "base_url": f"http://127.0.0.1:{port}",
                "global_vars": {"public_flag": "yes"},
                "secret_vars": {"API_SECRET": secret_val},
            },
        )
        assert env_resp.status_code == 201
        env_data = env_resp.json()
        env_id = env_data["id"]
        assert env_data["secret_keys"] == ["API_SECRET"]
        assert secret_val not in json.dumps(env_data)

        # Verify DB stores ciphertext & environments.yaml on disk has NO plaintext secret
        with factory() as db:
            env_row = db.get(Environment, env_id)
            assert env_row is not None
            assert env_row.secret_vars["API_SECRET"].startswith(("enc:v1:", "enc:v2:"))
            assert env_row.decrypted_secret_vars["API_SECRET"] == secret_val

        env_yaml = (tmp_path / "cases" / f"project_{pid}" / "environments.yaml").read_text(
            encoding="utf-8"
        )
        assert secret_val not in env_yaml
        assert "API_SECRET" in env_yaml

        # Run case using {{API_SECRET}} in header, verify pass & input.json sanitization
        case_id = (
            await auth_client.post(
                f"/api/v1/projects/{pid}/cases",
                headers=admin_hdr,
                json={
                    "name": "Secret Header Check",
                    "case_type": "positive",
                    "request": {
                        "method": "GET",
                        "path": "/check",
                        "headers": {"X-Api-Secret": "{{API_SECRET}}"},
                    },
                    "assertions": [{"type": "status_code", "expected": 200}],
                },
            )
        ).json()["id"]
        suite_id = (
            await auth_client.post(
                f"/api/v1/projects/{pid}/suites",
                headers=admin_hdr,
                json={"name": "Secret Suite", "case_ids": [case_id]},
            )
        ).json()["id"]

        run_id = (
            await auth_client.post(
                f"/api/v1/suites/{suite_id}/run",
                headers=admin_hdr,
                json={"env_id": env_id},
            )
        ).json()["run_id"]

        # Poll until run finishes
        detail: dict[str, Any] = {}
        for _ in range(80):
            r = await auth_client.get(f"/api/v1/runs/{run_id}", headers=admin_hdr)
            detail = r.json()
            if detail["status"] in {"completed", "failed", "cancelled"}:
                break
            await asyncio.sleep(0.15)
        assert detail["status"] == "completed"
        assert detail["passed"] == 1
        # Verify actual_request does not leak plaintext secret
        assert secret_val not in json.dumps(detail)

        # Verify runs/{run_id}/input.json was sanitized after execution
        input_json_text = (tmp_path / "runs" / str(run_id) / "input.json").read_text(
            encoding="utf-8"
        )
        assert secret_val not in input_json_text
        input_parsed = json.loads(input_json_text)
        assert input_parsed["global_vars"]["API_SECRET"] == "***"
        assert input_parsed["sensitive_values"] == []
    finally:
        server.shutdown()
        server.server_close()

    # 4. Login sliding-window rate limiter enforces 429
    reset_coordinator()
    low_limit_settings = _make_settings(tmp_path, rate_limit_login_per_minute=2)
    app.dependency_overrides[get_settings] = lambda: low_limit_settings
    for _ in range(2):
        r = await auth_client.post(
            "/api/v1/auth/login",
            json={"username": "baduser", "password": "wrong"},
        )
        assert r.status_code == 401
    limited = await auth_client.post(
        "/api/v1/auth/login",
        json={"username": "baduser", "password": "wrong"},
    )
    assert limited.status_code == 429


async def test_t29_llm_retry_usage_ledger_and_daily_quota(
    auth_client: httpx.AsyncClient,
    isolated_env: tuple[Settings, sessionmaker[Session], Path],
) -> None:
    """Verify LLM exponential backoff retry, usage ledger persistence, and daily quota 429."""
    settings, factory, tmp_path = isolated_env

    # 1. Unit test exponential backoff retry in openai_compatible mode
    attempts = {"count": 0}

    class _FlakyCompletions:
        async def create(self, **_kwargs: Any) -> Any:
            attempts["count"] += 1
            if attempts["count"] < 3:
                raise RuntimeError("transient upstream 503")
            return SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(content='{"ok": true}'))],
                usage=SimpleNamespace(prompt_tokens=120, completion_tokens=45, total_tokens=165),
            )

    flaky_settings = _make_settings(
        tmp_path,
        llm_mode="openai_compatible",
        llm_max_retries=2,
        llm_retry_backoff_ms=10,
    )
    client = LLMClient(
        settings=flaky_settings,
        client_factory=lambda _cfg: SimpleNamespace(
            chat=SimpleNamespace(completions=_FlakyCompletions())
        ),
    )
    with factory() as db:
        proj = Project(name="QuotaProj")
        db.add(proj)
        db.commit()
        db.refresh(proj)
        res = await client.chat_completion(
            db,
            [{"role": "user", "content": "hello"}],
            operation_type="generate_cases",
            project_id=proj.id,
        )
        assert attempts["count"] == 3
        assert res.total_tokens == 165
        logs = list(db.scalars(select(LLMUsageLog).where(LLMUsageLog.project_id == proj.id)).all())
        assert len(logs) == 1
        assert logs[0].total_tokens == 165
        assert logs[0].operation_type == "generate_cases"
        proj_id = proj.id

    # 2. Query GET /api/v1/projects/{pid}/llm-usage
    admin_token = await _login(
        auth_client,
        settings.initial_admin_username,
        settings.initial_admin_password,
    )
    admin_hdr = {"Authorization": f"Bearer {admin_token}"}
    usage_resp = await auth_client.get(
        f"/api/v1/projects/{proj_id}/llm-usage",
        headers=admin_hdr,
    )
    assert usage_resp.status_code == 200
    usage_data = usage_resp.json()
    assert usage_data["total_calls"] == 1
    assert usage_data["total_tokens"] == 165
    assert usage_data["today_tokens"] == 165

    # 3. Enforce LLM_DAILY_TOKEN_QUOTA -> HTTP 429 when exceeded
    quota_settings = _make_settings(tmp_path, llm_daily_token_quota=100)
    app.dependency_overrides[get_settings] = lambda: quota_settings
    spec_bytes = json.dumps(
        {
            "openapi": "3.0.3",
            "info": {"title": "Tiny", "version": "1.0.0"},
            "paths": {
                "/ping": {
                    "get": {
                        "summary": "Ping",
                        "responses": {"200": {"description": "OK"}},
                    }
                }
            },
        }
    ).encode("utf-8")
    imp = await auth_client.post(
        f"/api/v1/projects/{proj_id}/openapi/import",
        headers=admin_hdr,
        files={"file": ("openapi.json", spec_bytes, "application/json")},
    )
    assert imp.status_code == 200
    eid = imp.json()["endpoints"][0]["id"]

    gen_resp = await auth_client.post(
        f"/api/v1/endpoints/{eid}/generate-cases",
        headers=admin_hdr,
        json={"save": False},
    )
    assert gen_resp.status_code == 429


async def test_t30_migrations_retention_cleanup_and_online_backup(
    auth_client: httpx.AsyncClient,
    isolated_env: tuple[Settings, sessionmaker[Session], Path],
) -> None:
    """Verify V006 migrations, retention cleanup, and restorable SQLite online hot backup."""
    settings, factory, tmp_path = isolated_env
    admin_token = await _login(
        auth_client,
        settings.initial_admin_username,
        settings.initial_admin_password,
    )
    admin_hdr = {"Authorization": f"Bearer {admin_token}"}

    # 1. Migration status reports V010 up to date
    mig_resp = await auth_client.get("/api/v1/admin/migrations", headers=admin_hdr)
    assert mig_resp.status_code == 200
    mig = mig_resp.json()
    assert mig["head_version"] == HEAD_MIGRATION_VERSION
    assert mig["current_version"] == HEAD_MIGRATION_VERSION
    assert mig["up_to_date"] is True
    assert mig["applied_count"] == len(MIGRATIONS)

    # 2. Seed old run + 4 recent runs + 1 running run + corresponding runs/{rid} directories
    pid = (
        await auth_client.post("/api/v1/projects", headers=admin_hdr, json={"name": "OpsProj"})
    ).json()["id"]
    cid = (
        await auth_client.post(
            f"/api/v1/projects/{pid}/cases",
            headers=admin_hdr,
            json={
                "name": "Ops Case",
                "case_type": "positive",
                "request": {"method": "GET", "path": "/ok"},
                "assertions": [{"type": "status_code", "expected": 200}],
            },
        )
    ).json()["id"]
    sid = (
        await auth_client.post(
            f"/api/v1/projects/{pid}/suites",
            headers=admin_hdr,
            json={"name": "Ops Suite", "case_ids": [cid]},
        )
    ).json()["id"]

    runs_dir = Path(settings.runs_dir)
    runs_dir.mkdir(parents=True, exist_ok=True)
    now_utc = datetime.now(UTC)

    with factory() as db:
        expired_run = TestRun(
            suite_id=sid,
            status="completed",
            total=1,
            passed=1,
            failed=0,
            started_at=now_utc - timedelta(days=45),
            finished_at=now_utc - timedelta(days=45),
        )
        recent_runs = [
            TestRun(
                suite_id=sid,
                status="completed",
                total=1,
                passed=1,
                failed=0,
                started_at=now_utc - timedelta(hours=idx + 1),
                finished_at=now_utc - timedelta(hours=idx + 1),
            )
            for idx in range(4)
        ]
        active_run = TestRun(
            suite_id=sid,
            status="running",
            total=1,
            passed=0,
            failed=0,
            started_at=now_utc - timedelta(days=60),
        )
        db.add_all([expired_run, *recent_runs, active_run])
        db.commit()
        for r in [expired_run, *recent_runs, active_run]:
            db.refresh(r)
            d = runs_dir / str(r.id)
            d.mkdir(parents=True, exist_ok=True)
            (d / "result.json").write_text("{}", encoding="utf-8")
        expired_id = expired_run.id
        active_id = active_run.id

    cleanup_resp = await auth_client.post(
        "/api/v1/admin/retention/cleanup",
        headers=admin_hdr,
        json={"max_days": 30, "max_runs_per_suite": 2},
    )
    assert cleanup_resp.status_code == 200
    c_data = cleanup_resp.json()
    # 1 expired + 2 overflow = 3 deleted; 2 newest completed + 1 active running kept
    assert c_data["deleted_runs"] == 3
    assert c_data["deleted_run_dirs"] == 3
    assert not (runs_dir / str(expired_id)).exists()
    assert (runs_dir / str(active_id)).exists()

    with factory() as db:
        remaining = list(db.scalars(select(TestRun)).all())
        assert len(remaining) == 3
        assert any(r.id == active_id and r.status == "running" for r in remaining)

    # 3. Online SQLite hot backup via API & verify archive can be extracted and queried
    bak_resp = await auth_client.post("/api/v1/admin/backups", headers=admin_hdr)
    assert bak_resp.status_code == 201
    bak_filename = bak_resp.json()["filename"]
    assert bak_filename.endswith(".tar.gz")

    list_resp = await auth_client.get("/api/v1/admin/backups", headers=admin_hdr)
    assert list_resp.status_code == 200
    assert any(item["filename"] == bak_filename for item in list_resp.json())

    dl_resp = await auth_client.get(f"/api/v1/admin/backups/{bak_filename}", headers=admin_hdr)
    assert dl_resp.status_code == 200
    assert len(dl_resp.content) > 100

    # Path traversal blocked
    bad_dl = await auth_client.get("/api/v1/admin/backups/..%2Fphase6.db", headers=admin_hdr)
    assert bad_dl.status_code in {400, 404}

    # Verify backup archive integrity by opening restored SQLite file independently
    archive_path = Path(settings.backups_dir) / bak_filename
    extract_dir = tmp_path / "restored"
    extract_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, "r:gz") as tar:
        names = tar.getnames()
        assert "api_pilot.db" in names
        assert "manifest.json" in names
        tar.extract("api_pilot.db", path=extract_dir, filter="data")

    restored_conn = sqlite3.connect(str(extract_dir / "api_pilot.db"))
    try:
        proj_names = [
            row[0] for row in restored_conn.execute("SELECT name FROM projects").fetchall()
        ]
        assert "OpsProj" in proj_names
    finally:
        restored_conn.close()

    # Verify backup rotation keep_count works
    for _ in range(3):
        time.sleep(0.02)
        create_online_backup(settings=settings, keep_count=2)
    assert len(list(Path(settings.backups_dir).glob("apipilot-backup-*.tar.gz"))) == 2


async def test_t31_observability_readiness_metrics_and_graceful_shutdown(
    auth_client: httpx.AsyncClient,
    isolated_env: tuple[Settings, sessionmaker[Session], Path],
) -> None:
    """Verify X-Request-ID, /health/ready, /metrics Prometheus output, and shutdown_active_runs."""
    settings, _factory, _tmp = isolated_env
    resp = await auth_client.get("/health", headers={"X-Request-ID": "req-trace-123"})
    assert resp.status_code == 200
    assert resp.headers.get("X-Request-ID") == "req-trace-123"

    ready = await auth_client.get("/health/ready")
    assert ready.status_code == 200
    r_data = ready.json()
    assert r_data["status"] == "ready"
    assert r_data["checks"]["database"]["ok"] is True
    assert r_data["checks"]["database"]["migration_version"] == HEAD_MIGRATION_VERSION
    assert "X-Request-ID" in ready.headers

    unauth_metrics = await auth_client.get("/metrics")
    assert unauth_metrics.status_code == 401

    admin_token = await _login(
        auth_client,
        settings.initial_admin_username,
        settings.initial_admin_password,
    )
    metrics = await auth_client.get(
        "/metrics",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert metrics.status_code == 200
    assert "apipilot_http_requests_total" in metrics.text
    assert "apipilot_active_runs" in metrics.text
    assert "apipilot_llm_tokens_total" in metrics.text

    # Verify shutdown_active_runs cancels registered active handles cleanly
    fake_handle = _ActiveRunHandle(run_id=999999)
    _active_runs[999999] = fake_handle
    try:
        terminated = await shutdown_active_runs(timeout_seconds=0.1)
        assert terminated >= 1
        assert fake_handle.cancel_requested is True
    finally:
        _active_runs.pop(999999, None)
