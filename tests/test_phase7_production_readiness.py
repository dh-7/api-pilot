"""Phase 7 (T33 ~ T37) production readiness tests: SSRF, isolation, JWT revocation,
AES-256-GCM rotation, backup verification & restore, pagination, indexes & LLM retries.
"""

from __future__ import annotations

import io
import json
import sqlite3
import tarfile
import threading
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi import Request
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.cli import EXIT_SUCCESS
from api_pilot.cli import main as cli_main
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, get_db, init_db
from api_pilot.core.llm_client import LLMClient, LLMInvocationError
from api_pilot.core.observability import metrics_registry
from api_pilot.core.redis_coord import reset_coordinator
from api_pilot.core.security import (
    decrypt_secret_value,
    encrypt_secret_value,
    encrypt_secret_value_v1,
)
from api_pilot.engine.test_executor import execute_run
from api_pilot.main import app, validate_production_baseline
from api_pilot.models import AuditLog, Environment, LLMConfig, LLMUsageLog
from api_pilot.services.auth_service import ensure_initial_admin, get_client_ip
from api_pilot.services.maintenance_service import (
    create_online_backup,
    restore_from_backup,
    rotate_encrypted_secrets,
    verify_backup_archive,
)
from api_pilot.services.runner_service import _build_subprocess_env, recover_interrupted_runs
from api_pilot.services.scheduler_service import MaintenanceTicker


def _make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    db_file = tmp_path / "phase7.db"
    base: dict[str, Any] = {
        "database_url": f"sqlite:///{db_file.as_posix()}",
        "runs_dir": str(tmp_path / "runs"),
        "cases_dir": str(tmp_path / "cases"),
        "backups_dir": str(tmp_path / "backups"),
        "llm_mode": "mock",
        "auth_enabled": True,
        "apipilot_secret_key": "phase7-jwt-signing-secret-key-at-least-32-bytes",
        "apipilot_encryption_key": "phase7-aes-encryption-secret-key-at-least-32-bytes",
        "metrics_auth_token": "phase7-metrics-token-secret",
        "rate_limit_login_per_minute": 50,
        "rate_limit_llm_per_minute": 50,
        "llm_daily_token_quota": 0,
    }
    base.update(overrides)
    return Settings(**base)


@pytest.fixture
def p7_env(tmp_path: Path) -> Iterator[tuple[Settings, sessionmaker[Session], Path]]:
    reset_coordinator()
    metrics_registry.reset()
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
        metrics_registry.reset()
        db_engine.dispose()


@pytest.fixture
async def p7_client(
    p7_env: tuple[Settings, sessionmaker[Session], Path],
) -> AsyncIterator[httpx.AsyncClient]:
    _settings, _factory, _tmp = p7_env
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


async def test_t33_executor_ssrf_allowlist_response_limit_and_subprocess_isolation(
    p7_client: httpx.AsyncClient,
    p7_env: tuple[Settings, sessionmaker[Session], Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify T33: executor SSRF guard, allowlist, bounded body, env allowlist, stale wipe."""
    settings, factory, tmp_path = p7_env

    # 1. Start tiny local HTTP server for allowlist & large response checks
    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/huge":
                body = b"X" * 8192
            else:
                body = b'{"ok": true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return None

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        # 1a. Executor blocks private 127.0.0.1 & metadata when allow_private_network_urls=False
        blocked_res = execute_run(
            {
                "run_id": 1,
                "base_url": f"http://127.0.0.1:{port}",
                "allow_private_network_urls": False,
                "cases": [
                    {
                        "case_id": 1,
                        "name": "Local Blocked",
                        "request": {"method": "GET", "path": "/ok"},
                        "assertions": [{"type": "status_code", "expected": 200}],
                    },
                    {
                        "case_id": 2,
                        "name": "Metadata Blocked",
                        "request": {
                            "method": "GET",
                            "path": "http://169.254.169.254/latest/meta-data/",
                        },
                        "assertions": [{"type": "status_code", "expected": 200}],
                    },
                ],
            }
        )
        assert blocked_res["failed"] == 2
        assert "blocked" in (blocked_res["case_results"][0]["error_msg"] or "").lower()
        assert "blocked" in (blocked_res["case_results"][1]["error_msg"] or "").lower()

        # 1b. allowed_target_hosts allows 127.0.0.1, yet still blocks cloud metadata
        allowlisted_res = execute_run(
            {
                "run_id": 2,
                "base_url": f"http://127.0.0.1:{port}",
                "allow_private_network_urls": False,
                "allowed_target_hosts": ["127.0.0.1"],
                "cases": [
                    {
                        "case_id": 1,
                        "name": "Local Allowlisted",
                        "request": {"method": "GET", "path": "/ok"},
                        "assertions": [{"type": "status_code", "expected": 200}],
                    },
                    {
                        "case_id": 2,
                        "name": "Metadata Still Blocked",
                        "request": {
                            "method": "GET",
                            "path": "http://169.254.169.254/latest/meta-data/",
                        },
                        "assertions": [{"type": "status_code", "expected": 200}],
                    },
                ],
            }
        )
        assert allowlisted_res["passed"] == 1
        assert allowlisted_res["failed"] == 1

        # 1c. Response exceeding max_response_bytes is rejected cleanly without OOM
        oversize_res = execute_run(
            {
                "run_id": 3,
                "base_url": f"http://127.0.0.1:{port}",
                "max_response_bytes": 2048,
                "cases": [
                    {
                        "case_id": 3,
                        "name": "Oversize Response",
                        "request": {"method": "GET", "path": "/huge"},
                        "assertions": [{"type": "status_code", "expected": 200}],
                    }
                ],
            }
        )
        assert oversize_res["failed"] == 1
        assert "exceeded maximum allowed size" in (
            oversize_res["case_results"][0]["error_msg"] or ""
        )
    finally:
        server.shutdown()
        server.server_close()

    # 2. API entrypoints block metadata environment base_url & private LLM base_url
    admin_tok = await _login(
        p7_client, settings.initial_admin_username, settings.initial_admin_password
    )
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
    pid = (
        await p7_client.post("/api/v1/projects", headers=admin_hdr, json={"name": "SSRFProj"})
    ).json()["id"]

    bad_env = await p7_client.post(
        f"/api/v1/projects/{pid}/environments",
        headers=admin_hdr,
        json={"name": "meta", "base_url": "http://169.254.169.254/latest"},
    )
    assert bad_env.status_code == 400

    strict_settings = _make_settings(tmp_path, allow_private_network_urls=False)
    app.dependency_overrides[get_settings] = lambda: strict_settings
    bad_llm = await p7_client.post(
        "/api/v1/llm-configs",
        headers=admin_hdr,
        json={
            "name": "LocalLLM",
            "provider": "ollama",
            "base_url": "http://127.0.0.1:11434/v1",
            "api_key": "sk-local-1234",
            "model": "qwen",
        },
    )
    assert bad_llm.status_code == 400

    # 3. Subprocess env allowlist strips master secrets from child process environment
    monkeypatch.setenv("APIPILOT_SECRET_KEY", "super-secret-master-key")
    monkeypatch.setenv("LLM_API_KEY", "sk-real-secret")
    monkeypatch.setenv("WEBHOOK_SECRET", "wh-secret")
    child_env = _build_subprocess_env(tmp_path / "in.json", tmp_path / "out.json")
    assert "APIPILOT_SECRET_KEY" not in child_env
    assert "LLM_API_KEY" not in child_env
    assert "WEBHOOK_SECRET" not in child_env
    assert child_env["APIPILOT_RUN_INPUT"].endswith("in.json")

    # 4. Startup recovery wipes leftover plaintext secret_vars from crashed run input.json
    crashed_run_dir = Path(settings.runs_dir) / "888"
    crashed_run_dir.mkdir(parents=True, exist_ok=True)
    stale_input = crashed_run_dir / "input.json"
    stale_input.write_text(
        json.dumps(
            {
                "run_id": 888,
                "secret_keys": ["API_TOKEN"],
                "sensitive_values": ["raw-secret-abc"],
                "global_vars": {"API_TOKEN": "raw-secret-abc", "public": "1"},
            }
        ),
        encoding="utf-8",
    )
    recover_interrupted_runs(factory, runs_dir=Path(settings.runs_dir))
    cleaned_data = json.loads(stale_input.read_text(encoding="utf-8"))
    assert cleaned_data["sensitive_values"] == []
    assert cleaned_data["global_vars"]["API_TOKEN"] == "***"
    assert cleaned_data["global_vars"]["public"] == "1"


async def test_t34_fail_fast_jwt_revocation_trusted_proxy_and_security_headers(
    p7_client: httpx.AsyncClient,
    p7_env: tuple[Settings, sessionmaker[Session], Path],
) -> None:
    """Verify T34: prod Fail-Fast, JWT token_version revocation, proxy trust & headers."""
    settings, _factory, tmp_path = p7_env

    # 1. Production Fail-Fast checks
    with pytest.raises(RuntimeError, match="APIPILOT_SECRET_KEY"):
        validate_production_baseline(
            _make_settings(tmp_path, app_env="prod", apipilot_secret_key="short"),
            db_has_superadmin=True,
        )
    with pytest.raises(RuntimeError, match="AUTH_ENABLED"):
        validate_production_baseline(
            _make_settings(tmp_path, app_env="prod", auth_enabled=False),
            db_has_superadmin=True,
        )
    with pytest.raises(RuntimeError, match="INITIAL_ADMIN_PASSWORD"):
        validate_production_baseline(
            _make_settings(tmp_path, app_env="prod", initial_admin_password="Admin@123456"),
            db_has_superadmin=False,
        )

    # 2. Security headers & hidden docs in prod
    prod_settings = _make_settings(tmp_path, app_env="prod", disable_docs_in_prod=True)
    app.dependency_overrides[get_settings] = lambda: prod_settings
    health_resp = await p7_client.get("/health")
    assert health_resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert health_resp.headers.get("X-Frame-Options") == "DENY"
    assert (await p7_client.get("/docs")).status_code == 404
    assert (await p7_client.get("/openapi.json")).status_code == 404

    app.dependency_overrides[get_settings] = lambda: settings

    # 3. Change password revokes old JWT and issues fresh working token
    admin_tok = await _login(
        p7_client, settings.initial_admin_username, settings.initial_admin_password
    )
    await p7_client.post(
        "/api/v1/users",
        headers={"Authorization": f"Bearer {admin_tok}"},
        json={"username": "bob", "password": "BobPassword123!"},
    )
    bob_tok1 = await _login(p7_client, "bob", "BobPassword123!")
    assert (
        await p7_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {bob_tok1}"})
    ).status_code == 200

    cp_resp = await p7_client.post(
        "/api/v1/auth/change-password",
        headers={"Authorization": f"Bearer {bob_tok1}"},
        json={"current_password": "BobPassword123!", "new_password": "BobPassword456!"},
    )
    assert cp_resp.status_code == 200
    bob_tok2 = cp_resp.json()["access_token"]
    assert bob_tok2 and bob_tok2 != bob_tok1

    # Old JWT immediately rejected
    old_me = await p7_client.get(
        "/api/v1/auth/me", headers={"Authorization": f"Bearer {bob_tok1}"}
    )
    assert old_me.status_code == 401

    # Fresh token works, then logout revokes it immediately
    assert (
        await p7_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {bob_tok2}"})
    ).status_code == 200
    lo_resp = await p7_client.post(
        "/api/v1/auth/logout", headers={"Authorization": f"Bearer {bob_tok2}"}
    )
    assert lo_resp.status_code == 200
    assert (
        await p7_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {bob_tok2}"})
    ).status_code == 401

    # 4. Untrusted X-Forwarded-For spoofing cannot bypass login rate limit
    fake_req = Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/v1/auth/login",
            "headers": [(b"x-forwarded-for", b"1.2.3.4")],
            "client": ("198.51.100.7", 12345),
        }
    )
    assert get_client_ip(fake_req, trusted_proxies=()) == "198.51.100.7"
    assert get_client_ip(fake_req, trusted_proxies=("198.51.100.0/24",)) == "1.2.3.4"

    reset_coordinator()
    tight_settings = _make_settings(tmp_path, rate_limit_login_per_minute=2, trusted_proxy_ips="")
    app.dependency_overrides[get_settings] = lambda: tight_settings
    for idx in range(2):
        r = await p7_client.post(
            "/api/v1/auth/login",
            headers={"X-Forwarded-For": f"203.0.113.{idx + 10}"},
            json={"username": "spoof_target", "password": "bad"},
        )
        assert r.status_code == 401
    blocked = await p7_client.post(
        "/api/v1/auth/login",
        headers={"X-Forwarded-For": "203.0.113.99"},
        json={"username": "spoof_target", "password": "bad"},
    )
    assert blocked.status_code == 429


async def test_t35_metrics_auth_low_cardinality_aesgcm_and_key_rotation(
    p7_client: httpx.AsyncClient,
    p7_env: tuple[Settings, sessionmaker[Session], Path],
) -> None:
    """Verify T35: /metrics auth & route templates, enc:v2 AES-GCM, key separation & rotate-key."""
    settings, factory, tmp_path = p7_env
    admin_tok = await _login(
        p7_client, settings.initial_admin_username, settings.initial_admin_password
    )
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}

    # Create regular user for non-superadmin 403 check
    await p7_client.post(
        "/api/v1/users",
        headers=admin_hdr,
        json={"username": "viewer1", "password": "Password123!"},
    )
    viewer_tok = await _login(p7_client, "viewer1", "Password123!")

    # Trigger dynamic parameterized route to verify template label in metrics
    pid = (
        await p7_client.post("/api/v1/projects", headers=admin_hdr, json={"name": "MetricsProj"})
    ).json()["id"]
    await p7_client.get(f"/api/v1/projects/{pid}/cases", headers=admin_hdr)

    # /metrics auth boundaries
    assert (await p7_client.get("/metrics")).status_code == 401
    assert (
        await p7_client.get("/metrics", headers={"Authorization": f"Bearer {viewer_tok}"})
    ).status_code == 403
    m_tok_resp = await p7_client.get(
        "/metrics", headers={"Authorization": f"Bearer {settings.metrics_auth_token}"}
    )
    assert m_tok_resp.status_code == 200
    assert "/projects/{pid}/cases" in m_tok_resp.text
    assert f"/projects/{pid}/cases" not in m_tok_resp.text

    # Encryption upgrades to enc:v2 AES-256-GCM while decrypting legacy enc:v1
    enc_v2 = encrypt_secret_value("secret-payload-v2", secret_key=settings.apipilot_encryption_key)
    enc_v1 = encrypt_secret_value_v1(
        "secret-payload-v1", secret_key=settings.apipilot_encryption_key
    )
    assert enc_v2.startswith("enc:v2:")
    assert enc_v1.startswith("enc:v1:")
    assert (
        decrypt_secret_value(enc_v2, secret_key=settings.apipilot_encryption_key, strict=True)
        == "secret-payload-v2"
    )
    assert (
        decrypt_secret_value(enc_v1, secret_key=settings.apipilot_encryption_key, strict=True)
        == "secret-payload-v1"
    )

    # Seed legacy enc:v1 LLMConfig & enc:v2 Environment then rotate to a brand new key
    old_key = settings.apipilot_encryption_key
    new_key = "brand-new-rotated-encryption-key-at-least-32-bytes"
    with factory() as db:
        cfg = LLMConfig(
            name="RotateCfg",
            provider="deepseek",
            base_url="https://api.deepseek.com/v1",
            api_key=enc_v1,
            model="deepseek-chat",
            is_default=False,
        )
        env = Environment(
            project_id=pid,
            name="prod-target",
            base_url="https://api.example.com",
            global_vars={},
            secret_vars={"API_KEY": encrypt_secret_value("env-secret-99", secret_key=old_key)},
        )
        db.add_all([cfg, env])
        db.commit()
        cfg_id = cfg.id
        env_id = env.id

    with factory() as db:
        summary = rotate_encrypted_secrets(db, old_key=old_key, new_key=new_key)
        assert summary == {"llm_configs": 1, "environments": 1, "secret_entries": 1}

    with factory() as db:
        rotated_cfg = db.get(LLMConfig, cfg_id)
        rotated_env = db.get(Environment, env_id)
        assert rotated_cfg is not None and rotated_cfg.api_key.startswith("enc:v2:")
        assert (
            decrypt_secret_value(rotated_cfg.api_key, secret_key=new_key, strict=True)
            == "secret-payload-v1"
        )
        assert rotated_env is not None
        assert rotated_env.secret_vars["API_KEY"].startswith("enc:v2:")
        assert (
            decrypt_secret_value(
                rotated_env.secret_vars["API_KEY"], secret_key=new_key, strict=True
            )
            == "env-secret-99"
        )

    # Rotate back via CLI command `api-pilot rotate-key`
    exit_code = cli_main(
        [
            "rotate-key",
            "--old-key",
            new_key,
            "--new-key",
            old_key,
            "--database-url",
            settings.database_url,
        ]
    )
    assert exit_code == EXIT_SUCCESS
    with factory() as db:
        restored_cfg = db.get(LLMConfig, cfg_id)
        assert restored_cfg is not None
        assert (
            decrypt_secret_value(restored_cfg.api_key, secret_key=old_key, strict=True)
            == "secret-payload-v1"
        )


async def test_t36_backup_verify_restore_and_maintenance_ticker(
    p7_client: httpx.AsyncClient,
    p7_env: tuple[Settings, sessionmaker[Session], Path],
) -> None:
    """Verify T36: backup verification, restore-backup CLI, log retention & MaintenanceTicker."""
    settings, factory, tmp_path = p7_env
    admin_tok = await _login(
        p7_client, settings.initial_admin_username, settings.initial_admin_password
    )
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}

    proj = (
        await p7_client.post("/api/v1/projects", headers=admin_hdr, json={"name": "RestoreMeProj"})
    ).json()
    pid = proj["id"]
    await p7_client.post(
        f"/api/v1/projects/{pid}/cases",
        headers=admin_hdr,
        json={
            "name": "Survives Restore",
            "case_type": "positive",
            "request": {"method": "GET", "path": "/health"},
            "assertions": [{"type": "status_code", "expected": 200}],
        },
    )

    backup_rec = create_online_backup(settings=settings)
    archive_path = Path(settings.backups_dir) / backup_rec.filename
    verify_rep = verify_backup_archive(archive_path)
    assert verify_rep["ok"] is True
    assert verify_rep["integrity_check"] == "ok"
    assert verify_rep["cases_file_count"] >= 1

    # Reject path-traversal archive
    unsafe_tar = tmp_path / "unsafe.tar.gz"
    with tarfile.open(unsafe_tar, "w:gz") as tar:
        info = tarfile.TarInfo(name="../evil.txt")
        data = b"pwn"
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    with pytest.raises(ValueError, match="Path traversal"):
        verify_backup_archive(unsafe_tar)

    # Dry-run restore succeeds without mutating DB
    dry_res = restore_from_backup(archive_path, dry_run=True, settings=settings)
    assert dry_res["dry_run"] is True
    assert dry_res["restored"] is False

    # Delete project then restore from backup into an isolated DB/cases target
    assert (await p7_client.delete(f"/api/v1/projects/{pid}", headers=admin_hdr)).status_code == 200
    target_db = tmp_path / "restored_target.db"
    target_cases = tmp_path / "restored_cases"
    rc = cli_main(
        [
            "restore-backup",
            str(archive_path),
            "--database-url",
            f"sqlite:///{target_db.as_posix()}",
            "--cases-dir",
            str(target_cases),
        ]
    )
    assert rc == EXIT_SUCCESS
    conn = sqlite3.connect(str(target_db))
    try:
        names = [r[0] for r in conn.execute("SELECT name FROM projects").fetchall()]
        assert "RestoreMeProj" in names
    finally:
        conn.close()
    assert any(target_cases.rglob("*.yaml"))

    # Retention cleanup purges aged AuditLog & LLMUsageLog rows
    old_ts = (datetime.now(UTC) - timedelta(days=200)).replace(tzinfo=None)
    with factory() as db:
        db.add(
            AuditLog(
                actor_username="old",
                action="old.evt",
                resource_type="test",
                detail={},
                created_at=old_ts,
            )
        )
        db.add(
            LLMUsageLog(
                provider="mock",
                model="mock",
                operation_type="completion",
                prompt_tokens=1,
                completion_tokens=1,
                total_tokens=2,
                latency_ms=1,
                status="success",
                created_at=old_ts,
            )
        )
        db.commit()

    clean_resp = await p7_client.post("/api/v1/admin/retention/cleanup", headers=admin_hdr)
    assert clean_resp.status_code == 200
    assert clean_resp.json()["deleted_audit_logs"] >= 1
    assert clean_resp.json()["deleted_llm_usage_logs"] >= 1

    # MaintenanceTicker runs due auto backup & cleanup
    maint_settings = _make_settings(
        tmp_path,
        auto_backup_cron="* * * * *",
        auto_retention_cron="* * * * *",
    )
    ticker = MaintenanceTicker(maint_settings, now=datetime(2026, 1, 1, 12, 0, tzinfo=UTC))
    ran = ticker.tick(factory, now=datetime(2026, 1, 1, 12, 2, tzinfo=UTC))
    assert ran == {"backup": True, "retention": True}


async def test_t37_pagination_composite_indexes_and_llm_error_classification(
    p7_client: httpx.AsyncClient,
    p7_env: tuple[Settings, sessionmaker[Session], Path],
) -> None:
    """Verify T37: optional pagination + X-Total-Count, V007 indexes, non-retryable 401 LLM."""
    settings, factory, tmp_path = p7_env
    admin_tok = await _login(
        p7_client, settings.initial_admin_username, settings.initial_admin_password
    )
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}

    pid = (
        await p7_client.post("/api/v1/projects", headers=admin_hdr, json={"name": "PageProj"})
    ).json()["id"]
    for idx in range(5):
        await p7_client.post(
            f"/api/v1/projects/{pid}/cases",
            headers=admin_hdr,
            json={
                "name": f"Paged Case {idx}",
                "case_type": "positive",
                "request": {"method": "GET", "path": f"/p/{idx}"},
                "assertions": [{"type": "status_code", "expected": 200}],
            },
        )

    page_resp = await p7_client.get(
        f"/api/v1/projects/{pid}/cases?limit=2&offset=1&hydrate_yaml=false",
        headers=admin_hdr,
    )
    assert page_resp.status_code == 200
    assert page_resp.headers.get("X-Total-Count") == "5"
    assert len(page_resp.json()) == 2
    assert page_resp.json()[0]["name"] == "Paged Case 1"

    # Composite indexes exist in SQLite schema
    with factory() as db:
        idx_names = {
            row[0]
            for row in db.execute(
                text("SELECT name FROM sqlite_master WHERE type='index'")
            ).fetchall()
        }
        assert {
            "ix_test_runs_status_finished_at",
            "ix_audit_logs_project_created_at",
            "ix_llm_usage_logs_project_created_at",
        } <= idx_names

    # Non-retryable 401 fails immediately on first attempt without retrying
    call_count = {"n": 0}

    class _AuthError(Exception):
        status_code = 401

    class _Always401Completions:
        async def create(self, **_kwargs: Any) -> Any:
            call_count["n"] += 1
            raise _AuthError("Invalid API key")

    client = LLMClient(
        settings=_make_settings(
            tmp_path,
            llm_mode="openai_compatible",
            llm_max_retries=3,
            llm_retry_backoff_ms=10,
        ),
        client_factory=lambda _cfg: SimpleNamespace(
            chat=SimpleNamespace(completions=_Always401Completions())
        ),
    )
    with factory() as db:
        with pytest.raises(LLMInvocationError):
            await client.chat_completion(db, [{"role": "user", "content": "hi"}])
    assert call_count["n"] == 1
