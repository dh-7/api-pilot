"""R2-A1 回归：核心底座安全、LLM 配额/事务隔离、迁移锁与离线 FK 修复验证。"""

from __future__ import annotations

import contextlib
import io
import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
from alembic.config import Config as AlembicConfig
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from alembic import command as alembic_command
from api_pilot.core.config import Settings
from api_pilot.core.db import create_db_engine, init_db
from api_pilot.core.llm_client import (
    LLMClient,
    ResolvedLLMConfig,
    _stale_pending_cutoff,
    record_llm_usage,
)
from api_pilot.core.migrations import migration_advisory_lock
from api_pilot.core.sec.redact import mask_webhook_url, redact_inline_secret_text
from api_pilot.core.sec.ssrf import (
    SSRFBlockedError,
    is_same_origin,
    strip_cross_origin_headers,
    validate_outbound_url,
    validate_static_outbound_url,
)
from api_pilot.models import LLMConfig, LLMUsageLog, Project


def _session_factory(engine: Any) -> sessionmaker[Any]:
    return sessionmaker(
        bind=engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )


def _resolved_config() -> ResolvedLLMConfig:
    return ResolvedLLMConfig(
        config_id=None,
        name="r2-a1-test",
        provider="mock",
        base_url="https://llm.example.invalid/v1",
        api_key="test-r2-a1-mock-key",
        model="mock-model",
        timeout_seconds=30,
        source="env_fallback",
    )


def _capture_offline_upgrade(url: str, revision: str = "V008") -> str:
    repo_root = Path(__file__).resolve().parents[1]
    buf = io.StringIO()
    cfg = AlembicConfig(str(repo_root / "alembic.ini"))
    cfg.set_main_option("script_location", str(repo_root / "alembic"))
    cfg.set_main_option("sqlalchemy.url", url)
    cfg.attributes["skip_logging_config"] = True
    with contextlib.redirect_stdout(buf):
        alembic_command.upgrade(cfg, revision, sql=True)
    return buf.getvalue()


def test_p2_001_strip_cross_origin_headers_strips_custom_credentials() -> None:
    headers: dict[str, Any] = {
        "Authorization": "Bearer secret",
        "Proxy-Authorization": "Basic abc",
        "Cookie": "sid=1",
        "X-Webhook-Token": "hook-secret",
        "X-ApiPilot-Mock-Token": "mock-secret",
        "X-Secret-Key": "secret-key",
        "X-API-Secret": "api-secret",
        "X-CSRF-Token": "csrf-token",
        "X-XSRF-Token": "xsrf-token",
        "X-Session-Token": "session-token",
        "X-Custom-Token": "custom-token",
        "X-Auth": "raw-auth",
        "X-Pass": "raw-pass",
        "X-Token": "raw-token",
        "Accept": "application/json",
        "User-Agent": "ApiPilot/1.1",
        "X-Request-Id": "req-1",
        "X-Tenant-Id": "tenant-1",
        "Content-Type": "application/json",
    }
    stripped = strip_cross_origin_headers(headers)
    assert stripped == {
        "Accept": "application/json",
        "User-Agent": "ApiPilot/1.1",
        "X-Request-Id": "req-1",
        "X-Tenant-Id": "tenant-1",
        "Content-Type": "application/json",
    }
    assert strip_cross_origin_headers(None) == {}


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://[bad",
        "https://example.com:99999/x",
        "https://example.com:abc/x",
    ],
)
def test_p2_002_malformed_url_and_port_raise_ssrf_blocked(bad_url: str) -> None:
    with pytest.raises(SSRFBlockedError):
        validate_static_outbound_url(bad_url)
    with pytest.raises(SSRFBlockedError):
        validate_outbound_url(bad_url)


def test_p2_002_webhook_mask_same_origin_and_ap_live_inline_redaction() -> None:
    assert mask_webhook_url("https://example.com:99999/hook") == "***"
    assert mask_webhook_url("https://example.com:abc/hook") == "***"

    assert is_same_origin("https://example.com:99999/x", "https://example.com/x") is False
    assert is_same_origin("http://[bad", "http://example.com") is False
    assert is_same_origin("https://example.com/a", "https://Example.com:443/b") is True

    raw_token = "ap_live_1234567890abcdef"
    redacted = redact_inline_secret_text(f"leaked token {raw_token} in log")
    assert raw_token not in redacted
    assert "ap_live_***" in redacted


def test_p2_003_v008_offline_pg_emits_missing_foreign_keys(tmp_path: Path) -> None:
    pg_sql = _capture_offline_upgrade(
        "postgresql+psycopg://user:pass@localhost:5432/apipilot"
    )
    assert "fk_test_cases_reviewed_by_users" in pg_sql
    assert "fk_test_runs_parent_run_id" in pg_sql

    sqlite_sql = _capture_offline_upgrade(
        f"sqlite:///{(tmp_path / 'offline_v008.db').as_posix()}"
    )
    assert "fk_test_cases_reviewed_by_users" not in sqlite_sql
    assert "fk_test_runs_parent_run_id" not in sqlite_sql


@pytest.mark.asyncio
async def test_p2_006_stale_pending_cutoff_covers_configured_timeout_and_retries(
    tmp_path: Path,
) -> None:
    short_settings = Settings(
        llm_timeout_seconds=60,
        llm_max_retries=2,
        llm_daily_token_quota=10_000,
        redis_url="",
    )
    cutoff = _stale_pending_cutoff(
        short_settings,
        effective_timeout_seconds=600,
        max_retries=2,
    )
    age_seconds = (datetime.now(UTC) - cutoff).total_seconds()
    assert 1900 <= age_seconds <= 2000

    db_file = tmp_path / "p2_006.db"
    database_url = f"sqlite:///{db_file.as_posix()}"
    settings = Settings(
        database_url=database_url,
        llm_mode="mock",
        llm_timeout_seconds=60,
        llm_max_retries=2,
        llm_daily_token_quota=100_000,
        redis_url="",
    )
    engine = create_db_engine(database_url)
    init_db(engine)
    factory = _session_factory(engine)
    try:
        with factory() as db:
            llm_cfg = LLMConfig(
                name="slow-timeout-config",
                provider="mock",
                base_url="https://llm.example.invalid/v1",
                api_key="test-r2a1-slow-key",
                model="slow-model",
                is_default=True,
                timeout_seconds=600,
            )
            project = Project(name="P2-006 Timeout Project")
            db.add_all([llm_cfg, project])
            db.commit()
            db.refresh(project)
            project_id = int(project.id)
            pending_row = LLMUsageLog(
                project_id=project_id,
                provider="mock",
                model="slow-model",
                operation_type="test",
                prompt_tokens=50,
                completion_tokens=0,
                total_tokens=50,
                status="pending",
                created_at=datetime.now(UTC).replace(tzinfo=None) - timedelta(seconds=700),
            )
            db.add(pending_row)
            db.commit()
            pending_id = int(pending_row.id)

        client = LLMClient(settings=settings)
        with factory() as db:
            result = await client.chat_completion(
                db,
                [{"role": "user", "content": "hello"}],
                project_id=project_id,
                operation_type="test",
            )
            assert result.content

        with factory() as check_db:
            refreshed = check_db.get(LLMUsageLog, pending_id)
            assert refreshed is not None
            assert refreshed.status == "pending"
            assert int(refreshed.total_tokens) == 50
    finally:
        engine.dispose()


def test_p2_007_record_llm_usage_isolated_from_caller_transaction(tmp_path: Path) -> None:
    db_file = tmp_path / "p2_007_record.db"
    database_url = f"sqlite:///{db_file.as_posix()}"
    engine = create_db_engine(database_url)
    init_db(engine)
    factory = _session_factory(engine)
    try:
        dirty_name = "P2-007 Uncommitted Record Project"
        with factory() as db:
            dirty_project = Project(name=dirty_name)
            db.add(dirty_project)
            usage_row = record_llm_usage(
                db,
                resolved=_resolved_config(),
                operation_type="test",
                prompt_tokens=3,
                completion_tokens=2,
                total_tokens=5,
                latency_ms=7,
                status="success",
            )
            assert usage_row.id is not None
            assert usage_row.status == "success"
            assert int(usage_row.total_tokens) == 5

            with factory() as probe_db:
                persisted = probe_db.get(LLMUsageLog, usage_row.id)
                assert persisted is not None
                assert persisted.status == "success"
                assert int(persisted.total_tokens) == 5
                assert (
                    probe_db.scalar(
                        select(Project.id).where(Project.name == dirty_name)
                    )
                    is None
                )

            db.rollback()
            assert (
                db.scalar(select(Project.id).where(Project.name == dirty_name)) is None
            )
            with factory() as probe_db:
                assert probe_db.get(LLMUsageLog, usage_row.id) is not None
                assert (
                    probe_db.scalar(
                        select(Project.id).where(Project.name == dirty_name)
                    )
                    is None
                )
    finally:
        engine.dispose()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("quota", "should_fail"),
    [
        (0, False),
        (0, True),
        (100_000, False),
        (100_000, True),
    ],
    ids=[
        "quota0-success",
        "quota0-error",
        "quota-positive-success",
        "quota-positive-error",
    ],
)
async def test_p2_007_chat_completion_isolates_usage_write_from_caller_transaction(
    tmp_path: Path,
    quota: int,
    should_fail: bool,
) -> None:
    db_file = tmp_path / f"p2_007_chat_{quota}_{int(should_fail)}.db"
    database_url = f"sqlite:///{db_file.as_posix()}"
    settings = Settings(
        database_url=database_url,
        llm_mode="mock",
        llm_daily_token_quota=quota,
        llm_timeout_seconds=60,
        redis_url="",
    )
    engine = create_db_engine(database_url)
    init_db(engine)
    factory = _session_factory(engine)

    def _transport(_messages: Any, _cfg: Any) -> str:
        if should_fail:
            raise RuntimeError("synthetic llm failure")
        return "synthetic ok"

    client = LLMClient(settings=settings, transport=_transport)
    dirty_name = f"P2-007 Uncommitted Chat Project {quota}-{int(should_fail)}"
    try:
        with factory() as db:
            dirty_project = Project(name=dirty_name)
            db.add(dirty_project)
            if should_fail:
                with pytest.raises(RuntimeError, match="synthetic llm failure"):
                    await client.chat_completion(
                        db,
                        [{"role": "user", "content": "ping"}],
                    )
            else:
                result = await client.chat_completion(
                    db,
                    [{"role": "user", "content": "ping"}],
                )
                assert result.content == "synthetic ok"

            with factory() as probe_db:
                logs = list(probe_db.scalars(select(LLMUsageLog)).all())
                assert len(logs) == 1
                assert logs[0].status == ("error" if should_fail else "success")
                assert (
                    probe_db.scalar(
                        select(Project.id).where(Project.name == dirty_name)
                    )
                    is None
                )

            assert dirty_project in db.new
            db.rollback()
            with factory() as probe_db:
                assert (
                    probe_db.scalar(
                        select(Project.id).where(Project.name == dirty_name)
                    )
                    is None
                )
                assert len(list(probe_db.scalars(select(LLMUsageLog)).all())) == 1
    finally:
        engine.dispose()


class _FakePgLockConn:
    def __init__(self, *, fail_unlock: bool = False) -> None:
        self.fail_unlock = fail_unlock
        self.calls: list[str] = []
        self.invalidated = False

    def execution_options(self, **_kwargs: Any) -> _FakePgLockConn:
        return self

    def execute(self, statement: Any, _params: Any = None) -> None:
        sql = str(statement)
        self.calls.append(sql)
        if self.fail_unlock and "pg_advisory_unlock" in sql:
            raise RuntimeError("unlock failed")

    def invalidate(self) -> None:
        self.invalidated = True

    def __enter__(self) -> _FakePgLockConn:
        return self

    def __exit__(self, *_args: Any) -> None:
        return None


class _FakePgEngine:
    def __init__(self, conn: _FakePgLockConn) -> None:
        self._conn = conn
        self.url = "postgresql+psycopg://user:pass@localhost:5432/apipilot"
        self.dialect = SimpleNamespace(name="postgresql")

    def connect(self) -> _FakePgLockConn:
        return self._conn


def test_p2_008_migration_advisory_lock_timeout_and_invalidate_on_unlock_error(
    caplog: pytest.LogCaptureFixture,
) -> None:
    ok_conn = _FakePgLockConn()
    ok_engine = cast(Any, _FakePgEngine(ok_conn))
    with migration_advisory_lock(ok_engine):
        pass
    assert ok_conn.calls[0] == "SET statement_timeout = 0"
    lock_index = next(
        idx for idx, sql in enumerate(ok_conn.calls) if sql.startswith("SELECT pg_advisory_lock")
    )
    assert lock_index > 0
    assert any("pg_advisory_unlock" in sql for sql in ok_conn.calls)
    assert ok_conn.invalidated is False

    fail_conn = _FakePgLockConn(fail_unlock=True)
    fail_engine = cast(Any, _FakePgEngine(fail_conn))
    caplog.set_level(logging.ERROR, logger="api_pilot.core.migrations")
    with migration_advisory_lock(fail_engine):
        pass
    assert fail_conn.invalidated is True
    assert any(
        record.levelno >= logging.ERROR
        and "advisory lock" in record.getMessage().lower()
        for record in caplog.records
    )
