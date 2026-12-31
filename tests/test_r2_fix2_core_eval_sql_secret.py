"""R2-FIX2 回归：LLM 事务零误回滚、空/掩码 secret 覆盖脱敏、无参 SQL % 与严格同源。"""

from __future__ import annotations

import json
from contextlib import ExitStack
from pathlib import Path
from typing import Any

import pytest
import yaml
from fastapi import FastAPI, Request
from helpers import start_uvicorn_server
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.cli.yaml_cmd import _run_project_yaml_dir
from api_pilot.core import llm_client, redis_coord
from api_pilot.core.config import Settings
from api_pilot.core.db import create_db_engine, init_db
from api_pilot.core.llm_client import LLMClient
from api_pilot.core.security import SSRFBlockedError
from api_pilot.engine.data_checker import DataCheckError, _convert_named_params_for_psycopg
from api_pilot.engine.http_transport import _build_target_url
from api_pilot.engine.test_executor import execute_run
from api_pilot.models import Project
from api_pilot.services.isolated_executor import run_isolated_executor


def _session_factory(engine: Any) -> sessionmaker[Session]:
    return sessionmaker(
        bind=engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )


# ---------------------------------------------------------------------------
# FINAL-P2-007：调用方已 flush() 的事务绝不被 chat_completion 回滚
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("quota", "should_fail"),
    [(0, False), (0, True), (100_000, False), (100_000, True)],
    ids=[
        "quota0-success",
        "quota0-error",
        "quota-positive-success",
        "quota-positive-error",
    ],
)
async def test_p2_007_flushed_caller_transaction_survives_chat_completion(
    tmp_path: Path,
    quota: int,
    should_fail: bool,
) -> None:
    db_file = tmp_path / f"p2_007_flushed_{quota}_{int(should_fail)}.db"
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
    try:
        with factory() as db:
            db.add(Project(name="flushed_kept"))
            db.flush()
            assert db.in_transaction() is True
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
            assert db.in_transaction() is True
            with factory() as probe_db:
                assert (
                    probe_db.scalar(
                        select(Project.id).where(Project.name == "flushed_kept")
                    )
                    is None
                )
            db.commit()
            with factory() as probe_db:
                assert (
                    probe_db.scalar(
                        select(Project.id).where(Project.name == "flushed_kept")
                    )
                    is not None
                )
    finally:
        engine.dispose()


class _ProbeCoordinator:
    """记录 acquire 调用顺序的轻量协同器替身，用于断言只读事务先释放。"""

    def __init__(self, events: list[str]) -> None:
        self.events = events

    def acquire_lock(
        self,
        lock_key: str,
        *,
        ttl_seconds: int = 30,
        raise_on_error: bool = False,
    ) -> str | None:
        self.events.append("acquire")
        return "probe-token"

    def renew_lock(
        self,
        lock_key: str,
        token: str,
        *,
        ttl_seconds: int = 30,
    ) -> bool:
        return True

    def is_lock_held(self, lock_key: str, token: str) -> bool:
        return True

    def release_lock(self, lock_key: str, token: str) -> None:
        self.events.append("release")


@pytest.mark.asyncio
async def test_p2_007_readonly_implicit_transaction_released_before_lock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_file = tmp_path / "p2_007_readonly.db"
    database_url = f"sqlite:///{db_file.as_posix()}"
    settings = Settings(
        database_url=database_url,
        llm_mode="mock",
        llm_daily_token_quota=100_000,
        llm_timeout_seconds=60,
        redis_url="",
    )
    engine = create_db_engine(database_url)
    init_db(engine)
    factory = _session_factory(engine)
    events: list[str] = []
    coord = _ProbeCoordinator(events)
    monkeypatch.setattr(redis_coord, "get_coordinator", lambda _settings=None: coord)
    orig_resolve = llm_client.resolve_llm_config

    def _tracking_resolve(db: Session, **kwargs: Any) -> Any:
        resolved = orig_resolve(db, **kwargs)
        assert db.in_transaction() is True
        return resolved

    monkeypatch.setattr(llm_client, "resolve_llm_config", _tracking_resolve)

    def _transport(_messages: Any, _cfg: Any) -> str:
        return "synthetic ok"

    client = LLMClient(settings=settings, transport=_transport)
    try:
        with factory() as db:
            assert db.in_transaction() is False
            orig_rollback = db.rollback

            def _tracked_rollback() -> None:
                events.append("rollback")
                orig_rollback()

            monkeypatch.setattr(db, "rollback", _tracked_rollback)
            result = await client.chat_completion(
                db,
                [{"role": "user", "content": "ping"}],
            )
            assert result.content == "synthetic ok"
            assert events[:2] == ["rollback", "acquire"]
            assert db.in_transaction() is False
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# FINAL-P2-039：空/掩码 secret_vars 键被 --var 覆盖后仍全链路脱敏
# ---------------------------------------------------------------------------


def _build_echo_app() -> FastAPI:
    app = FastAPI(title="R2-FIX2 Secret Echo Target")

    @app.get("/echo")
    def echo(request: Request) -> dict[str, Any]:
        return {
            "echo_var": request.headers.get("x-trace"),
            "echo_mask": request.headers.get("x-mask"),
        }

    return app


def test_p2_039_empty_and_masked_secret_vars_override_stays_redacted(
    tmp_path: Path,
) -> None:
    project_dir = tmp_path / "yaml_secret_project"
    project_dir.mkdir()
    with start_uvicorn_server(_build_echo_app()) as base_url:
        (project_dir / "environments.yaml").write_text(
            yaml.safe_dump(
                {
                    "environments": [
                        {
                            "name": "ci",
                            "base_url": base_url,
                            "secret_vars": {
                                "opaque_var": "",
                                "opaque_mask": "***",
                            },
                        }
                    ]
                },
                allow_unicode=True,
                sort_keys=False,
            ),
            encoding="utf-8",
        )
        (project_dir / "case_echo.yaml").write_text(
            yaml.safe_dump(
                {
                    "case_code": "TC_OPAQUE_SECRET_OVERRIDE",
                    "module": "security",
                    "name": "空掩码 secret_vars 覆盖脱敏",
                    "case_type": "positive",
                    "request": {
                        "method": "GET",
                        "path": "/echo",
                        "headers": {
                            "X-Trace": "{{opaque_var}}",
                            "X-Mask": "{{opaque_mask}}",
                        },
                    },
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": 200},
                    ],
                },
                allow_unicode=True,
                sort_keys=False,
            ),
            encoding="utf-8",
        )
        captured: dict[str, Any] = {}
        result_file = tmp_path / "yaml_result.json"

        def _capture_and_execute(
            payload: dict[str, Any],
            timeout_seconds: float | None = None,
        ) -> dict[str, Any]:
            captured.update(payload)
            return execute_run(payload)

        rc = _run_project_yaml_dir(
            project_dir,
            suite_name=None,
            env_name="ci",
            base_url_override=None,
            cli_vars={
                "opaque_var": "new_secret_9999",
                "opaque_mask": "masked_secret_8888",
            },
            timeout_seconds=None,
            junit_out=None,
            html_out=None,
            json_out=str(result_file),
            execute_run_fn=_capture_and_execute,
        )
    assert rc == 0
    assert "opaque_var" in captured["secret_keys"]
    assert "opaque_mask" in captured["secret_keys"]
    assert "new_secret_9999" in captured["sensitive_values"]
    assert "masked_secret_8888" in captured["sensitive_values"]
    assert captured["global_vars"]["opaque_var"] == "new_secret_9999"
    assert captured["global_vars"]["opaque_mask"] == "masked_secret_8888"

    result_text = result_file.read_text(encoding="utf-8")
    assert "new_secret_9999" not in result_text
    assert "masked_secret_8888" not in result_text
    result = json.loads(result_text)
    case_result = result["case_results"][0]
    assert case_result["status"] == "passed"
    request_dump = json.dumps(case_result["actual_request"], ensure_ascii=False)
    response_dump = json.dumps(case_result["actual_response"], ensure_ascii=False)
    assert "new_secret_9999" not in request_dump
    assert "masked_secret_8888" not in request_dump
    assert "new_secret_9999" not in response_dump
    assert "masked_secret_8888" not in response_dump


# ---------------------------------------------------------------------------
# FINAL-P2-021：无参 SQL 字面量 % 不得被 psycopg 双写损坏
# ---------------------------------------------------------------------------


def test_p2_021_empty_params_preserve_literal_percent_in_sql() -> None:
    for sql in (
        "SELECT '100%' AS pct",
        "SELECT * FROM t WHERE name LIKE '%abc%'",
        "SELECT 5 % 2",
    ):
        bound, params = _convert_named_params_for_psycopg(sql, {})
        assert bound == sql
        assert params == {}

    bound, params = _convert_named_params_for_psycopg(
        "SELECT '100%' AS pct, 5 % 2 FROM t WHERE id = :id",
        {"id": 1},
    )
    assert bound == "SELECT '100%%' AS pct, 5 %% 2 FROM t WHERE id = %(id)s"
    assert params == {"id": 1}

    bound_like, _ = _convert_named_params_for_psycopg(
        "SELECT * FROM t WHERE name LIKE '%abc%' AND id = :id",
        {"id": 2},
    )
    assert bound_like == "SELECT * FROM t WHERE name LIKE '%%abc%%' AND id = %(id)s"

    with pytest.raises(DataCheckError, match="Missing SQL parameter"):
        _convert_named_params_for_psycopg("SELECT :missing", {})


# ---------------------------------------------------------------------------
# FINAL-P1-38：eval-llm 绝对 URL 严格同源守卫
# ---------------------------------------------------------------------------


def test_p1_38_strict_base_origin_rejects_absolute_and_cross_origin() -> None:
    base = "http://127.0.0.1:18080"
    assert (
        _build_target_url(base, "/ok", strict_base_origin=True)
        == "http://127.0.0.1:18080/ok"
    )
    with pytest.raises(SSRFBlockedError, match="Strict base origin enabled"):
        _build_target_url(
            base,
            "http://127.0.0.1:18081/probe",
            strict_base_origin=True,
        )
    with pytest.raises(SSRFBlockedError, match="Strict base origin enabled"):
        _build_target_url(
            base,
            "https://93.184.216.34/probe",
            strict_base_origin=True,
        )
    with pytest.raises(SSRFBlockedError, match="Strict base origin enabled"):
        _build_target_url(
            base,
            "//127.0.0.1:18081/probe",
            strict_base_origin=True,
        )
    with pytest.raises(SSRFBlockedError, match="Strict base origin enabled"):
        _build_target_url(
            base,
            "@other/probe",
            service_urls={"other": "http://127.0.0.1:18081"},
            strict_base_origin=True,
        )
    assert (
        _build_target_url(
            base,
            "http://127.0.0.1:18081/probe",
            strict_base_origin=False,
        )
        == "http://127.0.0.1:18081/probe"
    )


def _strict_case(case_id: int, case_code: str, path: str) -> dict[str, Any]:
    return {
        "case_id": case_id,
        "case_code": case_code,
        "name": case_code,
        "case_type": "negative",
        "phase": "main",
        "request": {"method": "GET", "path": path},
        "extract": [],
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }


@pytest.mark.asyncio
async def test_p1_38_isolated_executor_strict_origin_blocks_bypass_and_public() -> None:
    target_app = FastAPI(title="R2-FIX2 Strict Eval Target")

    @target_app.get("/ok")
    def ok() -> dict[str, bool]:
        return {"ok": True}

    bypass_hits: list[str] = []
    bypass_app = FastAPI(title="R2-FIX2 Strict Bypass Listener")

    @bypass_app.get("/probe")
    def probe() -> dict[str, str]:
        bypass_hits.append("probe")
        return {"hit": "yes"}

    with ExitStack() as stack:
        target_url = stack.enter_context(start_uvicorn_server(target_app))
        bypass_url = stack.enter_context(start_uvicorn_server(bypass_app))
        payload = {
            "run_id": 1,
            "base_url": target_url,
            "global_vars": {},
            "allow_private_network_urls": False,
            "allowed_target_hosts": ["127.0.0.1", "localhost"],
            "strict_base_origin": True,
            "cases": [
                _strict_case(1, "TC_STRICT_CROSS_PORT", f"{bypass_url}/probe"),
                _strict_case(2, "TC_STRICT_PUBLIC", "https://93.184.216.34/probe"),
                _strict_case(3, "TC_STRICT_SAME_ORIGIN", "/ok"),
            ],
        }
        result = await run_isolated_executor(payload, timeout_seconds=30.0)

    assert bypass_hits == []
    by_name = {item["case_name"]: item for item in result["case_results"]}
    for code in ("TC_STRICT_CROSS_PORT", "TC_STRICT_PUBLIC"):
        item = by_name[code]
        assert item["status"] == "error"
        assert "Strict base origin enabled" in (item.get("error_msg") or "")
    ok_item = by_name["TC_STRICT_SAME_ORIGIN"]
    assert ok_item["status"] == "passed"
    assert ok_item["actual_response"]["status_code"] == 200
    assert result["passed"] == 1
    assert result["failed"] == 2
