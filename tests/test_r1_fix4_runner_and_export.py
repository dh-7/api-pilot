"""R1-FIX4 回归：Runner 失败补全、超时预算、导出提取与 JWT 依赖补齐。"""

from __future__ import annotations

import importlib.util
import io
import zipfile
from pathlib import Path
from typing import Any

import httpx
import pytest
from helpers import init_isolated_db, make_test_settings, override_app_env
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings
from api_pilot.core.redis_coord import reset_coordinator
from api_pilot.main import app
from api_pilot.models import (
    CaseResult,
    Environment,
    Project,
    TestCase,
    TestRun,
    TestSuite,
)
from api_pilot.services.pytest_export.templates import _HELPERS_PY
from api_pilot.services.pytest_exporter import export_cases_as_pytest_zip
from api_pilot.services.runner.finalize import _mark_run_failed
from api_pilot.services.runner.subprocess_exec import _compute_subprocess_timeout


def _make_settings(
    tmp_path: Path,
    db_name: str,
    **overrides: Any,
) -> Settings:
    defaults: dict[str, Any] = {
        "redis_url": "",
        "auth_enabled": False,
        "allow_private_network_urls": True,
        "apipilot_secret_key": "r1-fix4-unit-master-key-material-0123456789abcdef",
    }
    defaults.update(overrides)
    return make_test_settings(tmp_path, db_name, defaults)


def _seed_suite(factory: sessionmaker[Session]) -> dict[str, Any]:
    with factory() as db:
        project = Project(name="R1-FIX4 Project")
        db.add(project)
        db.flush()
        env = Environment(
            project_id=project.id,
            name="local",
            base_url="http://127.0.0.1:9",
        )
        db.add(env)
        db.flush()
        cases = [
            TestCase(
                project_id=project.id,
                case_code=f"TC_FIX4_{idx}",
                name=name,
                request_data={"method": "GET", "path": "/health"},
                assertions=[
                    {"type": "status_code", "target": "", "expected": 200}
                ],
            )
            for idx, name in enumerate(("Case A", "Case B"), start=1)
        ]
        db.add_all(cases)
        db.flush()
        suite = TestSuite(
            project_id=project.id,
            name="R1-FIX4 Suite",
            case_ids=[c.id for c in cases],
        )
        db.add(suite)
        db.commit()
        return {
            "project_id": project.id,
            "env_id": env.id,
            "suite_id": suite.id,
            "case_ids": [c.id for c in cases],
            "case_names": [c.name for c in cases],
        }


def _planned_from_seed(seeded: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        {
            "case_id": cid,
            "case_name": cname,
            "coverage_points": [],
            "dataset_row_index": None,
        }
        for cid, cname in zip(seeded["case_ids"], seeded["case_names"], strict=True)
    ]


def _load_helpers(tmp_path: Path, name: str) -> Any:
    module_path = tmp_path / f"{name}.py"
    module_path.write_text(_HELPERS_PY, encoding="utf-8")
    spec = importlib.util.spec_from_file_location(f"r1_fix4_{name}", module_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_p1_54_mark_run_failed_backfills_skipped_explicit_and_auto(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, "fix4_p1_54.db", run_dispatch_mode="worker")
    engine, factory = init_isolated_db(settings)
    try:
        seeded = _seed_suite(factory)
        planned = _planned_from_seed(seeded)
        with factory() as db:
            explicit_run = TestRun(
                suite_id=seeded["suite_id"],
                env_id=seeded["env_id"],
                status="running",
                worker_id="w1",
                total=2,
            )
            auto_run = TestRun(
                suite_id=seeded["suite_id"],
                env_id=seeded["env_id"],
                status="pending",
                worker_id="w1",
                total=2,
            )
            db.add_all([explicit_run, auto_run])
            db.flush()
            db.add(
                CaseResult(
                    run_id=explicit_run.id,
                    case_id=seeded["case_ids"][0],
                    case_name=seeded["case_names"][0],
                    status="passed",
                    duration_ms=5,
                )
            )
            db.commit()
            explicit_id, auto_id = explicit_run.id, auto_run.id

        assert (
            _mark_run_failed(
                factory,
                explicit_id,
                worker_id="w1",
                planned_items=planned,
                skip_reason_msg="Skipped: worker prepare failed",
            )
            is True
        )
        # worker 准备阶段异常路径不传 planned_items，需自动从 DB 零解密构建计划项
        assert (
            _mark_run_failed(
                factory,
                auto_id,
                worker_id="w1",
                cases_dir=Path(settings.cases_dir),
            )
            is True
        )

        with factory() as db:
            exp_row = db.get(TestRun, explicit_id)
            auto_row = db.get(TestRun, auto_id)
            assert exp_row is not None and auto_row is not None
            assert exp_row.status == "failed"
            assert (exp_row.total, exp_row.passed, exp_row.failed, exp_row.skipped) == (
                2,
                1,
                0,
                1,
            )
            assert auto_row.status == "failed"
            assert (auto_row.total, auto_row.passed, auto_row.failed, auto_row.skipped) == (
                2,
                0,
                0,
                2,
            )
            exp_rows = list(
                db.scalars(
                    select(CaseResult).where(CaseResult.run_id == explicit_id)
                ).all()
            )
            assert sorted(r.status for r in exp_rows) == ["passed", "skipped"]
            skipped_exp = next(r for r in exp_rows if r.status == "skipped")
            assert skipped_exp.error_msg == "Skipped: worker prepare failed"
            auto_rows = list(
                db.scalars(
                    select(CaseResult).where(CaseResult.run_id == auto_id)
                ).all()
            )
            assert sorted(r.status for r in auto_rows) == ["skipped", "skipped"]
            assert all((r.error_msg or "").startswith("Skipped:") for r in auto_rows)

        with factory() as db:
            cancelled = TestRun(
                suite_id=seeded["suite_id"],
                env_id=seeded["env_id"],
                status="cancelled",
                worker_id="w1",
            )
            db.add(cancelled)
            db.commit()
            cancelled_id = cancelled.id
        assert _mark_run_failed(factory, cancelled_id, worker_id="w1") is False
        with factory() as db:
            rows = list(
                db.scalars(
                    select(CaseResult).where(CaseResult.run_id == cancelled_id)
                ).all()
            )
            assert rows == []
    finally:
        engine.dispose()


@pytest.mark.asyncio
async def test_p1_54_background_exception_and_rerun_incomplete(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reset_coordinator()
    settings = _make_settings(tmp_path, "fix4_p1_54_bg.db", run_dispatch_mode="worker")
    engine, factory = init_isolated_db(settings)
    try:
        seeded = _seed_suite(factory)
        planned = _planned_from_seed(seeded)
        with factory() as db:
            bg_run = TestRun(
                suite_id=seeded["suite_id"],
                env_id=seeded["env_id"],
                status="pending",
                worker_id="w-bg",
                total=2,
            )
            db.add(bg_run)
            db.commit()
            bg_id = bg_run.id

        from api_pilot.services.runner import background as bg_module

        def _boom(*_args: Any, **_kwargs: Any) -> bool:
            raise RuntimeError("simulated background failure")

        monkeypatch.setattr(bg_module, "_mark_run_running", _boom)
        await bg_module._execute_run_in_background(
            run_id=bg_id,
            input_path=None,
            output_path=tmp_path / "missing-result.json",
            session_factory=factory,
            planned_items=planned,
            worker_id="w-bg",
            use_local_semaphore=False,
            settings=settings,
        )

        with factory() as db:
            bg_row = db.get(TestRun, bg_id)
            assert bg_row is not None
            assert bg_row.status == "failed"
            assert (bg_row.total, bg_row.passed, bg_row.failed, bg_row.skipped) == (
                2,
                0,
                0,
                2,
            )
            bg_rows = list(
                db.scalars(
                    select(CaseResult).where(CaseResult.run_id == bg_id)
                ).all()
            )
            assert sorted(r.status for r in bg_rows) == ["skipped", "skipped"]

        with override_app_env(settings, factory):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://test",
            ) as client:
                resp = await client.post(f"/api/v1/runs/{bg_id}/rerun-incomplete")
                assert resp.status_code == 202, resp.text
                new_run_id = int(resp.json()["run_id"])
        with factory() as db:
            rerun_row = db.get(TestRun, new_run_id)
            assert rerun_row is not None
            assert rerun_row.parent_run_id == bg_id
            assert rerun_row.case_id_filter == seeded["case_ids"]
    finally:
        reset_coordinator()
        engine.dispose()


def test_p1_55_timeout_budget_matches_backoff_multiplier_and_ws_default() -> None:
    retry_timeout = _compute_subprocess_timeout(
        [
            {
                "request": {
                    "method": "GET",
                    "path": "/retry",
                    "retry": {
                        "max_retries": 3,
                        "backoff_ms": 10_000,
                        "backoff_multiplier": 5,
                    },
                },
                "dataset_rows": [],
            }
        ]
    )
    assert retry_timeout > 300.0

    ws_timeout = _compute_subprocess_timeout(
        [
            {
                "request": {
                    "method": "GET",
                    "path": "/ws",
                    "websocket": {
                        "connect_timeout_ms": 60_000,
                        "steps": [{"action": "recv"} for _ in range(5)],
                    },
                },
                "dataset_rows": [],
            }
        ]
    )
    assert ws_timeout > 350.0


def test_p1_64_json_count_does_not_mask_extract_errors(tmp_path: Path) -> None:
    helpers = _load_helpers(tmp_path, "helpers_p1_64")
    non_json_resp = httpx.Response(200, text="plain body")
    ctx: dict[str, Any] = {}
    with pytest.raises(AssertionError, match="not valid JSON"):
        helpers.extract_vars(
            [
                {
                    "var_name": "item_count",
                    "source": "json",
                    "expression": "$.items[*]",
                    "match_mode": "count",
                    "required": True,
                }
            ],
            non_json_resp,
            None,
            ctx,
        )
    assert "item_count" not in ctx

    default_ctx: dict[str, Any] = {}
    helpers.extract_vars(
        [
            {
                "var_name": "item_count",
                "source": "json",
                "expression": "$.items[*]",
                "match_mode": "count",
                "required": True,
                "default": 7,
            }
        ],
        non_json_resp,
        None,
        default_ctx,
    )
    assert default_ctx["item_count"] == 7

    json_resp = httpx.Response(200, json={"items": []})
    with pytest.raises(AssertionError, match="empty JSONPath"):
        helpers.extract_vars(
            [
                {
                    "var_name": "empty_expr",
                    "source": "json",
                    "expression": "",
                    "match_mode": "count",
                    "required": True,
                }
            ],
            json_resp,
            {"items": []},
            {},
        )

    valid_ctx: dict[str, Any] = {}
    helpers.extract_vars(
        [
            {
                "var_name": "item_count",
                "source": "json",
                "expression": "$.items[*]",
                "match_mode": "count",
                "required": True,
            }
        ],
        json_resp,
        {"items": []},
        valid_ctx,
    )
    assert valid_ctx["item_count"] == 0


def test_p1_66_jwt_sign_export_declares_cryptography(db_session: Session) -> None:
    project = Project(name="R1-FIX4 JWT Export")
    db_session.add(project)
    db_session.flush()
    case = TestCase(
        project_id=project.id,
        case_code="TC_FIX4_JWT_RS256",
        module="fix4",
        name="jwt rs256 export",
        case_type="positive",
        request_data={
            "method": "GET",
            "path": "/jwt",
            "query": {
                "sig": '{{$jwt_sign({"sub": "u1"}, "k", "RS256")}}',
            },
        },
        assertions=[{"type": "status_code", "target": "", "expected": 200}],
    )
    db_session.add(case)
    db_session.commit()

    zip_bytes, _filename = export_cases_as_pytest_zip(
        db_session,
        [case],
        env=None,
        cases_dir=None,
    )
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        requirements = zf.read("requirements.txt").decode("utf-8")
    lines = requirements.splitlines()
    assert "PyJWT>=2.9.0" in lines
    assert "cryptography>=42.0.0" in lines
    assert lines.count("cryptography>=42.0.0") == 1
