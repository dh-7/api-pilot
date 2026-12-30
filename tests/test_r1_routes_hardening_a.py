"""R1-WP06a 回归测试：密文合并、全局 413、单删清套件、rerun 保护与防枚举。"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import yaml
from helpers import init_isolated_db, make_test_settings, override_app_env
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings
from api_pilot.core.redis_coord import reset_coordinator
from api_pilot.core.security import hash_password
from api_pilot.main import app
from api_pilot.models import (
    AuditLog,
    CaseResult,
    Environment,
    Project,
    ProjectMember,
    TestCase,
    TestRun,
    TestSuite,
    User,
)
from api_pilot.services.auth_service import create_access_token
from api_pilot.services.runner_service import expand_suite_execution_cases


def _session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(
        bind=engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )


@asynccontextmanager
async def _rbac_client(
    settings: Settings,
    factory: sessionmaker[Session],
) -> AsyncIterator[httpx.AsyncClient]:
    with override_app_env(settings, factory):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://testserver",
        ) as client:
            yield client


def _make_rbac_settings(tmp_path: Path) -> Settings:
    return make_test_settings(
        tmp_path,
        "r1_routes_a_rbac.db",
        {
            "auth_enabled": True,
            "webhook_secret": "",
            "apipilot_secret_key": "r1-wp06a-secret-key-at-least-32-bytes",
            "rate_limit_login_per_minute": 200,
            "rate_limit_llm_per_minute": 200,
        },
    )


async def test_env_helper_hooks_secret_headers_merge_preserves_existing(
    client: httpx.AsyncClient,
    db_engine: Engine,
) -> None:
    """省略 secret_headers 或仅传部分键时，既有加密头必须完整保留且密文不变。"""
    factory = _session_factory(db_engine)
    project_resp = await client.post(
        "/api/v1/projects",
        json={"name": "R1 Hook Merge"},
    )
    assert project_resp.status_code == 201, project_resp.text
    pid = int(project_resp.json()["id"])

    create_resp = await client.post(
        f"/api/v1/projects/{pid}/environments",
        json={
            "name": "staging",
            "base_url": "http://127.0.0.1:9999",
            "secret_vars": {"env_secret": "env-value-one"},
            "helper_hooks": {
                "signer": {
                    "url": "http://127.0.0.1:9999/helper",
                    "method": "POST",
                    "headers": {"X-Caller": "apipilot"},
                    "secret_headers": {"X-One": "header-value-one"},
                }
            },
        },
    )
    assert create_resp.status_code == 201, create_resp.text
    eid = int(create_resp.json()["id"])
    with factory() as db:
        env_row = db.get(Environment, eid)
        assert env_row is not None
        enc_one = env_row.helper_hooks["signer"]["secret_headers"]["X-One"]
        assert enc_one.startswith("enc:v2:")
        assert enc_one != "header-value-one"

    update_without = await client.put(
        f"/api/v1/projects/{pid}/environments/{eid}",
        json={
            "helper_hooks": {
                "signer": {
                    "url": "http://127.0.0.1:9999/helper",
                    "method": "POST",
                    "headers": {"X-Caller": "apipilot-v2"},
                }
            }
        },
    )
    assert update_without.status_code == 200, update_without.text
    with factory() as db:
        env_row = db.get(Environment, eid)
        assert env_row is not None
        stored = env_row.helper_hooks["signer"]["secret_headers"]
        assert stored["X-One"] == enc_one
        decrypted = env_row.decrypted_helper_hooks["signer"]["secret_headers"]
        assert decrypted == {"X-One": "header-value-one"}

    update_partial = await client.put(
        f"/api/v1/projects/{pid}/environments/{eid}",
        json={
            "helper_hooks": {
                "signer": {
                    "url": "http://127.0.0.1:9999/helper",
                    "method": "POST",
                    "headers": {"X-Caller": "apipilot-v3"},
                    "secret_headers": {"X-Two": "header-value-two"},
                }
            }
        },
    )
    assert update_partial.status_code == 200, update_partial.text
    with factory() as db:
        env_row = db.get(Environment, eid)
        assert env_row is not None
        stored = env_row.helper_hooks["signer"]["secret_headers"]
        assert stored["X-One"] == enc_one
        assert stored["X-Two"].startswith("enc:v2:")
        decrypted = env_row.decrypted_helper_hooks["signer"]["secret_headers"]
        assert decrypted == {
            "X-One": "header-value-one",
            "X-Two": "header-value-two",
        }

    null_secret_vars = await client.put(
        f"/api/v1/projects/{pid}/environments/{eid}",
        json={"secret_vars": None},
    )
    assert null_secret_vars.status_code == 422
    with factory() as db:
        env_row = db.get(Environment, eid)
        assert env_row is not None
        assert env_row.decrypted_secret_vars == {"env_secret": "env-value-one"}


async def test_global_request_body_413_middleware_for_json_and_chunked(
    client: httpx.AsyncClient,
) -> None:
    """超 4MiB 普通 JSON 与无 Content-Length 分块流式请求均返回 413。"""
    oversized = b"{" + b" " * (4 * 1024 * 1024 + 1024) + b"}"
    with_length = await client.post(
        "/api/v1/projects",
        content=oversized,
        headers={"Content-Type": "application/json"},
    )
    assert with_length.status_code == 413
    assert with_length.json() == {"detail": "Request payload too large"}

    normal = await client.post("/api/v1/projects", json={"name": "Small JSON OK"})
    assert normal.status_code == 201, normal.text

    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/api/v1/projects",
        "raw_path": b"/api/v1/projects",
        "query_string": b"",
        "root_path": "",
        "headers": [
            (b"host", b"testserver"),
            (b"content-type", b"application/json"),
        ],
        "client": ("127.0.0.1", 12345),
        "server": ("testserver", 80),
    }
    chunks_sent = 0

    async def receive() -> dict[str, Any]:
        nonlocal chunks_sent
        if chunks_sent >= 6:
            return {"type": "http.request", "body": b"", "more_body": False}
        chunks_sent += 1
        return {
            "type": "http.request",
            "body": b"a" * (1024 * 1024),
            "more_body": True,
        }

    sent_messages: list[dict[str, Any]] = []

    async def send(message: dict[str, Any]) -> None:
        sent_messages.append(message)

    await app(scope, receive, send)
    start_message = next(
        item for item in sent_messages if item["type"] == "http.response.start"
    )
    assert start_message["status"] == 413
    body = b"".join(
        item.get("body", b"")
        for item in sent_messages
        if item["type"] == "http.response.body"
    )
    assert json.loads(body) == {"detail": "Request payload too large"}
    assert chunks_sent < 6


async def test_single_delete_case_prunes_suite_links_and_syncs_yaml(
    client: httpx.AsyncClient,
    db_engine: Engine,
    tmp_path: Path,
) -> None:
    """单条 DELETE /cases/{cid} 同步清理套件引用与 suites.yaml 并记录审计。"""
    factory = _session_factory(db_engine)
    project_resp = await client.post(
        "/api/v1/projects",
        json={"name": "R1 Case Delete"},
    )
    assert project_resp.status_code == 201, project_resp.text
    pid = int(project_resp.json()["id"])

    env_resp = await client.post(
        f"/api/v1/projects/{pid}/environments",
        json={"name": "local", "base_url": "http://127.0.0.1:9999"},
    )
    assert env_resp.status_code == 201, env_resp.text

    case_ids: list[int] = []
    for code in ("R1_DEL_A", "R1_DEL_B"):
        case_resp = await client.post(
            f"/api/v1/projects/{pid}/cases",
            json={
                "case_code": code,
                "name": f"Case {code}",
                "case_type": "positive",
                "request": {"method": "GET", "path": "/ping"},
                "assertions": [{"type": "status_code", "expected": 200}],
            },
        )
        assert case_resp.status_code == 201, case_resp.text
        case_ids.append(int(case_resp.json()["id"]))
    deleted_id, kept_id = case_ids

    suite_resp = await client.post(
        f"/api/v1/projects/{pid}/suites",
        json={"name": "Suite Delete", "case_ids": case_ids},
    )
    assert suite_resp.status_code == 201, suite_resp.text
    suite_id = int(suite_resp.json()["id"])

    del_resp = await client.delete(f"/api/v1/cases/{deleted_id}")
    assert del_resp.status_code == 200, del_resp.text

    with factory() as db:
        suite_row = db.get(TestSuite, suite_id)
        assert suite_row is not None
        assert suite_row.case_ids == [kept_id]
        audit = db.scalars(
            select(AuditLog)
            .where(
                AuditLog.action == "case.delete",
                AuditLog.resource_id == str(deleted_id),
            )
            .order_by(AuditLog.id.desc())
        ).first()
        assert audit is not None
        assert audit.detail.get("suites_updated") == 1
        expanded, _ = expand_suite_execution_cases(db, suite_row)
        assert [tc.id for tc in expanded] == [kept_id]

    suite_yaml = tmp_path / "cases" / f"project_{pid}" / "suites.yaml"
    assert suite_yaml.is_file()
    suite_doc = yaml.safe_load(suite_yaml.read_text(encoding="utf-8"))
    assert suite_doc["suites"][0]["case_codes"] == ["R1_DEL_B"]


async def test_rerun_incomplete_rejects_when_no_incomplete_cases_remain(
    client: httpx.AsyncClient,
    db_engine: Engine,
) -> None:
    """失败用例已被移出套件时，rerun-incomplete 必须 400 且不创建新批次。"""
    factory = _session_factory(db_engine)
    with factory() as db:
        project = Project(name="R1 Rerun Guard")
        db.add(project)
        db.flush()
        env = Environment(
            project_id=project.id,
            name="local",
            base_url="http://127.0.0.1:9999",
        )
        db.add(env)
        setup_case = TestCase(
            project_id=project.id,
            case_code="R1_RERUN_SETUP",
            module="r1",
            name="setup step",
            case_type="positive",
            phase="setup",
            request_data={"method": "GET", "path": "/setup"},
            assertions=[{"type": "status_code", "expected": 200}],
        )
        pass_case = TestCase(
            project_id=project.id,
            case_code="R1_RERUN_PASS",
            module="r1",
            name="passing step",
            case_type="positive",
            request_data={"method": "GET", "path": "/pass"},
            assertions=[{"type": "status_code", "expected": 200}],
        )
        removed_case = TestCase(
            project_id=project.id,
            case_code="R1_RERUN_REMOVED",
            module="r1",
            name="removed failing step",
            case_type="negative",
            request_data={"method": "GET", "path": "/fail"},
            assertions=[{"type": "status_code", "expected": 200}],
        )
        db.add_all([setup_case, pass_case, removed_case])
        db.flush()
        suite_plain = TestSuite(
            project_id=project.id,
            name="Plain Suite",
            case_ids=[pass_case.id],
        )
        suite_with_setup = TestSuite(
            project_id=project.id,
            name="Setup Suite",
            case_ids=[setup_case.id],
        )
        db.add_all([suite_plain, suite_with_setup])
        db.flush()
        run_plain = TestRun(
            suite_id=suite_plain.id,
            env_id=env.id,
            status="completed",
            total=1,
            failed=1,
        )
        run_setup = TestRun(
            suite_id=suite_with_setup.id,
            env_id=env.id,
            status="completed",
            total=1,
            failed=1,
        )
        db.add_all([run_plain, run_setup])
        db.flush()
        for run_obj in (run_plain, run_setup):
            db.add(
                CaseResult(
                    run_id=run_obj.id,
                    case_id=removed_case.id,
                    case_name="removed failing step",
                    status="failed",
                    duration_ms=1,
                )
            )
        db.commit()
        run_ids = (int(run_plain.id), int(run_setup.id))
        before_count = int(db.scalar(select(func.count(TestRun.id))) or 0)

    for run_id in run_ids:
        resp = await client.post(f"/api/v1/runs/{run_id}/rerun-incomplete")
        assert resp.status_code == 400, resp.text
        assert resp.json()["detail"] == (
            "No incomplete test cases remain in the suite to rerun"
        )

    with factory() as db:
        after_count = int(db.scalar(select(func.count(TestRun.id))) or 0)
        assert after_count == before_count


async def test_data_file_overwrite_flag_protects_existing_files(
    client: httpx.AsyncClient,
) -> None:
    """overwrite=false 同名返回 409 且不覆盖既有数据，默认 true 维持兼容。"""
    project_resp = await client.post(
        "/api/v1/projects",
        json={"name": "R1 Data Overwrite"},
    )
    assert project_resp.status_code == 201, project_resp.text
    pid = int(project_resp.json()["id"])

    first_rows = [{"name": "alice", "age": 1}]
    second_rows = [{"name": "bob", "age": 2}]

    created = await client.put(
        f"/api/v1/projects/{pid}/data-files/demo.yaml",
        params={"overwrite": "false"},
        json={"rows": first_rows},
    )
    assert created.status_code == 200, created.text
    assert created.json()["rows"] == first_rows

    conflict = await client.put(
        f"/api/v1/projects/{pid}/data-files/demo.yaml",
        params={"overwrite": "false"},
        json={"rows": second_rows},
    )
    assert conflict.status_code == 409
    assert conflict.json()["detail"] == "Data file 'demo.yaml' already exists"
    still = await client.get(f"/api/v1/projects/{pid}/data-files/demo.yaml")
    assert still.status_code == 200
    assert still.json()["rows"] == first_rows

    overwritten = await client.put(
        f"/api/v1/projects/{pid}/data-files/demo.yaml",
        params={"overwrite": "true"},
        json={"rows": second_rows},
    )
    assert overwritten.status_code == 200, overwritten.text
    assert overwritten.json()["rows"] == second_rows

    legacy = await client.put(
        f"/api/v1/projects/{pid}/data-files/demo.yaml",
        json={"rows": first_rows},
    )
    assert legacy.status_code == 200, legacy.text
    assert legacy.json()["rows"] == first_rows

    csv_new = await client.post(
        f"/api/v1/projects/{pid}/data-files/import",
        params={"overwrite": "false"},
        files={"file": ("fresh.csv", b"name,age\nalice,1\n", "text/csv")},
    )
    assert csv_new.status_code == 200, csv_new.text
    assert csv_new.json()["filename"] == "fresh.yaml"
    assert csv_new.json()["row_count"] == 1

    csv_conflict = await client.post(
        f"/api/v1/projects/{pid}/data-files/import",
        params={"overwrite": "false"},
        files={"file": ("fresh.csv", b"name,age\nbob,2\n", "text/csv")},
    )
    assert csv_conflict.status_code == 409
    assert csv_conflict.json()["detail"] == "Data file 'fresh.yaml' already exists"
    fresh_rows = await client.get(f"/api/v1/projects/{pid}/data-files/fresh.yaml")
    assert fresh_rows.status_code == 200
    assert fresh_rows.json()["row_count"] == 1

    csv_overwrite = await client.post(
        f"/api/v1/projects/{pid}/data-files/import",
        params={"overwrite": "true"},
        files={
            "file": (
                "fresh.csv",
                b"name,age\nbob,2\ncarol,3\n",
                "text/csv",
            )
        },
    )
    assert csv_overwrite.status_code == 200, csv_overwrite.text
    assert csv_overwrite.json()["row_count"] == 2

    clash_setup = await client.put(
        f"/api/v1/projects/{pid}/data-files/clash.yaml",
        params={"overwrite": "false"},
        json={"rows": [{"k": "v"}]},
    )
    assert clash_setup.status_code == 200, clash_setup.text
    clash_import = await client.post(
        f"/api/v1/projects/{pid}/data-files/import",
        params={"overwrite": "false"},
        files={"file": ("clash.csv", b"k\nv\n", "text/csv")},
    )
    assert clash_import.status_code == 409
    assert clash_import.json()["detail"] == "Data file 'clash.yaml' already exists"


async def test_anti_enumeration_pairs_and_viewer_write_forbidden(tmp_path: Path) -> None:
    """不存在 ID 与跨项目非成员访问返回逐字节一致的 404，项目内 viewer 写操作 403。"""
    reset_coordinator()
    settings = _make_rbac_settings(tmp_path)
    engine, factory = init_isolated_db(settings, with_admin=False)
    try:
        with factory() as db:
            viewer = User(
                username="r1a_viewer",
                email="v@r1a.local",
                password_hash=hash_password("ViewerPass123!"),
                is_superadmin=False,
                is_active=True,
                token_version=1,
            )
            maint = User(
                username="r1a_maint",
                email="m@r1a.local",
                password_hash=hash_password("MaintPass123!"),
                is_superadmin=False,
                is_active=True,
                token_version=1,
            )
            outsider = User(
                username="r1a_out",
                email="o@r1a.local",
                password_hash=hash_password("OutsiderPass123!"),
                is_superadmin=False,
                is_active=True,
                token_version=1,
            )
            db.add_all([viewer, maint, outsider])
            db.flush()
            project_a = Project(name="R1 Routes A")
            project_b = Project(name="R1 Routes B")
            db.add_all([project_a, project_b])
            db.flush()
            db.add_all(
                [
                    ProjectMember(
                        project_id=project_a.id,
                        user_id=viewer.id,
                        role="viewer",
                    ),
                    ProjectMember(
                        project_id=project_a.id,
                        user_id=maint.id,
                        role="maintainer",
                    ),
                ]
            )
            env_a = Environment(
                project_id=project_a.id,
                name="env-a",
                base_url="http://127.0.0.1:9999",
            )
            env_b = Environment(
                project_id=project_b.id,
                name="env-b",
                base_url="http://127.0.0.1:9999",
            )
            case_a = TestCase(
                project_id=project_a.id,
                case_code="R1A_CASE",
                module="r1",
                name="local case",
                case_type="positive",
                request_data={"method": "GET", "path": "/ping"},
                assertions=[{"type": "status_code", "target": "", "expected": 200}],
            )
            case_b = TestCase(
                project_id=project_b.id,
                case_code="R1B_CASE",
                module="r1",
                name="foreign case",
                case_type="positive",
                request_data={"method": "GET", "path": "/ping"},
                assertions=[{"type": "status_code", "target": "", "expected": 200}],
            )
            db.add_all([env_a, env_b, case_a, case_b])
            db.flush()
            suite_a = TestSuite(
                project_id=project_a.id,
                name="Suite A",
                case_ids=[case_a.id],
            )
            suite_b = TestSuite(
                project_id=project_b.id,
                name="Suite B",
                case_ids=[case_b.id],
            )
            db.add_all([suite_a, suite_b])
            db.flush()
            run_a = TestRun(
                suite_id=suite_a.id,
                env_id=env_a.id,
                status="running",
                total=1,
            )
            run_b = TestRun(
                suite_id=suite_b.id,
                env_id=env_b.id,
                status="completed",
                total=1,
            )
            db.add_all([run_a, run_b])
            db.flush()
            result_a = CaseResult(
                run_id=run_a.id,
                case_id=case_a.id,
                case_name="local case",
                status="failed",
                duration_ms=1,
            )
            result_b = CaseResult(
                run_id=run_b.id,
                case_id=case_b.id,
                case_name="foreign case",
                status="failed",
                duration_ms=1,
            )
            db.add_all([result_a, result_b])
            db.commit()
            pid_a = int(project_a.id)
            env_a_id = int(env_a.id)
            env_b_id = int(env_b.id)
            case_a_id = int(case_a.id)
            case_b_id = int(case_b.id)
            run_a_id = int(run_a.id)
            run_b_id = int(run_b.id)
            result_a_id = int(result_a.id)
            result_b_id = int(result_b.id)
            viewer_token, _ = create_access_token(viewer, settings=settings)
            maint_token, _ = create_access_token(maint, settings=settings)
            outsider_token, _ = create_access_token(outsider, settings=settings)
        viewer_h = {"Authorization": f"Bearer {viewer_token}"}
        maint_h = {"Authorization": f"Bearer {maint_token}"}
        outsider_h = {"Authorization": f"Bearer {outsider_token}"}

        async with _rbac_client(settings, factory) as client:
            not_found = b'{"detail":"Not found"}'

            async def _assert_get_pair(foreign_path: str, missing_path: str) -> None:
                foreign = await client.get(foreign_path, headers=viewer_h)
                missing = await client.get(missing_path, headers=viewer_h)
                assert foreign.status_code == 404, foreign.text
                assert missing.status_code == 404, missing.text
                assert foreign.content == missing.content == not_found

            await _assert_get_pair(
                f"/api/v1/cases/{case_b_id}",
                "/api/v1/cases/999999",
            )
            await _assert_get_pair(
                f"/api/v1/cases/{case_b_id}/yaml",
                "/api/v1/cases/999999/yaml",
            )
            await _assert_get_pair(
                f"/api/v1/runs/{run_b_id}",
                "/api/v1/runs/999999",
            )
            await _assert_get_pair(
                f"/api/v1/runs/{run_b_id}/case-results",
                "/api/v1/runs/999999/case-results",
            )
            await _assert_get_pair(
                f"/api/v1/case-results/{result_b_id}",
                "/api/v1/case-results/999999",
            )

            env_foreign = await client.put(
                f"/api/v1/projects/{pid_a}/environments/{env_b_id}",
                headers=maint_h,
                json={"name": "Rename"},
            )
            env_missing = await client.put(
                f"/api/v1/projects/{pid_a}/environments/999999",
                headers=maint_h,
                json={"name": "Rename"},
            )
            assert env_foreign.status_code == 404, env_foreign.text
            assert env_missing.status_code == 404, env_missing.text
            assert env_foreign.content == env_missing.content == not_found

            local_case = await client.get(
                f"/api/v1/cases/{case_a_id}",
                headers=viewer_h,
            )
            assert local_case.status_code == 200, local_case.text
            local_yaml = await client.get(
                f"/api/v1/cases/{case_a_id}/yaml",
                headers=viewer_h,
            )
            assert local_yaml.status_code == 200, local_yaml.text

            outsider_case = await client.get(
                f"/api/v1/cases/{case_a_id}",
                headers=outsider_h,
            )
            assert outsider_case.status_code == 404
            assert outsider_case.content == not_found

            viewer_put = await client.put(
                f"/api/v1/cases/{case_a_id}",
                headers=viewer_h,
                json={"name": "Viewer Edit"},
            )
            assert viewer_put.status_code == 403
            viewer_delete = await client.delete(
                f"/api/v1/cases/{case_a_id}",
                headers=viewer_h,
            )
            assert viewer_delete.status_code == 403
            viewer_clone = await client.post(
                f"/api/v1/cases/{case_a_id}/clone",
                headers=viewer_h,
            )
            assert viewer_clone.status_code == 403
            viewer_cancel = await client.post(
                f"/api/v1/runs/{run_a_id}/cancel",
                headers=viewer_h,
            )
            assert viewer_cancel.status_code == 403
            viewer_diag = await client.post(
                f"/api/v1/case-results/{result_a_id}/diagnose",
                headers=viewer_h,
                json={},
            )
            assert viewer_diag.status_code == 403
            viewer_env_write = await client.put(
                f"/api/v1/projects/{pid_a}/environments/{env_a_id}",
                headers=viewer_h,
                json={"name": "Viewer Env"},
            )
            assert viewer_env_write.status_code == 403
    finally:
        reset_coordinator()
        engine.dispose()
