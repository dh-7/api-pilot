"""R1-WP03 回归测试：防枚举 404 契约、token_version 原子自增与最后超管事务锁。"""

from __future__ import annotations

import threading
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import jwt
import pytest
from fastapi import HTTPException
from helpers import init_isolated_db, make_test_settings, override_app_env
from sqlalchemy import select
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import Session, sessionmaker
from starlette.requests import Request

from api_pilot.api.auth import delete_user, update_user
from api_pilot.core.config import Settings
from api_pilot.core.observability import request_id_ctx
from api_pilot.core.redis_coord import reset_coordinator
from api_pilot.core.security import hash_password
from api_pilot.main import app
from api_pilot.models import (
    AuditLog,
    Environment,
    Project,
    ProjectMember,
    TestCase,
    TestSuite,
    User,
)
from api_pilot.schemas import UserUpdate
from api_pilot.services.auth_service import (
    AuthPrincipal,
    bump_user_token_version,
    count_active_superadmins,
    count_active_superadmins_locked,
    create_access_token,
    lock_active_superadmins,
    record_audit_log,
)


def _make_settings(tmp_path: Path, db_name: str = "r1_wp03.db", **overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "auth_enabled": True,
        "webhook_secret": "",
        "apipilot_secret_key": "r1-wp03-secret-key-at-least-32-bytes-long",
        "rate_limit_login_per_minute": 200,
        "rate_limit_llm_per_minute": 200,
    }
    defaults.update(overrides)
    return make_test_settings(tmp_path, db_name, defaults)


@asynccontextmanager
async def _app_client(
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


def _token_tv(token: str, settings: Settings) -> int:
    payload = jwt.decode(token, settings.apipilot_secret_key, algorithms=["HS256"])
    return int(payload["tv"])


def _fake_request() -> Request:
    return Request(
        {
            "type": "http",
            "method": "PUT",
            "path": "/api/v1/users/1",
            "headers": [],
            "query_string": b"",
            "client": ("127.0.0.1", 12345),
            "server": ("testserver", 80),
            "scheme": "http",
        }
    )


def _seed_rbac_dataset(
    factory: sessionmaker[Session],
    settings: Settings,
) -> dict[str, Any]:
    with factory() as db:
        viewer = User(
            username="r1_viewer",
            email="viewer@r1.local",
            password_hash=hash_password("ViewerPass123!"),
            is_superadmin=False,
            is_active=True,
            token_version=1,
        )
        maintainer = User(
            username="r1_maint",
            email="maint@r1.local",
            password_hash=hash_password("MaintPass123!"),
            is_superadmin=False,
            is_active=True,
            token_version=1,
        )
        outsider = User(
            username="r1_outsider",
            email="outsider@r1.local",
            password_hash=hash_password("OutsidePass123!"),
            is_superadmin=False,
            is_active=True,
            token_version=1,
        )
        db.add_all([viewer, maintainer, outsider])
        db.flush()
        project_a = Project(name="R1 AntiEnum A")
        project_b = Project(name="R1 AntiEnum B")
        db.add_all([project_a, project_b])
        db.flush()
        db.add_all(
            [
                ProjectMember(project_id=project_a.id, user_id=viewer.id, role="viewer"),
                ProjectMember(
                    project_id=project_a.id,
                    user_id=maintainer.id,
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
        suite_a = TestSuite(project_id=project_a.id, name="Suite A", case_ids=[])
        suite_b = TestSuite(project_id=project_b.id, name="Suite B", case_ids=[])
        case_b = TestCase(
            project_id=project_b.id,
            case_code="R1B_CASE",
            module="r1",
            name="foreign case",
            case_type="positive",
            request_data={"method": "GET", "path": "/ping"},
            assertions=[{"type": "status_code", "target": "", "expected": 200}],
        )
        db.add_all([env_a, env_b, suite_a, suite_b, case_b])
        db.commit()
        viewer_token, _ = create_access_token(viewer, settings=settings)
        maint_token, _ = create_access_token(maintainer, settings=settings)
        outsider_token, _ = create_access_token(outsider, settings=settings)
        return {
            "pid_a": int(project_a.id),
            "pid_b": int(project_b.id),
            "sid_a": int(suite_a.id),
            "sid_b": int(suite_b.id),
            "env_a": int(env_a.id),
            "env_b": int(env_b.id),
            "case_b": int(case_b.id),
            "h_viewer": {"Authorization": f"Bearer {viewer_token}"},
            "h_maint": {"Authorization": f"Bearer {maint_token}"},
            "h_out": {"Authorization": f"Bearer {outsider_token}"},
        }


async def test_r1_wp03_anti_enumeration_contract(tmp_path: Path) -> None:
    reset_coordinator()
    settings = _make_settings(tmp_path)
    engine, factory = init_isolated_db(settings, with_admin=False)
    try:
        data = _seed_rbac_dataset(factory, settings)
        pid_a = data["pid_a"]
        pid_b = data["pid_b"]
        sid_a = data["sid_a"]
        sid_b = data["sid_b"]
        env_a_id = data["env_a"]
        env_b_id = data["env_b"]
        case_b_id = data["case_b"]
        h_viewer = data["h_viewer"]
        h_maint = data["h_maint"]
        h_out = data["h_out"]
        async with _app_client(settings, factory) as client:
            not_found = b'{"detail":"Not found"}'

            missing_project = await client.get("/api/v1/projects/999999", headers=h_out)
            outsider_project = await client.get(f"/api/v1/projects/{pid_a}", headers=h_out)
            viewer_foreign_project = await client.get(
                f"/api/v1/projects/{pid_b}", headers=h_viewer
            )
            assert missing_project.status_code == 404
            assert outsider_project.status_code == 404
            assert viewer_foreign_project.status_code == 404
            assert missing_project.content == outsider_project.content == not_found
            assert viewer_foreign_project.content == not_found
            member_project = await client.get(f"/api/v1/projects/{pid_a}", headers=h_viewer)
            assert member_project.status_code == 200

            missing_suite = await client.get("/api/v1/suites/999999", headers=h_out)
            foreign_suite = await client.get(f"/api/v1/suites/{sid_b}", headers=h_out)
            viewer_foreign_suite = await client.get(f"/api/v1/suites/{sid_b}", headers=h_viewer)
            assert missing_suite.status_code == 404
            assert foreign_suite.status_code == 404
            assert viewer_foreign_suite.status_code == 404
            assert missing_suite.content == foreign_suite.content == not_found
            assert viewer_foreign_suite.content == not_found
            member_suite = await client.get(f"/api/v1/suites/{sid_a}", headers=h_viewer)
            assert member_suite.status_code == 200

            put_missing_suite = await client.put(
                "/api/v1/suites/999999", headers=h_maint, json={"name": "X"}
            )
            put_foreign_suite = await client.put(
                f"/api/v1/suites/{sid_b}", headers=h_out, json={"name": "X"}
            )
            assert put_missing_suite.status_code == 404
            assert put_foreign_suite.status_code == 404
            assert put_missing_suite.content == put_foreign_suite.content == not_found

            # 项目内 viewer 写操作保持 403，且不回显项目/资源 ID
            viewer_suite_write = await client.put(
                f"/api/v1/suites/{sid_a}",
                headers=h_viewer,
                json={"name": "Viewer Rename"},
            )
            assert viewer_suite_write.status_code == 403
            assert str(pid_a) not in viewer_suite_write.text
            viewer_suite_create = await client.post(
                f"/api/v1/projects/{pid_a}/suites",
                headers=h_viewer,
                json={"name": "Viewer Suite", "case_ids": []},
            )
            assert viewer_suite_create.status_code == 403
            assert str(pid_a) not in viewer_suite_create.text

            # _validate_suite_case_ids：不存在用例与他项目用例统一 404 文案
            missing_case = await client.post(
                f"/api/v1/projects/{pid_a}/suites",
                headers=h_maint,
                json={"name": "Bad Missing Case", "case_ids": [999999]},
            )
            foreign_case = await client.post(
                f"/api/v1/projects/{pid_a}/suites",
                headers=h_maint,
                json={"name": "Bad Foreign Case", "case_ids": [case_b_id]},
            )
            assert missing_case.status_code == 404
            assert foreign_case.status_code == 404
            assert missing_case.json()["detail"] == "Test case 999999 not found"
            assert foreign_case.json()["detail"] == f"Test case {case_b_id} not found"
            assert "does not belong to project" not in missing_case.text
            assert "does not belong to project" not in foreign_case.text
            norm_missing = missing_case.json()["detail"].replace("999999", "<id>")
            norm_foreign = foreign_case.json()["detail"].replace(str(case_b_id), "<id>")
            assert norm_missing == norm_foreign

            async def _trigger(
                headers: dict[str, str], payload: dict[str, Any]
            ) -> httpx.Response:
                return await client.post(
                    "/api/v1/webhooks/trigger", headers=headers, json=payload
                )

            wh_missing = await _trigger(
                h_out,
                {"suite_id": 999999, "env_id": env_a_id, "wait": False},
            )
            wh_foreign = await _trigger(
                h_out,
                {"suite_id": sid_b, "env_id": env_b_id, "wait": False},
            )
            wh_cross = await _trigger(
                h_maint,
                {
                    "project_id": pid_a,
                    "suite_id": sid_b,
                    "env_id": env_b_id,
                    "wait": False,
                },
            )
            wh_name_missing = await _trigger(
                h_maint,
                {
                    "project_id": pid_a,
                    "suite_name": "No Such Suite",
                    "env_id": env_a_id,
                    "wait": False,
                },
            )
            wh_project_denied = await _trigger(
                h_out,
                {
                    "project_id": pid_a,
                    "suite_id": sid_a,
                    "env_id": env_a_id,
                    "wait": False,
                },
            )
            for resp in (
                wh_missing,
                wh_foreign,
                wh_cross,
                wh_name_missing,
                wh_project_denied,
            ):
                assert resp.status_code == 404, resp.text
                assert resp.content == not_found

            viewer_wh_project = await _trigger(
                h_viewer,
                {
                    "project_id": pid_a,
                    "suite_id": sid_a,
                    "env_id": env_a_id,
                    "wait": False,
                },
            )
            assert viewer_wh_project.status_code == 403
            assert str(pid_a) not in viewer_wh_project.text
            viewer_wh_suite_only = await _trigger(
                h_viewer,
                {"suite_id": sid_a, "env_id": env_a_id, "wait": False},
            )
            assert viewer_wh_suite_only.status_code == 403
            assert str(pid_a) not in viewer_wh_suite_only.text
    finally:
        reset_coordinator()
        engine.dispose()


async def test_r1_wp03_token_version_atomic_increment(tmp_path: Path) -> None:
    reset_coordinator()
    settings = _make_settings(tmp_path, "r1_token.db")
    engine, factory = init_isolated_db(settings, with_admin=True)
    try:
        old_pw = "InitPass123!"
        new_pw = "NextPass456!"
        final_pw = "FinalPass789!"
        with factory() as db:
            user = User(
                username="r1_tok_user",
                email="tok@r1.local",
                password_hash=hash_password(old_pw),
                is_superadmin=False,
                is_active=True,
                token_version=1,
            )
            db.add(user)
            db.commit()
            db.refresh(user)
            uid = int(user.id)
            admin = db.scalars(
                select(User).where(User.username == settings.initial_admin_username)
            ).first()
            assert admin is not None
            admin_token, _ = create_access_token(admin, settings=settings)
        admin_hdr = {"Authorization": f"Bearer {admin_token}"}

        async with _app_client(settings, factory) as client:

            async def _login(password: str) -> str:
                resp = await client.post(
                    "/api/v1/auth/login",
                    json={"username": "r1_tok_user", "password": password},
                )
                assert resp.status_code == 200, resp.text
                return str(resp.json()["access_token"])

            token1 = await _login(old_pw)
            assert _token_tv(token1, settings) == 1

            chg = await client.post(
                "/api/v1/auth/change-password",
                headers={"Authorization": f"Bearer {token1}"},
                json={"current_password": old_pw, "new_password": new_pw},
            )
            assert chg.status_code == 200, chg.text
            token2 = str(chg.json()["access_token"])
            with factory() as db:
                row = db.get(User, uid)
                assert row is not None
                assert row.token_version == 2
            assert _token_tv(token2, settings) == 2
            old_me = await client.get(
                "/api/v1/auth/me", headers={"Authorization": f"Bearer {token1}"}
            )
            assert old_me.status_code == 401
            new_me = await client.get(
                "/api/v1/auth/me", headers={"Authorization": f"Bearer {token2}"}
            )
            assert new_me.status_code == 200

            logout_resp = await client.post(
                "/api/v1/auth/logout",
                headers={"Authorization": f"Bearer {token2}"},
            )
            assert logout_resp.status_code == 200
            with factory() as db:
                row = db.get(User, uid)
                assert row is not None
                assert row.token_version == 3
            logged_out_me = await client.get(
                "/api/v1/auth/me", headers={"Authorization": f"Bearer {token2}"}
            )
            assert logged_out_me.status_code == 401

            token3 = await _login(new_pw)
            assert _token_tv(token3, settings) == 3
            upd = await client.put(
                f"/api/v1/users/{uid}",
                headers=admin_hdr,
                json={"password": final_pw},
            )
            assert upd.status_code == 200, upd.text
            with factory() as db:
                row = db.get(User, uid)
                assert row is not None
                assert row.token_version == 4
            revoked_me = await client.get(
                "/api/v1/auth/me", headers={"Authorization": f"Bearer {token3}"}
            )
            assert revoked_me.status_code == 401

            token4 = await _login(final_pw)
            assert _token_tv(token4, settings) == 4
    finally:
        reset_coordinator()
        engine.dispose()


def test_r1_wp03_bump_token_version_sql_atomicity(tmp_path: Path) -> None:
    reset_coordinator()
    settings = _make_settings(tmp_path, "r1_token_atomic.db")
    engine, factory = init_isolated_db(settings, with_admin=False)
    try:
        with factory() as db:
            user = User(
                username="r1_atomic",
                email="atomic@r1.local",
                password_hash=hash_password("AtomicPass123!"),
                is_superadmin=False,
                is_active=True,
                token_version=1,
            )
            db.add(user)
            db.commit()
            db.refresh(user)
            uid = int(user.id)

        with factory() as stale_db, factory() as work_db:
            stale_user = stale_db.get(User, uid)
            assert stale_user is not None
            assert stale_user.token_version == 1
            assert bump_user_token_version(work_db, uid) == 2
            work_db.commit()
            assert bump_user_token_version(work_db, uid) == 3
            work_db.commit()
            # stale ORM 实例随后仅改其他字段，不得把 token_version 写回旧值
            stale_user.email = "stale@r1.local"
            stale_db.flush()
            stale_db.commit()
            stale_db.refresh(stale_user)
            assert stale_user.token_version == 3
            assert stale_user.email == "stale@r1.local"

        rounds = 5
        barrier = threading.Barrier(2)
        observed: list[list[int]] = [[], []]
        errors: list[BaseException] = []

        def _worker(slot: int) -> None:
            try:
                barrier.wait(timeout=10)
                with factory() as db:
                    for _ in range(rounds):
                        version = bump_user_token_version(db, uid)
                        assert version is not None
                        db.commit()
                        observed[slot].append(version)
            except BaseException as exc:
                errors.append(exc)

        threads = [
            threading.Thread(target=_worker, args=(slot,), daemon=True)
            for slot in range(2)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        assert all(not thread.is_alive() for thread in threads)
        assert errors == []
        all_versions = observed[0] + observed[1]
        assert len(all_versions) == 2 * rounds
        assert len(set(all_versions)) == 2 * rounds
        with factory() as db:
            row = db.get(User, uid)
            assert row is not None
            assert row.token_version == 3 + 2 * rounds
            assert bump_user_token_version(db, 99999999) is None
    finally:
        reset_coordinator()
        engine.dispose()


async def test_r1_wp03_last_active_superadmin_guard(tmp_path: Path) -> None:
    reset_coordinator()
    settings = _make_settings(tmp_path, "r1_last_admin.db")
    engine, factory = init_isolated_db(settings, with_admin=False)
    try:
        with factory() as db:
            root = User(
                username="r1_root",
                email="root@r1.local",
                password_hash=hash_password("RootPass123!"),
                is_superadmin=True,
                is_active=True,
                token_version=1,
            )
            db.add(root)
            db.commit()
            db.refresh(root)
            root_id = int(root.id)
            root_token, _ = create_access_token(root, settings=settings)
        root_hdr = {"Authorization": f"Bearer {root_token}"}

        async with _app_client(settings, factory) as client:
            demote = await client.put(
                f"/api/v1/users/{root_id}",
                headers=root_hdr,
                json={"is_superadmin": False},
            )
            assert demote.status_code == 400
            assert "last active superadmin" in demote.json()["detail"].lower()
            disable = await client.put(
                f"/api/v1/users/{root_id}",
                headers=root_hdr,
                json={"is_active": False},
            )
            assert disable.status_code == 400
            assert "last active superadmin" in disable.json()["detail"].lower()

        disabled_settings = settings.model_copy(update={"auth_enabled": False})
        async with _app_client(disabled_settings, factory) as client:
            delete_resp = await client.delete(f"/api/v1/users/{root_id}")
            assert delete_resp.status_code == 400
            assert "last active superadmin" in delete_resp.json()["detail"].lower()

        with factory() as db:
            row = db.get(User, root_id)
            assert row is not None
            assert row.is_superadmin is True
            assert row.is_active is True
            assert count_active_superadmins(db) == 1
    finally:
        reset_coordinator()
        engine.dispose()


@pytest.mark.parametrize("operation", ["demote", "disable", "delete"])
def test_r1_wp03_concurrent_last_superadmin_never_zero(
    tmp_path: Path,
    operation: str,
) -> None:
    reset_coordinator()
    settings = _make_settings(tmp_path, f"r1_conc_{operation}.db")
    engine, factory = init_isolated_db(settings, with_admin=False)
    try:
        with factory() as db:
            user_a = User(
                username="r1_conc_a",
                email="a@r1.local",
                password_hash=hash_password("ConcPass123!"),
                is_superadmin=True,
                is_active=True,
                token_version=1,
            )
            user_b = User(
                username="r1_conc_b",
                email="b@r1.local",
                password_hash=hash_password("ConcPass123!"),
                is_superadmin=True,
                is_active=True,
                token_version=1,
            )
            db.add_all([user_a, user_b])
            db.commit()
            db.refresh(user_a)
            db.refresh(user_b)
            a_id = int(user_a.id)
            b_id = int(user_b.id)
            a_name = user_a.username
            b_name = user_b.username
            assert count_active_superadmins(db) == 2

        principal_a = AuthPrincipal(
            user_id=a_id,
            username=a_name,
            is_superadmin=True,
            auth_method="jwt",
        )
        principal_b = AuthPrincipal(
            user_id=b_id,
            username=b_name,
            is_superadmin=True,
            auth_method="jwt",
        )
        barrier = threading.Barrier(2)
        outcomes: list[Any] = []
        outcomes_lock = threading.Lock()

        def _run(target_uid: int, principal: AuthPrincipal) -> None:
            outcome: Any = None
            db = factory()
            try:
                barrier.wait(timeout=10)
                request = _fake_request()
                if operation == "demote":
                    update_user(
                        target_uid,
                        UserUpdate(is_superadmin=False),
                        request,
                        db,
                        principal,
                    )
                elif operation == "disable":
                    update_user(
                        target_uid,
                        UserUpdate(is_active=False),
                        request,
                        db,
                        principal,
                    )
                else:
                    delete_user(target_uid, request, db, principal)
                outcome = 200
            except HTTPException as exc:
                outcome = exc.status_code
            except BaseException as exc:
                outcome = exc
            finally:
                db.close()
                with outcomes_lock:
                    outcomes.append(outcome)

        thread_a = threading.Thread(
            target=_run, args=(b_id, principal_a), daemon=True
        )
        thread_b = threading.Thread(
            target=_run, args=(a_id, principal_b), daemon=True
        )
        thread_a.start()
        thread_b.start()
        thread_a.join(timeout=60)
        thread_b.join(timeout=60)
        assert not thread_a.is_alive()
        assert not thread_b.is_alive()
        assert all(isinstance(item, int) for item in outcomes), outcomes
        assert sorted(outcomes) == [200, 400], outcomes
        with factory() as db:
            active = list(
                db.scalars(
                    select(User).where(
                        User.is_superadmin.is_(True),
                        User.is_active.is_(True),
                    )
                ).all()
            )
            assert len(active) == 1
    finally:
        reset_coordinator()
        engine.dispose()


class _FakePgDialect:
    name = "postgresql"


class _FakePgBind:
    dialect = _FakePgDialect()


class _FakeScalarRows:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def all(self) -> list[Any]:
        return list(self._rows)


class _FakePgSession:
    def __init__(self, rows: list[Any]) -> None:
        self.executed: list[str] = []
        self.statements: list[Any] = []
        self._rows = rows

    def get_bind(self) -> _FakePgBind:
        return _FakePgBind()

    def execute(self, statement: Any, parameters: Any = None) -> None:
        self.executed.append(str(statement))

    def scalars(self, statement: Any, *args: Any, **kwargs: Any) -> _FakeScalarRows:
        self.statements.append(statement)
        return _FakeScalarRows(self._rows)


def test_r1_wp03_postgres_advisory_lock_sql_path() -> None:
    fake = _FakePgSession(rows=[object(), object()])
    locked = lock_active_superadmins(fake, target_user_id=7)  # type: ignore[arg-type]
    assert len(locked) == 2
    assert len(fake.executed) == 1
    assert "SELECT pg_advisory_xact_lock(7109001)" in fake.executed[0]
    assert len(fake.statements) == 1
    compiled = str(fake.statements[0].compile(dialect=postgresql.dialect()))
    assert "FOR UPDATE" in compiled.upper()
    assert "ORDER BY users.id" in compiled

    fake_count = _FakePgSession(rows=[object()])
    count = count_active_superadmins_locked(
        fake_count, target_user_id=None  # type: ignore[arg-type]
    )
    assert count == 1
    assert len(fake_count.executed) == 1
    assert "SELECT pg_advisory_xact_lock(7109001)" in fake_count.executed[0]
    compiled_count = str(fake_count.statements[0].compile(dialect=postgresql.dialect()))
    assert "FOR UPDATE" in compiled_count.upper()


def test_r1_wp03_audit_log_truncates_overlong_fields(tmp_path: Path) -> None:
    reset_coordinator()
    settings = _make_settings(tmp_path, "r1_audit.db")
    engine, factory = init_isolated_db(settings, with_admin=False)
    try:
        long_resource = "r" * 1000
        long_text = "x" * 300
        principal = AuthPrincipal(
            user_id=None,
            username="u" * 300,
            is_superadmin=False,
            auth_method="jwt",
        )
        token = request_id_ctx.set("q" * 200)
        try:
            with factory() as db:
                entry = record_audit_log(
                    db,
                    action=long_text,
                    resource_type=long_text,
                    resource_id=long_resource,
                    principal=principal,
                    detail={"key": "value"},
                )
                entry_id = int(entry.id)
                assert entry.resource_id == long_resource[:512]
                assert len(entry.resource_id or "") == 512
                assert len(entry.action) == 100
                assert len(entry.resource_type) == 100
                assert len(entry.actor_username) == 100
                assert len(entry.request_id or "") == 64
            with factory() as db:
                row = db.get(AuditLog, entry_id)
                assert row is not None
                assert row.resource_id == long_resource[:512]
                assert len(row.request_id or "") == 64
        finally:
            request_id_ctx.reset(token)
    finally:
        reset_coordinator()
        engine.dispose()
