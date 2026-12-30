"""R1-FINAL3 回归测试：公开接口 H9 命名 profile 托管头清零与单接口落库失锁阻断。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.core.config import Settings
from api_pilot.core.llm_client import LLMClient
from api_pilot.models import (
    ApiEndpoint,
    Environment,
    Project,
    ProjectDataFile,
    TestCase,
    TestSuite,
)
from api_pilot.schemas.test_case import AssertionRule, RequestSpec, TestCaseSpec
from api_pilot.services.ai_gen import flow as flow_mod, single_endpoint as single_endpoint_mod
from api_pilot.services.ai_gen.flow import generate_flow_for_endpoints
from api_pilot.services.ai_gen.single_endpoint import generate_test_cases_for_endpoint
from api_pilot.services.ai_jobs.locks import ProjectPersistLockError
from api_pilot.services.case_hygiene import apply_pre_grounding_hygiene


def _public_endpoint(project_id: int = 1) -> ApiEndpoint:
    return ApiEndpoint(
        id=1,
        project_id=project_id,
        method="GET",
        path="/api/public/info",
        request_schema={"security": []},
        response_schema={"status_code": "200", "responses": {"200": {"schema": {}}}},
    )


def _public_spec() -> TestCaseSpec:
    return TestCaseSpec(
        case_code="TC_FINAL3_PUB_001",
        module="public",
        name="未携带认证凭据访问公开接口",
        case_type="security",
        priority="P0",
        preconditions=["服务可用"],
        steps=["发送 GET /api/public/info"],
        expected_result="公开接口应正常返回 200",
        auth_profile="admin",
        coverage_points=["security:missing_auth"],
        request=RequestSpec(
            method="GET",
            path="/api/public/info",
            headers={
                "Authorization": "Bearer {{auth_token}}",
                "X-Admin-Token": "admin-secret",
                "X-Custom-Auth": "static-secret",
                "X-Trace-Id": "keep-trace",
            },
        ),
        assertions=[AssertionRule(type="status_code", target="", expected=401)],
    )


def _assert_public_cleaned(spec: TestCaseSpec) -> None:
    assert spec.auth_profile == "none"
    headers = spec.request.headers
    assert headers["Authorization"] == ""
    assert headers["X-Admin-Token"] == ""
    assert headers["X-Custom-Auth"] == ""
    assert headers["X-Trace-Id"] == "keep-trace"


def _public_case_json() -> str:
    return json.dumps(
        {
            "cases": [
                {
                    "case_code": "TC_FINAL3_PUB_001",
                    "module": "public",
                    "name": "未携带认证凭据访问公开接口",
                    "case_type": "security",
                    "priority": "P0",
                    "preconditions": ["服务可用"],
                    "steps": ["发送 GET /api/public/info"],
                    "expected_result": "公开接口应正常返回 200",
                    "auth_profile": "admin",
                    "coverage_points": ["security:missing_auth"],
                    "request": {
                        "method": "GET",
                        "path": "/api/public/info",
                        "headers": {
                            "Authorization": "Bearer {{auth_token}}",
                            "X-Admin-Token": "admin-secret",
                            "X-Custom-Auth": "static-secret",
                            "X-Trace-Id": "keep-trace",
                        },
                    },
                    "extract": [],
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": 401}
                    ],
                }
            ]
        },
        ensure_ascii=False,
    )


def _positive_case_json(path: str = "/api/lock-check") -> str:
    return json.dumps(
        {
            "cases": [
                {
                    "case_code": "TC_FINAL3_LOCK_001",
                    "module": "lock",
                    "name": "查询接口正常返回",
                    "case_type": "positive",
                    "priority": "P0",
                    "preconditions": ["服务正常"],
                    "steps": [f"发送 GET {path}"],
                    "expected_result": "返回 200",
                    "request": {
                        "method": "GET",
                        "path": path,
                        "headers": {},
                        "query": {},
                    },
                    "extract": [],
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": 200}
                    ],
                }
            ]
        },
        ensure_ascii=False,
    )


def _seed_public_project(
    db_session: Session,
) -> tuple[Project, ApiEndpoint, Environment]:
    proj = Project(name="Final3PublicProj")
    db_session.add(proj)
    db_session.commit()
    db_session.refresh(proj)
    protected_ep = ApiEndpoint(
        project_id=proj.id,
        method="GET",
        path="/api/private/profile",
        request_schema={"security": [{"type": "http", "scheme": "bearer"}]},
        response_schema={"status_code": "200"},
    )
    public_ep = ApiEndpoint(
        project_id=proj.id,
        method="GET",
        path="/api/public/info",
        request_schema={"security": []},
        response_schema={"status_code": "200", "responses": {"200": {"schema": {}}}},
    )
    env = Environment(
        project_id=proj.id,
        name="final3-profile-env",
        base_url="http://127.0.0.1:9999",
        global_vars={},
        secret_vars={},
        auth_profiles={
            "admin": {"type": "http_login", "inject_header": "X-Admin-Token"}
        },
        default_headers={"X-Custom-Auth": "tok"},
    )
    db_session.add_all([protected_ep, public_ep, env])
    db_session.commit()
    db_session.refresh(public_ep)
    db_session.refresh(env)
    return proj, public_ep, env


# ---------------------------------------------------------------------------
# 1. FINAL-P1-58：公开接口 H9 清零全部命名 auth_profile 托管头并重置槽位
# ---------------------------------------------------------------------------


def test_p1_58_h9_direct_clears_named_profile_headers_and_resets_profile() -> None:
    # 同名 profile 托管头与默认托管头在请求中保留原始大小写展示
    cleaned, warnings = apply_pre_grounding_hygiene(
        [_public_spec()],
        _public_endpoint(),
        mode="single",
        auth_posture="public",
        inject_header="Authorization",
        managed_auth_headers={"X-Custom-Auth"},
        valid_auth_profiles=("admin",),
        profile_managed_headers={
            "admin": {"x-admin-token"},
            "viewer": {"x-viewer-token"},
            "none": {"x-custom-auth"},
        },
    )

    assert len(cleaned) == 1
    _assert_public_cleaned(cleaned[0])
    # 其余已声明命名 profile 的注入头同样显式置空
    headers = cleaned[0].request.headers
    assert any(
        str(k).lower() == "x-viewer-token" and v == ""
        for k, v in headers.items()
    )
    assert any(
        w.rule == "H9_public_endpoint_auth" and w.auto_fixed for w in warnings
    )


async def test_p1_58_single_endpoint_generation_clears_named_profile_headers(
    db_session: Session,
    tmp_path: Path,
) -> None:
    proj, public_ep, env = _seed_public_project(db_session)

    def _transport(_messages: list[dict[str, str]], _cfg: Any) -> str:
        return _public_case_json()

    result = await generate_test_cases_for_endpoint(
        db_session,
        public_ep,
        strategies=["security"],
        coverage_level="standard",
        env_id=env.id,
        probe=False,
        save=False,
        cases_dir=tmp_path / "cases",
        llm_client=LLMClient(transport=_transport),
        settings=Settings(llm_mode="mock"),
    )

    assert result.project_id == proj.id
    assert len(result.specs) == 1
    _assert_public_cleaned(result.specs[0])
    assert any(
        w.get("rule") == "H9_public_endpoint_auth"
        for w in result.quality_warnings
    )


async def test_p1_58_flow_generation_clears_named_profile_headers(
    db_session: Session,
) -> None:
    proj, public_ep, env = _seed_public_project(db_session)

    def _transport(_messages: list[dict[str, str]], _cfg: Any) -> str:
        return _public_case_json()

    result = await generate_flow_for_endpoints(
        db_session,
        proj.id,
        [public_ep],
        env_id=env.id,
        probe=False,
        save=False,
        create_suite=False,
        llm_client=LLMClient(transport=_transport),
        settings=Settings(llm_mode="mock"),
    )

    assert len(result.specs) == 1
    _assert_public_cleaned(result.specs[0])
    assert any(
        w.get("rule") == "H9_public_endpoint_auth"
        for w in result.quality_warnings
    )


# ---------------------------------------------------------------------------
# 2. FINAL-P1-47：single_endpoint 落库锁失锁 fail-closed，零用例零数据文件
# ---------------------------------------------------------------------------


class _LostPersistLock:
    """持锁进入后校验即抛 ProjectPersistLockError 的测试替身锁。"""

    async def __aenter__(self) -> _LostPersistLock:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        return None

    def assert_lock_held(self) -> None:
        raise ProjectPersistLockError("Project persist lock lost before commit")


async def test_p1_47_single_endpoint_lost_lock_blocks_all_persistence(
    db_session: Session,
    tmp_path: Path,
) -> None:
    proj = Project(name="Final3LockProj")
    db_session.add(proj)
    db_session.commit()
    db_session.refresh(proj)
    ep = ApiEndpoint(
        project_id=proj.id,
        method="GET",
        path="/api/lock-check",
        response_schema={"status_code": "200"},
    )
    db_session.add(ep)
    db_session.commit()
    db_session.refresh(ep)
    cases_dir = tmp_path / "cases"

    def _transport(_messages: list[dict[str, str]], _cfg: Any) -> str:
        return _positive_case_json()

    with pytest.raises(ProjectPersistLockError, match="lock lost before commit"):
        await generate_test_cases_for_endpoint(
            db_session,
            ep,
            strategies=["positive"],
            coverage_level="standard",
            probe=False,
            save=True,
            persist_lock=_LostPersistLock(),
            cases_dir=cases_dir,
            llm_client=LLMClient(transport=_transport),
            settings=Settings(llm_mode="mock"),
        )

    cases = list(
        db_session.scalars(
            select(TestCase).where(TestCase.project_id == proj.id)
        ).all()
    )
    data_files = list(
        db_session.scalars(
            select(ProjectDataFile).where(ProjectDataFile.project_id == proj.id)
        ).all()
    )
    assert cases == []
    assert data_files == []
    assert not cases_dir.exists() or not any(cases_dir.rglob("*.yaml"))


# ---------------------------------------------------------------------------
# 3. FINAL-P1-47：单事务提交前复检锁、锁内写 YAML 与流程失锁零半提交
# ---------------------------------------------------------------------------


class _SecondCheckFailsLock:
    """首次校验通过、第二次校验抛失锁异常的测试替身锁。"""

    def __init__(self) -> None:
        self.calls = 0

    async def __aenter__(self) -> _SecondCheckFailsLock:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        return None

    def assert_lock_held(self) -> None:
        self.calls += 1
        if self.calls >= 2:
            raise ProjectPersistLockError("Project persist lock lost before commit")


class _RecordingPersistLock:
    """记录进入/退出事件顺序的测试替身锁。"""

    def __init__(self, events: list[str]) -> None:
        self.events = events

    async def __aenter__(self) -> _RecordingPersistLock:
        self.events.append("lock_enter")
        return self

    async def __aexit__(self, *_exc: object) -> None:
        self.events.append("lock_exit")

    def assert_lock_held(self) -> None:
        self.events.append("lock_assert")


def _seed_lock_endpoint(
    db_session: Session,
    name: str,
    *,
    path: str = "/api/lock-check",
    request_schema: dict[str, Any] | None = None,
) -> tuple[Project, ApiEndpoint]:
    proj = Project(name=name)
    db_session.add(proj)
    db_session.commit()
    db_session.refresh(proj)
    ep = ApiEndpoint(
        project_id=proj.id,
        method="GET",
        path=path,
        request_schema=request_schema or {},
        response_schema={"status_code": "200"},
    )
    db_session.add(ep)
    db_session.commit()
    db_session.refresh(ep)
    return proj, ep


def _enable_yaml_write_recording(
    monkeypatch: pytest.MonkeyPatch,
    module: Any,
    events: list[str],
) -> None:
    orig_commit = Session.commit

    def _recording_commit(self: Session, *args: Any, **kwargs: Any) -> None:
        events.append("db_commit")
        orig_commit(self, *args, **kwargs)

    monkeypatch.setattr(Session, "commit", _recording_commit)
    real_write = module.write_yaml_mirrors_sync

    def _recording_write(writes: Any) -> None:
        events.append("yaml_write")
        real_write(writes)

    monkeypatch.setattr(module, "write_yaml_mirrors_sync", _recording_write)


async def test_p1_47_single_endpoint_lost_lock_after_prepare_blocks_all(
    db_session: Session,
    tmp_path: Path,
) -> None:
    proj, ep = _seed_lock_endpoint(
        db_session,
        "Final3SingleCommitLockProj",
        request_schema={
            "query_params": {"q": {"required": True, "schema": {"type": "string"}}}
        },
    )
    cases_dir = tmp_path / "cases"

    def _transport(_messages: list[dict[str, str]], _cfg: Any) -> str:
        return _positive_case_json()

    lock = _SecondCheckFailsLock()
    with pytest.raises(ProjectPersistLockError, match="lock lost before commit"):
        await generate_test_cases_for_endpoint(
            db_session,
            ep,
            strategies=["positive", "negative"],
            coverage_level="exhaustive",
            use_ddt_matrix=True,
            probe=False,
            save=True,
            persist_lock=lock,
            cases_dir=cases_dir,
            llm_client=LLMClient(transport=_transport),
            settings=Settings(llm_mode="mock"),
        )

    assert lock.calls == 2
    cases = list(
        db_session.scalars(select(TestCase).where(TestCase.project_id == proj.id)).all()
    )
    data_files = list(
        db_session.scalars(
            select(ProjectDataFile).where(ProjectDataFile.project_id == proj.id)
        ).all()
    )
    assert cases == []
    assert data_files == []
    assert not cases_dir.exists() or not any(cases_dir.rglob("*.yaml"))


async def test_p1_47_single_endpoint_writes_yaml_inside_lock(
    db_session: Session,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _proj, ep = _seed_lock_endpoint(db_session, "Final3SingleOrderProj")
    cases_dir = tmp_path / "cases"
    events: list[str] = []
    _enable_yaml_write_recording(monkeypatch, single_endpoint_mod, events)

    def _transport(_messages: list[dict[str, str]], _cfg: Any) -> str:
        return _positive_case_json()

    await generate_test_cases_for_endpoint(
        db_session,
        ep,
        strategies=["positive"],
        coverage_level="standard",
        probe=False,
        save=True,
        persist_lock=_RecordingPersistLock(events),
        cases_dir=cases_dir,
        llm_client=LLMClient(transport=_transport),
        settings=Settings(llm_mode="mock"),
    )

    lock_enter_idx = events.index("lock_enter")
    commit_idx = events.index("db_commit", lock_enter_idx)
    write_idx = events.index("yaml_write", commit_idx)
    lock_exit_idx = events.index("lock_exit", write_idx)
    assert lock_enter_idx < commit_idx < write_idx < lock_exit_idx
    assert any(cases_dir.rglob("*.yaml"))


async def test_p1_47_flow_writes_yaml_inside_lock(
    db_session: Session,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    proj, ep = _seed_lock_endpoint(
        db_session,
        "Final3FlowOrderProj",
        path="/api/flow-check",
    )
    cases_dir = tmp_path / "cases"
    events: list[str] = []
    _enable_yaml_write_recording(monkeypatch, flow_mod, events)

    def _transport(_messages: list[dict[str, str]], _cfg: Any) -> str:
        return _positive_case_json("/api/flow-check")

    result = await generate_flow_for_endpoints(
        db_session,
        proj.id,
        [ep],
        probe=False,
        save=True,
        create_suite=True,
        persist_lock=_RecordingPersistLock(events),
        cases_dir=cases_dir,
        llm_client=LLMClient(transport=_transport),
        settings=Settings(llm_mode="mock"),
    )

    assert result.suite_id is not None
    lock_enter_idx = events.index("lock_enter")
    commit_idx = events.index("db_commit", lock_enter_idx)
    write_idx = events.index("yaml_write", commit_idx)
    lock_exit_idx = events.index("lock_exit", write_idx)
    assert lock_enter_idx < commit_idx < write_idx < lock_exit_idx
    assert any(cases_dir.rglob("*.yaml"))


async def test_p1_47_flow_lost_lock_before_commit_rolls_back_everything(
    db_session: Session,
    tmp_path: Path,
) -> None:
    proj, ep = _seed_lock_endpoint(
        db_session,
        "Final3FlowLockProj",
        path="/api/flow-lock-check",
    )
    cases_dir = tmp_path / "cases"

    def _transport(_messages: list[dict[str, str]], _cfg: Any) -> str:
        return _positive_case_json("/api/flow-lock-check")

    lock = _SecondCheckFailsLock()
    with pytest.raises(ProjectPersistLockError, match="lock lost before commit"):
        await generate_flow_for_endpoints(
            db_session,
            proj.id,
            [ep],
            probe=False,
            save=True,
            create_suite=True,
            persist_lock=lock,
            cases_dir=cases_dir,
            llm_client=LLMClient(transport=_transport),
            settings=Settings(llm_mode="mock"),
        )

    assert lock.calls == 2
    cases = list(
        db_session.scalars(select(TestCase).where(TestCase.project_id == proj.id)).all()
    )
    suites = list(
        db_session.scalars(select(TestSuite).where(TestSuite.project_id == proj.id)).all()
    )
    assert cases == []
    assert suites == []
    assert not cases_dir.exists() or not any(cases_dir.rglob("*.yaml"))


# ---------------------------------------------------------------------------
# 4. FINAL-P1-58：公开接口 DDT 与显式 default_auth_profile 环境默认头双清零
# ---------------------------------------------------------------------------


def test_p1_58_h9_public_ddt_clears_named_profile_and_headers() -> None:
    spec = TestCaseSpec(
        case_code="TC_FINAL3_PUB_DDT_001",
        module="public",
        name="未携带认证凭据矩阵",
        case_type="security",
        priority="P1",
        preconditions=["服务可用"],
        steps=["按参数化矩阵逐行发送请求"],
        expected_result="逐行校验公开接口响应",
        auth_profile="admin",
        coverage_points=["security:missing_auth"],
        parameters=[{"row": 1}],
        request=RequestSpec(
            method="GET",
            path="/api/public/info",
            headers={
                "X-Admin-Token": "admin-secret",
                "X-Trace-Id": "keep-trace",
            },
        ),
        assertions=[AssertionRule(type="status_code", target="", expected=401)],
    )

    cleaned, warnings = apply_pre_grounding_hygiene(
        [spec],
        _public_endpoint(),
        mode="single",
        auth_posture="public",
        inject_header="Authorization",
        managed_auth_headers={"X-Custom-Auth"},
        valid_auth_profiles=("admin",),
        profile_managed_headers={"admin": {"x-admin-token"}, "none": set()},
    )

    assert len(cleaned) == 1
    out = cleaned[0]
    assert out.auth_profile == "none"
    assert out.request.headers.get("X-Admin-Token") == ""
    assert out.request.headers.get("X-Custom-Auth") == ""
    assert out.request.headers.get("X-Trace-Id") == "keep-trace"
    assert out.parameters == [{"row": 1}]
    assert out.assertions[0].expected == 401
    assert any(
        w.rule == "H9_public_endpoint_auth" and w.auto_fixed for w in warnings
    )


async def test_p1_58_single_endpoint_explicit_profile_clears_env_and_profile_headers(
    db_session: Session,
    tmp_path: Path,
) -> None:
    proj = Project(name="Final3ExplicitProfileProj")
    db_session.add(proj)
    db_session.commit()
    db_session.refresh(proj)
    public_ep = ApiEndpoint(
        project_id=proj.id,
        method="GET",
        path="/api/public/info",
        request_schema={"security": []},
        response_schema={"status_code": "200", "responses": {"200": {"schema": {}}}},
    )
    env = Environment(
        project_id=proj.id,
        name="final3-explicit-admin-env",
        base_url="http://127.0.0.1:9999",
        global_vars={},
        secret_vars={},
        auth_config={
            "type": "http_login",
            "method": "POST",
            "path_or_url": "/auth/login",
            "extract_source": "json",
            "extract_expr": "$.token",
            "inject_header": "X-Env-Token",
            "token_prefix": "Bearer ",
        },
        auth_profiles={
            "admin": {
                "type": "http_login",
                "method": "POST",
                "path_or_url": "/admin-login",
                "extract_source": "json",
                "extract_expr": "$.token",
                "inject_header": "X-Admin-Token",
                "token_prefix": "",
            }
        },
    )
    db_session.add_all([public_ep, env])
    db_session.commit()
    db_session.refresh(public_ep)
    db_session.refresh(env)

    def _transport(_messages: list[dict[str, str]], _cfg: Any) -> str:
        return json.dumps(
            {
                "cases": [
                    {
                        "case_code": "TC_FINAL3_PUB_BAD_001",
                        "module": "public",
                        "name": "公开接口使用无效Token访问",
                        "case_type": "security",
                        "priority": "P1",
                        "preconditions": ["服务可用"],
                        "steps": ["发送 GET /api/public/info"],
                        "expected_result": "公开接口应健壮返回",
                        "auth_profile": None,
                        "coverage_points": ["security:invalid_token"],
                        "request": {
                            "method": "GET",
                            "path": "/api/public/info",
                            "headers": {
                                "X-Env-Token": "Bearer env-secret",
                                "X-Admin-Token": "admin-secret",
                                "X-Trace-Id": "keep-trace",
                            },
                        },
                        "extract": [],
                        "assertions": [
                            {"type": "status_code", "target": "", "expected": 401}
                        ],
                    }
                ]
            },
            ensure_ascii=False,
        )

    result = await generate_test_cases_for_endpoint(
        db_session,
        public_ep,
        strategies=["security"],
        coverage_level="standard",
        env_id=env.id,
        default_auth_profile="admin",
        probe=False,
        save=False,
        cases_dir=tmp_path / "cases",
        llm_client=LLMClient(transport=_transport),
        settings=Settings(llm_mode="mock"),
    )

    assert result.project_id == proj.id
    assert len(result.specs) == 1
    spec = result.specs[0]
    assert spec.auth_profile == "none"
    assert spec.request.headers.get("X-Env-Token") == ""
    assert spec.request.headers.get("X-Admin-Token") == ""
    assert spec.request.headers.get("X-Trace-Id") == "keep-trace"
