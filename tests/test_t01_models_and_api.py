"""Integration tests for T01: database schema, ORM cascades, and core CRUD APIs."""

from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import httpx
import pytest
from httpx import ASGITransport
from sqlalchemy import Engine, inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, get_db, init_db
from api_pilot.main import app
from api_pilot.models import (
    ApiEndpoint,
    CaseResult,
    Environment,
    LLMConfig,
    Project,
    TestCase,
    TestRun,
    TestSuite,
)


@pytest.fixture
def db_engine(tmp_path: Path) -> Iterator[Engine]:
    """Create an isolated file-backed SQLite engine in tmp_path."""
    db_file = tmp_path / "test_api_pilot.db"
    test_engine = create_db_engine(f"sqlite:///{db_file}")
    init_db(test_engine)
    yield test_engine
    test_engine.dispose()


@pytest.fixture
def db_session(db_engine: Engine) -> Iterator[Session]:
    """Provide a SQLAlchemy session bound to the isolated test engine."""
    testing_session_local = sessionmaker(
        bind=db_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    session = testing_session_local()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
async def client(
    db_engine: Engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> AsyncIterator[httpx.AsyncClient]:
    """Provide an AsyncClient wired to the isolated test database and mock LLM mode."""
    cases_dir = tmp_path / "cases"
    monkeypatch.setenv("CASES_DIR", str(cases_dir))
    monkeypatch.setenv("LLM_MODE", "mock")
    get_settings.cache_clear()

    testing_session_local = sessionmaker(
        bind=db_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )

    def _override_get_db() -> Iterator[Session]:
        db = testing_session_local()
        try:
            yield db
        finally:
            db.close()

    def _override_get_settings() -> Settings:
        return Settings(cases_dir=str(cases_dir), llm_mode="mock")

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_settings] = _override_get_settings
    try:
        transport = ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as async_client:
            yield async_client
    finally:
        app.dependency_overrides.clear()
        get_settings.cache_clear()


def test_all_eight_tables_and_sqlite_pragmas(db_engine: Engine) -> None:
    """Verify all 8 core tables exist and SQLite enables WAL and foreign keys."""
    inspector = inspect(db_engine)
    table_names = set(inspector.get_table_names())
    expected_tables = {
        "projects",
        "environments",
        "llm_configs",
        "api_endpoints",
        "test_cases",
        "test_suites",
        "test_runs",
        "case_results",
    }
    assert expected_tables.issubset(table_names)

    with db_engine.connect() as conn:
        journal_mode = conn.execute(text("PRAGMA journal_mode;")).scalar_one()
        foreign_keys = conn.execute(text("PRAGMA foreign_keys;")).scalar_one()

    assert str(journal_mode).lower() == "wal"
    assert foreign_keys == 1


def test_orm_cascades_set_null_and_unique_constraints(db_session: Session) -> None:
    """Verify ON DELETE CASCADE, ON DELETE SET NULL, and endpoint uniqueness."""
    project = Project(name="E-Commerce", description="Target test project")
    db_session.add(project)
    db_session.flush()

    env = Environment(
        project_id=project.id,
        name="local",
        base_url="http://127.0.0.1:8001",
        global_vars={"token": "abc"},
    )
    endpoint = ApiEndpoint(
        project_id=project.id,
        method="POST",
        path="/api/orders",
        summary="Create order",
        tags=["orders"],
    )
    db_session.add_all([env, endpoint])
    db_session.flush()

    case = TestCase(
        project_id=project.id,
        endpoint_id=endpoint.id,
        name="create order positive",
        case_type="positive",
        request_data={"method": "POST", "path": "/api/orders"},
    )
    db_session.add(case)
    db_session.flush()

    suite = TestSuite(project_id=project.id, name="smoke", case_ids=[case.id])
    db_session.add(suite)
    db_session.flush()

    run = TestRun(suite_id=suite.id, env_id=env.id, status="completed", total=1, passed=1)
    db_session.add(run)
    db_session.flush()

    result = CaseResult(
        run_id=run.id,
        case_id=case.id,
        case_name=case.name,
        status="passed",
        duration_ms=25,
    )
    db_session.add(result)
    db_session.commit()

    case_id = case.id
    suite_id = suite.id
    run_id = run.id
    result_id = result.id

    # Unique constraint on (project_id, method, path)
    duplicate_ep = ApiEndpoint(project_id=project.id, method="POST", path="/api/orders")
    db_session.add(duplicate_ep)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()

    # Deleting endpoint -> test_cases.endpoint_id becomes NULL (case preserved)
    db_session.delete(endpoint)
    db_session.commit()
    db_session.expire_all()
    preserved_case = db_session.get(TestCase, case_id)
    assert preserved_case is not None
    assert preserved_case.endpoint_id is None

    # Deleting environment -> test_runs.env_id becomes NULL (run preserved)
    db_session.delete(env)
    db_session.commit()
    db_session.expire_all()
    preserved_run = db_session.get(TestRun, run_id)
    assert preserved_run is not None
    assert preserved_run.env_id is None

    # Deleting test_case -> case_results.case_id becomes NULL (result snapshot preserved)
    db_session.delete(preserved_case)
    db_session.commit()
    db_session.expire_all()
    preserved_result = db_session.get(CaseResult, result_id)
    assert preserved_result is not None
    assert preserved_result.case_id is None
    assert preserved_result.case_name == "create order positive"

    # Deleting project -> cascades to suite, run, and case_result
    db_session.delete(project)
    db_session.commit()
    db_session.expire_all()
    assert db_session.get(TestSuite, suite_id) is None
    assert db_session.get(TestRun, run_id) is None
    assert db_session.get(CaseResult, result_id) is None


async def test_projects_and_environments_crud(client: httpx.AsyncClient) -> None:
    """Verify full CRUD and cross-project isolation for projects and environments."""
    # Create project
    create_resp = await client.post(
        "/api/v1/projects",
        json={"name": "Shop API", "description": "Core shopping endpoints"},
    )
    assert create_resp.status_code == 201
    project = create_resp.json()
    pid = project["id"]
    assert project["name"] == "Shop API"
    assert project["description"] == "Core shopping endpoints"

    # List & get project
    list_resp = await client.get("/api/v1/projects")
    assert list_resp.status_code == 200
    assert [p["id"] for p in list_resp.json()] == [pid]

    get_resp = await client.get(f"/api/v1/projects/{pid}")
    assert get_resp.status_code == 200
    assert get_resp.json()["id"] == pid

    assert (await client.get("/api/v1/projects/9999")).status_code == 404

    # Create another project for cross-project isolation checks
    other_pid = (await client.post("/api/v1/projects", json={"name": "Other"})).json()["id"]

    # Create environment
    env_resp = await client.post(
        f"/api/v1/projects/{pid}/environments",
        json={
            "name": "staging",
            "base_url": "http://127.0.0.1:9000",
            "global_vars": {"api_version": "v1"},
        },
    )
    assert env_resp.status_code == 201
    env = env_resp.json()
    eid = env["id"]
    assert env["project_id"] == pid
    assert env["global_vars"] == {"api_version": "v1"}

    # List environments
    envs_resp = await client.get(f"/api/v1/projects/{pid}/environments")
    assert envs_resp.status_code == 200
    assert len(envs_resp.json()) == 1

    # Cross-project update/delete must return 404
    cross_put = await client.put(
        f"/api/v1/projects/{other_pid}/environments/{eid}",
        json={"name": "hijacked"},
    )
    assert cross_put.status_code == 404
    cross_del = await client.delete(f"/api/v1/projects/{other_pid}/environments/{eid}")
    assert cross_del.status_code == 404

    # Update environment
    upd_resp = await client.put(
        f"/api/v1/projects/{pid}/environments/{eid}",
        json={"base_url": "http://127.0.0.1:9001", "global_vars": {"api_version": "v2"}},
    )
    assert upd_resp.status_code == 200
    assert upd_resp.json()["name"] == "staging"
    assert upd_resp.json()["base_url"] == "http://127.0.0.1:9001"
    assert upd_resp.json()["global_vars"] == {"api_version": "v2"}

    # Delete environment and project
    del_env = await client.delete(f"/api/v1/projects/{pid}/environments/{eid}")
    assert del_env.status_code == 200
    assert (await client.get(f"/api/v1/projects/{pid}/environments")).json() == []

    del_proj = await client.delete(f"/api/v1/projects/{pid}")
    assert del_proj.status_code == 200
    assert (await client.get(f"/api/v1/projects/{pid}")).status_code == 404


async def test_llm_configs_crud_masking_and_default_exclusivity(
    client: httpx.AsyncClient,
    db_session: Session,
) -> None:
    """Verify API key masking, key preservation on blank PUT, and single-default rule."""
    # Create first config as default with standard key >= 8 chars
    resp1 = await client.post(
        "/api/v1/llm-configs",
        json={
            "name": "DeepSeek Primary",
            "provider": "deepseek",
            "base_url": "https://api.deepseek.com/v1",
            "api_key": "sk-secret-key-1234",
            "model": "deepseek-chat",
            "is_default": True,
        },
    )
    assert resp1.status_code == 201
    cfg1 = resp1.json()
    assert "api_key" not in cfg1
    assert cfg1["api_key_masked"] == "sk-****1234"
    assert cfg1["is_default"] is True

    # Create second config with short key (< 8 chars) and is_default=True
    resp2 = await client.post(
        "/api/v1/llm-configs",
        json={
            "name": "Local Ollama",
            "provider": "ollama",
            "base_url": "http://127.0.0.1:11434/v1",
            "api_key": "short",
            "model": "qwen2.5",
            "is_default": True,
        },
    )
    assert resp2.status_code == 201
    cfg2 = resp2.json()
    assert "api_key" not in cfg2
    assert cfg2["api_key_masked"] == "****"
    assert cfg2["is_default"] is True

    # Verify only cfg2 is default in list and detail endpoints
    list_resp = await client.get("/api/v1/llm-configs")
    assert list_resp.status_code == 200
    items = {item["id"]: item for item in list_resp.json()}
    assert items[cfg1["id"]]["is_default"] is False
    assert items[cfg2["id"]]["is_default"] is True
    for item in items.values():
        assert "api_key" not in item

    detail_resp = await client.get(f"/api/v1/llm-configs/{cfg1['id']}")
    assert detail_resp.status_code == 200
    assert detail_resp.json()["api_key_masked"] == "sk-****1234"
    assert "api_key" not in detail_resp.json()

    # Update cfg1 with blank api_key and is_default=True -> keeps key and switches default
    upd_resp = await client.put(
        f"/api/v1/llm-configs/{cfg1['id']}",
        json={"model": "deepseek-reasoner", "api_key": "", "is_default": True},
    )
    assert upd_resp.status_code == 200
    updated = upd_resp.json()
    assert updated["model"] == "deepseek-reasoner"
    assert updated["api_key_masked"] == "sk-****1234"
    assert updated["is_default"] is True

    db_session.expire_all()
    stored_cfg1 = db_session.get(LLMConfig, cfg1["id"])
    stored_cfg2 = db_session.get(LLMConfig, cfg2["id"])
    assert stored_cfg1 is not None and stored_cfg1.api_key.startswith(("enc:v1:", "enc:v2:"))
    assert stored_cfg1.decrypted_api_key == "sk-secret-key-1234"
    assert stored_cfg2 is not None and stored_cfg2.is_default is False

    # Connectivity test in mock mode works offline
    test_resp = await client.post(f"/api/v1/llm-configs/{cfg1['id']}/test")
    assert test_resp.status_code == 200
    assert test_resp.json()["ok"] is True
    assert test_resp.json()["mode"] == "mock"

    # Delete config
    del_resp = await client.delete(f"/api/v1/llm-configs/{cfg2['id']}")
    assert del_resp.status_code == 200
    assert (await client.get(f"/api/v1/llm-configs/{cfg2['id']}")).status_code == 404


async def test_opencode_go_headers_injected_for_gateway_and_connectivity_test(
    client: httpx.AsyncClient,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify OpenCode Go requests inject stable x-opencode-session and User-Agent headers."""
    from types import SimpleNamespace

    from api_pilot.core import llm_client as llm_client_mod

    # 1. 验证非 OpenCode 服务商不注入多余请求头，OpenCode 网关与服务商精确注入
    assert (
        llm_client_mod.build_openai_default_headers(
            base_url="https://api.deepseek.com/v1",
            provider="deepseek",
        )
        is None
    )
    opencode_headers = llm_client_mod.build_openai_default_headers(
        base_url="https://opencode.ai/inference/go/openai/v1",
        provider="opencode",
    )
    assert opencode_headers is not None
    assert opencode_headers["x-opencode-session"].startswith("ses_apipilot_")
    assert opencode_headers["User-Agent"].startswith("ApiPilot/")

    # 2. 拦截 AsyncOpenAI 实例化，离线验证业务网关与连通性测试接口均会透传上述请求头
    captured_calls: list[dict[str, object]] = []

    class _FakeCompletions:
        async def create(self, **kwargs: object) -> object:
            return SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(content="pong"))],
                usage=SimpleNamespace(prompt_tokens=1, completion_tokens=1, total_tokens=2),
            )

    class _FakeAsyncOpenAI:
        def __init__(self, **kwargs: object) -> None:
            captured_calls.append(kwargs)
            self.chat = SimpleNamespace(completions=_FakeCompletions())

        async def close(self) -> None:
            return None

    monkeypatch.setattr(llm_client_mod, "AsyncOpenAI", _FakeAsyncOpenAI)

    # 通过直接调用网关 helper 验证默认请求头透传
    llm_client_mod.create_async_openai_client(
        api_key="oc_sk_test_1234",
        base_url="https://opencode.ai/inference/go/openai/v1",
        timeout=30,
        provider="opencode",
    )
    assert len(captured_calls) == 1
    assert captured_calls[0]["default_headers"] == opencode_headers

    # 验证 /llm-configs/{cid}/test 在 openai_compatible 模式下同样透传 OpenCode 请求头
    create_resp = await client.post(
        "/api/v1/llm-configs",
        json={
            "name": "opencode go",
            "provider": "opencode",
            "base_url": "https://opencode.ai/inference/go/openai/v1",
            "api_key": "oc_sk_test_1234",
            "model": "deepseek-v4.1-flash",
            "is_default": True,
        },
    )
    assert create_resp.status_code == 201
    cid = create_resp.json()["id"]

    app.dependency_overrides[get_settings] = lambda: Settings(
        cases_dir=str(tmp_path / "cases"),
        llm_mode="openai_compatible",
        allow_private_network_urls=True,
    )
    test_resp = await client.post(f"/api/v1/llm-configs/{cid}/test")
    assert test_resp.status_code == 200
    assert test_resp.json()["ok"] is True
    assert len(captured_calls) == 2
    assert captured_calls[1]["default_headers"] == opencode_headers
