"""Unit and integration tests for T05: LLM client abstraction and AI case self-repair."""

from __future__ import annotations

import asyncio
import json
import socket
import threading
import time
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
import uvicorn
from httpx import ASGITransport
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.api.endpoints import get_llm_client
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, get_db, init_db
from api_pilot.core.llm_client import (
    LLMClient,
    LLMConfigNotFoundError,
    LLMInvocationError,
    ResolvedLLMConfig,
    resolve_llm_config,
)
from api_pilot.main import app
from api_pilot.models import ApiEndpoint, LLMConfig, Project, TestCase
from api_pilot.schemas import TestCaseRead, TestCaseSpec
from api_pilot.services import AIGenerationError, generate_test_cases_for_endpoint
from api_pilot.services.ai_generator import (
    build_flow_generation_messages,
    build_generation_messages,
)
from target_app.main import app as target_app
from target_app.main import reset_state as reset_target_state


@pytest.fixture
def db_engine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Engine]:
    """Create an isolated file-backed SQLite engine in tmp_path."""
    monkeypatch.setenv("CASES_DIR", str(tmp_path / "cases"))
    get_settings.cache_clear()
    db_file = tmp_path / "test_t05_api_pilot.db"
    test_engine = create_db_engine(f"sqlite:///{db_file}")
    init_db(test_engine)
    yield test_engine
    test_engine.dispose()
    get_settings.cache_clear()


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
    """Provide an AsyncClient wired to isolated DB, cwd, mock LLM, and tmp_path RUNS_DIR."""
    runs_dir = tmp_path / "runs"
    cases_dir = tmp_path / "cases"
    isolated_cwd = tmp_path / "cwd"
    isolated_cwd.mkdir(parents=True, exist_ok=True)
    monkeypatch.chdir(isolated_cwd)
    monkeypatch.setenv("RUNS_DIR", str(runs_dir))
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
        return Settings(runs_dir=str(runs_dir), cases_dir=str(cases_dir), llm_mode="mock")

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_settings] = _override_get_settings
    try:
        transport = ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as async_client:
            yield async_client
    finally:
        app.dependency_overrides.clear()
        get_settings.cache_clear()


@pytest.fixture
def live_target_base_url() -> Iterator[str]:
    """Start target_app on a free local port in a background thread for T04 runner verification."""
    reset_target_state()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]

    config = uvicorn.Config(target_app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()

    deadline = time.monotonic() + 5.0
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    assert server.started, "target_app uvicorn server failed to start in time"

    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
        sock.close()
        reset_target_state()


def _seed_project_and_endpoint(db_session: Session) -> ApiEndpoint:
    project = Project(name="Unit Project", description="T05 unit test project")
    db_session.add(project)
    db_session.commit()
    db_session.refresh(project)

    endpoint = ApiEndpoint(
        project_id=project.id,
        method="POST",
        path="/items",
        summary="Create item",
        tags=["items"],
        request_schema={
            "path_params": {},
            "query_params": {},
            "header_params": {},
            "body": {
                "required": True,
                "content_type": "application/json",
                "schema": {
                    "type": "object",
                    "required": ["name", "count"],
                    "properties": {
                        "name": {"type": "string", "minLength": 2},
                        "count": {"type": "integer", "minimum": 1},
                    },
                },
            },
        },
        response_schema={"status_code": "201", "content_type": "application/json", "schema": {}},
    )
    db_session.add(endpoint)
    db_session.commit()
    db_session.refresh(endpoint)
    return endpoint


def test_resolve_llm_config_three_tier_priority(db_session: Session) -> None:
    """Verify priority: explicit llm_config_id > DB default > Settings (.env) fallback."""
    env_settings = Settings(
        llm_mode="mock",
        llm_provider="env-provider",
        llm_base_url="https://env.example.com/v1",
        llm_api_key="sk-env-123456",
        llm_model="env-model",
        llm_timeout_seconds=45,
    )

    # 1) No DB configs -> fallback to .env Settings
    resolved_env = resolve_llm_config(db_session, settings=env_settings)
    assert resolved_env.source == "env_fallback"
    assert resolved_env.config_id is None
    assert resolved_env.provider == "env-provider"
    assert resolved_env.model == "env-model"
    assert resolved_env.timeout_seconds == 45

    # Non-default DB row alone still falls back to .env
    cfg_secondary = LLMConfig(
        name="Secondary",
        provider="openai",
        base_url="https://api.openai.com/v1",
        api_key="sk-secondary-1234",
        model="gpt-4o-mini",
        is_default=False,
    )
    db_session.add(cfg_secondary)
    db_session.commit()
    db_session.refresh(cfg_secondary)

    assert resolve_llm_config(db_session, settings=env_settings).source == "env_fallback"

    # 2) DB default config overrides .env
    cfg_default = LLMConfig(
        name="Default DeepSeek",
        provider="deepseek",
        base_url="https://api.deepseek.com/v1",
        api_key="sk-default-9999",
        model="deepseek-chat",
        is_default=True,
    )
    db_session.add(cfg_default)
    db_session.commit()
    db_session.refresh(cfg_default)

    resolved_default = resolve_llm_config(db_session, settings=env_settings)
    assert resolved_default.source == "db_default"
    assert resolved_default.config_id == cfg_default.id
    assert resolved_default.provider == "deepseek"
    assert resolved_default.model == "deepseek-chat"

    # 3) Explicit llm_config_id overrides DB default and .env
    resolved_explicit = resolve_llm_config(
        db_session,
        llm_config_id=cfg_secondary.id,
        settings=env_settings,
    )
    assert resolved_explicit.source == "explicit"
    assert resolved_explicit.config_id == cfg_secondary.id
    assert resolved_explicit.provider == "openai"
    assert resolved_explicit.model == "gpt-4o-mini"

    # 4) Missing llm_config_id raises LLMConfigNotFoundError
    with pytest.raises(LLMConfigNotFoundError, match="999999"):
        resolve_llm_config(db_session, llm_config_id=999999, settings=env_settings)


async def test_openai_compatible_client_mode_and_error_wrapping(db_session: Session) -> None:
    """Verify openai_compatible mode passes multi-turn messages and wraps failures."""
    captured_calls: list[dict[str, Any]] = []

    class _FakeCompletions:
        async def create(self, **kwargs: Any) -> Any:
            captured_calls.append(kwargs)
            return SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        message=SimpleNamespace(content='{"cases": []}')
                    )
                ]
            )

    fake_client = SimpleNamespace(chat=SimpleNamespace(completions=_FakeCompletions()))
    settings = Settings(
        llm_mode="openai_compatible",
        llm_provider="deepseek",
        llm_base_url="https://api.deepseek.com/v1",
        llm_api_key="sk-test-secret",
        llm_model="deepseek-chat",
        llm_timeout_seconds=30,
    )
    client = LLMClient(settings=settings, client_factory=lambda _cfg: fake_client)
    messages = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "gen"},
        {"role": "assistant", "content": "bad"},
        {"role": "user", "content": "fix"},
    ]
    res = await client.chat_completion(db_session, messages)
    assert res.mode == "openai_compatible"
    assert res.content == '{"cases": []}'
    assert captured_calls[0]["model"] == "deepseek-chat"
    assert captured_calls[0]["messages"] == messages

    class _BrokenCompletions:
        async def create(self, **_kwargs: Any) -> Any:
            raise TimeoutError("upstream timed out")

    broken_client = LLMClient(
        settings=settings,
        client_factory=lambda _cfg: SimpleNamespace(
            chat=SimpleNamespace(completions=_BrokenCompletions())
        ),
    )
    with pytest.raises(LLMInvocationError, match="upstream timed out"):
        await broken_client.chat_completion(db_session, [{"role": "user", "content": "ping"}])


async def test_ai_generator_self_repair_on_invalid_json_and_schema_error(
    db_session: Session,
) -> None:
    """Verify self-repair retries when LLM returns invalid JSON or invalid TestCaseSpec."""
    endpoint = _seed_project_and_endpoint(db_session)

    # Sequence 1: invalid JSON -> valid JSON in markdown fence
    recorded_histories_1: list[list[dict[str, str]]] = []
    valid_case = {
        "name": "POST /items - positive",
        "case_type": "positive",
        "request": {
            "method": "POST",
            "path": "/items",
            "headers": {},
            "query": {},
            "json_body": {"name": "widget", "count": 2},
        },
        "extract": [{"var_name": "item_id", "jsonpath": "$.data.id"}],
        "assertions": [{"type": "status_code", "target": "", "expected": 201}],
    }
    responses_1 = iter(
        [
            "{not valid json",
            f"```json\n{json.dumps({'cases': [valid_case]})}\n```",
        ]
    )

    def _transport_1(
        messages: list[dict[str, str]],
        _cfg: ResolvedLLMConfig,
    ) -> str:
        recorded_histories_1.append(list(messages))
        return next(responses_1)

    result_1 = await generate_test_cases_for_endpoint(
        db_session,
        endpoint,
        strategies=["positive"],
        save=True,
        llm_client=LLMClient(transport=_transport_1),
    )
    assert result_1.retries == 1
    assert len(recorded_histories_1) == 2
    # Second attempt includes previous invalid assistant reply + repair feedback
    assert recorded_histories_1[1][-2] == {"role": "assistant", "content": "{not valid json"}
    assert recorded_histories_1[1][-1]["role"] == "user"
    assert "JSON decode error" in recorded_histories_1[1][-1]["content"]
    assert len(result_1.specs) == 1
    assert isinstance(result_1.specs[0], TestCaseSpec)
    assert len(result_1.saved_cases) == 1
    assert result_1.saved_cases[0].is_ai_generated is True

    # Sequence 2: Pydantic ValidationError -> repaired bare JSON array inside fence (save=False)
    recorded_histories_2: list[list[dict[str, str]]] = []
    bad_spec_payload = json.dumps(
        {
            "cases": [
                {
                    "name": "bad-spec",
                    "case_type": "unknown_strategy",
                    "request": {"method": "INVALID_METHOD", "path": "/items"},
                    "assertions": [{"type": "bad_assertion", "target": "", "expected": 200}],
                }
            ]
        }
    )
    responses_2 = iter(
        [
            bad_spec_payload,
            f"```\n{json.dumps([valid_case])}\n```",
        ]
    )

    def _transport_2(
        messages: list[dict[str, str]],
        _cfg: ResolvedLLMConfig,
    ) -> str:
        recorded_histories_2.append(list(messages))
        return next(responses_2)

    result_2 = await generate_test_cases_for_endpoint(
        db_session,
        endpoint,
        strategies=["positive"],
        save=False,
        llm_client=LLMClient(transport=_transport_2),
    )
    assert result_2.retries == 1
    assert result_2.saved is False
    assert result_2.saved_cases == []
    assert len(result_2.specs) == 1
    assert "TestCaseSpec validation failed" in recorded_histories_2[1][-1]["content"]
    assert "case_type" in recorded_histories_2[1][-1]["content"]


async def test_ai_generator_exhausts_two_retries_and_fails(db_session: Session) -> None:
    """Verify max 2 retries (3 total calls) raises AIGenerationError without saving."""
    endpoint = _seed_project_and_endpoint(db_session)
    call_count = 0

    def _always_bad_transport(
        _messages: list[dict[str, str]],
        _cfg: ResolvedLLMConfig,
    ) -> str:
        nonlocal call_count
        call_count += 1
        return '{"cases": [{"name": "broken"}]}'

    with pytest.raises(AIGenerationError, match="3 attempts"):
        await generate_test_cases_for_endpoint(
            db_session,
            endpoint,
            strategies=["positive"],
            save=True,
            llm_client=LLMClient(transport=_always_bad_transport),
        )

    assert call_count == 3
    persisted = list(db_session.scalars(select(TestCase)).all())
    assert persisted == []


async def test_mock_mode_generic_endpoint_and_diagnose_hook(db_session: Session) -> None:
    """Verify deterministic offline mock mode for generic OpenAPI endpoints and T06 hook."""
    endpoint = _seed_project_and_endpoint(db_session)
    client = LLMClient(settings=Settings(llm_mode="mock"))

    result = await generate_test_cases_for_endpoint(
        db_session,
        endpoint,
        strategies=["positive", "boundary", "negative", "security"],
        save=False,
        llm_client=client,
    )
    assert result.llm_mode == "mock"
    assert result.retries == 0
    assert [spec.case_type for spec in result.specs] == [
        "positive",
        "boundary",
        "negative",
        "security",
    ]
    assert result.specs[0].request.json_body["name"]

    diag = await client.chat_completion(
        db_session,
        [{"role": "user", "content": "Diagnose failure"}],
        mock_context={
            "task": "diagnose_case",
            "case_name": "order-boundary",
            "error_msg": "Expected 422, got 201",
            "actual_response": {"status_code": 201},
        },
    )
    diag_json = json.loads(diag.content)
    assert "root_cause" in diag_json
    assert "201" in diag_json["root_cause"]

    # Generic endpoint with OpenAPI security requirement adds Bearer header in mock mode
    secured_ep = ApiEndpoint(
        project_id=endpoint.project_id,
        method="POST",
        path="/api/v1/secured-widgets",
        summary="Secured endpoint",
        tags=["widgets"],
        request_schema={
            "path_params": {},
            "query_params": {},
            "header_params": {},
            "body": {"required": True, "content_type": "application/json", "schema": {}},
            "security": [{"scheme_name": "HTTPBearer", "type": "http", "scheme": "bearer"}],
        },
        response_schema={"status_code": "201", "content_type": "application/json", "schema": {}},
    )
    db_session.add(secured_ep)
    db_session.commit()
    db_session.refresh(secured_ep)

    sec_result = await generate_test_cases_for_endpoint(
        db_session,
        secured_ep,
        strategies=["positive", "security"],
        save=False,
        llm_client=client,
    )
    by_type = {spec.case_type: spec for spec in sec_result.specs}
    assert by_type["positive"].request.headers["Authorization"] == "Bearer {{auth_token}}"
    assert "Authorization" not in by_type["security"].request.headers


async def test_generate_cases_api_and_t04_runner_integration(
    client: httpx.AsyncClient,
    db_session: Session,
    live_target_base_url: str,
    tmp_path: Path,
) -> None:
    """Import target_app OpenAPI, generate cases in mock mode, verify DB & execute via T04."""
    repo_root = Path(__file__).resolve().parent.parent
    repo_runs_dir = repo_root / "runs"
    repo_runs_before = set(repo_runs_dir.iterdir()) if repo_runs_dir.exists() else None

    # Missing endpoint -> 404
    missing_ep_resp = await client.post("/api/v1/endpoints/999999/generate-cases", json={})
    assert missing_ep_resp.status_code == 404

    # Create project & environment
    proj_resp = await client.post(
        "/api/v1/projects",
        json={"name": "Target E-Commerce AI", "description": "T05 integration"},
    )
    assert proj_resp.status_code == 201
    pid = proj_resp.json()["id"]

    env_resp = await client.post(
        f"/api/v1/projects/{pid}/environments",
        json={
            "name": "target-local",
            "base_url": live_target_base_url,
            "global_vars": {},
        },
    )
    assert env_resp.status_code == 201
    env_id = env_resp.json()["id"]

    # Import target_app OpenAPI
    spec_bytes = json.dumps(target_app.openapi()).encode("utf-8")
    import_resp = await client.post(
        f"/api/v1/projects/{pid}/openapi/import",
        files={"file": ("openapi.json", spec_bytes, "application/json")},
    )
    assert import_resp.status_code == 200
    endpoints_by_key = {
        (ep["method"], ep["path"]): ep for ep in import_resp.json()["endpoints"]
    }

    register_ep = endpoints_by_key[("POST", "/auth/register")]
    login_ep = endpoints_by_key[("POST", "/auth/login")]
    create_order_ep = endpoints_by_key[("POST", "/orders")]
    list_orders_ep = endpoints_by_key[("GET", "/orders")]

    # Non-existent llm_config_id -> 404
    bad_cfg_resp = await client.post(
        f"/api/v1/endpoints/{register_ep['id']}/generate-cases",
        json={"llm_config_id": 999999},
    )
    assert bad_cfg_resp.status_code == 404

    # Empty strategies -> 422
    bad_strat_resp = await client.post(
        f"/api/v1/endpoints/{register_ep['id']}/generate-cases",
        json={"strategies": []},
    )
    assert bad_strat_resp.status_code == 422

    # Simulated LLM failure / exhausted retries -> 502
    app.dependency_overrides[get_llm_client] = lambda: LLMClient(
        transport=lambda _msgs, _cfg: "not-json"
    )
    try:
        err_502_resp = await client.post(
            f"/api/v1/endpoints/{register_ep['id']}/generate-cases",
            json={"strategies": ["positive"]},
        )
        assert err_502_resp.status_code == 502
    finally:
        app.dependency_overrides.pop(get_llm_client, None)

    # Generate and persist cases for register, login, create order, and list orders
    gen_reg = await client.post(
        f"/api/v1/endpoints/{register_ep['id']}/generate-cases",
        json={"strategies": ["positive"]},
    )
    assert gen_reg.status_code == 200
    reg_body = gen_reg.json()
    assert reg_body["saved"] is True
    assert reg_body["total"] == 1
    assert reg_body["retries"] == 0
    assert reg_body["llm_mode"] == "mock"

    gen_login = await client.post(
        f"/api/v1/endpoints/{login_ep['id']}/generate-cases",
        json={"strategies": ["positive"]},
    )
    assert gen_login.status_code == 200

    # Default request (omitted body) generates all 4 strategies for POST /orders
    gen_create_order = await client.post(
        f"/api/v1/endpoints/{create_order_ep['id']}/generate-cases",
    )
    assert gen_create_order.status_code == 200
    create_order_body = gen_create_order.json()
    assert create_order_body["total"] == 4
    assert [c["case_type"] for c in create_order_body["cases"]] == [
        "positive",
        "boundary",
        "negative",
        "security",
    ]

    gen_list_orders = await client.post(
        f"/api/v1/endpoints/{list_orders_ep['id']}/generate-cases",
        json={"strategies": ["positive", "security"]},
    )
    assert gen_list_orders.status_code == 200

    # Verify DB persistence (is_ai_generated=True) and TestCaseRead / TestCaseSpec compatibility
    persisted_cases = list(
        db_session.scalars(
            select(TestCase).where(TestCase.project_id == pid).order_by(TestCase.id)
        ).all()
    )
    assert len(persisted_cases) == 8
    assert all(tc.is_ai_generated is True for tc in persisted_cases)
    for item in create_order_body["cases"]:
        assert TestCaseRead.model_validate(item).is_ai_generated is True
        TestCaseSpec.model_validate(item)

    # Build a TestSuite from AI-generated cases and execute via T04 Pytest subprocess runner
    reg_case_id = reg_body["cases"][0]["id"]
    login_case_id = gen_login.json()["cases"][0]["id"]
    order_cases = {c["case_type"]: c["id"] for c in create_order_body["cases"]}
    list_cases = {c["case_type"]: c["id"] for c in gen_list_orders.json()["cases"]}

    suite_resp = await client.post(
        f"/api/v1/projects/{pid}/suites",
        json={
            "name": "AI Generated E-Commerce Suite",
            "case_ids": [
                reg_case_id,
                login_case_id,
                order_cases["positive"],
                order_cases["boundary"],  # Hits Defect #1 (quantity=0 returns 201)
                order_cases["security"],  # Unauthenticated returns 401 -> passes
                list_cases["positive"],
                list_cases["security"],  # Hits Defect #2 (user_id=999 returns 200)
            ],
        },
    )
    assert suite_resp.status_code == 201
    suite_id = suite_resp.json()["id"]

    run_resp = await client.post(
        f"/api/v1/suites/{suite_id}/run",
        json={"env_id": env_id},
    )
    assert run_resp.status_code == 202
    run_id = run_resp.json()["run_id"]

    detail: dict[str, Any] = {}
    for _ in range(150):
        poll = await client.get(f"/api/v1/runs/{run_id}")
        assert poll.status_code == 200
        detail = poll.json()
        if detail["status"] in {"completed", "failed"}:
            break
        await asyncio.sleep(0.1)

    assert detail["status"] == "completed"
    assert detail["total"] == 7
    assert detail["passed"] == 5
    assert detail["failed"] == 2
    assert [r["status"] for r in detail["case_results"]] == [
        "passed",
        "passed",
        "passed",
        "failed",
        "passed",
        "passed",
        "failed",
    ]

    assert (tmp_path / "runs" / str(run_id) / "result.json").is_file()
    assert not (Path.cwd() / "runs").exists()
    assert not (Path.cwd() / "api_pilot.db").exists()
    repo_runs_after = set(repo_runs_dir.iterdir()) if repo_runs_dir.exists() else None
    assert repo_runs_after == repo_runs_before


async def test_generate_flow_api_chaining_repair_and_suite_execution(
    client: httpx.AsyncClient,
    db_session: Session,
    live_target_base_url: str,
    tmp_path: Path,
) -> None:
    """Verify multi-endpoint flow generation, self-repair, suite creation, and execution."""
    proj_resp = await client.post("/api/v1/projects", json={"name": "Flow Project"})
    assert proj_resp.status_code == 201
    pid = proj_resp.json()["id"]

    other_proj = await client.post("/api/v1/projects", json={"name": "Other Flow Project"})
    other_pid = other_proj.json()["id"]

    env_resp = await client.post(
        f"/api/v1/projects/{pid}/environments",
        json={"name": "target", "base_url": live_target_base_url, "global_vars": {}},
    )
    env_id = env_resp.json()["id"]

    spec_bytes = json.dumps(target_app.openapi()).encode("utf-8")
    imp = await client.post(
        f"/api/v1/projects/{pid}/openapi/import",
        files={"file": ("openapi.json", spec_bytes, "application/json")},
    )
    ep_map = {(ep["method"], ep["path"]): ep["id"] for ep in imp.json()["endpoints"]}

    other_imp = await client.post(
        f"/api/v1/projects/{other_pid}/openapi/import",
        files={"file": ("openapi.json", spec_bytes, "application/json")},
    )
    other_ep_id = other_imp.json()["endpoints"][0]["id"]

    # Cross-project endpoint -> 404
    bad_flow = await client.post(
        f"/api/v1/projects/{pid}/generate-flow",
        json={"endpoint_ids": [ep_map[("POST", "/auth/register")], other_ep_id]},
    )
    assert bad_flow.status_code == 404

    # Single-endpoint available_vars hint is accepted cleanly
    hinted_resp = await client.post(
        f"/api/v1/endpoints/{ep_map[('POST', '/orders')]}/generate-cases",
        json={
            "strategies": ["positive"],
            "available_vars": ["auth_token", "product_id"],
            "save": False,
        },
    )
    assert hinted_resp.status_code == 200
    assert hinted_resp.json()["total"] == 1

    # Self-repair path for generate-flow
    repair_replies = iter(
        [
            "{not-json",
            json.dumps(
                {
                    "cases": [
                        {
                            "name": "Step 1 Health",
                            "case_type": "positive",
                            "request": {"method": "GET", "path": "/health"},
                            "extract": [],
                            "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                        }
                    ]
                }
            ),
        ]
    )
    app.dependency_overrides[get_llm_client] = lambda: LLMClient(
        transport=lambda _msgs, _cfg: next(repair_replies)
    )
    try:
        repaired_flow = await client.post(
            f"/api/v1/projects/{pid}/generate-flow",
            json={
                "endpoint_ids": [ep_map[("GET", "/health")]],
                "save": False,
            },
        )
        assert repaired_flow.status_code == 200
        assert repaired_flow.json()["retries"] == 1
        assert repaired_flow.json()["suite_id"] is None
    finally:
        app.dependency_overrides.pop(get_llm_client, None)

    # Full offline mock flow: register -> login -> products -> create order -> order detail
    ordered_eids = [
        ep_map[("POST", "/auth/register")],
        ep_map[("POST", "/auth/login")],
        ep_map[("GET", "/products")],
        ep_map[("POST", "/orders")],
        ep_map[("GET", "/orders/{order_id}")],
        ep_map[("GET", "/orders")],
    ]
    flow_resp = await client.post(
        f"/api/v1/projects/{pid}/generate-flow",
        json={
            "endpoint_ids": ordered_eids,
            "scenario": "电商注册登录下单全链路并探测预埋缺陷",
            "include_defect_probes": True,
            "save": True,
            "create_suite": True,
            "suite_name": "Auto Chained E2E Flow",
        },
    )
    assert flow_resp.status_code == 200
    flow_data = flow_resp.json()
    assert flow_data["saved"] is True
    assert flow_data["suite_id"] is not None
    assert flow_data["total"] == 9
    suite_id = flow_data["suite_id"]

    # Execute generated suite directly without any manual PUT /cases patching
    run_resp = await client.post(f"/api/v1/suites/{suite_id}/run", json={"env_id": env_id})
    assert run_resp.status_code == 202
    run_id = run_resp.json()["run_id"]

    detail: dict[str, Any] = {}
    for _ in range(150):
        poll = await client.get(f"/api/v1/runs/{run_id}")
        detail = poll.json()
        if detail["status"] in {"completed", "failed"}:
            break
        await asyncio.sleep(0.1)

    assert detail["status"] == "completed"
    assert detail["total"] == 9
    assert detail["passed"] == 6
    assert detail["failed"] == 3
    assert (tmp_path / "runs" / str(run_id) / "result.json").is_file()


async def test_strict_eight_elements_triggers_self_repair_and_writes_yaml(
    db_session: Session,
    tmp_path: Path,
) -> None:
    """Verify missing 8-element fields trigger self-repair when strict mode is enabled."""
    endpoint = _seed_project_and_endpoint(db_session)
    incomplete_case = {
        "name": "POST /items - incomplete",
        "case_type": "positive",
        "request": {
            "method": "POST",
            "path": "/items",
            "headers": {},
            "query": {},
            "json_body": {"name": "widget", "count": 2},
        },
        "extract": [],
        "assertions": [{"type": "status_code", "target": "", "expected": 201}],
    }
    complete_case = {
        **incomplete_case,
        "case_code": "TC_ITEMS_001",
        "module": "items",
        "name": "创建商品-正常创建",
        "priority": "P0",
        "preconditions": ["服务已就绪"],
        "steps": ["1. 发送 POST /items 请求", "2. 校验状态码 201"],
        "test_data": {"json_body": {"name": "widget", "count": 2}},
        "expected_result": "返回 HTTP 201 并创建商品成功",
    }
    responses = iter(
        [
            json.dumps({"cases": [incomplete_case]}),
            json.dumps({"cases": [complete_case]}),
        ]
    )
    histories: list[list[dict[str, str]]] = []

    def _transport(messages: list[dict[str, str]], _cfg: ResolvedLLMConfig) -> str:
        histories.append(list(messages))
        return next(responses)

    cases_dir = tmp_path / "strict_cases"
    result = await generate_test_cases_for_endpoint(
        db_session,
        endpoint,
        strategies=["positive"],
        save=True,
        llm_client=LLMClient(transport=_transport),
        cases_dir=cases_dir,
        require_eight_elements=True,
    )
    assert result.retries == 1
    assert "missing 8-element fields" in histories[1][-1]["content"]
    assert len(result.saved_cases) == 1
    saved = result.saved_cases[0]
    assert saved.case_code == "TC_ITEMS_001"
    assert saved.module == "items"
    assert saved.priority == "P0"
    assert saved.yaml_path is not None
    assert Path(saved.yaml_path).is_file()


def test_generation_prompts_include_hygiene_and_multi_status_idor_rules(
    db_session: Session,
) -> None:
    """Prompts should enforce method consistency, payload hygiene, and [403, 404] IDOR rules."""
    endpoint = _seed_project_and_endpoint(db_session)
    single_msgs = build_generation_messages(endpoint, ["positive", "negative"])
    system_text = single_msgs[0]["content"]
    user_text = single_msgs[1]["content"]
    assert "[403, 404]" in system_text
    assert "Never place malformed raw JSON strings" in system_text
    assert "Keep request.method strictly equal" in user_text

    flow_msgs = build_flow_generation_messages(
        [endpoint],
        flow_mode="security_idor",
        include_defect_probes=True,
    )
    flow_user = flow_msgs[1]["content"]
    assert "expected=[403, 404]" in flow_user
    assert "expected=[401, 403]" in flow_user
