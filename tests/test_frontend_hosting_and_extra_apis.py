"""Tests for supplemented frontend-supporting APIs and FastAPI SPA static hosting."""

from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import httpx
import pytest
from httpx import ASGITransport
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import Base, create_db_engine, get_db, init_db
from api_pilot.main import app


@pytest.fixture
def isolated_client(tmp_path: Path) -> Iterator[tuple[sessionmaker[Session], Path]]:
    """Create an isolated SQLite DB and temporary dist directory."""
    db_path = tmp_path / "frontend_api_test.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    try:
        yield session_factory, tmp_path
    finally:
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture
async def api_client(
    isolated_client: tuple[sessionmaker[Session], Path],
) -> AsyncIterator[tuple[httpx.AsyncClient, Path]]:
    """Provide an AsyncClient wired with isolated DB, cases_dir, and frontend_dist_dir."""
    session_factory, tmp_path = isolated_client
    cases_dir = tmp_path / "cases"
    dist_dir = tmp_path / "frontend_dist"

    def _override_get_db() -> Iterator[Session]:
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    def _override_get_settings() -> Settings:
        return Settings(
            cases_dir=str(cases_dir),
            frontend_dist_dir=str(dist_dir),
            llm_mode="mock",
        )

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_settings] = _override_get_settings
    try:
        transport = ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            yield client, dist_dir
    finally:
        app.dependency_overrides.clear()
        get_settings.cache_clear()


async def test_supplemented_project_update_and_case_suite_detail_apis(
    api_client: tuple[httpx.AsyncClient, Path],
) -> None:
    """Verify PUT /projects/{pid}, GET /cases/{cid}, and GET /suites/{sid}."""
    client, _ = api_client

    create_proj = await client.post(
        "/api/v1/projects",
        json={"name": "Initial Name", "description": "Initial Desc"},
    )
    assert create_proj.status_code == 201
    pid = create_proj.json()["id"]

    update_proj = await client.put(
        f"/api/v1/projects/{pid}",
        json={"name": "Updated Name"},
    )
    assert update_proj.status_code == 200
    assert update_proj.json()["name"] == "Updated Name"
    assert update_proj.json()["description"] == "Initial Desc"

    bad_proj = await client.put(f"/api/v1/projects/{pid}", json={"name": ""})
    assert bad_proj.status_code == 422

    missing_proj = await client.put("/api/v1/projects/999999", json={"name": "Missing"})
    assert missing_proj.status_code == 404

    create_case = await client.post(
        f"/api/v1/projects/{pid}/cases",
        json={
            "name": "Get single case detail",
            "case_type": "positive",
            "request": {"method": "GET", "path": "/health"},
            "assertions": [{"type": "status_code", "target": "", "expected": 200}],
        },
    )
    assert create_case.status_code == 201
    cid = create_case.json()["id"]

    get_case = await client.get(f"/api/v1/cases/{cid}")
    assert get_case.status_code == 200
    assert get_case.json()["id"] == cid
    assert get_case.json()["name"] == "Get single case detail"
    assert (await client.get("/api/v1/cases/999999")).status_code == 404

    create_suite = await client.post(
        f"/api/v1/projects/{pid}/suites",
        json={"name": "Single Suite", "case_ids": [cid]},
    )
    assert create_suite.status_code == 201
    sid = create_suite.json()["id"]

    get_suite = await client.get(f"/api/v1/suites/{sid}")
    assert get_suite.status_code == 200
    assert get_suite.json()["id"] == sid
    assert get_suite.json()["case_ids"] == [cid]
    assert (await client.get("/api/v1/suites/999999")).status_code == 404


async def test_spa_static_hosting_and_api_404_isolation(
    api_client: tuple[httpx.AsyncClient, Path],
) -> None:
    """Verify SPA static hosting serves index/assets while keeping /api 404s intact."""
    client, dist_dir = api_client

    not_built = await client.get("/")
    assert not_built.status_code == 404
    assert not_built.json()["detail"] == "Frontend bundle not built"

    (dist_dir / "assets").mkdir(parents=True, exist_ok=True)
    (dist_dir / "index.html").write_text("<html><body>ApiPilot SPA</body></html>", encoding="utf-8")
    (dist_dir / "assets" / "app.js").write_text("console.log('ok');", encoding="utf-8")

    root_resp = await client.get("/")
    assert root_resp.status_code == 200
    assert "ApiPilot SPA" in root_resp.text

    spa_route_resp = await client.get("/projects/1/cases")
    assert spa_route_resp.status_code == 200
    assert "ApiPilot SPA" in spa_route_resp.text

    asset_resp = await client.get("/assets/app.js")
    assert asset_resp.status_code == 200
    assert "console.log('ok');" in asset_resp.text

    api_missing = await client.get("/api/v1/does-not-exist")
    assert api_missing.status_code == 404
    assert api_missing.json()["detail"] == "Not Found"

    health_resp = await client.get("/health")
    assert health_resp.status_code == 200
    assert health_resp.json()["status"] == "ok"

    openapi_resp = await client.get("/openapi.json")
    assert openapi_resp.status_code == 200
    assert "paths" in openapi_resp.json()
