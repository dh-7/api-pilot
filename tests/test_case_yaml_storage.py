"""Tests for 8-element TestCaseSpec, YAML file storage, sync execution, and migration."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from pathlib import Path
from typing import Any

import httpx
import yaml
from sqlalchemy import inspect

from api_pilot.core.db import create_db_engine, init_db
from target_app.main import app as target_app


async def test_eight_elements_yaml_crud_export_import_and_cleanup(
    client: httpx.AsyncClient,
    tmp_path: Path,
) -> None:
    """Verify 8-element CRUD, YAML endpoints, file rename on update, and delete cleanup."""
    proj_resp = await client.post(
        "/api/v1/projects",
        json={"name": "YAML Storage Project", "description": "8-element YAML test"},
    )
    assert proj_resp.status_code == 201
    pid = proj_resp.json()["id"]

    # Create case omitting optional 8-element fields -> auto-populated & written to YAML
    create_resp = await client.post(
        f"/api/v1/projects/{pid}/cases",
        json={
            "name": "商品列表查询-正常场景",
            "case_type": "positive",
            "request": {"method": "GET", "path": "/products"},
            "assertions": [{"type": "status_code", "target": "", "expected": 200}],
        },
    )
    assert create_resp.status_code == 201
    created = create_resp.json()
    cid = created["id"]
    assert created["case_code"].startswith("TC_")
    assert created["module"] == "products"
    assert created["priority"] == "P0"
    assert len(created["preconditions"]) >= 1
    assert len(created["steps"]) >= 1
    assert isinstance(created["test_data"], dict)
    assert "200" in created["expected_result"]
    yaml_path = Path(created["yaml_path"])
    assert yaml_path.is_file()
    assert yaml_path.parent == tmp_path / "cases" / f"project_{pid}"

    # Verify raw YAML endpoint returns readable YAML with all 8 elements
    yaml_resp = await client.get(f"/api/v1/cases/{cid}/yaml")
    assert yaml_resp.status_code == 200
    assert "text/yaml" in yaml_resp.headers["content-type"]
    loaded_yaml = yaml.safe_load(yaml_resp.text)
    for key in (
        "case_code",
        "module",
        "name",
        "priority",
        "preconditions",
        "steps",
        "test_data",
        "expected_result",
        "request",
        "extract",
        "assertions",
    ):
        assert key in loaded_yaml

    # Update case_code and priority -> old YAML file removed, new YAML file written
    upd_resp = await client.put(
        f"/api/v1/cases/{cid}",
        json={
            "case_code": "TC_PROD_CUSTOM_99",
            "priority": "P1",
            "preconditions": ["目标服务已启动"],
        },
    )
    assert upd_resp.status_code == 200
    updated = upd_resp.json()
    new_yaml_path = Path(updated["yaml_path"])
    assert new_yaml_path.is_file()
    assert not yaml_path.exists()
    assert new_yaml_path.name == f"TC_PROD_CUSTOM_99_{cid}.yaml"

    # Export project YAML -> Import into another project
    export_resp = await client.get(f"/api/v1/projects/{pid}/cases/export-yaml")
    assert export_resp.status_code == 200
    exported_doc = yaml.safe_load(export_resp.text)
    assert exported_doc["total"] == 1
    assert exported_doc["cases"][0]["case_code"] == "TC_PROD_CUSTOM_99"

    proj2_resp = await client.post("/api/v1/projects", json={"name": "Import Target"})
    assert proj2_resp.status_code == 201
    pid2 = proj2_resp.json()["id"]

    # Import invalid YAML -> 400
    bad_import = await client.post(
        f"/api/v1/projects/{pid2}/cases/import-yaml",
        files={"file": ("bad.yaml", b"cases: [not: valid: yaml", "text/yaml")},
    )
    assert bad_import.status_code == 400

    import_resp = await client.post(
        f"/api/v1/projects/{pid2}/cases/import-yaml",
        files={"file": ("cases.yaml", export_resp.content, "text/yaml")},
    )
    assert import_resp.status_code == 201
    imp_data = import_resp.json()
    assert imp_data["total"] == 1
    assert imp_data["cases"][0]["case_code"] == "TC_PROD_CUSTOM_99"
    assert Path(imp_data["cases"][0]["yaml_path"]).is_file()

    # Delete single case -> removes YAML file
    del_case_resp = await client.delete(f"/api/v1/cases/{cid}")
    assert del_case_resp.status_code == 200
    assert not new_yaml_path.exists()

    # Delete second project -> removes entire project YAML directory
    proj2_dir = tmp_path / "cases" / f"project_{pid2}"
    assert proj2_dir.is_dir()
    del_proj_resp = await client.delete(f"/api/v1/projects/{pid2}")
    assert del_proj_resp.status_code == 200
    assert not proj2_dir.exists()


async def test_manual_yaml_edit_syncs_api_read_and_suite_execution(
    client: httpx.AsyncClient,
    live_target_base_url: str,
) -> None:
    """Verify DB is SSOT (disk edit ignored until explicitly imported via /import-yaml)."""
    proj = (await client.post("/api/v1/projects", json={"name": "YAML Sync Exec"})).json()
    pid = proj["id"]
    env = (
        await client.post(
            f"/api/v1/projects/{pid}/environments",
            json={"name": "target", "base_url": live_target_base_url, "global_vars": {}},
        )
    ).json()

    spec_bytes = json.dumps(target_app.openapi()).encode("utf-8")
    imp = (
        await client.post(
            f"/api/v1/projects/{pid}/openapi/import",
            files={"file": ("openapi.json", spec_bytes, "application/json")},
        )
    ).json()
    health_ep = next(
        ep for ep in imp["endpoints"] if ep["method"] == "GET" and ep["path"] == "/health"
    )

    gen_resp = await client.post(
        f"/api/v1/endpoints/{health_ep['id']}/generate-cases",
        json={"strategies": ["positive"], "save": True},
    )
    assert gen_resp.status_code == 200
    case_data = gen_resp.json()["cases"][0]
    yaml_path = Path(case_data["yaml_path"])
    assert yaml_path.is_file()

    # Hand-edit YAML on disk -> DB single source of truth ignores stale disk YAML
    doc = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
    orig_name = case_data["name"]
    doc["name"] = "手工编辑YAML标题"
    doc["priority"] = "P3"
    doc["assertions"] = [{"type": "status_code", "target": "", "expected": 404}]
    edited_bytes = yaml.safe_dump(doc, allow_unicode=True, sort_keys=False).encode("utf-8")
    yaml_path.write_bytes(edited_bytes)

    listed = (await client.get(f"/api/v1/projects/{pid}/cases")).json()
    assert listed[0]["name"] == orig_name

    # Explicitly import edited YAML -> DB & Suite run reflect the imported case
    imp_yaml_resp = await client.post(
        f"/api/v1/projects/{pid}/cases/import-yaml",
        files={"file": ("edited.yaml", edited_bytes, "text/yaml")},
    )
    assert imp_yaml_resp.status_code == 201
    imported_case = imp_yaml_resp.json()["cases"][0]
    assert imported_case["name"] == "手工编辑YAML标题"
    assert imported_case["priority"] == "P3"

    suite = (
        await client.post(
            f"/api/v1/projects/{pid}/suites",
            json={"name": "YAML Edited Suite", "case_ids": [imported_case["id"]]},
        )
    ).json()
    run_id = (
        await client.post(f"/api/v1/suites/{suite['id']}/run", json={"env_id": env["id"]})
    ).json()["run_id"]

    detail: dict[str, Any] = {}
    for _ in range(150):
        detail = (await client.get(f"/api/v1/runs/{run_id}")).json()
        if detail["status"] in {"completed", "failed"}:
            break
        await asyncio.sleep(0.1)

    assert detail["status"] == "completed"
    assert detail["failed"] == 1
    assert detail["case_results"][0]["case_name"] == "手工编辑YAML标题"


def test_init_db_migrates_legacy_sqlite_test_cases_columns(tmp_path: Path) -> None:
    """Verify init_db backfills new 8-element/YAML columns on legacy SQLite databases."""
    legacy_db = tmp_path / "legacy.db"
    conn = sqlite3.connect(legacy_db)
    conn.execute("CREATE TABLE projects (id INTEGER PRIMARY KEY, name VARCHAR(100) NOT NULL)")
    conn.execute(
        """
        CREATE TABLE test_cases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project_id INTEGER NOT NULL,
            endpoint_id INTEGER,
            name VARCHAR(255) NOT NULL,
            case_type VARCHAR(32) NOT NULL DEFAULT 'positive',
            request_data JSON NOT NULL DEFAULT '{}',
            extract_rules JSON NOT NULL DEFAULT '[]',
            assertions JSON NOT NULL DEFAULT '[]',
            is_ai_generated BOOLEAN NOT NULL DEFAULT 0,
            updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    conn.commit()
    conn.close()

    migrated_engine = create_db_engine(f"sqlite:///{legacy_db}")
    try:
        init_db(migrated_engine)
        cols = {col["name"] for col in inspect(migrated_engine).get_columns("test_cases")}
        assert {
            "case_code",
            "module",
            "priority",
            "preconditions",
            "steps",
            "test_data",
            "expected_result",
            "yaml_path",
        }.issubset(cols)
    finally:
        migrated_engine.dispose()
