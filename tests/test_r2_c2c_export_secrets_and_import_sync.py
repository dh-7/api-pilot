"""R2-C2c 回归：Pytest 导出敏感头/Cookie 恢复、导入契约同步与 HAR 弃用保护。"""

from __future__ import annotations

import importlib.util
import io
import json
import zipfile
from pathlib import Path
from typing import Any

import httpx
import yaml
from sqlalchemy.orm import Session

from api_pilot.models import ApiEndpoint, Environment, Project, TestCase
from api_pilot.services.import_service import (
    import_curl_to_project,
    import_har_to_project,
    import_postman_to_project,
)
from api_pilot.services.pytest_export.templates import _HELPERS_PY
from api_pilot.services.pytest_exporter import export_cases_as_pytest_zip


def _load_helpers(tmp_path: Path, name: str) -> Any:
    module_path = tmp_path / f"{name}.py"
    module_path.write_text(_HELPERS_PY, encoding="utf-8")
    spec = importlib.util.spec_from_file_location(f"r2_c2c_{name}", module_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _contract_keys(cases_dir: Path, project_id: int) -> set[str]:
    path = cases_dir / f"project_{project_id}" / "contracts.yaml"
    assert path.is_file()
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    return {str(item["key"]) for item in doc["contracts"]}


def test_p2_067_export_secrets_are_recoverable_from_env(
    db_session: Session,
    tmp_path: Path,
) -> None:
    project = Project(name="R2 C2c Export Secrets")
    db_session.add(project)
    db_session.flush()
    env = Environment(
        project_id=project.id,
        name="qa",
        base_url="http://127.0.0.1:8001",
        global_vars={"region": "cn"},
        default_headers={
            "Authorization": "Bearer env_default_secret_001",
            "X-Api-Key": "env_api_key_secret_002",
        },
        service_urls={
            "billing": "https://api.example.com/?token={{billing_token}}",
        },
    )
    db_session.add(env)
    db_session.flush()
    case = TestCase(
        project_id=project.id,
        case_code="TC_R2_C2C_AUTH",
        module="r2",
        name="auth header and cookie export",
        case_type="positive",
        request_data={
            "method": "GET",
            "path": "/profile",
            "headers": {
                "Authorization": "Bearer case_header_secret_003",
                "Cookie": "sid=raw_cookie_header_004",
            },
            "cookies": {
                "session_id": "cookie_secret_005",
                "lang": "zh",
                "pre": "{{existing_placeholder}}",
            },
        },
        assertions=[{"type": "status_code", "target": "", "expected": 200}],
    )
    db_session.add(case)
    db_session.commit()
    db_session.refresh(env)
    db_session.refresh(case)

    zip_bytes, _ = export_cases_as_pytest_zip(
        db_session,
        [case],
        env=env,
    )
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        texts = {
            name: zf.read(name).decode("utf-8") for name in zf.namelist()
        }
    config = json.loads(texts["config.json"])
    exported_cases = json.loads(texts["cases_data.json"])
    env_example = texts[".env.example"]

    for secret in (
        "env_default_secret_001",
        "env_api_key_secret_002",
        "case_header_secret_003",
        "raw_cookie_header_004",
        "cookie_secret_005",
    ):
        assert all(secret not in text for text in texts.values())

    secret_keys = set(config["secret_keys"])
    assert {"authorization", "x_api_key", "cookie_session_id"} <= secret_keys
    assert "billing_token" in secret_keys
    assert config["default_headers"]["Authorization"] == "{{authorization}}"
    assert config["default_headers"]["X-Api-Key"] == "{{x_api_key}}"
    assert "authorization=" in env_example
    assert "x_api_key=" in env_example
    assert "cookie_session_id=" in env_example
    assert "billing_token=" in env_example

    exported_req = exported_cases[0]["request"]
    assert exported_req["headers"]["Authorization"] == "{{authorization}}"
    assert exported_req["headers"]["Cookie"] == "{{cookie}}"
    assert exported_req["cookies"]["session_id"] == "{{cookie_session_id}}"
    assert exported_req["cookies"]["lang"] == "zh"
    assert exported_req["cookies"]["pre"] == "{{existing_placeholder}}"

    helpers = _load_helpers(tmp_path, "c2c_secrets")
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"ok": True})

    case_def: dict[str, Any] = {
        "request": {
            "method": "GET",
            "path": "/profile",
            "headers": {"X-Trace": "trace-1"},
            "cookies": {
                "session_id": "{{cookie_session_id}}",
                "lang": "zh",
            },
        },
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    ctx: dict[str, Any] = {
        "authorization": "Bearer resolved_env_token",
        "x_api_key": "resolved_api_key",
        "cookie_session_id": "resolved_cookie_value",
    }
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        helpers.run_case(
            client,
            case_def,
            base_url="http://mock.test",
            service_urls={},
            default_headers=config["default_headers"],
            ctx=ctx,
            bundle_config={},
        )
    assert len(seen) == 1
    request = seen[0]
    assert request.headers.get("authorization") == "Bearer resolved_env_token"
    assert request.headers.get("x-api-key") == "resolved_api_key"
    assert request.headers.get("x-trace") == "trace-1"
    assert "session_id=resolved_cookie_value" in request.headers.get("cookie", "")
    assert "lang=zh" in request.headers.get("cookie", "")


def test_p2_070_imports_sync_contracts_yaml_and_raw_body_contract(
    db_session: Session,
    tmp_path: Path,
) -> None:
    project = Project(name="R2 C2c Contracts Mirror")
    db_session.add(project)
    db_session.commit()
    db_session.refresh(project)
    cases_dir = tmp_path / "cases"

    curl_res = import_curl_to_project(
        db_session,
        project.id,
        "curl -X POST -H 'Content-Type: text/plain' -d 'hello' "
        "https://api.example.com/echo",
        cases_dir=cases_dir,
    )
    assert curl_res.endpoint is not None
    body_schema = (curl_res.endpoint.request_schema or {}).get("body") or {}
    assert body_schema.get("content_type") == "text/plain"
    assert body_schema.get("schema") == {"type": "string"}
    assert "POST /echo" in _contract_keys(cases_dir, project.id)

    postman_doc = {
        "info": {
            "name": "C2C PM",
            "schema": (
                "https://schema.getpostman.com/json/collection/v2.1.0/"
                "collection.json"
            ),
        },
        "item": [
            {
                "name": "List Orders",
                "request": {
                    "method": "GET",
                    "url": "https://api.example.com/pm/orders",
                },
            }
        ],
    }
    import_postman_to_project(
        db_session,
        project.id,
        json.dumps(postman_doc).encode("utf-8"),
        create_suite=False,
        cases_dir=cases_dir,
    )
    assert "GET /pm/orders" in _contract_keys(cases_dir, project.id)

    har_doc = {
        "log": {
            "version": "1.2",
            "creator": {"name": "browser", "version": "1.0"},
            "entries": [
                {
                    "request": {
                        "method": "POST",
                        "url": "https://api.example.com/har/orders",
                        "headers": [
                            {"name": "Content-Type", "value": "application/json"}
                        ],
                        "queryString": [],
                        "postData": {
                            "mimeType": "application/json",
                            "text": '{"sku":"A1"}',
                        },
                    },
                    "response": {
                        "status": 201,
                        "headers": [
                            {"name": "Content-Type", "value": "application/json"}
                        ],
                        "content": {
                            "mimeType": "application/json",
                            "text": '{"id":42}',
                        },
                    },
                }
            ],
        }
    }
    import_har_to_project(
        db_session,
        project.id,
        json.dumps(har_doc).encode("utf-8"),
        create_suite=False,
        cases_dir=cases_dir,
    )
    keys = _contract_keys(cases_dir, project.id)
    assert {"POST /echo", "GET /pm/orders", "POST /har/orders"} <= keys


def test_p2_071_har_import_preserves_existing_deprecated_flags(
    db_session: Session,
    tmp_path: Path,
) -> None:
    project = Project(name="R2 C2c Har Preserve Deprecated")
    db_session.add(project)
    db_session.flush()
    endpoint = ApiEndpoint(
        project_id=project.id,
        method="POST",
        path="/api/orders",
        summary="Deprecated order endpoint",
        description="legacy",
        tags=["orders"],
        request_schema={},
        response_schema={},
        is_deprecated=True,
        is_spec_deprecated=True,
    )
    db_session.add(endpoint)
    db_session.commit()
    db_session.refresh(endpoint)
    endpoint_id = endpoint.id

    har_doc = {
        "log": {
            "version": "1.2",
            "creator": {"name": "browser", "version": "1.0"},
            "entries": [
                {
                    "request": {
                        "method": "POST",
                        "url": "https://api.example.com/api/orders",
                        "headers": [
                            {"name": "Content-Type", "value": "application/json"}
                        ],
                        "queryString": [],
                        "postData": {
                            "mimeType": "application/json",
                            "text": '{"sku":"A1"}',
                        },
                    },
                    "response": {
                        "status": 200,
                        "headers": [
                            {"name": "Content-Type", "value": "application/json"}
                        ],
                        "content": {
                            "mimeType": "application/json",
                            "text": '{"ok":true}',
                        },
                    },
                }
            ],
        }
    }
    import_har_to_project(
        db_session,
        project.id,
        json.dumps(har_doc).encode("utf-8"),
        create_suite=False,
        cases_dir=tmp_path / "cases",
    )
    db_session.expire_all()
    refreshed = db_session.get(ApiEndpoint, endpoint_id)
    assert refreshed is not None
    assert refreshed.is_deprecated is True
    assert refreshed.is_spec_deprecated is True
