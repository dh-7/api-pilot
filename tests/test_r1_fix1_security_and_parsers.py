"""R1-FIX1 回归测试：内联脱敏、URL 裸用户名凭据、数据集上限与 cURL 解析加固。"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.core.sec.redact import mask_url_userinfo, redact_inline_secret_text
from api_pilot.models import Environment, Project
from api_pilot.schemas.test_case import (
    CaseDebugDraft,
    GraphQLRequestSpec,
    RequestSpec,
)
from api_pilot.services.case_storage import save_project_data_file
from api_pilot.services.portable_yaml import (
    PortableYamlError,
    export_project_bundle_yaml,
    import_project_bundle_yaml,
)
from api_pilot.specs.curl_parser import CurlParseError, parse_curl_command


def test_final_p1_04_inline_kv_redacts_escaped_and_nested_quotes() -> None:
    escaped = redact_inline_secret_text(r'{\"password\":\"secret\"}')
    assert "secret" not in escaped
    assert escaped == r'{\"password\":\"***\"}'

    nested = redact_inline_secret_text(r'{"password":"abc\"def"}')
    assert "abc" not in nested
    assert "def" not in nested
    assert nested == '{"password":"***"}'

    single = redact_inline_secret_text(r"{'password':'abc\'def'}")
    assert "abc" not in single
    assert "def" not in single
    assert single == "{'password':'***'}"

    # 向后兼容普通键值、下划线键与占位符豁免
    assert redact_inline_secret_text("password=secret") == "password=***"
    assert redact_inline_secret_text("api_token=tok_12345") == "api_token=***"
    assert redact_inline_secret_text('{"password": "secret"}') == '{"password": "***"}'
    assert (
        redact_inline_secret_text("Bearer {{token}}") == "Bearer {{token}}"
    )
    assert (
        redact_inline_secret_text('{"password": "{{db_password}}"}')
        == '{"password": "{{db_password}}"}'
    )


def test_final_p1_05_mask_url_userinfo_masks_bare_username_and_keeps_contract() -> None:
    assert (
        mask_url_userinfo("https://ghp_secret@api.example.com/base")
        == "https://***@api.example.com/base"
    )
    assert mask_url_userinfo("redis://:secret@redis:6379/0") == "redis://:***@redis:6379/0"
    assert (
        mask_url_userinfo("https://{{tok}}@api.example.com/base")
        == "https://{{tok}}@api.example.com/base"
    )
    assert (
        mask_url_userinfo("postgresql://" + "user:rawpass@db:5432/app")
        == "postgresql://user:***@db:5432/app"
    )


def test_final_p1_05_bundle_export_masks_bare_username_credentials(
    db_session: Session,
    tmp_path: Path,
) -> None:
    project = Project(name="R1 Fix1 Bare Userinfo")
    db_session.add(project)
    db_session.flush()
    env = Environment(
        project_id=project.id,
        name="qa-bare-userinfo",
        base_url="https://ghp_secret@api.example.com/base",
        global_vars={},
        service_urls={
            "billing": "https://ghp_svc_secret@billing.example.com/v1",
        },
    )
    db_session.add(env)
    db_session.commit()
    db_session.refresh(project)

    bundle_yaml = export_project_bundle_yaml(
        db_session,
        project,
        cases_dir=tmp_path / "cases",
        mask_secrets=True,
    )
    assert "ghp_secret" not in bundle_yaml
    assert "ghp_svc_secret" not in bundle_yaml
    assert "https://***@api.example.com/base" in bundle_yaml
    assert "https://***@billing.example.com/v1" in bundle_yaml


def test_final_p1_21_bundle_import_rejects_oversized_dataset_rows(
    db_session: Session,
    tmp_path: Path,
) -> None:
    bundle = {
        "version": "2.0",
        "project": {"name": "R1 Fix1 Oversize Dataset"},
        "contracts": [],
        "environments": [],
        "data_files": [
            {
                "filename": "too_big.yaml",
                "rows": [{"id": idx} for idx in range(501)],
            }
        ],
        "cases": [],
        "suites": [],
    }
    raw = yaml.safe_dump(bundle, allow_unicode=True, sort_keys=False).encode("utf-8")
    with pytest.raises(
        PortableYamlError, match="Dataset rows exceed maximum limit of 500"
    ):
        import_project_bundle_yaml(
            db_session,
            raw,
            cases_dir=tmp_path / "cases",
        )
    db_session.expire_all()
    orphans = db_session.scalars(
        select(Project).where(Project.name == "R1 Fix1 Oversize Dataset")
    ).all()
    assert orphans == []


def test_final_p1_21_dataset_write_entry_enforces_rows_and_byte_limits(
    db_session: Session,
    tmp_path: Path,
) -> None:
    project = Project(name="R1 Fix1 Dataset Write")
    db_session.add(project)
    db_session.commit()
    db_session.refresh(project)

    with pytest.raises(ValueError, match="Dataset rows exceed maximum limit of 500"):
        save_project_data_file(
            project.id,
            "too_many.yaml",
            [{"id": idx} for idx in range(501)],
            db=db_session,
            cases_dir=tmp_path / "cases",
        )

    oversized_row = {"payload": "x" * (2 * 1024 * 1024 + 1)}
    with pytest.raises(ValueError, match="serialized size"):
        save_project_data_file(
            project.id,
            "too_large.yaml",
            [oversized_row],
            db=db_session,
            cases_dir=tmp_path / "cases",
        )


def test_final_p1_21_graphql_variables_and_debug_draft_limits() -> None:
    with pytest.raises(ValidationError, match="variables"):
        GraphQLRequestSpec(
            query="query { ping }",
            variables={"blob": "x" * (600 * 1024)},
        )

    deep: Any = "leaf"
    for _ in range(70):
        deep = {"n": deep}
    with pytest.raises(ValidationError, match="variables"):
        GraphQLRequestSpec(query="query { ping }", variables={"deep": deep})

    ok_gql = GraphQLRequestSpec(query="query { ping }", variables={"id": 1})
    assert ok_gql.variables == {"id": 1}

    with pytest.raises(ValidationError, match="parameters"):
        CaseDebugDraft(
            request=RequestSpec(method="GET", path="/ping"),
            parameters=[{"id": idx} for idx in range(501)],
        )

    with pytest.raises(ValidationError, match="assertions"):
        CaseDebugDraft(
            request=RequestSpec(method="GET", path="/ping"),
            assertions=[
                {"type": "status_code", "target": "", "expected": 200}
            ]
            * 101,
        )


def test_final_p1_36_curl_parser_options_json_form_and_invalid_url() -> None:
    parsed_cert = parse_curl_command("curl -E /tmp/client.pem example.com/api")
    assert parsed_cert.path == "/api"
    assert parsed_cert.origin == "http://example.com"

    parsed_form = parse_curl_command(
        "curl --form-string file=/tmp/a.txt example.com/api"
    )
    assert parsed_form.path == "/api"
    assert parsed_form.origin == "http://example.com"
    assert parsed_form.multipart_body == {"file": "/tmp/a.txt"}

    parsed_json = parse_curl_command("curl --json '{\"a\":1}' example.com/api")
    assert parsed_json.method == "POST"
    assert parsed_json.path == "/api"
    assert parsed_json.origin == "http://example.com"
    assert parsed_json.json_body == {"a": 1}
    assert parsed_json.headers.get("Content-Type") == "application/json"

    with pytest.raises(CurlParseError):
        parse_curl_command("curl 'http://[::1'")
