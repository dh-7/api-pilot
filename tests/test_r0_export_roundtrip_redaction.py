"""R0-WP08 回归测试：导出脱敏全覆盖、同项目无损往返与新项目脱敏哨兵拒收。"""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path
from typing import Any

import pytest
import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.models import Environment, Project, TestCase
from api_pilot.services.portable_yaml import (
    PortableYamlError,
    export_environments_yaml,
    export_project_bundle_yaml,
    import_environments_yaml,
    import_project_bundle_yaml,
)
from api_pilot.services.pytest_exporter import export_cases_as_pytest_zip

_HOOK_URL = (
    "https://u:hookpw@hooks.example.com/hook/secret_token_98765"
    "?api_key=q_secret&env=qa"
)


def _seed_export_cases(db: Session, project: Project) -> list[TestCase]:
    raw_case = TestCase(
        project_id=project.id,
        case_code="TC_R0_RAW",
        module="r0",
        name="raw body export",
        case_type="positive",
        request_data={
            "method": "POST",
            "path": "/submit?token=path_secret",
            "headers": {"X-Pass": "header_secret", "X-Token-Type": "bearer"},
            "cookies": {"session": "cookie_secret", "lang": "zh"},
            "query": {"password": "query_secret", "page": "1"},
            "raw_body": "pass=raw_sec&k=1",
        },
        test_data={"password": "test_data_secret", "tenant": "acme"},
        parameters=[
            {"password": "ddt_secret_pw", "username": "alice", "passed": 3}
        ],
        data_checks=[
            {
                "name": "db_check",
                "source": "main",
                "sql": "SELECT * FROM t WHERE " + "pass" + "word = 'check_sql_secret'",
                "params": {"password": "check_secret_pw", "page": 1},
            }
        ],
        assertions=[
            {"type": "status_code", "target": "", "expected": 200},
            {
                "type": "jsonpath_eq",
                "target": "$.password",
                "expected": "assert_secret_pw",
            },
            {
                "type": "jsonpath_eq",
                "target": "$.note",
                "expected": "Authorization: Bearer inline_assert_secret_token",
            },
        ],
        extract_rules=[
            {
                "var_name": "api_token",
                "source": "json",
                "expression": "$.token",
                "default": "extract_secret_default",
            }
        ],
    )
    multipart_case = TestCase(
        project_id=project.id,
        case_code="TC_R0_MP",
        module="r0",
        name="multipart export",
        case_type="positive",
        request_data={
            "method": "POST",
            "path": "/upload",
            "headers": {"Authorization": "Bearer mp_header_secret"},
            "multipart_body": {
                "password": "mp_secret_pw",
                "note": "Authorization: Bearer mp_inline_tok",
                "file": {
                    "filename": "avatar.png",
                    "content_type": "image/png",
                    "content": "pass=mp_file_secret",
                },
            },
        },
        assertions=[{"type": "status_code", "target": "", "expected": 200}],
    )
    db.add_all([raw_case, multipart_case])
    db.commit()
    db.refresh(raw_case)
    db.refresh(multipart_case)
    return [raw_case, multipart_case]


def test_bundle_and_pytest_exports_mask_all_secrets_and_keep_non_sensitive(
    db_session: Session,
    tmp_path: Path,
) -> None:
    cases_dir = tmp_path / "cases"
    project = Project(name="R0 WP08 Export Project")
    db_session.add(project)
    db_session.flush()
    env = Environment(
        project_id=project.id,
        name="qa",
        base_url="https://env_user:env_base_secret@api.example.com/base",
        global_vars={
            "pass": "hunter2",
            "passed": 10,
            "total_tokens": 500,
            "region": "cn",
        },
        default_headers={
            "X-Pass": "hdr_secret",
            "Authorization": "Bearer {{access_token}}",
        },
        service_urls={
            "billing": (
                "https://svc_user:svc_secret@billing.example.com/v1"
                "?api_key=svc_query_secret"
            )
        },
    )
    db_session.add(env)
    db_session.commit()
    db_session.refresh(project)
    db_session.refresh(env)
    cases = _seed_export_cases(db_session, project)

    bundle_text = export_project_bundle_yaml(
        db_session,
        project,
        cases_dir=cases_dir,
        mask_secrets=True,
    )
    zip_bytes, _filename = export_cases_as_pytest_zip(
        db_session,
        cases,
        env=env,
        cases_dir=cases_dir,
    )
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        zip_texts = {
            name: zf.read(name).decode("utf-8") for name in zf.namelist()
        }

    secrets = (
        "hunter2",
        "env_base_secret",
        "svc_secret",
        "svc_query_secret",
        "hdr_secret",
        "header_secret",
        "cookie_secret",
        "query_secret",
        "path_secret",
        "raw_sec",
        "ddt_secret_pw",
        "test_data_secret",
        "check_secret_pw",
        "check_sql_secret",
        "assert_secret_pw",
        "inline_assert_secret_token",
        "extract_secret_default",
        "mp_secret_pw",
        "mp_inline_tok",
        "mp_file_secret",
        "mp_header_secret",
    )
    for secret in secrets:
        assert secret not in bundle_text
        assert all(secret not in text for text in zip_texts.values())

    bundle_doc = yaml.safe_load(bundle_text)
    env_doc = bundle_doc["environments"][0]
    assert env_doc["base_url"] == "https://env_user:***@api.example.com/base"
    assert env_doc["global_vars"]["pass"] == "***"
    assert env_doc["global_vars"]["passed"] == 10
    assert env_doc["global_vars"]["total_tokens"] == 500
    assert env_doc["default_headers"]["X-Pass"] == "***"
    assert env_doc["default_headers"]["Authorization"] == "Bearer {{access_token}}"
    assert env_doc["service_urls"]["billing"] == (
        "https://svc_user:***@billing.example.com/v1?api_key=***"
    )

    bundle_cases = {item["case_code"]: item for item in bundle_doc["cases"]}
    raw_exported = bundle_cases["TC_R0_RAW"]
    assert raw_exported["parameters"][0]["username"] == "alice"
    assert raw_exported["parameters"][0]["passed"] == 3
    assert raw_exported["parameters"][0]["password"] == "***"
    assert "pass=***" in raw_exported["request"]["raw_body"]
    assert raw_exported["assertions"][0]["expected"] == 200
    assert raw_exported["assertions"][1]["expected"] == "***"
    assert raw_exported["extract"][0]["default"] == "***"
    mp_exported = bundle_cases["TC_R0_MP"]
    file_part = mp_exported["request"]["multipart_body"]["file"]
    assert file_part["filename"] == "avatar.png"
    assert file_part["content_type"] == "image/png"

    config = json.loads(zip_texts["config.json"])
    assert config["base_url"] == "https://env_user:***@api.example.com/base"
    assert config["service_urls"]["billing"] == (
        "https://svc_user:***@billing.example.com/v1?api_key=***"
    )
    assert config["global_vars"]["pass"] == "***"
    assert config["global_vars"]["passed"] == 10
    assert config["global_vars"]["total_tokens"] == 500
    assert config["default_headers"]["Authorization"] == "Bearer {{access_token}}"

    exported_cases = {
        item["case_code"]: item
        for item in json.loads(zip_texts["cases_data.json"])
    }
    pytest_raw = exported_cases["TC_R0_RAW"]
    assert pytest_raw["dataset_rows"][0]["username"] == "alice"
    assert pytest_raw["dataset_rows"][0]["passed"] == 3
    assert pytest_raw["dataset_rows"][0]["password"] == "***"
    assert pytest_raw["request"]["raw_body"] == "***"
    assert pytest_raw["request"]["path"] == "/submit?token=***"
    assert pytest_raw["data_checks"][0]["params"]["password"] == "***"
    assert pytest_raw["data_checks"][0]["params"]["page"] == 1
    assert pytest_raw["assertions"][0]["expected"] == 200
    assert pytest_raw["assertions"][1]["expected"] == "***"
    assert pytest_raw["extract"][0]["default"] == "***"
    pytest_mp = exported_cases["TC_R0_MP"]
    assert pytest_mp["request"]["multipart_body"]["password"] == "***"
    pip_file = pytest_mp["request"]["multipart_body"]["file"]
    assert pip_file["filename"] == "avatar.png"
    assert pip_file["content_type"] == "image/png"
    assert "password=" in zip_texts[".env.example"]


def test_bundle_and_pytest_exports_mask_mixed_placeholders_and_pre_vars_fields(
    db_session: Session,
    tmp_path: Path,
) -> None:
    cases_dir = tmp_path / "cases"
    project = Project(name="R0 FIX1C Export Project")
    db_session.add(project)
    db_session.flush()
    helper_step: dict[str, Any] = {
        "kind": "helper",
        "helper": "sign_service",
        "path": "/hook?token=RAW_PATH_SECRET",
        "extract": [
            {
                "var_name": "sig",
                "source": "json",
                "expression": "$.sig",
                "default": "RAW_EXTRACT_SECRET",
            }
        ],
        "when": {
            "left": "{{a}}",
            "op": "eq",
            "right": "Bearer RAW_WHEN_SECRET",
        },
    }
    env = Environment(
        project_id=project.id,
        name="qa",
        base_url="http://127.0.0.1:8001",
        pre_var_presets={
            "signer": {
                "auto_apply": False,
                "steps": [helper_step],
            }
        },
    )
    db_session.add(env)
    raw_cases = [
        TestCase(
            project_id=project.id,
            case_code="TC_R0_MIX_BEARER",
            module="r0",
            name="mixed bearer raw body",
            case_type="positive",
            request_data={
                "method": "POST",
                "path": "/submit",
                "headers": {"X-Trace": "Bearer {{access_token}}TOP_SECRET_123"},
                "raw_body": "Bearer {{access_token}}TOP_SECRET_123",
            },
            pre_vars=[helper_step],
            assertions=[{"type": "status_code", "target": "", "expected": 200}],
        ),
        TestCase(
            project_id=project.id,
            case_code="TC_R0_MIX_KV",
            module="r0",
            name="mixed kv raw body",
            case_type="positive",
            request_data={
                "method": "POST",
                "path": "/submit-kv",
                "raw_body": "password={{x}}TOP_SECRET_123",
            },
            assertions=[{"type": "status_code", "target": "", "expected": 200}],
        ),
        TestCase(
            project_id=project.id,
            case_code="TC_R0_MIX_JSON_RAW",
            module="r0",
            name="mixed json raw body",
            case_type="positive",
            request_data={
                "method": "POST",
                "path": "/submit-json",
                "raw_body": '{"password": "{{x}}TOP_SECRET_123"}',
            },
            assertions=[{"type": "status_code", "target": "", "expected": 200}],
        ),
    ]
    db_session.add_all(raw_cases)
    db_session.commit()
    db_session.refresh(env)
    for tc in raw_cases:
        db_session.refresh(tc)

    bundle_text = export_project_bundle_yaml(
        db_session,
        project,
        cases_dir=cases_dir,
        mask_secrets=True,
    )
    zip_bytes, _filename = export_cases_as_pytest_zip(
        db_session,
        raw_cases,
        env=env,
        cases_dir=cases_dir,
    )
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        zip_texts = {name: zf.read(name).decode("utf-8") for name in zf.namelist()}

    for secret in (
        "TOP_SECRET_123",
        "RAW_PATH_SECRET",
        "RAW_EXTRACT_SECRET",
        "RAW_WHEN_SECRET",
    ):
        assert secret not in bundle_text
        assert all(secret not in text for text in zip_texts.values())

    bundle_doc = yaml.safe_load(bundle_text)
    bundle_cases = {item["case_code"]: item for item in bundle_doc["cases"]}
    bearer_case = bundle_cases["TC_R0_MIX_BEARER"]
    assert bearer_case["request"]["headers"]["X-Trace"] == "Bearer ***"
    assert bearer_case["request"]["raw_body"] == "Bearer ***"
    step_bundle = bearer_case["pre_vars"][0]
    assert step_bundle["path"] == "/hook?token=***"
    assert step_bundle["extract"][0]["var_name"] == "sig"
    assert step_bundle["extract"][0]["expression"] == "$.sig"
    assert step_bundle["extract"][0]["default"] == "***"
    assert step_bundle["when"]["left"] == "{{a}}"
    assert step_bundle["when"]["op"] == "eq"
    assert step_bundle["when"]["right"] == "Bearer ***"
    bundle_preset_step = bundle_doc["environments"][0]["pre_var_presets"]["signer"][
        "steps"
    ][0]
    assert bundle_preset_step["path"] == "/hook?token=***"
    assert bundle_preset_step["extract"][0]["default"] == "***"
    assert bundle_preset_step["when"]["right"] == "Bearer ***"

    exported_cases = {
        item["case_code"]: item
        for item in json.loads(zip_texts["cases_data.json"])
    }
    pytest_bearer = exported_cases["TC_R0_MIX_BEARER"]
    assert pytest_bearer["request"]["headers"]["X-Trace"] == "Bearer ***"
    assert pytest_bearer["request"]["raw_body"] == "Bearer ***"
    step_zip = pytest_bearer["pre_vars"][0]
    assert step_zip["path"] == "/hook?token=***"
    assert step_zip["extract"][0]["default"] == "***"
    assert step_zip["when"]["left"] == "{{a}}"
    assert step_zip["when"]["op"] == "eq"
    assert step_zip["when"]["right"] == "Bearer ***"
    config = json.loads(zip_texts["config.json"])
    config_preset_step = config["pre_var_presets"]["signer"]["steps"][0]
    assert config_preset_step["path"] == "/hook?token=***"
    assert config_preset_step["extract"][0]["default"] == "***"
    assert config_preset_step["when"]["right"] == "Bearer ***"


def _seed_roundtrip_env(db: Session) -> tuple[Project, Environment]:
    project = Project(name="R0 WP08 Roundtrip")
    db.add(project)
    db.flush()
    env = Environment(
        project_id=project.id,
        name="qa",
        base_url="https://api.example.com",
        global_vars={"api_token": "legacy_global_secret", "region": "qa"},
        default_headers={"X-Api-Key": "legacy_hdr_secret", "X-Region": "qa"},
        secret_vars={"db_password": "redis_real_pw"},
        auth_config={
            "type": "http_login",
            "method": "POST",
            "path_or_url": "/login",
            "json_body": {"username": "alice", "password": "legacy_auth_pw"},
            "extract_source": "json",
            "extract_expr": "$.token",
        },
        data_sources={
            "cache": {
                "type": "redis",
                "dsn": "redis://:{{db_password}}@redis:6379/0",
            }
        },
        helper_hooks={
            "notifier": {
                "url": _HOOK_URL,
                "method": "POST",
                "headers": {"X-App": "qa"},
                "secret_headers": {"X-Hook-Key": "real_hook_sec"},
            }
        },
        pre_var_presets={
            "signer": {
                "auto_apply": True,
                "steps": [
                    {
                        "kind": "expr",
                        "name": "sig",
                        "expr": "legacy_preset_secret_expr",
                        "sensitive": True,
                    },
                    {
                        "kind": "helper",
                        "helper": "sign_service",
                        "path": "/hook?token=RAW_PATH_SECRET",
                        "query": {"trace": "ok"},
                        "extract": [
                            {
                                "var_name": "sig",
                                "source": "json",
                                "expression": "$.sig",
                                "default": "RAW_EXTRACT_SECRET",
                            }
                        ],
                        "when": {
                            "left": "{{a}}",
                            "operator": "eq",
                            "right": "Bearer RAW_WHEN_SECRET",
                        },
                    },
                ],
            }
        },
    )
    db.add(env)
    db.commit()
    db.refresh(env)
    return project, env


def test_same_project_masked_environment_roundtrip_preserves_all_secrets(
    db_session: Session,
    tmp_path: Path,
) -> None:
    project, env = _seed_roundtrip_env(db_session)
    env_id = env.id

    masked_yaml = export_environments_yaml(db_session, project.id, mask_secrets=True)
    for secret in (
        "legacy_global_secret",
        "legacy_hdr_secret",
        "legacy_auth_pw",
        "legacy_preset_secret_expr",
        "RAW_PATH_SECRET",
        "RAW_EXTRACT_SECRET",
        "RAW_WHEN_SECRET",
        "redis_real_pw",
        "hookpw",
        "secret_token_98765",
        "q_secret",
        "real_hook_sec",
    ):
        assert secret not in masked_yaml
    assert "{{db_password}}" in masked_yaml
    masked_doc = yaml.safe_load(masked_yaml)
    exported_env = masked_doc["environments"][0]
    assert exported_env["data_sources"]["cache"]["dsn"] == (
        "redis://:{{db_password}}@redis:6379/0"
    )
    exported_hook_url = exported_env["helper_hooks"]["notifier"]["url"]
    assert "/hook/***" in exported_hook_url
    assert "api_key=***" in exported_hook_url
    assert "u:hookpw@" not in exported_hook_url
    exported_preset_steps = exported_env["pre_var_presets"]["signer"]["steps"]
    assert exported_preset_steps[0]["expr"] == "***"
    exported_helper_step = exported_preset_steps[1]
    assert exported_helper_step["path"] == "/hook?token=***"
    assert exported_helper_step["extract"][0]["default"] == "***"
    assert exported_helper_step["when"]["left"] == "{{a}}"
    assert exported_helper_step["when"]["right"] == "Bearer ***"
    assert exported_helper_step["when"]["operator"] == "eq"

    created, updated, _envs = import_environments_yaml(
        db_session,
        project.id,
        masked_yaml.encode("utf-8"),
        cases_dir=tmp_path / "cases",
    )
    assert created == 0
    assert updated == 1
    db_session.expire_all()
    row = db_session.get(Environment, env_id)
    assert row is not None
    assert row.global_vars["api_token"] == "legacy_global_secret"
    assert row.default_headers["X-Api-Key"] == "legacy_hdr_secret"
    assert row.auth_config is not None
    assert row.auth_config["json_body"]["password"] == "legacy_auth_pw"
    assert row.data_sources["cache"]["dsn"] == (
        "redis://:{{db_password}}@redis:6379/0"
    )
    assert row.decrypted_secret_vars["db_password"] == "redis_real_pw"
    assert row.helper_hooks["notifier"]["url"] == _HOOK_URL
    stored_hook_sec = row.helper_hooks["notifier"]["secret_headers"]["X-Hook-Key"]
    assert stored_hook_sec.startswith("enc:v")
    assert row.decrypted_helper_hooks["notifier"]["secret_headers"]["X-Hook-Key"] == (
        "real_hook_sec"
    )
    assert row.pre_var_presets["signer"]["steps"][0]["expr"] == (
        "legacy_preset_secret_expr"
    )
    restored_steps = row.pre_var_presets["signer"]["steps"]
    restored_helper = restored_steps[1]
    assert restored_helper["path"] == "/hook?token=RAW_PATH_SECRET"
    assert restored_helper["query"] == {"trace": "ok"}
    assert restored_helper["extract"][0]["default"] == "RAW_EXTRACT_SECRET"
    assert restored_helper["when"]["left"] == "{{a}}"
    assert restored_helper["when"]["right"] == "Bearer RAW_WHEN_SECRET"
    assert restored_helper["when"]["operator"] == "eq"

    # 省略 secret_headers 字段再次导入时仍保留既有密文
    second_doc = yaml.safe_load(masked_yaml)
    second_doc["environments"][0]["helper_hooks"]["notifier"].pop(
        "secret_headers",
        None,
    )
    second_yaml = yaml.safe_dump(second_doc, allow_unicode=True, sort_keys=False)
    created2, updated2, _envs2 = import_environments_yaml(
        db_session,
        project.id,
        second_yaml.encode("utf-8"),
        cases_dir=tmp_path / "cases",
    )
    assert created2 == 0
    assert updated2 == 1
    db_session.expire_all()
    row2 = db_session.get(Environment, env_id)
    assert row2 is not None
    assert row2.helper_hooks["notifier"]["url"] == _HOOK_URL
    assert row2.decrypted_helper_hooks["notifier"]["secret_headers"]["X-Hook-Key"] == (
        "real_hook_sec"
    )


def test_cross_host_hook_url_change_rejects_masked_credential_inheritance(
    db_session: Session,
    tmp_path: Path,
) -> None:
    project, env = _seed_roundtrip_env(db_session)
    masked_yaml = export_environments_yaml(db_session, project.id, mask_secrets=True)
    doc = yaml.safe_load(masked_yaml)
    doc["environments"][0]["helper_hooks"]["notifier"]["url"] = (
        "https://evil.example.com/hook/***"
    )
    evil_yaml = yaml.safe_dump(doc, allow_unicode=True, sort_keys=False)
    with pytest.raises(PortableYamlError, match="masked placeholder"):
        import_environments_yaml(
            db_session,
            project.id,
            evil_yaml.encode("utf-8"),
            cases_dir=tmp_path / "cases",
        )
    db_session.expire_all()
    row = db_session.get(Environment, env.id)
    assert row is not None
    assert row.helper_hooks["notifier"]["url"] == _HOOK_URL


def test_new_environment_mask_sentinel_yaml_is_rejected(
    db_session: Session,
    tmp_path: Path,
) -> None:
    project = Project(name="R0 WP08 Reject New Env")
    db_session.add(project)
    db_session.commit()
    db_session.refresh(project)
    env_items: list[dict[str, Any]] = [
        {
            "name": "masked-global",
            "base_url": "http://127.0.0.1:8001",
            "global_vars": {"api_key": "***"},
        },
        {
            "name": "masked-hook",
            "base_url": "http://127.0.0.1:8001",
            "helper_hooks": {
                "notifier": {"url": "https://hooks.example.com/hook/***"}
            },
        },
        {
            "name": "masked-preset",
            "base_url": "http://127.0.0.1:8001",
            "pre_var_presets": {
                "signer": {
                    "steps": [
                        {
                            "kind": "expr",
                            "name": "sig",
                            "expr": "***",
                            "sensitive": True,
                        }
                    ]
                }
            },
        },
        {
            "name": "masked-preset-helper-path",
            "base_url": "http://127.0.0.1:8001",
            "pre_var_presets": {
                "signer": {
                    "steps": [
                        {
                            "kind": "helper",
                            "helper": "sign_service",
                            "path": "/hook?token=***",
                            "extract": [
                                {
                                    "var_name": "sig",
                                    "source": "json",
                                    "expression": "$.sig",
                                    "default": "fallback",
                                }
                            ],
                            "when": {
                                "left": "{{a}}",
                                "operator": "eq",
                                "right": "Bearer ***",
                            },
                        }
                    ]
                }
            },
        },
        {
            "name": "masked-preset-helper-default",
            "base_url": "http://127.0.0.1:8001",
            "pre_var_presets": {
                "signer": {
                    "steps": [
                        {
                            "kind": "helper",
                            "helper": "sign_service",
                            "path": "/hook",
                            "extract": [
                                {
                                    "var_name": "sig",
                                    "source": "json",
                                    "expression": "$.sig",
                                    "default": "***",
                                }
                            ],
                            "when": {
                                "left": "{{a}}",
                                "operator": "eq",
                                "right": "plain",
                            },
                        }
                    ]
                }
            },
        },
    ]
    for item in env_items:
        raw = yaml.safe_dump(
            {"environments": [item]},
            allow_unicode=True,
            sort_keys=False,
        ).encode("utf-8")
        with pytest.raises(PortableYamlError, match="masked placeholder"):
            import_environments_yaml(
                db_session,
                project.id,
                raw,
                cases_dir=tmp_path / "cases",
            )
    db_session.expire_all()
    remaining = db_session.scalars(
        select(Environment).where(Environment.project_id == project.id)
    ).all()
    assert remaining == []


def test_masked_bundle_rejected_without_orphan_project(
    db_session: Session,
    tmp_path: Path,
) -> None:
    clean_env = {
        "name": "qa",
        "base_url": "http://127.0.0.1:8001",
        "global_vars": {},
    }
    variants: list[tuple[str, dict[str, Any]]] = [
        (
            "R0WP08 Masked Global Env",
            {
                "environments": [
                    {
                        "name": "qa",
                        "base_url": "http://127.0.0.1:8001",
                        "global_vars": {"api_key": "***"},
                    }
                ],
                "data_files": [],
            },
        ),
        (
            "R0WP08 Masked Hook URL",
            {
                "environments": [
                    {
                        "name": "qa",
                        "base_url": "http://127.0.0.1:8001",
                        "helper_hooks": {
                            "notifier": {
                                "url": "https://hooks.example.com/hook/***"
                            }
                        },
                    }
                ],
                "data_files": [],
            },
        ),
        (
            "R0WP08 Masked Preset Expr",
            {
                "environments": [
                    {
                        "name": "qa",
                        "base_url": "http://127.0.0.1:8001",
                        "pre_var_presets": {
                            "signer": {
                                "steps": [
                                    {
                                        "kind": "expr",
                                        "name": "sig",
                                        "expr": "***",
                                        "sensitive": True,
                                    }
                                ]
                            }
                        },
                    }
                ],
                "data_files": [],
            },
        ),
        (
            "R0WP08 Masked Data File",
            {
                "environments": [clean_env],
                "data_files": [
                    {
                        "filename": "rows.yaml",
                        "rows": [{"password": "***"}],
                    }
                ],
            },
        ),
    ]
    for project_name, parts in variants:
        bundle = {
            "version": "2.0",
            "project": {"name": project_name},
            "contracts": [],
            "environments": parts["environments"],
            "data_files": parts["data_files"],
            "cases": [],
            "suites": [],
        }
        raw = yaml.safe_dump(
            bundle,
            allow_unicode=True,
            sort_keys=False,
        ).encode("utf-8")
        with pytest.raises(PortableYamlError, match="masked placeholder"):
            import_project_bundle_yaml(
                db_session,
                raw,
                cases_dir=tmp_path / "cases",
            )
        db_session.expire_all()
        orphans = db_session.scalars(
            select(Project).where(Project.name == project_name)
        ).all()
        assert orphans == []


def test_bundle_and_pytest_exports_mask_space_mixed_credentials_and_relative_hook_path(
    db_session: Session,
    tmp_path: Path,
) -> None:
    cases_dir = tmp_path / "cases"
    project = Project(name="R0 FIX2 Export Project")
    db_session.add(project)
    db_session.flush()
    helper_step: dict[str, Any] = {
        "kind": "helper",
        "helper": "sign_service",
        "path": "/hook/RAW_SECRET_12345",
        "extract": [
            {
                "var_name": "sig",
                "source": "json",
                "expression": "$.sig",
                "default": "{{sig_default}}",
            }
        ],
    }
    env = Environment(
        project_id=project.id,
        name="qa",
        base_url="http://127.0.0.1:8001",
        pre_var_presets={"signer": {"auto_apply": False, "steps": [helper_step]}},
    )
    db_session.add(env)
    raw_cases = [
        TestCase(
            project_id=project.id,
            case_code="TC_FIX2_SPACE_BEARER",
            module="r0",
            name="space bearer raw body",
            case_type="positive",
            request_data={
                "method": "POST",
                "path": "/submit-space-bearer",
                "raw_body": "Bearer {{access_token}} TOP_SECRET_123",
            },
            pre_vars=[helper_step],
            assertions=[{"type": "status_code", "target": "", "expected": 200}],
        ),
        TestCase(
            project_id=project.id,
            case_code="TC_FIX2_SPACE_KV",
            module="r0",
            name="space kv raw body",
            case_type="positive",
            request_data={
                "method": "POST",
                "path": "/submit-space-kv",
                "raw_body": "password={{x}} TOP_SECRET_123",
            },
            assertions=[{"type": "status_code", "target": "", "expected": 200}],
        ),
        TestCase(
            project_id=project.id,
            case_code="TC_FIX2_CRED_JSON",
            module="r0",
            name="credentials json raw body",
            case_type="positive",
            request_data={
                "method": "POST",
                "path": "/submit-cred-json",
                "headers": {"X-Credential": "RAW"},
                "raw_body": '{"credentials":"RAW"}',
            },
            assertions=[{"type": "status_code", "target": "", "expected": 200}],
        ),
        TestCase(
            project_id=project.id,
            case_code="TC_FIX2_CRED_TEXT",
            module="r0",
            name="credential text raw body",
            case_type="positive",
            request_data={
                "method": "POST",
                "path": "/submit-cred-text",
                "raw_body": "credential=RAW",
            },
            assertions=[{"type": "status_code", "target": "", "expected": 200}],
        ),
    ]
    db_session.add_all(raw_cases)
    db_session.commit()
    db_session.refresh(env)
    for tc in raw_cases:
        db_session.refresh(tc)

    bundle_text = export_project_bundle_yaml(
        db_session,
        project,
        cases_dir=cases_dir,
        mask_secrets=True,
    )
    zip_bytes, _filename = export_cases_as_pytest_zip(
        db_session,
        raw_cases,
        env=env,
        cases_dir=cases_dir,
    )
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        zip_texts = {name: zf.read(name).decode("utf-8") for name in zf.namelist()}

    for secret in ("TOP_SECRET_123", "RAW_SECRET_12345", "RAW"):
        assert secret not in bundle_text
        assert all(secret not in text for text in zip_texts.values())

    bundle_doc = yaml.safe_load(bundle_text)
    bundle_cases = {item["case_code"]: item for item in bundle_doc["cases"]}
    bearer_case = bundle_cases["TC_FIX2_SPACE_BEARER"]
    assert bearer_case["request"]["raw_body"] == "Bearer ***"
    assert bearer_case["pre_vars"][0]["path"] == "/hook/***"
    kv_case = bundle_cases["TC_FIX2_SPACE_KV"]
    assert kv_case["request"]["raw_body"] == "password=***"
    cred_json_case = bundle_cases["TC_FIX2_CRED_JSON"]
    assert cred_json_case["request"]["raw_body"] == '{"credentials":"***"}'
    assert cred_json_case["request"]["headers"]["X-Credential"] == "***"
    cred_text_case = bundle_cases["TC_FIX2_CRED_TEXT"]
    assert cred_text_case["request"]["raw_body"] == "credential=***"
    bundle_preset_step = bundle_doc["environments"][0]["pre_var_presets"]["signer"][
        "steps"
    ][0]
    assert bundle_preset_step["path"] == "/hook/***"

    exported_cases = {
        item["case_code"]: item
        for item in json.loads(zip_texts["cases_data.json"])
    }
    pytest_bearer = exported_cases["TC_FIX2_SPACE_BEARER"]
    assert pytest_bearer["request"]["raw_body"] == "Bearer ***"
    assert pytest_bearer["pre_vars"][0]["path"] == "/hook/***"
    assert exported_cases["TC_FIX2_SPACE_KV"]["request"]["raw_body"] == "password=***"
    pytest_cred_json = exported_cases["TC_FIX2_CRED_JSON"]
    assert pytest_cred_json["request"]["raw_body"] == "***"
    assert pytest_cred_json["request"]["headers"]["X-Credential"] == "{{x_credential}}"
    assert exported_cases["TC_FIX2_CRED_TEXT"]["request"]["raw_body"] == "***"
    config = json.loads(zip_texts["config.json"])
    config_preset_step = config["pre_var_presets"]["signer"]["steps"][0]
    assert config_preset_step["path"] == "/hook/***"


def test_same_project_masked_relative_hook_path_roundtrip_restores_segments(
    db_session: Session,
    tmp_path: Path,
) -> None:
    project = Project(name="R0 FIX2 Relative Path Roundtrip")
    db_session.add(project)
    db_session.flush()
    helper_step: dict[str, Any] = {
        "kind": "helper",
        "helper": "sign_service",
        "path": "/hook/RAW_SECRET_12345?token=RAW_QUERY_999",
        "query": {"trace": "ok"},
        "extract": [
            {
                "var_name": "sig",
                "source": "json",
                "expression": "$.sig",
                "default": "{{sig_default}}",
            }
        ],
    }
    env = Environment(
        project_id=project.id,
        name="qa",
        base_url="http://127.0.0.1:8001",
        pre_var_presets={"signer": {"auto_apply": False, "steps": [helper_step]}},
    )
    db_session.add(env)
    db_session.commit()
    db_session.refresh(env)
    env_id = env.id

    masked_yaml = export_environments_yaml(db_session, project.id, mask_secrets=True)
    for secret in ("RAW_SECRET_12345", "RAW_QUERY_999"):
        assert secret not in masked_yaml
    doc = yaml.safe_load(masked_yaml)
    exported_step = doc["environments"][0]["pre_var_presets"]["signer"]["steps"][0]
    assert exported_step["path"] == "/hook/***?token=***"

    created, updated, _envs = import_environments_yaml(
        db_session,
        project.id,
        masked_yaml.encode("utf-8"),
        cases_dir=tmp_path / "cases_roundtrip",
    )
    assert created == 0
    assert updated == 1
    db_session.expire_all()
    row = db_session.get(Environment, env_id)
    assert row is not None
    restored_step = row.pre_var_presets["signer"]["steps"][0]
    assert restored_step["path"] == "/hook/RAW_SECRET_12345?token=RAW_QUERY_999"
    assert restored_step["query"] == {"trace": "ok"}
