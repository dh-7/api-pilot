"""R1-WP02 回归测试：CGNAT 封禁、/metrics 基数防护、有界 JSON 解析与 URL 脱敏。"""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import pytest
import yaml
from sqlalchemy.orm import Session

from api_pilot.api.environments import (
    _mask_viewer_auth_config,
    _mask_viewer_auth_profiles,
    _mask_viewer_service_urls,
)
from api_pilot.core.config import Settings
from api_pilot.core.observability import MetricsRegistry
from api_pilot.core.sec import redact as redact_mod
from api_pilot.core.sec.redact import (
    JsonDepthLimitError,
    bounded_json_loads,
    mask_url_userinfo,
)
from api_pilot.core.sec.ssrf import (
    SSRFBlockedError,
    resolve_and_pin_host_ips,
    validate_outbound_url,
    validate_static_outbound_url,
)
from api_pilot.models import Environment, Project, TestCase
from api_pilot.services import portable_yaml
from api_pilot.services.mock_service import (
    _decode_raw_har_entries,
    _sanitize_har_mock_body,
)
from api_pilot.services.portable_yaml import (
    export_environments_yaml,
    export_project_bundle_yaml,
)
from api_pilot.services.pytest_exporter import export_cases_as_pytest_zip


@pytest.mark.parametrize(
    ("url", "host"),
    [
        ("http://100.64.0.1/internal", "100.64.0.1"),
        ("http://100.127.255.254/internal", "100.127.255.254"),
        ("http://[::ffff:100.64.0.1]/internal", "::ffff:100.64.0.1"),
        ("http://[64:ff9b::100.64.0.1]/internal", "64:ff9b::100.64.0.1"),
    ],
)
def test_final_p1_01_cgnat_always_blocked_even_when_allowlisted(
    url: str,
    host: str,
) -> None:
    allow = ("100.64.0.0/10",)
    for validator in (validate_static_outbound_url, validate_outbound_url):
        with pytest.raises(SSRFBlockedError):
            validator(url, allow_private_networks=True, allowed_hosts=allow)
    with pytest.raises(SSRFBlockedError):
        resolve_and_pin_host_ips(
            host,
            80,
            allow_private_networks=True,
            allowed_hosts=allow,
        )


def test_final_p1_02_metrics_bounded_cardinality_and_label_escaping() -> None:
    registry = MetricsRegistry(max_series=50)
    registry.record_http_request(
        method="get",
        path="/health",
        status_code=200,
        duration_seconds=0.01,
    )
    for idx in range(500):
        method = (
            'EVIL_0"}\n{method="GET'
            if idx == 0
            else f"EVIL_{idx}"
        )
        registry.record_http_request(
            method=method,
            path=f"/route/{idx % 200}",
            status_code=999 if idx % 17 == 0 else 200 + idx % 200,
            duration_seconds=0.001,
        )

    keys = list(registry._http_requests)
    assert ("GET", "/health", 200) in keys
    assert len(keys) <= 51
    allowed_methods = {
        "GET",
        "POST",
        "PUT",
        "PATCH",
        "DELETE",
        "HEAD",
        "OPTIONS",
        "OTHER",
    }
    assert all(method in allowed_methods for method, _, _ in keys)
    assert all(100 <= status <= 599 or status == 0 for _, _, status in keys)
    assert all("EVIL" not in method for method, _, _ in keys)

    normalizer = MetricsRegistry(max_series=100)
    normalizer.record_http_request(
        method='evil"}\nGET',
        path="/normalize",
        status_code=200,
        duration_seconds=0.001,
    )
    assert list(normalizer._http_requests) == [("OTHER", "/normalize", 200)]

    status_registry = MetricsRegistry(max_series=100)
    status_registry.record_http_request(
        method="POST",
        path="/bad-status",
        status_code=999,
        duration_seconds=0.001,
    )
    assert status_registry._http_requests[("POST", "/bad-status", 0)] == 1

    escaped = MetricsRegistry(max_series=100)
    escaped.record_http_request(
        method="GET",
        path='/a"b\\c\nd\r',
        status_code=200,
        duration_seconds=0.01,
    )
    rendered_escaped = escaped.render_prometheus(None, scope="process")
    assert (
        'apipilot_http_requests_total{method="GET",'
        'path="/a\\"b\\\\c\\nd\\r",status="200"} 1'
    ) in rendered_escaped

    rendered = registry.render_prometheus(None, scope="process")
    assert 'method="OTHER"' in rendered
    for line in rendered.splitlines():
        assert "EVIL" not in line
        assert "\r" not in line


def test_bounded_json_loads_blocks_deep_nesting_without_false_positive() -> None:
    deep_array = "[" * 5000 + "]" * 5000
    deep_object = '{"a":' * 200 + "1" + "}" * 200
    for deep in (deep_array, deep_object):
        with pytest.raises(JsonDepthLimitError) as exc_info:
            bounded_json_loads(deep)
        assert isinstance(exc_info.value, ValueError)
        assert "nesting depth" in str(exc_info.value)

    literal_text = "[" * 200
    payload = '{"text": "' + literal_text + '"}'
    assert bounded_json_loads(payload) == {"text": literal_text}
    assert bounded_json_loads(b'{"ok": true}') == {"ok": True}
    assert bounded_json_loads(bytearray(b'{"a": 1}')) == {"a": 1}


def test_bounded_json_loads_size_utf8_and_recursion_error_guards(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(JsonDepthLimitError):
        bounded_json_loads('{"a": 1}', max_bytes=4)
    with pytest.raises(ValueError):
        bounded_json_loads(b"\xff\xfe")

    def _raise_recursion(_text: str) -> object:
        raise RecursionError("simulated parser recursion")

    monkeypatch.setattr(redact_mod.json, "loads", _raise_recursion)
    with pytest.raises(JsonDepthLimitError):
        bounded_json_loads("{}")


def test_final_p1_03_04_mock_har_body_redaction_and_depth_guard() -> None:
    malformed = _sanitize_har_mock_body(
        {
            "mimeType": "application/json",
            "text": '{"password": "raw_mock_pw", "broken":',
        },
        {},
    )
    assert isinstance(malformed, str)
    assert "raw_mock_pw" not in malformed
    assert '"password": "***"' in malformed

    plain = _sanitize_har_mock_body(
        {
            "mimeType": "text/plain",
            "text": "Authorization: Bearer raw_mock_tok & db_password=raw_db_pw",
        },
        {},
    )
    assert isinstance(plain, str)
    assert "raw_mock_tok" not in plain
    assert "raw_db_pw" not in plain
    assert "Bearer ***" in plain
    assert "db_password=***" in plain

    short_bearer = _sanitize_har_mock_body(
        {
            "mimeType": "text/plain",
            "text": "Bearer ab https://u:raw_url_pw@api.example.com/x",
        },
        {},
    )
    assert isinstance(short_bearer, str)
    assert "Bearer ab" not in short_bearer
    assert "raw_url_pw" not in short_bearer

    valid_json = _sanitize_har_mock_body(
        {
            "mimeType": "application/json",
            "text": '{"ok": true, "access_token": "tok_raw_value"}',
        },
        {},
    )
    assert valid_json == {"ok": True, "access_token": "***"}

    deep_text = "[" * 5000 + "]" * 5000
    deep_body = _sanitize_har_mock_body(
        {"mimeType": "application/json", "text": deep_text},
        {},
    )
    assert isinstance(deep_body, str)
    assert deep_body == deep_text
    assert _decode_raw_har_entries(deep_text.encode("utf-8")) == []


def test_final_p1_05_url_userinfo_never_leaks_in_viewer_mirror_bundle_and_zip(
    db_session: Session,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    project = Project(name="R1 WP02 URL Userinfo")
    db_session.add(project)
    db_session.flush()
    env = Environment(
        project_id=project.id,
        name="qa-userinfo",
        base_url="https://u:base_secret_r1@api.example.com/base",
        global_vars={},
        service_urls={"billing": "https://svc:svc_secret_r1@billing.example.com/v1"},
        auth_config={
            "type": "oauth2_client_credentials",
            "token_url": "https://u:token_secret_r1@auth.example.com/oauth/token",
            "client_id": "client-id",
            "client_secret_key": "client_secret",
        },
        auth_profiles={
            "admin": {
                "type": "http_login",
                "path_or_url": "https://u:path_secret_r1@auth.example.com/login",
                "extract_expr": "$.token",
            }
        },
    )
    case = TestCase(
        project_id=project.id,
        case_code="TC_R1_USERINFO",
        module="r1",
        name="url userinfo export",
        case_type="positive",
        request_data={"method": "GET", "path": "/orders"},
        assertions=[{"type": "status_code", "target": "", "expected": 200}],
    )
    db_session.add_all([env, case])
    db_session.commit()
    db_session.refresh(project)
    db_session.refresh(env)
    db_session.refresh(case)

    expected_base = "https://u:***@api.example.com/base"
    expected_service = "https://svc:***@billing.example.com/v1"
    expected_token_url = "https://u:***@auth.example.com/oauth/token"
    expected_profile_url = "https://u:***@auth.example.com/login"
    secrets = (
        "base_secret_r1",
        "svc_secret_r1",
        "token_secret_r1",
        "path_secret_r1",
    )

    field_urls = (
        env.base_url,
        env.service_urls["billing"],
        env.auth_config["token_url"],
        env.auth_profiles["admin"]["path_or_url"],
    )
    for raw_url in field_urls:
        masked_url = mask_url_userinfo(raw_url)
        assert isinstance(masked_url, str)
        assert ":***@" in masked_url
        assert all(secret not in masked_url for secret in secrets)

    assert mask_url_userinfo(env.base_url) == expected_base
    assert _mask_viewer_service_urls(env.service_urls) == {
        "billing": expected_service
    }
    masked_auth = _mask_viewer_auth_config(env.auth_config)
    assert masked_auth is not None
    assert masked_auth["token_url"] == expected_token_url
    masked_profiles = _mask_viewer_auth_profiles(env.auth_profiles)
    assert masked_profiles["admin"]["path_or_url"] == expected_profile_url

    cases_dir = tmp_path / "cases"
    env_yaml = export_environments_yaml(db_session, project.id, mask_secrets=True)
    bundle_yaml = export_project_bundle_yaml(
        db_session,
        project,
        cases_dir=cases_dir,
        mask_secrets=True,
    )
    zip_bytes, _filename = export_cases_as_pytest_zip(
        db_session,
        [case],
        env=env,
        cases_dir=cases_dir,
    )
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        zip_texts = {name: zf.read(name).decode("utf-8") for name in zf.namelist()}

    mirror_dir = tmp_path / "mirror"
    monkeypatch.setattr(
        portable_yaml,
        "get_settings",
        lambda: Settings(yaml_mirror_enabled=True, cases_dir=str(mirror_dir)),
    )
    mirror_path = portable_yaml.sync_project_environments_yaml(
        db_session,
        project.id,
        cases_dir=mirror_dir,
    )
    mirror_text = mirror_path.read_text(encoding="utf-8")

    for text in (env_yaml, bundle_yaml, mirror_text, *zip_texts.values()):
        for secret in secrets:
            assert secret not in text

    for yaml_text in (env_yaml, bundle_yaml, mirror_text):
        env_item = yaml.safe_load(yaml_text)["environments"][0]
        assert env_item["base_url"] == expected_base
        assert env_item["service_urls"]["billing"] == expected_service
        assert env_item["auth_config"]["token_url"] == expected_token_url
        assert env_item["auth_profiles"]["admin"]["path_or_url"] == expected_profile_url

    pytest_config = json.loads(zip_texts["config.json"])
    assert pytest_config["base_url"] == expected_base
    assert pytest_config["service_urls"]["billing"] == expected_service
    assert pytest_config["auth_config"]["token_url"] == expected_token_url
    assert pytest_config["auth_profiles"]["admin"]["path_or_url"] == expected_profile_url
