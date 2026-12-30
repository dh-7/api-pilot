"""R0-WP02 回归测试：共享脱敏原语、环境 Schema 明文守卫与 viewer 二次脱敏。"""

from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import quote_plus

import pytest
from fastapi.testclient import TestClient
from helpers import init_isolated_db, make_test_settings, override_app_env
from pydantic import ValidationError

from api_pilot.core.sec import redact as redact_mod
from api_pilot.core.sec.redact import (
    is_placeholder_auth_or_token,
    is_pure_placeholder,
    is_sensitive_key_name,
    mask_url_userinfo,
    redact_inline_secret_text,
    redact_openapi_schema_for_prompt,
    redact_prompt_context,
    redact_sensitive_payload,
    sanitize_headers_snapshot,
)
from api_pilot.main import app
from api_pilot.models import Environment, Project, ProjectMember, User
from api_pilot.schemas.environment import (
    DataSourceConfig,
    EnvironmentCreate,
    HttpLoginAuth,
    OAuth2ClientCredentialsAuth,
)
from api_pilot.schemas.pre_vars import HelperHookConfig
from api_pilot.services.auth_service import create_access_token


@pytest.mark.parametrize(
    "key",
    [
        "pass",
        "pwd",
        "x-pass",
        "x-pwd",
        "api-key",
        "accessToken",
        "jwt",
        "sid",
        "x-apipilot-mock-token",
        "credential",
        "credentials",
        "authentication",
        "session",
        "jsessionid",
        "phpsessid",
        "x-credential",
        "x-session",
    ],
)
def test_sensitive_key_name_matches_segment_roots(key: str) -> None:
    assert is_sensitive_key_name(key) is True


@pytest.mark.parametrize(
    "key",
    [
        "passed",
        "total_tokens",
        "prompt_tokens",
        "completion_tokens",
        "max_tokens",
        "token_version",
        "token_count",
        "X-Token-Type",
        "author_id",
        "session_timeout",
        "Session-Timeout",
    ],
)
def test_sensitive_key_name_avoids_false_positives(key: str) -> None:
    assert is_sensitive_key_name(key) is False


def test_public_redact_primitives_keep_private_aliases() -> None:
    assert is_pure_placeholder("{{token}}") is True
    assert is_pure_placeholder("{{dummy}}raw") is False
    assert is_placeholder_auth_or_token("Bearer {{access_token}}") is True
    assert is_placeholder_auth_or_token("Bearer {{dummy}}raw") is False
    assert redact_mod._is_pure_placeholder is redact_mod.is_pure_placeholder
    assert redact_mod._is_placeholder_auth_or_token is redact_mod.is_placeholder_auth_or_token
    assert redact_mod._is_sensitive_key_name is redact_mod.is_sensitive_key_name
    assert redact_mod._redact_inline_secret_text is redact_mod.redact_inline_secret_text


def test_sensitive_container_keys_recurse_but_mask_scalars() -> None:
    payload = {
        "auth": {"password": "nested_secret_pw", "user": "alice"},
        "credentials": {"password": "cred_secret_pw", "user": "bob"},
        "x-auth": "raw_tok",
        "authentication": "raw_auth",
        "session": "raw_session",
        "session_timeout": 30,
        "passed": 10,
        "total_tokens": 500,
    }
    redacted = redact_sensitive_payload(payload, mask_sensitive_keys=True)
    assert redacted["auth"]["password"] == "***"
    assert redacted["auth"]["user"] == "alice"
    assert redacted["credentials"]["password"] == "***"
    assert redacted["credentials"]["user"] == "bob"
    assert redacted["x-auth"] == "***"
    assert redacted["authentication"] == "***"
    assert redacted["session"] == "***"
    assert redacted["session_timeout"] == 30
    assert redacted["passed"] == 10
    assert redacted["total_tokens"] == 500
    scalar = redact_sensitive_payload({"auth": "raw_secret"}, mask_sensitive_keys=True)
    assert scalar["auth"] == "***"


def test_inline_redaction_handles_roots_placeholders_and_quote_plus() -> None:
    masked_json = redact_inline_secret_text(
        '{"password":"secret123","passed":true,"total_tokens":500}'
    )
    assert "secret123" not in masked_json
    assert '"password":"***"' in masked_json
    assert '"passed":true' in masked_json
    assert '"total_tokens":500' in masked_json
    assert "secret123" not in redact_inline_secret_text("db_password=secret123")
    assert "hunter2" not in redact_inline_secret_text("pass=hunter2")
    assert "xyz" not in redact_inline_secret_text("session_id=xyz")
    assert "secret" not in redact_inline_secret_text('x_api_key: "secret"')
    assert "{{db_password}}" in redact_inline_secret_text('{"password": "{{db_password}}"}')
    assert "<redacted>" in redact_inline_secret_text("token=<redacted>")

    raw_secret = "r0 secret+value"
    encoded_plus = quote_plus(raw_secret)
    masked = redact_sensitive_payload(
        f"leak={encoded_plus}",
        sensitive_values=[raw_secret],
        mask_sensitive_keys=True,
    )
    assert encoded_plus not in str(masked)
    assert "***" in str(masked)


def test_inline_redaction_blocks_mixed_placeholders_and_short_bearer_tokens() -> None:
    assert redact_inline_secret_text("Bearer {{access_token}}") == "Bearer {{access_token}}"
    assert (
        redact_inline_secret_text("Authorization: Bearer {{access_token}}")
        == "Authorization: Bearer {{access_token}}"
    )
    assert redact_inline_secret_text("Bearer {{dummy}}raw") == "Bearer ***"
    assert redact_inline_secret_text("Bearer abc") == "Bearer ***"
    assert redact_inline_secret_text("password={{x}}TOP_SECRET_123") == "password=***"
    assert (
        redact_inline_secret_text('{"password": "{{x}}TOP_SECRET_123"}')
        == '{"password": "***"}'
    )
    assert (
        redact_inline_secret_text('"passed": true, "total_tokens": 500')
        == '"passed": true, "total_tokens": 500'
    )


def test_inline_redaction_masks_space_mixed_placeholder_credentials() -> None:
    assert redact_inline_secret_text("Bearer {{dummy}} rawsecret") == "Bearer ***"
    assert (
        redact_inline_secret_text("Authorization: Bearer {{dummy}} rawsecret")
        == "Authorization: Bearer ***"
    )
    assert (
        redact_inline_secret_text("Bearer {{access_token}} TOP_SECRET_123")
        == "Bearer ***"
    )
    assert (
        redact_inline_secret_text(
            'description="Authorization: Bearer {{dummy}} rawsecret"'
        )
        == 'description="Authorization: Bearer ***"'
    )
    assert (
        redact_inline_secret_text("password={{x}} TOP_SECRET_123") == "password=***"
    )
    assert (
        redact_inline_secret_text('summary="login password={{x}} TOP_SECRET_123"')
        == 'summary="login password=***"'
    )
    assert (
        redact_inline_secret_text("password={{x}} username=alice")
        == "password={{x}} username=alice"
    )
    assert (
        redact_inline_secret_text("Use Bearer {{access_token}} to call API")
        == "Use Bearer {{access_token}} to call API"
    )
    assert (
        redact_inline_secret_text("Authorization: Bearer {{access_token}}")
        == "Authorization: Bearer {{access_token}}"
    )


def test_sanitize_headers_snapshot_masks_credential_and_session_headers() -> None:
    masked = sanitize_headers_snapshot(
        {
            "X-Auth": "raw_auth_value",
            "X-Credential": "raw_cred_value",
            "X-Session": "raw_session_value",
            "X-Token-Type": "bearer",
            "X-Trace-Id": "trace-123",
        }
    )
    for key in ("X-Auth", "X-Credential", "X-Session"):
        assert "****" in masked[key]
    assert masked["X-Token-Type"] == "bearer"
    assert masked["X-Trace-Id"] == "trace-123"


def test_redact_openapi_schema_for_prompt_preserves_structure_and_masks_examples() -> None:
    schema: dict[str, Any] = {
        "type": "object",
        "required": ["password"],
        "properties": {
            "password": {
                "type": "string",
                "minLength": 8,
                "example": "hunter2secret",
                "default": "{{db_password}}",
            },
            "username": {"type": "string", "example": "alice"},
        },
        "parameters": [
            {"name": "api_key", "in": "header", "example": "sk-live-12345678"},
        ],
        "description": "Authorization: Bearer rawsecret",
    }
    redacted = redact_openapi_schema_for_prompt(schema)
    assert redacted["type"] == "object"
    assert redacted["required"] == ["password"]
    assert redacted["properties"]["password"]["type"] == "string"
    assert redacted["properties"]["password"]["minLength"] == 8
    assert redacted["properties"]["password"]["example"] == "***"
    assert redacted["properties"]["password"]["default"] == "{{db_password}}"
    assert redacted["properties"]["username"]["example"] == "alice"
    assert redacted["parameters"][0]["in"] == "header"
    assert redacted["parameters"][0]["example"] == "***"
    assert redacted["description"] == "Authorization: Bearer ***"


def test_helper_hook_config_rejects_mixed_placeholder_and_sensitive_headers() -> None:
    for headers in (
        {"Authorization": "Bearer {{dummy}}raw"},
        {"X-Pass": "raw"},
        {"X-Auth": "raw"},
        {"X-Credential": "raw"},
        {"X-Session": "raw"},
    ):
        with pytest.raises(ValidationError):
            HelperHookConfig.model_validate(
                {"url": "https://h.example/cb", "headers": headers}
            )
    ok = HelperHookConfig.model_validate(
        {
            "url": "https://h.example/cb",
            "headers": {
                "Authorization": "Bearer {{tok}}",
                "X-Token-Type": "bearer",
            },
        }
    )
    assert ok.headers["Authorization"] == "Bearer {{tok}}"
    assert ok.headers["X-Token-Type"] == "bearer"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("redis://:mysecret@redis:6379/0", "redis://:***@redis:6379/0"),
        (
            "redis://:{{db_password}}@redis:6379/0",
            "redis://:{{db_password}}@redis:6379/0",
        ),
        (
            "redis://redis:6379/0?password=rawsecret&db=1",
            "redis://redis:6379/0?password=***&db=1",
        ),
        (
            "postgresql://" + "user:rawpass@db:5432/app",
            "postgresql://user:***@db:5432/app",
        ),
    ],
)
def test_mask_url_userinfo_contract(raw: str, expected: str) -> None:
    assert mask_url_userinfo(raw) == expected


def test_mask_url_userinfo_preserves_placeholders_and_non_sensitive_query() -> None:
    assert mask_url_userinfo("/login?token={{token}}") == "/login?token={{token}}"
    assert (
        mask_url_userinfo("http://h/p?token_type=bearer")
        == "http://h/p?token_type=bearer"
    )
    assert mask_url_userinfo(None) is None


@pytest.mark.parametrize(
    "payload",
    [
        {
            "type": "http_login",
            "path_or_url": "/login",
            "json_body": {"pass": "hunter2"},
            "extract_expr": "$.token",
        },
        {
            "type": "http_login",
            "path_or_url": "/login",
            "json_body": {"password": "{{dummy}}hunter2"},
            "extract_expr": "$.token",
        },
        {
            "type": "http_login",
            "path_or_url": "/login",
            "headers": {"X-Pass": "secret"},
            "extract_expr": "$.token",
        },
        {
            "type": "http_login",
            "path_or_url": "http://u:raw@host/login",
            "extract_expr": "$.token",
        },
        {
            "type": "http_login",
            "path_or_url": "/login?token=raw",
            "extract_expr": "$.token",
        },
    ],
)
def test_http_login_auth_rejects_plaintext_credentials(payload: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        HttpLoginAuth.model_validate(payload)


def test_http_login_auth_allows_nested_placeholder_container() -> None:
    cfg = HttpLoginAuth.model_validate(
        {
            "type": "http_login",
            "path_or_url": "/login",
            "json_body": {"auth": {"user": "alice", "password": "{{pw}}"}},
            "extract_expr": "$.token",
        }
    )
    assert cfg.json_body["auth"]["password"] == "{{pw}}"
    assert cfg.json_body["auth"]["user"] == "alice"


def test_http_login_auth_rejects_numeric_plaintext_secret() -> None:
    with pytest.raises(ValidationError):
        HttpLoginAuth.model_validate(
            {
                "type": "http_login",
                "path_or_url": "/login",
                "json_body": {"pass": 123456},
                "extract_expr": "$.token",
            }
        )


def test_http_login_auth_allows_placeholder_url_credentials() -> None:
    cfg = HttpLoginAuth.model_validate(
        {
            "type": "http_login",
            "path_or_url": "https://u:{{pw}}@host/login?token={{tok}}",
            "extract_expr": "$.token",
        }
    )
    assert cfg.path_or_url == "https://u:{{pw}}@host/login?token={{tok}}"


@pytest.mark.parametrize(
    "token_url",
    [
        "https://u:raw@auth.example.com/token",
        "https://auth.example.com/token?client_secret=raw",
    ],
)
def test_oauth2_auth_rejects_plaintext_token_url_secrets(token_url: str) -> None:
    with pytest.raises(ValidationError):
        OAuth2ClientCredentialsAuth.model_validate(
            {
                "type": "oauth2_client_credentials",
                "token_url": token_url,
                "client_id": "cid",
                "client_secret_key": "csec",
            }
        )


def test_oauth2_auth_allows_placeholder_token_url_secret() -> None:
    cfg = OAuth2ClientCredentialsAuth.model_validate(
        {
            "type": "oauth2_client_credentials",
            "token_url": "https://auth.example.com/token?client_secret={{client_secret}}",
            "client_id": "cid",
            "client_secret_key": "csec",
        }
    )
    assert cfg.client_secret_key == "csec"


def test_environment_default_headers_guard_and_metadata_exemption() -> None:
    base = {"name": "env", "base_url": "http://127.0.0.1:8001"}
    for headers in (
        {"X-Pass": "secret"},
        {"Authorization": "Bearer {{x}}leaked"},
    ):
        with pytest.raises(ValidationError):
            EnvironmentCreate.model_validate({**base, "default_headers": headers})
    ok = EnvironmentCreate.model_validate(
        {
            **base,
            "default_headers": {
                "X-Token-Type": "bearer",
                "Authorization": "Bearer {{access_token}}",
            },
        }
    )
    assert ok.default_headers["X-Token-Type"] == "bearer"
    assert ok.default_headers["Authorization"] == "Bearer {{access_token}}"


@pytest.mark.parametrize(
    "payload",
    [
        {"type": "redis", "dsn": "redis://host:6379/0?password=raw"},
        {"type": "redis", "dsn": "redis://:{{x}}raw@host:6379/0"},
        {"type": "postgresql", "dsn": "postgresql://u:raw@host:5432/app"},
    ],
)
def test_data_source_rejects_plaintext_dsn_secrets(payload: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        DataSourceConfig.model_validate(payload)


def test_data_source_allows_pure_placeholders() -> None:
    redis_cfg = DataSourceConfig.model_validate(
        {"type": "redis", "dsn": "redis://:{{db_password}}@host:6379/0"}
    )
    assert redis_cfg.type == "redis"
    redis_query_cfg = DataSourceConfig.model_validate(
        {"type": "redis", "dsn": "redis://host:6379/0?password={{db_password}}&db=1"}
    )
    assert redis_query_cfg.type == "redis"
    pg_cfg = DataSourceConfig.model_validate(
        {
            "type": "postgresql",
            "dsn": "postgresql://" + "u:{{pg_password}}@host:5432/app?sslmode=require",
        }
    )
    assert pg_cfg.type == "postgresql"


def test_redact_prompt_context_masks_nested_secrets_and_honors_exemptions() -> None:
    ctx = redact_prompt_context(
        {
            "auth": {"password": "pw12345", "user": "alice"},
            "client_secret_key": "sk_ref",
        },
        exempt_keys=frozenset({"client_secret_key"}),
    )
    assert ctx["auth"]["password"] == "***"
    assert ctx["auth"]["user"] == "alice"
    assert ctx["client_secret_key"] == "sk_ref"


def test_viewer_environments_secondary_redaction_hides_legacy_plaintext(
    tmp_path: Path,
) -> None:
    settings = make_test_settings(
        tmp_path,
        "r0_wp02.db",
        {
            "auth_enabled": True,
            "apipilot_secret_key": "test-r0-wp02-jwt-signing-secret-key-at-least-32-bytes",
            "apipilot_encryption_key": "test-r0-wp02-aes-key-at-least-32-bytes",
            "allow_private_network_urls": True,
        },
    )
    engine, factory = init_isolated_db(settings)
    try:
        with factory() as db:
            user = User(
                username="r0_viewer",
                email="r0_viewer@example.com",
                password_hash="x",
                is_superadmin=False,
                is_active=True,
            )
            project = Project(name="R0 WP02 Project")
            db.add_all([user, project])
            db.flush()
            db.add(ProjectMember(project_id=project.id, user_id=user.id, role="viewer"))
            env = Environment(
                project_id=project.id,
                name="legacy-plain",
                base_url="https://user:base_pass@api.example.com/base",
                global_vars={"tenant": "acme", "api_token": "gv_secret_token"},
                default_headers={
                    "Authorization": "Bearer legacy_header_token",
                    "X-Token-Type": "bearer",
                    "X-Legacy": "Authorization: Bearer rawsecret_in_header",
                },
                service_urls={
                    "billing": (
                        "https://svc_u:svc_pass@billing.example.com/v1"
                        "?api_key=svc_query_secret"
                    )
                },
                auth_config={
                    "type": "oauth2_client_credentials",
                    "token_url": (
                        "https://u:token_url_pass@auth.example.com/oauth/token"
                        "?token=token_query_secret"
                    ),
                    "client_id": "client-123",
                    "client_secret_key": "oauth_secret",
                    "client_secret": "legacy_oauth_secret",
                    "inject_header": "Authorization",
                    "token_prefix": "Bearer",
                    "scope": "read write",
                },
                auth_profiles={
                    "admin": {
                        "type": "http_login",
                        "method": "POST",
                        "path_or_url": (
                            "https://u:profile_url_pass@auth.example.com/login"
                            "?password=profile_q_secret"
                        ),
                        "json_body": {"username": "admin", "password": "profile_json_pass"},
                        "headers": {"X-Api-Key": "profile_header_secret"},
                        "extract_source": "json",
                        "extract_expr": "$.token",
                        "inject_header": "X-Admin-Token",
                        "token_prefix": "Bearer",
                        "export_var": "admin_token",
                    }
                },
                data_sources={
                    "cache": {
                        "type": "redis",
                        "dsn": (
                            "redis://:redis_pass_123@redis.internal:6379/0"
                            "?password=redis_q_pass&db=1"
                        ),
                    },
                    "biz": {
                        "type": "postgresql",
                        "dsn": (
                            "postgresql://"
                            + "dbu:pg_pass_456@db.internal:5432/app"
                            "?sslmode=require&password=pg_q_pass"
                        ),
                    },
                },
                pre_var_presets={},
                helper_hooks={
                    "h": {"url": "https://h.example/cb?password=rawsecret_in_url"}
                },
            )
            db.add(env)
            db.commit()
            db.refresh(user)
            pid = project.id
            viewer_token, _ttl = create_access_token(user, settings=settings)

        with override_app_env(settings, factory):
            client = TestClient(app)
            resp = client.get(
                f"/api/v1/projects/{pid}/environments",
                headers={"Authorization": f"Bearer {viewer_token}"},
            )
        assert resp.status_code == 200, resp.text
        body_text = resp.text
        for secret in (
            "base_pass",
            "svc_pass",
            "svc_query_secret",
            "token_url_pass",
            "token_query_secret",
            "legacy_oauth_secret",
            "profile_url_pass",
            "profile_q_secret",
            "profile_json_pass",
            "profile_header_secret",
            "redis_pass_123",
            "redis_q_pass",
            "pg_pass_456",
            "pg_q_pass",
            "gv_secret_token",
            "legacy_header_token",
            "rawsecret_in_header",
            "rawsecret_in_url",
        ):
            assert secret not in body_text
        env_data = resp.json()[0]
        assert env_data["base_url"] == "https://user:***@api.example.com/base"
        assert env_data["service_urls"]["billing"] == (
            "https://svc_u:***@billing.example.com/v1?api_key=***"
        )
        auth_cfg = env_data["auth_config"]
        assert auth_cfg["token_url"] == "https://u:***@auth.example.com/oauth/token?token=***"
        assert auth_cfg["type"] == "oauth2_client_credentials"
        assert auth_cfg["client_id"] == "client-123"
        assert auth_cfg["client_secret_key"] == "oauth_secret"
        assert auth_cfg["inject_header"] == "Authorization"
        assert auth_cfg["token_prefix"] == "Bearer"
        assert auth_cfg["scope"] == "read write"
        assert auth_cfg["client_secret"] == "***"
        profile = env_data["auth_profiles"]["admin"]
        assert profile["path_or_url"] == "https://u:***@auth.example.com/login?password=***"
        assert profile["type"] == "http_login"
        assert profile["method"] == "POST"
        assert profile["extract_expr"] == "$.token"
        assert profile["inject_header"] == "X-Admin-Token"
        assert profile["token_prefix"] == "Bearer"
        assert profile["export_var"] == "admin_token"
        assert profile["json_body"]["username"] == "admin"
        assert profile["json_body"]["password"] == "***"
        assert profile["headers"]["X-Api-Key"] == "***"
        assert env_data["data_sources"]["cache"]["type"] == "redis"
        assert env_data["data_sources"]["cache"]["dsn"] == (
            "redis://:***@redis.internal:6379/0?password=***&db=1"
        )
        assert env_data["data_sources"]["biz"]["dsn"] == (
            "postgresql://dbu:***@db.internal:5432/app?sslmode=require&password=***"
        )
        assert env_data["default_headers"]["X-Token-Type"] == "bearer"
        assert env_data["default_headers"]["X-Legacy"] == "Authorization: Bearer ***"
        assert (
            env_data["helper_hooks"]["h"]["url"]
            == "https://h.example/cb?password=***"
        )
        assert env_data["global_vars"]["tenant"] == "acme"
        assert env_data["global_vars"]["api_token"] == "***"
    finally:
        engine.dispose()
