"""Pydantic schemas for environment resources and automatic auth configuration."""

import json
import re
from datetime import datetime
from typing import Annotated, Any, Literal
from urllib.parse import parse_qs, parse_qsl, unquote, urlsplit

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, field_validator, model_validator

from api_pilot.core.sec.redact import (
    is_placeholder_auth_or_token,
    is_pure_placeholder,
    is_sensitive_key_name,
)
from api_pilot.schemas.pre_vars import (
    HelperHookConfig,
    PreVarPresetConfig,
    validate_helper_hooks_map,
    validate_pre_var_presets_map,
)

_SERVICE_ALIAS_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_-]{0,31}$")
_RESERVED_AUTH_PROFILES: frozenset[str] = frozenset({"default", "none"})
_MAX_AUTH_PROFILES = 20
_MAX_DATA_SOURCES = 20
_MAX_SERVICE_URLS = 50
_MAX_ENV_MAPPING_KEYS = 200
_MAX_ENV_MAPPING_BYTES = 262_144
_ALLOWED_PG_DSN_PARAMS: frozenset[str] = frozenset({"sslmode", "connect_timeout"})
_SECRET_FIELD_KEY_RE = re.compile(
    r"(password|passwd|secret|api_key|apikey|authorization|token|cookie|credential)",
    re.IGNORECASE,
)
_SENSITIVE_DEFAULT_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "x-csrf-token",
        "x-webhook-token",
        "x-secret-key",
        "x-api-secret",
        "x-pass",
        "x-pwd",
        "x-token",
        "x-apipilot-mock-token",
    }
)
_TEMPLATE_REF_RE = re.compile(r"\{\{.+?\}\}")


def _assert_mapping_scalar_secret(key_str: str, value: Any, *, location: str) -> None:
    if not is_sensitive_key_name(key_str):
        return
    if isinstance(value, str):
        stripped = value.strip()
        if stripped and not is_placeholder_auth_or_token(stripped):
            raise ValueError(
                f"{location} must reference a secret variable placeholder "
                "(e.g. '{{secret_key}}') instead of storing plaintext credentials"
            )
        return
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        raise ValueError(
            f"{location} must reference a secret variable placeholder "
            "(e.g. '{{secret_key}}') instead of storing plaintext credentials"
        )


def _assert_no_plaintext_secret_in_mapping(mapping: Any, *, location: str) -> None:
    """递归校验 dict/list 中不得明文硬编码凭据，强制引用 {{secret_key}} 占位符。"""
    if isinstance(mapping, (list, tuple)):
        for idx, item in enumerate(mapping):
            _assert_no_plaintext_secret_in_mapping(item, location=f"{location}[{idx}]")
        return
    if not isinstance(mapping, dict):
        return
    for key, value in mapping.items():
        key_str = str(key)
        field_location = f"{location}.{key_str}"
        if isinstance(value, dict):
            _assert_no_plaintext_secret_in_mapping(value, location=field_location)
            continue
        if isinstance(value, (list, tuple)):
            for idx, item in enumerate(value):
                item_location = f"{field_location}[{idx}]"
                if isinstance(item, (dict, list, tuple)):
                    _assert_no_plaintext_secret_in_mapping(item, location=item_location)
                else:
                    _assert_mapping_scalar_secret(key_str, item, location=item_location)
            continue
        _assert_mapping_scalar_secret(key_str, value, location=field_location)


def _assert_no_plaintext_secret_in_headers(headers: dict[str, Any]) -> dict[str, Any]:
    """阻止在 Environment.default_headers 的已知凭据头中存储非占位符明文密钥。"""
    for raw_key, raw_val in headers.items():
        lowered = str(raw_key).strip().lower()
        if lowered in _SENSITIVE_DEFAULT_HEADERS and isinstance(raw_val, str):
            stripped = raw_val.strip()
            if stripped and not is_placeholder_auth_or_token(stripped):
                raise ValueError(
                    f"default_headers.{raw_key} must reference a secret variable placeholder "
                    "(e.g. '{{secret_key}}') instead of storing plaintext credentials"
                )
    return headers


def _validate_env_mapping_limits(mapping: dict[str, Any], *, location: str) -> dict[str, Any]:
    """限制环境级映射字段的键数量与 JSON 序列化体积，防止超大载荷耗尽内存。"""
    if len(mapping) > _MAX_ENV_MAPPING_KEYS:
        raise ValueError(f"{location} cannot exceed {_MAX_ENV_MAPPING_KEYS} entries")
    try:
        serialized = json.dumps(mapping, ensure_ascii=False, default=str)
    except (RecursionError, ValueError, TypeError) as exc:
        raise ValueError(
            f"{location} must be JSON serializable without recursion overflow"
        ) from exc
    if len(serialized.encode("utf-8")) > _MAX_ENV_MAPPING_BYTES:
        raise ValueError(
            f"{location} exceeds maximum serialized size of {_MAX_ENV_MAPPING_BYTES} bytes"
        )
    return mapping


def _assert_no_plaintext_secret_in_url(raw_url: str, *, location: str) -> None:
    """校验 URL userinfo 密码/裸 token 与敏感 query 参数不得存放明文凭据。"""
    parsed = urlsplit(raw_url.strip())
    password = parsed.password
    if password:
        if not (
            is_pure_placeholder(password) or is_pure_placeholder(unquote(password))
        ):
            raise ValueError(
                f"{location} must reference a secret variable placeholder "
                "(e.g. '{{secret_key}}') instead of storing plaintext credentials"
            )
    elif parsed.username and password is None:
        # 裸 token userinfo（如 https://token@host）同样视为明文凭据；
        # 同时存在 username 与占位符 password 时走上方放行分支以保障 YAML 往返。
        username = parsed.username
        if not (
            is_pure_placeholder(username) or is_pure_placeholder(unquote(username))
        ):
            raise ValueError(
                f"{location} must reference a secret variable placeholder "
                "(e.g. '{{secret_key}}') instead of storing plaintext credentials"
            )
    for query_key, query_value in parse_qsl(parsed.query, keep_blank_values=False):
        if not query_value:
            continue
        if is_sensitive_key_name(query_key) and not is_placeholder_auth_or_token(query_value):
            raise ValueError(
                f"{location} query parameter {query_key!r} must reference a secret variable "
                "placeholder (e.g. '{{secret_key}}') instead of storing plaintext credentials"
            )


class OAuth2ClientCredentialsAuth(BaseModel):
    """Environment-level OAuth2 Client Credentials auto-authentication config."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["oauth2_client_credentials"]
    token_url: str = Field(min_length=1, max_length=500)
    client_id: str = Field(min_length=1, max_length=255)
    client_secret_key: str = Field(
        min_length=1,
        max_length=128,
        description="Key name in Environment.secret_vars storing the OAuth2 client_secret",
    )
    scope: str | None = Field(default=None, max_length=500)
    audience: str | None = Field(default=None, max_length=500)
    inject_header: str = Field(default="Authorization", min_length=1, max_length=128)
    token_prefix: str = Field(default="Bearer", max_length=64)
    export_var: str = Field(default="access_token", min_length=1, max_length=128)
    refresh_on_401: bool = True

    @model_validator(mode="after")
    def _guard_no_plaintext_secret_in_token_url(self) -> "OAuth2ClientCredentialsAuth":
        _assert_no_plaintext_secret_in_url(self.token_url, location="auth_config.token_url")
        return self


class HttpLoginAuth(BaseModel):
    """Environment-level HTTP login auto-authentication and 401 refresh config."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["http_login"]
    method: Literal["GET", "POST", "PUT", "PATCH"] = "POST"
    path_or_url: str = Field(min_length=1, max_length=500)
    headers: dict[str, Any] = Field(default_factory=dict)
    json_body: Any = None
    form_body: dict[str, Any] | None = None
    extract_source: Literal["json", "header", "cookie"] = "json"
    extract_expr: str = Field(min_length=1, max_length=500)
    export_var: str = Field(default="access_token", min_length=1, max_length=128)
    inject_header: str = Field(default="Authorization", min_length=1, max_length=128)
    token_prefix: str = Field(default="Bearer", max_length=64)
    refresh_on_401: bool = True

    @model_validator(mode="after")
    def _guard_no_plaintext_secrets(self) -> "HttpLoginAuth":
        if self.json_body is not None and self.form_body is not None:
            raise ValueError("http_login auth_config cannot specify both json_body and form_body")
        _assert_no_plaintext_secret_in_mapping(self.headers, location="auth_config.headers")
        _assert_no_plaintext_secret_in_mapping(self.json_body, location="auth_config.json_body")
        _assert_no_plaintext_secret_in_mapping(self.form_body, location="auth_config.form_body")
        _assert_no_plaintext_secret_in_url(self.path_or_url, location="auth_config.path_or_url")
        return self


EnvironmentAuthConfig = Annotated[
    OAuth2ClientCredentialsAuth | HttpLoginAuth,
    Field(discriminator="type"),
]


def _validate_service_urls_map(value: dict[str, Any]) -> dict[str, str]:
    if len(value) > _MAX_SERVICE_URLS:
        raise ValueError(f"service_urls cannot exceed {_MAX_SERVICE_URLS} entries")
    normalized: dict[str, str] = {}
    for raw_key, raw_url in value.items():
        key = str(raw_key).strip()
        if not _SERVICE_ALIAS_RE.match(key):
            raise ValueError(
                f"Invalid service_urls alias {key!r}: must match ^[a-zA-Z][a-zA-Z0-9_-]{{0,31}}$"
            )
        url_str = str(raw_url).strip()
        if not url_str.startswith(("http://", "https://")):
            raise ValueError(f"service_urls.{key} must start with http:// or https://")
        _assert_no_plaintext_secret_in_url(url_str, location=f"service_urls.{key}")
        normalized[key] = url_str
    return normalized


def _validate_auth_profiles_map(
    value: dict[str, EnvironmentAuthConfig],
) -> dict[str, EnvironmentAuthConfig]:
    if len(value) > _MAX_AUTH_PROFILES:
        raise ValueError(f"auth_profiles cannot exceed {_MAX_AUTH_PROFILES} profiles")
    normalized: dict[str, EnvironmentAuthConfig] = {}
    for raw_key, cfg in value.items():
        key = str(raw_key).strip()
        if not _SERVICE_ALIAS_RE.match(key):
            raise ValueError(
                f"Invalid auth_profiles key {key!r}: must match ^[a-zA-Z][a-zA-Z0-9_-]{{0,31}}$"
            )
        if key.lower() in _RESERVED_AUTH_PROFILES:
            raise ValueError(
                f"auth_profiles key {key!r} is reserved (cannot be 'default' or 'none')"
            )
        normalized[key] = cfg
    return normalized


class DataSourceConfig(BaseModel):
    """环境级只读数据源配置（DSN 密码必须使用 {{secret_key}} 占位符）。"""

    model_config = ConfigDict(extra="forbid")

    type: Literal["postgresql", "sqlite", "redis"]
    dsn: str = Field(min_length=1, max_length=1000)
    timeout_seconds: float = Field(default=3.0, ge=0.5, le=10.0)

    @model_validator(mode="after")
    def _validate_dsn_security(self) -> "DataSourceConfig":
        raw = self.dsn.strip()
        if self.type == "sqlite":
            if not raw or ":memory:" in raw.lower():
                raise ValueError("SQLite data_source dsn must reference an explicit file path")
            return self
        parsed = urlsplit(raw)
        if self.type == "postgresql":
            if parsed.scheme not in {"postgresql", "postgresql+psycopg", "postgres"}:
                raise ValueError("PostgreSQL data_source dsn must start with postgresql://")
            if parsed.query:
                qs = parse_qs(parsed.query, keep_blank_values=True)
                disallowed = sorted(set(qs.keys()) - _ALLOWED_PG_DSN_PARAMS)
                if disallowed:
                    raise ValueError(
                        f"Disallowed PostgreSQL DSN query parameter(s): {', '.join(disallowed)}; "
                        f"allowed: {', '.join(sorted(_ALLOWED_PG_DSN_PARAMS))}"
                    )
        elif self.type == "redis":
            if parsed.scheme not in {"redis", "rediss"}:
                raise ValueError("Redis data_source dsn must start with redis:// or rediss://")
        password = parsed.password
        if password and not (
            is_pure_placeholder(password) or is_pure_placeholder(unquote(password))
        ):
            raise ValueError(
                "data_source dsn password must use a secret variable placeholder "
                "(e.g. '{{db_password}}') instead of plaintext credentials"
            )
        if self.type in {"postgresql", "redis"} and parsed.query:
            for query_key, query_value in parse_qsl(parsed.query, keep_blank_values=False):
                if not query_value:
                    continue
                if is_sensitive_key_name(query_key) and not is_pure_placeholder(query_value):
                    raise ValueError(
                        "data_source dsn query parameter "
                        f"{query_key!r} must use a secret variable placeholder "
                        "(e.g. '{{db_password}}') instead of plaintext credentials"
                    )
        return self


def _validate_data_sources_map(
    value: dict[str, DataSourceConfig],
) -> dict[str, DataSourceConfig]:
    if len(value) > _MAX_DATA_SOURCES:
        raise ValueError(f"data_sources cannot exceed {_MAX_DATA_SOURCES} entries")
    normalized: dict[str, DataSourceConfig] = {}
    for raw_key, cfg in value.items():
        key = str(raw_key).strip()
        if not _SERVICE_ALIAS_RE.match(key):
            raise ValueError(
                f"Invalid data_sources key {key!r}: must match ^[a-zA-Z][a-zA-Z0-9_-]{{0,31}}$"
            )
        normalized[key] = cfg
    return normalized


class EnvironmentCreate(BaseModel):
    """Payload to create a test environment under a project."""

    name: str = Field(min_length=1, max_length=200)
    base_url: str = Field(min_length=1, max_length=500)
    global_vars: dict[str, Any] = Field(default_factory=dict)
    secret_vars: dict[str, str] = Field(default_factory=dict)
    default_headers: dict[str, Any] = Field(default_factory=dict)
    verify_tls: bool = True
    service_urls: dict[str, str] = Field(default_factory=dict)
    auth_config: EnvironmentAuthConfig | None = None
    auth_profiles: dict[str, EnvironmentAuthConfig] = Field(default_factory=dict)
    data_sources: dict[str, DataSourceConfig] = Field(default_factory=dict)
    pre_var_presets: dict[str, PreVarPresetConfig] = Field(default_factory=dict)
    helper_hooks: dict[str, HelperHookConfig] = Field(default_factory=dict)

    @field_validator("base_url")
    @classmethod
    def _check_base_url(cls, value: str) -> str:
        _assert_no_plaintext_secret_in_url(value, location="base_url")
        return value

    @field_validator("global_vars", "secret_vars")
    @classmethod
    def _check_var_map_limits(cls, value: dict[str, Any]) -> dict[str, Any]:
        return _validate_env_mapping_limits(value, location="environment vars")

    @field_validator("service_urls")
    @classmethod
    def _check_service_urls(cls, value: dict[str, Any]) -> dict[str, str]:
        return _validate_service_urls_map(value)

    @field_validator("default_headers")
    @classmethod
    def _check_default_headers(cls, value: dict[str, Any]) -> dict[str, Any]:
        checked = _assert_no_plaintext_secret_in_headers(value)
        return _validate_env_mapping_limits(checked, location="default_headers")

    @field_validator("auth_profiles")
    @classmethod
    def _check_auth_profiles(
        cls,
        value: dict[str, EnvironmentAuthConfig],
    ) -> dict[str, EnvironmentAuthConfig]:
        return _validate_auth_profiles_map(value)

    @field_validator("data_sources")
    @classmethod
    def _check_data_sources(
        cls,
        value: dict[str, DataSourceConfig],
    ) -> dict[str, DataSourceConfig]:
        return _validate_data_sources_map(value)

    @field_validator("pre_var_presets")
    @classmethod
    def _check_pre_var_presets(
        cls,
        value: dict[str, PreVarPresetConfig],
    ) -> dict[str, PreVarPresetConfig]:
        return validate_pre_var_presets_map(value)

    @field_validator("helper_hooks")
    @classmethod
    def _check_helper_hooks(
        cls,
        value: dict[str, HelperHookConfig],
    ) -> dict[str, HelperHookConfig]:
        return validate_helper_hooks_map(value)


class EnvironmentUpdate(BaseModel):
    """Payload to update an existing test environment."""

    name: str | None = Field(default=None, min_length=1, max_length=200)
    base_url: str | None = Field(default=None, min_length=1, max_length=500)
    global_vars: dict[str, Any] | None = None
    secret_vars: dict[str, str] | None = None
    default_headers: dict[str, Any] | None = None
    verify_tls: bool | None = None
    service_urls: dict[str, str] | None = None
    auth_config: EnvironmentAuthConfig | None = None
    auth_profiles: dict[str, EnvironmentAuthConfig] | None = None
    data_sources: dict[str, DataSourceConfig] | None = None
    pre_var_presets: dict[str, PreVarPresetConfig] | None = None
    helper_hooks: dict[str, HelperHookConfig] | None = None

    @field_validator("base_url")
    @classmethod
    def _check_base_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        _assert_no_plaintext_secret_in_url(value, location="base_url")
        return value

    @field_validator("global_vars", "secret_vars")
    @classmethod
    def _check_var_map_limits(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is None:
            return None
        return _validate_env_mapping_limits(value, location="environment vars")

    @field_validator("service_urls")
    @classmethod
    def _check_service_urls(cls, value: dict[str, Any] | None) -> dict[str, str] | None:
        if value is None:
            return None
        return _validate_service_urls_map(value)

    @field_validator("default_headers")
    @classmethod
    def _check_default_headers(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is None:
            return None
        checked = _assert_no_plaintext_secret_in_headers(value)
        return _validate_env_mapping_limits(checked, location="default_headers")

    @field_validator("auth_profiles")
    @classmethod
    def _check_auth_profiles(
        cls,
        value: dict[str, EnvironmentAuthConfig] | None,
    ) -> dict[str, EnvironmentAuthConfig] | None:
        if value is None:
            return None
        return _validate_auth_profiles_map(value)

    @field_validator("data_sources")
    @classmethod
    def _check_data_sources(
        cls,
        value: dict[str, DataSourceConfig] | None,
    ) -> dict[str, DataSourceConfig] | None:
        if value is None:
            return None
        return _validate_data_sources_map(value)

    @field_validator("pre_var_presets")
    @classmethod
    def _check_pre_var_presets(
        cls,
        value: dict[str, PreVarPresetConfig] | None,
    ) -> dict[str, PreVarPresetConfig] | None:
        if value is None:
            return None
        return validate_pre_var_presets_map(value)

    @field_validator("helper_hooks")
    @classmethod
    def _check_helper_hooks(
        cls,
        value: dict[str, HelperHookConfig] | None,
    ) -> dict[str, HelperHookConfig] | None:
        if value is None:
            return None
        return validate_helper_hooks_map(value)

    @model_validator(mode="after")
    def _reject_explicit_null_non_nullable(self) -> "EnvironmentUpdate":
        """拒绝将数据库 NOT NULL 列显式更新为 None，仅 auth_config 允许清空。"""
        non_nullable = (
            "name",
            "base_url",
            "global_vars",
            "secret_vars",
            "default_headers",
            "verify_tls",
            "service_urls",
            "auth_profiles",
            "data_sources",
            "pre_var_presets",
            "helper_hooks",
        )
        for field_name in non_nullable:
            if field_name in self.model_fields_set and getattr(self, field_name) is None:
                raise ValueError(f"Field '{field_name}' cannot be null")
        return self


class EnvironmentRead(BaseModel):
    """Serialized test environment representation."""

    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    id: int
    project_id: int
    name: str
    base_url: str
    global_vars: dict[str, Any]
    secret_vars_masked: dict[str, str] = Field(default_factory=dict)
    secret_keys: list[str] = Field(default_factory=list)
    default_headers: dict[str, Any] = Field(default_factory=dict)
    verify_tls: bool = True
    service_urls: dict[str, str] = Field(default_factory=dict)
    auth_config: dict[str, Any] | None = None
    auth_profiles: dict[str, Any] = Field(default_factory=dict)
    data_sources: dict[str, Any] = Field(default_factory=dict)
    pre_var_presets: dict[str, Any] = Field(default_factory=dict)
    helper_hooks: dict[str, Any] = Field(
        default_factory=dict,
        validation_alias=AliasChoices("helper_hooks_masked", "helper_hooks"),
    )
    created_at: datetime

    @field_validator("helper_hooks")
    @classmethod
    def _strip_raw_secret_headers(cls, value: dict[str, Any]) -> dict[str, Any]:
        """兜底剥离任何非脱敏的 secret_headers 原字段，确保 API 绝不泄露明文或密文。"""
        if not isinstance(value, dict):
            return {}
        safe: dict[str, Any] = {}
        for name, cfg in value.items():
            if not isinstance(cfg, dict):
                continue
            item = {k: v for k, v in cfg.items() if k != "secret_headers"}
            item.setdefault("secret_headers_masked", {})
            item.setdefault("secret_header_keys", [])
            safe[str(name)] = item
        return safe


class EnvironmentYamlImportResult(BaseModel):
    """Response returned after importing environments from YAML."""

    project_id: int
    created: int
    updated: int
    total: int
    environments: list[EnvironmentRead]


class EnvironmentAuthTestRequest(BaseModel):
    """Payload to test environment auth_config connectivity in isolation."""

    env_id: int | None = None
    base_url: str | None = Field(default=None, min_length=1, max_length=500)
    verify_tls: bool | None = None
    service_urls: dict[str, str] | None = None
    global_vars: dict[str, Any] | None = None
    secret_vars: dict[str, str] | None = None
    auth_config: EnvironmentAuthConfig | None = None
    profile_name: str | None = Field(default=None, max_length=64)

    @field_validator("base_url")
    @classmethod
    def _check_base_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        _assert_no_plaintext_secret_in_url(value, location="base_url")
        return value

    @field_validator("service_urls")
    @classmethod
    def _check_test_service_urls(cls, value: dict[str, Any] | None) -> dict[str, str] | None:
        if value is None:
            return None
        return _validate_service_urls_map(value)


class EnvironmentAuthTestResponse(BaseModel):
    """Sanitized outcome of environment auth_config handshake verification."""

    ok: bool
    auth_type: str | None = None
    status_code: int | None = None
    duration_ms: int = 0
    inject_header: str | None = None
    export_var: str | None = None
    token_preview: str | None = None
    error_msg: str | None = None
