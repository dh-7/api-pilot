"""Pydantic schemas for environment resources and automatic auth configuration."""

import re
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_SERVICE_ALIAS_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_-]{0,31}$")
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
    }
)
_TEMPLATE_REF_RE = re.compile(r"\{\{.+?\}\}")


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
        if isinstance(value, dict):
            _assert_no_plaintext_secret_in_mapping(value, location=f"{location}.{key_str}")
        elif isinstance(value, (list, tuple)):
            for idx, item in enumerate(value):
                if isinstance(item, (dict, list, tuple)):
                    _assert_no_plaintext_secret_in_mapping(
                        item,
                        location=f"{location}.{key_str}[{idx}]",
                    )
                elif _SECRET_FIELD_KEY_RE.search(key_str) and isinstance(item, str):
                    stripped = item.strip()
                    if stripped and not _TEMPLATE_REF_RE.search(stripped):
                        raise ValueError(
                            f"{location}.{key_str}[{idx}] must reference a secret variable "
                            "placeholder (e.g. '{{secret_key}}') instead of storing plaintext "
                            "credentials"
                        )
        elif _SECRET_FIELD_KEY_RE.search(key_str) and isinstance(value, str):
            stripped = value.strip()
            if stripped and not _TEMPLATE_REF_RE.search(stripped):
                raise ValueError(
                    f"{location}.{key_str} must reference a secret variable placeholder "
                    "(e.g. '{{secret_key}}') instead of storing plaintext credentials"
                )


def _assert_no_plaintext_secret_in_headers(headers: dict[str, Any]) -> dict[str, Any]:
    """阻止在 Environment.default_headers 的已知凭据头中存储非占位符明文密钥。"""
    for raw_key, raw_val in headers.items():
        lowered = str(raw_key).strip().lower()
        if lowered in _SENSITIVE_DEFAULT_HEADERS and isinstance(raw_val, str):
            stripped = raw_val.strip()
            if stripped and not _TEMPLATE_REF_RE.search(stripped):
                raise ValueError(
                    f"default_headers.{raw_key} must reference a secret variable placeholder "
                    "(e.g. '{{secret_key}}') instead of storing plaintext credentials"
                )
    return headers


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
        return self


EnvironmentAuthConfig = Annotated[
    OAuth2ClientCredentialsAuth | HttpLoginAuth,
    Field(discriminator="type"),
]


def _validate_service_urls_map(value: dict[str, Any]) -> dict[str, str]:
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
        normalized[key] = url_str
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

    @field_validator("service_urls")
    @classmethod
    def _check_service_urls(cls, value: dict[str, Any]) -> dict[str, str]:
        return _validate_service_urls_map(value)

    @field_validator("default_headers")
    @classmethod
    def _check_default_headers(cls, value: dict[str, Any]) -> dict[str, Any]:
        return _assert_no_plaintext_secret_in_headers(value)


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
        return _assert_no_plaintext_secret_in_headers(value)


class EnvironmentRead(BaseModel):
    """Serialized test environment representation."""

    model_config = ConfigDict(from_attributes=True)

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
    created_at: datetime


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
