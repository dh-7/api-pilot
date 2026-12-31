"""Pydantic schemas for pre_vars pipelines, environment presets, and HTTP helper hooks."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Annotated, Any, Literal

from pydantic import (
    AliasChoices,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

from api_pilot.core.sec.redact import is_placeholder_auth_or_token, is_sensitive_key_name

PRE_VAR_NAME_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]{0,63}$")
PRESET_OR_HOOK_KEY_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_-]{0,31}$")
MAX_CASE_PRE_VARS = 30
MAX_CASE_POST_VARS = MAX_CASE_PRE_VARS
MAX_ENV_PRE_VAR_PRESETS = 20
MAX_PRESET_STEPS = 20
MAX_EFFECTIVE_PRE_VAR_STEPS = 40
MAX_HELPER_HOOKS_PER_ENV = 10
MAX_HELPER_CALLS_PER_CASE = 5
MAX_HELPER_TIMEOUT_SECONDS = 10.0
MAX_HELPER_RESPONSE_BYTES = 262_144  # 256 KiB 硬上限
MAX_PRE_VAR_EXPR_CHARS = 8_192

_SENSITIVE_HELPER_HEADER_NAMES: frozenset[str] = frozenset(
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
_RESERVED_VAR_PREFIXES = ("_req_", "_resp_")
_WHEN_OPERATORS = frozenset({"eq", "ne", "empty", "not_empty", "contains", "not_contains"})

HelperExtractSource = Literal["json", "header", "cookie", "regex", "text"]
HelperExtractMatchMode = Literal["first", "all", "count", "last"]


def _validate_var_name(raw: str) -> str:
    cleaned = str(raw or "").strip()
    if not PRE_VAR_NAME_RE.match(cleaned):
        raise ValueError(
            f"Invalid pre_var name {raw!r}: must match ^[a-zA-Z_][a-zA-Z0-9_]{{0,63}}$"
        )
    for reserved in _RESERVED_VAR_PREFIXES:
        if cleaned.startswith(reserved):
            raise ValueError(
                f"pre_var name {cleaned!r} uses reserved prefix '{reserved}'"
            )
    return cleaned


def _validate_when_condition(raw: dict[str, Any] | None) -> dict[str, Any] | None:
    """校验复用的 SkipCondition 结构条件开关：left 必填且 operator 在安全白名单内。"""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError("when condition must be a mapping")
    if not str(raw.get("left") or "").strip():
        raise ValueError("when condition requires non-empty 'left'")
    operator = str(raw.get("operator") or "eq").strip().lower()
    if operator not in _WHEN_OPERATORS:
        raise ValueError(f"Unsupported when condition operator: {operator!r}")
    return raw


def _validate_preset_or_hook_key(raw: str, *, label: str) -> str:
    cleaned = str(raw or "").strip()
    if not PRESET_OR_HOOK_KEY_RE.match(cleaned):
        raise ValueError(
            f"Invalid {label} key {raw!r}: must match ^[a-zA-Z][a-zA-Z0-9_-]{{0,31}}$"
        )
    return cleaned


def _validate_helper_relative_path(raw: str | None) -> str | None:
    if raw is None:
        return None
    cleaned = str(raw).strip()
    if not cleaned:
        return None
    lowered = cleaned.lower()
    if lowered.startswith(("http://", "https://", "//", "@")) or "://" in lowered:
        raise ValueError(
            "helper step path must be a relative path and cannot override scheme or host"
        )
    if "\\" in cleaned or ".." in cleaned.split("/"):
        raise ValueError("helper step path cannot contain '..' traversal or backslashes")
    if len(cleaned) > 300:
        raise ValueError("helper step path must be at most 300 characters")
    return cleaned


class HelperExtractRule(BaseModel):
    """受控外部 HTTP Helper 响应提取规则（兼容 ExtractRule 序列化格式）。"""

    model_config = ConfigDict(extra="forbid")

    var_name: str = Field(min_length=1, max_length=64)
    source: HelperExtractSource = "json"
    expression: str = Field(
        default="",
        max_length=500,
        validation_alias=AliasChoices("expression", "jsonpath"),
    )
    jsonpath: str = Field(default="", max_length=500)
    match_mode: HelperExtractMatchMode = "first"
    required: bool = True
    default: Any = None
    sensitive: bool = False

    @field_validator("var_name")
    @classmethod
    def _check_var_name(cls, value: str) -> str:
        return _validate_var_name(value)

    @model_validator(mode="after")
    def _normalize_expression_alias(self) -> HelperExtractRule:
        expr = self.expression.strip() or self.jsonpath.strip()
        if self.source != "text" and not expr:
            raise ValueError(
                f"HelperExtractRule '{self.var_name}' ({self.source}) requires expression"
            )
        self.expression = expr
        self.jsonpath = expr if self.source == "json" else ""
        return self


class PreVarExprStep(BaseModel):
    """声明式表达式预处理步骤：按顺序计算并写入当次请求上下文（默认 kind='expr'）。"""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["expr"] = "expr"
    name: str = Field(min_length=1, max_length=64)
    expr: str = Field(min_length=1, max_length=MAX_PRE_VAR_EXPR_CHARS)
    sensitive: bool = False
    when: dict[str, Any] | None = None

    @field_validator("name")
    @classmethod
    def _check_name(cls, value: str) -> str:
        return _validate_var_name(value)

    @field_validator("when")
    @classmethod
    def _check_when(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        return _validate_when_condition(value)

    @field_validator("expr")
    @classmethod
    def _check_expr(cls, value: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("pre_var expr must be a non-empty string")
        return value


class PreVarPresetStep(BaseModel):
    """引用环境级可复用预处理/签名预设（Environment.pre_var_presets）。"""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["preset"] = "preset"
    preset: str = Field(min_length=1, max_length=32)
    when: dict[str, Any] | None = None

    @field_validator("preset")
    @classmethod
    def _check_preset(cls, value: str) -> str:
        return _validate_preset_or_hook_key(value, label="pre_var preset")

    @field_validator("when")
    @classmethod
    def _check_when(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        return _validate_when_condition(value)


class PreVarHelperStep(BaseModel):
    """调用环境声明的受控外部 HTTP Helper Hook 并提取结果变量（禁止用例侧自填 URL）。"""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["helper"] = "helper"
    helper: str = Field(min_length=1, max_length=32)
    path: str | None = Field(default=None, max_length=300)
    query: dict[str, Any] = Field(default_factory=dict)
    json_body: Any = None
    extract: list[HelperExtractRule] = Field(min_length=1, max_length=10)
    sensitive: bool = False
    when: dict[str, Any] | None = None

    @field_validator("helper")
    @classmethod
    def _check_helper(cls, value: str) -> str:
        return _validate_preset_or_hook_key(value, label="helper hook")

    @field_validator("when")
    @classmethod
    def _check_when(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        return _validate_when_condition(value)

    @field_validator("path")
    @classmethod
    def _check_path(cls, value: str | None) -> str | None:
        return _validate_helper_relative_path(value)


def _infer_pre_var_step_kind(value: Any) -> Any:
    """兼容省写 kind 的极简声明格式：{name, expr} / {preset} / {helper, extract}。"""
    if not isinstance(value, dict) or "kind" in value:
        return value
    copied = dict(value)
    if "preset" in copied and "expr" not in copied and "helper" not in copied:
        copied["kind"] = "preset"
    elif "helper" in copied and "expr" not in copied:
        copied["kind"] = "helper"
    else:
        copied["kind"] = "expr"
    return copied


PreVarStep = Annotated[
    Annotated[
        PreVarExprStep | PreVarPresetStep | PreVarHelperStep,
        Field(discriminator="kind"),
    ],
    BeforeValidator(_infer_pre_var_step_kind),
]


def dump_helper_extract_rule(rule: HelperExtractRule) -> dict[str, Any]:
    """序列化 HelperExtractRule，避免重复输出 jsonpath 与 expression。"""
    if rule.source == "json":
        out: dict[str, Any] = {
            "var_name": rule.var_name,
            "jsonpath": rule.expression or rule.jsonpath,
        }
    else:
        out = {
            "var_name": rule.var_name,
            "source": rule.source,
            "expression": rule.expression,
        }
    if rule.match_mode != "first":
        out["match_mode"] = rule.match_mode
    if not rule.required:
        out["required"] = False
    if rule.default is not None:
        out["default"] = rule.default
    if rule.sensitive:
        out["sensitive"] = True
    return out


def dump_pre_var_step(step: PreVarStep) -> dict[str, Any]:
    """将 PreVarStep 序列化为干净紧凑字典。"""
    if isinstance(step, PreVarExprStep):
        out: dict[str, Any] = {
            "kind": "expr",
            "name": step.name,
            "expr": step.expr,
        }
        if step.sensitive:
            out["sensitive"] = True
        if step.when is not None:
            out["when"] = dict(step.when)
        return out
    if isinstance(step, PreVarPresetStep):
        out_preset: dict[str, Any] = {
            "kind": "preset",
            "preset": step.preset,
        }
        if step.when is not None:
            out_preset["when"] = dict(step.when)
        return out_preset
    out_helper: dict[str, Any] = {
        "kind": "helper",
        "helper": step.helper,
        "extract": [dump_helper_extract_rule(r) for r in step.extract],
    }
    if step.path:
        out_helper["path"] = step.path
    if step.query:
        out_helper["query"] = dict(step.query)
    if step.json_body is not None:
        out_helper["json_body"] = step.json_body
    if step.sensitive:
        out_helper["sensitive"] = True
    if step.when is not None:
        out_helper["when"] = dict(step.when)
    return out_helper


def _validate_case_var_steps(
    steps: list[PreVarStep],
    *,
    label: str,
    max_steps: int,
) -> list[PreVarStep]:
    if len(steps) > max_steps:
        raise ValueError(f"{label} cannot exceed {max_steps} steps")
    helper_count = sum(1 for item in steps if isinstance(item, PreVarHelperStep))
    if helper_count > MAX_HELPER_CALLS_PER_CASE:
        raise ValueError(
            f"{label} cannot contain more than {MAX_HELPER_CALLS_PER_CASE} helper calls"
        )
    return steps


def validate_case_pre_vars(steps: list[PreVarStep]) -> list[PreVarStep]:
    """校验单用例 pre_vars 总步数与外部 Helper 调用次数上限。"""
    return _validate_case_var_steps(
        steps,
        label="pre_vars",
        max_steps=MAX_CASE_PRE_VARS,
    )


def validate_case_post_vars(steps: list[PreVarStep]) -> list[PreVarStep]:
    """校验单用例 post_vars 总步数与外部 Helper 调用次数上限。"""
    return _validate_case_var_steps(
        steps,
        label="post_vars",
        max_steps=MAX_CASE_POST_VARS,
    )


def _count_helper_steps(items: Sequence[Any] | None) -> int:
    count = 0
    for item in items or ():
        if isinstance(item, PreVarHelperStep):
            count += 1
            continue
        if not isinstance(item, dict):
            continue
        kind = str(item.get("kind") or "").strip().lower()
        if not kind:
            if "preset" in item and "expr" not in item and "helper" not in item:
                kind = "preset"
            elif "helper" in item and "expr" not in item:
                kind = "helper"
            else:
                kind = "expr"
        if kind == "helper":
            count += 1
    return count


def validate_combined_case_helper_budget(
    pre_vars: Sequence[Any] | None,
    post_vars: Sequence[Any] | None,
    *,
    max_calls: int = MAX_HELPER_CALLS_PER_CASE,
) -> None:
    """校验单用例 pre_vars 与 post_vars 的 Helper 调用合计不超过单用例上限。"""
    total_calls = _count_helper_steps(pre_vars) + _count_helper_steps(post_vars)
    if total_calls > max_calls:
        raise ValueError(
            f"Combined pre_vars and post_vars helper calls ({total_calls}) "
            f"exceeded maximum limit ({max_calls})"
        )


class PreVarPresetConfig(BaseModel):
    """环境级可复用签名/预处理预设配置（严禁嵌套 preset 防环路 DoS）。"""

    model_config = ConfigDict(extra="forbid")

    description: str | None = Field(default=None, max_length=200)
    auto_apply: bool = False
    steps: list[PreVarStep] = Field(min_length=1, max_length=MAX_PRESET_STEPS)

    @model_validator(mode="before")
    @classmethod
    def _wrap_raw_step_list(cls, value: Any) -> Any:
        # 兼容直接传入步骤列表 [{name, expr}] 作为简写预设
        if isinstance(value, list):
            return {"steps": value}
        return value

    @model_validator(mode="after")
    def _forbid_nested_presets(self) -> PreVarPresetConfig:
        helper_count = 0
        for step in self.steps:
            if isinstance(step, PreVarPresetStep):
                raise ValueError(
                    "Environment pre_var_presets cannot contain nested 'preset' steps"
                )
            if isinstance(step, PreVarHelperStep):
                helper_count += 1
        if helper_count > MAX_HELPER_CALLS_PER_CASE:
            raise ValueError(
                f"Preset cannot contain more than {MAX_HELPER_CALLS_PER_CASE} helper calls"
            )
        return self


def dump_pre_var_preset_config(preset: PreVarPresetConfig) -> dict[str, Any]:
    """序列化环境级预处理预设配置。"""
    out: dict[str, Any] = {
        "auto_apply": bool(preset.auto_apply),
        "steps": [dump_pre_var_step(s) for s in preset.steps],
    }
    if preset.description and preset.description.strip():
        out["description"] = preset.description.strip()
    return out


class HelperHookConfig(BaseModel):
    """环境级受控外部 HTTP Helper Hook 端点配置（硬性 SSRF / 超时<=10s / 体积<=256KiB 护栏）。"""

    model_config = ConfigDict(extra="forbid")

    url: str = Field(min_length=1, max_length=500)
    method: Literal["GET", "POST"] = "POST"
    headers: dict[str, str] = Field(default_factory=dict)
    secret_headers: dict[str, str] = Field(default_factory=dict)
    timeout_seconds: float = Field(default=5.0, ge=0.5, le=MAX_HELPER_TIMEOUT_SECONDS)
    max_response_bytes: int = Field(
        default=MAX_HELPER_RESPONSE_BYTES,
        ge=1024,
        le=MAX_HELPER_RESPONSE_BYTES,
    )
    verify_tls: bool | None = None
    description: str | None = Field(default=None, max_length=200)

    @field_validator("url")
    @classmethod
    def _check_url_scheme(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned.startswith(("http://", "https://")):
            raise ValueError("helper_hook url must start with http:// or https://")
        return cleaned

    @field_validator("headers")
    @classmethod
    def _guard_plain_headers_no_secrets(cls, value: dict[str, Any]) -> dict[str, str]:
        normalized: dict[str, str] = {}
        for raw_key, raw_val in value.items():
            key = str(raw_key).strip()
            if not key:
                continue
            val = "" if raw_val is None else str(raw_val)
            lowered = key.lower()
            if (
                lowered in _SENSITIVE_HELPER_HEADER_NAMES
                or is_sensitive_key_name(key)
            ):
                stripped = val.strip()
                if stripped and not is_placeholder_auth_or_token(stripped):
                    raise ValueError(
                        f"helper_hook headers.{key} must reference '{{secret_key}}' or be "
                        "stored in 'secret_headers' instead of plaintext headers"
                    )
            normalized[key] = val
        return normalized

    @field_validator("secret_headers")
    @classmethod
    def _normalize_secret_headers(cls, value: dict[str, Any]) -> dict[str, str]:
        normalized: dict[str, str] = {}
        for raw_key, raw_val in value.items():
            key = str(raw_key).strip()
            if not key or raw_val is None:
                continue
            normalized[key] = str(raw_val)
        return normalized


def validate_pre_var_presets_map(
    value: dict[str, PreVarPresetConfig],
) -> dict[str, PreVarPresetConfig]:
    """校验环境级 pre_var_presets 字典容量与键名格式。"""
    if len(value) > MAX_ENV_PRE_VAR_PRESETS:
        raise ValueError(
            f"pre_var_presets cannot exceed {MAX_ENV_PRE_VAR_PRESETS} presets"
        )
    normalized: dict[str, PreVarPresetConfig] = {}
    for raw_key, cfg in value.items():
        key = _validate_preset_or_hook_key(raw_key, label="pre_var_presets")
        normalized[key] = cfg
    return normalized


def validate_helper_hooks_map(
    value: dict[str, HelperHookConfig],
) -> dict[str, HelperHookConfig]:
    """校验环境级 helper_hooks 字典容量与键名格式。"""
    if len(value) > MAX_HELPER_HOOKS_PER_ENV:
        raise ValueError(
            f"helper_hooks cannot exceed {MAX_HELPER_HOOKS_PER_ENV} entries"
        )
    normalized: dict[str, HelperHookConfig] = {}
    for raw_key, cfg in value.items():
        key = _validate_preset_or_hook_key(raw_key, label="helper_hooks")
        normalized[key] = cfg
    return normalized


class EnvironmentHelperTestRequest(BaseModel):
    """受控外部 HTTP Helper Hook 连通性自检请求载荷。"""

    model_config = ConfigDict(extra="forbid")

    env_id: int | None = None
    helper_name: str = Field(min_length=1, max_length=32)
    helper_config: HelperHookConfig | None = None
    verify_tls: bool | None = None
    global_vars: dict[str, Any] | None = None
    secret_vars: dict[str, str] | None = None
    path: str | None = Field(default=None, max_length=300)
    query: dict[str, Any] = Field(default_factory=dict)
    json_body: Any = None
    extract: list[HelperExtractRule] = Field(default_factory=list, max_length=10)

    @field_validator("helper_name")
    @classmethod
    def _check_name(cls, value: str) -> str:
        return _validate_preset_or_hook_key(value, label="helper_name")

    @field_validator("path")
    @classmethod
    def _check_path(cls, value: str | None) -> str | None:
        return _validate_helper_relative_path(value)


class EnvironmentHelperTestResponse(BaseModel):
    """受控外部 HTTP Helper Hook 连通性自检脱敏响应。"""

    ok: bool
    helper_name: str
    status_code: int | None = None
    duration_ms: int = 0
    response_bytes: int = 0
    extracted_vars: dict[str, dict[str, Any]] = Field(default_factory=dict)
    error_msg: str | None = None
