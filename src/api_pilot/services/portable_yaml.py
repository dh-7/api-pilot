"""Portable YAML export/import and directory sync for environments, suites, and bundles."""

from __future__ import annotations

import copy
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import yaml
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.core.config import get_settings
from api_pilot.core.sec.crypto import encrypt_secret_dict, encrypt_secret_value
from api_pilot.core.sec.redact import (
    is_placeholder_auth_or_token,
    is_pure_placeholder,
    is_sensitive_key_name,
    mask_url_userinfo,
    mask_webhook_url,
    redact_inline_secret_text,
)
from api_pilot.core.security import (
    SSRFBlockedError,
    safe_load_yaml_bounded,
    validate_static_outbound_url,
)
from api_pilot.models import (
    ApiEndpoint,
    Environment,
    Project,
    ProjectDataFile,
    TestCase,
    TestSuite,
)
from api_pilot.models.base import utc_now
from api_pilot.schemas.environment import EnvironmentCreate
from api_pilot.schemas.pre_vars import dump_pre_var_preset_config
from api_pilot.schemas.project import ProjectCreate
from api_pilot.schemas.test_case import TestCaseCreate
from api_pilot.services.case_risk import assess_cases_risk_with_db
from api_pilot.services.case_storage import (
    CaseYamlError,
    apply_spec_to_case,
    atomic_write_text,
    build_yaml_payload,
    delete_project_cases_dir,
    ensure_case_code,
    list_project_data_files,
    read_project_data_file,
    resolve_cases_dir,
    save_cases_yaml_batch,
    save_project_data_file,
    validate_suite_setup_chain,
)
from api_pilot.services.domain_context import (
    dump_domain_context_for_storage,
    parse_domain_context,
)
from api_pilot.specs.schema_utils import compute_contract_hash

_SECRET_KEY_RE = re.compile(
    r"(token(?![a-z_-])|secret|password|passwd|api[-_]?key|apikey|private[-_]?key|"
    r"credential|cookie|auth|(?<![a-z])(?:pass|pwd|jwt|sid)(?![a-z]))",
    re.IGNORECASE,
)
_SENSITIVE_COOKIE_KEY_RE = re.compile(
    r"(session|sid|jsessionid|phpsessid|csrf|xsrf|auth|token|jwt|secret|password|key)",
    re.IGNORECASE,
)
_AUTH_META_KEYS: frozenset[str] = frozenset(
    {
        "type",
        "method",
        "path_or_url",
        "token_url",
        "client_id",
        "client_secret_key",
        "scope",
        "audience",
        "inject_header",
        "token_prefix",
        "export_var",
        "extract_source",
        "extract_expr",
        "refresh_on_401",
    }
)
_BARE_SENSITIVE_CONTAINER_KEYS: frozenset[str] = frozenset(
    {"auth", "authentication", "credential", "credentials"}
)
_AUTH_URL_META_KEYS: frozenset[str] = frozenset({"token_url", "path_or_url"})
_ASSERTION_TARGET_SPLIT_RE = re.compile(r"[.\[\]/'\"\s]+")
_RESTORE_PLACEHOLDER = "{{__restored_secret__}}"
_MASKED_SENTINEL = "***"
_MASK_SENTINEL_MSG = (
    "contains masked placeholder '***'; "
    "re-export with mask_secrets=false for cross-project migration"
)


class PortableYamlError(ValueError):
    """Raised when a portable environment/suite/bundle YAML document is invalid."""


def _dump_yaml(data: dict[str, Any]) -> str:
    return str(
        yaml.safe_dump(
            data,
            allow_unicode=True,
            sort_keys=False,
            default_flow_style=False,
        )
    )


def _load_yaml_mapping(raw_bytes: bytes, *, label: str) -> dict[str, Any]:
    if not raw_bytes or not raw_bytes.strip():
        raise PortableYamlError(f"Uploaded {label} YAML file is empty")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PortableYamlError(f"{label} YAML file must be valid UTF-8 text") from exc
    try:
        parsed = safe_load_yaml_bounded(text)
    except (yaml.YAMLError, ValueError) as exc:
        raise PortableYamlError(f"Invalid {label} YAML syntax: {exc}") from exc
    if not isinstance(parsed, dict):
        raise PortableYamlError(f"{label} YAML root must be a mapping object")
    return parsed


def _has_template_ref(val: Any) -> bool:
    return isinstance(val, str) and is_placeholder_auth_or_token(val)


def _is_template_only_expression(value: str) -> bool:
    """允许纯 {{var}} 及嵌套 {{$fn({{x}})}} 表达式，拒绝混写明文或外部拼接。"""
    text = value.strip()
    if not text:
        return False
    if is_pure_placeholder(text) or is_placeholder_auth_or_token(text):
        return True
    idx = 0
    length = len(text)
    while idx < length:
        while idx < length and text[idx].isspace():
            idx += 1
        if idx >= length:
            break
        if not text.startswith("{{", idx):
            return False
        idx += 2
        depth = 1
        while idx < length and depth > 0:
            if text.startswith("{{", idx):
                depth += 1
                idx += 2
            elif text.startswith("}}", idx):
                depth -= 1
                idx += 2
            else:
                idx += 1
        if depth != 0:
            return False
    return idx >= length


def _mask_global_vars(global_vars: dict[str, Any], *, mask_secrets: bool) -> dict[str, Any]:
    return dict(_mask_sensitive_mapping(global_vars, mask_secrets=mask_secrets))


def _mask_exempt_value(key: str, value: Any) -> Any:
    if isinstance(value, str):
        masked = _mask_url_credentials(value) if "://" in value else value
        if (
            key in _AUTH_URL_META_KEYS
            or masked.startswith(("http://", "https://", "/"))
        ):
            masked = redact_inline_secret_text(masked)
        return masked
    if isinstance(value, (dict, list)):
        return _mask_sensitive_mapping(
            value,
            mask_secrets=True,
            exempt_keys=frozenset(),
            parent_sensitive=False,
        )
    return value


def _mask_sensitive_mapping(
    obj: Any,
    *,
    mask_secrets: bool,
    exempt_keys: frozenset[str] = frozenset(),
    parent_sensitive: bool = False,
) -> Any:
    if not mask_secrets:
        if isinstance(obj, dict):
            return dict(obj)
        if isinstance(obj, list):
            return list(obj)
        return obj
    if isinstance(obj, dict):
        out: dict[Any, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            if ks in exempt_keys:
                out[k] = _mask_exempt_value(ks, v)
                continue
            is_bare_container = ks.strip().lower() in _BARE_SENSITIVE_CONTAINER_KEYS
            is_sens = parent_sensitive or is_bare_container or is_sensitive_key_name(ks)
            if is_bare_container and isinstance(v, dict):
                out[k] = _mask_sensitive_mapping(
                    v,
                    mask_secrets=True,
                    exempt_keys=frozenset(),
                    parent_sensitive=False,
                )
                continue
            out[k] = _mask_sensitive_mapping(
                v,
                mask_secrets=True,
                exempt_keys=frozenset(),
                parent_sensitive=is_sens,
            )
        return out
    if isinstance(obj, list):
        return [
            _mask_sensitive_mapping(
                item,
                mask_secrets=True,
                exempt_keys=frozenset(),
                parent_sensitive=parent_sensitive,
            )
            for item in obj
        ]
    if obj is None:
        return None
    if parent_sensitive:
        if isinstance(obj, str) and _has_template_ref(obj):
            return obj
        return _MASKED_SENTINEL
    if isinstance(obj, str):
        if _has_template_ref(obj):
            return obj
        masked = obj
        if "://" in masked:
            masked = _mask_url_credentials(masked)
        return redact_inline_secret_text(masked)
    return obj


def _mask_url_credentials(raw_url: str) -> str:
    masked = mask_url_userinfo(raw_url)
    return masked if isinstance(masked, str) else raw_url


def _mask_dsn_userinfo(raw_dsn: str) -> str:
    """脱敏 DSN 明文凭据并保留 {{placeholder}}，含 query 敏感参数。"""
    return _mask_url_credentials(raw_dsn)


def _validate_single_auth_urls_static(auth_config: dict[str, Any] | None) -> None:
    if not isinstance(auth_config, dict):
        return
    if auth_config.get("type") == "oauth2_client_credentials":
        raw_tok = str(auth_config.get("token_url") or "").strip()
        if raw_tok.startswith(("http://", "https://")):
            validate_static_outbound_url(raw_tok, allow_private_networks=True)
    elif auth_config.get("type") == "http_login":
        raw_login = str(auth_config.get("path_or_url") or "").strip()
        if raw_login.startswith(("http://", "https://")):
            validate_static_outbound_url(raw_login, allow_private_networks=True)


def _mask_pre_var_helper_extract_for_export(rules: Any) -> list[Any]:
    """脱敏 helper 步骤 extract 默认值，保留纯占位符与模板表达式。"""
    if not isinstance(rules, list):
        return []
    out: list[Any] = []
    for raw in rules:
        if not isinstance(raw, dict):
            out.append(raw)
            continue
        rule = dict(raw)
        if "default" in rule and rule["default"] is not None:
            default_val = rule["default"]
            var_name = str(rule.get("var_name") or "")
            sensitive = bool(rule.get("sensitive")) or is_sensitive_key_name(var_name)
            if sensitive:
                preserve = isinstance(default_val, str) and is_placeholder_auth_or_token(
                    default_val
                )
                rule["default"] = default_val if preserve else _MASKED_SENTINEL
            elif isinstance(default_val, str) and (
                is_placeholder_auth_or_token(default_val)
                or _is_template_only_expression(default_val)
            ):
                rule["default"] = default_val
            else:
                masked = _mask_sensitive_mapping(default_val, mask_secrets=True)
                if isinstance(masked, str) and masked == default_val and default_val.strip():
                    masked = _MASKED_SENTINEL
                rule["default"] = masked
        out.append(rule)
    return out


def _mask_pre_vars_for_export(
    steps: Any,
    *,
    mask_secrets: bool,
) -> list[dict[str, Any]]:
    """导出 pre_vars/post_vars/preset 时脱敏敏感表达式、helper 入参与 when 条件。"""
    if not isinstance(steps, list):
        return []
    out: list[dict[str, Any]] = []
    for raw in steps:
        if not isinstance(raw, dict):
            continue
        item = dict(raw)
        if mask_secrets:
            kind = str(item.get("kind") or "expr").strip().lower()
            when = item.get("when")
            if isinstance(when, dict):
                when_copy = dict(when)
                for field in ("left", "right"):
                    if field in when_copy:
                        when_copy[field] = _mask_sensitive_mapping(
                            when_copy[field],
                            mask_secrets=True,
                        )
                item["when"] = when_copy
            if kind == "expr":
                raw_expr = item.get("expr")
                if isinstance(raw_expr, str) and raw_expr.strip():
                    if bool(item.get("sensitive")):
                        if not _is_template_only_expression(raw_expr):
                            item["expr"] = _MASKED_SENTINEL
                    elif not is_pure_placeholder(raw_expr):
                        item["expr"] = redact_inline_secret_text(raw_expr)
            elif kind == "helper":
                if isinstance(item.get("path"), str):
                    item["path"] = _mask_path_for_export(item["path"])
                if isinstance(item.get("query"), dict):
                    item["query"] = _mask_sensitive_mapping(item["query"], mask_secrets=True)
                if item.get("json_body") is not None:
                    item["json_body"] = _mask_sensitive_mapping(
                        item["json_body"], mask_secrets=True
                    )
                if isinstance(item.get("extract"), list):
                    item["extract"] = _mask_pre_var_helper_extract_for_export(
                        item["extract"]
                    )
        out.append(item)
    return out


def _mask_path_for_export(path: str) -> str:
    if "://" in path:
        webhook_masked = mask_webhook_url(path)
        masked = _mask_url_credentials(
            webhook_masked if isinstance(webhook_masked, str) else path
        )
    elif path.startswith("/"):
        virtual_masked = mask_webhook_url(f"http://placeholder{path}")
        virtual_url = virtual_masked if isinstance(virtual_masked, str) else ""
        if virtual_url:
            parts = urlsplit(virtual_url)
            masked = urlunsplit(("", "", parts.path, parts.query, parts.fragment))
        else:
            masked = path
    else:
        masked = path
    return redact_inline_secret_text(masked)


def _mask_cookies_for_export(cookies: Any) -> Any:
    if not isinstance(cookies, dict):
        return _mask_sensitive_mapping(cookies, mask_secrets=True)
    out: dict[Any, Any] = {}
    for key, value in cookies.items():
        key_str = str(key)
        sensitive = bool(_SENSITIVE_COOKIE_KEY_RE.search(key_str)) or is_sensitive_key_name(
            key_str
        )
        if sensitive:
            if isinstance(value, str) and is_pure_placeholder(value):
                out[key] = value
            elif value is not None:
                out[key] = _MASKED_SENTINEL
            else:
                out[key] = value
            continue
        if isinstance(value, str):
            out[key] = redact_inline_secret_text(value)
        else:
            out[key] = value
    return out


def _mask_multipart_body_for_export(body: Any) -> Any:
    """递归脱敏 multipart 文本字段，保留文件 filename/content_type 元数据。"""
    if isinstance(body, list):
        return [_mask_multipart_body_for_export(item) for item in body]
    if not isinstance(body, dict):
        if isinstance(body, str):
            return redact_inline_secret_text(body)
        return body
    out: dict[Any, Any] = {}
    for key, value in body.items():
        key_str = str(key)
        if key_str in {"filename", "content_type"} and isinstance(value, str):
            out[key] = value
            continue
        if isinstance(value, (dict, list)):
            out[key] = _mask_multipart_body_for_export(value)
            continue
        if isinstance(value, str):
            if is_sensitive_key_name(key_str) and not is_placeholder_auth_or_token(value):
                out[key] = _MASKED_SENTINEL
            elif is_placeholder_auth_or_token(value):
                out[key] = value
            else:
                out[key] = redact_inline_secret_text(value)
            continue
        if is_sensitive_key_name(key_str) and value is not None:
            out[key] = _MASKED_SENTINEL
        else:
            out[key] = value
    return out


def _is_sensitive_assertion_target(target: Any) -> bool:
    if not isinstance(target, str):
        return False
    cleaned = target.strip()
    if not cleaned:
        return False
    if is_sensitive_key_name(cleaned):
        return True
    for segment in _ASSERTION_TARGET_SPLIT_RE.split(cleaned):
        seg = segment.strip().lstrip("$")
        if seg and is_sensitive_key_name(seg):
            return True
    return False


def _mask_expected_value(value: Any, *, sensitive_target: bool) -> Any:
    if value is None:
        return None
    if isinstance(value, str):
        if is_placeholder_auth_or_token(value):
            return value
        if sensitive_target:
            return _MASKED_SENTINEL
        redacted = redact_inline_secret_text(value)
        return _MASKED_SENTINEL if redacted != value else value
    if isinstance(value, list):
        return [
            _mask_expected_value(item, sensitive_target=sensitive_target)
            for item in value
        ]
    if isinstance(value, dict):
        if sensitive_target:
            return {
                k: _mask_expected_value(v, sensitive_target=True)
                for k, v in value.items()
            }
        return _mask_sensitive_mapping(value, mask_secrets=True)
    if sensitive_target:
        return _MASKED_SENTINEL
    return value


def _mask_assertions_for_export(assertions: Any) -> Any:
    if not isinstance(assertions, list):
        return assertions
    out: list[Any] = []
    for rule in assertions:
        if not isinstance(rule, dict):
            out.append(rule)
            continue
        rule_copy = dict(rule)
        if "expected" in rule_copy:
            rule_copy["expected"] = _mask_expected_value(
                rule_copy["expected"],
                sensitive_target=_is_sensitive_assertion_target(rule_copy.get("target")),
            )
        out.append(rule_copy)
    return out


def _mask_extract_rules_for_export(rules: Any) -> Any:
    if not isinstance(rules, list):
        return rules
    out: list[Any] = []
    for rule in rules:
        if not isinstance(rule, dict) or "default" not in rule:
            out.append(rule)
            continue
        rule_copy = dict(rule)
        sensitive = bool(rule_copy.get("sensitive")) or is_sensitive_key_name(
            str(rule_copy.get("var_name") or "")
        )
        rule_copy["default"] = _mask_expected_value(
            rule_copy.get("default"),
            sensitive_target=sensitive,
        )
        out.append(rule_copy)
    return out


def _mask_data_checks_for_export(checks: Any) -> Any:
    if not isinstance(checks, list):
        return checks
    out: list[Any] = []
    for check in checks:
        if not isinstance(check, dict):
            out.append(check)
            continue
        check_copy = dict(check)
        if "params" in check_copy and check_copy["params"] is not None:
            check_copy["params"] = _mask_sensitive_mapping(
                check_copy["params"],
                mask_secrets=True,
            )
        if isinstance(check_copy.get("sql"), str):
            check_copy["sql"] = redact_inline_secret_text(check_copy["sql"])
        if isinstance(check_copy.get("redis_args"), list):
            check_copy["redis_args"] = [
                redact_inline_secret_text(arg) if isinstance(arg, str) else arg
                for arg in check_copy["redis_args"]
            ]
        if "extract" in check_copy:
            check_copy["extract"] = _mask_extract_rules_for_export(
                check_copy["extract"]
            )
        if "assertions" in check_copy:
            check_copy["assertions"] = _mask_assertions_for_export(
                check_copy["assertions"]
            )
        out.append(check_copy)
    return out


def _mask_request_for_export(request: Any) -> Any:
    if not isinstance(request, dict):
        return request
    req = dict(request)
    for key in ("headers", "query", "json_body", "form_body"):
        if key in req and req[key] is not None:
            req[key] = _mask_sensitive_mapping(req[key], mask_secrets=True)
    if req.get("cookies") is not None:
        req["cookies"] = _mask_cookies_for_export(req["cookies"])
    if req.get("multipart_body") is not None:
        req["multipart_body"] = _mask_multipart_body_for_export(req["multipart_body"])
    if isinstance(req.get("raw_body"), str):
        req["raw_body"] = redact_inline_secret_text(req["raw_body"])
    if isinstance(req.get("path"), str):
        req["path"] = _mask_path_for_export(req["path"])
    if isinstance(req.get("graphql"), dict):
        gql = dict(req["graphql"])
        if gql.get("variables") is not None:
            gql["variables"] = _mask_sensitive_mapping(
                gql["variables"],
                mask_secrets=True,
            )
        if isinstance(gql.get("query"), str):
            gql["query"] = redact_inline_secret_text(gql["query"])
        req["graphql"] = gql
    if isinstance(req.get("websocket"), dict):
        req["websocket"] = _mask_sensitive_mapping(
            req["websocket"],
            mask_secrets=True,
        )
    if isinstance(req.get("poll_until"), dict):
        poll = dict(req["poll_until"])
        if "until_assertions" in poll:
            poll["until_assertions"] = _mask_assertions_for_export(
                poll["until_assertions"]
            )
        req["poll_until"] = poll
    return req


def _validate_env_urls_static(
    *,
    base_url: str,
    service_urls: dict[str, str],
    auth_config: dict[str, Any] | None,
    auth_profiles: dict[str, dict[str, Any]] | None = None,
    helper_hooks: dict[str, dict[str, Any]] | None = None,
) -> tuple[str, dict[str, str]]:
    """对 YAML 导入的环境变量 URL 执行静态 SSRF 预检，拦云元数据与保留网段。"""
    try:
        clean_base = validate_static_outbound_url(base_url, allow_private_networks=True)
        clean_services = {
            alias: validate_static_outbound_url(str(raw_url), allow_private_networks=True)
            for alias, raw_url in service_urls.items()
        }
        _validate_single_auth_urls_static(auth_config)
        if isinstance(auth_profiles, dict):
            for prof_cfg in auth_profiles.values():
                _validate_single_auth_urls_static(prof_cfg)
        if isinstance(helper_hooks, dict):
            for h_cfg in helper_hooks.values():
                if isinstance(h_cfg, dict) and h_cfg.get("url"):
                    h_cfg["url"] = validate_static_outbound_url(
                        str(h_cfg["url"]),
                        allow_private_networks=True,
                    )
    except SSRFBlockedError as exc:
        raise PortableYamlError(str(exc)) from exc
    return clean_base, clean_services


def _project_yaml_dir(project_id: int, *, cases_dir: Path | None = None) -> Path:
    root_dir = cases_dir or resolve_cases_dir()
    project_dir = root_dir / f"project_{project_id}"
    project_dir.mkdir(parents=True, exist_ok=True)
    return project_dir


def build_environments_yaml_payload(
    environments: Sequence[Environment],
    *,
    mask_secrets: bool = False,
) -> dict[str, Any]:
    """Serialize environments into a portable dictionary (never exporting plaintext secret_vars)."""
    items: list[dict[str, Any]] = []
    for env in environments:
        raw_base_url = str(env.base_url)
        exported_base_url = (
            _mask_url_credentials(raw_base_url) if mask_secrets else raw_base_url
        )
        raw_service_urls = dict(getattr(env, "service_urls", None) or {})
        exported_service_urls = (
            {
                str(alias): _mask_url_credentials(str(url))
                for alias, url in raw_service_urls.items()
            }
            if mask_secrets
            else raw_service_urls
        )
        entry: dict[str, Any] = {
            "name": env.name,
            "base_url": exported_base_url,
            "global_vars": _mask_global_vars(
                dict(env.global_vars or {}),
                mask_secrets=mask_secrets,
            ),
            "default_headers": _mask_sensitive_mapping(
                dict(getattr(env, "default_headers", None) or {}),
                mask_secrets=mask_secrets,
            ),
            "verify_tls": bool(getattr(env, "verify_tls", True)),
            "service_urls": exported_service_urls,
        }
        if getattr(env, "auth_config", None):
            entry["auth_config"] = _mask_sensitive_mapping(
                dict(env.auth_config or {}),
                mask_secrets=mask_secrets,
                exempt_keys=_AUTH_META_KEYS,
            )
        raw_profiles = getattr(env, "auth_profiles", None)
        if isinstance(raw_profiles, dict) and raw_profiles:
            entry["auth_profiles"] = {
                str(pname): _mask_sensitive_mapping(
                    dict(pcfg),
                    mask_secrets=mask_secrets,
                    exempt_keys=_AUTH_META_KEYS,
                )
                for pname, pcfg in raw_profiles.items()
                if isinstance(pcfg, dict)
            }
        raw_ds = getattr(env, "data_sources", None)
        if isinstance(raw_ds, dict) and raw_ds:
            exported_ds: dict[str, Any] = {}
            for ds_name, ds_cfg in raw_ds.items():
                if not isinstance(ds_cfg, dict):
                    continue
                ds_copy = dict(ds_cfg)
                if isinstance(ds_copy.get("dsn"), str):
                    ds_copy["dsn"] = _mask_dsn_userinfo(ds_copy["dsn"])
                exported_ds[str(ds_name)] = ds_copy
            entry["data_sources"] = exported_ds
        raw_presets = getattr(env, "pre_var_presets", None)
        if isinstance(raw_presets, dict) and raw_presets:
            exported_presets: dict[str, Any] = {}
            for p_name, p_cfg in raw_presets.items():
                if isinstance(p_cfg, dict):
                    p_copy = dict(p_cfg)
                    p_copy["steps"] = _mask_pre_vars_for_export(
                        p_cfg.get("steps"), mask_secrets=mask_secrets
                    )
                    exported_presets[str(p_name)] = p_copy
            if exported_presets:
                entry["pre_var_presets"] = exported_presets
        raw_hooks = getattr(env, "helper_hooks", None)
        if isinstance(raw_hooks, dict) and raw_hooks:
            exported_hooks: dict[str, Any] = {}
            for h_name, h_cfg in raw_hooks.items():
                if not isinstance(h_cfg, dict):
                    continue
                h_copy = {k: v for k, v in h_cfg.items() if k != "secret_headers"}
                if mask_secrets and isinstance(h_copy.get("url"), str):
                    h_copy["url"] = mask_webhook_url(h_copy["url"])
                if isinstance(h_copy.get("headers"), dict):
                    h_copy["headers"] = _mask_sensitive_mapping(
                        h_copy["headers"], mask_secrets=mask_secrets
                    )
                sec_hdrs = h_cfg.get("secret_headers")
                if isinstance(sec_hdrs, dict) and sec_hdrs:
                    # 永不向磁盘 YAML 或导出文件写出 secret_headers 明文
                    h_copy["secret_headers"] = {str(k): "***" for k in sec_hdrs}
                exported_hooks[str(h_name)] = h_copy
            if exported_hooks:
                entry["helper_hooks"] = exported_hooks
        secret_keys = env.secret_keys
        if secret_keys:
            # Never persist or export plaintext secret_vars to YAML files on disk
            entry["secret_vars"] = {key: "***" for key in secret_keys}
        items.append(entry)
    return {"environments": items}


def export_environments_yaml(
    db: Session,
    project_id: int,
    *,
    mask_secrets: bool = False,
) -> str:
    """Export all environments of a project to UTF-8 YAML."""
    envs = list(
        db.scalars(
            select(Environment)
            .where(Environment.project_id == project_id)
            .order_by(Environment.id)
        ).all()
    )
    return _dump_yaml(build_environments_yaml_payload(envs, mask_secrets=mask_secrets))


def sync_project_environments_yaml(
    db: Session,
    project_id: int,
    *,
    cases_dir: Path | None = None,
) -> Path:
    """Write the latest project environments snapshot to environments.yaml."""
    if not get_settings().yaml_mirror_enabled:
        return (cases_dir or resolve_cases_dir()) / f"project_{project_id}" / "environments.yaml"
    target = _project_yaml_dir(project_id, cases_dir=cases_dir) / "environments.yaml"
    atomic_write_text(target, export_environments_yaml(db, project_id, mask_secrets=True))
    return target


def _contains_mask_sentinel(value: Any) -> bool:
    if isinstance(value, str):
        return _MASKED_SENTINEL in value
    if isinstance(value, dict):
        return any(
            _contains_mask_sentinel(key) or _contains_mask_sentinel(val)
            for key, val in value.items()
        )
    if isinstance(value, (list, tuple)):
        return any(_contains_mask_sentinel(item) for item in value)
    return False


def _normalize_env_raw_item(raw_item: dict[str, Any]) -> dict[str, Any]:
    item = copy.deepcopy(raw_item)
    raw_presets = item.get("pre_var_presets")
    if isinstance(raw_presets, dict):
        item["pre_var_presets"] = {
            name: {"steps": cfg} if isinstance(cfg, list) else cfg
            for name, cfg in raw_presets.items()
        }
    return item


def _url_origin(raw_url: str) -> tuple[str, str, int | None] | None:
    try:
        parts = urlsplit(raw_url.strip())
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if not scheme or not host:
        return None
    return (scheme, host, port)


def _placeholderize_url(raw_url: str) -> str:
    if _MASKED_SENTINEL not in raw_url:
        return raw_url
    try:
        parts = urlsplit(raw_url)
    except ValueError:
        return raw_url.replace(_MASKED_SENTINEL, _RESTORE_PLACEHOLDER)
    netloc = parts.netloc
    if "@" in netloc:
        userinfo, host_port = netloc.rsplit("@", 1)
        if ":" in userinfo:
            username, password = userinfo.split(":", 1)
            password = password.replace(_MASKED_SENTINEL, _RESTORE_PLACEHOLDER)
            userinfo = f"{username}:{password}"
        else:
            userinfo = userinfo.replace(_MASKED_SENTINEL, _RESTORE_PLACEHOLDER)
        netloc = f"{userinfo}@{host_port}"
    path = "/".join(
        segment.replace(_MASKED_SENTINEL, _RESTORE_PLACEHOLDER)
        for segment in parts.path.split("/")
    )
    query = parts.query
    if query:
        query_pairs: list[str] = []
        for pair in query.split("&"):
            if "=" in pair:
                key, value = pair.split("=", 1)
                value = value.replace(_MASKED_SENTINEL, _RESTORE_PLACEHOLDER)
                query_pairs.append(f"{key}={value}")
            else:
                query_pairs.append(pair.replace(_MASKED_SENTINEL, _RESTORE_PLACEHOLDER))
        query = "&".join(query_pairs)
    fragment = parts.fragment.replace(_MASKED_SENTINEL, _RESTORE_PLACEHOLDER)
    return urlunsplit((parts.scheme, netloc, path, query, fragment))


def _restore_url_components(
    incoming_url: str,
    existing_url: str,
    *,
    restore_path_segments: bool,
    restore_missing_userinfo: bool,
) -> str | None:
    """在同源 URL 中按 userinfo/path/query 三段恢复掩码槽位，不跨主机继承凭据。"""
    try:
        inc = urlsplit(incoming_url.strip())
        old = urlsplit(existing_url.strip())
        inc_port = inc.port
        old_port = old.port
    except ValueError:
        return None
    inc_origin = (inc.scheme.lower(), (inc.hostname or "").lower(), inc_port)
    old_origin = (old.scheme.lower(), (old.hostname or "").lower(), old_port)
    if not inc_origin[0] or not inc_origin[1] or inc_origin != old_origin:
        return None
    unresolved = _MASKED_SENTINEL in inc.fragment
    inc_netloc = inc.netloc
    host_port = inc_netloc.rsplit("@", 1)[-1]
    inc_userinfo = inc_netloc.rsplit("@", 1)[0] if "@" in inc_netloc else None
    old_userinfo = old.netloc.rsplit("@", 1)[0] if "@" in old.netloc else None
    new_userinfo = inc_userinfo
    if inc_userinfo is not None:
        if _MASKED_SENTINEL in inc_userinfo:
            if not old_userinfo:
                unresolved = True
            else:
                if ":" in inc_userinfo:
                    inc_user, inc_pwd = inc_userinfo.split(":", 1)
                else:
                    inc_user, inc_pwd = inc_userinfo, ""
                if ":" in old_userinfo:
                    old_user, old_pwd = old_userinfo.split(":", 1)
                else:
                    old_user, old_pwd = old_userinfo, ""
                if _MASKED_SENTINEL in inc_pwd:
                    inc_pwd = old_pwd
                if _MASKED_SENTINEL in inc_user:
                    inc_user = old_user
                if _MASKED_SENTINEL in inc_user or _MASKED_SENTINEL in inc_pwd:
                    unresolved = True
                new_userinfo = (
                    f"{inc_user}:{inc_pwd}" if ":" in inc_userinfo else inc_user
                )
    elif restore_missing_userinfo and old_userinfo and _MASKED_SENTINEL in incoming_url:
        new_userinfo = old_userinfo
    inc_segments = inc.path.split("/")
    if any(_MASKED_SENTINEL in segment for segment in inc_segments):
        if restore_path_segments:
            old_segments = old.path.split("/")
            if len(inc_segments) == len(old_segments):
                restored_segments: list[str] = []
                for idx, segment in enumerate(inc_segments):
                    if segment == _MASKED_SENTINEL:
                        restored_segments.append(old_segments[idx])
                    else:
                        if _MASKED_SENTINEL in segment:
                            unresolved = True
                        restored_segments.append(segment)
                inc_segments = restored_segments
            else:
                unresolved = True
        else:
            unresolved = True
    new_path = "/".join(inc_segments)
    new_query = inc.query
    if _MASKED_SENTINEL in inc.query:
        old_query_values: dict[str, str] = {}
        for old_pair in old.query.split("&"):
            if "=" in old_pair:
                old_key, old_value = old_pair.split("=", 1)
                old_query_values.setdefault(old_key, old_value)
        query_pairs: list[str] = []
        for pair in inc.query.split("&"):
            if not pair:
                query_pairs.append(pair)
                continue
            if "=" in pair:
                key, value = pair.split("=", 1)
                if _MASKED_SENTINEL in key:
                    unresolved = True
                elif value == _MASKED_SENTINEL:
                    if key in old_query_values:
                        value = old_query_values[key]
                    else:
                        unresolved = True
                elif _MASKED_SENTINEL in value:
                    unresolved = True
                query_pairs.append(f"{key}={value}")
            else:
                if _MASKED_SENTINEL in pair:
                    unresolved = True
                query_pairs.append(pair)
        new_query = "&".join(query_pairs)
    if unresolved:
        return None
    new_netloc = f"{new_userinfo}@{host_port}" if new_userinfo else host_port
    return urlunsplit((inc.scheme, new_netloc, new_path, new_query, inc.fragment))


def _restore_relative_path_components(incoming: str, existing: str) -> str | None:
    """对相对路径中的 *** 按 / 分段与 query 键对位恢复既有值。"""
    try:
        inc = urlsplit(incoming.strip())
        old = urlsplit(existing.strip())
    except ValueError:
        return None
    if inc.scheme or inc.netloc or not inc.path.startswith("/"):
        return None
    inc_segments = inc.path.split("/")
    old_segments = old.path.split("/")
    if len(inc_segments) != len(old_segments):
        return None
    restored_segments: list[str] = []
    for idx, segment in enumerate(inc_segments):
        if segment == _MASKED_SENTINEL:
            restored_segments.append(old_segments[idx])
        elif _MASKED_SENTINEL in segment:
            return None
        else:
            restored_segments.append(segment)
    new_path = "/".join(restored_segments)
    new_query = inc.query
    if _MASKED_SENTINEL in inc.query:
        old_query_values: dict[str, str] = {}
        for old_pair in old.query.split("&"):
            if "=" in old_pair:
                old_key, old_value = old_pair.split("=", 1)
                old_query_values.setdefault(old_key, old_value)
        query_pairs: list[str] = []
        for pair in inc.query.split("&"):
            if not pair:
                query_pairs.append(pair)
                continue
            if "=" in pair:
                key, value = pair.split("=", 1)
                if value == _MASKED_SENTINEL:
                    restored_val = old_query_values.get(key)
                    if restored_val is None or _MASKED_SENTINEL in restored_val:
                        return None
                    value = restored_val
                elif _MASKED_SENTINEL in value or _MASKED_SENTINEL in key:
                    return None
                query_pairs.append(f"{key}={value}")
            else:
                if _MASKED_SENTINEL in pair:
                    return None
                query_pairs.append(pair)
        new_query = "&".join(query_pairs)
    if _MASKED_SENTINEL in inc.fragment:
        return None
    result = new_path
    if new_query:
        result = f"{result}?{new_query}"
    if inc.fragment:
        result = f"{result}#{inc.fragment}"
    if _MASKED_SENTINEL in result:
        return None
    return result


def _restore_helper_hook_url(
    incoming_url: str,
    existing_url: str | None,
) -> tuple[str, str | None, bool]:
    """返回 (校验用 URL, 最终恢复 URL, 是否存在不可恢复哨兵)。"""
    if _MASKED_SENTINEL not in incoming_url:
        if existing_url and "@" in existing_url:
            masked_existing = mask_webhook_url(existing_url)
            if isinstance(masked_existing, str) and masked_existing == incoming_url:
                return incoming_url, existing_url, False
        return incoming_url, None, False
    if not existing_url:
        return incoming_url, None, True
    inc_origin = _url_origin(incoming_url)
    old_origin = _url_origin(existing_url)
    if inc_origin is None or old_origin is None or inc_origin != old_origin:
        return incoming_url, None, True
    restored = _restore_url_components(
        incoming_url,
        existing_url,
        restore_path_segments=True,
        restore_missing_userinfo=True,
    )
    if restored is None:
        return incoming_url, None, True
    return _placeholderize_url(incoming_url), restored, False


def _restore_tree(
    incoming: Any,
    existing: Any,
    *,
    path: tuple[Any, ...],
    restorations: list[tuple[tuple[Any, ...], Any]],
) -> tuple[Any, bool]:
    if isinstance(incoming, dict):
        existing_dict = existing if isinstance(existing, dict) else {}
        out: dict[Any, Any] = {}
        unresolved = False
        for key, value in incoming.items():
            child_existing = existing_dict.get(key) if isinstance(existing, dict) else None
            child, child_unresolved = _restore_tree(
                value,
                child_existing,
                path=(*path, key),
                restorations=restorations,
            )
            out[key] = child
            unresolved = unresolved or child_unresolved
        return out, unresolved
    if isinstance(incoming, list):
        existing_list = existing if isinstance(existing, list) else []
        out_list: list[Any] = []
        unresolved = False
        for idx, item in enumerate(incoming):
            child_existing = existing_list[idx] if idx < len(existing_list) else None
            child, child_unresolved = _restore_tree(
                item,
                child_existing,
                path=(*path, idx),
                restorations=restorations,
            )
            out_list.append(child)
            unresolved = unresolved or child_unresolved
        return out_list, unresolved
    if isinstance(incoming, str) and _MASKED_SENTINEL in incoming:
        if isinstance(existing, str) and existing == incoming:
            return incoming, False
        if existing is not None and not (
            isinstance(existing, str) and existing.strip() == _MASKED_SENTINEL
        ):
            if incoming.strip() == _MASKED_SENTINEL:
                restorations.append((path, existing))
                if isinstance(existing, str) and "://" in existing:
                    masked_existing = _mask_url_credentials(existing)
                    return _placeholderize_url(masked_existing), False
                return _RESTORE_PLACEHOLDER, False
            if isinstance(existing, str) and "://" in incoming and "://" in existing:
                restored = _restore_url_components(
                    incoming,
                    existing,
                    restore_path_segments=False,
                    restore_missing_userinfo=False,
                )
                if restored is not None:
                    restorations.append((path, restored))
                    return _placeholderize_url(incoming), False
                return incoming, True
            if isinstance(existing, str) and existing:
                inline_masked = redact_inline_secret_text(existing)
                url_masked = (
                    _mask_url_credentials(existing) if "://" in existing else existing
                )
                if incoming == inline_masked or incoming == url_masked:
                    restorations.append((path, existing))
                    return incoming.replace(
                        _MASKED_SENTINEL,
                        _RESTORE_PLACEHOLDER,
                    ), False
                if existing.startswith("/") and incoming.startswith("/"):
                    relative_restored = _restore_relative_path_components(
                        incoming,
                        existing,
                    )
                    if relative_restored is not None:
                        restorations.append((path, relative_restored))
                        return incoming.replace(
                            _MASKED_SENTINEL,
                            _RESTORE_PLACEHOLDER,
                        ), False
        return incoming, True
    return incoming, False


def _build_existing_validation_item(
    item: dict[str, Any],
    existing: Environment,
    *,
    restorations: list[tuple[tuple[Any, ...], Any]],
) -> tuple[dict[str, Any], bool]:
    validation_item = dict(item)
    unresolved = False
    for field in (
        "global_vars",
        "default_headers",
        "auth_config",
        "auth_profiles",
        "data_sources",
        "pre_var_presets",
    ):
        if field not in item:
            continue
        existing_value = getattr(existing, field, None)
        masked_value, field_unresolved = _restore_tree(
            item[field],
            existing_value,
            path=(field,),
            restorations=restorations,
        )
        validation_item[field] = masked_value
        unresolved = unresolved or field_unresolved

    if "base_url" in item:
        base_value, base_unresolved = _restore_tree(
            item["base_url"],
            getattr(existing, "base_url", None),
            path=("base_url",),
            restorations=restorations,
        )
        validation_item["base_url"] = base_value
        unresolved = unresolved or base_unresolved

    if "service_urls" in item:
        existing_service_urls = dict(getattr(existing, "service_urls", None) or {})
        services_value, services_unresolved = _restore_tree(
            item["service_urls"],
            existing_service_urls,
            path=("service_urls",),
            restorations=restorations,
        )
        validation_item["service_urls"] = services_value
        unresolved = unresolved or services_unresolved

    if "helper_hooks" in item:
        raw_hooks = item["helper_hooks"]
        if isinstance(raw_hooks, dict):
            existing_hooks_raw = getattr(existing, "helper_hooks", None)
            existing_hooks = (
                dict(existing_hooks_raw) if isinstance(existing_hooks_raw, dict) else {}
            )
            normalized_hooks: dict[Any, Any] = {}
            for hook_name, hook_cfg in raw_hooks.items():
                if not isinstance(hook_cfg, dict):
                    normalized_hooks[hook_name] = hook_cfg
                    continue
                prev_raw = existing_hooks.get(hook_name)
                prev_cfg = prev_raw if isinstance(prev_raw, dict) else {}
                new_cfg = dict(hook_cfg)
                incoming_url = hook_cfg.get("url")
                if isinstance(incoming_url, str):
                    prev_url = prev_cfg.get("url")
                    validation_url, final_url, url_unresolved = _restore_helper_hook_url(
                        incoming_url,
                        prev_url if isinstance(prev_url, str) else None,
                    )
                    new_cfg["url"] = validation_url
                    if final_url is not None:
                        restorations.append(
                            (("helper_hooks", hook_name, "url"), final_url)
                        )
                    unresolved = unresolved or url_unresolved
                other_incoming = {
                    key: value
                    for key, value in hook_cfg.items()
                    if key not in {"url", "secret_headers"}
                }
                if other_incoming:
                    other_existing = {
                        key: value
                        for key, value in prev_cfg.items()
                        if key not in {"url", "secret_headers"}
                    }
                    other_masked, other_unresolved = _restore_tree(
                        other_incoming,
                        other_existing,
                        path=("helper_hooks", hook_name),
                        restorations=restorations,
                    )
                    if isinstance(other_masked, dict):
                        for key, value in other_masked.items():
                            new_cfg[key] = value
                    unresolved = unresolved or other_unresolved
                normalized_hooks[hook_name] = new_cfg
            validation_item["helper_hooks"] = normalized_hooks
        else:
            validation_item["helper_hooks"] = raw_hooks

    return validation_item, unresolved


def _apply_restoration_path(
    data: Any,
    path: tuple[Any, ...],
    value: Any,
) -> None:
    if not path:
        return
    current = data
    for step in path[:-1]:
        if isinstance(current, dict) and step in current:
            current = current[step]
        elif isinstance(current, list) and isinstance(step, int) and 0 <= step < len(current):
            current = current[step]
        else:
            return
    last = path[-1]
    if isinstance(current, dict) and last in current:
        current[last] = value
    elif isinstance(current, list) and isinstance(last, int) and 0 <= last < len(current):
        current[last] = value


def _assert_new_environment_no_masked_sentinels(
    item: dict[str, Any],
    idx: int,
) -> None:
    for field in (
        "global_vars",
        "default_headers",
        "auth_config",
        "auth_profiles",
        "data_sources",
        "pre_var_presets",
    ):
        if field in item and _contains_mask_sentinel(item[field]):
            raise PortableYamlError(f"environments[{idx}].{field} {_MASK_SENTINEL_MSG}")
    if _contains_mask_sentinel(item.get("base_url")):
        raise PortableYamlError(f"environments[{idx}].base_url {_MASK_SENTINEL_MSG}")
    service_urls = item.get("service_urls")
    if isinstance(service_urls, dict):
        for alias, raw_url in service_urls.items():
            if _contains_mask_sentinel(raw_url):
                raise PortableYamlError(
                    f"environments[{idx}].service_urls.{alias} {_MASK_SENTINEL_MSG}"
                )
    raw_hooks = item.get("helper_hooks")
    if isinstance(raw_hooks, dict):
        for hook_name, hook_cfg in raw_hooks.items():
            if not isinstance(hook_cfg, dict):
                continue
            if _contains_mask_sentinel(hook_cfg.get("url")):
                raise PortableYamlError(
                    f"environments[{idx}].helper_hooks.{hook_name}.url "
                    f"{_MASK_SENTINEL_MSG}"
                )
            if _contains_mask_sentinel(hook_cfg.get("headers")):
                raise PortableYamlError(
                    f"environments[{idx}].helper_hooks.{hook_name}.headers "
                    f"{_MASK_SENTINEL_MSG}"
                )


def _upsert_environments_from_items(
    db: Session,
    project_id: int,
    raw_items: Any,
) -> tuple[int, int, list[Environment]]:
    if not isinstance(raw_items, list):
        raise PortableYamlError("'environments' field must be a list")

    existing_rows = list(
        db.scalars(
            select(Environment)
            .where(Environment.project_id == project_id)
            .order_by(Environment.id)
        ).all()
    )
    existing_by_name = {row.name: row for row in existing_rows}

    created = 0
    updated = 0
    touched: list[Environment] = []
    for idx, raw_item in enumerate(raw_items):
        if not isinstance(raw_item, dict):
            raise PortableYamlError(f"environments[{idx}] must be a mapping object")
        item = _normalize_env_raw_item(raw_item)
        raw_name = item.get("name")
        existing = (
            existing_by_name.get(raw_name) if isinstance(raw_name, str) else None
        )
        restorations: list[tuple[tuple[Any, ...], Any]] = []
        if existing is None:
            _assert_new_environment_no_masked_sentinels(item, idx)
            validation_item = item
        else:
            validation_item, unresolved = _build_existing_validation_item(
                item,
                existing,
                restorations=restorations,
            )
            if unresolved:
                raise PortableYamlError(f"environments[{idx}] {_MASK_SENTINEL_MSG}")
        try:
            spec = EnvironmentCreate.model_validate(validation_item)
        except ValidationError as exc:
            raise PortableYamlError(f"environments[{idx}] invalid: {exc}") from exc

        cleaned_secrets = encrypt_secret_dict(
            {
                str(k): str(v)
                for k, v in (spec.secret_vars or {}).items()
                if str(v).strip() not in {"", _MASKED_SENTINEL, "****"}
            },
            force=True,
        )
        auth_dict = spec.auth_config.model_dump() if spec.auth_config is not None else None
        auth_profiles_dict = {
            k: v.model_dump() for k, v in (spec.auth_profiles or {}).items()
        }
        data_sources_dict = {
            k: v.model_dump() for k, v in (spec.data_sources or {}).items()
        }
        pre_var_presets_dict = {
            k: dump_pre_var_preset_config(v)
            for k, v in (spec.pre_var_presets or {}).items()
        }
        raw_helper_hooks_dict = {
            k: v.model_dump() for k, v in (spec.helper_hooks or {}).items()
        }
        raw_root: dict[str, Any] = {
            "base_url": spec.base_url,
            "global_vars": dict(spec.global_vars),
            "default_headers": dict(spec.default_headers),
            "service_urls": dict(spec.service_urls),
            "auth_config": auth_dict,
            "auth_profiles": auth_profiles_dict,
            "data_sources": data_sources_dict,
            "pre_var_presets": pre_var_presets_dict,
            "helper_hooks": raw_helper_hooks_dict,
        }
        clean_base, clean_services = _validate_env_urls_static(
            base_url=spec.base_url,
            service_urls=dict(spec.service_urls),
            auth_config=auth_dict,
            auth_profiles=auth_profiles_dict,
            helper_hooks=raw_helper_hooks_dict,
        )
        raw_root["base_url"] = clean_base
        raw_root["service_urls"] = clean_services
        for path, value in restorations:
            _apply_restoration_path(raw_root, path, value)

        existing_hooks_map = (
            dict(existing.helper_hooks or {})
            if existing is not None and isinstance(existing.helper_hooks, dict)
            else {}
        )
        encrypted_helper_hooks: dict[str, dict[str, Any]] = {}
        hooks_root = raw_root.get("helper_hooks")
        if not isinstance(hooks_root, dict):
            hooks_root = {}
        for h_name, h_cfg in hooks_root.items():
            if not isinstance(h_cfg, dict):
                continue
            h_copy = dict(h_cfg)
            prev_h = existing_hooks_map.get(h_name)
            prev_sec = (
                dict(prev_h.get("secret_headers") or {})
                if isinstance(prev_h, dict)
                and isinstance(prev_h.get("secret_headers"), dict)
                else {}
            )
            next_sec = dict(prev_sec)
            raw_sec_headers = h_copy.get("secret_headers")
            if isinstance(raw_sec_headers, dict):
                for hk, hv in raw_sec_headers.items():
                    hk_s = str(hk).strip()
                    hv_s = "" if hv is None else str(hv)
                    if not hk_s:
                        continue
                    if hv_s.strip() in {"", _MASKED_SENTINEL, "****"}:
                        continue
                    next_sec[hk_s] = encrypt_secret_value(hv_s, force=True)
            h_copy["secret_headers"] = next_sec
            encrypted_helper_hooks[str(h_name)] = h_copy

        if existing is not None:
            existing.base_url = raw_root["base_url"]
            existing.global_vars = dict(raw_root["global_vars"] or {})
            existing.default_headers = dict(raw_root["default_headers"] or {})
            existing.verify_tls = bool(spec.verify_tls)
            existing.service_urls = dict(raw_root["service_urls"] or {})
            existing.auth_config = raw_root["auth_config"]
            existing.auth_profiles = dict(raw_root["auth_profiles"] or {})
            existing.data_sources = dict(raw_root["data_sources"] or {})
            existing.pre_var_presets = dict(raw_root["pre_var_presets"] or {})
            existing.helper_hooks = encrypted_helper_hooks
            if cleaned_secrets:
                merged_secrets = dict(existing.secret_vars or {})
                merged_secrets.update(cleaned_secrets)
                existing.secret_vars = merged_secrets
            updated += 1
            touched.append(existing)
        else:
            env = Environment(
                project_id=project_id,
                name=spec.name,
                base_url=raw_root["base_url"],
                global_vars=dict(raw_root["global_vars"] or {}),
                secret_vars=cleaned_secrets,
                default_headers=dict(raw_root["default_headers"] or {}),
                verify_tls=bool(spec.verify_tls),
                service_urls=dict(raw_root["service_urls"] or {}),
                auth_config=raw_root["auth_config"],
                auth_profiles=dict(raw_root["auth_profiles"] or {}),
                data_sources=dict(raw_root["data_sources"] or {}),
                pre_var_presets=dict(raw_root["pre_var_presets"] or {}),
                helper_hooks=encrypted_helper_hooks,
            )
            db.add(env)
            existing_by_name[spec.name] = env
            created += 1
            touched.append(env)

    db.commit()
    for env in touched:
        db.refresh(env)
    return created, updated, touched


def import_environments_yaml(
    db: Session,
    project_id: int,
    raw_bytes: bytes,
    *,
    cases_dir: Path | None = None,
) -> tuple[int, int, list[Environment]]:
    """Import environments from YAML (upsert by name) and sync environments.yaml."""
    parsed = _load_yaml_mapping(raw_bytes, label="environments")
    if "environments" not in parsed:
        raise PortableYamlError("Environments YAML must contain an 'environments' list")
    created, updated, envs = _upsert_environments_from_items(
        db,
        project_id,
        parsed["environments"],
    )
    sync_project_environments_yaml(db, project_id, cases_dir=cases_dir)
    return created, updated, envs


def build_suites_yaml_payload(
    db: Session,
    project_id: int,
    suites: Sequence[TestSuite],
) -> dict[str, Any]:
    """Serialize test suites using portable case_code references instead of DB IDs."""
    cases = list(
        db.scalars(select(TestCase).where(TestCase.project_id == project_id)).all()
    )
    code_by_id: dict[int, str] = {}
    for tc in cases:
        hydrated = tc
        code_by_id[tc.id] = ensure_case_code(hydrated)

    suites_by_id = {suite.id: suite for suite in suites}
    serialized: list[dict[str, Any]] = []
    for suite in suites:
        case_codes = [
            code_by_id[cid] for cid in (suite.case_ids or []) if cid in code_by_id
        ]
        suite_doc: dict[str, Any] = {
            "name": suite.name,
            "case_codes": case_codes,
            "parallelism": int(getattr(suite, "parallelism", 1) or 1),
            "persist_cookies": bool(getattr(suite, "persist_cookies", False)),
            "setup_failure_policy": (
                getattr(suite, "setup_failure_policy", "fail_fast") or "fail_fast"
            ),
        }
        if getattr(suite, "timeout_seconds", None) is not None:
            suite_doc["timeout_seconds"] = suite.timeout_seconds
        setup_sid = getattr(suite, "setup_suite_id", None)
        if setup_sid is not None and setup_sid in suites_by_id:
            suite_doc["setup_suite_name"] = suites_by_id[setup_sid].name
        serialized.append(suite_doc)
    return {"suites": serialized}


def export_suites_yaml(db: Session, project_id: int) -> str:
    """Export all test suites of a project using portable case_code references."""
    suites = list(
        db.scalars(
            select(TestSuite)
            .where(TestSuite.project_id == project_id)
            .order_by(TestSuite.id)
        ).all()
    )
    return _dump_yaml(build_suites_yaml_payload(db, project_id, suites))


def build_project_suites_yaml_write(
    db: Session,
    project_id: int,
    *,
    cases_dir: Path | None = None,
) -> tuple[Path, str, Path | None]:
    """构造 suites.yaml 目标路径与最新 YAML 内容，供异步路径在工作线程写盘。"""
    target = _project_yaml_dir(project_id, cases_dir=cases_dir) / "suites.yaml"
    return target, export_suites_yaml(db, project_id), None


def sync_project_suites_yaml(
    db: Session,
    project_id: int,
    *,
    cases_dir: Path | None = None,
) -> Path:
    """Write the latest project suites snapshot to suites.yaml."""
    if not get_settings().yaml_mirror_enabled:
        return (cases_dir or resolve_cases_dir()) / f"project_{project_id}" / "suites.yaml"
    target, yaml_text, _old = build_project_suites_yaml_write(
        db,
        project_id,
        cases_dir=cases_dir,
    )
    atomic_write_text(target, yaml_text)
    return target


def _upsert_suites_from_items(
    db: Session,
    project_id: int,
    raw_items: Any,
) -> tuple[int, int, list[TestSuite]]:
    if not isinstance(raw_items, list):
        raise PortableYamlError("'suites' field must be a list")

    project_cases = list(
        db.scalars(select(TestCase).where(TestCase.project_id == project_id)).all()
    )
    id_by_code: dict[str, int] = {}
    valid_ids: set[int] = set()
    for tc in project_cases:
        hydrated = tc
        code = ensure_case_code(hydrated)
        id_by_code[code] = tc.id
        valid_ids.add(tc.id)

    existing_suites = list(
        db.scalars(
            select(TestSuite)
            .where(TestSuite.project_id == project_id)
            .order_by(TestSuite.id)
        ).all()
    )
    suites_by_name = {suite.name: suite for suite in existing_suites}

    created = 0
    updated = 0
    touched: list[TestSuite] = []
    for idx, item in enumerate(raw_items):
        if not isinstance(item, dict):
            raise PortableYamlError(f"suites[{idx}] must be a mapping object")
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            raise PortableYamlError(f"suites[{idx}].name must be a non-empty string")
        clean_name = name.strip()[:200]

        resolved_case_ids: list[int] = []
        if "case_codes" in item:
            raw_codes = item.get("case_codes")
            if not isinstance(raw_codes, list):
                raise PortableYamlError(f"suites[{idx}].case_codes must be a list")
            for code in raw_codes:
                code_str = str(code).strip()
                if code_str not in id_by_code:
                    raise PortableYamlError(
                        f"suites[{idx}] references unknown case_code '{code_str}' "
                        f"in project {project_id}"
                    )
                resolved_case_ids.append(id_by_code[code_str])
        elif "case_ids" in item:
            raw_ids = item.get("case_ids")
            if not isinstance(raw_ids, list):
                raise PortableYamlError(f"suites[{idx}].case_ids must be a list")
            for cid in raw_ids:
                if not isinstance(cid, int) or cid not in valid_ids:
                    raise PortableYamlError(
                        f"suites[{idx}] references unknown case_id {cid!r} "
                        f"in project {project_id}"
                    )
                resolved_case_ids.append(cid)

        raw_parallelism = item.get("parallelism", 1)
        try:
            parallelism = max(1, min(20, int(raw_parallelism)))
        except (TypeError, ValueError) as exc:
            raise PortableYamlError(f"suites[{idx}].parallelism must be an integer") from exc
        raw_timeout = item.get("timeout_seconds")
        timeout_seconds: int | None = None
        if raw_timeout is not None:
            try:
                timeout_seconds = max(10, min(86400, int(raw_timeout)))
            except (TypeError, ValueError) as exc:
                raise PortableYamlError(
                    f"suites[{idx}].timeout_seconds must be an integer"
                ) from exc
        persist_cookies = bool(item.get("persist_cookies", False))
        raw_policy = item.get("setup_failure_policy", "fail_fast")
        if raw_policy is None:
            setup_failure_policy = "fail_fast"
        else:
            policy_str = str(raw_policy).strip()
            if policy_str not in {"fail_fast", "dependents_only"}:
                raise PortableYamlError(
                    f"suites[{idx}].setup_failure_policy must be 'fail_fast' or "
                    f"'dependents_only', got {raw_policy!r}"
                )
            setup_failure_policy = policy_str

        existing = suites_by_name.get(clean_name)
        if existing is not None:
            existing.case_ids = resolved_case_ids
            existing.parallelism = parallelism
            existing.timeout_seconds = timeout_seconds
            existing.persist_cookies = persist_cookies
            existing.setup_failure_policy = setup_failure_policy
            updated += 1
            touched.append(existing)
        else:
            suite = TestSuite(
                project_id=project_id,
                name=clean_name,
                case_ids=resolved_case_ids,
                parallelism=parallelism,
                timeout_seconds=timeout_seconds,
                persist_cookies=persist_cookies,
                setup_failure_policy=setup_failure_policy,
            )
            db.add(suite)
            suites_by_name[clean_name] = suite
            created += 1
            touched.append(suite)

    db.flush()

    # 两阶段按名称回填 setup_suite_id，并执行图环路与链深校验
    for idx, item in enumerate(raw_items):
        if not isinstance(item, dict):
            continue
        clean_name = str(item.get("name") or "").strip()[:200]
        target_suite = suites_by_name.get(clean_name)
        if target_suite is None:
            continue
        if "setup_suite_name" in item:
            raw_setup_name = item.get("setup_suite_name")
            if raw_setup_name is None or str(raw_setup_name).strip() == "":
                target_suite.setup_suite_id = None
            else:
                setup_name = str(raw_setup_name).strip()
                setup_target = suites_by_name.get(setup_name)
                if setup_target is None:
                    raise PortableYamlError(
                        f"suites[{idx}] references unknown setup_suite_name '{setup_name}' "
                        f"in project {project_id}"
                    )
                target_suite.setup_suite_id = setup_target.id

    db.flush()
    for suite in touched:
        try:
            validate_suite_setup_chain(
                db,
                project_id=project_id,
                suite_id=suite.id,
                setup_suite_id=suite.setup_suite_id,
            )
        except ValueError as exc:
            raise PortableYamlError(str(exc)) from exc

    db.commit()
    for suite in touched:
        db.refresh(suite)
    return created, updated, touched


def import_suites_yaml(
    db: Session,
    project_id: int,
    raw_bytes: bytes,
    *,
    cases_dir: Path | None = None,
) -> tuple[int, int, list[TestSuite]]:
    """Import test suites from YAML (resolving case_codes -> case_ids) and sync suites.yaml."""
    parsed = _load_yaml_mapping(raw_bytes, label="suites")
    if "suites" not in parsed:
        raise PortableYamlError("Suites YAML must contain a 'suites' list")
    created, updated, suites = _upsert_suites_from_items(db, project_id, parsed["suites"])
    sync_project_suites_yaml(db, project_id, cases_dir=cases_dir)
    return created, updated, suites


def build_contracts_yaml_payload(
    endpoints: Sequence[ApiEndpoint],
) -> dict[str, Any]:
    """将项目接口契约（已全量展开 $ref）序列化为可移植字典。"""
    contracts: list[dict[str, Any]] = []
    for ep in endpoints:
        method = ep.method.upper()
        key = f"{method} {ep.path}"
        req_schema = dict(ep.request_schema or {})
        resp_schema = dict(ep.response_schema or {})
        contract_hash = ep.contract_hash or compute_contract_hash(
            req_schema,
            resp_schema,
        )
        entry: dict[str, Any] = {
            "key": key,
            "method": method,
            "path": ep.path,
            "summary": ep.summary,
            "description": ep.description,
            "tags": list(ep.tags or []),
            "is_deprecated": bool(ep.is_deprecated),
            "is_spec_deprecated": bool(ep.is_spec_deprecated),
            "contract_version": ep.contract_version,
            "contract_hash": contract_hash,
            "request_schema": req_schema,
            "response_schema": resp_schema,
        }
        ep_domain = dump_domain_context_for_storage(
            parse_domain_context(getattr(ep, "domain_context", None))
        )
        if ep_domain:
            entry["domain_context"] = ep_domain
        contracts.append(entry)
    return {"version": "2.0", "contracts": contracts}


def export_contracts_yaml(db: Session, project_id: int) -> str:
    """导出项目全部接口契约至 UTF-8 YAML。"""
    endpoints = list(
        db.scalars(
            select(ApiEndpoint)
            .where(ApiEndpoint.project_id == project_id)
            .order_by(ApiEndpoint.id)
        ).all()
    )
    return _dump_yaml(build_contracts_yaml_payload(endpoints))


def sync_project_contracts_yaml(
    db: Session,
    project_id: int,
    *,
    cases_dir: Path | None = None,
) -> Path:
    """将项目最新接口契约原子写入 {CASES_DIR}/project_{pid}/contracts.yaml。"""
    if not get_settings().yaml_mirror_enabled:
        return (cases_dir or resolve_cases_dir()) / f"project_{project_id}" / "contracts.yaml"
    target = _project_yaml_dir(project_id, cases_dir=cases_dir) / "contracts.yaml"
    atomic_write_text(target, export_contracts_yaml(db, project_id))
    return target


def export_project_bundle_yaml(
    db: Session,
    project: Project,
    *,
    cases_dir: Path | None = None,
    mask_secrets: bool = False,
) -> str:
    """导出契约自包含的完整项目 YAML Bundle v2.0（含契约、环境、DDT、用例、测试集）。"""
    endpoints = list(
        db.scalars(
            select(ApiEndpoint)
            .where(ApiEndpoint.project_id == project.id)
            .order_by(ApiEndpoint.id)
        ).all()
    )
    contract_key_by_ep_id = {
        ep.id: f"{ep.method.upper()} {ep.path}" for ep in endpoints
    }
    envs = list(
        db.scalars(
            select(Environment)
            .where(Environment.project_id == project.id)
            .order_by(Environment.id)
        ).all()
    )
    cases = list(
        db.scalars(
            select(TestCase).where(TestCase.project_id == project.id).order_by(TestCase.id)
        ).all()
    )
    suites = list(
        db.scalars(
            select(TestSuite)
            .where(TestSuite.project_id == project.id)
            .order_by(TestSuite.id)
        ).all()
    )

    data_files_payload: list[dict[str, Any]] = []
    for summary in list_project_data_files(project.id, db=db, cases_dir=cases_dir):
        rows = read_project_data_file(
            project.id,
            summary["filename"],
            db=db,
            cases_dir=cases_dir,
        )
        if mask_secrets:
            rows = _mask_sensitive_mapping(rows, mask_secrets=True)
        data_files_payload.append({"filename": summary["filename"], "rows": rows})

    portable_cases: list[dict[str, Any]] = []
    for tc in cases:
        ep_id = tc.endpoint_id
        payload = build_yaml_payload(tc, omit_default_test_data=True)
        payload.pop("id", None)
        payload.pop("project_id", None)
        payload.pop("endpoint_id", None)
        if ep_id is not None and ep_id in contract_key_by_ep_id:
            payload["contract_key"] = contract_key_by_ep_id[ep_id]
        if payload.get("pre_vars"):
            payload["pre_vars"] = _mask_pre_vars_for_export(
                payload["pre_vars"], mask_secrets=mask_secrets
            )
        if payload.get("post_vars"):
            payload["post_vars"] = _mask_pre_vars_for_export(
                payload["post_vars"], mask_secrets=mask_secrets
            )
        if mask_secrets:
            if isinstance(payload.get("request"), dict):
                payload["request"] = _mask_request_for_export(payload["request"])
            if "parameters" in payload:
                payload["parameters"] = _mask_sensitive_mapping(
                    payload["parameters"],
                    mask_secrets=True,
                )
            if "test_data" in payload:
                payload["test_data"] = _mask_sensitive_mapping(
                    payload["test_data"],
                    mask_secrets=True,
                )
            if payload.get("data_checks"):
                payload["data_checks"] = _mask_data_checks_for_export(
                    payload["data_checks"]
                )
            if payload.get("assertions"):
                payload["assertions"] = _mask_assertions_for_export(
                    payload["assertions"]
                )
            if payload.get("extract"):
                payload["extract"] = _mask_extract_rules_for_export(
                    payload["extract"]
                )
        portable_cases.append(payload)

    proj_block: dict[str, Any] = {
        "name": project.name,
        "description": project.description,
    }
    proj_domain = dump_domain_context_for_storage(
        parse_domain_context(getattr(project, "domain_context", None))
    )
    if proj_domain:
        proj_block["domain_context"] = proj_domain

    bundle: dict[str, Any] = {
        "version": "2.0",
        "exported_at": utc_now().isoformat(),
        "project": proj_block,
        "contracts": build_contracts_yaml_payload(endpoints)["contracts"],
        "environments": build_environments_yaml_payload(
            envs,
            mask_secrets=mask_secrets,
        )["environments"],
        "data_files": data_files_payload,
        "cases": portable_cases,
        "suites": build_suites_yaml_payload(db, project.id, suites)["suites"],
    }
    return _dump_yaml(bundle)


def _upsert_contracts_from_items(
    db: Session,
    project_id: int,
    raw_items: Any,
) -> dict[str, ApiEndpoint]:
    """导入 Bundle v2.0 中的 contracts 列表并返回 key -> ApiEndpoint 映射。"""
    if not isinstance(raw_items, list):
        raise PortableYamlError("'contracts' in bundle YAML must be a list")

    by_key: dict[str, ApiEndpoint] = {}
    for idx, item in enumerate(raw_items):
        if not isinstance(item, dict):
            raise PortableYamlError(f"contracts[{idx}] must be a mapping")
        method = str(item.get("method") or "").strip().upper()
        path = str(item.get("path") or "").strip()
        if not method or not path:
            raw_key = str(item.get("key") or "").strip()
            parts = raw_key.split(" ", 1)
            if len(parts) == 2 and parts[0].strip() and parts[1].strip():
                method = parts[0].strip().upper()
                path = parts[1].strip()
        if not method or not path:
            raise PortableYamlError(f"contracts[{idx}] requires 'method' and 'path'")
        req_schema = item.get("request_schema")
        resp_schema = item.get("response_schema")
        req_dict = dict(req_schema) if isinstance(req_schema, dict) else {}
        resp_dict = dict(resp_schema) if isinstance(resp_schema, dict) else {}
        tags_raw = item.get("tags")
        tags = [str(t) for t in tags_raw] if isinstance(tags_raw, list) else []
        contract_hash = item.get("contract_hash") or compute_contract_hash(
            req_dict, resp_dict
        )
        key = str(item.get("key") or f"{method} {path}").strip()
        if key in by_key:
            continue
        raw_ep_domain = item.get("domain_context")
        ep_domain_storage = (
            dump_domain_context_for_storage(parse_domain_context(raw_ep_domain))
            if isinstance(raw_ep_domain, dict)
            else {}
        )
        ep = ApiEndpoint(
            project_id=project_id,
            method=method,
            path=path,
            summary=str(item["summary"]) if item.get("summary") is not None else None,
            description=(
                str(item["description"]) if item.get("description") is not None else None
            ),
            tags=tags,
            request_schema=req_dict,
            response_schema=resp_dict,
            is_deprecated=bool(item.get("is_deprecated", False)),
            is_spec_deprecated=bool(item.get("is_spec_deprecated", False)),
            contract_version=(
                str(item["contract_version"])
                if item.get("contract_version") is not None
                else None
            ),
            contract_hash=str(contract_hash),
            domain_context=ep_domain_storage,
        )
        db.add(ep)
        by_key[key] = ep
        by_key[f"{method} {path}"] = ep

    if by_key:
        db.commit()
        seen_ids: set[int] = set()
        for ep in by_key.values():
            if id(ep) not in seen_ids:
                db.refresh(ep)
                seen_ids.add(id(ep))
    return by_key


def import_project_bundle_yaml(
    db: Session,
    raw_bytes: bytes,
    *,
    cases_dir: Path | None = None,
) -> dict[str, Any]:
    """导入完整项目 YAML Bundle（兼容 v2.0 契约自包含格式与 v1.0 历史格式）。"""
    parsed = _load_yaml_mapping(raw_bytes, label="project bundle")
    raw_project = parsed.get("project")
    if not isinstance(raw_project, dict):
        raise PortableYamlError("Project bundle YAML must contain a 'project' mapping")
    try:
        proj_spec = ProjectCreate.model_validate(raw_project)
    except ValidationError as exc:
        raise PortableYamlError(f"Invalid 'project' in bundle YAML: {exc}") from exc

    project = Project(
        name=proj_spec.name,
        description=proj_spec.description,
        domain_context=dump_domain_context_for_storage(proj_spec.domain_context),
    )
    db.add(project)
    db.commit()
    db.refresh(project)

    try:
        raw_contracts = parsed.get("contracts") or []
        contracts_by_key = _upsert_contracts_from_items(db, project.id, raw_contracts)
        unique_contracts = {ep.id for ep in contracts_by_key.values()}
        if unique_contracts:
            sync_project_contracts_yaml(db, project.id, cases_dir=cases_dir)

        raw_data_files = parsed.get("data_files") or []
        if not isinstance(raw_data_files, list):
            raise PortableYamlError("'data_files' in bundle YAML must be a list")
        for df_idx, df_item in enumerate(raw_data_files):
            if isinstance(df_item, dict) and _contains_mask_sentinel(df_item.get("rows")):
                raise PortableYamlError(
                    f"data_files[{df_idx}].rows {_MASK_SENTINEL_MSG}"
                )
        data_files_count = 0
        for idx, df_item in enumerate(raw_data_files):
            if not isinstance(df_item, dict):
                raise PortableYamlError(f"data_files[{idx}] must be a mapping")
            filename = df_item.get("filename")
            rows = df_item.get("rows")
            if not isinstance(filename, str) or not isinstance(rows, list):
                raise PortableYamlError(
                    f"data_files[{idx}] requires 'filename' and 'rows' list"
                )
            try:
                save_project_data_file(
                    project.id,
                    filename,
                    rows,
                    db=db,
                    cases_dir=cases_dir,
                )
            except CaseYamlError as exc:
                raise PortableYamlError(f"data_files[{idx}] invalid: {exc}") from exc
            data_files_count += 1

        raw_cases = parsed.get("cases") or []
        if not isinstance(raw_cases, list):
            raise PortableYamlError("'cases' in bundle YAML must be a list")
        for case_idx, case_item in enumerate(raw_cases):
            if not isinstance(case_item, dict):
                continue
            for field in (
                "request",
                "parameters",
                "test_data",
                "data_checks",
                "assertions",
                "extract",
                "pre_vars",
                "post_vars",
            ):
                if field in case_item and _contains_mask_sentinel(case_item.get(field)):
                    raise PortableYamlError(
                        f"cases[{case_idx}].{field} {_MASK_SENTINEL_MSG}"
                    )
        case_rows: list[TestCase] = []
        for idx, item in enumerate(raw_cases):
            if not isinstance(item, dict):
                raise PortableYamlError(f"cases[{idx}] must be a mapping")
            clean_item = dict(item)
            clean_item.pop("endpoint_id", None)
            raw_review_status = clean_item.pop("review_status", None)
            try:
                spec = TestCaseCreate.model_validate(clean_item)
            except ValidationError as exc:
                raise PortableYamlError(f"cases[{idx}] invalid: {exc}") from exc

            linked_ep: ApiEndpoint | None = None
            if spec.contract_key and spec.contract_key in contracts_by_key:
                linked_ep = contracts_by_key[spec.contract_key]
            else:
                fallback_key = f"{spec.request.method.upper()} {spec.request.path}"
                linked_ep = contracts_by_key.get(fallback_key)

            tc = TestCase(
                project_id=project.id,
                endpoint_id=linked_ep.id if linked_ep is not None else None,
            )
            apply_spec_to_case(tc, spec, is_ai_generated=spec.is_ai_generated)
            # 尊重 Bundle 原始审核状态；未提供时高危写操作由下方门禁降级为 draft
            if isinstance(raw_review_status, str) and raw_review_status in {
                "draft",
                "approved",
                "rejected",
            }:
                tc.review_status = raw_review_status
            case_rows.append(tc)

        if case_rows:
            risk_map = assess_cases_risk_with_db(db, case_rows)
            for tc in case_rows:
                risk = risk_map.get(tc.id if tc.id is not None else id(tc))
                if (
                    risk is not None
                    and risk.risk_level == "high"
                    and tc.review_status == "approved"
                ):
                    tc.review_status = "draft"
                    tc.reviewed_by = None
                    tc.reviewed_at = None
        save_cases_yaml_batch(db, case_rows, cases_dir=cases_dir)

        raw_envs = parsed.get("environments") or []
        _env_c, _env_u, envs = _upsert_environments_from_items(db, project.id, raw_envs)
        sync_project_environments_yaml(db, project.id, cases_dir=cases_dir)

        raw_suites = parsed.get("suites") or []
        _suite_c, _suite_u, suites = _upsert_suites_from_items(db, project.id, raw_suites)
        sync_project_suites_yaml(db, project.id, cases_dir=cases_dir)
    except Exception:
        db.rollback()
        orphan = db.get(Project, project.id)
        if orphan is not None:
            data_files = list(
                db.scalars(
                    select(ProjectDataFile).where(
                        ProjectDataFile.project_id == project.id
                    )
                ).all()
            )
            for data_file in data_files:
                db.delete(data_file)
            db.delete(orphan)
            db.commit()
        delete_project_cases_dir(project.id, cases_dir=cases_dir)
        raise

    return {
        "project_id": project.id,
        "project_name": project.name,
        "contracts_imported": len(unique_contracts),
        "environments_imported": len(envs),
        "data_files_imported": data_files_count,
        "cases_imported": len(case_rows),
        "suites_imported": len(suites),
    }
