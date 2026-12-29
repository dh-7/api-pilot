"""Portable YAML export/import and directory sync for environments, suites, and bundles."""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.core.config import get_settings
from api_pilot.core.sec.crypto import encrypt_secret_dict, encrypt_secret_value
from api_pilot.core.sec.redact import mask_webhook_url
from api_pilot.core.security import (
    SSRFBlockedError,
    safe_load_yaml_bounded,
    validate_static_outbound_url,
)
from api_pilot.models import ApiEndpoint, Environment, Project, TestCase, TestSuite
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
    r"(token|secret|password|passwd|api[-_]?key|apikey|private[-_]?key|credential|cookie|auth)",
    re.IGNORECASE,
)
_TEMPLATE_REF_RE = re.compile(r"\{\{.+?\}\}")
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
    return isinstance(val, str) and bool(_TEMPLATE_REF_RE.search(val))


def _mask_global_vars(global_vars: dict[str, Any], *, mask_secrets: bool) -> dict[str, Any]:
    return dict(_mask_sensitive_mapping(global_vars, mask_secrets=mask_secrets))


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
                out[k] = v
                continue
            is_sens = parent_sensitive or bool(_SECRET_KEY_RE.search(ks))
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
    if parent_sensitive and obj is not None and not _has_template_ref(obj):
        return "***"
    if isinstance(obj, str) and "://" in obj and "@" in obj and not _has_template_ref(obj):
        return _mask_dsn_userinfo(obj)
    return obj


def _mask_dsn_userinfo(raw_dsn: str) -> str:
    """脱敏数据源 DSN 中的 user:password@ 与无用户名 :password@ 凭据片段。"""
    return re.sub(r"://([^:/?#\s]*):([^@/?#\s]+)@", r"://\1:***@", raw_dsn)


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


def _mask_pre_vars_for_export(
    steps: Any,
    *,
    mask_secrets: bool,
) -> list[dict[str, Any]]:
    """导出 pre_vars 时脱敏 sensitive=True 步骤的非占位符表达式与敏感入参。"""
    if not isinstance(steps, list):
        return []
    out: list[dict[str, Any]] = []
    for raw in steps:
        if not isinstance(raw, dict):
            continue
        item = dict(raw)
        if mask_secrets:
            kind = str(item.get("kind") or "expr").strip().lower()
            if kind == "expr":
                raw_expr = item.get("expr")
                if (
                    bool(item.get("sensitive"))
                    and isinstance(raw_expr, str)
                    and raw_expr.strip()
                    and not _has_template_ref(raw_expr)
                ):
                    item["expr"] = "***"
            elif kind == "helper":
                if isinstance(item.get("query"), dict):
                    item["query"] = _mask_sensitive_mapping(item["query"], mask_secrets=True)
                if item.get("json_body") is not None:
                    item["json_body"] = _mask_sensitive_mapping(
                        item["json_body"], mask_secrets=True
                    )
        out.append(item)
    return out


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
        entry: dict[str, Any] = {
            "name": env.name,
            "base_url": env.base_url,
            "global_vars": _mask_global_vars(
                dict(env.global_vars or {}),
                mask_secrets=mask_secrets,
            ),
            "default_headers": _mask_sensitive_mapping(
                dict(getattr(env, "default_headers", None) or {}),
                mask_secrets=mask_secrets,
            ),
            "verify_tls": bool(getattr(env, "verify_tls", True)),
            "service_urls": dict(getattr(env, "service_urls", None) or {}),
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
    for idx, item in enumerate(raw_items):
        if not isinstance(item, dict):
            raise PortableYamlError(f"environments[{idx}] must be a mapping object")
        try:
            spec = EnvironmentCreate.model_validate(item)
        except ValidationError as exc:
            raise PortableYamlError(f"environments[{idx}] invalid: {exc}") from exc

        cleaned_secrets = encrypt_secret_dict(
            {
                str(k): str(v)
                for k, v in (spec.secret_vars or {}).items()
                if str(v).strip() not in {"", "***", "****"}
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
        clean_base, clean_services = _validate_env_urls_static(
            base_url=spec.base_url,
            service_urls=dict(spec.service_urls),
            auth_config=auth_dict,
            auth_profiles=auth_profiles_dict,
            helper_hooks=raw_helper_hooks_dict,
        )
        existing = existing_by_name.get(spec.name)
        existing_hooks_map = (
            dict(existing.helper_hooks or {})
            if existing is not None and isinstance(existing.helper_hooks, dict)
            else {}
        )
        encrypted_helper_hooks: dict[str, dict[str, Any]] = {}
        for h_name, h_cfg in raw_helper_hooks_dict.items():
            h_copy = dict(h_cfg)
            prev_h = existing_hooks_map.get(h_name)
            prev_sec = (
                dict(prev_h.get("secret_headers") or {})
                if isinstance(prev_h, dict) and isinstance(prev_h.get("secret_headers"), dict)
                else {}
            )
            next_sec: dict[str, str] = {}
            for hk, hv in (h_copy.get("secret_headers") or {}).items():
                hk_s = str(hk).strip()
                hv_s = "" if hv is None else str(hv)
                if not hk_s:
                    continue
                if hv_s.strip() in {"", "***", "****"}:
                    if hk_s in prev_sec:
                        next_sec[hk_s] = prev_sec[hk_s]
                else:
                    next_sec[hk_s] = encrypt_secret_value(hv_s, force=True)
            h_copy["secret_headers"] = next_sec
            encrypted_helper_hooks[str(h_name)] = h_copy
        if existing is not None:
            existing.base_url = clean_base
            existing.global_vars = dict(spec.global_vars)
            existing.default_headers = dict(spec.default_headers)
            existing.verify_tls = bool(spec.verify_tls)
            existing.service_urls = clean_services
            existing.auth_config = auth_dict
            existing.auth_profiles = auth_profiles_dict
            existing.data_sources = data_sources_dict
            existing.pre_var_presets = pre_var_presets_dict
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
                base_url=clean_base,
                global_vars=dict(spec.global_vars),
                secret_vars=cleaned_secrets,
                default_headers=dict(spec.default_headers),
                verify_tls=bool(spec.verify_tls),
                service_urls=clean_services,
                auth_config=auth_dict,
                auth_profiles=auth_profiles_dict,
                data_sources=data_sources_dict,
                pre_var_presets=pre_var_presets_dict,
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
        if mask_secrets and isinstance(payload.get("request"), dict):
            req_copy = dict(payload["request"])
            if isinstance(req_copy.get("graphql"), dict):
                gql_copy = dict(req_copy["graphql"])
                if isinstance(gql_copy.get("variables"), dict):
                    gql_copy["variables"] = _mask_sensitive_mapping(
                        gql_copy["variables"], mask_secrets=True
                    )
                req_copy["graphql"] = gql_copy
                payload["request"] = req_copy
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
