"""独立 pytest + httpx 测试代码包组装与 ZIP 打包逻辑。"""

from __future__ import annotations

import ast
import io
import json
import re
import zipfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from api_pilot.core.sec.redact import mask_url_userinfo, mask_webhook_url
from api_pilot.models import Environment, TestCase, TestSuite
from api_pilot.services.portable_yaml import (
    _AUTH_META_KEYS,
    _mask_pre_vars_for_export,
    _mask_sensitive_mapping,
)
from api_pilot.services.pytest_export.sanitizer import (
    _IDENT_SANITIZE_RE,
    _case_to_export_dict,
    _collect_secret_keys_from_cases,
    _collect_secret_keys_from_structure,
    _sanitize_headers,
    sanitize_test_func_name,
)
from api_pilot.services.pytest_export.templates import (
    _CONFTEST_PY,
    _HELPERS_PY,
    _HOOKS_PY,
)


def _mask_url_for_export(raw_url: str) -> str:
    masked = mask_url_userinfo(raw_url)
    return masked if isinstance(masked, str) else raw_url


def _expand_suite_cases(db: Session, suite: TestSuite) -> list[TestCase]:
    """按 setup_suite 拓扑展开套件用例列表（防环）。"""
    ordered_ids: list[int] = []
    visited_suites: set[int] = set()

    def _visit(cur: TestSuite) -> None:
        if cur.id in visited_suites:
            return
        visited_suites.add(cur.id)
        if cur.setup_suite_id:
            setup_s = db.get(TestSuite, cur.setup_suite_id)
            if setup_s is not None and setup_s.project_id == cur.project_id:
                _visit(setup_s)
        for cid in cur.case_ids or []:
            if isinstance(cid, int):
                ordered_ids.append(cid)

    _visit(suite)
    if not ordered_ids:
        return []
    found = {
        tc.id: tc
        for tc in db.query(TestCase)
        .filter(TestCase.project_id == suite.project_id, TestCase.id.in_(set(ordered_ids)))
        .all()
    }
    return [found[cid] for cid in ordered_ids if cid in found]


def _build_test_suite_py(func_entries: list[tuple[str, int, bool]]) -> str:
    """生成纯数据驱动测试文件，用户字符串零拼接进 Python 语句/三引号。"""
    lines = [
        '"""由 ApiPilot 导出的独立可执行 pytest 测试脚本（纯数据驱动防注入）。"""',
        "",
        "from __future__ import annotations",
        "",
        "import json",
        "import re",
        "from pathlib import Path",
        "from typing import Any",
        "",
        "import httpx",
        "import pytest",
        "",
        "from helpers import run_case",
        "",
        '_VAR_REF_RE = re.compile(r"\\{\\{\\s*([a-zA-Z_][a-zA-Z0-9_]*)(?:\\.[^}]*)?\\s*\\}\\}")',
        '_PATH_BRACE_RE = re.compile(r"\\{([a-zA-Z_][a-zA-Z0-9_]*)\\}")',
        "",
        "_CASES_BY_ID: dict[int, dict[str, Any]] = {",
        '    int(item["case_id"]): item',
        '    for item in json.loads(',
        '        (Path(__file__).resolve().parent / "cases_data.json").read_text(encoding="utf-8")',
        "    )",
        "}",
        "",
        "",
        "def _collect_ref_vars(case_def: dict[str, Any]) -> set[str]:",
        "    found: set[str] = set()",
        "",
        "    def _walk(node: Any) -> None:",
        "        if isinstance(node, str):",
        "            found.update(_VAR_REF_RE.findall(node))",
        "        elif isinstance(node, dict):",
        "            for v in node.values():",
        "                _walk(v)",
        "        elif isinstance(node, list):",
        "            for item in node:",
        "                _walk(item)",
        "",
        '    req = case_def.get("request") or {}',
        "    _walk(req)",
        '    _walk(case_def.get("assertions") or [])',
        '    _walk(case_def.get("dataset_rows") or [])',
        '    _walk(case_def.get("data_checks") or [])',
        '    for_each_cfg = case_def.get("for_each")',
        "    if isinstance(for_each_cfg, dict):",
        '        items_var = str(for_each_cfg.get("items_var") or "").strip()',
        "        if items_var:",
        "            found.add(items_var)",
        '    skip_if_cfg = case_def.get("skip_if")',
        "    if isinstance(skip_if_cfg, dict):",
        "        _walk(skip_if_cfg)",
        '        raw_left = str(skip_if_cfg.get("left") or "").strip()',
        '        if raw_left and "{{" not in raw_left:',
        "            found.add(raw_left)",
        '    if isinstance(req, dict) and isinstance(req.get("path"), str):',
        '        found.update(_PATH_BRACE_RE.findall(req["path"]))',
        "    return found",
        "",
        "",
        "def _record_failure(",
        "    case_def: dict[str, Any], setup_state: dict[str, Any], ctx: dict[str, Any]",
        ") -> None:",
        '    code = str(case_def.get("case_code") or "").strip()',
        '    phase = str(case_def.get("phase") or "main").lower()',
        '    if phase == "setup" and setup_state["failed_setup"] is None:',
        '        setup_state["failed_setup"] = code or str(case_def.get("name") or "setup")',
        "    if code:",
        '        setup_state["failed_codes"].add(code)',
        '    for rule in case_def.get("extract") or []:',
        "        if isinstance(rule, dict):",
        '            vname = str(rule.get("var_name") or "").strip()',
        "            if vname and vname not in ctx:",
        '                setup_state["missing_vars"].add(vname)',
        '    for dc_rule in case_def.get("data_checks") or []:',
        "        if isinstance(dc_rule, dict):",
        '            for ext in dc_rule.get("extract") or []:',
        "                if isinstance(ext, dict):",
        '                    vname = str(ext.get("var_name") or "").strip()',
        "                    if vname and vname not in ctx:",
        '                        setup_state["missing_vars"].add(vname)',
        "",
    ]
    for func_name, case_id, has_data_checks in func_entries:
        if has_data_checks:
            lines.append("# 注意: 该用例包含只读 data_checks，缺少外部数据源配置时将跳过执行。")
        lines.extend(
            [
                f"def {func_name}(",
                "    http_client: httpx.Client,",
                "    bundle_config: dict[str, Any],",
                "    base_url: str,",
                "    shared_ctx: dict[str, Any],",
                "    get_auth_header: Any,",
                "    setup_state: dict[str, Any],",
                ") -> None:",
                f"    case_def = _CASES_BY_ID[{case_id}]",
                '    phase = str(case_def.get("phase") or "main").lower()',
                '    if phase != "teardown":',
                '        if setup_state["policy"] == "fail_fast" and setup_state["failed_setup"]:',
                '            failed_name = setup_state["failed_setup"]',
                '            pytest.skip(f"Skipped due to setup failure: {failed_name}")',
                "        deps = [",
                "            str(d).strip()",
                '            for d in (case_def.get("depends_on") or [])',
                "            if str(d).strip()",
                "        ]",
                '        bad_deps = [d for d in deps if d in setup_state["failed_codes"]]',
                "        if bad_deps:",
                "            _record_failure(case_def, setup_state, shared_ctx)",
                '            pytest.skip(f"Skipped due to failed dependency: {bad_deps[0]}")',
                "        if (",
                '            setup_state["policy"] == "dependents_only"',
                '            and setup_state["missing_vars"]',
                "        ):",
                '            ref_vars = _collect_ref_vars(case_def)',
                "            miss = sorted(",
                "                v",
                '                for v in (ref_vars & setup_state["missing_vars"])',
                "                if v not in shared_ctx",
                "            )",
                "            if miss:",
                "                _record_failure(case_def, setup_state, shared_ctx)",
                '                pytest.skip(f"Skipped due to missing extracted var: {miss[0]}")',
                '    rows = case_def.get("dataset_rows") or [{}]',
                "    try:",
                '        auth_hdr = get_auth_header(case_def.get("auth_profile"))',
                "        for row in rows:",
                "            local_ctx = (",
                "                {**shared_ctx, **row}",
                "                if isinstance(row, dict)",
                "                else dict(shared_ctx)",
                "            )",
                "            run_case(",
                "                http_client,",
                "                case_def,",
                "                base_url=base_url,",
                '                service_urls=bundle_config.get("service_urls") or {},',
                '                default_headers=bundle_config.get("default_headers") or {},',
                "                ctx=local_ctx,",
                "                auth_header=auth_hdr,",
                "                bundle_config=bundle_config,",
                "            )",
                "            if isinstance(row, dict):",
                "                for k, v in local_ctx.items():",
                "                    if k not in row:",
                "                        shared_ctx[k] = v",
                '                        setup_state["missing_vars"].discard(k)',
                "            else:",
                "                shared_ctx.update(local_ctx)",
                "                for k in local_ctx:",
                '                    setup_state["missing_vars"].discard(k)',
                "    except BaseException as exc:",
                "        if isinstance(exc, pytest.skip.Exception):",
                "            raise",
                "        _record_failure(case_def, setup_state, shared_ctx)",
                "        raise",
                "",
            ]
        )
    source = "\n".join(lines)
    # 强制语法门禁，保证绝无代码注入或损坏语法
    ast.parse(source, filename="test_suite.py")
    return source


_DYNAMIC_FUNCTION_REF_RE = re.compile(r"\$\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\(")
_CRYPTO_DYNAMIC_FUNCTIONS = frozenset(
    {
        "aes_gcm_encrypt",
        "aes_gcm_decrypt",
        "aes_cbc_encrypt",
        "aes_cbc_decrypt",
        "sm4_cbc_encrypt",
        "sm4_cbc_decrypt",
        "rsa_oaep_encrypt",
        "rsa_pss_sign",
        "rsa_pkcs1_sign",
        "hmac_sha1",
        "hmac_sha256",
        "hmac_sha512",
        "hmac_sha256_b64",
        "hmac_sha512_b64",
        # RS/ES JWT 签名运行期依赖 cryptography，需与 PyJWT 一并声明
        "jwt_sign",
    }
)


def _collect_dynamic_function_refs(node: Any, out: set[str]) -> None:
    if isinstance(node, str):
        out.update(_DYNAMIC_FUNCTION_REF_RE.findall(node))
    elif isinstance(node, dict):
        for key, value in node.items():
            if isinstance(key, str):
                out.update(_DYNAMIC_FUNCTION_REF_RE.findall(key))
            _collect_dynamic_function_refs(value, out)
    elif isinstance(node, list):
        for item in node:
            _collect_dynamic_function_refs(item, out)


def _contains_json_schema_assertion(node: Any) -> bool:
    if isinstance(node, dict):
        if node.get("type") == "json_schema":
            return True
        return any(
            _contains_json_schema_assertion(value) for value in node.values()
        )
    if isinstance(node, list):
        return any(_contains_json_schema_assertion(item) for item in node)
    return False


def _contains_websocket_request(exported_cases: list[dict[str, Any]]) -> bool:
    for item in exported_cases:
        req = item.get("request")
        if isinstance(req, dict) and isinstance(req.get("websocket"), dict):
            if req["websocket"]:
                return True
    return False


def _build_requirements_txt(
    exported_cases: list[dict[str, Any]],
    config_payload: dict[str, Any],
) -> str:
    func_names: set[str] = set()
    _collect_dynamic_function_refs(exported_cases, func_names)
    _collect_dynamic_function_refs(config_payload, func_names)
    lines = ["pytest>=8.3.0", "httpx>=0.27.2", "jsonpath-ng>=1.6.1"]
    if _contains_json_schema_assertion(exported_cases):
        lines.append("jsonschema>=4.23.0")
    if func_names & _CRYPTO_DYNAMIC_FUNCTIONS:
        lines.append("cryptography>=42.0.0")
    if "jwt_sign" in func_names:
        lines.append("PyJWT>=2.9.0")
    if _contains_websocket_request(exported_cases):
        lines.append("websockets>=12.0")
    return "\n".join(lines) + "\n"


def export_cases_as_pytest_zip(
    db: Session,
    cases: Sequence[TestCase],
    *,
    env: Environment | None = None,
    bundle_name: str = "apipilot_pytest_bundle",
    cases_dir: Path | None = None,
    setup_failure_policy: str = "fail_fast",
    persist_cookies: bool = False,
) -> tuple[bytes, str]:
    """将测试用例列表打包为自包含可执行 pytest + httpx ZIP 字节流。"""
    registry_secret_keys: set[str] = set()
    exported_cases = [
        _case_to_export_dict(
            tc,
            db,
            cases_dir=cases_dir,
            secret_keys=registry_secret_keys,
        )
        for tc in cases
    ]

    # 校验 hooks.py、helpers.py 与 conftest.py 自身语法
    ast.parse(_HOOKS_PY, filename="hooks.py")
    ast.parse(_HELPERS_PY, filename="helpers.py")
    ast.parse(_CONFTEST_PY, filename="conftest.py")

    used_names: set[str] = set()
    func_entries: list[tuple[str, int, bool]] = []
    for item in exported_cases:
        fn_name = sanitize_test_func_name(
            str(item.get("case_code") or "case"),
            int(item["case_id"]),
            used_names,
        )
        func_entries.append((fn_name, int(item["case_id"]), bool(item.get("data_checks"))))

    test_suite_py = _build_test_suite_py(func_entries)

    exported_presets: dict[str, Any] = {}
    if env is not None and isinstance(getattr(env, "pre_var_presets", None), dict):
        for p_name, p_cfg in env.pre_var_presets.items():
            if isinstance(p_cfg, dict):
                p_copy = dict(p_cfg)
                p_copy["steps"] = _mask_pre_vars_for_export(
                    p_cfg.get("steps"), mask_secrets=True
                )
                exported_presets[str(p_name)] = p_copy

    exported_helper_hooks: dict[str, Any] = {}
    helper_secret_env_keys: set[str] = set()
    if env is not None and isinstance(getattr(env, "helper_hooks", None), dict):
        for h_name, h_cfg in env.helper_hooks.items():
            if not isinstance(h_cfg, dict):
                continue
            h_copy = {k: v for k, v in h_cfg.items() if k != "secret_headers"}
            if isinstance(h_copy.get("url"), str):
                h_copy["url"] = mask_webhook_url(h_copy["url"])
            h_copy["headers"] = _sanitize_headers(
                h_copy.get("headers") or {},
                secret_keys=registry_secret_keys,
            )
            raw_sec_hdrs = h_cfg.get("secret_headers")
            if isinstance(raw_sec_hdrs, dict) and raw_sec_hdrs:
                placeholder_sec_hdrs: dict[str, str] = {}
                for hk in raw_sec_hdrs:
                    env_key = _IDENT_SANITIZE_RE.sub(
                        "_", f"HELPER_{h_name}_{hk}"
                    ).upper()
                    helper_secret_env_keys.add(env_key)
                    placeholder_sec_hdrs[str(hk)] = f"{{{{{env_key}}}}}"
                h_copy["secret_headers"] = placeholder_sec_hdrs
            exported_helper_hooks[str(h_name)] = h_copy

    exported_global_vars = (
        _mask_sensitive_mapping(dict(env.global_vars or {}), mask_secrets=True)
        if env is not None
        else {}
    )
    exported_service_urls = (
        {
            str(alias): _mask_url_for_export(str(url))
            for alias, url in dict(getattr(env, "service_urls", None) or {}).items()
        }
        if env is not None
        else {}
    )
    exported_default_headers = (
        _sanitize_headers(
            getattr(env, "default_headers", None) or {},
            secret_keys=registry_secret_keys,
        )
        if env is not None
        else {}
    )
    config_secret_keys = _collect_secret_keys_from_structure(
        {
            "default_headers": exported_default_headers,
            "service_urls": exported_service_urls,
            "global_vars": exported_global_vars,
        }
    )
    base_secret_keys = _collect_secret_keys_from_cases(exported_cases, env)
    all_secret_keys = sorted(
        set(base_secret_keys)
        | registry_secret_keys
        | set(config_secret_keys)
        | helper_secret_env_keys
    )

    config_payload: dict[str, Any] = {
        "base_url": (
            _mask_url_for_export(env.base_url) if env is not None else ""
        ),
        "verify_tls": bool(env.verify_tls) if env is not None else True,
        "global_vars": exported_global_vars,
        "secret_keys": all_secret_keys,
        "service_urls": exported_service_urls,
        "default_headers": exported_default_headers,
        "auth_config": (
            _mask_sensitive_mapping(
                getattr(env, "auth_config", None),
                mask_secrets=True,
                exempt_keys=_AUTH_META_KEYS,
            )
            if env is not None and getattr(env, "auth_config", None) is not None
            else None
        ),
        "auth_profiles": (
            {
                str(k): _mask_sensitive_mapping(
                    v,
                    mask_secrets=True,
                    exempt_keys=_AUTH_META_KEYS,
                )
                for k, v in dict(getattr(env, "auth_profiles", None) or {}).items()
            }
            if env is not None
            else {}
        ),
        "pre_var_presets": exported_presets,
        "helper_hooks": exported_helper_hooks,
        "setup_failure_policy": (
            setup_failure_policy
            if setup_failure_policy in {"fail_fast", "dependents_only"}
            else "fail_fast"
        ),
        "persist_cookies": bool(persist_cookies),
    }

    env_example_lines = [
        "# 将此文件复制为 .env 并填入真实凭证（本文件不包含任何明文密钥）",
        "API_BASE_URL="
        + (
            _mask_url_for_export(env.base_url)
            if env is not None
            else "http://127.0.0.1:8001"
        ),
    ]
    for key in all_secret_keys:
        env_example_lines.append(f"{key}=")

    requirements_txt = _build_requirements_txt(exported_cases, config_payload)
    readme_md = (
        f"# {bundle_name}\n\n"
        "由 ApiPilot 导出的独立可执行 `pytest + httpx` 测试包（纯数据驱动，防代码注入）。\n\n"
        "## 快速运行\n"
        "```bash\n"
        "pip install -r requirements.txt\n"
        "cp .env.example .env  # 按需填写密钥与目标地址\n"
        "pytest -v\n"
        "```\n\n"
        "## 本地扩展钩子（`hooks.py` 代码逃生舱）\n"
        "- `register_custom_functions()`：注册自定义 `{{$func(...)}}` 签名/算法函数；\n"
        "- `before_case(case_def, ctx, config)`：单条用例前置变量计算与本地造数；\n"
        "- `before_request(request_kwargs, case_def, ctx)`：最终发包前加密/签名注入；\n"
        "- `after_response(response, case_def, ctx)`：响应后解密/验签钩子。\n\n"
        "## 能力边界说明\n"
        "- 自包含支持：`pre_vars` / `pre_var_presets` / `helper_hooks`、`auth_config` / "
        "`auth_profiles`、`service_urls`、`skip_if`、`for_each`、`poll_until`、`retry`、"
        "`repeat`、多来源变量提取、核心断言及常用纯函数。\n"
        "- 含 `data_checks`（SQL/Redis）的用例在缺少外部数据源配置时将显式 `pytest.skip`。\n"
        "- 依赖平台扩展加密函数（SM3/SM4/RSA/JWT 等）的用例可在 `hooks.py` 中注册实现。\n"
    )

    safe_bundle = _IDENT_SANITIZE_RE.sub("_", bundle_name).strip("_") or "apipilot_pytest_bundle"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("hooks.py", _HOOKS_PY)
        zf.writestr("helpers.py", _HELPERS_PY)
        zf.writestr("conftest.py", _CONFTEST_PY)
        zf.writestr("test_suite.py", test_suite_py)
        zf.writestr("cases_data.json", json.dumps(exported_cases, ensure_ascii=False, indent=2))
        zf.writestr("config.json", json.dumps(config_payload, ensure_ascii=False, indent=2))
        zf.writestr("requirements.txt", requirements_txt)
        zf.writestr(".env.example", "\n".join(env_example_lines) + "\n")
        zf.writestr("README.md", readme_md)

    return buf.getvalue(), f"{safe_bundle}.zip"


def export_suite_as_pytest_zip(
    db: Session,
    suite: TestSuite,
    *,
    env: Environment | None = None,
    cases_dir: Path | None = None,
) -> tuple[bytes, str]:
    """按 setup_suite 拓扑展开套件并导出为独立 pytest ZIP 包。"""
    cases = _expand_suite_cases(db, suite)
    return export_cases_as_pytest_zip(
        db,
        cases,
        env=env,
        bundle_name=f"suite_{suite.id}_{suite.name[:32]}",
        cases_dir=cases_dir,
        setup_failure_policy=(
            getattr(suite, "setup_failure_policy", "fail_fast") or "fail_fast"
        ),
        persist_cookies=bool(getattr(suite, "persist_cookies", False)),
    )
