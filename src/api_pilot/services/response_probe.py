"""生成前隔离实测响应探测服务：提取响应 JSON 骨架、脱敏样例与契约一致性证据。

设计原则：
- 默认仅探测幂等只读方法（GET / HEAD / OPTIONS）；写方法需显式开启 allow_unsafe=True；
- 全部探测请求打包进同一个受控隔离子进程执行，共享 SSRF / 主机白名单 / 响应体上限；
- 响应样例经键名敏感模式 + 环境密钥原值双重脱敏并截断，绝不向外部 LLM 泄露真实凭证；
- 探测失败或环境不可达时优雅降级，不阻断 AI 生成主流程。
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

import jsonschema

from api_pilot.core.config import Settings, get_settings
from api_pilot.engine.extractor import (
    _resolve_json_schema_for_assertion,
    find_unresolved_placeholders,
    render_request_spec,
)
from api_pilot.models import ApiEndpoint, Environment
from api_pilot.services.ai_gen.auth_posture import (
    resolve_profile_managed_auth_headers,
    strip_managed_auth_placeholders,
)
from api_pilot.services.coverage_planner import build_baseline_request
from api_pilot.services.isolated_executor import (
    build_env_execution_payload,
    run_isolated_executor,
)

logger = logging.getLogger(__name__)

SAFE_PROBE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
MAX_PROBE_ENDPOINTS = 10
MAX_SKELETON_DEPTH = 6
MAX_SKELETON_PATHS = 200
MAX_EXCERPT_CHARS = 1500
_PROBE_REQUEST_TIMEOUT_MS = 10_000

_SENSITIVE_KEY_RE = re.compile(
    r"(token|password|passwd|secret|api[_-]?key|authorization|cookie|credential|"
    r"private[_-]?key|access[_-]?key|session[_-]?id|refresh[_-]?token|jwt)",
    re.IGNORECASE,
)
_IDENT_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_BRACKET_INDEX_RE = re.compile(r"\[\s*\d+\s*\]")
_BRACKET_QUOTED_KEY_RE = re.compile(r"""\[\s*['"]([^'"]+)['"]\s*\]""")

ProbeStatus = Literal["ok", "skipped", "error"]


@dataclass(slots=True)
class ProbeObservation:
    """单个接口实测响应探测的精简结构化观测结论。"""

    endpoint_id: int
    method: str
    path: str
    status: ProbeStatus
    reason: str | None = None
    status_code: int | None = None
    skeleton: dict[str, str] = field(default_factory=dict)
    unknown_prefixes: list[str] = field(default_factory=list)
    excerpt: str = ""
    schema_conformance: bool | None = None

    def to_summary_dict(self) -> dict[str, Any]:
        """序列化为面向 API 响应与前端展示的摘要字典。"""
        return {
            "endpoint_id": self.endpoint_id,
            "method": self.method,
            "path": self.path,
            "status": self.status,
            "reason": self.reason,
            "status_code": self.status_code,
            "skeleton_keys_count": len(self.skeleton),
            "schema_conformance": self.schema_conformance,
        }


def normalize_jsonpath_for_comparison(path: str) -> str:
    """将 JSONPath 归一化为标准比对形态（[0] -> [*]，['key'] -> .key）。"""
    cleaned = (path or "").strip()
    if not cleaned:
        return ""
    if not cleaned.startswith("$"):
        cleaned = "$." + cleaned.lstrip(".")
    normalized = _BRACKET_INDEX_RE.sub("[*]", cleaned)
    normalized = _BRACKET_QUOTED_KEY_RE.sub(
        lambda m: f".{m.group(1)}" if _IDENT_KEY_RE.match(m.group(1)) else m.group(0),
        normalized,
    )
    return normalized


def _format_child_path(prefix: str, key: str) -> str:
    if _IDENT_KEY_RE.match(key):
        return f"{prefix}.{key}"
    escaped = key.replace("'", "\\'")
    return f"{prefix}['{escaped}']"


def extract_json_skeleton(
    data: Any,
    *,
    max_depth: int = MAX_SKELETON_DEPTH,
    max_paths: int = MAX_SKELETON_PATHS,
) -> tuple[dict[str, str], list[str]]:
    """递归抽取 JSON 响应的路径-类型骨架，同时标记无法完全展开的前缀节点。"""
    skeleton: dict[str, str] = {}
    unknown_prefixes: list[str] = []

    def _add_unknown(prefix: str) -> None:
        norm = normalize_jsonpath_for_comparison(prefix)
        if norm and norm not in unknown_prefixes:
            unknown_prefixes.append(norm)

    def _walk(node: Any, prefix: str, depth: int) -> None:
        if len(skeleton) >= max_paths:
            _add_unknown(prefix)
            return

        if node is None:
            skeleton[prefix] = "null"
            # 运行期当前为 null 的字段在非空时可能是子对象，保留其子路径以免误删
            _add_unknown(prefix)
            return
        if isinstance(node, bool):
            skeleton[prefix] = "boolean"
            return
        if isinstance(node, int):
            skeleton[prefix] = "integer"
            return
        if isinstance(node, float):
            skeleton[prefix] = "number"
            return
        if isinstance(node, str):
            skeleton[prefix] = "string"
            return

        if isinstance(node, list):
            skeleton[prefix] = "array"
            if not node:
                _add_unknown(prefix)
                _add_unknown(f"{prefix}[*]")
                return
            if depth >= max_depth:
                _add_unknown(prefix)
                _add_unknown(f"{prefix}[*]")
                return
            item_prefix = f"{prefix}[*]"
            # 抽样前 3 个元素合并可选字段骨架，降低单个元素缺省字段的偏差
            for elem in node[:3]:
                _walk(elem, item_prefix, depth + 1)
            return

        if isinstance(node, dict):
            skeleton[prefix] = "object"
            if not node:
                _add_unknown(prefix)
                return
            if depth >= max_depth:
                _add_unknown(prefix)
                return
            for key in sorted(node.keys(), key=lambda k: str(k)):
                if len(skeleton) >= max_paths:
                    _add_unknown(prefix)
                    break
                child_prefix = _format_child_path(prefix, str(key))
                _walk(node[key], child_prefix, depth + 1)
            return

        skeleton[prefix] = type(node).__name__

    _walk(data, "$", 0)
    return skeleton, unknown_prefixes


def extract_schema_jsonpaths(
    schema: dict[str, Any] | None,
    *,
    max_depth: int = MAX_SKELETON_DEPTH,
    max_paths: int = MAX_SKELETON_PATHS,
) -> tuple[set[str], set[str]]:
    """从 OpenAPI/JSON Schema 提取声明的合法 JSONPath 路径集合与自由结构前缀。"""
    paths: set[str] = set()
    open_prefixes: set[str] = set()
    if not isinstance(schema, dict) or not schema:
        return paths, open_prefixes

    def _walk_schema(node: Any, prefix: str, depth: int) -> None:
        if not isinstance(node, dict) or len(paths) >= max_paths:
            if len(paths) >= max_paths:
                open_prefixes.add(normalize_jsonpath_for_comparison(prefix))
            return

        norm_prefix = normalize_jsonpath_for_comparison(prefix)
        paths.add(norm_prefix)

        if depth >= max_depth:
            open_prefixes.add(norm_prefix)
            return

        for comb in ("allOf", "anyOf", "oneOf"):
            sub_list = node.get(comb)
            if isinstance(sub_list, list):
                for sub in sub_list:
                    _walk_schema(sub, prefix, depth)

        props = node.get("properties")
        if isinstance(props, dict) and props:
            for key, sub_schema in props.items():
                child_prefix = _format_child_path(prefix, str(key))
                _walk_schema(sub_schema, child_prefix, depth + 1)
        elif node.get("type") == "object" or node.get("additionalProperties"):
            # 未声明 properties 的自由对象允许其任意子路径
            open_prefixes.add(norm_prefix)

        items = node.get("items")
        if isinstance(items, dict):
            _walk_schema(items, f"{prefix}[*]", depth + 1)
        elif node.get("type") == "array":
            open_prefixes.add(f"{norm_prefix}[*]")

    _walk_schema(schema, "$", 0)
    return paths, open_prefixes


def _infer_schema_node_type(node: dict[str, Any]) -> str | None:
    """从单个 OpenAPI/JSON Schema 节点推断主数据类型（过滤 null 联合）。"""
    raw_type = node.get("type")
    if isinstance(raw_type, str) and raw_type.strip():
        return raw_type.strip().lower()
    if isinstance(raw_type, list):
        for item in raw_type:
            if isinstance(item, str) and item.strip().lower() != "null":
                return item.strip().lower()
    raw_enum = node.get("enum")
    if isinstance(raw_enum, list) and raw_enum:
        for sample in raw_enum:
            if sample is None:
                continue
            if isinstance(sample, bool):
                return "boolean"
            if isinstance(sample, int):
                return "integer"
            if isinstance(sample, float):
                return "number"
            if isinstance(sample, str):
                return "string"
            if isinstance(sample, list):
                return "array"
            if isinstance(sample, dict):
                return "object"
    if isinstance(node.get("properties"), dict) and node["properties"]:
        return "object"
    if isinstance(node.get("items"), dict):
        return "array"
    return None


def resolve_schema_jsonpath_types(
    schema: dict[str, Any] | None,
    *,
    max_depth: int = MAX_SKELETON_DEPTH,
    max_paths: int = MAX_SKELETON_PATHS,
) -> dict[str, str]:
    """从 OpenAPI/JSON Schema 提取归一化 JSONPath 路径到主数据类型的映射。"""
    types_by_path: dict[str, str] = {}
    if not isinstance(schema, dict) or not schema:
        return types_by_path

    def _walk(node: Any, prefix: str, depth: int) -> None:
        if not isinstance(node, dict) or len(types_by_path) >= max_paths:
            return
        norm_prefix = normalize_jsonpath_for_comparison(prefix)
        inferred = _infer_schema_node_type(node)
        if inferred and (norm_prefix not in types_by_path or types_by_path[norm_prefix] == "null"):
            types_by_path[norm_prefix] = inferred
        if depth >= max_depth:
            return
        for comb in ("allOf", "anyOf", "oneOf"):
            sub_list = node.get(comb)
            if isinstance(sub_list, list):
                for sub in sub_list:
                    _walk(sub, prefix, depth)
        props = node.get("properties")
        if isinstance(props, dict) and props:
            for key, sub_schema in props.items():
                _walk(sub_schema, _format_child_path(prefix, str(key)), depth + 1)
        items = node.get("items")
        if isinstance(items, dict):
            _walk(items, f"{prefix}[*]", depth + 1)

    _walk(schema, "$", 0)
    return types_by_path


def redact_probe_data(
    data: Any,
    *,
    sensitive_values: Sequence[str] = (),
) -> Any:
    """对探测响应执行键名敏感脱敏与环境密钥原值擦除。"""
    secret_literals = [s for s in sensitive_values if isinstance(s, str) and len(s) >= 4]

    def _redact_text(text: str) -> str:
        masked = text
        for literal in secret_literals:
            if literal in masked:
                masked = masked.replace(literal, "***")
        return masked

    def _walk(node: Any) -> Any:
        if isinstance(node, dict):
            redacted: dict[str, Any] = {}
            for key, val in node.items():
                key_str = str(key)
                if _SENSITIVE_KEY_RE.search(key_str) and not isinstance(val, (dict, list)):
                    redacted[key_str] = "***"
                else:
                    redacted[key_str] = _walk(val)
            return redacted
        if isinstance(node, list):
            # 样例仅保留前 3 个元素，防止超长列表挤占 Prompt 空间
            return [_walk(item) for item in node[:3]]
        if isinstance(node, str):
            text = _redact_text(node)
            return text[:300] + "…" if len(text) > 300 else text
        return node

    return _walk(data)


def _check_response_schema_conformance(
    response_json: Any,
    status_code: int,
    endpoint_response_schema: dict[str, Any] | None,
) -> bool | None:
    """校验 2xx 实测响应是否符合接口契约声明的 JSON Schema（无契约返回 None）。"""
    if not (200 <= status_code < 300) or response_json is None:
        return None
    schema, err = _resolve_json_schema_for_assertion(None, status_code, endpoint_response_schema)
    if err is not None or not isinstance(schema, dict) or not schema:
        return None
    try:
        jsonschema.validate(instance=response_json, schema=schema)
        return True
    except (jsonschema.ValidationError, jsonschema.SchemaError):
        return False


def _baseline_to_probe_request(baseline: dict[str, Any]) -> dict[str, Any]:
    """将 build_baseline_request 结构转换为执行器 RequestSpec 字典。"""
    req: dict[str, Any] = {
        "method": baseline["method"],
        "path": baseline["path"],
        "headers": dict(baseline.get("headers") or {}),
        "cookies": dict(baseline.get("cookies") or {}),
        "query": dict(baseline.get("query") or {}),
        "timeout_ms": _PROBE_REQUEST_TIMEOUT_MS,
    }
    body_kind = baseline.get("body_kind")
    body_payload = baseline.get("body_payload")
    if body_payload is not None:
        if body_kind == "form" and isinstance(body_payload, dict):
            req["form_body"] = body_payload
        elif body_kind == "multipart" and isinstance(body_payload, dict):
            req["multipart_body"] = body_payload
        elif body_kind == "raw" and isinstance(body_payload, str):
            req["raw_body"] = body_payload
        else:
            req["json_body"] = body_payload
    return req


async def probe_endpoints(
    endpoints: Sequence[ApiEndpoint],
    env: Environment,
    *,
    allow_unsafe: bool = False,
    settings: Settings | None = None,
    max_endpoints: int = MAX_PROBE_ENDPOINTS,
    timeout_seconds: float = 60.0,
    endpoint_auth_profiles: dict[int, str] | None = None,
) -> dict[int, ProbeObservation]:
    """对一组接口在目标环境执行隔离基线探测，返回 endpoint_id -> ProbeObservation。"""
    active_settings = settings or get_settings()
    observations: dict[int, ProbeObservation] = {}
    probe_cases: list[dict[str, Any]] = []
    ep_by_id: dict[int, ApiEndpoint] = {}

    effective_vars = dict(env.effective_global_vars)
    service_urls = getattr(env, "service_urls", None) or {}
    if isinstance(service_urls, dict) and service_urls:
        effective_vars.setdefault("service_urls", dict(service_urls))
    runtime_auth_vars: set[str] = set()
    auth_cfg = getattr(env, "auth_config", None)
    if isinstance(auth_cfg, dict) and auth_cfg.get("type"):
        export_var = str(auth_cfg.get("export_var") or "access_token").strip()
        if export_var:
            runtime_auth_vars.add(export_var)
    auth_profiles_map = getattr(env, "auth_profiles", None)
    if isinstance(auth_profiles_map, dict):
        for prof_cfg in auth_profiles_map.values():
            if isinstance(prof_cfg, dict) and prof_cfg.get("type"):
                ev = str(prof_cfg.get("export_var") or "access_token").strip()
                if ev:
                    runtime_auth_vars.add(ev)
    sensitive_values = [v for v in env.decrypted_secret_vars.values() if v]

    for idx, ep in enumerate(endpoints):
        ep_by_id[ep.id] = ep
        method = ep.method.upper()
        ep_profile = (endpoint_auth_profiles or {}).get(ep.id)
        managed_auth_headers = resolve_profile_managed_auth_headers(env, ep_profile)
        if idx >= max_endpoints:
            observations[ep.id] = ProbeObservation(
                endpoint_id=ep.id,
                method=method,
                path=ep.path,
                status="skipped",
                reason=f"超出单次最多探测 {max_endpoints} 个接口上限",
            )
            continue

        if method not in SAFE_PROBE_METHODS and not allow_unsafe:
            observations[ep.id] = ProbeObservation(
                endpoint_id=ep.id,
                method=method,
                path=ep.path,
                status="skipped",
                reason="非只读方法默认不探测（需显式开启允许探测写操作）",
            )
            continue

        baseline = build_baseline_request(ep)
        effective_strip_headers = set(managed_auth_headers)
        if ep_profile and str(ep_profile).strip().lower() != "none":
            prof_cfg = (
                auth_profiles_map.get(ep_profile)
                if isinstance(auth_profiles_map, dict)
                else None
            )
            if isinstance(prof_cfg, dict) and str(prof_cfg.get("type") or "").strip():
                # 命名槽位已接管鉴权时，一并剥离基线从 OpenAPI security 合成的默认占位符头
                effective_strip_headers.update({"authorization", "x-api-key"})
        if effective_strip_headers and isinstance(baseline.get("headers"), dict):
            baseline["headers"] = strip_managed_auth_placeholders(
                baseline["headers"], effective_strip_headers
            )
        probe_req = _baseline_to_probe_request(baseline)
        # 预渲染检查是否存在未解析占位符（运行期由 auth_config 产出的 export_var 不算缺失）
        try:
            rendered = render_request_spec(probe_req, global_vars=effective_vars)
            unresolved = [
                tok
                for tok in find_unresolved_placeholders(rendered)
                if tok not in runtime_auth_vars
            ]
        except Exception as exc:
            observations[ep.id] = ProbeObservation(
                endpoint_id=ep.id,
                method=method,
                path=ep.path,
                status="skipped",
                reason=f"基线请求渲染失败: {exc}",
            )
            continue

        if unresolved:
            observations[ep.id] = ProbeObservation(
                endpoint_id=ep.id,
                method=method,
                path=ep.path,
                status="skipped",
                reason=f"环境缺少必要变量: {', '.join(unresolved)}",
            )
            continue

        probe_case: dict[str, Any] = {
            "case_id": ep.id,
            "case_code": f"PROBE_EP_{ep.id}",
            "name": f"Probe {method} {ep.path}",
            "case_type": "positive",
            "phase": "main",
            "request": probe_req,
            "extract": [],
            "assertions": [],
        }
        if ep_profile:
            probe_case["auth_profile"] = ep_profile
        probe_cases.append(probe_case)

    if not probe_cases:
        return observations

    payload, _secret_keys = build_env_execution_payload(
        env,
        probe_cases,
        settings=active_settings,
        run_id=0,
    )
    try:
        exec_result = await run_isolated_executor(payload, timeout_seconds=timeout_seconds)
    except Exception as exc:
        logger.warning("Isolated response probe failed: %s", exc)
        for case_item in probe_cases:
            eid = int(case_item["case_id"])
            ep = ep_by_id[eid]
            observations[eid] = ProbeObservation(
                endpoint_id=eid,
                method=ep.method.upper(),
                path=ep.path,
                status="error",
                reason=f"隔离探测子进程异常: {str(exc)[:240]}",
            )
        return observations

    results_by_ep = {
        int(item["case_id"]): item
        for item in (exec_result.get("case_results") or [])
        if item.get("case_id") is not None
    }
    for case_item in probe_cases:
        eid = int(case_item["case_id"])
        ep = ep_by_id[eid]
        res = results_by_ep.get(eid)
        if not res:
            observations[eid] = ProbeObservation(
                endpoint_id=eid,
                method=ep.method.upper(),
                path=ep.path,
                status="error",
                reason="探测执行器未返回结果",
            )
            continue

        actual_resp = res.get("actual_response") or {}
        status_code = actual_resp.get("status_code")
        if not isinstance(status_code, int):
            observations[eid] = ProbeObservation(
                endpoint_id=eid,
                method=ep.method.upper(),
                path=ep.path,
                status="error",
                reason=str(res.get("error_msg") or "目标服务无有效 HTTP 响应")[:240],
            )
            continue

        resp_json = actual_resp.get("json")
        if resp_json is not None:
            skeleton, unknown_prefixes = extract_json_skeleton(resp_json)
            redacted = redact_probe_data(resp_json, sensitive_values=sensitive_values)
            excerpt_raw = json.dumps(redacted, ensure_ascii=False, indent=2)
            excerpt = (
                excerpt_raw[:MAX_EXCERPT_CHARS] + "\n...(truncated)"
                if len(excerpt_raw) > MAX_EXCERPT_CHARS
                else excerpt_raw
            )
            conformance = _check_response_schema_conformance(
                resp_json,
                status_code,
                ep.response_schema,
            )
        else:
            skeleton = {}
            unknown_prefixes = []
            raw_text = str(actual_resp.get("text") or "")
            for secret_val in sensitive_values:
                if len(secret_val) >= 4 and secret_val in raw_text:
                    raw_text = raw_text.replace(secret_val, "***")
            excerpt = raw_text[:MAX_EXCERPT_CHARS]
            conformance = None

        observations[eid] = ProbeObservation(
            endpoint_id=eid,
            method=ep.method.upper(),
            path=ep.path,
            status="ok",
            status_code=status_code,
            skeleton=skeleton,
            unknown_prefixes=unknown_prefixes,
            excerpt=excerpt,
            schema_conformance=conformance,
        )

    return observations


def format_probe_observation_for_prompt(obs: ProbeObservation | None) -> str | None:
    """将单接口实测探测观测格式化为 Prompt 上下文片段。"""
    if obs is None or obs.status != "ok" or obs.status_code is None:
        return None
    lines = [
        f"Observed Live Response (from target environment, HTTP {obs.status_code}):",
    ]
    if obs.schema_conformance is True:
        lines.append("- Schema Conformance: MATCHES declared OpenAPI response_schema.")
    elif obs.schema_conformance is False:
        lines.append(
            "- Schema Conformance: DIFFERS from declared OpenAPI response_schema "
            "(prefer observed JSON paths below to avoid hallucinated assertions)."
        )
    if obs.skeleton:
        preview_items = list(obs.skeleton.items())[:80]
        skeleton_json = json.dumps(dict(preview_items), ensure_ascii=False)
        lines.append(f"- Observed JSON Skeleton Paths: {skeleton_json}")
    if obs.excerpt:
        excerpt_short = obs.excerpt[:1000]
        lines.append(f"- Redacted Response Excerpt:\n{excerpt_short}")
    return "\n".join(lines)


__all__ = [
    "MAX_EXCERPT_CHARS",
    "MAX_PROBE_ENDPOINTS",
    "MAX_SKELETON_DEPTH",
    "MAX_SKELETON_PATHS",
    "SAFE_PROBE_METHODS",
    "ProbeObservation",
    "ProbeStatus",
    "extract_json_skeleton",
    "extract_schema_jsonpaths",
    "format_probe_observation_for_prompt",
    "normalize_jsonpath_for_comparison",
    "probe_endpoints",
    "redact_probe_data",
    "resolve_schema_jsonpath_types",
]
