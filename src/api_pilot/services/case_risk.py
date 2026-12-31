"""高危破坏性写操作识别单一事实源（纯函数叶子模块 + 批量 DB 上下文辅助）。

设计意图：
- 在 AI 生成卫生检查（H17）、用例列表/详情展示（TestCaseRead）、人工批量/单条审批
  （409 Conflict 阻断）与试跑自动转正（finalize）之间共享同一套确定性判定规则；
- 仅识别可能污染基准账号、篡改权限或删除种子数据的写操作（R1/R2/R3），
  绝不因常规业务负向预期（400/422）误豁免 R1/R2；
- 对含 `{{req_path}}` 与 `data_file` 的 DDT 用例同时支持纯内存路径信号兜底与
  DB `ApiEndpoint.path` / `ProjectDataFile.rows_json` 采样，杜绝矩阵漏检。
"""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import parse_qsl, urlsplit

if TYPE_CHECKING:
    from sqlalchemy.orm import Session

    from api_pilot.models import TestCase

RiskLevel = Literal["none", "high"]

# 与 engine/case_helpers.py:_MAX_DDT_ROWS 执行上限对齐，消除 31~1000 行 DDT 绕过盲区
_MAX_DDT_SAMPLE_ROWS = 1000
_READ_ONLY_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

_NAME_PATH_PREFIX_RE = re.compile(
    r"^\s*(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/[a-zA-Z0-9_{}./-]+)",
    re.IGNORECASE,
)
_AUTH_LIFECYCLE_EXCLUDE_RE = re.compile(
    r"/(?:log[_-]?in|sign[_-]?in|sign[_-]?up|register|logout)(?:/|$)"
    r"|/(?:oauth|auth)/token(?:/|$)|/token/refresh(?:/|$)",
    re.IGNORECASE,
)
# 登录与令牌签发/刷新端点（不含 register，因为 POST /register 可用于自建临时用户后自删）
_LOGIN_OR_TOKEN_POST_RE = re.compile(
    r"/(?:log[_-]?in|sign[_-]?in|logout)(?:/|$)"
    r"|/(?:oauth|auth)/token(?:/|$)|/token/refresh(?:/|$)",
    re.IGNORECASE,
)
_CREDENTIAL_PATH_RE = re.compile(
    r"/(?:password|passwd|change[-_]?password|reset[-_]?password|update[-_]?password|"
    r"credentials?|rotate[-_]?key|secret|tokens?)(?:/|$)",
    re.IGNORECASE,
)
_CREDENTIAL_FILE_RE = re.compile(
    r"(?:password|passwd|reset[-_]?pwd|change[-_]?pwd|credential|rotate[-_]?key)",
    re.IGNORECASE,
)
_CREDENTIAL_BODY_KEYS = frozenset(
    {
        "password",
        "new_password",
        "newpassword",
        "passwd",
        "confirm_password",
        "confirmpassword",
    }
)
_ACCOUNT_PATH_RE = re.compile(
    r"/(?:users?|accounts?|members?|staff)(?:/|$)"
    r"|/(?:admins?)(?:/[^/?]+)?$"
    r"|/(?:admins?)(?:/[^/?]+)*/(?:role|roles|permission|permissions|ban|unban|"
    r"disable|enable|enabled|deactivate|activate|lock|unlock|suspend|grant|revoke|"
    r"status|state)(?:/|$)",
    re.IGNORECASE,
)
_ACCOUNT_ACTION_PATH_RE = re.compile(
    r"/(?:ban|unban|disable|enable|enabled|deactivate|activate|lock|unlock|suspend|"
    r"role|roles|permission|permissions|grant|revoke|status|state)(?:/|$)",
    re.IGNORECASE,
)
_ACCOUNT_FILE_RE = re.compile(
    r"(?:delete[-_]?user|users?|accounts?|members?|staff|admin[-_]?users?)",
    re.IGNORECASE,
)
_ACCOUNT_MUTATION_BODY_KEYS = frozenset(
    {
        "role",
        "roles",
        "is_admin",
        "isadmin",
        "is_superadmin",
        "issuperadmin",
        "is_active",
        "isactive",
        "enabled",
        "disabled",
        "permissions",
    }
)
_BULK_DESTRUCTIVE_PATH_RE = re.compile(
    r"/(?:all|clear|purge|truncate|reset|batch[-_]?delete|bulk[-_]?delete)(?:/|$)",
    re.IGNORECASE,
)
_AUTH_HEADER_KEY_RE = re.compile(
    r"^(authorization|x-api-key|api[-_]?key|x-auth-token|x-access-token|x-admin-token)$",
    re.IGNORECASE,
)
_FAKE_TOKEN_VALUE_RE = re.compile(
    r"(invalid|expired|fake|tampered|wrong|bad_token|dummy)",
    re.IGNORECASE,
)
_TEMPLATE_VAR_RE = re.compile(r"\{\{\s*([a-zA-Z_][a-zA-Z0-9_]*)(?:\.[^}]*)?\s*\}\}")
_STATIC_INT_SEGMENT_RE = re.compile(r"^-?\d+$")
_STATIC_UUID_SEGMENT_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_ZERO_UUID = "00000000-0000-0000-0000-000000000000"
_INVALID_ID_UPPER_SENTINEL = 99_999_999
_INVALID_ID_SEGMENT_RE = re.compile(
    r"^(?:invalid|nonexistent|not[_-]?found|missing|unknown|dummy|fake|bad|abc)",
    re.IGNORECASE,
)
_SEED_VAR_PREFIX_RE = re.compile(r"^(?:seed|existing|default|base|fixture)_", re.IGNORECASE)
_DYNAMIC_FUNC_PREFIX_RE = re.compile(r"^\$[a-zA-Z_]")


@dataclass(slots=True)
class CaseRiskAssessment:
    """高危写操作判定结果。"""

    risk_level: RiskLevel = "none"
    risk_reasons: list[str] = field(default_factory=list)
    matched_rules: list[str] = field(default_factory=list)


def _get_attr_or_key(obj: Any, *names: str, default: Any = None) -> Any:
    for name in names:
        if isinstance(obj, Mapping):
            if name in obj:
                return obj[name]
        elif hasattr(obj, name):
            val = getattr(obj, name)
            if val is not None:
                return val
    return default


def _to_mapping(value: Any) -> Mapping[str, Any]:
    if isinstance(value, Mapping):
        return value
    if hasattr(value, "model_dump"):
        dumped = value.model_dump()
        if isinstance(dumped, Mapping):
            return dumped
    return {}


def _path_without_query(raw: Any) -> str:
    """剥离路径内嵌查询串与 fragment，避免 `?role=admin` 干扰 `$` 锚定匹配。"""
    text = str(raw or "").strip()
    if not text:
        return ""
    return urlsplit(text).path or ""


def _extract_expected_status_codes(assertions: Any) -> list[int]:
    codes: list[int] = []
    if not isinstance(assertions, Sequence) or isinstance(assertions, (str, bytes)):
        return codes
    for rule in assertions:
        rmap = _to_mapping(rule)
        if str(rmap.get("type") or "") != "status_code":
            continue
        exp = rmap.get("expected")
        if isinstance(exp, bool):
            continue
        if isinstance(exp, int):
            codes.append(exp)
        elif isinstance(exp, Sequence) and not isinstance(exp, (str, bytes)):
            for item in exp:
                if isinstance(item, int) and not isinstance(item, bool):
                    codes.append(item)
                elif isinstance(item, str) and item.strip().isdigit():
                    codes.append(int(item.strip()))
        elif isinstance(exp, str) and exp.strip().isdigit():
            codes.append(int(exp.strip()))
    return codes


def _is_unauth_or_fake_token_case(case_obj: Any, req: Mapping[str, Any], codes: list[int]) -> bool:
    if not codes or not all(c in {401, 403} for c in codes):
        return False
    auth_profile = str(_get_attr_or_key(case_obj, "auth_profile", default="") or "").strip().lower()
    if auth_profile == "none":
        return True
    headers = req.get("headers")
    if isinstance(headers, Mapping):
        for hk, hv in headers.items():
            if not _AUTH_HEADER_KEY_RE.match(str(hk).strip()):
                continue
            hv_str = "" if hv is None else str(hv).strip()
            if hv_str == "" or _FAKE_TOKEN_VALUE_RE.search(hv_str):
                return True
    return False


def _is_protocol_malformed_case(req: Mapping[str, Any], codes: list[int]) -> bool:
    if not codes or not all(c in {400, 415, 422} for c in codes):
        return False
    raw_body = req.get("raw_body")
    if isinstance(raw_body, str) and raw_body.strip():
        return True
    headers = req.get("headers")
    if isinstance(headers, Mapping):
        for hk, hv in headers.items():
            if str(hk).strip().lower() == "content-type":
                ct = str(hv or "").strip().lower()
                if ct and "json" not in ct and "form" not in ct:
                    return True
    return False


def _collect_body_keys(payload: Any, *, max_depth: int = 4) -> set[str]:
    """有界递归收集请求体中的全部键名，防止嵌套对象（如 {"user": {"password": ...}}）绕过 R1/R2。"""
    keys: set[str] = set()

    def _walk(node: Any, depth: int) -> None:
        if depth > max_depth:
            return
        if isinstance(node, Mapping):
            for k, v in node.items():
                keys.add(str(k).strip().lower())
                if isinstance(v, (Mapping, list, tuple)):
                    _walk(v, depth + 1)
        elif isinstance(node, Sequence) and not isinstance(node, (str, bytes)):
            for item in node[:10]:
                if isinstance(item, (Mapping, list, tuple)):
                    _walk(item, depth + 1)

    _walk(payload, 0)
    return keys


def _extract_var_names(value: Any) -> set[str]:
    found: set[str] = set()
    if isinstance(value, str):
        for match in _TEMPLATE_VAR_RE.findall(value):
            if not _DYNAMIC_FUNC_PREFIX_RE.match(match):
                found.add(match)
    elif isinstance(value, Mapping):
        for v in value.values():
            found.update(_extract_var_names(v))
    elif isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        for item in value:
            found.update(_extract_var_names(item))
    return found


def _is_obviously_invalid_id_token(segment: str) -> bool:
    token = segment.strip()
    if not token:
        return True
    if _INVALID_ID_SEGMENT_RE.match(token):
        return True
    if token.lower() == _ZERO_UUID:
        return True
    if _STATIC_INT_SEGMENT_RE.match(token):
        num = int(token)
        if num <= 0 or num >= _INVALID_ID_UPPER_SENTINEL:
            return True
    return False


def _extract_single_brace_tail_var(tail: str) -> str | None:
    """提取末段单花括号 OpenAPI 路径参数名（如 {order_id}），非单花括号返回 None。"""
    token = tail.strip()
    if len(token) < 3 or not token.startswith("{") or not token.endswith("}"):
        return None
    if token.startswith("{{") or token.endswith("}}"):
        return None
    inner = token[1:-1].strip()
    if not inner or "{" in inner or "}" in inner:
        return None
    return inner


def _path_tail_is_valid_static_or_seed_id(
    path: str,
    *,
    upstream_vars: set[str],
    seed_vars: set[str],
) -> tuple[bool, str | None]:
    """判定 DELETE 目标路径末端是否为有效静态资源标识或未绑定上游的路径参数。"""
    clean = _path_without_query(path).strip().rstrip("/")
    segments = [seg for seg in clean.split("/") if seg]
    if not segments:
        return False, None
    tail = segments[-1]
    vars_in_path = _extract_var_names(clean)
    if vars_in_path & upstream_vars:
        return False, None
    # 路径末端含未绑定到上游 POST 创建的模板变量 {{var}}（非动态函数 $...）直接视作潜在删种子
    tail_vars = _extract_var_names(tail)
    if tail_vars:
        return True, tail
    single_var = _extract_single_brace_tail_var(tail)
    if single_var is not None:
        if single_var in upstream_vars:
            return False, None
        return True, tail
    if vars_in_path & seed_vars or any(_SEED_VAR_PREFIX_RE.match(v) for v in vars_in_path):
        return True, tail
    if _STATIC_INT_SEGMENT_RE.match(tail):
        num = int(tail)
        if 0 < num < _INVALID_ID_UPPER_SENTINEL:
            return True, tail
        return False, None
    if _STATIC_UUID_SEGMENT_RE.match(tail) and tail.lower() != _ZERO_UUID:
        return True, tail
    # 有效字符串 slug 资源标识（如 /orders/ord-prod-001、/projects/acme）
    if len(segments) >= 2 and not _is_obviously_invalid_id_token(tail):
        return True, tail
    return False, None


def _collect_candidate_paths_and_bodies(
    case_obj: Any,
    req: Mapping[str, Any],
    *,
    endpoint_path: str | None,
    dataset_rows: Sequence[Mapping[str, Any]] | None,
) -> tuple[list[str], list[str], set[str], str]:
    paths: list[str] = []
    actual_paths: list[str] = []
    seen: set[str] = set()
    seen_actual: set[str] = set()
    body_keys: set[str] = set()

    def _add_path(raw: Any, *, actual: bool = True) -> None:
        text = str(raw or "").strip()
        if not text:
            return
        if "{{req_path}}" in text:
            return
        if text not in seen:
            seen.add(text)
            paths.append(text)
        if actual and text not in seen_actual:
            seen_actual.add(text)
            actual_paths.append(text)
        for qkey, _qval in parse_qsl(
            urlsplit(text).query, keep_blank_values=True
        ):
            clean_qkey = qkey.strip().lower()
            if clean_qkey:
                body_keys.add(clean_qkey)

    _add_path(req.get("path"))
    _add_path(endpoint_path, actual=False)

    case_name = str(_get_attr_or_key(case_obj, "name", default="") or "")
    name_match = _NAME_PATH_PREFIX_RE.match(case_name)
    if name_match:
        _add_path(name_match.group(1), actual=False)

    body_keys.update(_collect_body_keys(req.get("json_body")))
    body_keys.update(_collect_body_keys(req.get("form_body")))
    body_keys.update(_collect_body_keys(req.get("multipart_body")))
    body_keys.update(_collect_body_keys(req.get("data")))
    body_keys.update(_collect_body_keys(req.get("query")))
    req_graphql = _to_mapping(req.get("graphql"))
    if req_graphql:
        body_keys.update(_collect_body_keys(req_graphql.get("variables")))

    inline_params = _get_attr_or_key(case_obj, "parameters", default=()) or ()
    sampled_rows: list[Mapping[str, Any]] = []
    if isinstance(inline_params, Sequence) and not isinstance(inline_params, (str, bytes)):
        for row in inline_params[:_MAX_DDT_SAMPLE_ROWS]:
            if isinstance(row, Mapping):
                sampled_rows.append(row)
    if dataset_rows:
        for row in dataset_rows[:_MAX_DDT_SAMPLE_ROWS]:
            if isinstance(row, Mapping):
                sampled_rows.append(row)

    for row in sampled_rows:
        for pkey in ("req_path", "path"):
            if pkey in row:
                _add_path(row.get(pkey))
        for bkey in (
            "body_payload",
            "json_body",
            "form_body",
            "multipart_body",
            "payload",
            "body",
            "query",
        ):
            bval = row.get(bkey)
            if isinstance(bval, Mapping):
                body_keys.update(_collect_body_keys(bval))
        row_graphql = row.get("graphql")
        if isinstance(row_graphql, Mapping):
            body_keys.update(_collect_body_keys(row_graphql.get("variables")))

    data_file = str(_get_attr_or_key(case_obj, "data_file", default="") or "")
    data_file_stem = Path(data_file).stem if data_file else ""
    return paths, actual_paths, body_keys, data_file_stem


def _case_method(case_obj: Any, req: Mapping[str, Any]) -> str:
    raw = req.get("method")
    if raw:
        return str(raw).strip().upper()
    name = str(_get_attr_or_key(case_obj, "name", default="") or "").strip()
    first = name.split(" ", 1)[0].upper() if name else ""
    return first if first in (_READ_ONLY_METHODS | _WRITE_METHODS) else "GET"


def _uses_only_upstream_vars_for_target(
    req: Mapping[str, Any],
    paths: list[str],
    upstream_vars: set[str],
) -> bool:
    """仅当请求目标路径（非请求体）引用了上游非认证 POST 创建的资源变量时判定为自建目标。"""
    if not upstream_vars:
        return False
    req_path = str(req.get("path") or "")
    path_vars = _extract_var_names(req_path)
    for p in paths:
        path_vars.update(_extract_var_names(p))
    return bool(path_vars & upstream_vars)


def _is_method_not_allowed_probe(case_obj: Any, codes: list[int]) -> bool:
    cov_points = _get_attr_or_key(case_obj, "coverage_points", default=()) or ()
    if isinstance(cov_points, Sequence) and not isinstance(cov_points, (str, bytes)):
        pts = [str(p).strip() for p in cov_points if str(p).strip()]
        if pts and set(pts) <= {"negative:method_not_allowed", "security:info_leak"}:
            return True
    if codes and 405 in codes and all(c in {400, 404, 405} for c in codes):
        return True
    return False


def _ddt_rows_only_invalid_tail_ids(
    case_obj: Any,
    dataset_rows: Sequence[Mapping[str, Any]] | None,
) -> bool:
    sampled: list[str] = []
    inline_params = _get_attr_or_key(case_obj, "parameters", default=()) or ()
    rows_iter: list[Any] = []
    if isinstance(inline_params, Sequence) and not isinstance(inline_params, (str, bytes)):
        rows_iter.extend(inline_params[:_MAX_DDT_SAMPLE_ROWS])
    if dataset_rows:
        rows_iter.extend(dataset_rows[:_MAX_DDT_SAMPLE_ROWS])
    for row in rows_iter:
        if not isinstance(row, Mapping):
            continue
        raw_p = row.get("req_path") or row.get("path")
        if raw_p:
            clean = _path_without_query(raw_p).strip().rstrip("/")
            tail = clean.split("/")[-1] if clean else ""
            if tail:
                sampled.append(tail)
    return bool(sampled) and all(_is_obviously_invalid_id_token(t) for t in sampled)


def assess_case_risk(
    case_obj: Any,
    *,
    endpoint_path: str | None = None,
    dataset_rows: Sequence[Mapping[str, Any]] | None = None,
    upstream_extracted_vars: Collection[str] | None = None,
    env_seed_var_names: Collection[str] | None = None,
) -> CaseRiskAssessment:
    """纯函数高危写操作风险评估，兼容 TestCaseSpec / TestCaseRead / TestCase ORM。"""
    req_raw = _get_attr_or_key(case_obj, "request", "request_data", default={})
    req = _to_mapping(req_raw)
    method = _case_method(case_obj, req)
    if method in _READ_ONLY_METHODS:
        return CaseRiskAssessment()

    assertions = _get_attr_or_key(case_obj, "assertions", default=())
    codes = _extract_expected_status_codes(assertions)
    if _is_unauth_or_fake_token_case(case_obj, req, codes):
        return CaseRiskAssessment()
    if _is_protocol_malformed_case(req, codes):
        return CaseRiskAssessment()
    if _is_method_not_allowed_probe(case_obj, codes):
        return CaseRiskAssessment()

    upstream_vars = {str(v).strip() for v in (upstream_extracted_vars or ()) if str(v).strip()}
    seed_vars = {str(v).strip() for v in (env_seed_var_names or ()) if str(v).strip()}
    paths, actual_paths, body_keys, data_file_stem = _collect_candidate_paths_and_bodies(
        case_obj,
        req,
        endpoint_path=endpoint_path,
        dataset_rows=dataset_rows,
    )
    phase = str(_get_attr_or_key(case_obj, "phase", default="main") or "main").strip().lower()
    depends_on = list(_get_attr_or_key(case_obj, "depends_on", default=()) or [])
    matched_rules: list[str] = []
    reasons: list[str] = []

    is_auth_lifecycle = (
        method != "DELETE"
        and bool(paths)
        and all(_AUTH_LIFECYCLE_EXCLUDE_RE.search(_path_without_query(p)) for p in paths)
    )
    only_upstream_target = _uses_only_upstream_vars_for_target(req, paths, upstream_vars)

    # R1: 改密 / 凭据轮转（绝不因业务负向 400/422 误豁免）
    if method in _WRITE_METHODS and not is_auth_lifecycle and not only_upstream_target:
        cred_path_hit = any(
            _CREDENTIAL_PATH_RE.search(_path_without_query(p))
            and not _AUTH_LIFECYCLE_EXCLUDE_RE.search(_path_without_query(p))
            for p in paths
        )
        cred_file_hit = bool(data_file_stem and _CREDENTIAL_FILE_RE.search(data_file_stem))
        cred_body_hit = bool(
            body_keys & _CREDENTIAL_BODY_KEYS
            and method in {"PUT", "PATCH", "POST"}
            and not any(
                _AUTH_LIFECYCLE_EXCLUDE_RE.search(_path_without_query(p)) for p in paths
            )
        )
        if cred_path_hit or cred_file_hit or cred_body_hit:
            matched_rules.append("R1_credential_mutation")
            reasons.append("可能修改账号密码或轮转凭据（R1），易导致测试基准账号登录失效")

    # R2: 删改账号 / 权限 / 启停
    account_path_hit = any(_ACCOUNT_PATH_RE.search(_path_without_query(p)) for p in paths) or bool(
        data_file_stem and _ACCOUNT_FILE_RE.search(data_file_stem)
    )
    if account_path_hit and not is_auth_lifecycle and not only_upstream_target:
        if method == "DELETE":
            all_invalid_ids = bool(paths) and all(
                _is_obviously_invalid_id_token(
                    _path_without_query(p).rstrip("/").split("/")[-1]
                )
                for p in paths
            )
            if not (phase == "teardown" and depends_on) and not all_invalid_ids:
                matched_rules.append("R2_account_mutation")
                reasons.append("可能删除账号资源（R2），易破坏基准测试账号")
        elif method in {"PUT", "PATCH", "POST"}:
            action_hit = any(
                _ACCOUNT_ACTION_PATH_RE.search(_path_without_query(p)) for p in paths
            )
            body_perm_hit = bool(body_keys & _ACCOUNT_MUTATION_BODY_KEYS) or (
                any(_ACCOUNT_PATH_RE.search(_path_without_query(p)) for p in paths)
                and bool(body_keys & {"status", "state"})
            )
            if action_hit or body_perm_hit:
                matched_rules.append("R2_account_mutation")
                reasons.append("可能篡改账号角色、权限或启停状态（R2），易破坏多角色基准")

    # R3: 无前置自造直接删除种子数据或批量清空资源
    if method in {"DELETE", "POST", "PUT", "PATCH"}:
        bulk_hit = any(
            _BULK_DESTRUCTIVE_PATH_RE.search(_path_without_query(p)) for p in paths
        )
        if bulk_hit and not is_auth_lifecycle:
            matched_rules.append("R3_destructive_seed_mutation")
            reasons.append("命中批量清空或重置资源路径（R3），可能清空测试库种子数据")
        elif (
            method == "DELETE"
            and not (phase == "teardown" and bool(depends_on))
            and not only_upstream_target
            and not _ddt_rows_only_invalid_tail_ids(case_obj, dataset_rows)
        ):
            # 仅对实际请求路径与 DDT 行路径判定，避免 endpoint_path 模板误杀无效探针
            for p in actual_paths:
                hit, tail = _path_tail_is_valid_static_or_seed_id(
                    p, upstream_vars=upstream_vars, seed_vars=seed_vars
                )
                if hit:
                    matched_rules.append("R3_destructive_seed_mutation")
                    reasons.append(
                        f"无前置自建依赖直接删除有效/种子资源 '{tail}'（R3），易污染测试库"
                    )
                    break

    if not matched_rules:
        return CaseRiskAssessment()
    return CaseRiskAssessment(
        risk_level="high",
        risk_reasons=reasons,
        matched_rules=matched_rules,
    )


def _collect_dependent_post_vars(
    tc: TestCase,
    *,
    post_vars_by_code: Mapping[str, set[str]],
    deps_by_code: Mapping[str, list[str]],
) -> set[str]:
    """仅沿用例显式声明的 depends_on 递归收集上游 POST 提取变量，严禁误用同项目无关变量。"""
    raw_deps = getattr(tc, "depends_on", None) or []
    if not isinstance(raw_deps, list) or not raw_deps:
        return set()
    visited: set[str] = set()
    stack = [str(d).strip() for d in raw_deps if str(d).strip()]
    collected: set[str] = set()
    while stack:
        code = stack.pop()
        if code in visited:
            continue
        visited.add(code)
        collected.update(post_vars_by_code.get(code, ()))
        for next_dep in deps_by_code.get(code, ()):
            if next_dep not in visited:
                stack.append(next_dep)
    return collected


def assess_cases_risk_with_db(
    db: Session,
    cases: Sequence[TestCase],
) -> dict[int, CaseRiskAssessment]:
    """批量加载关联接口路径、DDT 数据文件行与显式前置 POST 提取变量并评估高危风险。"""
    if not cases:
        return {}
    from sqlalchemy import select

    from api_pilot.models import ApiEndpoint, ProjectDataFile, TestCase as TestCaseModel

    ep_ids = {tc.endpoint_id for tc in cases if tc.endpoint_id is not None}
    ep_paths: dict[int, str] = {}
    if ep_ids:
        for eid, epath in db.execute(
            select(ApiEndpoint.id, ApiEndpoint.path).where(ApiEndpoint.id.in_(ep_ids))
        ).all():
            ep_paths[int(eid)] = str(epath)

    file_keys: set[tuple[int, str]] = set()
    for tc in cases:
        if tc.data_file:
            file_keys.add((tc.project_id, Path(tc.data_file).name))
    data_rows_by_key: dict[tuple[int, str], list[dict[str, Any]]] = {}
    if file_keys:
        proj_ids = {pid for pid, _ in file_keys}
        names = {fn for _, fn in file_keys}
        for df in db.scalars(
            select(ProjectDataFile).where(
                ProjectDataFile.project_id.in_(proj_ids),
                ProjectDataFile.filename.in_(names),
            )
        ).all():
            if isinstance(df.rows_json, list):
                data_rows_by_key[(df.project_id, df.filename)] = [
                    r for r in df.rows_json[:_MAX_DDT_SAMPLE_ROWS] if isinstance(r, dict)
                ]

    # 按项目建立 case_code -> POST extract vars 与 depends_on 图（仅在有 depends_on 时查询全项目）
    proj_ids_with_deps = {
        tc.project_id
        for tc in cases
        if isinstance(getattr(tc, "depends_on", None), list) and tc.depends_on
    }
    post_vars_by_proj: dict[int, dict[str, set[str]]] = {}
    deps_by_proj: dict[int, dict[str, list[str]]] = {}
    if proj_ids_with_deps:
        for pid, code, req_data, ext_rules, dep_list in db.execute(
            select(
                TestCaseModel.project_id,
                TestCaseModel.case_code,
                TestCaseModel.request_data,
                TestCaseModel.extract_rules,
                TestCaseModel.depends_on,
            ).where(TestCaseModel.project_id.in_(proj_ids_with_deps))
        ).all():
            c_str = str(code or "").strip()
            if not c_str:
                continue
            if isinstance(dep_list, list):
                deps_by_proj.setdefault(int(pid), {})[c_str] = [
                    str(d).strip() for d in dep_list if str(d).strip()
                ]
            if (
                isinstance(req_data, Mapping)
                and str(req_data.get("method") or "").upper() == "POST"
            ):
                # 排除登录/令牌签发类 POST（提取的 token/user_id 属于已有账号，不可豁免 R1/R2/R3）
                post_path = _path_without_query(req_data.get("path"))
                if post_path and _LOGIN_OR_TOKEN_POST_RE.search(post_path):
                    continue
                vset: set[str] = set()
                for rule in ext_rules or []:
                    if isinstance(rule, Mapping):
                        vname = str(rule.get("var_name") or "").strip()
                        if vname:
                            vset.add(vname)
                if vset:
                    post_vars_by_proj.setdefault(int(pid), {})[c_str] = vset

    results: dict[int, CaseRiskAssessment] = {}
    for tc in cases:
        ep_path = ep_paths.get(tc.endpoint_id) if tc.endpoint_id is not None else None
        df_rows = (
            data_rows_by_key.get((tc.project_id, Path(tc.data_file).name))
            if tc.data_file
            else None
        )
        dep_vars = _collect_dependent_post_vars(
            tc,
            post_vars_by_code=post_vars_by_proj.get(tc.project_id, {}),
            deps_by_code=deps_by_proj.get(tc.project_id, {}),
        )
        key = tc.id if tc.id is not None else id(tc)
        results[key] = assess_case_risk(
            tc,
            endpoint_path=ep_path,
            dataset_rows=df_rows,
            upstream_extracted_vars=dep_vars or None,
        )
    return results


def assess_single_case_risk_with_db(db: Session, tc: TestCase) -> CaseRiskAssessment:
    """结合 DB 上下文评估单条用例（兼容尚未 flush 无主键 ID 的新建 ORM 实例）。"""
    key = tc.id if tc.id is not None else id(tc)
    return assess_cases_risk_with_db(db, [tc]).get(key, CaseRiskAssessment())


__all__ = [
    "CaseRiskAssessment",
    "RiskLevel",
    "assess_case_risk",
    "assess_cases_risk_with_db",
    "assess_single_case_risk_with_db",
]
