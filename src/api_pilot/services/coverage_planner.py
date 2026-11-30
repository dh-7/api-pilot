"""Deterministic deep OpenAPI coverage planner, DDT matrix synthesizer, and 7-state evaluator."""

from __future__ import annotations

import copy
import re
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.engine.extractor import OMIT_SENTINEL
from api_pilot.models import ApiEndpoint, CaseResult, TestCase
from api_pilot.schemas.endpoint import (
    CategoryCoverageRead,
    CoveragePointRead,
    CoveragePointSource,
    CoveragePointStatus,
    EndpointCoverageReport,
    ProjectCoverageReport,
)
from api_pilot.schemas.test_case import (
    AssertionRule,
    CaseType,
    RequestSpec,
    TestCaseSpec,
    infer_module_from_path,
)
from api_pilot.services.case_storage import (
    CaseYamlError,
    hydrate_case_from_yaml,
    load_case_dataset_rows,
)
from api_pilot.services.pairwise import generate_pairwise_combinations
from api_pilot.specs.schema_utils import (
    extract_error_statuses as _extract_error_statuses,
)
from api_pilot.specs.schema_utils import (
    extract_primary_2xx_status as _extract_primary_2xx_status,
)
from api_pilot.specs.schema_utils import (
    resolve_schema_type as _resolve_schema_type,
)
from api_pilot.specs.schema_utils import (
    sample_valid_value,
)
from api_pilot.specs.schema_walker import (
    FieldSpec,
    SchemaWalkResult,
    walk_request_schema,
)

# Safety memory cap for maxLength + 1 generation (fixes the old 256 truncation bug).
_MAX_SAFE_STR_LEN = 65_536
_MAX_SAFE_ARRAY_ITEMS = 256
_DEFAULT_MAX_DDT_ROWS = 80


@dataclass(slots=True)
class PlannedCoveragePoint:
    """Single deterministic test point derived from an endpoint's contract."""

    key: str
    category: str
    title: str
    description: str
    expected_statuses: list[int] = field(default_factory=list)
    source: CoveragePointSource = "contract"
    indeterminate_reason: str | None = None


@dataclass(slots=True)
class SynthesizedDdtMatrix:
    """Generated DDT dataset rows paired with an executable template TestCaseSpec."""

    filename: str
    data_file: str
    rows: list[dict[str, Any]]
    case_spec: TestCaseSpec
    truncated: bool = False


def _set_nested_path(container: Any, segments: tuple[str, ...], value: Any) -> Any:
    """Return a deep copy of container with the value at segments replaced."""
    copied = copy.deepcopy(container)
    if not segments:
        return value

    def _apply(node: Any, segs: tuple[str, ...]) -> Any:
        head, *rest = segs
        if head == "[]":
            if not isinstance(node, list) or not node:
                return node
            if not rest:
                node[0] = value
                return node
            node[0] = _apply(node[0], tuple(rest))
            return node
        if not isinstance(node, dict):
            return node
        if not rest:
            node[head] = value
            return node
        if head in node:
            node[head] = _apply(node[head], tuple(rest))
        return node

    return _apply(copied, segments)


def _delete_nested_path(container: Any, segments: tuple[str, ...]) -> Any:
    """Return a deep copy of container with the key at segments removed."""
    copied = copy.deepcopy(container)
    if not segments:
        return copied

    def _remove(node: Any, segs: tuple[str, ...]) -> Any:
        head, *rest = segs
        if head == "[]":
            if not isinstance(node, list) or not node:
                return node
            if rest:
                node[0] = _remove(node[0], tuple(rest))
            return node
        if not isinstance(node, dict):
            return node
        if not rest:
            node.pop(head, None)
            return node
        if head in node:
            node[head] = _remove(node[head], tuple(rest))
        return node

    return _remove(copied, segments)


def _format_cookie_header(cookies: dict[str, Any]) -> str:
    pairs = [
        f"{k}={v}"
        for k, v in cookies.items()
        if v is not None and v != OMIT_SENTINEL
    ]
    return "; ".join(pairs)


def plan_endpoint_coverage(
    endpoint: ApiEndpoint,
    *,
    max_depth: int = 8,
) -> list[PlannedCoveragePoint]:
    """Derive a deterministic multi-dimensional checklist of expected test points."""
    method = endpoint.method.upper()
    path = endpoint.path
    req_schema = dict(endpoint.request_schema or {})
    resp_schema = dict(endpoint.response_schema or {})
    ok_status = _extract_primary_2xx_status(method, resp_schema)
    error_statuses = _extract_error_statuses(resp_schema)
    validation_statuses = [c for c in error_statuses if c in {400, 422}] or [400, 422]

    walk: SchemaWalkResult = walk_request_schema(req_schema, max_depth=max_depth)
    fields = walk.fields

    points: list[PlannedCoveragePoint] = [
        PlannedCoveragePoint(
            key="positive:valid",
            category="positive",
            title="正向主流程",
            description=f"{method} {path} 携带合法参数与鉴权信息返回 {ok_status} 且满足响应契约",
            expected_statuses=[ok_status],
            source="contract",
        )
    ]

    has_optional = any(not f.required for f in fields)
    if has_optional:
        points.append(
            PlannedCoveragePoint(
                key="positive:optional_params",
                category="positive",
                title="正向可选参数组合",
                description=f"{method} {path} 传入可选过滤/扩展参数正常返回 {ok_status}",
                expected_statuses=[ok_status],
                source="contract",
            )
        )

    # Check if there are >= 2 multi-value discrete factors for Pairwise combination
    pairwise_factors = _collect_pairwise_factors(fields)
    if len(pairwise_factors) >= 2:
        points.append(
            PlannedCoveragePoint(
                key="positive:pairwise",
                category="positive",
                title="多字段正交组合 (Pairwise)",
                description=(
                    f"覆盖 {', '.join(sorted(pairwise_factors.keys()))} 的两两正交合法组合"
                ),
                expected_statuses=[ok_status],
                source="contract",
            )
        )

    seen_keys: set[str] = {p.key for p in points}

    def _add_point(pt: PlannedCoveragePoint) -> None:
        if pt.key not in seen_keys:
            seen_keys.add(pt.key)
            points.append(pt)

    for f in fields:
        loc = f.location
        fpath = f.path
        schema = f.schema
        stype = _resolve_schema_type(schema)
        target_id = f"{loc}.{fpath}"

        # Required field missing (body/query/header/cookie)
        if f.required and loc != "path":
            _add_point(
                PlannedCoveragePoint(
                    key=f"param:missing:{target_id}",
                    category="param_validation",
                    title=f"缺少必填字段 {target_id}",
                    description=f"省略必填 {loc} 参数 {fpath}，预期校验拒绝",
                    expected_statuses=validation_statuses,
                    source="contract",
                )
            )

        # Multipart file-specific validation points
        if f.is_file:
            _add_point(
                PlannedCoveragePoint(
                    key=f"param:file_empty:{target_id}",
                    category="boundary",
                    title=f"空文件内容上传边界 {target_id}",
                    description=f"上传 0 字节文件至 {target_id}，验证服务端安全处理",
                    expected_statuses=[ok_status, *validation_statuses],
                    source="heuristic",
                )
            )
            _add_point(
                PlannedCoveragePoint(
                    key=f"param:file_mime:{target_id}",
                    category="param_validation",
                    title=f"非常规文件类型探测 {target_id}",
                    description=f"向文件字段 {target_id} 上传非常规 Content-Type",
                    expected_statuses=[ok_status, *validation_statuses, 415],
                    source="heuristic",
                )
            )
            continue

        # Type validation
        if stype in {"integer", "number", "boolean", "array", "object"}:
            _add_point(
                PlannedCoveragePoint(
                    key=f"param:type:{target_id}",
                    category="param_validation",
                    title=f"参数类型错误 {target_id}",
                    description=f"向 {stype} 字段 {target_id} 传入不兼容类型，预期校验失败",
                    expected_statuses=validation_statuses,
                    source="contract",
                )
            )

        # Enum validation
        if isinstance(schema.get("enum"), list) and schema["enum"]:
            _add_point(
                PlannedCoveragePoint(
                    key=f"param:enum:{target_id}",
                    category="param_validation",
                    title=f"非法枚举值 {target_id}",
                    description=f"向 {target_id} 传入超出枚举集合 {schema['enum']!r} 的值",
                    expected_statuses=validation_statuses,
                    source="contract",
                )
            )

        # Explicit format / pattern validation
        fmt = str(schema.get("format", "")).lower()
        if fmt in {"email", "uuid", "date-time", "date", "uri", "ipv4"} or schema.get("pattern"):
            rule_hint = fmt or schema.get("pattern")
            _add_point(
                PlannedCoveragePoint(
                    key=f"param:format:{target_id}",
                    category="param_validation",
                    title=f"格式/正则校验失败 {target_id}",
                    description=f"向 {target_id} 传入不符合 {rule_hint} 的字符串",
                    expected_statuses=validation_statuses,
                    source="contract",
                )
            )

        # Numeric constraints & boundaries
        if stype in {"integer", "number"}:
            if "minimum" in schema or "exclusiveMinimum" in schema:
                _add_point(
                    PlannedCoveragePoint(
                        key=f"boundary:below_min:{target_id}",
                        category="boundary",
                        title=f"数值下界越界 {target_id}",
                        description=f"向 {target_id} 传入低于最小限制的数值",
                        expected_statuses=validation_statuses,
                        source="contract",
                    )
                )
            else:
                _add_point(
                    PlannedCoveragePoint(
                        key=f"boundary:non_positive:{target_id}",
                        category="boundary",
                        title=f"数值零/负值边界 {target_id}",
                        description=f"测试 {target_id} 为 0 或负数的边界行为",
                        expected_statuses=[ok_status, *validation_statuses],
                        source="heuristic",
                    )
                )
            if "maximum" in schema or "exclusiveMaximum" in schema:
                _add_point(
                    PlannedCoveragePoint(
                        key=f"boundary:above_max:{target_id}",
                        category="boundary",
                        title=f"数值上界越界 {target_id}",
                        description=f"向 {target_id} 传入超过最大限制的数值",
                        expected_statuses=validation_statuses,
                        source="contract",
                    )
                )
            if isinstance(schema.get("multipleOf"), (int, float)) and schema["multipleOf"] > 0:
                _add_point(
                    PlannedCoveragePoint(
                        key=f"param:multiple_of:{target_id}",
                        category="param_validation",
                        title=f"步长 multipleOf 违背 {target_id}",
                        description=f"向 {target_id} 传入非 {schema['multipleOf']} 倍数的数值",
                        expected_statuses=validation_statuses,
                        source="contract",
                    )
                )
        elif stype == "string":
            has_explicit_len = "minLength" in schema or "maxLength" in schema
            if has_explicit_len or f.required:
                max_len = schema.get("maxLength")
                indet_reason: str | None = None
                if isinstance(max_len, int) and max_len >= _MAX_SAFE_STR_LEN:
                    indet_reason = (
                        f"maxLength={max_len} exceeds safe generation cap ({_MAX_SAFE_STR_LEN})"
                    )
                _add_point(
                    PlannedCoveragePoint(
                        key=f"boundary:string_len:{target_id}",
                        category="boundary",
                        title=f"字符串长度边界 {target_id}",
                        description=f"测试 {target_id} 空串/过短/超长边界",
                        expected_statuses=(
                            validation_statuses
                            if has_explicit_len
                            else [ok_status, *validation_statuses]
                        ),
                        source="contract" if has_explicit_len else "heuristic",
                        indeterminate_reason=indet_reason,
                    )
                )
        elif stype == "array":
            min_items = schema.get("minItems")
            max_items = schema.get("maxItems")
            has_arr_min = isinstance(min_items, int) and min_items > 0
            _add_point(
                PlannedCoveragePoint(
                    key=f"boundary:array:{target_id}",
                    category="boundary",
                    title=f"数组下界/空数组边界 {target_id}",
                    description=f"测试数组字段 {target_id} 为空或少于 minItems",
                    expected_statuses=(
                        validation_statuses if has_arr_min else [ok_status, *validation_statuses]
                    ),
                    source="contract" if has_arr_min else "heuristic",
                )
            )
            if isinstance(max_items, int) and max_items >= 0:
                arr_indet = (
                    f"maxItems={max_items} exceeds safe cap ({_MAX_SAFE_ARRAY_ITEMS})"
                    if max_items >= _MAX_SAFE_ARRAY_ITEMS
                    else None
                )
                _add_point(
                    PlannedCoveragePoint(
                        key=f"boundary:array_max:{target_id}",
                        category="boundary",
                        title=f"数组上界超限 {target_id}",
                        description=f"向数组字段 {target_id} 传入超过 maxItems={max_items} 条元素",
                        expected_statuses=validation_statuses,
                        source="contract",
                        indeterminate_reason=arr_indet,
                    )
                )
            if schema.get("uniqueItems") is True:
                _add_point(
                    PlannedCoveragePoint(
                        key=f"param:unique_items:{target_id}",
                        category="param_validation",
                        title=f"数组元素重复违背 uniqueItems {target_id}",
                        description=f"向 {target_id} 传入重复元素，预期校验拒绝",
                        expected_statuses=validation_statuses,
                        source="contract",
                    )
                )

        if loc == "path":
            _add_point(
                PlannedCoveragePoint(
                    key=f"negative:not_found:{f.name}",
                    category="negative",
                    title=f"资源不存在 ({f.name})",
                    description=f"路径参数 {f.name} 使用不存在的标识，预期返回 404",
                    expected_statuses=[404],
                    source="contract",
                )
            )

    # Object-level structural constraints: dependentRequired & additionalProperties: false
    for obj_c in walk.object_constraints:
        prefix = f"body.{obj_c.path}" if obj_c.path != "$" else "body"
        for trigger_key, req_keys in obj_c.dependent_required.items():
            for dep_key in req_keys:
                _add_point(
                    PlannedCoveragePoint(
                        key=f"param:dependent_required:{prefix}.{trigger_key}->{dep_key}",
                        category="param_validation",
                        title=f"关联必填违背 {trigger_key} -> {dep_key}",
                        description=(
                            f"提供 {prefix}.{trigger_key} 时省略依赖必填字段 {dep_key}，预期拒绝"
                        ),
                        expected_statuses=validation_statuses,
                        source="contract",
                    )
                )
        if obj_c.additional_properties_forbidden:
            _add_point(
                PlannedCoveragePoint(
                    key=f"param:additional_props:{prefix}",
                    category="param_validation",
                    title=f"禁止冗余未知字段 {prefix}",
                    description=f"向声明 additionalProperties=false 的 {prefix} 注入未知键",
                    expected_statuses=validation_statuses,
                    source="contract",
                )
            )

    # Combinator branches (oneOf / anyOf)
    if walk.variants:
        for variant in walk.variants:
            v_prefix = f"body.{variant.path}" if variant.path != "$" else "body"
            _add_point(
                PlannedCoveragePoint(
                    key=f"param:combinator:{v_prefix}:{variant.combinator}[{variant.index}]",
                    category="positive",
                    title=f"条件分支 {variant.combinator}[{variant.index}] ({v_prefix})",
                    description=(
                        f"验证 {v_prefix} 满足 {variant.combinator} 第 {variant.index} 分支"
                    ),
                    expected_statuses=[ok_status],
                    source="contract",
                )
            )
        _add_point(
            PlannedCoveragePoint(
                key="param:combinator_invalid:body",
                category="param_validation",
                title="条件 Schema 无匹配分支",
                description="构造不满足任何 oneOf/anyOf 分支的非法请求体，预期校验拒绝",
                expected_statuses=validation_statuses,
                source="contract",
            )
        )

    if not any(p.category == "negative" for p in points):
        _add_point(
            PlannedCoveragePoint(
                key="negative:method_or_payload",
                category="negative",
                title="异常请求容错",
                description=f"测试 {method} {path} 非法参数、不支持方法或异常场景",
                expected_statuses=[400, 404, 405, 422],
                source="heuristic",
            )
        )

    err_responses = resp_schema.get("error_responses") or {}
    for code in error_statuses:
        desc = ""
        if isinstance(err_responses, dict) and isinstance(err_responses.get(str(code)), dict):
            desc = str(err_responses[str(code)].get("description") or "")
        _add_point(
            PlannedCoveragePoint(
                key=f"error_code:{code}",
                category="error_code",
                title=f"错误码 {code} 覆盖",
                description=f"触发并校验 HTTP {code} 响应" + (f"（{desc}）" if desc else ""),
                expected_statuses=[code],
                source="contract",
            )
        )

    security_reqs = req_schema.get("security") or []
    if security_reqs:
        _add_point(
            PlannedCoveragePoint(
                key="security:missing_auth",
                category="security",
                title="未鉴权访问拦截",
                description="移除所有认证凭据访问接口，预期返回 401/403",
                expected_statuses=[401, 403],
                source="contract",
            )
        )
        _add_point(
            PlannedCoveragePoint(
                key="security:invalid_token",
                category="security",
                title="无效/伪造认证凭据拦截",
                description="传入非法或篡改后的 Token/API Key，预期拒绝访问",
                expected_statuses=[401, 403],
                source="contract",
            )
        )

    if any(_resolve_schema_type(f.schema) == "string" and not f.is_file for f in fields):
        _add_point(
            PlannedCoveragePoint(
                key="security:injection_probe",
                category="security",
                title="注入载荷安全探测",
                description="传入 SQL 注入 / XSS 特殊字符载荷，验证服务安全过滤不崩溃",
                expected_statuses=[ok_status, 400, 401, 403, 422],
                source="heuristic",
            )
        )

    _add_point(
        PlannedCoveragePoint(
            key="performance:latency",
            category="performance",
            title="响应耗时 / 并发性能阈值",
            description="校验响应耗时满足 response_time_lt 或并发负载 p95_latency_lt 阈值",
            expected_statuses=[ok_status],
            source="heuristic",
        )
    )

    return points


def plan_advisory_points(endpoint: ApiEndpoint) -> list[CoveragePointRead]:
    """Return non-contract business/security advisories excluded from deterministic coverage."""
    advisories: list[CoveragePointRead] = []
    method = endpoint.method.upper()
    req_schema = dict(endpoint.request_schema or {})
    if method in {"POST", "PUT", "PATCH", "DELETE"}:
        advisories.append(
            CoveragePointRead(
                key="advisory:business_state_machine",
                category="business",
                title="业务状态机与幂等规则（需人工/业务文档确认）",
                description=(
                    f"{method} {endpoint.path} 可能涉及状态流转限制或库存/余额一致性，"
                    "无法仅由 OpenAPI 契约静态推导"
                ),
                source="advisory",
                status="planned",
            )
        )
    if req_schema.get("security"):
        advisories.append(
            CoveragePointRead(
                key="advisory:vertical_rbac",
                category="security",
                title="多角色垂直权限隔离（需结合业务角色矩阵确认）",
                description="OpenAPI 仅声明认证机制，角色间垂直越权需结合业务权限矩阵设计",
                source="advisory",
                status="planned",
            )
        )
    return advisories


def _collect_pairwise_factors(fields: Sequence[FieldSpec]) -> dict[str, list[Any]]:
    """Select discrete multi-value factors (enum / boolean) suitable for pairwise combinations."""
    factors: dict[str, list[Any]] = {}
    for f in fields:
        if f.location not in {"query", "body"} or f.is_file:
            continue
        if "[]" in f.segments:
            continue
        schema = f.schema
        stype = _resolve_schema_type(schema)
        key = f"{f.location}.{f.path}"
        if isinstance(schema.get("enum"), list) and len(schema["enum"]) >= 2:
            factors[key] = list(schema["enum"][:5])
        elif stype == "boolean":
            factors[key] = [True, False]
    return factors


def _build_baseline_request(
    endpoint: ApiEndpoint,
    walk: SchemaWalkResult,
) -> dict[str, Any]:
    """Construct a valid baseline HTTP request structure from an endpoint's schemas."""
    req_schema = dict(endpoint.request_schema or {})
    method = endpoint.method.upper()
    path = endpoint.path

    path_params = req_schema.get("path_params") or {}
    query_params = req_schema.get("query_params") or {}
    header_params = req_schema.get("header_params") or {}
    cookie_params = req_schema.get("cookie_params") or {}

    rendered_path = path
    for pname, pmeta in path_params.items():
        pschema = pmeta.get("schema", {}) if isinstance(pmeta, dict) else {}
        rendered_path = rendered_path.replace(
            f"{{{pname}}}",
            str(sample_valid_value(pschema, field_name=str(pname))),
        )

    headers: dict[str, Any] = {}
    for hname, hmeta in header_params.items():
        if isinstance(hmeta, dict) and hmeta.get("required"):
            hschema = hmeta.get("schema", {}) if isinstance(hmeta.get("schema"), dict) else {}
            headers[str(hname)] = str(sample_valid_value(hschema, field_name=str(hname)))

    for sec in req_schema.get("security") or []:
        if not isinstance(sec, dict):
            continue
        sec_type = str(sec.get("type", "")).lower()
        sec_scheme = str(sec.get("scheme", "")).lower()
        if sec_type == "http" and sec_scheme == "bearer":
            headers.setdefault("Authorization", "Bearer {{auth_token}}")
            break
        if sec_type == "apikey" and str(sec.get("in", "")).lower() == "header":
            hname = sec.get("name")
            if isinstance(hname, str) and hname:
                headers.setdefault(hname, "{{api_key}}")
                break

    cookies: dict[str, Any] = {}
    for cname, cmeta in cookie_params.items():
        if isinstance(cmeta, dict) and cmeta.get("required"):
            cschema = cmeta.get("schema", {}) if isinstance(cmeta.get("schema"), dict) else {}
            cookies[str(cname)] = str(sample_valid_value(cschema, field_name=str(cname)))

    query: dict[str, Any] = {}
    for qname, qmeta in query_params.items():
        if isinstance(qmeta, dict) and qmeta.get("required"):
            qschema = qmeta.get("schema", {}) if isinstance(qmeta.get("schema"), dict) else {}
            query[str(qname)] = sample_valid_value(qschema, field_name=str(qname))

    body_payload: Any = None
    if isinstance(walk.body_schema, dict) and walk.body_schema:
        if walk.body_kind == "multipart":
            mp_body: dict[str, Any] = {}
            props = walk.body_schema.get("properties") or {}
            if isinstance(props, dict):
                for pname, pschema in props.items():
                    if not isinstance(pschema, dict) or pschema.get("readOnly"):
                        continue
                    fmt = str(pschema.get("format", "")).lower()
                    if fmt in {"binary", "byte"}:
                        mp_body[str(pname)] = {
                            "filename": f"{pname}.txt",
                            "content": "sample file content",
                            "content_type": "text/plain",
                        }
                    else:
                        mp_body[str(pname)] = str(
                            sample_valid_value(pschema, field_name=str(pname))
                        )
            body_payload = mp_body
        else:
            body_payload = sample_valid_value(walk.body_schema)

    return {
        "method": method,
        "path": rendered_path,
        "raw_path": path,
        "headers": headers,
        "cookies": cookies,
        "query": query,
        "body_kind": walk.body_kind,
        "body_payload": body_payload,
    }


def _slug_for_endpoint(endpoint: ApiEndpoint) -> str:
    raw = f"{endpoint.method.lower()}_{endpoint.path}"
    cleaned = re.sub(r"[^a-zA-Z0-9]+", "_", raw).strip("_")
    return f"ep_{endpoint.id}_{cleaned[:40]}"


def synthesize_ddt_matrices(
    endpoint: ApiEndpoint,
    *,
    strategies: Sequence[CaseType],
    max_ddt_rows: int = _DEFAULT_MAX_DDT_ROWS,
) -> list[SynthesizedDdtMatrix]:
    """Build compact DDT YAML matrices covering deep validation, boundaries, and pairwise combos."""
    req_schema = dict(endpoint.request_schema or {})
    resp_schema = dict(endpoint.response_schema or {})
    walk = walk_request_schema(req_schema)
    fields = walk.fields
    baseline = _build_baseline_request(endpoint, walk)
    ok_status = _extract_primary_2xx_status(endpoint.method, resp_schema)
    error_statuses = _extract_error_statuses(resp_schema)
    validation_statuses = [c for c in error_statuses if c in {400, 422}] or [400, 422]

    module_name = infer_module_from_path(endpoint.path, endpoint.tags)
    slug = _slug_for_endpoint(endpoint)
    results: list[SynthesizedDdtMatrix] = []

    query_keys = list((req_schema.get("query_params") or {}).keys())
    cookie_keys = list((req_schema.get("cookie_params") or {}).keys())
    header_keys = [
        str(k)
        for k in (req_schema.get("header_params") or {})
        if str(k) not in baseline["headers"]
    ]
    all_header_keys = list(dict.fromkeys([*baseline["headers"].keys(), *header_keys]))
    if cookie_keys and "Cookie" not in all_header_keys:
        all_header_keys.append("Cookie")

    body_kind = baseline["body_kind"]
    has_body = baseline["body_payload"] is not None

    def _make_row_template(
        *,
        row_name: str,
        probe_point: str,
        expected_status: int | list[int],
        req_path: str | None = None,
        query_override: dict[str, Any] | None = None,
        header_override: dict[str, Any] | None = None,
        cookie_override: dict[str, Any] | None = None,
        body_override: Any = "__KEEP__",
    ) -> dict[str, Any]:
        row: dict[str, Any] = {
            "row_name": row_name,
            "probe_point": probe_point,
            "req_path": req_path or baseline["path"],
            "expected_status": expected_status,
        }
        effective_query = query_override if query_override is not None else baseline["query"]
        for qk in query_keys:
            row[f"q_{qk}"] = effective_query.get(qk, OMIT_SENTINEL)

        effective_headers = dict(
            header_override if header_override is not None else baseline["headers"]
        )
        effective_cookies = (
            cookie_override if cookie_override is not None else baseline["cookies"]
        )
        if cookie_keys:
            cookie_str = _format_cookie_header(effective_cookies)
            effective_headers["Cookie"] = cookie_str if cookie_str else OMIT_SENTINEL

        for hk in all_header_keys:
            safe_hk = re.sub(r"[^a-zA-Z0-9_]", "_", hk)
            row[f"h_{safe_hk}"] = effective_headers.get(hk, OMIT_SENTINEL)

        if body_override != "__KEEP__":
            row["body_payload"] = body_override
        elif has_body:
            row["body_payload"] = copy.deepcopy(baseline["body_payload"])
        return row

    def _template_request_for_matrix(*, include_body: bool) -> RequestSpec:
        t_headers = {
            hk: f"{{{{h_{re.sub(r'[^a-zA-Z0-9_]', '_', hk)}}}}}" for hk in all_header_keys
        }
        t_query = {qk: f"{{{{q_{qk}}}}}" for qk in query_keys}
        kwargs: dict[str, Any] = {
            "method": endpoint.method.upper(),
            "path": "{{req_path}}",
            "headers": t_headers,
            "query": t_query,
        }
        if include_body:
            if body_kind == "form":
                kwargs["form_body"] = {"__raw__": OMIT_SENTINEL}
                # Form/multipart rows populate top-level keys directly via template
                if isinstance(baseline["body_payload"], dict):
                    kwargs["form_body"] = {
                        str(k): f"{{{{f_{re.sub(r'[^a-zA-Z0-9_]', '_', str(k))}}}}}"
                        for k in baseline["body_payload"]
                    }
            elif body_kind == "multipart":
                if isinstance(baseline["body_payload"], dict):
                    kwargs["multipart_body"] = {
                        str(k): f"{{{{f_{re.sub(r'[^a-zA-Z0-9_]', '_', str(k))}}}}}"
                        for k in baseline["body_payload"]
                    }
            else:
                kwargs["json_body"] = "{{body_payload}}"
        return RequestSpec(**kwargs)

    def _flatten_form_fields_into_row(row: dict[str, Any]) -> dict[str, Any]:
        if body_kind in {"form", "multipart"} and isinstance(baseline["body_payload"], dict):
            payload = row.pop("body_payload", None)
            payload_dict = payload if isinstance(payload, dict) else {}
            for k in baseline["body_payload"]:
                safe_k = re.sub(r"[^a-zA-Z0-9_]", "_", str(k))
                row[f"f_{safe_k}"] = payload_dict.get(k, OMIT_SENTINEL)
        return row

    # 1. Negative / Parameter Validation Matrix
    if "negative" in strategies:
        neg_rows: list[dict[str, Any]] = []
        for f in fields:
            loc = f.location
            fpath = f.path
            schema = f.schema
            stype = _resolve_schema_type(schema)
            target_id = f"{loc}.{fpath}"

            if loc == "path":
                neg_rows.append(
                    _make_row_template(
                        row_name=f"路径参数_{f.name}_资源不存在",
                        probe_point=f"negative:not_found:{f.name}",
                        expected_status=[404, *validation_statuses],
                        req_path=endpoint.path.replace(f"{{{f.name}}}", "999999"),
                    )
                )
                if stype in {"integer", "number", "boolean"}:
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"路径参数_{f.name}_类型非法",
                            probe_point=f"param:type:{target_id}",
                            expected_status=validation_statuses,
                            req_path=endpoint.path.replace(f"{{{f.name}}}", "invalid_id"),
                        )
                    )
                continue

            if loc == "header":
                if f.required:
                    h_copy = dict(baseline["headers"])
                    h_copy.pop(f.name, None)
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"缺少必填请求头_{f.name}",
                            probe_point=f"param:missing:{target_id}",
                            expected_status=validation_statuses,
                            header_override=h_copy,
                        )
                    )
                if stype in {"integer", "number", "boolean"}:
                    h_copy = dict(baseline["headers"])
                    h_copy[f.name] = "invalid_header_val"
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"请求头类型错误_{f.name}",
                            probe_point=f"param:type:{target_id}",
                            expected_status=validation_statuses,
                            header_override=h_copy,
                        )
                    )
                continue

            if loc == "cookie":
                if f.required:
                    c_copy = dict(baseline["cookies"])
                    c_copy.pop(f.name, None)
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"缺少必填Cookie_{f.name}",
                            probe_point=f"param:missing:{target_id}",
                            expected_status=validation_statuses,
                            cookie_override=c_copy,
                        )
                    )
                if stype in {"integer", "number", "boolean"}:
                    c_copy = dict(baseline["cookies"])
                    c_copy[f.name] = "invalid_cookie_val"
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"Cookie类型错误_{f.name}",
                            probe_point=f"param:type:{target_id}",
                            expected_status=validation_statuses,
                            cookie_override=c_copy,
                        )
                    )
                continue

            if loc == "body" and baseline["body_payload"] is not None:
                if f.required:
                    missing_body = _delete_nested_path(baseline["body_payload"], f.segments)
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"缺少必填字段_{fpath}",
                            probe_point=f"param:missing:{target_id}",
                            expected_status=validation_statuses,
                            body_override=missing_body,
                        )
                    )

                if f.is_file:
                    mime_body = _set_nested_path(
                        baseline["body_payload"],
                        f.segments,
                        {
                            "filename": f"{f.name}.exe",
                            "content": "MZ_invalid_payload",
                            "content_type": "application/x-msdownload",
                        },
                    )
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"非常规文件MIME_{fpath}",
                            probe_point=f"param:file_mime:{target_id}",
                            expected_status=[ok_status, *validation_statuses, 415],
                            body_override=mime_body,
                        )
                    )
                    continue

                if stype in {"integer", "number", "boolean", "array", "object"}:
                    bad_val: Any = (
                        "not_an_int"
                        if stype in {"integer", "number"}
                        else ("not_a_bool" if stype == "boolean" else "invalid_composite")
                    )
                    bad_body = _set_nested_path(baseline["body_payload"], f.segments, bad_val)
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"字段类型错误_{fpath}",
                            probe_point=f"param:type:{target_id}",
                            expected_status=validation_statuses,
                            body_override=bad_body,
                        )
                    )

                if isinstance(schema.get("enum"), list) and schema["enum"]:
                    enum_body = _set_nested_path(
                        baseline["body_payload"],
                        f.segments,
                        "__INVALID_ENUM_VALUE__",
                    )
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"非法枚举值_{fpath}",
                            probe_point=f"param:enum:{target_id}",
                            expected_status=validation_statuses,
                            body_override=enum_body,
                        )
                    )

                fmt = str(schema.get("format", "")).lower()
                if fmt in {"email", "uuid", "date-time", "date", "uri", "ipv4"} or schema.get(
                    "pattern"
                ):
                    fmt_body = _set_nested_path(
                        baseline["body_payload"],
                        f.segments,
                        "!@#invalid_format!@#",
                    )
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"格式校验失败_{fpath}",
                            probe_point=f"param:format:{target_id}",
                            expected_status=validation_statuses,
                            body_override=fmt_body,
                        )
                    )

                if (
                    stype in {"integer", "number"}
                    and isinstance(schema.get("multipleOf"), (int, float))
                    and schema["multipleOf"] > 0
                ):
                    step = schema["multipleOf"]
                    bad_mult: Any = (
                        (int(step) + 1)
                        if stype == "integer" and int(step) > 1
                        else round(float(step) * 1.37, 4)
                    )
                    mult_body = _set_nested_path(baseline["body_payload"], f.segments, bad_mult)
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"违背步长multipleOf_{fpath}",
                            probe_point=f"param:multiple_of:{target_id}",
                            expected_status=validation_statuses,
                            body_override=mult_body,
                        )
                    )

                if stype == "array" and schema.get("uniqueItems") is True:
                    dup_elem = sample_valid_value(schema.get("items"), field_name=f.name)
                    dup_body = _set_nested_path(
                        baseline["body_payload"],
                        f.segments,
                        [dup_elem, copy.deepcopy(dup_elem)],
                    )
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"数组重复元素uniqueItems_{fpath}",
                            probe_point=f"param:unique_items:{target_id}",
                            expected_status=validation_statuses,
                            body_override=dup_body,
                        )
                    )

            elif loc == "query":
                if f.required:
                    q_copy = dict(baseline["query"])
                    q_copy.pop(f.name, None)
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"缺少必填查询参数_{f.name}",
                            probe_point=f"param:missing:{target_id}",
                            expected_status=validation_statuses,
                            query_override=q_copy,
                        )
                    )
                if stype in {"integer", "number", "boolean"}:
                    q_copy = dict(baseline["query"])
                    q_copy[f.name] = "invalid_type_val"
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"查询参数类型错误_{f.name}",
                            probe_point=f"param:type:{target_id}",
                            expected_status=validation_statuses,
                            query_override=q_copy,
                        )
                    )
                if isinstance(schema.get("enum"), list) and schema["enum"]:
                    q_copy = dict(baseline["query"])
                    q_copy[f.name] = "__INVALID_ENUM__"
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"查询参数非法枚举_{f.name}",
                            probe_point=f"param:enum:{target_id}",
                            expected_status=validation_statuses,
                            query_override=q_copy,
                        )
                    )

        # Object-level constraints: dependentRequired & additionalProperties: false
        if baseline["body_payload"] is not None:
            for obj_c in walk.object_constraints:
                prefix = f"body.{obj_c.path}" if obj_c.path != "$" else "body"
                for trigger_key, req_keys in obj_c.dependent_required.items():
                    for dep_key in req_keys:
                        trig_seg = (*obj_c.segments, trigger_key)
                        dep_seg = (*obj_c.segments, dep_key)
                        trig_val = sample_valid_value(
                            obj_c.properties.get(trigger_key, {"type": "string"}),
                            field_name=trigger_key,
                        )
                        dep_body = _set_nested_path(baseline["body_payload"], trig_seg, trig_val)
                        dep_body = _delete_nested_path(dep_body, dep_seg)
                        neg_rows.append(
                            _make_row_template(
                                row_name=f"关联必填缺失_{trigger_key}_缺_{dep_key}",
                                probe_point=(
                                    f"param:dependent_required:{prefix}.{trigger_key}->{dep_key}"
                                ),
                                expected_status=validation_statuses,
                                body_override=dep_body,
                            )
                        )
                if obj_c.additional_properties_forbidden:
                    extra_seg = (*obj_c.segments, "__unexpected_extra_field__")
                    extra_body = _set_nested_path(
                        baseline["body_payload"],
                        extra_seg,
                        "unexpected",
                    )
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"禁止额外字段_{obj_c.path}",
                            probe_point=f"param:additional_props:{prefix}",
                            expected_status=validation_statuses,
                            body_override=extra_body,
                        )
                    )
            if walk.variants:
                neg_rows.append(
                    _make_row_template(
                        row_name="条件Schema无匹配分支",
                        probe_point="param:combinator_invalid:body",
                        expected_status=validation_statuses,
                        body_override={"__unmatched_combinator_key__": 12345},
                    )
                )

        if neg_rows:
            truncated = len(neg_rows) > max_ddt_rows
            neg_rows = [_flatten_form_fields_into_row(r) for r in neg_rows[:max_ddt_rows]]
            filename = f"{slug}_negative_matrix.yaml"
            data_file = f"data/{filename}"
            code_slug = re.sub(r"[^A-Za-z0-9]+", "_", module_name.upper()).strip("_")[:10] or "API"
            neg_points = list(dict.fromkeys(str(r["probe_point"]) for r in neg_rows))
            spec = TestCaseSpec(
                case_code=f"TC_{code_slug}_NEG_DDT_{endpoint.id}",
                module=module_name,
                name=f"{endpoint.method.upper()} {endpoint.path} - 参数校验与异常矩阵 (DDT)",
                case_type="negative",
                priority="P1",
                preconditions=["目标服务可达且鉴权前置变量已就绪"],
                steps=[
                    f"1. 从数据文件 {data_file} 加载参数校验异常测试行",
                    "2. 构造对应缺失/类型错误/非法格式/嵌套异常请求并校验预期错误状态码",
                ],
                test_data={
                    "data_file": data_file,
                    "row_count": len(neg_rows),
                    "truncated": truncated,
                },
                expected_result=f"所有参数校验异常行均返回预期错误状态码 {validation_statuses}",
                data_file=data_file,
                coverage_points=neg_points,
                request=_template_request_for_matrix(include_body=has_body),
                assertions=[
                    AssertionRule(type="status_code", target="", expected="{{expected_status}}")
                ],
            )
            results.append(
                SynthesizedDdtMatrix(
                    filename=filename,
                    data_file=data_file,
                    rows=neg_rows,
                    case_spec=spec,
                    truncated=truncated,
                )
            )

    # 2. Boundary Value Matrix
    if "boundary" in strategies:
        bnd_rows: list[dict[str, Any]] = []
        for f in fields:
            loc = f.location
            fpath = f.path
            schema = f.schema
            stype = _resolve_schema_type(schema)
            target_id = f"{loc}.{fpath}"

            if f.is_file and loc == "body" and baseline["body_payload"] is not None:
                empty_file_body = _set_nested_path(
                    baseline["body_payload"],
                    f.segments,
                    {
                        "filename": f"{f.name}_empty.txt",
                        "content": "",
                        "content_type": "text/plain",
                    },
                )
                bnd_rows.append(
                    _make_row_template(
                        row_name=f"{fpath}_空文件上传",
                        probe_point=f"param:file_empty:{target_id}",
                        expected_status=[ok_status, *validation_statuses],
                        body_override=empty_file_body,
                    )
                )
                continue

            boundary_candidates: list[tuple[str, str, Any, list[int]]] = []
            if stype in {"integer", "number"}:
                if "minimum" in schema or "exclusiveMinimum" in schema:
                    exc_min = schema.get("exclusiveMinimum")
                    inc_min = schema.get("minimum")
                    if isinstance(exc_min, (int, float)):
                        boundary_candidates.append(
                            (
                                f"{fpath}_等于exclusiveMinimum",
                                f"boundary:below_min:{target_id}",
                                exc_min,
                                validation_statuses,
                            )
                        )
                    elif isinstance(inc_min, (int, float)):
                        below = (inc_min - 1) if stype == "integer" else (inc_min - 0.5)
                        boundary_candidates.append(
                            (
                                f"{fpath}_低于最小值",
                                f"boundary:below_min:{target_id}",
                                below,
                                validation_statuses,
                            )
                        )
                else:
                    boundary_candidates.append(
                        (
                            f"{fpath}_零值边界",
                            f"boundary:non_positive:{target_id}",
                            0,
                            [ok_status, *validation_statuses],
                        )
                    )
                    boundary_candidates.append(
                        (
                            f"{fpath}_负值边界",
                            f"boundary:non_positive:{target_id}",
                            -1,
                            [ok_status, *validation_statuses]
                            if loc == "query"
                            else validation_statuses,
                        )
                    )

                if "maximum" in schema or "exclusiveMaximum" in schema:
                    exc_max = schema.get("exclusiveMaximum")
                    inc_max = schema.get("maximum")
                    if isinstance(exc_max, (int, float)):
                        boundary_candidates.append(
                            (
                                f"{fpath}_等于exclusiveMaximum",
                                f"boundary:above_max:{target_id}",
                                exc_max,
                                validation_statuses,
                            )
                        )
                    elif isinstance(inc_max, (int, float)):
                        above = (inc_max + 1) if stype == "integer" else (inc_max + 0.5)
                        boundary_candidates.append(
                            (
                                f"{fpath}_超过最大值",
                                f"boundary:above_max:{target_id}",
                                above,
                                validation_statuses,
                            )
                        )
            elif stype == "string":
                min_len = schema.get("minLength")
                max_len = schema.get("maxLength")
                has_min = isinstance(min_len, int) and min_len > 0
                if has_min or isinstance(max_len, int) or f.required:
                    exp_empty = (
                        validation_statuses
                        if (has_min or f.required)
                        else [ok_status, *validation_statuses]
                    )
                    boundary_candidates.append(
                        (
                            f"{fpath}_空字符串",
                            f"boundary:string_len:{target_id}",
                            "",
                            exp_empty,
                        )
                    )
                if isinstance(min_len, int) and min_len > 1:
                    boundary_candidates.append(
                        (
                            f"{fpath}_低于最小长度",
                            f"boundary:string_len:{target_id}",
                            "a" * (min_len - 1),
                            validation_statuses,
                        )
                    )
                if isinstance(max_len, int) and 0 < max_len < _MAX_SAFE_STR_LEN:
                    # Exact maxLength + 1 without artificial 256-char truncation
                    boundary_candidates.append(
                        (
                            f"{fpath}_超过最大长度",
                            f"boundary:string_len:{target_id}",
                            "a" * (max_len + 1),
                            validation_statuses,
                        )
                    )
            elif stype == "array" and loc == "body":
                min_items = schema.get("minItems")
                max_items = schema.get("maxItems")
                has_arr_min = isinstance(min_items, int) and min_items > 0
                boundary_candidates.append(
                    (
                        f"{fpath}_空数组",
                        f"boundary:array:{target_id}",
                        [],
                        validation_statuses if has_arr_min else [ok_status, *validation_statuses],
                    )
                )
                if isinstance(max_items, int) and 0 <= max_items < _MAX_SAFE_ARRAY_ITEMS:
                    elem = sample_valid_value(schema.get("items"), field_name=f.name)
                    boundary_candidates.append(
                        (
                            f"{fpath}_超过最大数组长度",
                            f"boundary:array_max:{target_id}",
                            [copy.deepcopy(elem) for _ in range(max_items + 1)],
                            validation_statuses,
                        )
                    )

            for label, probe_key, val, exp_statuses in boundary_candidates:
                if loc == "body" and baseline["body_payload"] is not None:
                    b_body = _set_nested_path(baseline["body_payload"], f.segments, val)
                    bnd_rows.append(
                        _make_row_template(
                            row_name=label,
                            probe_point=probe_key,
                            expected_status=exp_statuses,
                            body_override=b_body,
                        )
                    )
                elif loc == "query":
                    b_query = dict(baseline["query"])
                    b_query[f.name] = val
                    bnd_rows.append(
                        _make_row_template(
                            row_name=label,
                            probe_point=probe_key,
                            expected_status=exp_statuses,
                            query_override=b_query,
                        )
                    )
                elif loc == "header":
                    b_headers = dict(baseline["headers"])
                    b_headers[f.name] = str(val)
                    bnd_rows.append(
                        _make_row_template(
                            row_name=label,
                            probe_point=probe_key,
                            expected_status=exp_statuses,
                            header_override=b_headers,
                        )
                    )
                elif loc == "cookie":
                    b_cookies = dict(baseline["cookies"])
                    b_cookies[f.name] = str(val)
                    bnd_rows.append(
                        _make_row_template(
                            row_name=label,
                            probe_point=probe_key,
                            expected_status=exp_statuses,
                            cookie_override=b_cookies,
                        )
                    )
                elif loc == "path" and stype in {"integer", "number"}:
                    bnd_rows.append(
                        _make_row_template(
                            row_name=label,
                            probe_point=probe_key,
                            expected_status=[ok_status, 404, *validation_statuses],
                            req_path=endpoint.path.replace(f"{{{f.name}}}", str(val)),
                        )
                    )

        if bnd_rows:
            truncated = len(bnd_rows) > max_ddt_rows
            bnd_rows = [_flatten_form_fields_into_row(r) for r in bnd_rows[:max_ddt_rows]]
            filename = f"{slug}_boundary_matrix.yaml"
            data_file = f"data/{filename}"
            code_slug = re.sub(r"[^A-Za-z0-9]+", "_", module_name.upper()).strip("_")[:10] or "API"
            bnd_points = list(dict.fromkeys(str(r["probe_point"]) for r in bnd_rows))
            spec = TestCaseSpec(
                case_code=f"TC_{code_slug}_BND_DDT_{endpoint.id}",
                module=module_name,
                name=f"{endpoint.method.upper()} {endpoint.path} - 边界值矩阵 (DDT)",
                case_type="boundary",
                priority="P2",
                preconditions=["目标服务可达且鉴权前置变量已就绪"],
                steps=[
                    f"1. 从数据文件 {data_file} 加载边界值测试数据行",
                    "2. 逐行发送极值/空值/越界请求并校验响应状态码",
                ],
                test_data={
                    "data_file": data_file,
                    "row_count": len(bnd_rows),
                    "truncated": truncated,
                },
                expected_result="边界输入均返回符合契约的状态码，不出现 500 未捕获异常",
                data_file=data_file,
                coverage_points=bnd_points,
                request=_template_request_for_matrix(include_body=has_body),
                assertions=[
                    AssertionRule(type="status_code", target="", expected="{{expected_status}}")
                ],
            )
            results.append(
                SynthesizedDdtMatrix(
                    filename=filename,
                    data_file=data_file,
                    rows=bnd_rows,
                    case_spec=spec,
                    truncated=truncated,
                )
            )

    # 3. Pairwise Positive Combination Matrix (only when >= 2 discrete multi-value factors exist)
    if "positive" in strategies:
        pw_factors = _collect_pairwise_factors(fields)
        if len(pw_factors) >= 2:
            combos = generate_pairwise_combinations(pw_factors, max_rows=32)
            field_by_key = {f"{f.location}.{f.path}": f for f in fields}
            pw_rows: list[dict[str, Any]] = []
            for idx, combo in enumerate(combos, start=1):
                q_copy = dict(baseline["query"])
                b_copy = copy.deepcopy(baseline["body_payload"])
                for fkey, fval in combo.items():
                    fspec = field_by_key.get(fkey)
                    if fspec is None:
                        continue
                    if fspec.location == "query":
                        q_copy[fspec.name] = fval
                    elif fspec.location == "body" and b_copy is not None:
                        b_copy = _set_nested_path(b_copy, fspec.segments, fval)
                pw_rows.append(
                    _flatten_form_fields_into_row(
                        _make_row_template(
                            row_name=f"正交组合#{idx}",
                            probe_point="positive:pairwise",
                            expected_status=ok_status,
                            query_override=q_copy,
                            body_override=b_copy if has_body else "__KEEP__",
                        )
                    )
                )
            if pw_rows:
                filename = f"{slug}_pairwise_matrix.yaml"
                data_file = f"data/{filename}"
                code_slug = (
                    re.sub(r"[^A-Za-z0-9]+", "_", module_name.upper()).strip("_")[:10] or "API"
                )
                spec = TestCaseSpec(
                    case_code=f"TC_{code_slug}_PW_DDT_{endpoint.id}",
                    module=module_name,
                    name=f"{endpoint.method.upper()} {endpoint.path} - Pairwise 正交组合矩阵 (DDT)",
                    case_type="positive",
                    priority="P1",
                    preconditions=["目标服务可达且鉴权前置变量已就绪"],
                    steps=[
                        f"1. 从数据文件 {data_file} 加载 IPOG 两两正交合法组合",
                        "2. 逐行发送组合请求并校验正常返回",
                    ],
                    test_data={"data_file": data_file, "row_count": len(pw_rows)},
                    expected_result=f"所有正交组合行均正常返回 HTTP {ok_status}",
                    data_file=data_file,
                    coverage_points=["positive:pairwise", "positive:optional_params"],
                    request=_template_request_for_matrix(include_body=has_body),
                    assertions=[
                        AssertionRule(type="status_code", target="", expected="{{expected_status}}")
                    ],
                )
                results.append(
                    SynthesizedDdtMatrix(
                        filename=filename,
                        data_file=data_file,
                        rows=pw_rows,
                        case_spec=spec,
                    )
                )

    return results


def format_coverage_plan_for_prompt(points: Sequence[PlannedCoveragePoint]) -> str:
    """Format planned coverage points into a compact prompt section for LLM guidance."""
    lines = ["Derived Contract Coverage Checklist (aim to cover these points):"]
    for pt in points:
        statuses = ", ".join(str(s) for s in pt.expected_statuses)
        lines.append(
            f"- [{pt.category}/{pt.source}] ({pt.key}) {pt.title}: "
            f"{pt.description} [expected HTTP: {statuses}]"
        )
    return "\n".join(lines)


def _extract_case_coverage_signals(
    case: TestCase,
    *,
    cases_dir: Path | None = None,
) -> dict[str, Any]:
    """Extract normalized coverage signals from a TestCase and its DDT rows."""
    hydrated = hydrate_case_from_yaml(case)
    expected_statuses: set[int] = set()
    status_lists: list[list[int]] = []
    assertion_types: set[str] = set()
    for rule in hydrated.assertions or []:
        if not isinstance(rule, dict):
            continue
        atype = str(rule.get("type", ""))
        if atype:
            assertion_types.add(atype)
        if atype == "status_code":
            exp = rule.get("expected")
            if isinstance(exp, int) and not isinstance(exp, bool):
                expected_statuses.add(exp)
                status_lists.append([exp])
            elif isinstance(exp, list):
                cleaned = [val for val in exp if isinstance(val, int) and not isinstance(val, bool)]
                expected_statuses.update(cleaned)
                if cleaned:
                    status_lists.append(cleaned)

    explicit_points: set[str] = {
        str(pt) for pt in (hydrated.coverage_points or []) if isinstance(pt, str) and pt
    }
    row_statuses_by_point: dict[str, set[int]] = defaultdict(set)
    try:
        rows = load_case_dataset_rows(hydrated, cases_dir=cases_dir)
    except CaseYamlError:
        rows = list(hydrated.parameters or [])
    for row in rows:
        if not isinstance(row, dict):
            continue
        row_pt = row.get("probe_point")
        row_exp = row.get("expected_status")
        row_codes: list[int] = []
        if isinstance(row_exp, int) and not isinstance(row_exp, bool):
            row_codes = [row_exp]
        elif isinstance(row_exp, list):
            row_codes = [v for v in row_exp if isinstance(v, int) and not isinstance(v, bool)]
        expected_statuses.update(row_codes)
        if isinstance(row_pt, str) and row_pt:
            explicit_points.add(row_pt)
            row_statuses_by_point[row_pt].update(row_codes)

    req = dict(hydrated.request_data or {})
    raw_headers = req.get("headers")
    headers_dict: dict[str, Any] = raw_headers if isinstance(raw_headers, dict) else {}
    headers_str = " ".join(f"{k}:{v}" for k, v in headers_dict.items()).lower()
    serialized_req = str(req).lower()
    has_missing_auth = (
        "authorization" not in headers_str
        and "api_key" not in headers_str
        and "x-api-key" not in headers_str
    )
    has_invalid_token = (
        "invalid" in headers_str or "expired" in headers_str or "tamper" in headers_str
    )
    has_injection = any(
        sig in serialized_req for sig in ("' or ", "<script", "../", "union select")
    )

    return {
        "case_id": hydrated.id,
        "label": f"{hydrated.case_code or f'#{hydrated.id}'}: {hydrated.name}",
        "case_type": hydrated.case_type,
        "expected_statuses": expected_statuses,
        "status_lists": status_lists,
        "row_statuses_by_point": row_statuses_by_point,
        "assertion_types": assertion_types,
        "explicit_points": explicit_points,
        "has_load": bool(hydrated.load_profile),
        "has_missing_auth": has_missing_auth,
        "has_invalid_token": has_invalid_token,
        "has_injection": has_injection,
        "req_body": req.get("json_body"),
        "req_query": req.get("query") if isinstance(req.get("query"), dict) else {},
        "req_path": str(req.get("path") or ""),
        "has_flow_links": bool(hydrated.extract_rules) or "{{" in str(req),
    }


def _match_case_against_point(
    point: PlannedCoveragePoint,
    cases_info: Sequence[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Strictly match cases against a PlannedCoveragePoint without inflation."""
    matched_items: list[dict[str, Any]] = []
    seen_labels: set[str] = set()
    parts = point.key.split(":")

    for item in cases_info:
        label = item["label"]
        case_type = item["case_type"]
        assertion_types = item["assertion_types"]
        explicit_points = item["explicit_points"]
        status_lists = item["status_lists"]
        row_statuses_by_point = item["row_statuses_by_point"]

        hit = False
        # 1) Explicit traceable coverage_points / DDT probe_point binding (highest trust)
        if point.key in explicit_points:
            hit = True
        # 2) Strict fallback for legacy untagged cases (no broad multi-field/multi-code inflation)
        elif point.category == "positive" and case_type == "positive":
            if point.key == "positive:valid":
                hit = True
            elif point.key == "positive:optional_params" and (
                bool(item["req_query"])
                or (isinstance(item["req_body"], dict) and len(item["req_body"]) > 1)
            ):
                hit = True
        elif point.category == "error_code":
            # Only match if a single-status or tight error assertion targets this exact code
            # (never allow a broad [400, 404, 422] catch-all list to claim every error code).
            target_code = point.expected_statuses[0] if point.expected_statuses else None
            if target_code is not None:
                if any(
                    target_code in sl and len(sl) <= 2 and all(c >= 400 for c in sl)
                    for sl in status_lists
                ):
                    hit = True
                elif any(
                    target_code in codes and len(codes) <= 2 and all(c >= 400 for c in codes)
                    for codes in row_statuses_by_point.values()
                ):
                    hit = True
        elif point.category == "param_validation" and case_type == "negative":
            kind = parts[1] if len(parts) > 1 else ""
            target = parts[2] if len(parts) > 2 else ""
            loc, _, field_name = target.partition(".")
            if kind == "missing" and "." not in field_name:
                if (
                    loc == "body"
                    and isinstance(item["req_body"], dict)
                    and len(item["req_body"]) > 0
                    and field_name not in item["req_body"]
                ):
                    hit = True
                elif loc == "query" and isinstance(item["req_query"], dict):
                    if field_name not in item["req_query"] and bool(item["req_query"]):
                        hit = True
            elif kind == "type" and loc == "path" and any(
                seg in item["req_path"] for seg in ("invalid", "abc", "bad")
            ):
                hit = True
        elif point.category == "boundary" and case_type == "boundary":
            kind = parts[1] if len(parts) > 1 else ""
            target = parts[2] if len(parts) > 2 else ""
            loc, _, field_name = target.partition(".")
            if (
                loc == "body"
                and isinstance(item["req_body"], dict)
                and field_name in item["req_body"]
            ):
                val = item["req_body"][field_name]
                if kind in {"below_min", "non_positive"} and isinstance(val, (int, float)):
                    hit = val <= 0
                elif kind == "string_len" and isinstance(val, str):
                    hit = len(val) == 0 or len(val) <= 2 or len(val) >= 51
                elif kind == "array" and isinstance(val, list):
                    hit = len(val) == 0
            elif loc == "path" and any(seg in item["req_path"] for seg in ("/0", "/-1")):
                hit = True
        elif point.category == "negative" and case_type == "negative":
            if point.key.startswith("negative:not_found:") and 404 in item["expected_statuses"]:
                hit = True
            elif point.key == "negative:method_or_payload":
                hit = any(c in item["expected_statuses"] for c in point.expected_statuses)
        elif point.category == "security" and case_type == "security":
            if point.key == "security:missing_auth" and item["has_missing_auth"]:
                hit = True
            elif point.key == "security:invalid_token" and item["has_invalid_token"]:
                hit = True
            elif point.key == "security:injection_probe" and item["has_injection"]:
                hit = True
        elif point.category == "performance":
            if item["has_load"] or bool(
                assertion_types
                & {"response_time_lt", "p95_latency_lt", "p99_latency_lt", "rps_gt"}
            ):
                hit = True

        if hit and label not in seen_labels:
            seen_labels.add(label)
            matched_items.append(item)

    return matched_items


def _load_latest_case_results_by_case(
    db: Session,
    case_ids: Sequence[int],
) -> tuple[dict[tuple[int, str], CaseResult], dict[int, CaseResult]]:
    """Fetch latest CaseResult per (case_id, probe_point) and per case_id."""
    if not case_ids:
        return {}, {}
    rows = list(
        db.scalars(
            select(CaseResult)
            .where(CaseResult.case_id.in_(set(case_ids)))
            .order_by(CaseResult.id.desc())
        ).all()
    )
    by_case_point: dict[tuple[int, str], CaseResult] = {}
    by_case: dict[int, CaseResult] = {}
    for cr in rows:
        if cr.case_id is None:
            continue
        if cr.case_id not in by_case:
            by_case[cr.case_id] = cr
        for pt in cr.coverage_points or []:
            if isinstance(pt, str) and pt and (cr.case_id, pt) not in by_case_point:
                by_case_point[(cr.case_id, pt)] = cr
    return by_case_point, by_case


def _is_overly_permissive_contract_check(
    point: PlannedCoveragePoint,
    case_signal: dict[str, Any],
) -> bool:
    """Detect when a contract-violation point accepts 2xx status codes (false-positive risk)."""
    if point.source != "contract":
        return False
    if point.category not in {"param_validation", "boundary", "error_code", "security"}:
        return False
    if not point.expected_statuses or any(c < 400 for c in point.expected_statuses):
        return False
    row_codes = case_signal["row_statuses_by_point"].get(point.key)
    codes_to_check = row_codes if row_codes else case_signal["expected_statuses"]
    return any(200 <= c < 300 for c in codes_to_check)


def evaluate_endpoint_coverage(
    db: Session,
    endpoint: ApiEndpoint,
    *,
    cases: Sequence[TestCase] | None = None,
    cases_dir: Path | None = None,
) -> EndpointCoverageReport:
    """Evaluate contract coverage with 7-state traceability for a single ApiEndpoint."""
    if cases is None:
        linked_cases = list(
            db.scalars(
                select(TestCase)
                .where(TestCase.endpoint_id == endpoint.id)
                .order_by(TestCase.id)
            ).all()
        )
    else:
        linked_cases = list(cases)

    planned = plan_endpoint_coverage(endpoint)
    advisory_points = plan_advisory_points(endpoint)
    case_signals = [_extract_case_coverage_signals(tc, cases_dir=cases_dir) for tc in linked_cases]

    persisted_case_ids = [
        tc.id for tc in linked_cases if isinstance(tc.id, int) and tc.id > 0 and cases is None
    ]
    if cases is not None:
        # When cases are passed explicitly (e.g. from project evaluation), check DB if persisted
        persisted_case_ids = [
            tc.id
            for tc in linked_cases
            if isinstance(tc.id, int) and tc.id > 0 and tc.yaml_path is not None
        ]
    by_case_point, by_case = _load_latest_case_results_by_case(db, persisted_case_ids)

    point_reads: list[CoveragePointRead] = []
    by_cat_total: dict[str, int] = defaultdict(int)
    by_cat_cov: dict[str, int] = defaultdict(int)
    by_cat_exec: dict[str, int] = defaultdict(int)
    by_cat_pass: dict[str, int] = defaultdict(int)
    by_cat_fail: dict[str, int] = defaultdict(int)
    by_cat_indet: dict[str, int] = defaultdict(int)
    status_counts: dict[str, int] = {
        "planned": 0,
        "generated": 0,
        "passed": 0,
        "failed": 0,
        "uncovered": 0,
        "indeterminate": 0,
    }

    for pt in planned:
        matched_signals = _match_case_against_point(pt, case_signals)
        matched_labels = [m["label"] for m in matched_signals]
        covered = bool(matched_signals)

        passed_labels: list[str] = []
        failed_labels: list[str] = []
        skipped_seen = False
        overly_permissive = False

        for sig in matched_signals:
            if _is_overly_permissive_contract_check(pt, sig):
                overly_permissive = True
            cid = sig.get("case_id")
            if not isinstance(cid, int):
                continue
            cr = by_case_point.get((cid, pt.key)) or by_case.get(cid)
            if cr is None:
                continue
            if cr.status == "passed":
                passed_labels.append(sig["label"])
            elif cr.status in {"failed", "error"}:
                failed_labels.append(sig["label"])
            elif cr.status == "skipped":
                skipped_seen = True

        executed = bool(passed_labels or failed_labels)
        indet_reason = pt.indeterminate_reason
        status_val: CoveragePointStatus
        if pt.indeterminate_reason:
            status_val = "indeterminate"
        elif not covered:
            status_val = "uncovered"
        elif overly_permissive:
            status_val = "indeterminate"
            indet_reason = "Case expected_status permits 2xx for a contract-violating input"
        elif failed_labels:
            status_val = "failed"
        elif passed_labels:
            status_val = "passed"
        elif skipped_seen:
            status_val = "indeterminate"
            indet_reason = "Latest execution was skipped"
        else:
            status_val = "generated"

        by_cat_total[pt.category] += 1
        if covered and status_val != "indeterminate":
            by_cat_cov[pt.category] += 1
        elif covered and pt.indeterminate_reason is None:
            # Counted in design coverage when a case exists, unless strictly ungeneratable
            by_cat_cov[pt.category] += 1
        if executed:
            by_cat_exec[pt.category] += 1
        if status_val == "passed":
            by_cat_pass[pt.category] += 1
        elif status_val == "failed":
            by_cat_fail[pt.category] += 1
        elif status_val == "indeterminate":
            by_cat_indet[pt.category] += 1
        status_counts[status_val] = status_counts.get(status_val, 0) + 1

        point_reads.append(
            CoveragePointRead(
                key=pt.key,
                category=pt.category,
                title=pt.title,
                description=pt.description,
                source=pt.source,
                expected_statuses=list(pt.expected_statuses),
                covered=covered,
                executed=executed,
                status=status_val,
                matched_cases=matched_labels,
                passed_cases=passed_labels,
                failed_cases=failed_labels,
                indeterminate_reason=indet_reason,
            )
        )

    total_points = len(point_reads)
    covered_points = sum(1 for p in point_reads if p.covered)
    executed_points = sum(1 for p in point_reads if p.executed)
    passed_points = sum(1 for p in point_reads if p.status == "passed")
    failed_points = sum(1 for p in point_reads if p.status == "failed")
    indeterminate_points = sum(1 for p in point_reads if p.status == "indeterminate")

    design_rate = round((covered_points / total_points) * 100.0, 2) if total_points else 100.0
    verified_rate = round((passed_points / total_points) * 100.0, 2) if total_points else 0.0

    categories = [
        CategoryCoverageRead(
            category=cat,
            total=by_cat_total[cat],
            covered=by_cat_cov[cat],
            rate=round((by_cat_cov[cat] / by_cat_total[cat]) * 100.0, 2)
            if by_cat_total[cat]
            else 100.0,
            executed=by_cat_exec[cat],
            passed=by_cat_pass[cat],
            failed=by_cat_fail[cat],
            indeterminate=by_cat_indet[cat],
            verified_pass_rate=round((by_cat_pass[cat] / by_cat_total[cat]) * 100.0, 2)
            if by_cat_total[cat]
            else 0.0,
        )
        for cat in by_cat_total
    ]
    missing = [p for p in point_reads if not p.covered]

    return EndpointCoverageReport(
        endpoint_id=endpoint.id,
        method=endpoint.method,
        path=endpoint.path,
        total_points=total_points,
        covered_points=covered_points,
        coverage_rate=design_rate,
        design_coverage_rate=design_rate,
        verified_pass_rate=verified_rate,
        executed_points=executed_points,
        passed_points=passed_points,
        failed_points=failed_points,
        indeterminate_points=indeterminate_points,
        status_counts=status_counts,
        linked_case_count=len(linked_cases),
        categories=categories,
        points=point_reads,
        missing_points=missing,
        advisory_points=advisory_points,
    )


def evaluate_project_coverage(
    db: Session,
    project_id: int,
    *,
    cases_dir: Path | None = None,
    include_spec_deprecated: bool = False,
) -> ProjectCoverageReport:
    """Aggregate multi-dimensional 7-state coverage metrics across active project endpoints."""
    stmt = select(ApiEndpoint).where(
        ApiEndpoint.project_id == project_id,
        ApiEndpoint.is_deprecated.is_(False),
    )
    if not include_spec_deprecated:
        stmt = stmt.where(ApiEndpoint.is_spec_deprecated.is_(False))
    endpoints = list(db.scalars(stmt.order_by(ApiEndpoint.id)).all())

    all_cases = list(
        db.scalars(
            select(TestCase)
            .where(TestCase.project_id == project_id)
            .order_by(TestCase.id)
        ).all()
    )
    cases_by_ep: dict[int, list[TestCase]] = defaultdict(list)
    for tc in all_cases:
        if tc.endpoint_id is not None:
            cases_by_ep[tc.endpoint_id].append(tc)

    ep_reports: list[EndpointCoverageReport] = []
    cat_total: dict[str, int] = defaultdict(int)
    cat_cov: dict[str, int] = defaultdict(int)
    cat_exec: dict[str, int] = defaultdict(int)
    cat_pass: dict[str, int] = defaultdict(int)
    cat_fail: dict[str, int] = defaultdict(int)
    cat_indet: dict[str, int] = defaultdict(int)
    status_counts: dict[str, int] = {
        "planned": 0,
        "generated": 0,
        "passed": 0,
        "failed": 0,
        "uncovered": 0,
        "indeterminate": 0,
    }

    for ep in endpoints:
        rep = evaluate_endpoint_coverage(
            db,
            ep,
            cases=cases_by_ep.get(ep.id, []),
            cases_dir=cases_dir,
        )
        ep_reports.append(rep)
        for st_key, st_cnt in rep.status_counts.items():
            status_counts[st_key] = status_counts.get(st_key, 0) + st_cnt
        for c in rep.categories:
            cat_total[c.category] += c.total
            cat_cov[c.category] += c.covered
            cat_exec[c.category] += c.executed
            cat_pass[c.category] += c.passed
            cat_fail[c.category] += c.failed
            cat_indet[c.category] += c.indeterminate

    # Project-level flow coverage point
    has_flow = any(
        bool(tc.extract_rules) or "{{" in str(tc.request_data or {}) for tc in all_cases
    )
    if endpoints:
        cat_total["flow"] += 1
        if has_flow:
            cat_cov["flow"] += 1
            status_counts["generated"] += 1
        else:
            status_counts["uncovered"] += 1

    total_points = sum(cat_total.values())
    covered_points = sum(cat_cov.values())
    executed_points = sum(cat_exec.values())
    passed_points = sum(cat_pass.values())
    failed_points = sum(cat_fail.values())
    indeterminate_points = sum(cat_indet.values())

    design_rate = round((covered_points / total_points) * 100.0, 2) if total_points else 0.0
    verified_rate = round((passed_points / total_points) * 100.0, 2) if total_points else 0.0

    categories = [
        CategoryCoverageRead(
            category=cat,
            total=cat_total[cat],
            covered=cat_cov[cat],
            rate=round((cat_cov[cat] / cat_total[cat]) * 100.0, 2) if cat_total[cat] else 0.0,
            executed=cat_exec[cat],
            passed=cat_pass[cat],
            failed=cat_fail[cat],
            indeterminate=cat_indet[cat],
            verified_pass_rate=round((cat_pass[cat] / cat_total[cat]) * 100.0, 2)
            if cat_total[cat]
            else 0.0,
        )
        for cat in cat_total
    ]

    return ProjectCoverageReport(
        project_id=project_id,
        endpoint_count=len(endpoints),
        total_cases=len(all_cases),
        total_points=total_points,
        covered_points=covered_points,
        coverage_rate=design_rate,
        design_coverage_rate=design_rate,
        verified_pass_rate=verified_rate,
        executed_points=executed_points,
        passed_points=passed_points,
        failed_points=failed_points,
        indeterminate_points=indeterminate_points,
        status_counts=status_counts,
        categories=categories,
        endpoints=ep_reports,
    )


def recommend_flow_order(endpoints: Sequence[ApiEndpoint]) -> list[ApiEndpoint]:
    """Heuristically sort endpoints into a natural lifecycle execution order."""

    def _priority_key(item: tuple[int, ApiEndpoint]) -> tuple[int, int, int]:
        idx, ep = item
        method = ep.method.upper()
        lower_path = ep.path.lower()
        param_count = len(re.findall(r"\{[^{}]+\}", lower_path))

        if method == "POST" and any(kw in lower_path for kw in ("register", "signup")):
            bucket = 0
        elif method == "POST" and any(kw in lower_path for kw in ("login", "token", "signin")):
            bucket = 1
        elif method == "POST" and param_count == 0:
            bucket = 2
        elif method == "GET" and param_count == 0:
            bucket = 3
        elif method == "POST":
            bucket = 4
        elif method == "GET":
            bucket = 5
        elif method in {"PUT", "PATCH"}:
            bucket = 6
        elif method == "DELETE":
            bucket = 7
        else:
            bucket = 8
        return (bucket, param_count, idx)

    return [ep for _, ep in sorted(enumerate(endpoints), key=_priority_key)]
