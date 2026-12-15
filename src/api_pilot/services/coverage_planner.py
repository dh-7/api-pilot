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
    LoadProfile,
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
_INFO_LEAK_NEEDLES: tuple[str, ...] = (
    "Traceback (most recent call last)",
    "SQLSyntaxError",
    "OperationalError",
    "sqlalchemy.exc",
    "Internal Server Error",
    "password_hash",
)
_READ_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_WRITE_HTTP_METHODS = frozenset({"POST", "PUT", "PATCH"})
_STANDARD_HTTP_METHODS = ("GET", "POST", "PUT", "DELETE", "PATCH")
_DEFAULT_READ_LOAD_PROFILE: dict[str, Any] = {
    "concurrency": 5,
    "total_requests": 20,
    "timeout_seconds": 15.0,
}
_DEFAULT_WRITE_LOAD_PROFILE: dict[str, Any] = {
    "concurrency": 3,
    "total_requests": 6,
    "timeout_seconds": 15.0,
}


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


def _build_unique_string_for_length(
    length: int,
    *,
    field_name: str = "",
    schema: dict[str, Any] | None = None,
) -> str:
    """Build exact-length string, embedding random token when feasible to prevent collisions."""
    if length <= 0:
        return ""
    fmt = str((schema or {}).get("format", "")).lower()
    lowered = field_name.lower()
    if fmt == "email" or "email" in lowered:
        if length < 5:
            return "a" * length
        if length == 5:
            return "a@b.c"
        rem = length - 5
        if rem <= 256:
            return f"{{{{$random_str({rem})}}}}@t.co"
        return ("a" * (rem - 256)) + "{{$random_str(256)}}@t.co"
    if length <= 256:
        return f"{{{{$random_str({length})}}}}"
    return ("a" * (length - 12)) + "{{$random_str(12)}}"


def _freeze_random_templates(value: Any) -> Any:
    """Replace dynamic random placeholders with static deterministic literals for race probing."""
    if isinstance(value, str):
        out = value.replace("{{$random_email}}", "race_probe@example.com")
        out = out.replace("{{$random_phone}}", "13800138000")
        out = re.sub(r"\{\{\s*\$random_str(?:\([^)]*\))?\s*\}\}", "racefixed123", out)
        out = re.sub(r"\{\{\s*\$random_int(?:\([^)]*\))?\s*\}\}", "42", out)
        out = out.replace("{{$uuid}}", "123e4567-e89b-12d3-a456-426614174000")
        return out
    if isinstance(value, list):
        return [_freeze_random_templates(item) for item in value]
    if isinstance(value, dict):
        return {k: _freeze_random_templates(v) for k, v in value.items()}
    return value


def _has_nonempty_2xx_response_schema(resp_schema: dict[str, Any]) -> bool:
    """Return True if endpoint response_schema declares a non-empty 2xx JSON Schema."""
    primary = resp_schema.get("schema")
    if isinstance(primary, dict) and primary:
        return True
    responses = resp_schema.get("responses")
    if isinstance(responses, dict):
        for code, entry in responses.items():
            if str(code).isdigit() and 200 <= int(str(code)) < 300:
                if (
                    isinstance(entry, dict)
                    and isinstance(entry.get("schema"), dict)
                    and entry["schema"]
                ):
                    return True
    return False


def _detect_response_id_jsonpath(resp_schema: dict[str, Any]) -> str | None:
    """Heuristically locate an id field JSONPath in a 2xx response schema if present."""
    schema_obj: dict[str, Any] | None = None
    if isinstance(resp_schema.get("schema"), dict) and resp_schema["schema"]:
        schema_obj = resp_schema["schema"]
    elif isinstance(resp_schema.get("responses"), dict):
        for code, entry in resp_schema["responses"].items():
            if str(code).isdigit() and 200 <= int(str(code)) < 300:
                if (
                    isinstance(entry, dict)
                    and isinstance(entry.get("schema"), dict)
                    and entry["schema"]
                ):
                    schema_obj = entry["schema"]
                    break
    if not isinstance(schema_obj, dict):
        return None
    props = schema_obj.get("properties")
    if not isinstance(props, dict):
        return None
    if "id" in props:
        return "$.id"
    data_schema = props.get("data")
    if isinstance(data_schema, dict):
        data_props = data_schema.get("properties")
        if isinstance(data_props, dict) and "id" in data_props:
            return "$.data.id"
    return None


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
    sibling_methods: Sequence[str] | None = None,
    business_rules: Sequence[str] | None = None,
    role_matrix: Sequence[str] | None = None,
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

        # Const validation
        if "const" in schema:
            _add_point(
                PlannedCoveragePoint(
                    key=f"param:const:{target_id}",
                    category="param_validation",
                    title=f"常量 const 违背 {target_id}",
                    description=f"向 {target_id} 传入非固定值 {schema['const']!r}",
                    expected_statuses=validation_statuses,
                    source="contract",
                )
            )

        # Required non-nullable JSON body field null check
        if (
            loc == "body"
            and f.body_kind == "json"
            and f.required
            and not f.is_file
            and schema.get("nullable") is not True
        ):
            _add_point(
                PlannedCoveragePoint(
                    key=f"param:null:{target_id}",
                    category="param_validation",
                    title=f"必填非空字段传 null {target_id}",
                    description=f"向非 nullable 必填字段 {target_id} 传入 null",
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
            if ("minimum" in schema or "maximum" in schema) and "multipleOf" not in schema:
                _add_point(
                    PlannedCoveragePoint(
                        key=f"boundary:on_point:{target_id}",
                        category="boundary",
                        title=f"数值合法临界值 (On-Point) {target_id}",
                        description=f"向 {target_id} 传入恰好等于边界约束的合法极值",
                        expected_statuses=[ok_status],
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
                if (
                    has_explicit_len
                    and not schema.get("pattern")
                    and not schema.get("enum")
                    and "const" not in schema
                    and (
                        (isinstance(schema.get("minLength"), int) and schema["minLength"] > 0)
                        or (isinstance(max_len, int) and 0 < max_len < _MAX_SAFE_STR_LEN)
                    )
                ):
                    _add_point(
                        PlannedCoveragePoint(
                            key=f"boundary:on_point:{target_id}",
                            category="boundary",
                            title=f"字符串合法临界长度 (On-Point) {target_id}",
                            description=(
                                f"向 {target_id} 传入恰好等于 minLength/maxLength 的合法字符串"
                            ),
                            expected_statuses=[ok_status],
                            source="contract",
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
            if (isinstance(min_items, int) and 0 < min_items < _MAX_SAFE_ARRAY_ITEMS) or (
                isinstance(max_items, int) and 0 < max_items < _MAX_SAFE_ARRAY_ITEMS
            ):
                _add_point(
                    PlannedCoveragePoint(
                        key=f"boundary:on_point:{target_id}",
                        category="boundary",
                        title=f"数组元素数合法临界 (On-Point) {target_id}",
                        description=f"向 {target_id} 传入恰好等于 minItems/maxItems 的合法数组",
                        expected_statuses=[ok_status],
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
        if obj_c.min_properties is not None:
            _add_point(
                PlannedCoveragePoint(
                    key=f"param:min_props:{prefix}",
                    category="param_validation",
                    title=f"对象属性数量低于 minProperties ({prefix})",
                    description=f"向 {prefix} 传入少于 {obj_c.min_properties} 个属性，预期拒绝",
                    expected_statuses=validation_statuses,
                    source="contract",
                )
            )
        if obj_c.max_properties is not None:
            _add_point(
                PlannedCoveragePoint(
                    key=f"param:max_props:{prefix}",
                    category="param_validation",
                    title=f"对象属性数量超过 maxProperties ({prefix})",
                    description=f"向 {prefix} 传入超过 {obj_c.max_properties} 个属性，预期拒绝",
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

    # Protocol-level negative probes for JSON request bodies & disallowed HTTP methods
    if walk.body_kind == "json" and isinstance(walk.body_schema, dict) and walk.body_schema:
        _add_point(
            PlannedCoveragePoint(
                key="negative:malformed_body",
                category="negative",
                title="畸形原始 JSON 报文拦截",
                description="发送语法非法的原始 JSON 字符串，预期返回 400/422 且不泄露内部堆栈",
                expected_statuses=validation_statuses,
                source="heuristic",
            )
        )
        _add_point(
            PlannedCoveragePoint(
                key="negative:unsupported_content_type",
                category="negative",
                title="不支持的 Content-Type 拦截",
                description="携带 text/plain Content-Type 发送请求体，预期返回 400/415/422",
                expected_statuses=[400, 415, 422],
                source="heuristic",
            )
        )

    if sibling_methods is not None:
        used_methods = {str(m).upper() for m in sibling_methods} | {method}
        disallowed = [m for m in _STANDARD_HTTP_METHODS if m not in used_methods]
        if disallowed:
            _add_point(
                PlannedCoveragePoint(
                    key="negative:method_not_allowed",
                    category="negative",
                    title=f"未允许 HTTP 方法拦截 ({disallowed[0]})",
                    description=f"向 {path} 发送未注册方法 {disallowed[0]}，预期返回 405",
                    expected_statuses=[405],
                    source="heuristic",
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
                description="传入 SQLi / XSS / 路径遍历 / 命令注入载荷，验证服务安全过滤不崩溃",
                expected_statuses=[ok_status, 400, 401, 403, 422],
                source="heuristic",
            )
        )

    root_obj_forbids_extra = any(
        oc.path == "$" and oc.additional_properties_forbidden for oc in walk.object_constraints
    )
    if (
        walk.body_kind == "json"
        and isinstance(walk.body_schema, dict)
        and (
            _resolve_schema_type(walk.body_schema) == "object"
            or isinstance(walk.body_schema.get("properties"), dict)
        )
        and not root_obj_forbids_extra
    ):
        _add_point(
            PlannedCoveragePoint(
                key="security:mass_assignment",
                category="security",
                title="批量赋值越权探测 (Mass Assignment)",
                description="向请求体注入 is_admin/role 等特权字段，验证服务端安全忽略或拦截",
                expected_statuses=[ok_status, *validation_statuses, 403],
                source="heuristic",
            )
        )

    _add_point(
        PlannedCoveragePoint(
            key="security:info_leak",
            category="security",
            title="敏感堆栈与内部信息防泄露",
            description="校验异常/安全探测响应不泄露 Traceback、SQL 异常或密码哈希等敏感字样",
            expected_statuses=[ok_status, *validation_statuses, 401, 403, 404],
            source="heuristic",
        )
    )

    clean_roles = [str(r).strip() for r in (role_matrix or []) if str(r).strip()]
    if clean_roles:
        _add_point(
            PlannedCoveragePoint(
                key="security:vertical_rbac",
                category="security",
                title="多角色垂直权限隔离 (RBAC)",
                description=f"基于角色矩阵（{', '.join(clean_roles)}）验证低权限角色越权拦截",
                expected_statuses=[401, 403],
                source="contract",
            )
        )

    _add_point(
        PlannedCoveragePoint(
            key="performance:latency",
            category="performance",
            title="单次请求响应耗时阈值",
            description="校验单次正向请求响应耗时满足 response_time_lt 阈值",
            expected_statuses=[ok_status],
            source="heuristic",
        )
    )
    _add_point(
        PlannedCoveragePoint(
            key="performance:load",
            category="performance",
            title="并发压测吞吐与 P95 延迟",
            description="通过 load_profile 执行并发施压，校验 P95 延迟、错误率与 RPS 达标",
            expected_statuses=[ok_status],
            source="heuristic",
        )
    )

    replay_expected = (
        [ok_status]
        if method in _READ_HTTP_METHODS
        else ([ok_status, 204, 404] if method == "DELETE" else [ok_status, 400, 409, 422])
    )
    _add_point(
        PlannedCoveragePoint(
            key="idempotency:replay",
            category="idempotency",
            title="重复重放幂等性校验",
            description=f"连续重放 {method} {path} 请求（repeat>=2），验证状态序列与响应一致/防重",
            expected_statuses=replay_expected,
            source="heuristic",
        )
    )
    if method in _WRITE_HTTP_METHODS:
        _add_point(
            PlannedCoveragePoint(
                key="idempotency:concurrent_race",
                category="idempotency",
                title="并发写入竞态与防重保护",
                description=f"并发发送相同写载荷至 {method} {path}，验证无 5xx 崩溃与防重保护",
                expected_statuses=[ok_status, 400, 409, 422],
                source="heuristic",
            )
        )

    clean_rules = [str(r).strip() for r in (business_rules or []) if str(r).strip()]
    for idx, rule_text in enumerate(clean_rules, start=1):
        _add_point(
            PlannedCoveragePoint(
                key=f"business:rule_{idx}",
                category="business",
                title=f"业务规则 #{idx}: {rule_text[:48]}",
                description=rule_text,
                expected_statuses=[ok_status, *validation_statuses, 409],
                source="contract",
            )
        )

    return points


def plan_advisory_points(
    endpoint: ApiEndpoint,
    *,
    has_business_rules: bool = False,
    has_role_matrix: bool = False,
) -> list[CoveragePointRead]:
    """Return non-contract business/security advisories excluded from deterministic coverage."""
    advisories: list[CoveragePointRead] = []
    method = endpoint.method.upper()
    req_schema = dict(endpoint.request_schema or {})
    if method in {"POST", "PUT", "PATCH", "DELETE"} and not has_business_rules:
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
    if req_schema.get("security") and not has_role_matrix:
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


def build_baseline_request(
    endpoint: ApiEndpoint,
    walk: SchemaWalkResult | None = None,
) -> dict[str, Any]:
    """Construct a valid baseline HTTP request structure from an endpoint's schemas."""
    req_schema = dict(endpoint.request_schema or {})
    resolved_walk = walk if walk is not None else walk_request_schema(req_schema)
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
    if isinstance(resolved_walk.body_schema, dict) and resolved_walk.body_schema:
        if resolved_walk.body_kind == "multipart":
            mp_body: dict[str, Any] = {}
            props = resolved_walk.body_schema.get("properties") or {}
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
            body_payload = sample_valid_value(resolved_walk.body_schema)

    return {
        "method": method,
        "path": rendered_path,
        "raw_path": path,
        "headers": headers,
        "cookies": cookies,
        "query": query,
        "body_kind": resolved_walk.body_kind,
        "body_payload": body_payload,
    }


_build_baseline_request = build_baseline_request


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
                if isinstance(schema.get("enum"), list) and schema["enum"]:
                    h_copy = dict(baseline["headers"])
                    h_copy[f.name] = "__INVALID_ENUM__"
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"请求头非法枚举_{f.name}",
                            probe_point=f"param:enum:{target_id}",
                            expected_status=validation_statuses,
                            header_override=h_copy,
                        )
                    )
                fmt_h = str(schema.get("format", "")).lower()
                if fmt_h in {"email", "uuid", "date-time", "date", "uri", "ipv4"} or schema.get(
                    "pattern"
                ):
                    h_copy = dict(baseline["headers"])
                    h_copy[f.name] = "!@#invalid_format!@#"
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"请求头格式错误_{f.name}",
                            probe_point=f"param:format:{target_id}",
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
                if isinstance(schema.get("enum"), list) and schema["enum"]:
                    c_copy = dict(baseline["cookies"])
                    c_copy[f.name] = "__INVALID_ENUM__"
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"Cookie非法枚举_{f.name}",
                            probe_point=f"param:enum:{target_id}",
                            expected_status=validation_statuses,
                            cookie_override=c_copy,
                        )
                    )
                fmt_c = str(schema.get("format", "")).lower()
                if fmt_c in {"email", "uuid", "date-time", "date", "uri", "ipv4"} or schema.get(
                    "pattern"
                ):
                    c_copy = dict(baseline["cookies"])
                    c_copy[f.name] = "!@#invalid_format!@#"
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"Cookie格式错误_{f.name}",
                            probe_point=f"param:format:{target_id}",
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

                if "const" in schema:
                    bad_const = (
                        "__INVALID_CONST__"
                        if schema["const"] != "__INVALID_CONST__"
                        else 999999
                    )
                    const_body = _set_nested_path(baseline["body_payload"], f.segments, bad_const)
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"违背常量const_{fpath}",
                            probe_point=f"param:const:{target_id}",
                            expected_status=validation_statuses,
                            body_override=const_body,
                        )
                    )

                if (
                    body_kind == "json"
                    and f.required
                    and schema.get("nullable") is not True
                ):
                    null_body = _set_nested_path(baseline["body_payload"], f.segments, None)
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"必填字段传null_{fpath}",
                            probe_point=f"param:null:{target_id}",
                            expected_status=validation_statuses,
                            body_override=null_body,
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
                fmt_q = str(schema.get("format", "")).lower()
                if fmt_q in {"email", "uuid", "date-time", "date", "uri", "ipv4"} or schema.get(
                    "pattern"
                ):
                    q_copy = dict(baseline["query"])
                    q_copy[f.name] = "!@#invalid_format!@#"
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"查询参数格式错误_{f.name}",
                            probe_point=f"param:format:{target_id}",
                            expected_status=validation_statuses,
                            query_override=q_copy,
                        )
                    )
                if (
                    stype in {"integer", "number"}
                    and isinstance(schema.get("multipleOf"), (int, float))
                    and schema["multipleOf"] > 0
                ):
                    step_q = schema["multipleOf"]
                    bad_mult_q: Any = (
                        (int(step_q) + 1)
                        if stype == "integer" and int(step_q) > 1
                        else round(float(step_q) * 1.37, 4)
                    )
                    q_copy = dict(baseline["query"])
                    q_copy[f.name] = bad_mult_q
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"查询参数违背步长_{f.name}",
                            probe_point=f"param:multiple_of:{target_id}",
                            expected_status=validation_statuses,
                            query_override=q_copy,
                        )
                    )

        # Object-level constraints: dependentRequired, additionalProperties, min/maxProperties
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
                if obj_c.min_properties is not None and obj_c.min_properties > 0:
                    min_p_body = _set_nested_path(baseline["body_payload"], obj_c.segments, {})
                    neg_rows.append(
                        _make_row_template(
                            row_name=f"属性数量低于minProperties_{obj_c.path}",
                            probe_point=f"param:min_props:{prefix}",
                            expected_status=validation_statuses,
                            body_override=min_p_body,
                        )
                    )
                if obj_c.max_properties is not None:
                    base_obj = copy.deepcopy(baseline["body_payload"])
                    if isinstance(base_obj, dict):
                        cur = base_obj
                        for seg in obj_c.segments:
                            if seg != "[]" and isinstance(cur, dict):
                                cur = cur.get(seg, {})
                        if isinstance(cur, dict):
                            extra_needed = max(1, (obj_c.max_properties + 1) - len(cur))
                            for e_idx in range(extra_needed):
                                cur[f"__extra_prop_{e_idx}"] = "v"
                            neg_rows.append(
                                _make_row_template(
                                    row_name=f"属性数量超过maxProperties_{obj_c.path}",
                                    probe_point=f"param:max_props:{prefix}",
                                    expected_status=validation_statuses,
                                    body_override=base_obj,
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
                    AssertionRule(type="status_code", target="", expected="{{expected_status}}"),
                    AssertionRule(
                        type="body_not_contains",
                        target="",
                        expected=list(_INFO_LEAK_NEEDLES),
                    ),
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
                if "multipleOf" not in schema:
                    if isinstance(schema.get("minimum"), (int, float)):
                        boundary_candidates.append(
                            (
                                f"{fpath}_合法下界OnPoint",
                                f"boundary:on_point:{target_id}",
                                schema["minimum"],
                                [ok_status],
                            )
                        )
                    if isinstance(schema.get("maximum"), (int, float)):
                        boundary_candidates.append(
                            (
                                f"{fpath}_合法上界OnPoint",
                                f"boundary:on_point:{target_id}",
                                schema["maximum"],
                                [ok_status],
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
                    ws_len = max(3, min_len if isinstance(min_len, int) else 3)
                    if not isinstance(max_len, int) or ws_len <= max_len:
                        boundary_candidates.append(
                            (
                                f"{fpath}_纯空白字符串",
                                f"boundary:string_len:{target_id}",
                                " " * ws_len,
                                validation_statuses
                                if schema.get("pattern")
                                else [ok_status, *validation_statuses],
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
                has_explicit_len = "minLength" in schema or "maxLength" in schema
                if (
                    has_explicit_len
                    and not schema.get("pattern")
                    and not schema.get("enum")
                    and "const" not in schema
                ):
                    if isinstance(min_len, int) and min_len > 0:
                        boundary_candidates.append(
                            (
                                f"{fpath}_合法最小长度OnPoint",
                                f"boundary:on_point:{target_id}",
                                _build_unique_string_for_length(
                                    min_len, field_name=f.name, schema=schema
                                ),
                                [ok_status],
                            )
                        )
                    if isinstance(max_len, int) and 0 < max_len < _MAX_SAFE_STR_LEN:
                        boundary_candidates.append(
                            (
                                f"{fpath}_合法最大长度OnPoint",
                                f"boundary:on_point:{target_id}",
                                _build_unique_string_for_length(
                                    max_len, field_name=f.name, schema=schema
                                ),
                                [ok_status],
                            )
                        )
                fmt_str = str(schema.get("format", "")).lower()
                if (
                    not schema.get("pattern")
                    and not schema.get("enum")
                    and "const" not in schema
                    and fmt_str not in {"email", "uuid", "date-time", "date", "uri", "ipv4"}
                    and "email" not in f.name.lower()
                    and (not isinstance(min_len, int) or min_len <= 10)
                    and (not isinstance(max_len, int) or max_len >= 16)
                ):
                    boundary_candidates.append(
                        (
                            f"{fpath}_Unicode与Emoji边界",
                            f"boundary:string_len:{target_id}",
                            "测试_🚀_{{$random_str(4)}}",
                            [ok_status, *validation_statuses],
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
                if isinstance(min_items, int) and 0 < min_items < _MAX_SAFE_ARRAY_ITEMS:
                    on_min_arr = [
                        sample_valid_value(schema.get("items"), field_name=f"{f.name}_{idx}")
                        for idx in range(min_items)
                    ]
                    if schema.get("uniqueItems") and len(on_min_arr) > 1:
                        on_min_arr = [
                            (v + i if isinstance(v, int) and not isinstance(v, bool) else v)
                            for i, v in enumerate(on_min_arr)
                        ]
                    boundary_candidates.append(
                        (
                            f"{fpath}_合法最小数组长度OnPoint",
                            f"boundary:on_point:{target_id}",
                            on_min_arr,
                            [ok_status],
                        )
                    )
                if isinstance(max_items, int) and 0 < max_items < _MAX_SAFE_ARRAY_ITEMS:
                    on_max_arr = [
                        sample_valid_value(schema.get("items"), field_name=f"{f.name}_{idx}")
                        for idx in range(max_items)
                    ]
                    if schema.get("uniqueItems") and len(on_max_arr) > 1:
                        on_max_arr = [
                            (v + i if isinstance(v, int) and not isinstance(v, bool) else v)
                            for i, v in enumerate(on_max_arr)
                        ]
                    boundary_candidates.append(
                        (
                            f"{fpath}_合法最大数组长度OnPoint",
                            f"boundary:on_point:{target_id}",
                            on_max_arr,
                            [ok_status],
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

    # 3. Pairwise Positive Combination + oneOf/anyOf Combinator Matrix
    if "positive" in strategies:
        pw_factors = _collect_pairwise_factors(fields)
        pos_rows: list[dict[str, Any]] = []
        pos_points: list[str] = []
        if len(pw_factors) >= 2:
            combos = generate_pairwise_combinations(pw_factors, max_rows=32)
            field_by_key = {f"{f.location}.{f.path}": f for f in fields}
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
                pos_rows.append(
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
            pos_points.extend(["positive:pairwise", "positive:optional_params"])

        if walk.variants and baseline["body_payload"] is not None:
            for variant in walk.variants:
                v_prefix = f"body.{variant.path}" if variant.path != "$" else "body"
                probe = f"param:combinator:{v_prefix}:{variant.combinator}[{variant.index}]"
                variant_val = sample_valid_value(variant.schema, field_name=variant.path)
                b_variant = _set_nested_path(
                    baseline["body_payload"],
                    variant.segments,
                    variant_val,
                )
                pos_rows.append(
                    _flatten_form_fields_into_row(
                        _make_row_template(
                            row_name=f"分支_{variant.combinator}_{variant.index}_{v_prefix}",
                            probe_point=probe,
                            expected_status=ok_status,
                            body_override=b_variant,
                        )
                    )
                )
                if probe not in pos_points:
                    pos_points.append(probe)

        if pos_rows:
            filename = f"{slug}_pairwise_matrix.yaml"
            data_file = f"data/{filename}"
            code_slug = (
                re.sub(r"[^A-Za-z0-9]+", "_", module_name.upper()).strip("_")[:10] or "API"
            )
            pos_assertions: list[AssertionRule] = [
                AssertionRule(type="status_code", target="", expected="{{expected_status}}")
            ]
            if _has_nonempty_2xx_response_schema(resp_schema):
                pos_assertions.append(AssertionRule(type="json_schema", target="$", expected=None))
            spec = TestCaseSpec(
                case_code=f"TC_{code_slug}_PW_DDT_{endpoint.id}",
                module=module_name,
                name=f"{endpoint.method.upper()} {endpoint.path} - 正交与分支组合矩阵 (DDT)",
                case_type="positive",
                priority="P1",
                preconditions=["目标服务可达且鉴权前置变量已就绪"],
                steps=[
                    f"1. 从数据文件 {data_file} 加载正交组合与条件分支测试行",
                    "2. 逐行发送组合请求并校验正常返回与响应契约",
                ],
                test_data={"data_file": data_file, "row_count": len(pos_rows)},
                expected_result=f"所有正交与分支组合行均正常返回 HTTP {ok_status}",
                data_file=data_file,
                coverage_points=pos_points,
                request=_template_request_for_matrix(include_body=has_body),
                assertions=pos_assertions,
            )
            results.append(
                SynthesizedDdtMatrix(
                    filename=filename,
                    data_file=data_file,
                    rows=pos_rows,
                    case_spec=spec,
                )
            )

    return results


def synthesize_protocol_and_non_functional_cases(
    endpoint: ApiEndpoint,
    *,
    strategies: Sequence[CaseType],
    sibling_methods: Sequence[str] | None = None,
    load_profile: dict[str, Any] | None = None,
    business_rules: Sequence[str] | None = None,
    role_matrix: Sequence[str] | None = None,
) -> list[TestCaseSpec]:
    """Synthesize protocol-negative, inline security DDT, performance, and idempotency cases."""
    req_schema = dict(endpoint.request_schema or {})
    resp_schema = dict(endpoint.response_schema or {})
    walk = walk_request_schema(req_schema)
    fields = walk.fields
    baseline = _build_baseline_request(endpoint, walk)
    method = endpoint.method.upper()
    ok_status = _extract_primary_2xx_status(method, resp_schema)
    error_statuses = _extract_error_statuses(resp_schema)
    validation_statuses = [c for c in error_statuses if c in {400, 422}] or [400, 422]
    module_name = infer_module_from_path(endpoint.path, endpoint.tags)
    code_slug = re.sub(r"[^A-Za-z0-9]+", "_", module_name.upper()).strip("_")[:10] or "API"
    extra_cases: list[TestCaseSpec] = []

    def _build_body_request_kwargs(body_payload: Any) -> dict[str, Any]:
        if body_payload is None:
            return {"json_body": None}
        if baseline["body_kind"] == "form" and isinstance(body_payload, dict):
            return {"form_body": body_payload}
        if baseline["body_kind"] == "multipart" and isinstance(body_payload, dict):
            return {"multipart_body": body_payload}
        return {"json_body": body_payload}

    # 1. Protocol-level Negative Probes (malformed JSON, unsupported Content-Type, 405)
    if "negative" in strategies:
        if walk.body_kind == "json" and isinstance(walk.body_schema, dict) and walk.body_schema:
            malformed_headers = dict(baseline["headers"])
            malformed_headers["Content-Type"] = "application/json"
            extra_cases.append(
                TestCaseSpec(
                    case_code=f"TC_{code_slug}_MALFORMED_{endpoint.id}",
                    module=module_name,
                    name=f"{method} {endpoint.path} - 异常 - 畸形原始JSON报文拦截",
                    case_type="negative",
                    priority="P2",
                    preconditions=["目标服务可达且鉴权前置变量已就绪"],
                    steps=[
                        "1. 构造语法非法的原始 JSON 字符串报文",
                        f"2. 发送 {method} {endpoint.path} 并校验返回 400/422 且无内部堆栈泄露",
                    ],
                    test_data={"raw_body": "{malformed_json"},
                    expected_result=(
                        f"服务端拦截畸形 JSON 返回 {validation_statuses} 且不泄露内部堆栈"
                    ),
                    coverage_points=["negative:malformed_body", "security:info_leak"],
                    request=RequestSpec(
                        method=method,
                        path=baseline["path"],
                        headers=malformed_headers,
                        cookies=dict(baseline["cookies"]),
                        query=dict(baseline["query"]),
                        raw_body="{malformed_json",
                    ),
                    assertions=[
                        AssertionRule(type="status_code", target="", expected=validation_statuses),
                        AssertionRule(
                            type="body_not_contains",
                            target="",
                            expected=list(_INFO_LEAK_NEEDLES),
                        ),
                    ],
                )
            )
            bad_ct_headers = dict(baseline["headers"])
            bad_ct_headers["Content-Type"] = "text/plain"
            extra_cases.append(
                TestCaseSpec(
                    case_code=f"TC_{code_slug}_BAD_CT_{endpoint.id}",
                    module=module_name,
                    name=f"{method} {endpoint.path} - 异常 - 不支持的Content-Type拦截",
                    case_type="negative",
                    priority="P2",
                    preconditions=["目标服务可达且鉴权前置变量已就绪"],
                    steps=[
                        "1. 将 Content-Type 设为 text/plain 并发送非 JSON 文本体",
                        f"2. 发送 {method} {endpoint.path} 并校验返回 400/415/422",
                    ],
                    test_data={"content_type": "text/plain", "raw_body": "plain=text"},
                    expected_result="服务端拒绝不支持的媒体类型，返回 HTTP 400/415/422",
                    coverage_points=["negative:unsupported_content_type"],
                    request=RequestSpec(
                        method=method,
                        path=baseline["path"],
                        headers=bad_ct_headers,
                        cookies=dict(baseline["cookies"]),
                        query=dict(baseline["query"]),
                        raw_body="plain=text",
                    ),
                    assertions=[
                        AssertionRule(type="status_code", target="", expected=[400, 415, 422]),
                        AssertionRule(
                            type="body_not_contains",
                            target="",
                            expected=list(_INFO_LEAK_NEEDLES),
                        ),
                    ],
                )
            )

        if sibling_methods is not None:
            used_methods = {str(m).upper() for m in sibling_methods} | {method}
            disallowed = [m for m in _STANDARD_HTTP_METHODS if m not in used_methods]
            if disallowed:
                disallowed_method = disallowed[0]
                extra_cases.append(
                    TestCaseSpec(
                        case_code=f"TC_{code_slug}_405_{endpoint.id}",
                        module=module_name,
                        name=(
                            f"{method} {endpoint.path} - 异常 - "
                            f"不支持方法 {disallowed_method} 返回405"
                        ),
                        case_type="negative",
                        priority="P2",
                        preconditions=["目标服务可达"],
                        steps=[
                            f"1. 使用未注册方法 {disallowed_method} 请求 {endpoint.path}",
                            "2. 校验返回 HTTP 405 Method Not Allowed",
                        ],
                        test_data={"method": disallowed_method, "path": baseline["path"]},
                        expected_result="返回 HTTP 405 且不泄露堆栈信息",
                        coverage_points=["negative:method_not_allowed"],
                        request=RequestSpec(
                            method=disallowed_method,
                            path=baseline["path"],
                            headers=dict(baseline["headers"]),
                            cookies=dict(baseline["cookies"]),
                            query=dict(baseline["query"]),
                        ),
                        assertions=[
                            AssertionRule(type="status_code", target="", expected=[405, 400, 404]),
                            AssertionRule(
                                type="body_not_contains",
                                target="",
                                expected=list(_INFO_LEAK_NEEDLES),
                            ),
                        ],
                    )
                )

    # 2. Inline DDT Security Matrix (no extra data_file on disk)
    if "security" in strategies:
        sec_rows: list[dict[str, Any]] = []
        query_keys = list((req_schema.get("query_params") or {}).keys())
        all_header_keys = list(dict.fromkeys([*baseline["headers"].keys()]))
        has_body = baseline["body_payload"] is not None

        def _make_sec_row(
            *,
            row_name: str,
            probe_point: str,
            expected_status: int | list[int],
            header_override: dict[str, Any] | None = None,
            query_override: dict[str, Any] | None = None,
            body_override: Any = "__KEEP__",
        ) -> dict[str, Any]:
            row: dict[str, Any] = {
                "row_name": row_name,
                "probe_point": probe_point,
                "expected_status": expected_status,
            }
            eff_q = query_override if query_override is not None else baseline["query"]
            for qk in query_keys:
                row[f"q_{qk}"] = eff_q.get(qk, OMIT_SENTINEL)
            eff_h = dict(header_override if header_override is not None else baseline["headers"])
            for hk in all_header_keys:
                safe_hk = re.sub(r"[^a-zA-Z0-9_]", "_", hk)
                row[f"h_{safe_hk}"] = eff_h.get(hk, OMIT_SENTINEL)
            if body_override != "__KEEP__":
                row["body_payload"] = body_override
            elif has_body:
                row["body_payload"] = copy.deepcopy(baseline["body_payload"])
            return row

        if req_schema.get("security"):
            no_auth_h = {
                k: v
                for k, v in baseline["headers"].items()
                if k.lower() not in {"authorization", "x-api-key"}
            }
            sec_rows.append(
                _make_sec_row(
                    row_name="未携带认证凭据",
                    probe_point="security:missing_auth",
                    expected_status=[401, 403],
                    header_override=no_auth_h,
                )
            )
            tampered_h = dict(baseline["headers"])
            if any(k.lower() == "authorization" for k in tampered_h):
                tampered_h["Authorization"] = "Bearer invalid.tampered.token"
            else:
                for k in list(tampered_h):
                    if "key" in k.lower() or "token" in k.lower():
                        tampered_h[k] = "invalid_tampered_key"
            sec_rows.append(
                _make_sec_row(
                    row_name="篡改或无效Token",
                    probe_point="security:invalid_token",
                    expected_status=[401, 403],
                    header_override=tampered_h,
                )
            )
            expired_h = dict(baseline["headers"])
            if any(k.lower() == "authorization" for k in expired_h):
                expired_h["Authorization"] = (
                    "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
                    "eyJzdWIiOiIxIiwiZXhwIjoxfQ.invalid_sig"
                )
                sec_rows.append(
                    _make_sec_row(
                        row_name="过期JWT令牌拦截",
                        probe_point="security:invalid_token",
                        expected_status=[401, 403],
                        header_override=expired_h,
                    )
                )

        # Pick best injectable string field (prefer query, then body without pattern/enum)
        string_fields = [
            f
            for f in fields
            if f.location in {"query", "body"}
            and not f.is_file
            and _resolve_schema_type(f.schema) == "string"
            and not f.schema.get("enum")
            and "const" not in f.schema
        ]
        target_str_field = next(
            (f for f in string_fields if not f.schema.get("pattern")),
            string_fields[0] if string_fields else None,
        )
        if target_str_field is not None:
            raw_max = target_str_field.schema.get("maxLength")
            max_l = int(raw_max) if isinstance(raw_max, int) else 256
            inject_payloads: list[tuple[str, str]] = [
                ("SQL注入探测", "' OR '1'='1"),
                ("XSS载荷探测", "<script>alert(1)</script>"),
                ("路径遍历探测", "../../etc/passwd"),
                ("命令注入探测", ";id"),
            ]
            for inj_label, inj_val in inject_payloads:
                effective_val = inj_val
                if max_l >= len(inj_val) + 6 and any(
                    kw in target_str_field.name.lower() for kw in ("username", "account", "login")
                ):
                    effective_val = f"{inj_val}_{{$random_str(4)}}"
                elif len(effective_val) > max_l:
                    effective_val = effective_val[:max(1, max_l)]
                if target_str_field.location == "query":
                    q_inj = dict(baseline["query"])
                    q_inj[target_str_field.name] = effective_val
                    sec_rows.append(
                        _make_sec_row(
                            row_name=f"{target_str_field.name}_{inj_label}",
                            probe_point="security:injection_probe",
                            expected_status=[ok_status, 400, 401, 403, 422],
                            query_override=q_inj,
                        )
                    )
                elif baseline["body_payload"] is not None:
                    b_inj = _set_nested_path(
                        baseline["body_payload"],
                        target_str_field.segments,
                        effective_val,
                    )
                    sec_rows.append(
                        _make_sec_row(
                            row_name=f"{target_str_field.path}_{inj_label}",
                            probe_point="security:injection_probe",
                            expected_status=[ok_status, 400, 401, 403, 422],
                            body_override=b_inj,
                        )
                    )

        root_obj_forbids_extra = any(
            oc.path == "$" and oc.additional_properties_forbidden for oc in walk.object_constraints
        )
        if (
            walk.body_kind == "json"
            and isinstance(baseline["body_payload"], dict)
            and not root_obj_forbids_extra
        ):
            ma_body = copy.deepcopy(baseline["body_payload"])
            ma_body["is_admin"] = True
            ma_body["role"] = "admin"
            sec_rows.append(
                _make_sec_row(
                    row_name="MassAssignment特权字段注入",
                    probe_point="security:mass_assignment",
                    expected_status=[ok_status, *validation_statuses, 403],
                    body_override=ma_body,
                )
            )

        if sec_rows:
            t_headers = {
                hk: f"{{{{h_{re.sub(r'[^a-zA-Z0-9_]', '_', hk)}}}}}" for hk in all_header_keys
            }
            t_query = {qk: f"{{{{q_{qk}}}}}" for qk in query_keys}
            sec_req_kwargs: dict[str, Any] = {
                "method": method,
                "path": baseline["path"],
                "headers": t_headers,
                "cookies": dict(baseline["cookies"]),
                "query": t_query,
            }
            if has_body and baseline["body_kind"] == "json":
                sec_req_kwargs["json_body"] = "{{body_payload}}"
            elif (
                has_body
                and baseline["body_kind"] in {"form", "multipart"}
                and isinstance(baseline["body_payload"], dict)
            ):
                for row in sec_rows:
                    p_dict = row.pop("body_payload", {})
                    for k in baseline["body_payload"]:
                        safe_k = re.sub(r"[^a-zA-Z0-9_]", "_", str(k))
                        row[f"f_{safe_k}"] = (
                            p_dict.get(k, OMIT_SENTINEL)
                            if isinstance(p_dict, dict)
                            else OMIT_SENTINEL
                        )
                body_tpl_key = (
                    "form_body" if baseline["body_kind"] == "form" else "multipart_body"
                )
                sec_req_kwargs[body_tpl_key] = {
                    str(k): f"{{{{f_{re.sub(r'[^a-zA-Z0-9_]', '_', str(k))}}}}}"
                    for k in baseline["body_payload"]
                }

            sec_points = list(
                dict.fromkeys([*(str(r["probe_point"]) for r in sec_rows), "security:info_leak"])
            )
            extra_cases.append(
                TestCaseSpec(
                    case_code=f"TC_{code_slug}_SEC_DDT_{endpoint.id}",
                    module=module_name,
                    name=f"{method} {endpoint.path} - 安全探测与防泄露矩阵 (DDT)",
                    case_type="security",
                    priority="P1",
                    preconditions=["目标服务可达且鉴权前置变量已就绪"],
                    steps=[
                        "1. 加载内联安全探测参数矩阵（越权/伪造Token/多类注入/Mass Assignment）",
                        "2. 校验响应状态码拦截行为且响应体不泄露敏感堆栈或内部错误",
                    ],
                    test_data={"inline_rows": len(sec_rows)},
                    expected_result="安全探测请求均被安全拦截或忽略特权字段，且零敏感堆栈泄露",
                    parameters=sec_rows,
                    coverage_points=sec_points,
                    request=RequestSpec(**sec_req_kwargs),
                    assertions=[
                        AssertionRule(
                            type="status_code",
                            target="",
                            expected="{{expected_status}}",
                        ),
                        AssertionRule(
                            type="body_not_contains",
                            target="",
                            expected=list(_INFO_LEAK_NEEDLES),
                        ),
                    ],
                )
            )

    # 3. Performance Concurrent Load Baseline
    if "performance" in strategies:
        default_lp = (
            dict(_DEFAULT_READ_LOAD_PROFILE)
            if method in _READ_HTTP_METHODS
            else dict(_DEFAULT_WRITE_LOAD_PROFILE)
        )
        effective_lp = dict(load_profile) if load_profile else default_lp
        lp_model = LoadProfile(**effective_lp)
        extra_cases.append(
            TestCaseSpec(
                case_code=f"TC_{code_slug}_PERF_{endpoint.id}",
                module=module_name,
                name=f"{method} {endpoint.path} - 性能 - 并发吞吐与P95耗时基线",
                case_type="performance",
                priority="P2",
                preconditions=["目标服务可达且鉴权前置变量已就绪"],
                steps=[
                    (
                        f"1. 以 {lp_model.concurrency} 并发共发送 "
                        f"{lp_model.total_requests} 次 {method} {endpoint.path} 请求"
                    ),
                    "2. 校验并发错误率 < 5%、P95 响应耗时 < 2000ms 且吞吐量 RPS > 1",
                ],
                test_data={
                    "load_profile": lp_model.model_dump(),
                    "query": dict(baseline["query"]),
                },
                expected_result="并发错误率低于 5%，P95 延迟低于 2000ms 且 RPS > 1",
                load_profile=lp_model,
                coverage_points=["performance:load", "performance:latency"],
                request=RequestSpec(
                    method=method,
                    path=baseline["path"],
                    headers=dict(baseline["headers"]),
                    cookies=dict(baseline["cookies"]),
                    query=dict(baseline["query"]),
                    **_build_body_request_kwargs(copy.deepcopy(baseline["body_payload"])),
                ),
                assertions=[
                    AssertionRule(type="error_rate_lt", target="", expected=0.05),
                    AssertionRule(type="p95_latency_lt", target="", expected=2000),
                    AssertionRule(type="rps_gt", target="", expected=1),
                ],
            )
        )

    # 4. Idempotency Replay & Concurrent Write Race Probes
    if "idempotency" in strategies:
        if method in _READ_HTTP_METHODS:
            replay_expected: list[Any] = [ok_status, ok_status]
        elif method == "DELETE":
            replay_expected = [ok_status, [ok_status, 204, 404]]
        else:
            replay_expected = [ok_status, [ok_status, 400, 409, 422]]

        replay_assertions: list[AssertionRule] = [
            AssertionRule(type="repeat_statuses_eq", target="", expected=replay_expected),
            AssertionRule(
                type="body_not_contains",
                target="",
                expected=list(_INFO_LEAK_NEEDLES),
            ),
        ]
        id_jsonpath = _detect_response_id_jsonpath(resp_schema)
        if id_jsonpath:
            replay_assertions.append(
                AssertionRule(type="repeat_consistent_jsonpath", target=id_jsonpath, expected=None)
            )

        extra_cases.append(
            TestCaseSpec(
                case_code=f"TC_{code_slug}_IDEM_REPLAY_{endpoint.id}",
                module=module_name,
                name=f"{method} {endpoint.path} - 幂等 - 重复重放状态与结果一致性",
                case_type="idempotency",
                priority="P1",
                preconditions=["目标服务可达且鉴权前置变量已就绪"],
                steps=[
                    f"1. 使用相同参数连续 2 次重放 {method} {endpoint.path} 请求",
                    "2. 校验两次状态码序列与响应核心标识符合幂等或防重规则",
                ],
                test_data={"repeat": 2, "repeat_rerender": False},
                expected_result=f"重放状态序列符合 {replay_expected!r}，无 500 或不一致异常",
                coverage_points=["idempotency:replay"],
                request=RequestSpec(
                    method=method,
                    path=baseline["path"],
                    headers=dict(baseline["headers"]),
                    cookies=dict(baseline["cookies"]),
                    query=dict(baseline["query"]),
                    repeat=2,
                    repeat_rerender=False,
                    **_build_body_request_kwargs(copy.deepcopy(baseline["body_payload"])),
                ),
                assertions=replay_assertions,
            )
        )

        if method in _WRITE_HTTP_METHODS:
            race_lp = LoadProfile(**dict(_DEFAULT_WRITE_LOAD_PROFILE))
            frozen_body = _freeze_random_templates(copy.deepcopy(baseline["body_payload"]))
            frozen_query = _freeze_random_templates(dict(baseline["query"]))
            extra_cases.append(
                TestCaseSpec(
                    case_code=f"TC_{code_slug}_IDEM_RACE_{endpoint.id}",
                    module=module_name,
                    name=f"{method} {endpoint.path} - 幂等 - 并发写入竞态与防重探测",
                    case_type="idempotency",
                    priority="P1",
                    preconditions=["目标服务可达且鉴权前置变量已就绪"],
                    steps=[
                        (
                            f"1. 以 {race_lp.concurrency} 并发共发送 "
                            f"{race_lp.total_requests} 次相同写入载荷至 {method} {endpoint.path}"
                        ),
                        "2. 校验服务端无 5xx 崩溃与敏感堆栈泄露",
                    ],
                    test_data={"load_profile": race_lp.model_dump(), "frozen_race_payload": True},
                    expected_result="并发相同写请求均返回合法业务/防重状态码，无 5xx 崩溃",
                    load_profile=race_lp,
                    coverage_points=["idempotency:concurrent_race"],
                    request=RequestSpec(
                        method=method,
                        path=baseline["path"],
                        headers=dict(baseline["headers"]),
                        cookies=dict(baseline["cookies"]),
                        query=frozen_query,
                        **_build_body_request_kwargs(frozen_body),
                    ),
                    assertions=[
                        AssertionRule(
                            type="status_code",
                            target="",
                            expected=[ok_status, 400, 409, 422],
                        ),
                        AssertionRule(
                            type="success_count_lte",
                            target="",
                            expected=race_lp.total_requests,
                        ),
                        AssertionRule(
                            type="body_not_contains",
                            target="",
                            expected=list(_INFO_LEAK_NEEDLES),
                        ),
                    ],
                )
            )

    # Note: optional business_rules & role_matrix parameters are accepted for forward API parity
    _ = business_rules, role_matrix
    return extra_cases


def select_fast_coverage_points(
    points: Sequence[PlannedCoveragePoint],
    strategies: Sequence[CaseType],
) -> list[PlannedCoveragePoint]:
    """针对 fast 精简档位筛选高价值 P0/P1 核心检查点，抑制低价值字段穷举膨胀。"""
    strategy_set = set(strategies)
    budget = min(8, max(4, len(strategies) * 2))
    selected: list[PlannedCoveragePoint] = []
    seen: set[str] = set()

    def _pick(pt: PlannedCoveragePoint) -> None:
        if pt.key not in seen and len(selected) < budget:
            seen.add(pt.key)
            selected.append(pt)

    # 1) 必选正向主流程
    for pt in points:
        if pt.key == "positive:valid":
            _pick(pt)

    # 2) 按策略分别挑选 1~2 条最具代表性的检查点
    if "security" in strategy_set:
        sec_count = 0
        for pt in points:
            if pt.category == "security" and sec_count < 2:
                _pick(pt)
                sec_count += 1

    if "negative" in strategy_set:
        neg_count = 0
        for pt in points:
            if (
                pt.category in {"param_validation", "error_code"}
                or pt.key.startswith("business:")
            ) and neg_count < 2:
                _pick(pt)
                neg_count += 1

    if "boundary" in strategy_set:
        bnd_count = 0
        for pt in points:
            if pt.category == "boundary" and bnd_count < 2:
                _pick(pt)
                bnd_count += 1

    if "performance" in strategy_set:
        for pt in points:
            if pt.key == "performance:load":
                _pick(pt)
                break

    if "idempotency" in strategy_set:
        for pt in points:
            if pt.key == "idempotency:replay":
                _pick(pt)
                break

    return selected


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
        sig in serialized_req for sig in ("' or ", "<script", "../", "union select", ";id")
    )
    raw_repeat = req.get("repeat")
    repeat_cnt = (
        int(raw_repeat)
        if isinstance(raw_repeat, int) and not isinstance(raw_repeat, bool)
        else 1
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
        "has_load_assertions": bool(
            assertion_types & {"p95_latency_lt", "p99_latency_lt", "rps_gt"}
        ),
        "has_idempotency_assertions": bool(
            assertion_types & {"repeat_statuses_eq", "repeat_consistent_jsonpath"}
        ),
        "has_race_assertions": bool(assertion_types & {"success_count_lte", "error_rate_lt"}),
        "has_body_not_contains": "body_not_contains" in assertion_types,
        "has_raw_body": req.get("raw_body") is not None,
        "repeat": repeat_cnt,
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
            elif point.key == "negative:malformed_body" and item["has_raw_body"]:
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
            elif point.key == "security:info_leak" and item["has_body_not_contains"]:
                hit = True
        elif point.category == "performance":
            if point.key == "performance:load":
                if item["has_load"] or item["has_load_assertions"]:
                    hit = True
            elif item["has_load"] or bool(
                assertion_types
                & {"response_time_lt", "p95_latency_lt", "p99_latency_lt", "rps_gt"}
            ):
                hit = True
        elif point.category == "idempotency":
            if point.key == "idempotency:replay" and (
                item["repeat"] > 1 or item["has_idempotency_assertions"]
            ):
                hit = True
            elif (
                point.key == "idempotency:concurrent_race"
                and item["has_load"]
                and (item["has_race_assertions"] or case_type == "idempotency")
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
    sibling_methods: Sequence[str] | None = None,
    business_rules: Sequence[str] | None = None,
    role_matrix: Sequence[str] | None = None,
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

    resolved_siblings: list[str]
    if sibling_methods is not None:
        resolved_siblings = [str(m).upper() for m in sibling_methods]
    elif endpoint.project_id:
        resolved_siblings = [
            str(m).upper()
            for m in db.scalars(
                select(ApiEndpoint.method).where(
                    ApiEndpoint.project_id == endpoint.project_id,
                    ApiEndpoint.path == endpoint.path,
                    ApiEndpoint.is_deprecated.is_(False),
                    ApiEndpoint.is_spec_deprecated.is_(False),
                )
            ).all()
        ]
    else:
        resolved_siblings = [endpoint.method.upper()]

    planned = plan_endpoint_coverage(
        endpoint,
        sibling_methods=resolved_siblings,
        business_rules=business_rules,
        role_matrix=role_matrix,
    )
    advisory_points = plan_advisory_points(
        endpoint,
        has_business_rules=bool([r for r in (business_rules or []) if str(r).strip()]),
        has_role_matrix=bool([r for r in (role_matrix or []) if str(r).strip()]),
    )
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

    siblings_by_path: dict[str, list[str]] = defaultdict(list)
    for ep in endpoints:
        siblings_by_path[ep.path].append(ep.method.upper())

    for ep in endpoints:
        rep = evaluate_endpoint_coverage(
            db,
            ep,
            cases=cases_by_ep.get(ep.id, []),
            cases_dir=cases_dir,
            sibling_methods=siblings_by_path.get(ep.path, [ep.method.upper()]),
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

    # Resource-domain scoped flow coverage (eliminates single-case 100% inflation)
    if endpoints:
        domain_eps: dict[str, list[ApiEndpoint]] = defaultdict(list)
        for ep in endpoints:
            domain_key = infer_module_from_path(ep.path, None).lower()
            domain_eps[domain_key].append(ep)
        multi_ep_domains = {dom: eps for dom, eps in domain_eps.items() if len(eps) >= 2}
        flow_cases = [
            tc
            for tc in all_cases
            if bool(tc.extract_rules) or "{{" in str(tc.request_data or {})
        ]
        if multi_ep_domains:
            for dom, eps_in_dom in multi_ep_domains.items():
                cat_total["flow"] += 1
                dom_ep_ids = {ep.id for ep in eps_in_dom}
                matched_flow = any(
                    (tc.endpoint_id in dom_ep_ids)
                    or f"/{dom}" in str((tc.request_data or {}).get("path", "")).lower()
                    for tc in flow_cases
                )
                if matched_flow:
                    cat_cov["flow"] += 1
                    status_counts["generated"] += 1
                else:
                    status_counts["uncovered"] += 1
        else:
            cat_total["flow"] += 1
            if flow_cases:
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
