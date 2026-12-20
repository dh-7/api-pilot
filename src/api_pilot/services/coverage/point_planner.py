"""OpenAPI 覆盖率检查点规划器、基线合法请求构造、fast 筛选与 Prompt 格式化。"""

from __future__ import annotations

import copy
import re
from collections.abc import Sequence
from typing import Any, Literal

from api_pilot.engine.extractor import OMIT_SENTINEL
from api_pilot.models import ApiEndpoint
from api_pilot.schemas.endpoint import CoveragePointRead
from api_pilot.schemas.test_case import CaseType
from api_pilot.services.coverage.models import PlannedCoveragePoint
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

_MAX_SAFE_STR_LEN = 65_536
_MAX_SAFE_ARRAY_ITEMS = 256
_READ_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_WRITE_HTTP_METHODS = frozenset({"POST", "PUT", "PATCH"})
_STANDARD_HTTP_METHODS = ("GET", "POST", "PUT", "DELETE", "PATCH")
_NON_NEGATIVE_RE = re.compile(r"\bnon[-\s]?negative\b|>=\s*0|非负", re.IGNORECASE)
_STRICT_POSITIVE_RE = re.compile(
    r"\b(?:strictly\s+positive|positive|greater\s+than\s+(?:0|zero)|>\s*0)\b"
    r"|(?:必须|需|须|应)?(?:为)?正数|大于\s*(?:0|零)",
    re.IGNORECASE,
)
_STATE_TRANSITION_CONSTRAINT_RE = re.compile(
    r"\b(?:cannot\s+(?:reopen|revert|transition|be\s+reopened|be\s+modified|change\s+status)"
    r"|must\s+not\s+(?:reopen|revert|transition)"
    r"|terminal\s+state"
    r"|invalid\s+(?:state\s+)?transition"
    r"|disallowed\s+transition"
    r"|immutable\s+(?:once|when|after))\b"
    r"|终态.{0,6}(?:不可|禁止|不允许)"
    r"|(?:不可|禁止|不允许).{0,6}(?:回退|重开|重新打开|再次流转|状态变更)"
    r"|已(?:关闭|完成|取消).{0,6}(?:不可|禁止|不允许)",
    re.IGNORECASE,
)


def _has_state_transition_constraint(endpoint: ApiEndpoint) -> bool:
    """判定接口 summary/description 是否显式声明了状态机或终态禁止流转约束。"""
    parts = [
        str(getattr(endpoint, "summary", None) or "").strip(),
        str(getattr(endpoint, "description", None) or "").strip(),
    ]
    text = " ".join(p for p in parts if p)
    return bool(text and _STATE_TRANSITION_CONSTRAINT_RE.search(text))


def _requires_strict_positive(
    field: FieldSpec,
    endpoint: ApiEndpoint,
    *,
    numeric_body_query_count: int,
) -> bool:
    """判定数值字段是否声明了严格正数语义（显式排除 non-negative / 非负 / >=0）。"""
    field_desc = str((field.schema or {}).get("description") or "").strip()
    if field_desc:
        if _NON_NEGATIVE_RE.search(field_desc):
            return False
        if _STRICT_POSITIVE_RE.search(field_desc):
            return True

    raw_ep_desc = getattr(endpoint, "description", None)
    ep_desc = raw_ep_desc.strip() if isinstance(raw_ep_desc, str) else ""
    if not ep_desc or _NON_NEGATIVE_RE.search(ep_desc):
        return False
    if not _STRICT_POSITIVE_RE.search(ep_desc):
        return False
    if numeric_body_query_count == 1:
        return True
    ep_desc_lower = ep_desc.lower()
    leaf_name = field.path.rsplit(".", 1)[-1].replace("[]", "").lower()
    tokens = [tok for tok in re.split(r"[_\-\s]+", leaf_name) if len(tok) >= 3]
    return leaf_name in ep_desc_lower or any(tok in ep_desc_lower for tok in tokens)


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
    numeric_body_query_count = sum(
        1
        for item in fields
        if item.location in {"body", "query"}
        and _resolve_schema_type(item.schema) in {"integer", "number"}
    )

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
                non_pos_source: Literal["contract", "heuristic", "advisory"]
                if loc == "path":
                    non_pos_statuses = [400, 404, 422]
                    non_pos_source = "heuristic"
                elif _requires_strict_positive(
                    f,
                    endpoint,
                    numeric_body_query_count=numeric_body_query_count,
                ):
                    non_pos_statuses = validation_statuses
                    non_pos_source = "contract"
                else:
                    non_pos_statuses = [ok_status, *validation_statuses]
                    non_pos_source = "heuristic"
                _add_point(
                    PlannedCoveragePoint(
                        key=f"boundary:non_positive:{target_id}",
                        category="boundary",
                        title=f"数值零/负值边界 {target_id}",
                        description=f"测试 {target_id} 为 0 或负数的边界行为",
                        expected_statuses=non_pos_statuses,
                        source=non_pos_source,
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
            has_enum = isinstance(schema.get("enum"), list) and bool(schema["enum"])
            has_explicit_len = "minLength" in schema or "maxLength" in schema
            if not has_enum and (has_explicit_len or f.required):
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

    if method in _WRITE_HTTP_METHODS and _has_state_transition_constraint(endpoint):
        _add_point(
            PlannedCoveragePoint(
                key="negative:invalid_state_transition",
                category="negative",
                title="非法状态流转/终态回退拦截",
                description=(
                    "针对接口文档声明的状态机/终态禁止规则（如已关闭或终态资源不可重开/回退），"
                    "对已有或基线资源 ID（如 1）发起非法状态变更请求，"
                    "严格断言拒绝状态码（不含 2xx）"
                ),
                expected_statuses=[400, 409, 422],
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
                expected_statuses=list(
                    dict.fromkeys([ok_status, *validation_statuses, 401, 403, 409])
                ),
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


def filter_coverage_points_by_strategies(
    points: Sequence[PlannedCoveragePoint],
    strategies: Sequence[CaseType],
) -> list[PlannedCoveragePoint]:
    """按本次请求的策略集合过滤覆盖率检查点，避免未请求维度挤占 Prompt 配额。"""
    strategy_set = set(strategies)
    filtered: list[PlannedCoveragePoint] = []
    for pt in points:
        cat = pt.category
        if cat == "positive":
            keep = "positive" in strategy_set
        elif cat == "boundary":
            keep = "boundary" in strategy_set
        elif cat in {"negative", "param_validation", "error_code"}:
            keep = "negative" in strategy_set
        elif cat == "business":
            keep = bool(strategy_set & {"positive", "boundary", "negative"})
        elif cat == "security":
            keep = "security" in strategy_set
        elif cat == "performance":
            keep = "performance" in strategy_set
        elif cat == "idempotency":
            keep = "idempotency" in strategy_set
        else:
            keep = True
        if keep:
            filtered.append(pt)
    return filtered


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

__all__ = [
    "_build_baseline_request",
    "_build_unique_string_for_length",
    "_collect_pairwise_factors",
    "_delete_nested_path",
    "_detect_response_id_jsonpath",
    "_format_cookie_header",
    "_freeze_random_templates",
    "_has_nonempty_2xx_response_schema",
    "_set_nested_path",
    "build_baseline_request",
    "filter_coverage_points_by_strategies",
    "format_coverage_plan_for_prompt",
    "plan_advisory_points",
    "plan_endpoint_coverage",
    "select_fast_coverage_points",
]
