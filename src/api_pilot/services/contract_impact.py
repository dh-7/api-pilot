"""字段级 OpenAPI 契约变更影响分析引擎（识别 Breaking Changes 与受影响测试用例）。"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.models import ApiEndpoint, TestCase
from api_pilot.schemas.endpoint import (
    ContractChangeDetail,
    ContractImpactSummary,
    EndpointImpactReport,
    ImpactedCaseItem,
)
from api_pilot.specs.openapi_parser import ParsedEndpoint
from api_pilot.specs.schema_utils import resolve_schema_type

_CONSTRAINT_KEYS = (
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "multipleOf",
    "pattern",
    "format",
    "minItems",
    "maxItems",
    "uniqueItems",
    "enum",
)


def _is_constraint_tightened(key: str, old_val: Any, new_val: Any) -> bool:
    """判断单个 JSON Schema 约束是否相对旧契约收紧（用于判定请求侧 Breaking Change）。"""
    if old_val is None and new_val is not None:
        return True
    if old_val is not None and new_val is None:
        return False
    if key in {"minLength", "minimum", "exclusiveMinimum", "minItems"}:
        return isinstance(old_val, (int, float)) and isinstance(new_val, (int, float)) and (
            new_val > old_val
        )
    if key in {"maxLength", "maximum", "exclusiveMaximum", "maxItems"}:
        return isinstance(old_val, (int, float)) and isinstance(new_val, (int, float)) and (
            new_val < old_val
        )
    if key == "enum" and isinstance(old_val, list) and isinstance(new_val, list):
        return any(item not in new_val for item in old_val)
    if key == "uniqueItems":
        return bool(new_val) and not bool(old_val)
    return bool(old_val != new_val)


def _flatten_all_of_schema(schema: dict[str, Any], *, depth: int = 0) -> dict[str, Any]:
    """展平 allOf 分支并合并 properties/required，供字段级递归比对使用。"""
    raw_parts = schema.get("allOf")
    if depth > 8 or not isinstance(raw_parts, list):
        return schema
    merged: dict[str, Any] = {k: v for k, v in schema.items() if k != "allOf"}
    raw_props = merged.get("properties")
    merged_props: dict[str, Any] = dict(raw_props) if isinstance(raw_props, dict) else {}
    raw_req = merged.get("required")
    merged_req: list[Any] = list(raw_req) if isinstance(raw_req, list) else []
    for part in raw_parts:
        if not isinstance(part, dict):
            continue
        sub = _flatten_all_of_schema(part, depth=depth + 1)
        sub_props = sub.get("properties")
        if isinstance(sub_props, dict):
            for prop_name, prop_schema in sub_props.items():
                merged_props[str(prop_name)] = prop_schema
        sub_req = sub.get("required")
        if isinstance(sub_req, list):
            for req_name in sub_req:
                if req_name not in merged_req:
                    merged_req.append(req_name)
        for key, value in sub.items():
            if key in {"properties", "required"}:
                continue
            if key not in merged:
                merged[key] = value
    if merged_props:
        merged["properties"] = merged_props
        merged.setdefault("type", "object")
    if merged_req:
        merged["required"] = merged_req
    return merged


def _schema_signature(schema: Any) -> str:
    normalized = _flatten_all_of_schema(schema) if isinstance(schema, dict) else schema
    try:
        return json.dumps(
            normalized,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        )
    except (TypeError, ValueError):
        return repr(normalized)


def _additional_properties_tightened(old_val: Any, new_val: Any) -> bool:
    old_allows_any = old_val is True
    new_allows_any = new_val is True
    if old_allows_any:
        return not new_allows_any
    if new_allows_any or old_val is False:
        return False
    if new_val is False:
        return True
    return True


def _diff_variant_sets(
    old_variants: list[Any],
    new_variants: list[Any],
    *,
    combinator: str,
    location: str,
    prefix: str,
    is_request: bool,
    changes: list[ContractChangeDetail],
    depth: int,
) -> None:
    old_sigs = [_schema_signature(item) for item in old_variants]
    new_sigs = [_schema_signature(item) for item in new_variants]
    if set(old_sigs) == set(new_sigs):
        return
    removed = set(old_sigs) - set(new_sigs)
    if is_request:
        if not old_variants and new_variants:
            breaking = True
        elif old_variants and not new_variants:
            breaking = False
        else:
            breaking = bool(removed)
    else:
        breaking = True
    variant_path = f"{prefix}.{combinator}" if prefix else combinator
    changes.append(
        ContractChangeDetail(
            change_type="variant_changed",
            location=location,
            field_path=variant_path,
            before=old_variants or None,
            after=new_variants or None,
            breaking=breaking,
            summary=f"字段 {prefix or '$'} 的 {combinator} 变体集合发生变更",
        )
    )
    used_new = [False] * len(new_variants)
    unmatched_old: list[int] = []
    for old_idx, old_sig in enumerate(old_sigs):
        matched_idx = next(
            (
                new_idx
                for new_idx, new_sig in enumerate(new_sigs)
                if not used_new[new_idx] and new_sig == old_sig
            ),
            None,
        )
        if matched_idx is None:
            unmatched_old.append(old_idx)
        else:
            used_new[matched_idx] = True
    unmatched_new = [idx for idx, used in enumerate(used_new) if not used]
    for old_idx, new_idx in zip(unmatched_old, unmatched_new, strict=False):
        old_variant = old_variants[old_idx]
        new_variant = new_variants[new_idx]
        if isinstance(old_variant, dict) and isinstance(new_variant, dict):
            _diff_json_schema(
                old_variant,
                new_variant,
                location=location,
                prefix=prefix,
                is_request=is_request,
                changes=changes,
                depth=depth + 1,
            )


def _diff_json_schema(
    old_schema: dict[str, Any] | None,
    new_schema: dict[str, Any] | None,
    *,
    location: str,
    prefix: str,
    is_request: bool,
    changes: list[ContractChangeDetail],
    depth: int = 0,
) -> None:
    """递归对比两版 JSON Schema 对象，产出字段级变更明细。"""
    if depth > 8:
        return
    old_s = _flatten_all_of_schema(old_schema) if isinstance(old_schema, dict) else {}
    new_s = _flatten_all_of_schema(new_schema) if isinstance(new_schema, dict) else {}
    if not old_s and not new_s:
        return

    has_variants = False
    for combinator in ("oneOf", "anyOf"):
        raw_old_variants = old_s.get(combinator)
        raw_new_variants = new_s.get(combinator)
        old_variants = raw_old_variants if isinstance(raw_old_variants, list) else []
        new_variants = raw_new_variants if isinstance(raw_new_variants, list) else []
        if old_variants or new_variants:
            has_variants = True
            _diff_variant_sets(
                old_variants,
                new_variants,
                combinator=combinator,
                location=location,
                prefix=prefix,
                is_request=is_request,
                changes=changes,
                depth=depth,
            )

    old_type = resolve_schema_type(old_s) if old_s else ""
    new_type = resolve_schema_type(new_s) if new_s else ""
    if not has_variants and old_type and new_type and old_type != new_type:
        changes.append(
            ContractChangeDetail(
                change_type="field_type_changed",
                location=location,
                field_path=prefix or "$",
                before=old_type,
                after=new_type,
                breaking=True,
                summary=f"字段 {prefix or '$'} 类型由 {old_type} 变更为 {new_type}",
            )
        )
        return

    # 约束级比对
    for ckey in _CONSTRAINT_KEYS:
        ov = old_s.get(ckey)
        nv = new_s.get(ckey)
        if ov != nv:
            tightened = _is_constraint_tightened(ckey, ov, nv)
            breaking = tightened if is_request else (ov is not None and nv != ov)
            changes.append(
                ContractChangeDetail(
                    change_type="constraint_changed",
                    location=location,
                    field_path=f"{prefix}.{ckey}" if prefix else ckey,
                    before=ov,
                    after=nv,
                    breaking=breaking,
                    summary=f"字段 {prefix or '$'} 约束 {ckey} 从 {ov!r} 变更为 {nv!r}",
                )
            )

    # 对象属性递归比对
    raw_old_props = old_s.get("properties")
    raw_new_props = new_s.get("properties")
    old_props: dict[str, Any] = raw_old_props if isinstance(raw_old_props, dict) else {}
    new_props: dict[str, Any] = raw_new_props if isinstance(raw_new_props, dict) else {}
    old_req = set(old_s.get("required") or []) if isinstance(old_s.get("required"), list) else set()
    new_req = set(new_s.get("required") or []) if isinstance(new_s.get("required"), list) else set()

    for name in sorted(set(old_props) | set(new_props)):
        fpath = f"{prefix}.{name}" if prefix else name
        in_old = name in old_props
        in_new = name in new_props
        if not in_old and in_new:
            is_new_req = name in new_req
            breaking = is_request and is_new_req
            changes.append(
                ContractChangeDetail(
                    change_type="field_added",
                    location=location,
                    field_path=fpath,
                    before=None,
                    after={
                        "type": resolve_schema_type(new_props[name]),
                        "required": is_new_req,
                    },
                    breaking=breaking,
                    summary=(
                        f"新增{'必填' if is_new_req else '可选'}字段 {fpath}"
                    ),
                )
            )
            continue
        if in_old and not in_new:
            changes.append(
                ContractChangeDetail(
                    change_type="field_removed",
                    location=location,
                    field_path=fpath,
                    before={"type": resolve_schema_type(old_props[name])},
                    after=None,
                    breaking=True,
                    summary=f"删除字段 {fpath}",
                )
            )
            continue

        # 必填性变更
        was_req = name in old_req
        now_req = name in new_req
        if not was_req and now_req:
            changes.append(
                ContractChangeDetail(
                    change_type="required_added",
                    location=location,
                    field_path=fpath,
                    before=False,
                    after=True,
                    breaking=is_request,
                    summary=f"字段 {fpath} 由可选变更为必填",
                )
            )
        elif was_req and not now_req:
            changes.append(
                ContractChangeDetail(
                    change_type="required_removed",
                    location=location,
                    field_path=fpath,
                    before=True,
                    after=False,
                    breaking=not is_request,
                    summary=f"字段 {fpath} 由必填变更为可选",
                )
            )

        _diff_json_schema(
            old_props[name],
            new_props[name],
            location=location,
            prefix=fpath,
            is_request=is_request,
            changes=changes,
            depth=depth + 1,
        )

    # 数组元素递归比对
    old_items = old_s.get("items") if isinstance(old_s.get("items"), dict) else None
    new_items = new_s.get("items") if isinstance(new_s.get("items"), dict) else None
    if old_items or new_items:
        arr_prefix = f"{prefix}[]" if prefix else "[]"
        _diff_json_schema(
            old_items,
            new_items,
            location=location,
            prefix=arr_prefix,
            is_request=is_request,
            changes=changes,
            depth=depth + 1,
        )

    # additionalProperties 布尔/子 Schema 变更
    raw_old_ap = old_s.get("additionalProperties")
    raw_new_ap = new_s.get("additionalProperties")
    old_ap = True if raw_old_ap is None else raw_old_ap
    new_ap = True if raw_new_ap is None else raw_new_ap
    if old_ap != new_ap:
        ap_path = f"{prefix}.additionalProperties" if prefix else "additionalProperties"
        tightened = _additional_properties_tightened(old_ap, new_ap)
        breaking = tightened if is_request else (raw_old_ap is not None and old_ap != new_ap)
        changes.append(
            ContractChangeDetail(
                change_type="constraint_changed",
                location=location,
                field_path=ap_path,
                before=old_ap,
                after=new_ap,
                breaking=breaking,
                summary=(
                    f"字段 {prefix or '$'} 的 additionalProperties "
                    f"从 {old_ap!r} 变更为 {new_ap!r}"
                ),
            )
        )
        if isinstance(old_ap, dict) and isinstance(new_ap, dict):
            _diff_json_schema(
                old_ap,
                new_ap,
                location=location,
                prefix=ap_path,
                is_request=is_request,
                changes=changes,
                depth=depth + 1,
            )


def _diff_param_map(
    old_params: dict[str, Any],
    new_params: dict[str, Any],
    *,
    location: str,
    changes: list[ContractChangeDetail],
) -> None:
    """对比 path / query / header / cookie 参数映射。"""
    for pname in sorted(set(old_params) | set(new_params)):
        in_old = pname in old_params
        in_new = pname in new_params
        raw_old_meta = old_params.get(pname)
        raw_new_meta = new_params.get(pname)
        old_meta: dict[str, Any] = raw_old_meta if isinstance(raw_old_meta, dict) else {}
        new_meta: dict[str, Any] = raw_new_meta if isinstance(raw_new_meta, dict) else {}

        if not in_old and in_new:
            req_flag = bool(new_meta.get("required", False))
            changes.append(
                ContractChangeDetail(
                    change_type="field_added",
                    location=location,
                    field_path=pname,
                    before=None,
                    after={"required": req_flag},
                    breaking=req_flag,
                    summary=f"新增{'必填' if req_flag else '可选'}参数 {location}.{pname}",
                )
            )
            continue
        if in_old and not in_new:
            changes.append(
                ContractChangeDetail(
                    change_type="field_removed",
                    location=location,
                    field_path=pname,
                    before=old_meta,
                    after=None,
                    breaking=True,
                    summary=f"删除参数 {location}.{pname}",
                )
            )
            continue

        old_req = bool(old_meta.get("required", False))
        new_req = bool(new_meta.get("required", False))
        if not old_req and new_req:
            changes.append(
                ContractChangeDetail(
                    change_type="required_added",
                    location=location,
                    field_path=pname,
                    before=False,
                    after=True,
                    breaking=True,
                    summary=f"参数 {location}.{pname} 变更为必填",
                )
            )
        elif old_req and not new_req:
            changes.append(
                ContractChangeDetail(
                    change_type="required_removed",
                    location=location,
                    field_path=pname,
                    before=True,
                    after=False,
                    breaking=False,
                    summary=f"参数 {location}.{pname} 变更为可选",
                )
            )

        old_p_schema = old_meta.get("schema") if isinstance(old_meta.get("schema"), dict) else {}
        new_p_schema = new_meta.get("schema") if isinstance(new_meta.get("schema"), dict) else {}
        _diff_json_schema(
            old_p_schema,
            new_p_schema,
            location=location,
            prefix=pname,
            is_request=True,
            changes=changes,
        )


def _flatten_dict_paths(obj: Any, prefix: str = "") -> set[str]:
    """展平请求体字典中的字段路径集合，供用例影响匹配。"""
    paths: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_path = f"{prefix}.{k}" if prefix else str(k)
            paths.add(key_path)
            paths.update(_flatten_dict_paths(v, key_path))
    elif isinstance(obj, list):
        arr_prefix = f"{prefix}[]" if prefix else "[]"
        for item in obj[:5]:
            paths.update(_flatten_dict_paths(item, arr_prefix))
    return paths


def _read_jsonpath_bracket(expr: str, start: int) -> tuple[str | None, int] | None:
    """解析单个方括号片段：支持数字下标、[*] 与单/双引号键名。"""
    quote: str | None = None
    escaped = False
    end = -1
    for idx in range(start + 1, len(expr)):
        ch = expr[idx]
        if quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in {"'", '"'}:
            quote = ch
        elif ch == "]":
            end = idx
            break
    if end == -1:
        return None
    inner = expr[start + 1 : end].strip()
    if inner == "*" or inner.isdigit():
        return "[]", end + 1
    if len(inner) >= 2 and inner[0] in {"'", '"'} and inner[-1] == inner[0]:
        raw_key = inner[1:-1]
        chars: list[str] = []
        pos = 0
        while pos < len(raw_key):
            if raw_key[pos] == "\\" and pos + 1 < len(raw_key):
                chars.append(raw_key[pos + 1])
                pos += 2
            else:
                chars.append(raw_key[pos])
                pos += 1
        key = "".join(chars).strip()
        return (key or None), end + 1
    return None, end + 1


def _extract_jsonpath_segments(expr: str) -> set[str]:
    """从 JSONPath（点路径与引号括号键）中提取规范化路径用于与契约字段匹配。"""
    cleaned = expr.strip()
    if not cleaned:
        return set()
    pos = 1 if cleaned.startswith("$") else 0
    length = len(cleaned)
    segments: list[str] = []
    while pos < length:
        ch = cleaned[pos]
        if ch == ".":
            pos += 1
            if pos < length and cleaned[pos] == ".":
                pos += 1
                continue
            start = pos
            while pos < length and cleaned[pos] not in ".[]":
                pos += 1
            key = cleaned[start:pos].strip()
            if key:
                segments.append(key)
        elif ch == "[":
            parsed = _read_jsonpath_bracket(cleaned, pos)
            if parsed is None:
                break
            bracket, pos = parsed
            if bracket == "[]" and segments:
                segments[-1] = f"{segments[-1]}[]"
            elif bracket:
                segments.append(bracket)
        elif ch.isspace():
            pos += 1
        else:
            start = pos
            while pos < length and cleaned[pos] not in ".[]":
                pos += 1
            key = cleaned[start:pos].strip()
            if key:
                segments.append(key)
    out: set[str] = set()
    current = ""
    for seg in segments:
        current = f"{current}.{seg}" if current else seg
        out.add(current)
        stripped = seg.replace("[]", "")
        if stripped:
            out.add(stripped)
    return out


def _match_case_impacts(
    case: TestCase,
    changes: Sequence[ContractChangeDetail],
) -> tuple[list[str], bool]:
    """根据用例的请求报文、提取规则与断言精准识别受影响的变更原因。"""
    req_data = case.request_data if isinstance(case.request_data, dict) else {}
    query_keys = (
        set(req_data.get("query") or {})
        if isinstance(req_data.get("query"), dict)
        else set()
    )
    header_keys = (
        {str(k).lower() for k in (req_data.get("headers") or {})}
        if isinstance(req_data.get("headers"), dict)
        else set()
    )
    cookie_keys = (
        set(req_data.get("cookies") or {})
        if isinstance(req_data.get("cookies"), dict)
        else set()
    )
    body_obj = (
        req_data.get("json_body")
        or req_data.get("form_body")
        or req_data.get("multipart_body")
    )
    body_paths = _flatten_dict_paths(body_obj)
    gql_obj = req_data.get("graphql")
    if isinstance(gql_obj, dict):
        body_paths.add("query")
        if gql_obj.get("operation_name"):
            body_paths.add("operationName")
        gql_vars = gql_obj.get("variables")
        if isinstance(gql_vars, dict):
            body_paths.add("variables")
            body_paths.update(_flatten_dict_paths(gql_vars, "variables"))

    extract_paths: set[str] = set()
    for rule in case.extract_rules or []:
        if isinstance(rule, dict):
            expr = str(rule.get("expression") or rule.get("jsonpath") or "")
            extract_paths.update(_extract_jsonpath_segments(expr))

    assertion_paths: set[str] = set()
    uses_json_schema = False
    expected_status_codes: set[int] = set()
    for rule in case.assertions or []:
        if not isinstance(rule, dict):
            continue
        atype = str(rule.get("type") or "")
        if atype == "json_schema":
            uses_json_schema = True
        elif atype == "status_code":
            exp = rule.get("expected")
            if isinstance(exp, int):
                expected_status_codes.add(exp)
            elif isinstance(exp, list):
                expected_status_codes.update(x for x in exp if isinstance(x, int))
        target = str(rule.get("target") or "")
        if target:
            assertion_paths.update(_extract_jsonpath_segments(target))

    reasons: list[str] = []
    has_breaking = False

    for ch in changes:
        base_field = (
            ch.field_path.split(".", 1)[0]
            if ch.location != "request_body"
            else ch.field_path
        )
        matched = False
        reason = ""

        if ch.change_type == "endpoint_deprecated":
            matched = True
            reason = "关联接口在最新 OpenAPI 契约中已被移除或废弃"
        elif ch.location == "security":
            matched = True
            reason = f"接口鉴权要求变更（{ch.summary}），需复核请求鉴权头/Cookie"
        elif ch.location == "status_code":
            before_code = ch.before if isinstance(ch.before, int) else None
            if before_code is None or before_code in expected_status_codes:
                matched = True
                reason = f"状态码契约变更（{ch.summary}），可能影响用例 status_code 断言"
        elif ch.location == "request_query":
            if ch.change_type in {"field_added", "required_added"} and ch.breaking:
                if base_field not in query_keys:
                    matched = True
                    reason = f"接口新增必填 Query 参数 '{base_field}'，当前用例未传入"
            elif base_field in query_keys:
                matched = True
                reason = f"用例使用了发生变更的 Query 参数 '{base_field}'（{ch.summary}）"
        elif ch.location == "request_header":
            if ch.change_type in {"field_added", "required_added"} and ch.breaking:
                if base_field.lower() not in header_keys:
                    matched = True
                    reason = f"接口新增必填 Header '{base_field}'，当前用例未传入"
            elif base_field.lower() in header_keys:
                matched = True
                reason = f"用例使用了发生变更的 Header '{base_field}'（{ch.summary}）"
        elif ch.location == "request_cookie":
            if ch.change_type in {"field_added", "required_added"} and ch.breaking:
                if base_field not in cookie_keys:
                    matched = True
                    reason = f"接口新增必填 Cookie '{base_field}'，当前用例未传入"
            elif base_field in cookie_keys:
                matched = True
                reason = f"用例使用了发生变更的 Cookie '{base_field}'（{ch.summary}）"
        elif ch.location == "request_path":
            matched = True
            reason = f"路径参数变更（{ch.summary}）"
        elif ch.location == "request_body":
            target_field = (
                ch.field_path.rsplit(".", 1)[0]
                if ch.change_type == "constraint_changed" and "." in ch.field_path
                else ch.field_path
            )
            if ch.change_type in {"field_added", "required_added"} and ch.breaking:
                if target_field not in body_paths:
                    matched = True
                    reason = f"请求体新增必填字段 '{target_field}'，当前用例缺失该字段"
            elif target_field in body_paths or any(
                bp.startswith(f"{target_field}.") for bp in body_paths
            ):
                matched = True
                reason = f"用例请求体包含变更字段 '{target_field}'（{ch.summary}）"
        elif ch.location == "response_body":
            target_field = (
                ch.field_path.rsplit(".", 1)[0]
                if ch.change_type == "constraint_changed" and "." in ch.field_path
                else ch.field_path
            )
            leaf = target_field.split(".")[-1].replace("[]", "")
            if target_field in extract_paths or leaf in extract_paths:
                matched = True
                reason = f"用例变量提取依赖变更的响应字段 '{target_field}'（{ch.summary}）"
            elif target_field in assertion_paths or leaf in assertion_paths:
                matched = True
                reason = f"用例断言依赖变更的响应字段 '{target_field}'（{ch.summary}）"
            elif uses_json_schema and ch.breaking:
                matched = True
                reason = f"用例启用了 json_schema 断言，受响应契约变更影响（{ch.summary}）"

        if matched and reason not in reasons:
            reasons.append(reason)
            if ch.breaking:
                has_breaking = True

    return reasons, has_breaking


def analyze_endpoint_contract_diff(
    old_request_schema: dict[str, Any],
    old_response_schema: dict[str, Any],
    new_request_schema: dict[str, Any],
    new_response_schema: dict[str, Any],
    *,
    endpoint_id: int | None,
    method: str,
    path: str,
    linked_cases: Sequence[TestCase] = (),
) -> EndpointImpactReport:
    """对单个接口的新旧契约做字段级 Diff，并定位受影响的关联用例。"""
    changes: list[ContractChangeDetail] = []

    # 1. 参数映射比对
    for loc, key in (
        ("request_path", "path_params"),
        ("request_query", "query_params"),
        ("request_header", "header_params"),
        ("request_cookie", "cookie_params"),
    ):
        old_p = old_request_schema.get(key)
        new_p = new_request_schema.get(key)
        _diff_param_map(
            old_p if isinstance(old_p, dict) else {},
            new_p if isinstance(new_p, dict) else {},
            location=loc,
            changes=changes,
        )

    # 2. 请求体比对
    old_body = old_request_schema.get("body")
    new_body = new_request_schema.get("body")
    old_body_schema = (
        old_body.get("schema")
        if isinstance(old_body, dict) and isinstance(old_body.get("schema"), dict)
        else {}
    )
    new_body_schema = (
        new_body.get("schema")
        if isinstance(new_body, dict) and isinstance(new_body.get("schema"), dict)
        else {}
    )
    _diff_json_schema(
        old_body_schema,
        new_body_schema,
        location="request_body",
        prefix="",
        is_request=True,
        changes=changes,
    )

    # 3. 鉴权声明比对
    old_sec = old_request_schema.get("security") or []
    new_sec = new_request_schema.get("security") or []
    if old_sec != new_sec:
        changes.append(
            ContractChangeDetail(
                change_type="auth_changed",
                location="security",
                field_path="security",
                before=old_sec,
                after=new_sec,
                breaking=bool(new_sec) and not bool(old_sec),
                summary=f"接口鉴权配置由 {old_sec!r} 变更为 {new_sec!r}",
            )
        )

    # 4. 响应主状态码、主 Schema 与错误码比对
    old_status = old_response_schema.get("status_code")
    new_status = new_response_schema.get("status_code")
    if old_status != new_status and (old_status is not None or new_status is not None):
        changes.append(
            ContractChangeDetail(
                change_type="status_code_removed",
                location="status_code",
                field_path="response.status_code",
                before=old_status,
                after=new_status,
                breaking=True,
                summary=f"主成功状态码由 {old_status} 变更为 {new_status}",
            )
        )

    old_errs = (
        set((old_response_schema.get("error_responses") or {}).keys())
        if isinstance(old_response_schema.get("error_responses"), dict)
        else set()
    )
    new_errs = (
        set((new_response_schema.get("error_responses") or {}).keys())
        if isinstance(new_response_schema.get("error_responses"), dict)
        else set()
    )
    for code in sorted(new_errs - old_errs):
        changes.append(
            ContractChangeDetail(
                change_type="status_code_added",
                location="status_code",
                field_path=f"response.error_responses.{code}",
                before=None,
                after=code,
                breaking=False,
                summary=f"新增错误响应状态码 {code}",
            )
        )
    for code in sorted(old_errs - new_errs):
        changes.append(
            ContractChangeDetail(
                change_type="status_code_removed",
                location="status_code",
                field_path=f"response.error_responses.{code}",
                before=code,
                after=None,
                breaking=True,
                summary=f"移除错误响应状态码 {code}",
            )
        )

    old_resp_s = (
        old_response_schema.get("schema")
        if isinstance(old_response_schema.get("schema"), dict)
        else {}
    )
    new_resp_s = (
        new_response_schema.get("schema")
        if isinstance(new_response_schema.get("schema"), dict)
        else {}
    )
    _diff_json_schema(
        old_resp_s,
        new_resp_s,
        location="response_body",
        prefix="",
        is_request=False,
        changes=changes,
    )

    impacted_cases: list[ImpactedCaseItem] = []
    if changes:
        for tc in linked_cases:
            reasons, case_breaking = _match_case_impacts(tc, changes)
            if reasons:
                impacted_cases.append(
                    ImpactedCaseItem(
                        case_id=tc.id,
                        case_code=tc.case_code or "",
                        case_name=tc.name,
                        endpoint_id=tc.endpoint_id,
                        impact_reasons=reasons,
                        breaking=case_breaking,
                    )
                )

    return EndpointImpactReport(
        endpoint_id=endpoint_id,
        method=method.upper(),
        path=path,
        breaking_changes=sum(1 for c in changes if c.breaking),
        changes=changes,
        impacted_cases=impacted_cases,
    )


def analyze_project_diff_impact(
    db: Session,
    project_id: int,
    existing_by_key: dict[tuple[str, str], ApiEndpoint],
    incoming_by_key: dict[tuple[str, str], ParsedEndpoint],
) -> ContractImpactSummary:
    """对整个项目的 OpenAPI Diff 结果产出字段级变更与受影响用例汇总。"""
    all_cases = list(
        db.scalars(
            select(TestCase)
            .where(TestCase.project_id == project_id, TestCase.endpoint_id.is_not(None))
            .order_by(TestCase.id)
        ).all()
    )
    cases_by_ep: dict[int, list[TestCase]] = {}
    for tc in all_cases:
        if tc.endpoint_id is not None:
            cases_by_ep.setdefault(tc.endpoint_id, []).append(tc)

    endpoint_reports: list[EndpointImpactReport] = []
    impacted_case_ids: set[int] = set()

    for key, incoming in incoming_by_key.items():
        existing = existing_by_key.get(key)
        if existing is None:
            continue
        report = analyze_endpoint_contract_diff(
            dict(existing.request_schema or {}),
            dict(existing.response_schema or {}),
            dict(incoming.request_schema or {}),
            dict(incoming.response_schema or {}),
            endpoint_id=existing.id,
            method=key[0],
            path=key[1],
            linked_cases=cases_by_ep.get(existing.id, []),
        )
        if report.changes:
            endpoint_reports.append(report)
            for item in report.impacted_cases:
                impacted_case_ids.add(item.case_id)

    # 废弃/移除接口也纳入影响分析
    for key, existing in existing_by_key.items():
        if key in incoming_by_key:
            continue
        dep_change = ContractChangeDetail(
            change_type="endpoint_deprecated",
            location="status_code",
            field_path=f"{key[0]} {key[1]}",
            before="active",
            after="deprecated",
            breaking=True,
            summary=f"接口 {key[0]} {key[1]} 已从最新契约中移除",
        )
        linked = cases_by_ep.get(existing.id, [])
        impacted = [
            ImpactedCaseItem(
                case_id=tc.id,
                case_code=tc.case_code or "",
                case_name=tc.name,
                endpoint_id=existing.id,
                impact_reasons=["关联接口在最新 OpenAPI 契约中已被移除或废弃"],
                breaking=True,
            )
            for tc in linked
        ]
        for item in impacted:
            impacted_case_ids.add(item.case_id)
        endpoint_reports.append(
            EndpointImpactReport(
                endpoint_id=existing.id,
                method=key[0],
                path=key[1],
                breaking_changes=1,
                changes=[dep_change],
                impacted_cases=impacted,
            )
        )

    total_changes = sum(len(ep.changes) for ep in endpoint_reports)
    breaking_changes = sum(ep.breaking_changes for ep in endpoint_reports)
    return ContractImpactSummary(
        total_changes=total_changes,
        breaking_changes=breaking_changes,
        impacted_case_count=len(impacted_case_ids),
        endpoints=endpoint_reports,
    )
