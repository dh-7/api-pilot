"""Recursive OpenAPI request schema walker supporting nested objects, arrays, and combinators."""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any, Literal

from api_pilot.specs.schema_utils import resolve_schema_type

ParamLocation = Literal["path", "query", "header", "cookie", "body"]
BodyKind = Literal["json", "form", "multipart", "raw"]


@dataclass(slots=True)
class FieldSpec:
    """Single flattened or nested field extracted from an endpoint's OpenAPI request schema."""

    location: ParamLocation
    path: str
    name: str
    segments: tuple[str, ...]
    required: bool
    schema: dict[str, Any]
    body_kind: BodyKind = "json"
    is_file: bool = False


@dataclass(slots=True)
class ObjectConstraint:
    """Object-level structural constraints such as dependentRequired and additionalProperties."""

    path: str
    segments: tuple[str, ...]
    dependent_required: dict[str, list[str]] = field(default_factory=dict)
    additional_properties_forbidden: bool = False
    min_properties: int | None = None
    max_properties: int | None = None
    properties: dict[str, dict[str, Any]] = field(default_factory=dict)


@dataclass(slots=True)
class SchemaVariant:
    """Single non-null branch of a oneOf/anyOf combinator schema."""

    path: str
    segments: tuple[str, ...]
    combinator: Literal["oneOf", "anyOf"]
    index: int
    schema: dict[str, Any]


@dataclass(slots=True)
class SchemaWalkResult:
    """Structured output of recursively walking an endpoint's request_schema."""

    fields: list[FieldSpec] = field(default_factory=list)
    object_constraints: list[ObjectConstraint] = field(default_factory=list)
    variants: list[SchemaVariant] = field(default_factory=list)
    body_content_type: str | None = None
    body_kind: BodyKind = "json"
    body_schema: dict[str, Any] | None = None
    truncated: bool = False


def detect_body_kind(content_type: str | None) -> BodyKind:
    """Classify OpenAPI requestBody content_type into json, form, multipart, or raw."""
    ct = (content_type or "").split(";", 1)[0].strip().lower()
    if not ct:
        return "json"
    if "multipart/form-data" in ct:
        return "multipart"
    if "application/x-www-form-urlencoded" in ct:
        return "form"
    if "json" in ct or ct in {"*/*", "application/*"}:
        return "json"
    return "raw"


def _is_file_schema(schema: dict[str, Any]) -> bool:
    fmt = str(schema.get("format", "")).lower()
    return fmt in {"binary", "byte"} or bool(schema.get("contentEncoding"))


def merge_all_of(schema: dict[str, Any], *, max_depth: int = 8, _depth: int = 0) -> dict[str, Any]:
    """Recursively merge allOf sub-schemas preserving properties, required, and constraints."""
    if _depth > max_depth or not isinstance(schema.get("allOf"), list):
        return schema

    merged: dict[str, Any] = {k: copy.deepcopy(v) for k, v in schema.items() if k != "allOf"}
    merged_props: dict[str, Any] = (
        dict(merged["properties"]) if isinstance(merged.get("properties"), dict) else {}
    )
    merged_req: list[str] = [str(r) for r in (merged.get("required") or [])]
    merged_dep: dict[str, list[str]] = {}
    if isinstance(merged.get("dependentRequired"), dict):
        for k, v in merged["dependentRequired"].items():
            if isinstance(v, list):
                merged_dep[str(k)] = [str(x) for x in v]

    for sub_raw in schema["allOf"]:
        if not isinstance(sub_raw, dict):
            continue
        sub = merge_all_of(sub_raw, max_depth=max_depth, _depth=_depth + 1)
        if isinstance(sub.get("properties"), dict):
            for prop_k, prop_v in sub["properties"].items():
                if isinstance(prop_v, dict):
                    merged_props[str(prop_k)] = copy.deepcopy(prop_v)
        if isinstance(sub.get("required"), list):
            for r in sub["required"]:
                rs = str(r)
                if rs not in merged_req:
                    merged_req.append(rs)
        if isinstance(sub.get("dependentRequired"), dict):
            for dk, dv in sub["dependentRequired"].items():
                if isinstance(dv, list):
                    existing_list = merged_dep.setdefault(str(dk), [])
                    for item in dv:
                        s_item = str(item)
                        if s_item not in existing_list:
                            existing_list.append(s_item)
        if sub.get("additionalProperties") is False:
            merged["additionalProperties"] = False
        for k, v in sub.items():
            if k not in {"properties", "required", "dependentRequired", "additionalProperties"}:
                if k not in merged:
                    merged[k] = copy.deepcopy(v)

    if merged_props:
        merged["properties"] = merged_props
        merged.setdefault("type", "object")
    if merged_req:
        merged["required"] = merged_req
    if merged_dep:
        merged["dependentRequired"] = merged_dep
    return merged


def _format_segments_path(segments: tuple[str, ...]) -> str:
    """Format segment tuple like ('items', '[]', 'quantity') into 'items[].quantity'."""
    out = ""
    for seg in segments:
        if seg == "[]":
            out = f"{out}[]" if out else "[]"
        elif not out:
            out = seg
        else:
            out = f"{out}.{seg}"
    return out


def walk_request_schema(
    request_schema: dict[str, Any] | None,
    *,
    max_depth: int = 8,
) -> SchemaWalkResult:
    """Recursively extract all parameter and body fields, object constraints, and combinators."""
    req = dict(request_schema or {})
    result = SchemaWalkResult()

    # 1) Non-body parameters: path, query, header, cookie
    param_sources: tuple[tuple[ParamLocation, str], ...] = (
        ("path", "path_params"),
        ("query", "query_params"),
        ("header", "header_params"),
        ("cookie", "cookie_params"),
    )
    for loc, container_key in param_sources:
        container = req.get(container_key) or {}
        if not isinstance(container, dict):
            continue
        for name, meta in container.items():
            if not isinstance(meta, dict):
                continue
            raw_param_schema = meta.get("schema")
            schema: dict[str, Any] = (
                dict(raw_param_schema) if isinstance(raw_param_schema, dict) else {}
            )
            name_str = str(name)
            result.fields.append(
                FieldSpec(
                    location=loc,
                    path=name_str,
                    name=name_str,
                    segments=(name_str,),
                    required=bool(meta.get("required", loc == "path")),
                    schema=schema,
                )
            )

    # 2) Body schema (JSON / Form / Multipart / Raw)
    body = req.get("body") or {}
    if not isinstance(body, dict):
        return result
    content_type = body.get("content_type") if isinstance(body.get("content_type"), str) else None
    body_kind = detect_body_kind(content_type)
    raw_body_schema = body.get("schema") if isinstance(body.get("schema"), dict) else None
    result.body_content_type = content_type
    result.body_kind = body_kind
    if not raw_body_schema:
        return result

    merged_root = merge_all_of(raw_body_schema, max_depth=max_depth)
    result.body_schema = merged_root

    def _walk_body_node(
        node: dict[str, Any],
        segments: tuple[str, ...],
        depth: int,
        parent_required: bool,
    ) -> None:
        if depth > max_depth:
            result.truncated = True
            return
        if node.get("x-circular-ref") or node.get("x-max-depth-exceeded"):
            result.truncated = True
            return

        effective = merge_all_of(node, max_depth=max_depth)
        node_path = _format_segments_path(segments)

        # Handle oneOf / anyOf combinators (non-null branches)
        for comp in ("oneOf", "anyOf"):
            raw_variants = effective.get(comp)
            if isinstance(raw_variants, list):
                non_null = [
                    merge_all_of(v, max_depth=max_depth)
                    for v in raw_variants
                    if isinstance(v, dict) and v.get("type") != "null"
                ]
                if len(non_null) >= 2:
                    for v_idx, variant_schema in enumerate(non_null):
                        result.variants.append(
                            SchemaVariant(
                                path=node_path or "$",
                                segments=segments,
                                combinator=comp,
                                index=v_idx,
                                schema=variant_schema,
                            )
                        )
                    # Continue walking the primary variant to expose its nested fields
                    _walk_body_node(non_null[0], segments, depth + 1, parent_required)
                    return
                if len(non_null) == 1:
                    _walk_body_node(non_null[0], segments, depth + 1, parent_required)
                    return

        stype = resolve_schema_type(effective)
        if stype == "object" or isinstance(effective.get("properties"), dict):
            props = effective.get("properties")
            props_dict: dict[str, dict[str, Any]] = (
                {
                    str(k): v
                    for k, v in props.items()
                    if isinstance(v, dict) and not v.get("readOnly")
                }
                if isinstance(props, dict)
                else {}
            )
            dep_req: dict[str, list[str]] = {}
            raw_dep = effective.get("dependentRequired")
            if isinstance(raw_dep, dict):
                for dk, dv in raw_dep.items():
                    if isinstance(dv, list) and dv:
                        dep_req[str(dk)] = [str(x) for x in dv]
            add_forbidden = effective.get("additionalProperties") is False
            raw_min_props = effective.get("minProperties")
            raw_max_props = effective.get("maxProperties")
            min_props = (
                int(raw_min_props)
                if (
                    isinstance(raw_min_props, int)
                    and not isinstance(raw_min_props, bool)
                    and raw_min_props > 0
                )
                else None
            )
            max_props = (
                int(raw_max_props)
                if (
                    isinstance(raw_max_props, int)
                    and not isinstance(raw_max_props, bool)
                    and raw_max_props >= 0
                )
                else None
            )
            if dep_req or add_forbidden or min_props is not None or max_props is not None:
                result.object_constraints.append(
                    ObjectConstraint(
                        path=node_path or "$",
                        segments=segments,
                        dependent_required=dep_req,
                        additional_properties_forbidden=add_forbidden,
                        min_properties=min_props,
                        max_properties=max_props,
                        properties=props_dict,
                    )
                )

            required_set = {str(x) for x in (effective.get("required") or [])}
            for prop_name, prop_schema in props_dict.items():
                prop_merged = merge_all_of(prop_schema, max_depth=max_depth)
                child_segments = (*segments, prop_name)
                child_path = _format_segments_path(child_segments)
                is_req = prop_name in required_set
                is_file = body_kind == "multipart" and _is_file_schema(prop_merged)
                result.fields.append(
                    FieldSpec(
                        location="body",
                        path=child_path,
                        name=prop_name,
                        segments=child_segments,
                        required=is_req,
                        schema=prop_merged,
                        body_kind=body_kind,
                        is_file=is_file,
                    )
                )
                child_type = resolve_schema_type(prop_merged)
                if (
                    child_type in {"object", "array"}
                    or isinstance(prop_merged.get("oneOf"), list)
                    or isinstance(prop_merged.get("anyOf"), list)
                ):
                    _walk_body_node(prop_merged, child_segments, depth + 1, is_req)
        elif stype == "array":
            item_schema = effective.get("items")
            if isinstance(item_schema, dict):
                item_merged = merge_all_of(item_schema, max_depth=max_depth)
                item_segments = (*segments, "[]")
                item_type = resolve_schema_type(item_merged)
                if item_type in {"object", "array"} or isinstance(
                    item_merged.get("properties"), dict
                ):
                    _walk_body_node(item_merged, item_segments, depth + 1, parent_required)
                elif item_segments:
                    item_path = _format_segments_path(item_segments)
                    result.fields.append(
                        FieldSpec(
                            location="body",
                            path=item_path,
                            name=segments[-1] if segments else "item",
                            segments=item_segments,
                            required=False,
                            schema=item_merged,
                            body_kind=body_kind,
                        )
                    )

    _walk_body_node(merged_root, (), 0, True)
    return result
