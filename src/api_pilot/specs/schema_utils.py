"""Shared JSON Schema sampling, status-code extraction, and contract fingerprinting utilities."""

from __future__ import annotations

import copy
import hashlib
import json
from typing import Any


def resolve_schema_type(schema: dict[str, Any]) -> str:
    """Extract primary JSON Schema type, stripping null from union types."""
    for comp in ("anyOf", "oneOf"):
        variants = schema.get(comp)
        if isinstance(variants, list):
            for item in variants:
                if isinstance(item, dict) and item.get("type") not in {None, "null"}:
                    return resolve_schema_type(item)
    raw_type = schema.get("type")
    if isinstance(raw_type, list):
        non_null = [str(t) for t in raw_type if t != "null"]
        return non_null[0] if non_null else "string"
    if isinstance(raw_type, str):
        return raw_type
    if isinstance(schema.get("properties"), dict):
        return "object"
    if "items" in schema:
        return "array"
    return "string"


def _merge_all_of_schema(schema: dict[str, Any], *, depth: int = 0) -> dict[str, Any]:
    """Shallow-to-deep merge allOf sub-schemas for deterministic valid sample generation."""
    if depth > 8 or not isinstance(schema.get("allOf"), list):
        return schema
    merged: dict[str, Any] = {k: copy.deepcopy(v) for k, v in schema.items() if k != "allOf"}
    merged_props: dict[str, Any] = dict(merged.get("properties") or {})
    merged_req: list[str] = list(merged.get("required") or [])
    for part in schema["allOf"]:
        if not isinstance(part, dict):
            continue
        sub = _merge_all_of_schema(part, depth=depth + 1)
        if isinstance(sub.get("properties"), dict):
            for k, v in sub["properties"].items():
                merged_props[str(k)] = copy.deepcopy(v)
        if isinstance(sub.get("required"), list):
            for r in sub["required"]:
                rs = str(r)
                if rs not in merged_req:
                    merged_req.append(rs)
        for k, v in sub.items():
            if k not in {"properties", "required"} and k not in merged:
                merged[k] = copy.deepcopy(v)
    if merged_props:
        merged["properties"] = merged_props
        merged.setdefault("type", "object")
    if merged_req:
        merged["required"] = merged_req
    return merged


def sample_valid_value(schema: Any, *, field_name: str = "", _depth: int = 0) -> Any:
    """Synthesize a deterministic valid sample value adhering to JSON Schema constraints."""
    if not isinstance(schema, dict) or _depth > 10:
        return "sample"

    if schema.get("x-circular-ref") or schema.get("x-max-depth-exceeded"):
        return {}

    if isinstance(schema.get("allOf"), list):
        schema = _merge_all_of_schema(schema)

    if "example" in schema:
        return copy.deepcopy(schema["example"])
    if "const" in schema:
        return copy.deepcopy(schema["const"])
    if "default" in schema:
        return copy.deepcopy(schema["default"])
    if isinstance(schema.get("enum"), list) and schema["enum"]:
        non_empty = next(
            (
                v
                for v in schema["enum"]
                if v is not None and (not isinstance(v, str) or v.strip() != "")
            ),
            schema["enum"][0],
        )
        return copy.deepcopy(non_empty)

    for comp in ("anyOf", "oneOf"):
        variants = schema.get(comp)
        if isinstance(variants, list):
            non_null = [v for v in variants if isinstance(v, dict) and v.get("type") != "null"]
            if non_null:
                return sample_valid_value(non_null[0], field_name=field_name, _depth=_depth + 1)

    schema_type = resolve_schema_type(schema)
    lowered = field_name.lower()

    if schema_type == "integer":
        minimum = schema.get("minimum")
        exc_min = schema.get("exclusiveMinimum")
        multiple_of = schema.get("multipleOf")
        if isinstance(exc_min, (int, float)):
            val = int(exc_min) + 1
        elif isinstance(minimum, (int, float)):
            val = max(1, int(minimum))
        else:
            val = 1
        if isinstance(multiple_of, int) and multiple_of > 1:
            rem = val % multiple_of
            if rem != 0:
                val += multiple_of - rem
        return val

    if schema_type == "number":
        minimum = schema.get("minimum")
        exc_min = schema.get("exclusiveMinimum")
        multiple_of = schema.get("multipleOf")
        if isinstance(exc_min, (int, float)):
            fval = float(exc_min) + 1.0
        elif isinstance(minimum, (int, float)):
            fval = max(1.0, float(minimum))
        else:
            fval = 10.5
        if isinstance(multiple_of, (int, float)) and multiple_of > 0:
            steps = max(1, int(round(fval / float(multiple_of))))
            fval = round(steps * float(multiple_of), 6)
        return fval

    if schema_type == "boolean":
        return True

    if schema_type == "array":
        min_items = int(schema.get("minItems") or 1)
        count = max(1, min(min_items, 5))
        item_schema = schema.get("items")
        if schema.get("uniqueItems") and count > 1:
            items: list[Any] = []
            for idx in range(count):
                base_item = sample_valid_value(
                    item_schema,
                    field_name=f"{field_name}_{idx}",
                    _depth=_depth + 1,
                )
                if isinstance(base_item, int) and not isinstance(base_item, bool):
                    items.append(base_item + idx)
                elif isinstance(base_item, str) and "{{" not in base_item:
                    items.append(f"{base_item}_{idx}")
                else:
                    items.append(base_item)
            return items
        return [
            sample_valid_value(item_schema, field_name=field_name, _depth=_depth + 1)
            for _ in range(count)
        ]

    if schema_type == "object":
        props = schema.get("properties")
        if not isinstance(props, dict):
            return {}
        return {
            str(key): sample_valid_value(prop_schema, field_name=str(key), _depth=_depth + 1)
            for key, prop_schema in props.items()
            if isinstance(prop_schema, dict) and not prop_schema.get("readOnly")
        }

    fmt = str(schema.get("format", "")).lower()
    raw_min_len = schema.get("minLength")
    raw_max_len = schema.get("maxLength")
    min_len = int(raw_min_len) if isinstance(raw_min_len, int) and raw_min_len > 0 else 1
    max_len = int(raw_max_len) if isinstance(raw_max_len, int) and raw_max_len >= 0 else None

    if fmt == "email" or "email" in lowered:
        if max_len is not None and max_len < 30:
            if max_len <= 5:
                return "a@b.c"[:max_len]
            rand_len = max(1, min(max_len - 5, max(min_len - 5, 4), 256))
            return f"{{{{$random_str({rand_len})}}}}@t.co"
        return "{{$random_email}}"
    if "phone" in lowered:
        return "{{$random_phone}}"
    if fmt == "uuid":
        return "123e4567-e89b-12d3-a456-426614174000"
    if fmt == "date-time":
        return "2026-01-01T00:00:00Z"
    if fmt == "date":
        return "2026-01-01"
    if fmt == "uri":
        return "https://example.com/resource"
    if fmt == "ipv4":
        return "192.0.2.1"
    if "password" in lowered:
        if max_len is not None and max_len < 12:
            return ("TestPass123!"[:max_len]).ljust(min(min_len, max_len), "1")
        if min_len > 12:
            return "TestPass123!" + ("a" * (min_len - 12))
        return "TestPass123!"
    if any(kw in lowered for kw in ("username", "user_name", "account", "login")):
        eff_max = max_len if max_len is not None else 64
        if eff_max >= 18 and min_len <= 13:
            return "user_{{$random_str}}"
        target_len = max(min_len, min(eff_max, 12))
        if target_len <= 256:
            return f"{{{{$random_str({target_len})}}}}"
        return ("a" * (target_len - 12)) + "{{$random_str(12)}}"

    eff_max = max_len if max_len is not None else 64
    prefix = f"{field_name or 'val'}_"
    if eff_max >= len(prefix) + 8 and min_len <= len(prefix) + 8:
        rand_len = min(8, eff_max - len(prefix))
        return f"{prefix}{{{{$random_str({rand_len})}}}}"
    if min_len > 12:
        target_len = min(min_len, max(min_len, eff_max))
        if target_len <= 256:
            return f"{{{{$random_str({target_len})}}}}"
        return ("a" * (target_len - 12)) + "{{$random_str(12)}}"
    if eff_max < 12:
        target_len = max(min_len, min(eff_max, 8))
        return f"{{{{$random_str({max(1, target_len)})}}}}"
    return f"{field_name or 'val'}_{{$random_str}}"


def extract_primary_2xx_status(method: str, response_schema: dict[str, Any]) -> int:
    """Extract primary 2xx status code from normalized response_schema."""
    raw = str(response_schema.get("status_code", "")).strip()
    if raw.isdigit() and 200 <= int(raw) < 300:
        return int(raw)
    return 201 if method.upper() == "POST" else 200


def extract_error_statuses(response_schema: dict[str, Any]) -> list[int]:
    """Extract sorted numeric 4xx/5xx status codes declared on endpoint response_schema."""
    codes: list[int] = []
    raw_codes = list(response_schema.get("error_codes") or [])
    err_map = response_schema.get("error_responses")
    if isinstance(err_map, dict):
        raw_codes.extend(str(k) for k in err_map)
    for code in raw_codes:
        s = str(code).strip()
        if s.isdigit() and int(s) >= 400 and int(s) not in codes:
            codes.append(int(s))
    return sorted(codes)


def extract_error_response_schema(
    err_map: dict[str, Any] | None,
    code: int | str,
) -> dict[str, Any] | None:
    """兼容提取 error_responses[code] 的 JSON Schema（支持包裹结构与扁平结构）。"""
    if not isinstance(err_map, dict):
        return None
    entry = err_map.get(str(code))
    if not isinstance(entry, dict):
        return None
    wrapped = entry.get("schema")
    if isinstance(wrapped, dict) and wrapped:
        return wrapped
    if "properties" in entry or "type" in entry:
        return entry
    return None


def compute_contract_hash(
    request_schema: dict[str, Any] | None,
    response_schema: dict[str, Any] | None,
) -> str:
    """Compute a deterministic 16-hex-char fingerprint for an endpoint's OpenAPI contract."""
    canonical = json.dumps(
        {
            "request_schema": request_schema or {},
            "response_schema": response_schema or {},
        },
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


_SCHEMA_CONSTRAINT_KEYS = frozenset(
    {
        "enum",
        "const",
        "pattern",
        "format",
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
        "minLength",
        "maxLength",
        "minItems",
        "maxItems",
        "multipleOf",
    }
)


def _prune_schema_node(
    node: Any,
    *,
    depth: int,
    max_depth: int,
    max_properties: int,
    aggressive: bool = False,
    drop_read_only: bool = False,
    seen_subtrees: dict[str, str] | None = None,
    node_path: str = "$",
) -> Any:
    """递归裁剪单个 Schema 节点（仅返回新对象，绝不篡改原始输入）。"""
    if isinstance(node, list):
        return [
            _prune_schema_node(
                item,
                depth=depth,
                max_depth=max_depth,
                max_properties=max_properties,
                aggressive=aggressive,
                drop_read_only=drop_read_only,
                seen_subtrees=seen_subtrees,
                node_path=f"{node_path}[{idx}]",
            )
            for idx, item in enumerate(node[:12])
        ]
    if not isinstance(node, dict):
        if isinstance(node, str) and len(node) > 120:
            return node[:120] + "…"
        return node

    if depth >= max_depth and ("properties" in node or "items" in node):
        summary: dict[str, Any] = {
            "type": node.get("type", "object" if "properties" in node else "array"),
            "__pruned_depth__": True,
        }
        return summary

    cleaned: dict[str, Any] = {}
    raw_req = node.get("required")
    required_set = {str(k) for k in raw_req} if isinstance(raw_req, list) else set()

    for k, v in node.items():
        ks = str(k)
        # 剥离冗余扩展与示例，瘦身超长描述
        if ks in {"examples"} or ks.startswith("x-"):
            continue
        if aggressive and depth >= 2 and ks in {"title", "description", "example", "default"}:
            continue
        if ks == "description" and isinstance(v, str):
            cleaned[ks] = v[:120] + "…" if len(v) > 120 else v
            continue
        if ks == "properties" and isinstance(v, dict):
            # 保留优先级：required > 含约束字段 > 普通可选字段
            scored: list[tuple[int, str, Any]] = []
            for prop_name, prop_schema in v.items():
                pn = str(prop_name)
                if drop_read_only and isinstance(prop_schema, dict) and prop_schema.get("readOnly"):
                    continue
                if pn in required_set:
                    rank = 0
                elif isinstance(prop_schema, dict) and any(
                    ck in prop_schema for ck in _SCHEMA_CONSTRAINT_KEYS
                ):
                    rank = 1
                else:
                    rank = 2
                scored.append((rank, pn, prop_schema))
            scored.sort(key=lambda item: (item[0], item[1]))
            kept_props: dict[str, Any] = {}
            for _rank, pn, ps in scored[:max_properties]:
                kept_props[pn] = _prune_schema_node(
                    ps,
                    depth=depth + 1,
                    max_depth=max_depth,
                    max_properties=max_properties,
                    aggressive=aggressive,
                    drop_read_only=drop_read_only,
                    seen_subtrees=seen_subtrees,
                    node_path=f"{node_path}.properties.{pn}",
                )
            dropped = len(scored) - len(kept_props)
            if dropped > 0:
                cleaned["__pruned_optional_fields__"] = dropped
            cleaned[ks] = kept_props
            continue
        cleaned[ks] = _prune_schema_node(
            v,
            depth=depth + 1 if ks in {"items", "allOf", "anyOf", "oneOf"} else depth,
            max_depth=max_depth,
            max_properties=max_properties,
            aggressive=aggressive,
            drop_read_only=drop_read_only,
            seen_subtrees=seen_subtrees,
            node_path=f"{node_path}.{ks}",
        )

    if aggressive and seen_subtrees is not None and depth >= 1 and cleaned:
        sig = json.dumps(cleaned, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        if len(sig) > 300:
            prev_path = seen_subtrees.get(sig)
            if prev_path is not None:
                return {"$sameAs": prev_path}
            seen_subtrees[sig] = node_path
    return cleaned


def prune_schema_for_prompt(
    schema: dict[str, Any] | None,
    *,
    max_depth: int = 5,
    max_properties: int = 35,
    max_chars: int = 12000,
    aggressive: bool = False,
    compact: bool = False,
    drop_read_only: bool = False,
) -> dict[str, Any]:
    """Prompt 专用 OpenAPI Schema 智能裁剪器（保 required/约束，绝不篡改原始 Schema）。"""
    if not isinstance(schema, dict) or not schema:
        return {}
    cur_depth = max(1, max_depth)
    cur_props = max(5, max_properties)
    while True:
        seen_subtrees: dict[str, str] | None = {} if aggressive else None
        pruned = _prune_schema_node(
            schema,
            depth=0,
            max_depth=cur_depth,
            max_properties=cur_props,
            aggressive=aggressive,
            drop_read_only=drop_read_only,
            seen_subtrees=seen_subtrees,
        )
        if compact:
            rendered = json.dumps(pruned, ensure_ascii=False, separators=(",", ":"))
        else:
            rendered = json.dumps(pruned, ensure_ascii=False, indent=2)
        if len(rendered) <= max_chars or (cur_props <= 5 and cur_depth <= 1):
            return pruned if isinstance(pruned, dict) else {}
        if cur_props > 10:
            cur_props = max(10, cur_props // 2)
        elif cur_depth > 2:
            cur_depth -= 1
        elif cur_props > 5:
            cur_props = 5
        else:
            cur_depth = 1


def _shrink_value_for_prompt(value: Any, *, depth: int, max_depth: int, max_items: int) -> Any:
    if isinstance(value, str):
        return value[:500] + "…" if len(value) > 500 else value
    if isinstance(value, list):
        if depth >= max_depth:
            return f"<list len={len(value)} pruned>"
        out = [
            _shrink_value_for_prompt(
                item, depth=depth + 1, max_depth=max_depth, max_items=max_items
            )
            for item in value[:max_items]
        ]
        if len(value) > max_items:
            out.append(f"<... {len(value) - max_items} more items pruned>")
        return out
    if isinstance(value, dict):
        if depth >= max_depth:
            return {"__pruned_depth__": True, "__keys_count__": len(value)}
        items = list(value.items())
        out_dict: dict[str, Any] = {}
        for k, v in items[:max_items]:
            out_dict[str(k)] = _shrink_value_for_prompt(
                v,
                depth=depth + 1,
                max_depth=max_depth,
                max_items=max_items,
            )
        if len(items) > max_items:
            out_dict["__pruned_fields__"] = len(items) - max_items
        return out_dict
    return value


def serialize_bounded_json(
    payload: Any,
    *,
    max_chars: int = 8000,
    indent: int | None = 2,
) -> str:
    """将任意 JSON 载荷序列化为严格有界且永远合法的 JSON 字符串。"""
    rendered = json.dumps(payload, ensure_ascii=False, indent=indent, default=str)
    if len(rendered) <= max_chars:
        return rendered
    compact = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)
    if len(compact) <= max_chars:
        return compact
    for max_depth, max_items in ((5, 25), (4, 15), (3, 10), (2, 6), (1, 4)):
        shrunk = _shrink_value_for_prompt(
            payload,
            depth=0,
            max_depth=max_depth,
            max_items=max_items,
        )
        candidate = json.dumps(shrunk, ensure_ascii=False, separators=(",", ":"), default=str)
        if len(candidate) <= max_chars:
            return candidate
    preview = compact[: max(64, max_chars - 64)]
    return json.dumps({"__truncated__": True, "preview": preview}, ensure_ascii=False)
