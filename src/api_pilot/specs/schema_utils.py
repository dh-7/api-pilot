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
        return copy.deepcopy(schema["enum"][0])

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
