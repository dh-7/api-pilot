"""兼容导出：OpenAPI 请求 Schema 遍历器（实现在 api_pilot.specs.schema_walker）。"""

from __future__ import annotations

from api_pilot.specs.schema_walker import (
    BodyKind as BodyKind,
    FieldSpec as FieldSpec,
    ObjectConstraint as ObjectConstraint,
    ParamLocation as ParamLocation,
    SchemaVariant as SchemaVariant,
    SchemaWalkResult as SchemaWalkResult,
    detect_body_kind as detect_body_kind,
    merge_all_of as merge_all_of,
    walk_request_schema as walk_request_schema,
)

__all__ = [
    "BodyKind",
    "FieldSpec",
    "ObjectConstraint",
    "ParamLocation",
    "SchemaVariant",
    "SchemaWalkResult",
    "detect_body_kind",
    "merge_all_of",
    "walk_request_schema",
]
