"""R2-B2 回归测试：OpenAPI/Swagger2/GraphQL/cURL/Postman 解析器 P2 加固。"""

from __future__ import annotations

import json
from typing import Any

import pytest

from api_pilot.specs.curl_parser import parse_curl_command
from api_pilot.specs.graphql_parser import (
    GraphQLParseError,
    parse_graphql_introspection_dict,
)
from api_pilot.specs.openapi_parser import (
    OpenAPIParseError,
    parse_openapi_dict,
    parse_openapi_yaml,
    parse_swagger_or_openapi_bytes,
)
from api_pilot.specs.postman_parser import (
    PostmanParseError,
    _walk_postman_items,
    parse_postman_collection_bytes,
)
from api_pilot.specs.schema_utils import compute_contract_hash


def _openapi_doc_with_path(path: str) -> dict[str, Any]:
    return {
        "openapi": "3.0.3",
        "info": {"title": "Paths", "version": "1.0.0"},
        "paths": {
            path: {
                "get": {
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }


def _graphql_introspection_doc(
    field_name: str,
    *,
    description: str | None = None,
) -> dict[str, Any]:
    field: dict[str, Any] = {
        "name": field_name,
        "args": [],
        "type": {"kind": "SCALAR", "name": "String"},
    }
    if description is not None:
        field["description"] = description
    return {
        "__schema": {
            "queryType": {"name": "Query"},
            "mutationType": None,
            "types": [
                {
                    "kind": "OBJECT",
                    "name": "Query",
                    "fields": [field],
                }
            ],
        }
    }


def _postman_collection(items: list[Any], name: str = "Collection") -> dict[str, Any]:
    return {"info": {"name": name}, "item": items}


def _nested_postman_folders(depth: int) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = [
        {
            "name": "leaf",
            "request": {"method": "GET", "url": "/leaf"},
        }
    ]
    for _ in range(depth):
        items = [{"name": "folder", "item": items}]
    return items


# ---------------------------------------------------------------------------
# FINAL-P2-025: YAML !!binary / !!set / 非有限浮点归一化 + contract_hash 防 500
# ---------------------------------------------------------------------------


def test_openapi_yaml_normalizes_binary_and_set_and_hashes_contract() -> None:
    yaml_spec = """
openapi: 3.0.3
info:
  title: Binary and Set API
  version: "1.0.0"
paths:
  /items:
    get:
      summary: Binary and set
      parameters:
        - name: token
          in: query
          schema:
            type: string
            enum: !!set
              beta: null
              alpha: null
            default: !!binary "aGVsbG8="
            example: !!binary "//4="
      responses:
        "200":
          description: OK
"""
    endpoints = parse_openapi_yaml(yaml_spec)
    assert len(endpoints) == 1
    schema = endpoints[0].request_schema["query_params"]["token"]["schema"]
    assert schema["enum"] == ["alpha", "beta"]
    assert schema["default"] == "hello"
    assert schema["example"] == "//4="
    assert len(endpoints[0].contract_hash) == 16


@pytest.mark.parametrize("literal", [".nan", ".inf", "-.inf"])
def test_openapi_yaml_rejects_non_finite_float(literal: str) -> None:
    yaml_spec = f"""
openapi: 3.0.3
info:
  title: Non-finite float API
  version: "1.0.0"
paths:
  /items:
    get:
      parameters:
        - name: q
          in: query
          schema:
            type: number
            minimum: {literal}
      responses:
        "200":
          description: OK
"""
    with pytest.raises(OpenAPIParseError, match="Non-finite"):
        parse_openapi_yaml(yaml_spec)


def test_contract_hash_rejects_non_finite_and_parser_wraps_error() -> None:
    with pytest.raises(ValueError, match="JSON-serializable"):
        compute_contract_hash({"type": "number", "minimum": float("nan")}, {})

    doc = {
        "openapi": "3.0.3",
        "info": {"title": "JSON Non-finite", "version": "1.0.0"},
        "paths": {
            "/items": {
                "get": {
                    "parameters": [
                        {
                            "name": "q",
                            "in": "query",
                            "schema": {"type": "number", "minimum": float("nan")},
                        }
                    ],
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }
    with pytest.raises(OpenAPIParseError, match="Invalid OpenAPI contract schema"):
        parse_openapi_dict(doc)


# ---------------------------------------------------------------------------
# FINAL-P2-026: Swagger 2.0 参数 / formData / path 级参数约束完整迁移
# ---------------------------------------------------------------------------


def test_swagger2_param_constraints_are_migrated_into_schema() -> None:
    swagger_doc = {
        "swagger": "2.0",
        "info": {"title": "Constraint API", "version": "1.0.0"},
        "paths": {
            "/orders/{order_id}": {
                "parameters": [
                    {
                        "name": "order_id",
                        "in": "path",
                        "required": True,
                        "type": "string",
                        "minLength": 3,
                        "maxLength": 12,
                        "pattern": "^[0-9]+$",
                    }
                ],
                "post": {
                    "parameters": [
                        {
                            "name": "limit",
                            "in": "query",
                            "type": "integer",
                            "format": "int32",
                            "minimum": 1,
                            "maximum": 100,
                            "exclusiveMinimum": True,
                            "exclusiveMaximum": False,
                            "multipleOf": 5,
                            "default": 20,
                        },
                        {
                            "name": "tags",
                            "in": "query",
                            "type": "array",
                            "items": {"type": "string", "minLength": 2},
                            "minItems": 1,
                            "maxItems": 10,
                            "uniqueItems": True,
                            "collectionFormat": "csv",
                        },
                        {
                            "name": "note",
                            "in": "formData",
                            "type": "string",
                            "minLength": 2,
                            "maxLength": 30,
                            "pattern": "^[a-z]+$",
                            "allowEmptyValue": False,
                        },
                        {
                            "name": "qty",
                            "in": "formData",
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 9,
                            "enum": [1, 2, 3],
                            "default": 1,
                        },
                        {
                            "name": "attachment",
                            "in": "formData",
                            "type": "file",
                            "required": True,
                        },
                    ],
                    "responses": {"200": {"description": "OK"}},
                },
            }
        },
    }
    endpoints = parse_swagger_or_openapi_bytes(json.dumps(swagger_doc).encode("utf-8"))
    assert len(endpoints) == 1
    endpoint = endpoints[0]
    assert endpoint.path == "/orders/{order_id}"

    path_schema = endpoint.request_schema["path_params"]["order_id"]["schema"]
    assert path_schema["type"] == "string"
    assert path_schema["minLength"] == 3
    assert path_schema["maxLength"] == 12
    assert path_schema["pattern"] == "^[0-9]+$"

    limit_schema = endpoint.request_schema["query_params"]["limit"]["schema"]
    assert limit_schema["type"] == "integer"
    assert limit_schema["format"] == "int32"
    assert limit_schema["minimum"] == 1
    assert limit_schema["maximum"] == 100
    assert limit_schema["exclusiveMinimum"] is True
    assert limit_schema["exclusiveMaximum"] is False
    assert limit_schema["multipleOf"] == 5
    assert limit_schema["default"] == 20

    tags_schema = endpoint.request_schema["query_params"]["tags"]["schema"]
    assert tags_schema["type"] == "array"
    assert tags_schema["items"] == {"type": "string", "minLength": 2}
    assert tags_schema["minItems"] == 1
    assert tags_schema["maxItems"] == 10
    assert tags_schema["uniqueItems"] is True
    assert tags_schema["collectionFormat"] == "csv"

    body = endpoint.request_schema["body"]
    assert body["content_type"] == "multipart/form-data"
    props = body["schema"]["properties"]
    assert props["note"]["type"] == "string"
    assert props["note"]["minLength"] == 2
    assert props["note"]["maxLength"] == 30
    assert props["note"]["pattern"] == "^[a-z]+$"
    assert props["note"]["allowEmptyValue"] is False
    assert props["qty"]["type"] == "integer"
    assert props["qty"]["minimum"] == 1
    assert props["qty"]["maximum"] == 9
    assert props["qty"]["enum"] == [1, 2, 3]
    assert props["qty"]["default"] == 1
    assert props["attachment"] == {"type": "string", "format": "binary"}


# ---------------------------------------------------------------------------
# FINAL-P2-027: OpenAPI/GraphQL 解析层字段长度与 NUL/控制字符校验
# ---------------------------------------------------------------------------


def test_openapi_summary_strips_nul_and_truncates() -> None:
    doc = _openapi_doc_with_path("/items")
    doc["paths"]["/items"]["get"]["summary"] = "abc\x00" + "x" * 700
    endpoints = parse_openapi_dict(doc)
    summary = endpoints[0].summary
    assert summary is not None
    assert "\x00" not in summary
    assert summary.startswith("abc")
    assert len(summary) == 500


@pytest.mark.parametrize(
    "bad_path",
    [
        "/" + "a" * 500,
        "/bad\x00path",
        "/bad\x01path",
        "/bad\npath",
    ],
)
def test_openapi_path_rejects_overlong_or_control_chars(bad_path: str) -> None:
    with pytest.raises(OpenAPIParseError, match="Invalid OpenAPI path"):
        parse_openapi_dict(_openapi_doc_with_path(bad_path))


def test_openapi_path_allows_exact_500_char_boundary() -> None:
    ok_path = "/" + "a" * 499
    endpoints = parse_openapi_dict(_openapi_doc_with_path(ok_path))
    assert endpoints[0].path == ok_path


@pytest.mark.parametrize("field_name", ["bad\x00name", "bad\x01name"])
def test_graphql_field_name_rejects_control_chars(field_name: str) -> None:
    with pytest.raises(GraphQLParseError, match="field name"):
        parse_graphql_introspection_dict(
            _graphql_introspection_doc(field_name)
        )


def test_graphql_rejects_overlong_endpoint_path() -> None:
    with pytest.raises(GraphQLParseError, match="maximum length"):
        parse_graphql_introspection_dict(
            _graphql_introspection_doc("a" * 500)
        )


def test_graphql_summary_strips_nul_and_truncates() -> None:
    endpoints = parse_graphql_introspection_dict(
        _graphql_introspection_doc("greet", description="hi\x00there " + "y" * 600)
    )
    summary = endpoints[0].summary
    assert summary is not None
    assert "\x00" not in summary
    assert len(summary) == 500
    assert summary.startswith("GraphQL Query greet - hi")

    plain = parse_graphql_introspection_dict(_graphql_introspection_doc("ping"))
    assert plain[0].summary == "GraphQL Query ping"


# ---------------------------------------------------------------------------
# FINAL-P2-028: 非 JSON 原始文本体写入 raw_body 而非 json_body
# ---------------------------------------------------------------------------


def test_curl_parser_writes_non_json_payload_to_raw_body() -> None:
    parsed = parse_curl_command(
        "curl -X POST -H 'Content-Type: text/plain' -d 'hello' "
        "https://api.example.com/echo"
    )
    assert parsed.method == "POST"
    assert parsed.json_body is None
    assert parsed.raw_body == "hello"
    assert parsed.form_body is None
    spec = parsed.to_request_spec()
    assert spec.raw_body == "hello"
    assert spec.json_body is None
    assert spec.form_body is None
    assert spec.multipart_body is None

    xml_parsed = parse_curl_command(
        "curl -H 'Content-Type: application/xml' "
        "-d '<root><value>1</value></root>' https://api.example.com/xml"
    )
    assert xml_parsed.method == "POST"
    assert xml_parsed.json_body is None
    assert xml_parsed.raw_body == "<root><value>1</value></root>"

    plain_form_like = parse_curl_command(
        "curl -H 'Content-Type: text/plain' -d 'a=b' https://api.example.com/echo"
    )
    assert plain_form_like.json_body is None
    assert plain_form_like.form_body is None
    assert plain_form_like.raw_body == "a=b"

    json_parsed = parse_curl_command(
        "curl -H 'Content-Type: application/json' -d '{\"a\": 1}' "
        "https://api.example.com/json"
    )
    assert json_parsed.json_body == {"a": 1}
    assert json_parsed.raw_body is None


def test_postman_parser_writes_non_json_raw_text_to_raw_body() -> None:
    doc = _postman_collection(
        [
            {
                "name": "xml",
                "request": {
                    "method": "POST",
                    "url": "https://api.example.com/xml",
                    "body": {
                        "mode": "raw",
                        "raw": "<root><value>1</value></root>",
                    },
                },
            },
            {
                "name": "text",
                "request": {
                    "method": "POST",
                    "url": "https://api.example.com/text",
                    "body": {"mode": "raw", "raw": "hello world"},
                },
            },
            {
                "name": "json",
                "request": {
                    "method": "POST",
                    "url": "https://api.example.com/json",
                    "body": {"mode": "raw", "raw": '{"a": 1}'},
                },
            },
        ]
    )
    collection = parse_postman_collection_bytes(json.dumps(doc).encode("utf-8"))
    by_name = {item.name: item for item in collection.items}

    xml_item = by_name["xml"]
    assert xml_item.json_body is None
    assert xml_item.raw_body == "<root><value>1</value></root>"
    assert xml_item.to_request_spec().raw_body == "<root><value>1</value></root>"
    assert xml_item.to_request_spec().json_body is None

    text_item = by_name["text"]
    assert text_item.json_body is None
    assert text_item.raw_body == "hello world"
    assert text_item.to_request_spec().raw_body == "hello world"

    json_item = by_name["json"]
    assert json_item.json_body == {"a": 1}
    assert json_item.raw_body is None


# ---------------------------------------------------------------------------
# FINAL-P2-029: Postman 条目数 / 目录深度上限 + 显式栈迭代遍历
# ---------------------------------------------------------------------------


def test_postman_parser_rejects_more_than_default_max_items() -> None:
    doc = _postman_collection(
        [
            {
                "name": f"r{idx}",
                "request": {"method": "GET", "url": f"/r{idx}"},
            }
            for idx in range(1001)
        ]
    )
    with pytest.raises(PostmanParseError, match="request count"):
        parse_postman_collection_bytes(json.dumps(doc).encode("utf-8"))


def test_postman_parser_respects_custom_max_items() -> None:
    doc = _postman_collection(
        [
            {
                "name": f"r{idx}",
                "request": {"method": "GET", "url": f"/r{idx}"},
            }
            for idx in range(3)
        ]
    )
    parsed = parse_postman_collection_bytes(
        json.dumps(doc).encode("utf-8"), max_items=3
    )
    assert len(parsed.items) == 3
    with pytest.raises(PostmanParseError, match="request count"):
        parse_postman_collection_bytes(
            json.dumps(doc).encode("utf-8"), max_items=2
        )


def test_postman_parser_rejects_deep_folders_without_recursion_error() -> None:
    nested = _nested_postman_folders(40)
    doc = _postman_collection(nested)
    with pytest.raises(PostmanParseError):
        parse_postman_collection_bytes(json.dumps(doc).encode("utf-8"))
    with pytest.raises(PostmanParseError, match="nesting"):
        _walk_postman_items(nested, folder_stack=[], inherited_auth=None, out=[])
    with pytest.raises(PostmanParseError, match="nesting"):
        _walk_postman_items(
            _nested_postman_folders(3),
            folder_stack=[],
            inherited_auth=None,
            out=[],
            max_folder_depth=2,
        )

    out: list[Any] = []
    _walk_postman_items(
        _nested_postman_folders(4),
        folder_stack=[],
        inherited_auth=None,
        out=out,
    )
    assert len(out) == 1
