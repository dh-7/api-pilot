"""R1-WP05 回归测试：解析器资源预算与深层 JSON 防护。"""

from __future__ import annotations

import json
import math
from typing import Any

import pytest

from api_pilot.specs.curl_parser import CurlParseError, parse_curl_command
from api_pilot.specs.graphql_parser import (
    GraphQLParseError,
    parse_graphql_introspection_dict,
    parse_graphql_sdl,
    parse_graphql_text,
)
from api_pilot.specs.har_parser import HarParseError, parse_har_bytes
from api_pilot.specs.postman_parser import (
    PostmanParseError,
    _walk_postman_items,
    parse_postman_collection_bytes,
)
from api_pilot.specs.schema_utils import _MAX_SAMPLE_STR_LEN, sample_valid_value


def test_sample_valid_value_caps_string_allocation_and_handles_malformed() -> None:
    huge_min: dict[str, Any] = {"type": "string", "minLength": 1_000_000_000}
    generic = sample_valid_value(huge_min)
    assert isinstance(generic, str)
    assert len(generic) <= _MAX_SAMPLE_STR_LEN

    password = sample_valid_value(huge_min, field_name="password")
    assert isinstance(password, str)
    assert len(password) <= _MAX_SAMPLE_STR_LEN

    username = sample_valid_value(huge_min, field_name="username")
    assert isinstance(username, str)
    assert len(username) <= _MAX_SAMPLE_STR_LEN

    assert sample_valid_value({"type": "string", "minLength": 1000, "maxLength": 0}) == ""
    bounded = sample_valid_value(
        {"type": "string", "minLength": 1000, "maxLength": 50}
    )
    assert isinstance(bounded, str)
    assert len(bounded) <= 50

    for bad_min_items in ("bad", {"a": 1}, float("inf"), float("nan"), True):
        arr = sample_valid_value(
            {
                "type": "array",
                "items": {"type": "integer"},
                "minItems": bad_min_items,
            }
        )
        assert isinstance(arr, list)
        assert len(arr) == 1

    int_val = sample_valid_value(
        {"type": "integer", "minimum": 1e308, "multipleOf": 1e-300}
    )
    assert isinstance(int_val, int)
    assert int_val <= 10**13

    num_val = sample_valid_value(
        {"type": "number", "minimum": 1e308, "multipleOf": 1e-300}
    )
    assert isinstance(num_val, float)
    assert math.isfinite(num_val)
    assert sample_valid_value({"type": "integer", "minimum": float("nan")}) == 1
    assert sample_valid_value({"type": "number", "minimum": float("nan")}) == 10.5


def _build_graphql_sdl(ops: int, fields: int) -> str:
    field_lines = "\n".join(f"  f{idx:03d}: String" for idx in range(fields))
    op_lines = "\n".join(f"  op{idx:03d}: Big" for idx in range(ops))
    return f"type Query {{\n{op_lines}\n}}\ntype Big {{\n{field_lines}\n}}\n"


def _build_introspection_doc(ops: int, fields: int) -> dict[str, Any]:
    big_type: dict[str, Any] = {
        "kind": "OBJECT",
        "name": "Big",
        "fields": [
            {
                "name": f"f{idx:03d}",
                "args": [],
                "type": {"kind": "SCALAR", "name": "String", "ofType": None},
            }
            for idx in range(fields)
        ],
        "inputFields": None,
        "enumValues": None,
    }
    query_type: dict[str, Any] = {
        "kind": "OBJECT",
        "name": "Query",
        "fields": [
            {
                "name": f"op{idx:03d}",
                "args": [],
                "type": {"kind": "OBJECT", "name": "Big", "ofType": None},
            }
            for idx in range(ops)
        ],
        "inputFields": None,
        "enumValues": None,
    }
    return {
        "__schema": {
            "queryType": {"name": "Query"},
            "mutationType": None,
            "types": [
                {
                    "kind": "SCALAR",
                    "name": "String",
                    "fields": None,
                    "inputFields": None,
                    "enumValues": None,
                },
                query_type,
                big_type,
            ],
        }
    }


def test_graphql_parser_enforces_expansion_budget_across_entry_points() -> None:
    sdl = _build_graphql_sdl(ops=120, fields=120)
    with pytest.raises(GraphQLParseError):
        parse_graphql_sdl(sdl)
    doc = _build_introspection_doc(ops=120, fields=120)
    with pytest.raises(GraphQLParseError):
        parse_graphql_introspection_dict(doc)
    with pytest.raises(GraphQLParseError):
        parse_graphql_text(json.dumps(doc))


def test_graphql_parser_rejects_deep_json_and_preserves_valid_parsing() -> None:
    deep_json = '{"a":' * 200 + "1" + "}" * 200
    with pytest.raises(GraphQLParseError):
        parse_graphql_text(deep_json)

    deep_doc: dict[str, Any] = {"__schema": {"types": []}}
    cursor = deep_doc
    for _ in range(100):
        child: dict[str, Any] = {}
        cursor["child"] = child
        cursor = child
    with pytest.raises(GraphQLParseError):
        parse_graphql_introspection_dict(deep_doc)

    sdl = """
    type Query {
      order(id: ID!): Order
    }
    type Order {
      id: ID!
      total: Float
    }
    """
    eps = parse_graphql_sdl(sdl, endpoint_path="/graphql")
    assert [ep.path for ep in eps] == ["/graphql#query.order"]

    doc = {
        "__schema": {
            "queryType": {"name": "Query"},
            "mutationType": None,
            "types": [
                {
                    "kind": "OBJECT",
                    "name": "Query",
                    "fields": [
                        {
                            "name": "order",
                            "args": [],
                            "type": {"kind": "OBJECT", "name": "Order"},
                        }
                    ],
                },
                {
                    "kind": "OBJECT",
                    "name": "Order",
                    "fields": [
                        {
                            "name": "id",
                            "args": [],
                            "type": {"kind": "SCALAR", "name": "ID"},
                        }
                    ],
                },
            ],
        }
    }
    intro_eps = parse_graphql_introspection_dict(doc)
    assert intro_eps[0].path == "/graphql#query.order"


def test_curl_parser_value_options_and_url_candidate_priority() -> None:
    cmd = (
        "curl --retry 3 -c cookies.txt --proxy http://proxy:8080 "
        "--unknown-opt 3 https://api.example.com/orders"
    )
    parsed = parse_curl_command(cmd)
    assert parsed.origin == "https://api.example.com"
    assert parsed.path == "/orders"

    parsed_unknown = parse_curl_command(
        "curl --unknown-opt val https://api.example.com/v1/orders"
    )
    assert parsed_unknown.path == "/v1/orders"


@pytest.mark.parametrize("value", ["nan", "inf", "-inf", "-1", "0"])
def test_curl_parser_rejects_invalid_max_time(value: str) -> None:
    with pytest.raises(CurlParseError):
        parse_curl_command(f"curl --max-time {value} https://api.example.com/orders")
    with pytest.raises(CurlParseError):
        parse_curl_command(f"curl --max-time={value} https://api.example.com/orders")


def test_curl_parser_keeps_finite_max_time_and_blocks_deep_json() -> None:
    parsed = parse_curl_command("curl --max-time 5.5 https://api.example.com/orders")
    assert parsed.timeout_ms == 5500

    deep = '{"a":' * 200 + "1" + "}" * 200
    with pytest.raises(CurlParseError):
        parse_curl_command(f"curl -d '{deep}' https://api.example.com/orders")


def test_postman_parser_rejects_deep_json_body_and_folders() -> None:
    deep = '{"a":' * 200 + "1" + "}" * 200
    with pytest.raises(PostmanParseError):
        parse_postman_collection_bytes(deep.encode("utf-8"))

    deep_body_doc = {
        "info": {"name": "Deep Body API"},
        "item": [
            {
                "name": "create-order",
                "request": {
                    "method": "POST",
                    "url": {"raw": "https://api.example.com/orders"},
                    "body": {"mode": "raw", "raw": deep},
                },
            }
        ],
    }
    with pytest.raises(PostmanParseError):
        parse_postman_collection_bytes(json.dumps(deep_body_doc).encode("utf-8"))

    nested: Any = [{"name": "leaf", "request": {"method": "GET", "url": "/orders"}}]
    for _ in range(40):
        nested = [{"name": "folder", "item": nested}]
    nested_doc = {"info": {"name": "Nested"}, "item": nested}
    with pytest.raises(PostmanParseError):
        parse_postman_collection_bytes(json.dumps(nested_doc).encode("utf-8"))
    with pytest.raises(PostmanParseError, match="nesting"):
        _walk_postman_items(nested, folder_stack=[], inherited_auth=None, out=[])


def _minimal_har_entry(
    *,
    post_text: str | None = None,
    response_text: str | None = None,
) -> dict[str, Any]:
    request: dict[str, Any] = {
        "method": "POST",
        "url": "https://api.example.com/orders",
        "headers": [{"name": "Content-Type", "value": "application/json"}],
        "queryString": [],
    }
    if post_text is not None:
        request["postData"] = {"mimeType": "application/json", "text": post_text}
    return {
        "request": request,
        "response": {
            "status": 200,
            "content": {
                "mimeType": "application/json",
                "text": response_text if response_text is not None else "{}",
            },
        },
    }


def test_har_parser_rejects_deep_json_and_degrades_deep_bodies() -> None:
    deep = '{"a":' * 200 + "1" + "}" * 200
    with pytest.raises(HarParseError):
        parse_har_bytes(deep.encode("utf-8"))

    har_doc = {
        "log": {
            "version": "1.2",
            "creator": {"name": "pytest", "version": "1"},
            "entries": [_minimal_har_entry(post_text=deep, response_text=deep)],
        }
    }
    archive = parse_har_bytes(json.dumps(har_doc).encode("utf-8"))
    assert len(archive.entries) == 1
    entry = archive.entries[0]
    assert entry.json_body is None
    assert entry.raw_body == deep
    assert entry.response_schema == {}
    assert any(rule.type == "status_code" for rule in entry.assertions)
