"""OpenAPI, cURL, and Postman specification parser layer (inspired by Schemathesis)."""

from api_pilot.specs.curl_parser import (
    CurlParseError,
    ParsedCurlRequest,
    parse_curl_command,
)
from api_pilot.specs.openapi_parser import (
    OpenAPIParseError,
    OpenAPIParser,
    ParsedEndpoint,
    parse_openapi_bytes,
    parse_openapi_dict,
    parse_openapi_json,
    parse_openapi_text,
    parse_openapi_yaml,
    parse_swagger_or_openapi_bytes,
)
from api_pilot.specs.postman_parser import (
    ParsedPostmanCollection,
    ParsedPostmanItem,
    PostmanParseError,
    parse_postman_collection_bytes,
)

__all__ = [
    "CurlParseError",
    "OpenAPIParseError",
    "OpenAPIParser",
    "ParsedCurlRequest",
    "ParsedEndpoint",
    "ParsedPostmanCollection",
    "ParsedPostmanItem",
    "PostmanParseError",
    "parse_curl_command",
    "parse_openapi_bytes",
    "parse_openapi_dict",
    "parse_openapi_json",
    "parse_openapi_text",
    "parse_openapi_yaml",
    "parse_postman_collection_bytes",
    "parse_swagger_or_openapi_bytes",
]
