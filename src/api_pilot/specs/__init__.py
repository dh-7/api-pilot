"""OpenAPI, cURL, and Postman specification parser layer (inspired by Schemathesis)."""

from api_pilot.specs.curl_parser import (
    CurlParseError,
    ParsedCurlRequest,
    parse_curl_command,
)
from api_pilot.specs.har_parser import (
    HarParseError,
    ParsedHarArchive,
    ParsedHarEntry,
    parse_har_bytes,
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
    parse_openapi_zip_bytes,
    parse_swagger_or_openapi_bytes,
)
from api_pilot.specs.postman_parser import (
    ParsedPostmanCollection,
    ParsedPostmanItem,
    PostmanParseError,
    parse_postman_collection_bytes,
)
from api_pilot.specs.schema_utils import (
    compute_contract_hash,
    extract_error_statuses,
    extract_primary_2xx_status,
    resolve_schema_type,
    sample_valid_value,
)

__all__ = [
    "CurlParseError",
    "HarParseError",
    "OpenAPIParseError",
    "OpenAPIParser",
    "ParsedCurlRequest",
    "ParsedEndpoint",
    "ParsedHarArchive",
    "ParsedHarEntry",
    "ParsedPostmanCollection",
    "ParsedPostmanItem",
    "PostmanParseError",
    "compute_contract_hash",
    "extract_error_statuses",
    "extract_primary_2xx_status",
    "parse_curl_command",
    "parse_har_bytes",
    "parse_openapi_bytes",
    "parse_openapi_dict",
    "parse_openapi_json",
    "parse_openapi_text",
    "parse_openapi_yaml",
    "parse_openapi_zip_bytes",
    "parse_postman_collection_bytes",
    "parse_swagger_or_openapi_bytes",
    "resolve_schema_type",
    "sample_valid_value",
]
