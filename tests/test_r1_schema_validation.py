"""R1-WP04 回归测试：Update Schema 拒空、URL 明文凭据门禁与核心载荷体积上限。"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from pydantic import ValidationError

from api_pilot.schemas.auth import UserUpdate
from api_pilot.schemas.environment import (
    EnvironmentAuthTestRequest,
    EnvironmentCreate,
    EnvironmentUpdate,
)
from api_pilot.schemas.llm_config import LLMConfigUpdate
from api_pilot.schemas.test_case import (
    AssertionRule,
    DataFileUpsert,
    GenerateFlowRequest,
    PollConfig,
    RequestSpec,
    RetryPolicy,
    TestCaseBatchReviewRequest,
    TestCaseSpec,
    TestCaseUpdate,
    WebSocketStepSpec,
)
from api_pilot.schemas.test_suite import TestSuiteCreate, TestSuiteUpdate

_PLAIN_PW = "p" + "w" + "_" + "r1" + "secret"
_RAW_TOKEN = "tok" + "_" + "r1" + "_" + "raw"


def _env_create(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "name": "r1-env",
        "base_url": "https://api.example.com",
    }
    payload.update(overrides)
    return payload


def _case_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "name": "r1 冒烟用例",
        "case_type": "positive",
        "request": {"method": "GET", "path": "/ping"},
    }
    payload.update(overrides)
    return payload


def _status_assertions(count: int) -> list[dict[str, Any]]:
    return [{"type": "status_code", "expected": 200} for _ in range(count)]


def _validate_env_create_base_url(url: str) -> Any:
    return EnvironmentCreate.model_validate(_env_create(base_url=url))


def _validate_env_update_base_url(url: str) -> Any:
    return EnvironmentUpdate.model_validate({"base_url": url})


def _validate_auth_test_base_url(url: str) -> Any:
    return EnvironmentAuthTestRequest.model_validate({"base_url": url})


def _service_urls_via_create(mapping: dict[str, str]) -> Any:
    return EnvironmentCreate.model_validate(_env_create(service_urls=mapping))


def _service_urls_via_update(mapping: dict[str, str]) -> Any:
    return EnvironmentUpdate.model_validate({"service_urls": mapping})


def _service_urls_via_auth_test(mapping: dict[str, str]) -> Any:
    return EnvironmentAuthTestRequest.model_validate({"service_urls": mapping})


_BASE_URL_VALIDATORS: list[Callable[[str], Any]] = [
    _validate_env_create_base_url,
    _validate_env_update_base_url,
    _validate_auth_test_base_url,
]
_SERVICE_URL_VALIDATORS: list[Callable[[dict[str, str]], Any]] = [
    _service_urls_via_create,
    _service_urls_via_update,
    _service_urls_via_auth_test,
]

_NON_NULLABLE_UPDATE_FIELDS: list[tuple[type[Any], tuple[str, ...]]] = [
    (
        EnvironmentUpdate,
        (
            "name",
            "base_url",
            "global_vars",
            "secret_vars",
            "default_headers",
            "verify_tls",
            "service_urls",
            "auth_profiles",
            "data_sources",
            "pre_var_presets",
            "helper_hooks",
        ),
    ),
    (
        LLMConfigUpdate,
        ("name", "provider", "base_url", "model", "is_default"),
    ),
    (UserUpdate, ("is_superadmin", "is_active")),
    (
        TestSuiteUpdate,
        (
            "name",
            "case_ids",
            "parallelism",
            "persist_cookies",
            "setup_failure_policy",
        ),
    ),
    (
        TestCaseUpdate,
        (
            "case_code",
            "module",
            "name",
            "case_type",
            "priority",
            "phase",
            "preconditions",
            "steps",
            "test_data",
            "expected_result",
            "parameters",
            "coverage_points",
            "depends_on",
            "data_checks",
            "pre_vars",
            "post_vars",
            "request",
            "extract",
            "assertions",
            "is_ai_generated",
            "review_status",
        ),
    ),
]


@pytest.mark.parametrize(
    ("schema", "field_name"),
    [
        (schema, field_name)
        for schema, fields in _NON_NULLABLE_UPDATE_FIELDS
        for field_name in fields
    ],
    ids=lambda value: value.__name__ if isinstance(value, type) else str(value),
)
def test_update_schemas_reject_explicit_null_on_non_nullable_fields(
    schema: type[Any],
    field_name: str,
) -> None:
    with pytest.raises(ValidationError):
        schema.model_validate({field_name: None})


def test_update_schemas_allow_explicit_null_on_nullable_fields() -> None:
    env = EnvironmentUpdate.model_validate({"auth_config": None})
    assert env.auth_config is None
    assert "auth_config" in env.model_fields_set

    llm = LLMConfigUpdate.model_validate(
        {
            "api_key": None,
            "timeout_seconds": None,
            "reasoning_effort": None,
            "max_tokens": None,
            "temperature": None,
        }
    )
    assert llm.api_key is None
    assert llm.timeout_seconds is None

    user = UserUpdate.model_validate({"email": None, "password": None})
    assert user.email is None
    assert user.password is None

    suite = TestSuiteUpdate.model_validate(
        {"timeout_seconds": None, "setup_suite_id": None}
    )
    assert suite.timeout_seconds is None
    assert suite.setup_suite_id is None

    case = TestCaseUpdate.model_validate(
        {
            "endpoint_id": None,
            "data_file": None,
            "load_profile": None,
            "skip_if": None,
            "for_each": None,
            "auth_profile": None,
        }
    )
    assert case.data_file is None
    assert case.load_profile is None
    assert case.skip_if is None
    assert case.for_each is None


@pytest.mark.parametrize(
    "schema",
    [EnvironmentUpdate, LLMConfigUpdate, UserUpdate, TestSuiteUpdate, TestCaseUpdate],
)
def test_update_schemas_allow_omitting_non_nullable_fields(schema: type[Any]) -> None:
    parsed = schema.model_validate({})
    assert parsed.model_fields_set == set()


@pytest.mark.parametrize(
    "url",
    [
        "https://api.example.com/base",
        "https://user:{{secret_pass}}@api.example.com/base",
        "https://env_user:{{__restored_secret__}}@api.example.com/base",
        "https://{{token}}@api.example.com/base",
        "https://user:%7B%7Bsecret_pass%7D%7D@api.example.com/base",
        "https://api.example.com/base?token={{token}}",
    ],
)
@pytest.mark.parametrize("validator", _BASE_URL_VALIDATORS, ids=lambda fn: fn.__name__)
def test_base_url_accepts_placeholder_or_plain_urls(
    validator: Callable[[str], Any],
    url: str,
) -> None:
    assert validator(url) is not None


@pytest.mark.parametrize(
    "url",
    [
        f"https://alice:{_PLAIN_PW}@api.example.com/base",
        f"https://{_RAW_TOKEN}@api.example.com/base",
        f"https://api.example.com/base?api_key={_RAW_TOKEN}",
        f"https://api.example.com/base?token={_RAW_TOKEN}",
    ],
)
@pytest.mark.parametrize("validator", _BASE_URL_VALIDATORS, ids=lambda fn: fn.__name__)
def test_base_url_rejects_plaintext_credentials(
    validator: Callable[[str], Any],
    url: str,
) -> None:
    with pytest.raises(ValidationError):
        validator(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://billing.example.com/v1",
        "https://user:{{secret_pass}}@billing.example.com/v1",
        "https://env_user:{{__restored_secret__}}@billing.example.com/v1",
        "https://billing.example.com/v1?token={{token}}",
    ],
)
@pytest.mark.parametrize(
    "validator", _SERVICE_URL_VALIDATORS, ids=lambda fn: fn.__name__
)
def test_service_urls_accept_placeholder_or_plain_urls(
    validator: Callable[[dict[str, str]], Any],
    url: str,
) -> None:
    assert validator({"billing": url}) is not None


@pytest.mark.parametrize(
    "url",
    [
        f"https://svc:{_PLAIN_PW}@billing.example.com/v1",
        f"https://{_RAW_TOKEN}@billing.example.com/v1",
        f"https://billing.example.com/v1?api_key={_RAW_TOKEN}",
    ],
)
@pytest.mark.parametrize(
    "validator", _SERVICE_URL_VALIDATORS, ids=lambda fn: fn.__name__
)
def test_service_urls_reject_plaintext_credentials(
    validator: Callable[[dict[str, str]], Any],
    url: str,
) -> None:
    with pytest.raises(ValidationError):
        validator({"billing": url})


def test_retry_policy_status_code_limits() -> None:
    assert RetryPolicy().retry_on_status_codes == [502, 503, 504]
    RetryPolicy.model_validate({"retry_on_status_codes": [500] * 20})
    with pytest.raises(ValidationError):
        RetryPolicy.model_validate({"retry_on_status_codes": [500] * 21})
    for bad_code in ([99], [600], [True]):
        with pytest.raises(ValidationError):
            RetryPolicy.model_validate({"retry_on_status_codes": bad_code})


def test_assertion_rule_target_and_expected_limits() -> None:
    AssertionRule(type="body_contains", target="a" * 500)
    with pytest.raises(ValidationError):
        AssertionRule(type="body_contains", target="a" * 501)
    # 131_070 字符 + JSON 首尾引号恰好 131_072 字节
    AssertionRule(type="body_contains", expected="x" * 131_070)
    with pytest.raises(ValidationError):
        AssertionRule(type="body_contains", expected="x" * 131_071)
    deep: Any = "leaf"
    for _ in range(2000):
        deep = [deep]
    with pytest.raises(ValidationError):
        AssertionRule(type="body_contains", expected=deep)


def test_poll_config_assertion_count_limits() -> None:
    rule = {"type": "status_code", "expected": 200}
    PollConfig(until_assertions=[rule] * 20)
    with pytest.raises(ValidationError):
        PollConfig(until_assertions=[rule] * 21)
    with pytest.raises(ValidationError):
        PollConfig(until_assertions=[])


def test_websocket_send_json_serialized_size_limits() -> None:
    # 262_142 字符 + JSON 首尾引号恰好 262_144 字节
    WebSocketStepSpec(action="send_json", data="x" * 262_142)
    with pytest.raises(ValidationError):
        WebSocketStepSpec(action="send_json", data="x" * 262_143)


@pytest.mark.parametrize("field", ["headers", "cookies", "query"])
def test_request_spec_map_limits(field: str) -> None:
    too_many = {f"k{i}": "v" for i in range(101)}
    with pytest.raises(ValidationError):
        RequestSpec.model_validate({"method": "GET", "path": "/", field: too_many})
    just_right = {f"k{i}": "v" for i in range(100)}
    parsed = RequestSpec.model_validate({"method": "GET", "path": "/", field: just_right})
    assert len(getattr(parsed, field)) == 100
    with pytest.raises(ValidationError):
        RequestSpec.model_validate(
            {"method": "GET", "path": "/", field: {"big": "x" * 65_536}}
        )


def test_request_spec_body_size_limits() -> None:
    RequestSpec.model_validate(
        {"method": "POST", "path": "/", "raw_body": "x" * 1_048_576}
    )
    with pytest.raises(ValidationError):
        RequestSpec.model_validate(
            {"method": "POST", "path": "/", "raw_body": "x" * 1_048_577}
        )
    for field in ("json_body", "form_body", "multipart_body"):
        with pytest.raises(ValidationError):
            RequestSpec.model_validate(
                {"method": "POST", "path": "/", field: {"blob": "x" * 1_048_576}}
            )


@pytest.mark.parametrize("field", ["preconditions", "steps"])
def test_test_case_spec_text_list_limits(field: str) -> None:
    TestCaseSpec.model_validate(_case_payload(**{field: ["x"] * 50}))
    with pytest.raises(ValidationError):
        TestCaseSpec.model_validate(_case_payload(**{field: ["x"] * 51}))
    with pytest.raises(ValidationError):
        TestCaseSpec.model_validate(_case_payload(**{field: ["x" * 1001]}))


def test_test_case_spec_collection_limits() -> None:
    TestCaseSpec.model_validate(_case_payload(assertions=_status_assertions(100)))
    with pytest.raises(ValidationError):
        TestCaseSpec.model_validate(_case_payload(assertions=_status_assertions(101)))

    TestCaseSpec.model_validate(_case_payload(parameters=[{"a": 1}] * 200))
    with pytest.raises(ValidationError):
        TestCaseSpec.model_validate(_case_payload(parameters=[{"a": 1}] * 201))
    with pytest.raises(ValidationError):
        TestCaseSpec.model_validate(
            _case_payload(parameters=[{"blob": "x" * 1_048_576}])
        )

    TestCaseSpec.model_validate(_case_payload(coverage_points=["c"] * 100))
    with pytest.raises(ValidationError):
        TestCaseSpec.model_validate(_case_payload(coverage_points=["c"] * 101))

    TestCaseSpec.model_validate(_case_payload(depends_on=["TC_0"] * 100))
    with pytest.raises(ValidationError):
        TestCaseSpec.model_validate(_case_payload(depends_on=["TC_0"] * 101))

    extract_rule = {"var_name": "v", "source": "json", "expression": "$.id"}
    TestCaseSpec.model_validate(_case_payload(extract=[extract_rule] * 50))
    with pytest.raises(ValidationError):
        TestCaseSpec.model_validate(_case_payload(extract=[extract_rule] * 51))


def test_test_case_spec_string_and_json_body_limits() -> None:
    TestCaseSpec.model_validate(_case_payload(expected_result="x" * 4000))
    with pytest.raises(ValidationError):
        TestCaseSpec.model_validate(_case_payload(expected_result="x" * 4001))
    with pytest.raises(ValidationError):
        TestCaseSpec.model_validate(
            _case_payload(test_data={"blob": "x" * 1_048_576})
        )


def test_test_case_spec_default_expected_result_truncated() -> None:
    assertions = [
        {"type": "body_contains", "expected": "y" * 100}
        for _ in range(100)
    ]
    spec = TestCaseSpec.model_validate(_case_payload(assertions=assertions))
    assert len(spec.expected_result) == 4000


def test_test_case_update_limits() -> None:
    TestCaseUpdate.model_validate({"assertions": _status_assertions(100)})
    with pytest.raises(ValidationError):
        TestCaseUpdate.model_validate({"assertions": _status_assertions(101)})
    TestCaseUpdate.model_validate({"parameters": [{"a": 1}] * 200})
    with pytest.raises(ValidationError):
        TestCaseUpdate.model_validate({"parameters": [{"a": 1}] * 201})
    with pytest.raises(ValidationError):
        TestCaseUpdate.model_validate({"coverage_points": ["c"] * 101})
    with pytest.raises(ValidationError):
        TestCaseUpdate.model_validate({"depends_on": ["TC_0"] * 101})
    with pytest.raises(ValidationError):
        TestCaseUpdate.model_validate({"expected_result": "x" * 4001})
    with pytest.raises(ValidationError):
        TestCaseUpdate.model_validate({"preconditions": ["x" * 1001]})
    with pytest.raises(ValidationError):
        TestCaseUpdate.model_validate({"test_data": {"blob": "x" * 1_048_576}})
    extract_rule = {"var_name": "v", "source": "json", "expression": "$.id"}
    TestCaseUpdate.model_validate({"extract": [extract_rule] * 50})
    with pytest.raises(ValidationError):
        TestCaseUpdate.model_validate({"extract": [extract_rule] * 51})


def test_data_file_batch_review_and_flow_limits() -> None:
    DataFileUpsert.model_validate({"rows": [{"a": 1}] * 500})
    with pytest.raises(ValidationError):
        DataFileUpsert.model_validate({"rows": [{"a": 1}] * 501})
    with pytest.raises(ValidationError):
        DataFileUpsert.model_validate({"rows": [{"blob": "x" * (2 * 1024 * 1024)}]})

    TestCaseBatchReviewRequest.model_validate(
        {"case_ids": list(range(200)), "review_status": "approved"}
    )
    with pytest.raises(ValidationError):
        TestCaseBatchReviewRequest.model_validate(
            {"case_ids": list(range(201)), "review_status": "approved"}
        )

    GenerateFlowRequest.model_validate({"endpoint_ids": list(range(50))})
    with pytest.raises(ValidationError):
        GenerateFlowRequest.model_validate({"endpoint_ids": list(range(51))})


def test_test_suite_case_ids_limits() -> None:
    TestSuiteCreate.model_validate({"name": "r1-suite", "case_ids": list(range(500))})
    TestSuiteUpdate.model_validate({"case_ids": list(range(500))})
    with pytest.raises(ValidationError):
        TestSuiteCreate.model_validate(
            {"name": "r1-suite", "case_ids": list(range(501))}
        )
    with pytest.raises(ValidationError):
        TestSuiteUpdate.model_validate({"case_ids": list(range(501))})


def test_environment_mapping_and_service_url_limits() -> None:
    EnvironmentCreate.model_validate(
        _env_create(global_vars={f"k{i}": i for i in range(200)})
    )
    with pytest.raises(ValidationError):
        EnvironmentCreate.model_validate(
            _env_create(global_vars={f"k{i}": i for i in range(201)})
        )
    with pytest.raises(ValidationError):
        EnvironmentCreate.model_validate(
            _env_create(global_vars={"blob": "x" * 262_144})
        )
    with pytest.raises(ValidationError):
        EnvironmentCreate.model_validate(
            _env_create(secret_vars={f"k{i}": "v" for i in range(201)})
        )
    with pytest.raises(ValidationError):
        EnvironmentCreate.model_validate(
            _env_create(default_headers={f"X-H-{i}": "v" for i in range(201)})
        )
    with pytest.raises(ValidationError):
        EnvironmentCreate.model_validate(
            _env_create(default_headers={"X-Blob": "x" * 262_144})
        )

    EnvironmentCreate.model_validate(
        _env_create(
            service_urls={f"svc{i}": f"https://svc{i}.example.com" for i in range(50)}
        )
    )
    with pytest.raises(ValidationError):
        EnvironmentCreate.model_validate(
            _env_create(
                service_urls={
                    f"svc{i}": f"https://svc{i}.example.com" for i in range(51)
                }
            )
        )
    with pytest.raises(ValidationError):
        EnvironmentUpdate.model_validate(
            {"global_vars": {f"k{i}": i for i in range(201)}}
        )
