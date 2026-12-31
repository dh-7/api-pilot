"""Pydantic schemas for standardized TestCaseSpec (8 elements + executable) and CRUD."""

import json
import re
from collections.abc import Sequence
from datetime import datetime
from pathlib import PurePosixPath
from typing import Annotated, Any, Literal

from pydantic import (
    AliasChoices,
    BaseModel,
    ConfigDict,
    Field,
    PrivateAttr,
    ValidationInfo,
    field_validator,
    model_validator,
)

from api_pilot.schemas.pre_vars import (
    MAX_CASE_POST_VARS,
    MAX_CASE_PRE_VARS,
    PreVarStep,
    validate_case_post_vars,
    validate_case_pre_vars,
    validate_combined_case_helper_budget,
)

CaseType = Literal["positive", "boundary", "negative", "security", "performance", "idempotency"]
CasePriority = Literal["P0", "P1", "P2", "P3"]
CasePhase = Literal["setup", "main", "teardown"]
CaseReviewStatus = Literal["draft", "approved", "rejected"]
CoverageLevel = Literal["fast", "standard", "exhaustive"]
FlowMode = Literal["functional", "security_idor", "resilience"]
AssertionType = Literal[
    "status_code",
    "jsonpath_eq",
    "jsonpath_contains",
    "jsonpath_exists",
    "response_time_lt",
    "json_schema",
    "header_eq",
    "header_exists",
    "header_contains",
    "body_contains",
    "body_not_contains",
    "jsonpath_ne",
    "jsonpath_all_eq",
    "jsonpath_any_eq",
    "jsonpath_in",
    "jsonpath_len_eq",
    "jsonpath_len_gte",
    "jsonpath_len_lte",
    "jsonpath_regex",
    "jsonpath_type",
    "jsonpath_gt",
    "jsonpath_gte",
    "jsonpath_lt",
    "jsonpath_lte",
    "p95_latency_lt",
    "p99_latency_lt",
    "error_rate_lt",
    "rps_gt",
    "success_count_lte",
    "repeat_statuses_eq",
    "repeat_consistent_jsonpath",
    "binary_sha256_eq",
    "binary_size_gte",
    "ttfb_lt",
    "sse_event_count_gte",
    "sse_any_data_contains",
    "sse_concat_contains",
    "sse_last_jsonpath_eq",
    "ws_message_count_gte",
    "ws_any_message_contains",
    "ws_last_jsonpath_eq",
    "ws_close_code_eq",
    "var_eq",
    "var_contains",
    "var_jsonpath_eq",
]
ALLOWED_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"})
_PRIORITY_BY_CASE_TYPE: dict[CaseType, CasePriority] = {
    "positive": "P0",
    "security": "P1",
    "idempotency": "P1",
    "negative": "P2",
    "boundary": "P2",
    "performance": "P2",
}
_MAX_ASSERTION_EXPECTED_BYTES = 131_072
_MAX_REQUEST_MAP_ITEMS = 100
_MAX_REQUEST_MAP_BYTES = 65_536
_MAX_REQUEST_BODY_BYTES = 1_048_576
_MAX_TEXT_LIST_ITEMS = 50
_MAX_TEXT_LIST_ITEM_CHARS = 1000
_MAX_EXPECTED_RESULT_CHARS = 4000
_MAX_CASE_JSON_BYTES = 1_048_576
_MAX_PARAMETERS_ITEMS = 200
_MAX_COVERAGE_POINTS = 100
_MAX_DEPENDS_ON = 100
_MAX_EXTRACT_RULES = 50
_MAX_ASSERTIONS = 100
_MAX_DATA_FILE_ROWS = 500
_MAX_DATA_FILE_BYTES = 2 * 1024 * 1024
MAX_DB_INT32_ID = 2_147_483_647
_MAX_BATCH_CASE_IDS = 200
_MAX_FLOW_ENDPOINTS = 50
_MAX_GRAPHQL_VARIABLES_BYTES = 512 * 1024
PositiveInt32 = Annotated[int, Field(ge=1, le=MAX_DB_INT32_ID)]
# 既有回归测试以 list(range(N)) 构造含 0 的合成 ID 列表；API 路由会显式拒绝 < 1 的 ID。
_LegacyNonNegativeInt32 = Annotated[int, Field(ge=0, le=MAX_DB_INT32_ID)]


_MAX_JSON_PAYLOAD_DEPTH = 64


def _check_json_payload_bytes(value: Any, *, max_bytes: int, field_name: str) -> None:
    """校验 JSON 载荷嵌套深度与序列化后的 UTF-8 字节数不超过上限并防范递归溢出。"""
    stack: list[tuple[Any, int]] = [(value, 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, dict):
            next_depth = depth + 1
            if next_depth > _MAX_JSON_PAYLOAD_DEPTH:
                raise ValueError(
                    f"{field_name} exceeds maximum JSON nesting depth "
                    f"({_MAX_JSON_PAYLOAD_DEPTH})"
                )
            for child in node.values():
                if isinstance(child, (dict, list, tuple)):
                    stack.append((child, next_depth))
        elif isinstance(node, (list, tuple)):
            next_depth = depth + 1
            if next_depth > _MAX_JSON_PAYLOAD_DEPTH:
                raise ValueError(
                    f"{field_name} exceeds maximum JSON nesting depth "
                    f"({_MAX_JSON_PAYLOAD_DEPTH})"
                )
            for child in node:
                if isinstance(child, (dict, list, tuple)):
                    stack.append((child, next_depth))
    try:
        serialized = json.dumps(value, ensure_ascii=False, default=str)
    except (RecursionError, ValueError, TypeError) as exc:
        raise ValueError(
            f"{field_name} must be JSON serializable without recursion overflow"
        ) from exc
    if len(serialized.encode("utf-8")) > max_bytes:
        raise ValueError(
            f"{field_name} exceeds maximum serialized size of {max_bytes} bytes"
        )


def _check_text_list_items(value: list[str], *, field_name: str) -> list[str]:
    """校验字符串列表的条目数量与单条最大长度。"""
    if len(value) > _MAX_TEXT_LIST_ITEMS:
        raise ValueError(
            f"{field_name} cannot exceed {_MAX_TEXT_LIST_ITEMS} entries"
        )
    for idx, item in enumerate(value):
        if len(item) > _MAX_TEXT_LIST_ITEM_CHARS:
            raise ValueError(
                f"{field_name}[{idx}] must be at most "
                f"{_MAX_TEXT_LIST_ITEM_CHARS} characters"
            )
    return value


def normalize_module_path(raw: str | None) -> str:
    """将模块路径归一化为不含首尾斜杠与反斜杠的标准斜杠路径（上限 100 字符）。"""
    if raw is None:
        return ""
    text = str(raw).replace("\\", "/")
    segments = [seg.strip() for seg in text.split("/") if seg.strip()]
    cleaned = "/".join(segments)
    if len(cleaned) > 100:
        raise ValueError("module path must be at most 100 characters")
    return cleaned


def infer_module_from_path(path: str, tags: Sequence[str] | None = None) -> str:
    """Derive a module name from OpenAPI tags or the first non-empty path segment."""
    if tags:
        for tag in tags:
            cleaned = str(tag).strip()
            if cleaned:
                return cleaned[:100]
    for segment in path.strip("/").split("/"):
        cleaned = segment.strip()
        if cleaned and not cleaned.startswith("{"):
            return cleaned[:100]
    return "default"


def default_priority_for_case_type(case_type: CaseType) -> CasePriority:
    """Map case_type to a sensible default QA priority."""
    return _PRIORITY_BY_CASE_TYPE.get(case_type, "P1")


def build_default_test_data(request: "RequestSpec") -> dict[str, Any]:
    """Synthesize structured test_data summary from an HTTP RequestSpec."""
    data: dict[str, Any] = {}
    if request.headers:
        data["headers"] = dict(request.headers)
    if request.query:
        data["query"] = dict(request.query)
    if request.json_body is not None:
        data["json_body"] = request.json_body
    if request.form_body is not None:
        data["form_body"] = dict(request.form_body)
    if request.multipart_body is not None:
        data["multipart_body"] = dict(request.multipart_body)
    if request.raw_body is not None:
        data["raw_body"] = request.raw_body
    if request.graphql is not None:
        data["graphql"] = request.graphql.model_dump(exclude_none=True)
    if request.timeout_ms is not None:
        data["timeout_ms"] = request.timeout_ms
    if request.stream_mode is not None:
        data["stream_mode"] = request.stream_mode
    if request.max_events is not None:
        data["max_events"] = request.max_events
    if request.stream_timeout_ms is not None:
        data["stream_timeout_ms"] = request.stream_timeout_ms
    if request.stop_on_data is not None:
        data["stop_on_data"] = request.stop_on_data
    if request.websocket is not None:
        data["websocket"] = request.websocket.model_dump(exclude_none=True)
    if not data:
        data["path"] = request.path
    return data


def is_default_test_data(
    test_data: dict[str, Any] | None,
    request: "RequestSpec | dict[str, Any] | None",
) -> bool:
    """判断 test_data 是否为空或与由 request 自动派生的默认摘要完全一致。"""
    if not test_data:
        return True
    if request is None:
        return False
    try:
        req_spec = (
            request if isinstance(request, RequestSpec) else RequestSpec.model_validate(request)
        )
    except Exception:
        return False
    return dict(test_data) == build_default_test_data(req_spec)


def build_default_steps(
    request: "RequestSpec",
    extract: Sequence["ExtractRule"],
) -> list[str]:
    """Synthesize human-readable steps from RequestSpec and ExtractRule items."""
    steps = [f"发送 {request.method} {request.path} 请求"]
    if extract:
        extracted_names = ", ".join(rule.var_name for rule in extract)
        steps.append(f"从响应体提取上下文变量: {extracted_names}")
    steps.append("校验响应状态码与业务断言")
    return steps


def build_default_expected_result(assertions: Sequence["AssertionRule"]) -> str:
    """Synthesize human-readable expected_result summary from AssertionRule items."""
    if not assertions:
        return "接口正常响应，无预期异常"
    parts: list[str] = []
    for rule in assertions:
        if rule.type == "status_code":
            parts.append(f"HTTP 状态码为 {rule.expected}")
        elif rule.type == "jsonpath_eq":
            parts.append(f"{rule.target} 等于 {rule.expected!r}")
        elif rule.type == "jsonpath_contains":
            parts.append(f"{rule.target} 包含 {rule.expected!r}")
        elif rule.type == "jsonpath_exists":
            exp_val = rule.expected
            want_exists = not (
                exp_val is False
                or exp_val == 0
                or (isinstance(exp_val, str) and exp_val.strip().lower() in {"false", "0", "no"})
            )
            verb = "存在" if want_exists else "不存在"
            parts.append(f"{rule.target} {verb}")
        elif rule.type == "response_time_lt":
            parts.append(f"响应耗时小于 {rule.expected}ms")
        elif rule.type == "json_schema":
            scope = rule.target or "响应体"
            parts.append(f"{scope} 符合 JSON Schema 契约")
        elif rule.type == "header_eq":
            parts.append(f"响应头 {rule.target} 等于 {rule.expected!r}")
        elif rule.type == "header_exists":
            exp_val = rule.expected
            want_exists = not (
                exp_val is False
                or exp_val == 0
                or (isinstance(exp_val, str) and exp_val.strip().lower() in {"false", "0", "no"})
            )
            verb = "存在" if want_exists else "不存在"
            parts.append(f"响应头 {rule.target} {verb}")
        elif rule.type == "header_contains":
            parts.append(f"响应头 {rule.target} 包含 {rule.expected!r}")
        elif rule.type == "body_contains":
            parts.append(f"响应体包含 {rule.expected!r}")
        elif rule.type == "body_not_contains":
            parts.append(f"响应体不包含敏感或堆栈特征 {rule.expected!r}")
        elif rule.type == "jsonpath_ne":
            parts.append(f"{rule.target} 不等于 {rule.expected!r}")
        elif rule.type == "jsonpath_all_eq":
            parts.append(f"{rule.target} 全部元素等于 {rule.expected!r}")
        elif rule.type == "jsonpath_any_eq":
            parts.append(f"{rule.target} 存在元素等于 {rule.expected!r}")
        elif rule.type == "jsonpath_in":
            parts.append(f"{rule.target} 取值属于 {rule.expected!r}")
        elif rule.type == "jsonpath_len_eq":
            parts.append(f"{rule.target} 长度等于 {rule.expected}")
        elif rule.type == "jsonpath_len_gte":
            parts.append(f"{rule.target} 长度大于等于 {rule.expected}")
        elif rule.type == "jsonpath_len_lte":
            parts.append(f"{rule.target} 长度小于等于 {rule.expected}")
        elif rule.type == "jsonpath_regex":
            parts.append(f"{rule.target} 匹配正则 {rule.expected!r}")
        elif rule.type == "jsonpath_type":
            parts.append(f"{rule.target} 类型为 {rule.expected!r}")
        elif rule.type == "binary_sha256_eq":
            parts.append(f"响应二进制 SHA-256 等于 {rule.expected!r}")
        elif rule.type == "binary_size_gte":
            parts.append(f"响应字节大小不小于 {rule.expected}")
        elif rule.type == "jsonpath_gt":
            parts.append(f"{rule.target} 大于 {rule.expected!r}")
        elif rule.type == "jsonpath_gte":
            parts.append(f"{rule.target} 大于等于 {rule.expected!r}")
        elif rule.type == "jsonpath_lt":
            parts.append(f"{rule.target} 小于 {rule.expected!r}")
        elif rule.type == "jsonpath_lte":
            parts.append(f"{rule.target} 小于等于 {rule.expected!r}")
        elif rule.type == "p95_latency_lt":
            parts.append(f"并发 P95 响应耗时小于 {rule.expected}ms")
        elif rule.type == "p99_latency_lt":
            parts.append(f"并发 P99 响应耗时小于 {rule.expected}ms")
        elif rule.type == "error_rate_lt":
            parts.append(f"并发错误率小于 {rule.expected}")
        elif rule.type == "rps_gt":
            parts.append(f"吞吐量 RPS 大于 {rule.expected}")
        elif rule.type == "success_count_lte":
            parts.append(f"并发成功请求数不超过 {rule.expected}")
        elif rule.type == "repeat_statuses_eq":
            parts.append(f"重放状态码序列匹配 {rule.expected!r}")
        elif rule.type == "repeat_consistent_jsonpath":
            parts.append(f"重放响应 {rule.target} 保持幂等一致")
        elif rule.type == "ttfb_lt":
            parts.append(f"流式首字节耗时 TTFB 小于 {rule.expected}ms")
        elif rule.type == "sse_event_count_gte":
            parts.append(f"SSE 有效事件数不少于 {rule.expected}")
        elif rule.type == "sse_any_data_contains":
            scope = f"事件 {rule.target} " if rule.target else "任一事件 "
            parts.append(f"SSE {scope}data 包含 {rule.expected!r}")
        elif rule.type == "sse_concat_contains":
            parts.append(f"SSE 聚合文本包含 {rule.expected!r}")
        elif rule.type == "sse_last_jsonpath_eq":
            parts.append(f"SSE 末帧 JSONPath {rule.target} 等于 {rule.expected!r}")
        elif rule.type == "ws_message_count_gte":
            parts.append(f"WebSocket 消息数不少于 {rule.expected}")
        elif rule.type == "ws_any_message_contains":
            parts.append(f"WebSocket 任一条消息包含 {rule.expected!r}")
        elif rule.type == "ws_last_jsonpath_eq":
            parts.append(f"WebSocket 末帧 JSONPath {rule.target} 等于 {rule.expected!r}")
        elif rule.type == "ws_close_code_eq":
            parts.append(f"WebSocket 关闭码为 {rule.expected}")
        elif rule.type == "var_eq":
            parts.append(f"变量 {rule.target} 等于 {rule.expected!r}")
        elif rule.type == "var_contains":
            parts.append(f"变量 {rule.target} 包含 {rule.expected!r}")
        elif rule.type == "var_jsonpath_eq":
            parts.append(f"变量 {rule.target} JSONPath 等于 {rule.expected!r}")
    return "；".join(parts)


class LoadProfile(BaseModel):
    """Lightweight concurrent load-testing profile executed inside isolated Pytest subprocess."""

    concurrency: int = Field(default=5, ge=1, le=200)
    total_requests: int = Field(default=10, ge=1, le=5000)
    timeout_seconds: float = Field(default=30.0, ge=1.0, le=300.0)


class RetryPolicy(BaseModel):
    """Safe retry policy with exponential backoff and non-idempotent method protection."""

    max_retries: int = Field(default=0, ge=0, le=5)
    backoff_ms: int = Field(default=200, ge=50, le=10_000)
    backoff_multiplier: float = Field(default=2.0, ge=1.0, le=5.0)
    retry_on_network_error: bool = True
    retry_on_status_codes: list[int] = Field(
        default_factory=lambda: [502, 503, 504],
        max_length=20,
    )
    allow_non_idempotent: bool = False

    @field_validator("retry_on_status_codes")
    @classmethod
    def _validate_status_codes(cls, value: list[int]) -> list[int]:
        for code in value:
            if (
                not isinstance(code, int)
                or isinstance(code, bool)
                or not 100 <= code <= 599
            ):
                raise ValueError(
                    "retry_on_status_codes items must be valid HTTP status codes "
                    "(100-599)"
                )
        return value


class AssertionRule(BaseModel):
    """Structured response assertion rule."""

    type: AssertionType
    target: str = Field(default="", max_length=500)
    expected: Any = None

    @model_validator(mode="after")
    def _validate_assertion_expected(self) -> "AssertionRule":
        if self.expected is not None:
            _check_json_payload_bytes(
                self.expected,
                max_bytes=_MAX_ASSERTION_EXPECTED_BYTES,
                field_name="expected",
            )
        if self.type == "jsonpath_in":
            if not isinstance(self.expected, list) or len(self.expected) == 0:
                raise ValueError("jsonpath_in requires a non-empty list as expected")
        return self


class PollConfig(BaseModel):
    """Async status polling configuration until condition assertions pass or timeout expires."""

    interval_ms: int = Field(default=500, ge=50, le=30_000)
    timeout_ms: int = Field(default=15_000, ge=200, le=300_000)
    until_assertions: list[AssertionRule] = Field(min_length=1, max_length=20)


class GraphQLRequestSpec(BaseModel):
    """声明式 GraphQL over HTTP(POST/JSON) 请求体结构。"""

    model_config = ConfigDict(extra="forbid")

    query: str = Field(min_length=1, max_length=65_536)
    variables: dict[str, Any] = Field(default_factory=dict)
    operation_name: str | None = Field(default=None, max_length=200)

    @field_validator("query")
    @classmethod
    def _clean_query(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("GraphQL query must not be empty")
        return cleaned

    @field_validator("operation_name")
    @classmethod
    def _clean_op_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None

    @field_validator("variables")
    @classmethod
    def _check_variables_limits(cls, value: dict[str, Any]) -> dict[str, Any]:
        _check_json_payload_bytes(
            value,
            max_bytes=_MAX_GRAPHQL_VARIABLES_BYTES,
            field_name="variables",
        )
        return value


_WS_SUBPROTOCOL_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_MAX_WS_STEP_TEXT_CHARS = 262_144


class WebSocketStepSpec(BaseModel):
    """声明式 WebSocket 单步动作（文本/JSON 发送、接收或等待）。"""

    model_config = ConfigDict(extra="forbid")

    action: Literal["send_text", "send_json", "recv", "wait_ms"]
    data: Any = None
    timeout_ms: int | None = Field(default=None, ge=100, le=60_000)
    expect_contains: str | None = Field(default=None, max_length=500)

    @model_validator(mode="after")
    def _validate_action_data(self) -> "WebSocketStepSpec":
        if self.action == "send_text":
            if "data" not in self.model_fields_set or not isinstance(self.data, str):
                raise ValueError("send_text requires data to be a string")
            if len(self.data) > _MAX_WS_STEP_TEXT_CHARS:
                raise ValueError(
                    f"send_text data must be at most {_MAX_WS_STEP_TEXT_CHARS} characters"
                )
        elif self.action == "send_json":
            if "data" not in self.model_fields_set:
                raise ValueError("send_json requires a data payload")
            try:
                serialized = json.dumps(self.data, ensure_ascii=False, allow_nan=False)
            except (TypeError, ValueError, RecursionError) as exc:
                raise ValueError("send_json data must be JSON serializable") from exc
            if len(serialized.encode("utf-8")) > _MAX_WS_STEP_TEXT_CHARS:
                raise ValueError(
                    "send_json data must be at most "
                    f"{_MAX_WS_STEP_TEXT_CHARS} bytes when serialized"
                )
        elif self.action == "wait_ms":
            if (
                not isinstance(self.data, int)
                or isinstance(self.data, bool)
                or self.data < 1
                or self.data > 60_000
            ):
                raise ValueError("wait_ms requires data to be an integer between 1 and 60000")
        elif self.data is not None:
            raise ValueError("recv does not accept data")
        return self


class WebSocketSpec(BaseModel):
    """声明式 WebSocket 会话规格（多步收发、子协议与资源上限）。"""

    model_config = ConfigDict(extra="forbid")

    steps: list[WebSocketStepSpec] = Field(min_length=1, max_length=50)
    subprotocols: list[str] = Field(default_factory=list, max_length=10)
    connect_timeout_ms: int = Field(default=5000, ge=200, le=60_000)
    max_messages: int = Field(default=100, ge=1, le=200)
    max_message_bytes: int = Field(default=262_144, ge=1024, le=1_048_576)

    @field_validator("subprotocols")
    @classmethod
    def _validate_subprotocols(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in value:
            token = str(item).strip()
            if not token:
                raise ValueError("subprotocol must not be empty")
            if len(token) > 100:
                raise ValueError("subprotocol must be at most 100 characters")
            if not _WS_SUBPROTOCOL_TOKEN_RE.fullmatch(token):
                raise ValueError(f"invalid subprotocol token: {item!r}")
            if token not in cleaned:
                cleaned.append(token)
        return cleaned


class RequestSpec(BaseModel):
    """Standardized HTTP request specification within TestCaseSpec."""

    method: str = Field(min_length=1, max_length=16)
    path: str = Field(min_length=1, max_length=1000)
    headers: dict[str, Any] = Field(default_factory=dict)
    cookies: dict[str, Any] = Field(default_factory=dict)
    query: dict[str, Any] = Field(default_factory=dict)
    json_body: Any = None
    form_body: dict[str, Any] | None = None
    multipart_body: dict[str, Any] | None = None
    raw_body: str | None = Field(default=None, max_length=1_048_576)
    graphql: GraphQLRequestSpec | None = None
    timeout_ms: int | None = Field(default=None, ge=100, le=300_000)
    stream_mode: Literal["sse"] | None = None
    max_events: int | None = Field(default=None, ge=1, le=500)
    stream_timeout_ms: int | None = Field(default=None, ge=200, le=300_000)
    stop_on_data: str | None = Field(default=None, max_length=200)
    repeat: int = Field(default=1, ge=1, le=50)
    repeat_rerender: bool = False
    delay_before_ms: int | None = Field(default=None, ge=0, le=60_000)
    retry: RetryPolicy | None = None
    poll_until: PollConfig | None = None
    websocket: WebSocketSpec | None = None

    @field_validator("stop_on_data")
    @classmethod
    def _clean_stop_on_data(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None

    @field_validator("method")
    @classmethod
    def _normalize_method(cls, value: str) -> str:
        normalized = value.strip().upper()
        if normalized not in ALLOWED_HTTP_METHODS:
            raise ValueError(f"Unsupported HTTP method: {value}")
        return normalized

    @field_validator("headers", "cookies", "query")
    @classmethod
    def _check_request_maps(
        cls, value: dict[str, Any], info: ValidationInfo
    ) -> dict[str, Any]:
        field_name = info.field_name or "field"
        if len(value) > _MAX_REQUEST_MAP_ITEMS:
            raise ValueError(
                f"{field_name} cannot exceed {_MAX_REQUEST_MAP_ITEMS} entries"
            )
        _check_json_payload_bytes(
            value, max_bytes=_MAX_REQUEST_MAP_BYTES, field_name=field_name
        )
        return value

    @field_validator("json_body", "form_body", "multipart_body")
    @classmethod
    def _check_request_body_sizes(cls, value: Any, info: ValidationInfo) -> Any:
        if value is None:
            return value
        field_name = info.field_name or "field"
        _check_json_payload_bytes(
            value, max_bytes=_MAX_REQUEST_BODY_BYTES, field_name=field_name
        )
        return value

    @model_validator(mode="after")
    def _validate_exclusive_modes(self) -> "RequestSpec":
        active_modes = [
            name
            for name, val in (
                ("json_body", self.json_body),
                ("form_body", self.form_body),
                ("multipart_body", self.multipart_body),
                ("raw_body", self.raw_body),
                ("graphql", self.graphql),
            )
            if val is not None
        ]
        if len(active_modes) > 1:
            raise ValueError(
                f"Only one request body mode may be set, got: {', '.join(active_modes)}"
            )
        if self.graphql is not None and self.method != "POST":
            raise ValueError("GraphQL request requires HTTP method POST")
        if self.stream_mode is None:
            if (
                self.max_events is not None
                or self.stream_timeout_ms is not None
                or self.stop_on_data is not None
            ):
                raise ValueError(
                    "max_events, stream_timeout_ms, and stop_on_data require stream_mode='sse'"
                )
        else:
            if self.poll_until is not None:
                raise ValueError("stream_mode='sse' cannot be combined with poll_until")
            if self.repeat > 1:
                raise ValueError("stream_mode='sse' cannot be combined with repeat > 1")
        if self.poll_until is not None and self.repeat > 1:
            raise ValueError("poll_until cannot be combined with repeat > 1")
        if self.websocket is not None:
            if self.method != "GET":
                raise ValueError("WebSocket request requires HTTP method GET")
            ws_conflicts = [
                name
                for name, val in (
                    ("json_body", self.json_body),
                    ("form_body", self.form_body),
                    ("multipart_body", self.multipart_body),
                    ("raw_body", self.raw_body),
                    ("graphql", self.graphql),
                    ("stream_mode", self.stream_mode),
                    ("poll_until", self.poll_until),
                )
                if val is not None
            ]
            if self.repeat > 1:
                ws_conflicts.append("repeat > 1")
            if ws_conflicts:
                raise ValueError(
                    "WebSocket request cannot be combined with: " + ", ".join(ws_conflicts)
                )
        return self


def dump_request_spec(request: RequestSpec) -> dict[str, Any]:
    """Serialize RequestSpec while omitting unset optional transport fields."""
    data: dict[str, Any] = {
        "method": request.method,
        "path": request.path,
        "headers": dict(request.headers),
        "query": dict(request.query),
        "json_body": request.json_body,
    }
    if request.cookies:
        data["cookies"] = dict(request.cookies)
    if request.form_body is not None:
        data["form_body"] = dict(request.form_body)
    if request.multipart_body is not None:
        data["multipart_body"] = dict(request.multipart_body)
    if request.raw_body is not None:
        data["raw_body"] = request.raw_body
    if request.graphql is not None:
        data["graphql"] = request.graphql.model_dump(exclude_none=True)
    if request.timeout_ms is not None:
        data["timeout_ms"] = request.timeout_ms
    if request.stream_mode is not None:
        data["stream_mode"] = request.stream_mode
    if request.max_events is not None:
        data["max_events"] = request.max_events
    if request.stream_timeout_ms is not None:
        data["stream_timeout_ms"] = request.stream_timeout_ms
    if request.stop_on_data is not None:
        data["stop_on_data"] = request.stop_on_data
    if request.repeat != 1:
        data["repeat"] = request.repeat
    if request.repeat_rerender:
        data["repeat_rerender"] = True
    if request.delay_before_ms is not None:
        data["delay_before_ms"] = request.delay_before_ms
    if request.retry is not None:
        data["retry"] = request.retry.model_dump()
    if request.poll_until is not None:
        data["poll_until"] = request.poll_until.model_dump()
    if request.websocket is not None:
        data["websocket"] = request.websocket.model_dump(exclude_none=True)
    return data


ExtractSource = Literal["json", "header", "cookie", "regex", "text", "binary"]
ExtractMatchMode = Literal["first", "all", "count", "last"]


class SkipCondition(BaseModel):
    """Declarative conditional skip rule evaluated before sending the request."""

    left: str = Field(min_length=1, max_length=500)
    operator: Literal["eq", "ne", "empty", "not_empty", "contains", "not_contains"] = "eq"
    right: Any = ""
    reason: str | None = Field(default=None, max_length=300)


class ForEachSpec(BaseModel):
    """Declarative bounded iteration specification over a list variable."""

    items_var: str = Field(min_length=1, max_length=128)
    item_alias: str = Field(default="item", min_length=1, max_length=128)
    index_alias: str = Field(default="loop_index", min_length=1, max_length=128)
    max_iterations: int = Field(default=20, ge=1, le=50)


def validate_case_execution_mode_compatibility(
    request: RequestSpec,
    *,
    load_profile: LoadProfile | dict[str, Any] | None,
    for_each: ForEachSpec | dict[str, Any] | None,
    has_ddt: bool = False,
) -> None:
    """统一校验请求协议（WebSocket/SSE）与执行模式/DDT 之间的组合互斥。"""
    if request.websocket is not None:
        if load_profile is not None:
            raise ValueError("load_profile cannot be combined with websocket request")
        if for_each is not None:
            raise ValueError("for_each cannot be combined with websocket request")
        if request.stream_mode == "sse":
            raise ValueError("websocket request cannot be combined with stream_mode='sse'")
    if request.stream_mode == "sse":
        if load_profile is not None:
            raise ValueError("load_profile cannot be combined with stream_mode='sse'")
        if for_each is not None:
            raise ValueError("for_each cannot be combined with stream_mode='sse'")
    if load_profile is not None:
        if request.retry is not None:
            raise ValueError("load_profile cannot be combined with request.retry")
        if request.poll_until is not None:
            raise ValueError("load_profile cannot be combined with request.poll_until")
        if request.repeat > 1:
            raise ValueError("load_profile cannot be combined with request.repeat > 1")
        if for_each is not None:
            raise ValueError("load_profile cannot be combined with for_each")
    if for_each is not None and has_ddt:
        raise ValueError("for_each cannot be combined with DDT parameters or data_file")


class ExtractRule(BaseModel):
    """Multi-source variable extraction rule (JSONPath, Header, Cookie, Regex, Text, Binary)."""

    var_name: str = Field(min_length=1, max_length=100)
    source: ExtractSource = "json"
    expression: str = Field(
        default="",
        max_length=500,
        validation_alias=AliasChoices("expression", "jsonpath"),
    )
    jsonpath: str = Field(default="", max_length=500)
    match_mode: ExtractMatchMode = "first"
    required: bool = False
    default: Any = None
    sensitive: bool = False

    @model_validator(mode="after")
    def _normalize_expression_alias(self) -> "ExtractRule":
        expr = self.expression.strip() or self.jsonpath.strip()
        if self.source == "binary":
            if not expr:
                expr = "sha256"
            if expr not in {"sha256", "byte_length", "filename"}:
                raise ValueError(
                    f"ExtractRule '{self.var_name}' (binary) expression must be "
                    "'sha256', 'byte_length', or 'filename'"
                )
        elif self.source != "text" and not expr:
            raise ValueError(f"ExtractRule '{self.var_name}' ({self.source}) requires expression")
        self.expression = expr
        self.jsonpath = expr if self.source == "json" else ""
        return self


def dump_extract_rule(rule: ExtractRule) -> dict[str, Any]:
    """Serialize ExtractRule cleanly without duplicating jsonpath/expression keys."""
    if rule.source == "json":
        out: dict[str, Any] = {
            "var_name": rule.var_name,
            "jsonpath": rule.expression or rule.jsonpath,
        }
    else:
        out = {
            "var_name": rule.var_name,
            "source": rule.source,
            "expression": rule.expression,
        }
    if rule.match_mode != "first":
        out["match_mode"] = rule.match_mode
    if rule.required:
        out["required"] = True
    if rule.default is not None:
        out["default"] = rule.default
    if rule.sensitive:
        out["sensitive"] = True
    return out


def validate_safe_data_file(value: str | None) -> str | None:
    """Validate that data_file is a safe relative .yaml/.yml path without traversal."""
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if "\\" in cleaned or ":" in cleaned:
        raise ValueError("data_file must use relative POSIX paths without drive letters")
    posix_path = PurePosixPath(cleaned)
    if posix_path.is_absolute() or ".." in posix_path.parts:
        raise ValueError("data_file must be relative and cannot contain '..' traversal")
    if posix_path.suffix.lower() not in {".yaml", ".yml"}:
        raise ValueError("data_file must have a .yaml or .yml extension")
    return posix_path.as_posix()


class DataCheckRule(BaseModel):
    """声明式只读 SQL/Redis 数据校验规则（严禁写语句与多语句注入）。"""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=120)
    source: str = Field(min_length=1, max_length=64)
    sql: str | None = Field(default=None, max_length=4000)
    params: dict[str, Any] = Field(default_factory=dict)
    redis_cmd: Literal[
        "GET",
        "MGET",
        "HGET",
        "HGETALL",
        "EXISTS",
        "TTL",
        "LLEN",
        "SCARD",
        "ZSCORE",
    ] | None = None
    redis_args: list[str] = Field(default_factory=list, max_length=20)
    extract: list[ExtractRule] = Field(default_factory=list, max_length=10)
    assertions: list[AssertionRule] = Field(default_factory=list, max_length=20)

    @model_validator(mode="after")
    def _require_exactly_one_query_mode(self) -> "DataCheckRule":
        has_sql = bool(self.sql and self.sql.strip())
        has_redis = self.redis_cmd is not None
        if has_sql == has_redis:
            raise ValueError("DataCheckRule must specify exactly one of 'sql' or 'redis_cmd'")
        if has_redis and not self.redis_args:
            raise ValueError("DataCheckRule with redis_cmd requires non-empty redis_args")
        return self


class TestCaseSpec(BaseModel):
    """Canonical intermediate protocol containing 8 QA elements + executable HTTP spec."""

    __test__ = False

    case_code: str = Field(default="", max_length=64)
    module: str = Field(default="", max_length=100)
    name: str = Field(min_length=1, max_length=255)
    case_type: CaseType
    priority: CasePriority | None = None
    phase: CasePhase = "main"
    preconditions: list[str] = Field(default_factory=list, max_length=_MAX_TEXT_LIST_ITEMS)
    steps: list[str] = Field(default_factory=list, max_length=_MAX_TEXT_LIST_ITEMS)
    test_data: dict[str, Any] = Field(default_factory=dict)
    expected_result: str = Field(default="", max_length=_MAX_EXPECTED_RESULT_CHARS)
    parameters: list[dict[str, Any]] = Field(
        default_factory=list, max_length=_MAX_PARAMETERS_ITEMS
    )
    data_file: str | None = Field(default=None, max_length=500)
    load_profile: LoadProfile | None = None
    coverage_points: list[str] = Field(default_factory=list, max_length=_MAX_COVERAGE_POINTS)
    depends_on: list[str] = Field(default_factory=list, max_length=_MAX_DEPENDS_ON)
    skip_if: SkipCondition | None = None
    for_each: ForEachSpec | None = None
    auth_profile: str | None = Field(default=None, max_length=64)
    data_checks: list[DataCheckRule] = Field(default_factory=list, max_length=10)
    pre_vars: list[PreVarStep] = Field(default_factory=list, max_length=MAX_CASE_PRE_VARS)
    post_vars: list[PreVarStep] = Field(default_factory=list, max_length=MAX_CASE_POST_VARS)
    contract_key: str | None = Field(default=None, max_length=255)
    request: RequestSpec
    extract: list[ExtractRule] = Field(default_factory=list, max_length=_MAX_EXTRACT_RULES)
    assertions: list[AssertionRule] = Field(default_factory=list, max_length=_MAX_ASSERTIONS)

    @field_validator("pre_vars")
    @classmethod
    def _check_pre_vars(cls, value: list[PreVarStep]) -> list[PreVarStep]:
        return validate_case_pre_vars(value)

    @field_validator("post_vars")
    @classmethod
    def _check_post_vars(cls, value: list[PreVarStep]) -> list[PreVarStep]:
        return validate_case_post_vars(value)

    @model_validator(mode="after")
    def _check_combined_helper_budget(self) -> "TestCaseSpec":
        validate_combined_case_helper_budget(self.pre_vars, self.post_vars)
        return self

    @field_validator("data_file")
    @classmethod
    def _check_data_file(cls, value: str | None) -> str | None:
        return validate_safe_data_file(value)

    @field_validator("preconditions", "steps", mode="before")
    @classmethod
    def _normalize_str_list(cls, value: Any) -> list[str]:
        if value is None:
            return []
        if isinstance(value, str):
            cleaned = value.strip()
            return [cleaned] if cleaned else []
        if isinstance(value, list):
            return [str(item).strip() for item in value if str(item).strip()]
        raise ValueError("must be a list of strings")

    @field_validator("preconditions", "steps")
    @classmethod
    def _check_text_list_limits(cls, value: list[str], info: ValidationInfo) -> list[str]:
        return _check_text_list_items(value, field_name=info.field_name or "field")

    @field_validator("test_data")
    @classmethod
    def _check_test_data_size(cls, value: dict[str, Any]) -> dict[str, Any]:
        _check_json_payload_bytes(
            value, max_bytes=_MAX_CASE_JSON_BYTES, field_name="test_data"
        )
        return value

    @field_validator("parameters")
    @classmethod
    def _check_parameters_size(
        cls, value: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        _check_json_payload_bytes(
            value, max_bytes=_MAX_CASE_JSON_BYTES, field_name="parameters"
        )
        return value

    @model_validator(mode="after")
    def _populate_eight_element_defaults(self) -> "TestCaseSpec":
        cleaned_module = normalize_module_path(self.module)
        if not cleaned_module:
            cleaned_module = normalize_module_path(infer_module_from_path(self.request.path))
        self.module = cleaned_module or "default"
        if self.priority is None:
            self.priority = default_priority_for_case_type(self.case_type)
        if not self.preconditions:
            self.preconditions = ["目标服务可达且测试环境已配置"]
        if not self.steps:
            self.steps = build_default_steps(self.request, self.extract)
        if not self.test_data:
            self.test_data = build_default_test_data(self.request)
        if not self.expected_result.strip():
            default_expected = build_default_expected_result(self.assertions)
            self.expected_result = default_expected[:_MAX_EXPECTED_RESULT_CHARS]
        else:
            self.expected_result = self.expected_result.strip()
        self.case_code = self.case_code.strip()
        validate_case_execution_mode_compatibility(
            self.request,
            load_profile=self.load_profile,
            for_each=self.for_each,
            has_ddt=bool(self.parameters or self.data_file),
        )
        return self


def validate_strict_eight_elements(raw_item: dict[str, Any]) -> list[str]:
    """校验 AI 原始输出包含必要的人类可读要素（test_data 由系统按 request 自动派生）。"""
    missing_or_empty: list[str] = []
    for str_field in ("case_code", "module", "name", "priority", "expected_result"):
        val = raw_item.get(str_field)
        if not isinstance(val, str) or not val.strip():
            missing_or_empty.append(f"{str_field} (non-empty string required)")

    for list_field in ("preconditions", "steps"):
        val = raw_item.get(list_field)
        if not isinstance(val, list) or not [str(x).strip() for x in val if str(x).strip()]:
            missing_or_empty.append(f"{list_field} (non-empty string list required)")

    return missing_or_empty


class TestCaseCreate(TestCaseSpec):
    """Payload to create a persisted test case under a project."""

    endpoint_id: PositiveInt32 | None = None
    is_ai_generated: bool = False
    review_status: CaseReviewStatus = "approved"
    acknowledge_high_risk: bool = False


class TestCaseUpdate(BaseModel):
    """Payload to partially update an existing test case."""

    __test__ = False

    endpoint_id: PositiveInt32 | None = None
    case_code: str | None = Field(default=None, min_length=1, max_length=64)
    module: str | None = Field(default=None, min_length=1, max_length=100)
    name: str | None = Field(default=None, min_length=1, max_length=255)
    case_type: CaseType | None = None
    priority: CasePriority | None = None
    phase: CasePhase | None = None
    preconditions: list[str] | None = Field(default=None, max_length=_MAX_TEXT_LIST_ITEMS)
    steps: list[str] | None = Field(default=None, max_length=_MAX_TEXT_LIST_ITEMS)
    test_data: dict[str, Any] | None = None
    expected_result: str | None = Field(
        default=None, min_length=1, max_length=_MAX_EXPECTED_RESULT_CHARS
    )
    parameters: list[dict[str, Any]] | None = Field(
        default=None, max_length=_MAX_PARAMETERS_ITEMS
    )
    data_file: str | None = Field(default=None, max_length=500)
    load_profile: LoadProfile | None = None
    coverage_points: list[str] | None = Field(default=None, max_length=_MAX_COVERAGE_POINTS)
    depends_on: list[str] | None = Field(default=None, max_length=_MAX_DEPENDS_ON)
    skip_if: SkipCondition | None = None
    for_each: ForEachSpec | None = None
    auth_profile: str | None = Field(default=None, max_length=64)
    data_checks: list[DataCheckRule] | None = Field(default=None, max_length=10)
    pre_vars: list[PreVarStep] | None = Field(default=None, max_length=MAX_CASE_PRE_VARS)
    post_vars: list[PreVarStep] | None = Field(default=None, max_length=MAX_CASE_POST_VARS)
    request: RequestSpec | None = None

    @field_validator("pre_vars")
    @classmethod
    def _check_update_pre_vars(cls, value: list[PreVarStep] | None) -> list[PreVarStep] | None:
        if value is None:
            return None
        return validate_case_pre_vars(value)

    @field_validator("post_vars")
    @classmethod
    def _check_update_post_vars(cls, value: list[PreVarStep] | None) -> list[PreVarStep] | None:
        if value is None:
            return None
        return validate_case_post_vars(value)

    @model_validator(mode="after")
    def _check_update_combined_helper_budget(self) -> "TestCaseUpdate":
        if self.pre_vars is not None and self.post_vars is not None:
            validate_combined_case_helper_budget(self.pre_vars, self.post_vars)
        return self

    @field_validator("preconditions", "steps")
    @classmethod
    def _check_update_text_list_limits(
        cls, value: list[str] | None, info: ValidationInfo
    ) -> list[str] | None:
        if value is None:
            return None
        return _check_text_list_items(value, field_name=info.field_name or "field")

    @field_validator("test_data")
    @classmethod
    def _check_update_test_data_size(
        cls, value: dict[str, Any] | None
    ) -> dict[str, Any] | None:
        if value is None:
            return None
        _check_json_payload_bytes(
            value, max_bytes=_MAX_CASE_JSON_BYTES, field_name="test_data"
        )
        return value

    @field_validator("parameters")
    @classmethod
    def _check_update_parameters_size(
        cls, value: list[dict[str, Any]] | None
    ) -> list[dict[str, Any]] | None:
        if value is None:
            return None
        _check_json_payload_bytes(
            value, max_bytes=_MAX_CASE_JSON_BYTES, field_name="parameters"
        )
        return value

    extract: list[ExtractRule] | None = Field(default=None, max_length=_MAX_EXTRACT_RULES)
    assertions: list[AssertionRule] | None = Field(default=None, max_length=_MAX_ASSERTIONS)
    is_ai_generated: bool | None = None
    review_status: CaseReviewStatus | None = None
    acknowledge_high_risk: bool = False

    @field_validator("data_file")
    @classmethod
    def _check_data_file(cls, value: str | None) -> str | None:
        return validate_safe_data_file(value)

    @field_validator("module")
    @classmethod
    def _normalize_module(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return normalize_module_path(value) or "default"

    @model_validator(mode="after")
    def _reject_explicit_null_non_nullable(self) -> "TestCaseUpdate":
        """拒绝将数据库 NOT NULL 列显式更新为 None；可空列保留清空语义。"""
        non_nullable = (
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
        )
        for field_name in non_nullable:
            if field_name in self.model_fields_set and getattr(self, field_name) is None:
                raise ValueError(f"Field '{field_name}' cannot be null")
        return self

    @model_validator(mode="after")
    def _validate_explicit_execution_mode_combinations(self) -> "TestCaseUpdate":
        """校验本次显式传入字段之间的组合互斥；跨字段合并状态由更新路由复验。"""
        if self.request is not None:
            validate_case_execution_mode_compatibility(
                self.request,
                load_profile=self.load_profile,
                for_each=self.for_each,
                has_ddt=bool(self.parameters or self.data_file),
            )
        else:
            if self.load_profile is not None and self.for_each is not None:
                raise ValueError("load_profile cannot be combined with for_each")
            if self.for_each is not None and (self.parameters or self.data_file):
                raise ValueError("for_each cannot be combined with DDT parameters or data_file")
        return self


class TestCaseRead(BaseModel):
    """Serialized test case resource adhering to TestCaseSpec and 8 elements."""

    __test__ = False
    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    id: int
    project_id: int
    endpoint_id: int | None
    case_code: str
    module: str
    name: str
    case_type: CaseType
    priority: CasePriority
    phase: CasePhase = "main"
    preconditions: list[str]
    steps: list[str]
    test_data: dict[str, Any]
    expected_result: str
    parameters: list[dict[str, Any]] = Field(default_factory=list)
    data_file: str | None = None
    load_profile: LoadProfile | None = None
    coverage_points: list[str] = Field(default_factory=list)
    depends_on: list[str] = Field(default_factory=list)
    skip_if: SkipCondition | None = None
    for_each: ForEachSpec | None = None
    auth_profile: str | None = None
    data_checks: list[DataCheckRule] = Field(default_factory=list)
    pre_vars: list[PreVarStep] = Field(default_factory=list)
    post_vars: list[PreVarStep] = Field(default_factory=list)
    version: int = 1
    yaml_path: str | None = None
    request: RequestSpec = Field(validation_alias=AliasChoices("request", "request_data"))
    extract: list[ExtractRule] = Field(validation_alias=AliasChoices("extract", "extract_rules"))
    assertions: list[AssertionRule]
    is_ai_generated: bool
    review_status: CaseReviewStatus = "approved"
    reviewed_by: int | None = None
    reviewed_at: datetime | None = None
    updated_at: datetime
    risk_level: Literal["none", "high"] = "none"
    risk_reasons: list[str] = Field(default_factory=list)
    _risk_resolved_from_db: bool = PrivateAttr(default=False)

    @model_validator(mode="after")
    def _populate_case_risk(self) -> "TestCaseRead":
        if self._risk_resolved_from_db:
            return self
        from api_pilot.services.case_risk import assess_case_risk

        assessment = assess_case_risk(self)
        self.risk_level = assessment.risk_level
        self.risk_reasons = assessment.risk_reasons
        return self

    def apply_db_risk(self, risk_level: Literal["none", "high"], risk_reasons: list[str]) -> None:
        """注入结合 DB 端点/DDT/前置依赖计算的高危风险标签，防止二次校验回退为纯内存估计。"""
        self.risk_level = risk_level
        self.risk_reasons = list(risk_reasons)
        self._risk_resolved_from_db = True


class TestCaseBatchReviewRequest(BaseModel):
    """批量审批测试用例状态请求体。"""

    __test__ = False

    case_ids: list[_LegacyNonNegativeInt32] = Field(
        min_length=1, max_length=_MAX_BATCH_CASE_IDS
    )
    review_status: Literal["approved", "rejected"]
    comment: str | None = Field(default=None, max_length=500)
    acknowledge_high_risk: bool = False


class TestCaseBatchReviewResponse(BaseModel):
    """批量审批测试用例结果响应。"""

    __test__ = False

    updated: int
    review_status: Literal["approved", "rejected"]
    case_ids: list[int]


class DataFileUpsert(BaseModel):
    """Payload to create or replace a project DDT YAML data file."""

    rows: list[dict[str, Any]] = Field(
        min_length=1, max_length=_MAX_DATA_FILE_ROWS
    )

    @field_validator("rows")
    @classmethod
    def _check_rows_size(cls, value: list[dict[str, Any]]) -> list[dict[str, Any]]:
        _check_json_payload_bytes(
            value, max_bytes=_MAX_DATA_FILE_BYTES, field_name="rows"
        )
        return value


class DataFileSummary(BaseModel):
    """Metadata summary for a project DDT YAML data file."""

    filename: str
    data_file: str
    row_count: int


class DataFileRead(DataFileSummary):
    """Detailed representation of a project DDT YAML data file."""

    rows: list[dict[str, Any]]


class TestCaseYamlImportResult(BaseModel):
    """Response returned after importing test cases from a YAML document."""

    project_id: int
    total: int
    cases: list[TestCaseRead]


DEFAULT_CASE_STRATEGIES: tuple[CaseType, ...] = (
    "positive",
    "boundary",
    "negative",
    "security",
)
ALL_CASE_STRATEGIES: tuple[CaseType, ...] = (
    "positive",
    "boundary",
    "negative",
    "security",
    "performance",
    "idempotency",
)


def _normalize_optional_text_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        cleaned = value.strip()
        return [cleaned] if cleaned else []
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    raise ValueError("must be a list of strings")


class GenerateCasesRequest(BaseModel):
    """Request payload for AI-assisted test case generation on an endpoint."""

    strategies: list[CaseType] | None = None
    available_vars: list[str] = Field(default_factory=list)
    coverage_level: CoverageLevel = "standard"
    max_cases: int | None = Field(default=None, ge=1, le=50)
    use_ddt_matrix: bool = True
    load_profile: LoadProfile | None = None
    business_rules: list[str] = Field(default_factory=list)
    role_matrix: list[str] = Field(default_factory=list)
    env_id: PositiveInt32 | None = None
    default_auth_profile: str | None = Field(default=None, max_length=64)
    probe: bool = True
    probe_unsafe_methods: bool = False
    llm_config_id: PositiveInt32 | None = None
    save: bool = True

    @field_validator("default_auth_profile")
    @classmethod
    def _normalize_default_auth_profile(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None

    @field_validator("strategies")
    @classmethod
    def _deduplicate_strategies(cls, value: list[CaseType] | None) -> list[CaseType] | None:
        if value is None:
            return None
        deduped = list(dict.fromkeys(value))
        if not deduped:
            raise ValueError("strategies must not be empty when explicitly provided")
        return deduped

    @field_validator("business_rules", "role_matrix", mode="before")
    @classmethod
    def _normalize_rules(cls, value: Any) -> list[str]:
        return _normalize_optional_text_list(value)


class GenerateCasesResponse(BaseModel):
    """Response payload returned after AI test case generation and validation."""

    endpoint_id: int
    project_id: int
    saved: bool
    total: int
    retries: int
    llm_mode: str
    llm_provider: str
    llm_model: str
    data_files_created: list[str] = Field(default_factory=list)
    coverage_summary: dict[str, Any] | None = None
    dropped_cases: list[dict[str, Any]] = Field(default_factory=list)
    quality_warnings: list[dict[str, Any]] = Field(default_factory=list)
    probe_observations: list[dict[str, Any]] = Field(default_factory=list)
    cases: list[TestCaseRead | TestCaseSpec]


class GenerateFlowRequest(BaseModel):
    """Request payload for AI-assisted chained multi-endpoint flow generation."""

    endpoint_ids: list[_LegacyNonNegativeInt32] = Field(
        min_length=1, max_length=_MAX_FLOW_ENDPOINTS
    )
    scenario: str | None = Field(default=None, max_length=1000)
    flow_mode: FlowMode = "functional"
    auto_order: bool = False
    include_defect_probes: bool = False
    max_cases: int | None = Field(default=None, ge=2, le=60)
    business_rules: list[str] = Field(default_factory=list)
    role_matrix: list[str] = Field(default_factory=list)
    env_id: PositiveInt32 | None = None
    probe: bool = True
    probe_unsafe_methods: bool = False
    llm_config_id: PositiveInt32 | None = None
    save: bool = True
    create_suite: bool = True
    suite_name: str | None = Field(default=None, min_length=1, max_length=200)

    @field_validator("endpoint_ids")
    @classmethod
    def _dedupe_endpoint_ids(cls, value: list[int]) -> list[int]:
        # 保序去重，避免重复端点进入流提交/执行阶段触发重复 expunge。
        return list(dict.fromkeys(value))

    @field_validator("business_rules", "role_matrix", mode="before")
    @classmethod
    def _normalize_flow_text_list(cls, value: Any) -> list[str]:
        return _normalize_optional_text_list(value)


class GenerateFlowResponse(BaseModel):
    """Response payload returned after chained multi-endpoint flow generation."""

    project_id: int
    saved: bool
    suite_id: int | None = None
    total: int
    retries: int
    llm_mode: str
    llm_provider: str
    llm_model: str
    ordered_endpoint_ids: list[int] = Field(default_factory=list)
    dropped_cases: list[dict[str, Any]] = Field(default_factory=list)
    quality_warnings: list[dict[str, Any]] = Field(default_factory=list)
    probe_observations: list[dict[str, Any]] = Field(default_factory=list)
    cases: list[TestCaseRead | TestCaseSpec]


class CaseDebugDraft(BaseModel):
    """Lightweight unsaved draft payload for interactive single-case debugging."""

    __test__ = False

    name: str = Field(default="调试草稿", max_length=255)
    endpoint_id: PositiveInt32 | None = None
    request: RequestSpec
    extract: list[ExtractRule] = Field(default_factory=list, max_length=_MAX_EXTRACT_RULES)
    assertions: list[AssertionRule] = Field(default_factory=list, max_length=_MAX_ASSERTIONS)
    skip_if: SkipCondition | None = None
    for_each: ForEachSpec | None = None
    auth_profile: str | None = Field(default=None, max_length=64)
    data_checks: list[DataCheckRule] = Field(default_factory=list, max_length=20)
    pre_vars: list[PreVarStep] = Field(default_factory=list, max_length=MAX_CASE_PRE_VARS)
    post_vars: list[PreVarStep] = Field(default_factory=list, max_length=MAX_CASE_POST_VARS)
    parameters: list[dict[str, Any]] = Field(default_factory=list, max_length=500)

    @field_validator("pre_vars")
    @classmethod
    def _check_draft_pre_vars(cls, value: list[PreVarStep]) -> list[PreVarStep]:
        return validate_case_pre_vars(value)

    @field_validator("post_vars")
    @classmethod
    def _check_draft_post_vars(cls, value: list[PreVarStep]) -> list[PreVarStep]:
        return validate_case_post_vars(value)

    @field_validator("parameters")
    @classmethod
    def _check_draft_parameters_limits(
        cls, value: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        _check_json_payload_bytes(
            value, max_bytes=_MAX_CASE_JSON_BYTES, field_name="parameters"
        )
        return value
    data_file: str | None = Field(default=None, max_length=500)
    load_profile: LoadProfile | None = None

    @field_validator("data_file")
    @classmethod
    def _check_draft_data_file(cls, value: str | None) -> str | None:
        return validate_safe_data_file(value)

    @model_validator(mode="after")
    def _check_draft_exclusivity(self) -> "CaseDebugDraft":
        validate_case_execution_mode_compatibility(
            self.request,
            load_profile=self.load_profile,
            for_each=self.for_each,
            has_ddt=bool(self.parameters or self.data_file),
        )
        return self

    @model_validator(mode="after")
    def _check_draft_combined_helper_budget(self) -> "CaseDebugDraft":
        validate_combined_case_helper_budget(self.pre_vars, self.post_vars)
        return self


class CaseDebugRequest(BaseModel):
    """Request payload for running a single test case or draft in isolation."""

    __test__ = False

    env_id: PositiveInt32
    case_id: PositiveInt32 | None = None
    draft_case: CaseDebugDraft | None = None
    override_vars: dict[str, Any] = Field(default_factory=dict)
    prerequisite_case_ids: list[PositiveInt32] = Field(default_factory=list, max_length=5)
    persist_cookies: bool = False
    dataset_row_index: int = Field(default=0, ge=0)
    run_data_checks: bool = False

    @model_validator(mode="after")
    def _require_target(self) -> "CaseDebugRequest":
        if self.case_id is None and self.draft_case is None:
            raise ValueError("Either case_id or draft_case must be provided")
        return self


class ExtractedVarPreview(BaseModel):
    """Sanitized preview of a variable extracted during single-case debugging."""

    value: Any = None
    masked: bool = False
    source: str = "json"
    length: int = 0


class PrerequisiteDebugSummary(BaseModel):
    """Compact summary of an executed prerequisite setup case during debugging."""

    case_id: int | None = None
    case_name: str = ""
    status: str
    duration_ms: int = 0
    error_msg: str | None = None
    extracted_vars: dict[str, ExtractedVarPreview] = Field(default_factory=dict)


class CaseDebugResponse(BaseModel):
    """Structured response returned by interactive single-case debugging."""

    __test__ = False

    status: str
    duration_ms: int = 0
    attempts: int = 1
    error_msg: str | None = None
    actual_request: dict[str, Any] = Field(default_factory=dict)
    actual_response: dict[str, Any] = Field(default_factory=dict)
    assertion_results: list[dict[str, Any]] = Field(default_factory=list)
    extracted_vars: dict[str, ExtractedVarPreview] = Field(default_factory=dict)
    prerequisite_results: list[PrerequisiteDebugSummary] = Field(default_factory=list)
    curl_command: str = ""
    dataset_total_rows: int = 0
    executed_row_index: int | None = None


class CaseModuleSummary(BaseModel):
    """Aggregated test case counts grouped by module within a project."""

    __test__ = False

    module: str
    count: int
    draft_count: int = 0
    approved_count: int = 0
    rejected_count: int = 0


class TestCaseBatchDeleteRequest(BaseModel):
    """批量删除测试用例请求（单批上限 200 条）。"""

    __test__ = False

    case_ids: list[PositiveInt32] = Field(min_length=1, max_length=_MAX_BATCH_CASE_IDS)


class TestCaseBatchDeleteResponse(BaseModel):
    """批量删除测试用例响应。"""

    __test__ = False

    deleted: int
    case_ids: list[int]
    suites_updated: int = 0


class TestCaseBatchUpdateRequest(BaseModel):
    """批量编辑测试用例请求（仅更新显式传入的字段，单批上限 200 条）。"""

    __test__ = False

    case_ids: list[PositiveInt32] = Field(min_length=1, max_length=_MAX_BATCH_CASE_IDS)
    module: str | None = Field(default=None, max_length=100)
    priority: CasePriority | None = None
    auth_profile: str | None = Field(default=None, max_length=64)
    add_headers: dict[str, str] = Field(default_factory=dict)
    remove_header_keys: list[str] = Field(default_factory=list, max_length=50)
    acknowledge_high_risk: bool = False

    @field_validator("module")
    @classmethod
    def _clean_module(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return normalize_module_path(value) or "default"

    @field_validator("auth_profile")
    @classmethod
    def _clean_auth_profile(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned if cleaned else None


class TestCaseBatchUpdateResponse(BaseModel):
    """批量编辑测试用例响应。"""

    __test__ = False

    updated: int
    case_ids: list[int]


class ExportPytestCasesRequest(BaseModel):
    """按选中用例 ID 导出独立 pytest + httpx 代码包请求。"""

    __test__ = False

    case_ids: list[PositiveInt32] = Field(min_length=1, max_length=_MAX_BATCH_CASE_IDS)
    env_id: PositiveInt32 | None = None
