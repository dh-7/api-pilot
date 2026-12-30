"""受控交互式单用例调试与环境鉴权连通性自检服务（严禁主进程直发业务 HTTP）。"""

from __future__ import annotations

import asyncio
import copy
import json
import logging
import shlex
import subprocess
import weakref
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.security import (
    SSRFBlockedError,
    parse_csv_list,
    redact_sensitive_payload,
    sanitize_request_snapshot,
    validate_static_outbound_url,
)
from api_pilot.models import ApiEndpoint, Environment, TestCase
from api_pilot.schemas.environment import EnvironmentAuthTestRequest, EnvironmentAuthTestResponse
from api_pilot.schemas.pre_vars import (
    EnvironmentHelperTestRequest,
    EnvironmentHelperTestResponse,
    dump_helper_extract_rule,
    dump_pre_var_step,
)
from api_pilot.schemas.test_case import (
    CaseDebugRequest,
    CaseDebugResponse,
    ExtractedVarPreview,
    PrerequisiteDebugSummary,
    dump_extract_rule,
    dump_request_spec,
)
from api_pilot.services.case_storage import (
    CaseYamlError,
    load_case_execution_payload,
    read_project_data_file,
    resolve_cases_dir,
)
from api_pilot.services.isolated_executor import (
    build_raw_env_execution_payload,
    run_isolated_executor,
)

logger = logging.getLogger(__name__)
_SENTINEL_TARGET_CASE_ID = -1
_MAX_DEBUG_REPEAT = 5
_MAX_DEBUG_RETRIES = 2
_MAX_DEBUG_DELAY_MS = 5_000
_MAX_DEBUG_TIMEOUT_MS = 30_000
_MAX_DEBUG_POLL_TIMEOUT_MS = 30_000
_MAX_DEBUG_FOR_EACH_ITERATIONS = 10
_MAX_DEBUG_SSE_EVENTS = 50
_MAX_DEBUG_SSE_TIMEOUT_MS = 15_000
_MAX_DEBUG_WS_MESSAGES = 50
_MAX_DEBUG_WS_CONNECT_TIMEOUT_MS = 15_000
_MAX_DEBUG_WS_STEP_TIMEOUT_MS = 15_000

_debug_loop_semaphores: weakref.WeakKeyDictionary[
    asyncio.AbstractEventLoop,
    tuple[int, asyncio.Semaphore],
] = weakref.WeakKeyDictionary()


class DebugResourceNotFoundError(LookupError):
    """目标环境、用例、接口或前置用例不存在或不属于当前项目（404）。"""


class DebugValidationError(ValueError):
    """调试参数不符合受控边界（如启用 load_profile 或行号越界）（422/400）。"""

    def __init__(self, message: str, *, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


def _get_debug_semaphore(max_concurrent: int) -> asyncio.Semaphore:
    """按当前运行事件循环隔离并发调试信号量，兼容 Pytest 多事件循环测试。"""
    limit = max(2, int(max_concurrent))
    loop = asyncio.get_running_loop()
    cached = _debug_loop_semaphores.get(loop)
    if cached is not None and cached[0] == limit:
        return cached[1]
    sem = asyncio.Semaphore(limit)
    _debug_loop_semaphores[loop] = (limit, sem)
    return sem


def _sanitize_ws_preview_value(value: Any, sensitive_values: Sequence[str]) -> Any:
    """脱敏 WebSocket 调试预览中的单步数据（支持 JSON 字符串内嵌敏感键）。"""
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.startswith(("{", "[")):
            try:
                parsed = json.loads(stripped)
            except ValueError:
                parsed = None
            if isinstance(parsed, (dict, list)):
                redacted = redact_sensitive_payload(
                    parsed,
                    sensitive_values,
                    mask_sensitive_keys=True,
                )
                return json.dumps(redacted, ensure_ascii=False)
        redacted_text = redact_sensitive_payload(
            value,
            sensitive_values,
            mask_sensitive_keys=True,
        )
        return str(redacted_text)
    return redact_sensitive_payload(value, sensitive_values, mask_sensitive_keys=True)


def _build_ws_steps_preview(ws_cfg: dict[str, Any], sensitive_values: Sequence[str]) -> str:
    """生成 WebSocket 会话步骤的可读调试预览。"""
    raw_steps = ws_cfg.get("steps")
    if not isinstance(raw_steps, list):
        return ""
    parts: list[str] = []
    for raw_step in raw_steps:
        if not isinstance(raw_step, dict):
            continue
        action = str(raw_step.get("action") or "").strip()
        if not action:
            continue
        if action in {"send_text", "send_json"}:
            sanitized_data = _sanitize_ws_preview_value(raw_step.get("data"), sensitive_values)
            if isinstance(sanitized_data, (dict, list)):
                data_text = json.dumps(sanitized_data, ensure_ascii=False)
            else:
                data_text = str(sanitized_data)
            if len(data_text) > 120:
                data_text = f"{data_text[:117]}..."
            parts.append(f"{action}:{data_text}")
        elif action == "recv":
            expect = raw_step.get("expect_contains")
            if isinstance(expect, str) and expect:
                expect_safe = _sanitize_ws_preview_value(expect, sensitive_values)
                parts.append(f"recv(expect_contains={expect_safe})")
            else:
                parts.append("recv")
        elif action == "wait_ms":
            parts.append(f"wait_ms({raw_step.get('data')})")
        else:
            parts.append(action)
    if len(parts) > 12:
        parts = [*parts[:12], "..."]
    preview = " -> ".join(parts)
    if len(preview) > 1000:
        preview = f"{preview[:997]}..."
    return preview


def _build_sanitized_websocket_preview(
    safe_req: dict[str, Any],
    *,
    sensitive_values: Sequence[str],
) -> str:
    """生成 websocat 调试命令与步骤预览，避免误生成无效 HTTP curl 命令。"""
    ws_cfg = safe_req.get("websocket")
    if not isinstance(ws_cfg, dict):
        ws_cfg = {}
    raw_url = str(safe_req.get("url") or "").strip()
    query_pairs: list[tuple[str, str]] = []
    ws_url = raw_url
    if raw_url:
        parts = urlsplit(raw_url)
        mapped_scheme = {"http": "ws", "https": "wss", "ws": "ws", "wss": "wss"}.get(
            parts.scheme.lower()
        )
        query_pairs.extend(parse_qsl(parts.query, keep_blank_values=True))
        raw_query = safe_req.get("query")
        if isinstance(raw_query, dict):
            for k, v in raw_query.items():
                if v is None:
                    continue
                if isinstance(v, (list, tuple)):
                    for item in v:
                        if item is not None:
                            query_pairs.append((str(k), str(item)))
                else:
                    query_pairs.append((str(k), str(v)))
        final_query = urlencode(query_pairs, doseq=True) if query_pairs else ""
        ws_url = urlunsplit(
            (mapped_scheme or "ws", parts.netloc, parts.path or "/", final_query, "")
        )
    elif isinstance(safe_req.get("path"), str):
        ws_url = str(safe_req.get("path") or "")
    if not ws_url:
        ws_url = "ws://target"

    tokens: list[str] = ["websocat"]
    has_cookie_header = False
    headers = safe_req.get("headers")
    if isinstance(headers, dict):
        for hk, hv in headers.items():
            if hv is None:
                continue
            k_str = str(hk).strip()
            if not k_str:
                continue
            if k_str.lower() == "cookie":
                has_cookie_header = True
            tokens.extend(["-H", shlex.quote(f"{k_str}: {hv}")])
    cookies = safe_req.get("cookies")
    if not has_cookie_header and isinstance(cookies, dict) and cookies:
        cookie_pairs = [f"{ck}={cv}" for ck, cv in cookies.items() if cv is not None]
        if cookie_pairs:
            tokens.extend(["-H", shlex.quote(f"Cookie: {'; '.join(cookie_pairs)}")])
    raw_subprotocols = ws_cfg.get("subprotocols")
    if isinstance(raw_subprotocols, list):
        clean_subprotocols = [str(item).strip() for item in raw_subprotocols if str(item).strip()]
        if clean_subprotocols:
            tokens.extend(
                [
                    "-H",
                    shlex.quote(f"Sec-WebSocket-Protocol: {', '.join(clean_subprotocols)}"),
                ]
            )
    tokens.append(shlex.quote(ws_url))
    command = " ".join(tokens)
    steps_preview = _build_ws_steps_preview(ws_cfg, sensitive_values)
    if steps_preview:
        return f"{command}  # WebSocket 调试预览: {steps_preview}"
    return f"{command}  # WebSocket 调试预览"


def build_sanitized_curl_command(
    actual_request: dict[str, Any],
    *,
    sensitive_values: Sequence[str] = (),
) -> str:
    """严格基于脱敏后的 actual_request 快照生成标准 POSIX cURL 或 websocat 调试命令。"""
    if not isinstance(actual_request, dict):
        return ""
    safe_snap = sanitize_request_snapshot(
        actual_request,
        mask_headers=True,
        sensitive_values=sensitive_values,
    )
    safe_req = redact_sensitive_payload(
        safe_snap,
        sensitive_values,
        mask_sensitive_keys=True,
    )
    if not isinstance(safe_req, dict):
        return ""
    raw_ws_value = safe_req.get("websocket")
    if raw_ws_value is not None and not isinstance(raw_ws_value, dict):
        dump_ws = getattr(raw_ws_value, "model_dump", None)
        if callable(dump_ws):
            dumped_ws = dump_ws(exclude_none=True)
            if isinstance(dumped_ws, dict):
                safe_req["websocket"] = redact_sensitive_payload(
                    dumped_ws,
                    sensitive_values,
                    mask_sensitive_keys=True,
                )
    if isinstance(safe_req.get("websocket"), dict):
        return _build_sanitized_websocket_preview(
            safe_req,
            sensitive_values=sensitive_values,
        )

    method = str(safe_req.get("method") or "").strip().upper()
    raw_url = str(safe_req.get("url") or "").strip()
    if not method or not raw_url:
        return ""

    parts = urlsplit(raw_url)
    query_pairs: list[tuple[str, str]] = list(parse_qsl(parts.query, keep_blank_values=True))
    raw_query = safe_req.get("query")
    if isinstance(raw_query, dict):
        for k, v in raw_query.items():
            if v is None:
                continue
            if isinstance(v, (list, tuple)):
                for item in v:
                    if item is not None:
                        query_pairs.append((str(k), str(item)))
            else:
                query_pairs.append((str(k), str(v)))
    merged_query = urlencode(query_pairs, doseq=True) if query_pairs else ""
    final_url = urlunsplit((parts.scheme, parts.netloc, parts.path, merged_query, parts.fragment))

    tokens: list[str] = ["curl", "-X", shlex.quote(method)]
    if str(safe_req.get("stream_mode") or "").strip().lower() == "sse":
        tokens.append("-N")
    tokens.append(shlex.quote(final_url))

    has_cookie_header = False
    has_content_type = False
    headers = safe_req.get("headers")
    if isinstance(headers, dict):
        for hk, hv in headers.items():
            if hv is None:
                continue
            k_str = str(hk).strip()
            if not k_str:
                continue
            lower_k = k_str.lower()
            if lower_k == "cookie":
                has_cookie_header = True
            elif lower_k == "content-type":
                has_content_type = True
            tokens.extend(["-H", shlex.quote(f"{k_str}: {hv}")])

    cookies = safe_req.get("cookies")
    if not has_cookie_header and isinstance(cookies, dict) and cookies:
        cookie_pairs = [f"{ck}={cv}" for ck, cv in cookies.items() if cv is not None]
        if cookie_pairs:
            tokens.extend(["-b", shlex.quote("; ".join(cookie_pairs))])

    multipart_body = safe_req.get("multipart_body")
    form_body = safe_req.get("form_body")
    raw_body = safe_req.get("raw_body")
    json_body = safe_req.get("json_body")

    if isinstance(multipart_body, dict) and multipart_body:
        for fk, fv in multipart_body.items():
            if isinstance(fv, dict):
                fname = str(fv.get("filename") or f"{fk}.bin")
                tokens.extend(["-F", shlex.quote(f"{fk}=@{fname}")])
            elif isinstance(fv, list):
                for item in fv:
                    if isinstance(item, dict):
                        fname = str(item.get("filename") or f"{fk}.bin")
                        tokens.extend(["-F", shlex.quote(f"{fk}=@{fname}")])
                    elif item is not None:
                        tokens.extend(["-F", shlex.quote(f"{fk}={item}")])
            elif fv is not None:
                tokens.extend(["-F", shlex.quote(f"{fk}={fv}")])
    elif isinstance(form_body, dict) and form_body:
        encoded_form = urlencode(
            [(str(k), "" if v is None else str(v)) for k, v in form_body.items()],
            doseq=True,
        )
        tokens.extend(["-d", shlex.quote(encoded_form)])
    elif raw_body is not None:
        tokens.extend(["-d", shlex.quote(str(raw_body))])
    elif json_body is not None:
        if not has_content_type:
            tokens.extend(["-H", shlex.quote("Content-Type: application/json")])
        encoded_json = json.dumps(json_body, ensure_ascii=False)
        tokens.extend(["-d", shlex.quote(encoded_json)])

    return " ".join(tokens)


def _clamp_debug_int(value: Any, *, default: int, minimum: int, maximum: int) -> int:
    """将调试参数在安全边界内归一化，非法输入回退默认值。"""
    try:
        parsed = int(value) if value is not None else default
    except (TypeError, ValueError):
        parsed = default
    return min(maximum, max(minimum, parsed))


def _sanitize_websocket_debug_config(raw_ws: Any) -> dict[str, Any] | None:
    """对 WebSocket 调试配置施加消息数、连接与单步超时安全封顶。"""
    if raw_ws is None:
        return None
    if not isinstance(raw_ws, dict):
        dump_fn = getattr(raw_ws, "model_dump", None)
        if callable(dump_fn):
            dumped = dump_fn(exclude_none=True)
            if isinstance(dumped, dict):
                raw_ws = dumped
    if not isinstance(raw_ws, dict):
        return None
    ws_cfg = dict(raw_ws)
    ws_cfg["max_messages"] = _clamp_debug_int(
        ws_cfg.get("max_messages"),
        default=_MAX_DEBUG_WS_MESSAGES,
        minimum=1,
        maximum=_MAX_DEBUG_WS_MESSAGES,
    )
    ws_cfg["connect_timeout_ms"] = _clamp_debug_int(
        ws_cfg.get("connect_timeout_ms"),
        default=5000,
        minimum=200,
        maximum=_MAX_DEBUG_WS_CONNECT_TIMEOUT_MS,
    )
    raw_steps = ws_cfg.get("steps")
    if isinstance(raw_steps, list):
        steps_out: list[Any] = []
        for raw_step in raw_steps:
            if not isinstance(raw_step, dict):
                dump_step = getattr(raw_step, "model_dump", None)
                if callable(dump_step):
                    dumped_step = dump_step(exclude_none=True)
                    if isinstance(dumped_step, dict):
                        raw_step = dumped_step
            if not isinstance(raw_step, dict):
                steps_out.append(raw_step)
                continue
            step_copy = dict(raw_step)
            if step_copy.get("timeout_ms") is not None:
                step_copy["timeout_ms"] = _clamp_debug_int(
                    step_copy.get("timeout_ms"),
                    default=_MAX_DEBUG_WS_STEP_TIMEOUT_MS,
                    minimum=100,
                    maximum=_MAX_DEBUG_WS_STEP_TIMEOUT_MS,
                )
            steps_out.append(step_copy)
        ws_cfg["steps"] = steps_out
    return ws_cfg


def _sanitize_debug_case_payload(
    raw_case: dict[str, Any],
    *,
    is_prerequisite: bool,
    dataset_row_index: int = 0,
) -> tuple[dict[str, Any], int, int | None]:
    """深拷贝用例执行载荷并施加调试安全边界与请求放大封顶。"""
    case_dict = copy.deepcopy(raw_case)

    lp = case_dict.get("load_profile")
    if isinstance(lp, dict) and lp:
        raise DebugValidationError(
            "单条调试不支持并发压测 load_profile，请清空后调试或加入测试集执行",
            status_code=422,
        )
    case_dict.pop("load_profile", None)
    case_dict["depends_on"] = []
    case_dict["pre_skip_reason"] = None
    case_dict["phase"] = "setup" if is_prerequisite else "main"
    if not is_prerequisite:
        case_dict["case_id"] = _SENTINEL_TARGET_CASE_ID

    req = dict(case_dict.get("request") or {})
    if req.get("websocket") is not None:
        clamped_ws = _sanitize_websocket_debug_config(req.get("websocket"))
        if clamped_ws is not None:
            req["websocket"] = clamped_ws
            # WebSocket 协议契约禁止 repeat > 1，调试侧强制归一为单次会话
            req["repeat"] = 1
    raw_repeat = int(req.get("repeat") or 1)
    if raw_repeat > _MAX_DEBUG_REPEAT:
        if not is_prerequisite:
            raise DebugValidationError(
                f"单条调试最多支持 repeat <= {_MAX_DEBUG_REPEAT}，请减少重放次数或加入测试集执行",
                status_code=422,
            )
        req["repeat"] = _MAX_DEBUG_REPEAT
    if req.get("delay_before_ms") is not None:
        req["delay_before_ms"] = min(
            _MAX_DEBUG_DELAY_MS,
            max(0, int(req["delay_before_ms"])),
        )
    if req.get("timeout_ms") is not None:
        req["timeout_ms"] = min(
            _MAX_DEBUG_TIMEOUT_MS,
            max(100, int(req["timeout_ms"])),
        )
    retry_cfg = req.get("retry")
    if isinstance(retry_cfg, dict):
        retry_copy = dict(retry_cfg)
        retry_copy["max_retries"] = min(
            _MAX_DEBUG_RETRIES,
            max(0, int(retry_copy.get("max_retries") or 0)),
        )
        req["retry"] = retry_copy
    poll_cfg = req.get("poll_until")
    if isinstance(poll_cfg, dict):
        poll_copy = dict(poll_cfg)
        poll_copy["timeout_ms"] = min(
            _MAX_DEBUG_POLL_TIMEOUT_MS,
            max(200, int(poll_copy.get("timeout_ms") or 15_000)),
        )
        req["poll_until"] = poll_copy
    if str(req.get("stream_mode") or "").strip().lower() == "sse":
        raw_max_ev = req.get("max_events")
        req["max_events"] = min(
            _MAX_DEBUG_SSE_EVENTS,
            max(1, int(raw_max_ev if raw_max_ev is not None else _MAX_DEBUG_SSE_EVENTS)),
        )
        raw_sse_to = req.get("stream_timeout_ms")
        req["stream_timeout_ms"] = min(
            _MAX_DEBUG_SSE_TIMEOUT_MS,
            max(200, int(raw_sse_to if raw_sse_to is not None else _MAX_DEBUG_SSE_TIMEOUT_MS)),
        )
    case_dict["request"] = req

    for_each_cfg = case_dict.get("for_each")
    if isinstance(for_each_cfg, dict):
        fe_copy = dict(for_each_cfg)
        fe_copy["max_iterations"] = min(
            _MAX_DEBUG_FOR_EACH_ITERATIONS,
            max(1, int(fe_copy.get("max_iterations") or _MAX_DEBUG_FOR_EACH_ITERATIONS)),
        )
        case_dict["for_each"] = fe_copy

    raw_rows = case_dict.get("dataset_rows")
    rows = [dict(r) for r in raw_rows if isinstance(r, dict)] if isinstance(raw_rows, list) else []
    total_rows = len(rows)
    executed_row_index: int | None = None
    if total_rows > 0:
        if is_prerequisite:
            case_dict["dataset_rows"] = rows[:1]
        else:
            if dataset_row_index < 0 or dataset_row_index >= total_rows:
                raise DebugValidationError(
                    f"dataset_row_index ({dataset_row_index}) out of range [0, {total_rows - 1}]",
                    status_code=400,
                )
            case_dict["dataset_rows"] = [rows[dataset_row_index]]
            executed_row_index = dataset_row_index
    else:
        case_dict["dataset_rows"] = []

    return case_dict, total_rows, executed_row_index


def _to_extracted_preview_map(
    raw_map: Any,
) -> dict[str, ExtractedVarPreview]:
    if not isinstance(raw_map, dict):
        return {}
    out: dict[str, ExtractedVarPreview] = {}
    for key, val in raw_map.items():
        if isinstance(val, dict):
            out[str(key)] = ExtractedVarPreview(
                value=val.get("value"),
                masked=bool(val.get("masked", False)),
                source=str(val.get("source") or "json"),
                length=int(val.get("length") or 0),
            )
    return out


async def debug_single_case(
    db: Session,
    project_id: int,
    payload: CaseDebugRequest,
    *,
    settings: Settings | None = None,
    cases_dir: Path | None = None,
) -> CaseDebugResponse:
    """在受控隔离子进程中调试单条用例或未保存草稿（支持前置链路与单行 DDT）。"""
    active_settings = settings or get_settings()
    active_cases_dir = cases_dir or resolve_cases_dir(active_settings)

    env = db.get(Environment, payload.env_id)
    if env is None or env.project_id != project_id:
        raise DebugResourceNotFoundError(
            f"Environment {payload.env_id} not found in project {project_id}"
        )

    existing_case: TestCase | None = None
    if payload.case_id is not None:
        existing_case = db.get(TestCase, payload.case_id)
        if existing_case is None or existing_case.project_id != project_id:
            raise DebugResourceNotFoundError(
                f"Test case {payload.case_id} not found in project {project_id}"
            )

    target_endpoint_id: int | None = None
    if payload.draft_case is not None:
        # 草稿显式清空 endpoint_id 为 None 时，不回退到数据库旧值
        target_endpoint_id = payload.draft_case.endpoint_id
    elif existing_case is not None:
        target_endpoint_id = existing_case.endpoint_id

    endpoint_response_schema: dict[str, Any] | None = None
    if target_endpoint_id is not None:
        endpoint = db.get(ApiEndpoint, target_endpoint_id)
        if endpoint is None or endpoint.project_id != project_id:
            raise DebugResourceNotFoundError(
                f"Endpoint {target_endpoint_id} not found in project {project_id}"
            )
        if endpoint.response_schema:
            endpoint_response_schema = copy.deepcopy(dict(endpoint.response_schema))

    # 校验并加载前置用例（去重并剔除自身）
    dedup_prereq_ids: list[int] = []
    seen_prereq: set[int] = set()
    for cid in payload.prerequisite_case_ids:
        if payload.case_id is not None and cid == payload.case_id:
            continue
        if cid not in seen_prereq:
            seen_prereq.add(cid)
            dedup_prereq_ids.append(cid)

    prereq_cases_by_id: dict[int, TestCase] = {}
    if dedup_prereq_ids:
        rows = list(
            db.scalars(
                select(TestCase).where(
                    TestCase.id.in_(dedup_prereq_ids),
                    TestCase.project_id == project_id,
                )
            ).all()
        )
        prereq_cases_by_id = {tc.id: tc for tc in rows}
        missing = [cid for cid in dedup_prereq_ids if cid not in prereq_cases_by_id]
        if missing:
            raise DebugResourceNotFoundError(
                f"Prerequisite test case(s) {missing} not found in project {project_id}"
            )

    execution_cases: list[dict[str, Any]] = []
    try:
        for cid in dedup_prereq_ids:
            raw_pre = load_case_execution_payload(
                prereq_cases_by_id[cid],
                db=db,
                cases_dir=active_cases_dir,
            )
            safe_pre, _, _ = _sanitize_debug_case_payload(
                raw_pre,
                is_prerequisite=True,
                dataset_row_index=0,
            )
            execution_cases.append(safe_pre)

        if payload.draft_case is not None:
            draft = payload.draft_case
            dataset_rows: list[dict[str, Any]] = []
            if draft.data_file:
                dataset_rows.extend(
                    read_project_data_file(
                        project_id,
                        draft.data_file,
                        db=db,
                        cases_dir=active_cases_dir,
                    )
                )
            if draft.parameters:
                for row in draft.parameters:
                    if isinstance(row, dict):
                        dataset_rows.append(dict(row))
            raw_target: dict[str, Any] = {
                "case_id": _SENTINEL_TARGET_CASE_ID,
                "case_code": existing_case.case_code if existing_case else "DEBUG-DRAFT",
                "module": existing_case.module if existing_case else "debug",
                "name": draft.name.strip() or "调试草稿",
                "phase": "main",
                "dataset_rows": dataset_rows,
                "request": dump_request_spec(draft.request),
                "extract": [dump_extract_rule(rule) for rule in draft.extract],
                "assertions": [rule.model_dump() for rule in draft.assertions],
            }
            if draft.skip_if is not None:
                raw_target["skip_if"] = draft.skip_if.model_dump()
            if draft.for_each is not None:
                raw_target["for_each"] = draft.for_each.model_dump()
            if draft.auth_profile:
                raw_target["auth_profile"] = draft.auth_profile.strip()
            if draft.data_checks and payload.run_data_checks:
                raw_target["data_checks"] = [r.model_dump() for r in draft.data_checks]
            if draft.pre_vars:
                raw_target["pre_vars"] = [dump_pre_var_step(s) for s in draft.pre_vars]
            if draft.post_vars:
                raw_target["post_vars"] = [dump_pre_var_step(s) for s in draft.post_vars]
            if draft.load_profile is not None:
                raw_target["load_profile"] = draft.load_profile.model_dump()
            if endpoint_response_schema is not None:
                raw_target["endpoint_response_schema"] = endpoint_response_schema
        else:
            assert existing_case is not None
            raw_target = load_case_execution_payload(
                existing_case,
                db=db,
                cases_dir=active_cases_dir,
                endpoint_response_schema=endpoint_response_schema,
            )
    except CaseYamlError as exc:
        raise DebugValidationError(str(exc), status_code=400) from exc

    safe_target, total_rows, executed_row_index = _sanitize_debug_case_payload(
        raw_target,
        is_prerequisite=False,
        dataset_row_index=payload.dataset_row_index,
    )
    if not payload.run_data_checks:
        safe_target.pop("data_checks", None)
    execution_cases.append(safe_target)

    # 在 db.rollback() 前把全部 ORM 字段提取为纯 Python 值，彻底释放连接池占用
    decrypted_secrets = dict(env.decrypted_secret_vars)
    decrypted_helper_hooks = copy.deepcopy(env.decrypted_helper_hooks)
    sensitive_vals_list = [v for v in decrypted_secrets.values() if v]
    for hsv in env.helper_secret_values:
        if hsv not in sensitive_vals_list:
            sensitive_vals_list.append(hsv)
    auth_cfg = getattr(env, "auth_config", None)
    auth_profiles_cfg = getattr(env, "auth_profiles", None)
    data_sources_cfg = getattr(env, "data_sources", None)
    pre_var_presets_cfg = getattr(env, "pre_var_presets", None)
    exec_payload, _secret_keys = build_raw_env_execution_payload(
        env_id=env.id,
        base_url=env.base_url,
        global_vars=dict(env.global_vars or {}),
        decrypted_secrets=decrypted_secrets,
        default_headers=dict(getattr(env, "default_headers", None) or {}),
        verify_tls=bool(getattr(env, "verify_tls", True)),
        service_urls=dict(getattr(env, "service_urls", None) or {}),
        auth_config=copy.deepcopy(dict(auth_cfg)) if isinstance(auth_cfg, dict) else None,
        auth_profiles=(
            copy.deepcopy(dict(auth_profiles_cfg))
            if isinstance(auth_profiles_cfg, dict)
            else {}
        ),
        data_sources=(
            copy.deepcopy(dict(data_sources_cfg))
            if payload.run_data_checks and isinstance(data_sources_cfg, dict)
            else {}
        ),
        pre_var_presets=(
            copy.deepcopy(dict(pre_var_presets_cfg))
            if isinstance(pre_var_presets_cfg, dict)
            else {}
        ),
        helper_hooks=decrypted_helper_hooks,
        cases=execution_cases,
        settings=active_settings,
        run_id=0,
        override_vars=dict(payload.override_vars or {}),
        persist_cookies=bool(payload.persist_cookies),
        include_extracted_vars=True,
    )
    for extra_sensitive in exec_payload.get("sensitive_values") or []:
        if isinstance(extra_sensitive, str) and extra_sensitive:
            if extra_sensitive not in sensitive_vals_list:
                sensitive_vals_list.append(extra_sensitive)
    sensitive_snapshot = tuple(sensitive_vals_list)
    if db.in_transaction():
        db.rollback()

    sem = _get_debug_semaphore(active_settings.max_concurrent_runs)
    try:
        async with sem:
            exec_result = await run_isolated_executor(exec_payload, timeout_seconds=45.0)
    except subprocess.TimeoutExpired as exc:
        raise DebugValidationError(
            "单用例调试执行超时（超过 45 秒限制）",
            status_code=504,
        ) from exc
    except (RuntimeError, ValueError, OSError) as exc:
        redacted = redact_sensitive_payload(
            str(exc),
            sensitive_snapshot,
            mask_sensitive_keys=True,
        )
        logger.warning("单用例调试子进程异常退出（project_id=%s）: %s", project_id, redacted)
        raise DebugValidationError(
            "单用例调试子进程异常退出，请稍后重试或检查服务端日志",
            status_code=502,
        ) from exc

    raw_results = [
        item for item in (exec_result.get("case_results") or []) if isinstance(item, dict)
    ]
    prereq_summaries: list[PrerequisiteDebugSummary] = []
    target_res: dict[str, Any] | None = None
    merged_extracted: dict[str, ExtractedVarPreview] = {}

    for item in raw_results:
        item_extracted = _to_extracted_preview_map(item.get("extracted_vars"))
        merged_extracted.update(item_extracted)
        if item.get("case_id") == _SENTINEL_TARGET_CASE_ID:
            target_res = item
        else:
            prereq_summaries.append(
                PrerequisiteDebugSummary(
                    case_id=item.get("case_id"),
                    case_name=str(item.get("case_name") or ""),
                    status=str(item.get("status") or "error"),
                    duration_ms=int(item.get("duration_ms") or 0),
                    error_msg=redact_sensitive_payload(
                        item.get("error_msg"),
                        sensitive_snapshot,
                        mask_sensitive_keys=True,
                    ),
                    extracted_vars=item_extracted,
                )
            )

    if target_res is None:
        return CaseDebugResponse(
            status="error",
            duration_ms=int(exec_result.get("duration_ms") or 0),
            attempts=1,
            error_msg="未能获取目标调试用例执行结果",
            prerequisite_results=prereq_summaries,
            extracted_vars=merged_extracted,
            dataset_total_rows=total_rows,
            executed_row_index=executed_row_index,
        )

    raw_actual_request = dict(target_res.get("actual_request") or {})
    sanitized_request = redact_sensitive_payload(
        sanitize_request_snapshot(
            raw_actual_request,
            mask_headers=True,
            sensitive_values=sensitive_snapshot,
        ),
        sensitive_snapshot,
        mask_sensitive_keys=True,
    )
    actual_request = sanitized_request if isinstance(sanitized_request, dict) else {}
    sanitized_response = redact_sensitive_payload(
        dict(target_res.get("actual_response") or {}),
        sensitive_snapshot,
        mask_sensitive_keys=True,
    )
    sanitized_assertions = redact_sensitive_payload(
        list(target_res.get("assertion_results") or []),
        sensitive_snapshot,
        mask_sensitive_keys=True,
    )
    sanitized_error_msg = redact_sensitive_payload(
        target_res.get("error_msg"),
        sensitive_snapshot,
        mask_sensitive_keys=True,
    )
    curl_cmd = (
        ""
        if target_res.get("status") == "skipped"
        else build_sanitized_curl_command(actual_request, sensitive_values=sensitive_snapshot)
    )
    return CaseDebugResponse(
        status=str(target_res.get("status") or "error"),
        duration_ms=int(target_res.get("duration_ms") or 0),
        attempts=int(target_res.get("attempts") or 1),
        error_msg=sanitized_error_msg,
        actual_request=actual_request,
        actual_response=sanitized_response if isinstance(sanitized_response, dict) else {},
        assertion_results=(
            sanitized_assertions if isinstance(sanitized_assertions, list) else []
        ),
        extracted_vars=merged_extracted,
        prerequisite_results=prereq_summaries,
        curl_command=curl_cmd,
        dataset_total_rows=total_rows,
        executed_row_index=executed_row_index,
    )


def _validate_auth_probe_target(
    raw_target: str,
    *,
    base_url: str,
    service_urls: dict[str, str],
    allow_private_networks: bool,
    allowed_hosts: tuple[str, ...],
) -> None:
    """按运行时 SSRF 口径校验 auth_config 的鉴权端点，兼容相对路径、@alias 与 {{占位符}}。"""
    cleaned = raw_target.strip()
    if not cleaned:
        raise DebugValidationError("auth_config target URL cannot be empty", status_code=400)
    if cleaned.startswith(("http://", "https://")):
        if "{{" in cleaned:
            # 含模板变量需待子进程渲染后由 SSRFSafeSyncBackend 强拦
            return
        validate_static_outbound_url(
            cleaned,
            allow_private_networks=allow_private_networks,
            allowed_hosts=allowed_hosts,
        )
        return
    if cleaned.startswith("@"):
        after = cleaned[1:]
        split_idx = len(after)
        for sep in ("/", "?"):
            pos = after.find(sep)
            if pos != -1 and pos < split_idx:
                split_idx = pos
        alias = after[:split_idx].strip()
        if not alias or alias not in service_urls:
            raise DebugValidationError(
                f"Unknown service alias '@{alias}' in auth_config: "
                "configure it in service_urls",
                status_code=400,
            )
        rest = after[split_idx:]
        joined = f"{service_urls[alias].rstrip('/')}{rest}"
        validate_static_outbound_url(
            joined,
            allow_private_networks=allow_private_networks,
            allowed_hosts=allowed_hosts,
        )
        return
    joined_base = f"{base_url.rstrip('/')}/{cleaned.lstrip('/')}"
    validate_static_outbound_url(
        joined_base,
        allow_private_networks=allow_private_networks,
        allowed_hosts=allowed_hosts,
    )


async def test_environment_auth(
    db: Session,
    project_id: int,
    payload: EnvironmentAuthTestRequest,
    *,
    settings: Settings | None = None,
) -> EnvironmentAuthTestResponse:
    """在隔离子进程中自检环境 auth_config 连通性（保留已存掩码密钥、不改库、不漏明文）。"""
    active_settings = settings or get_settings()

    existing_id: int | None = None
    existing_base_url = ""
    existing_verify_tls = True
    existing_global_vars: dict[str, Any] = {}
    existing_service_urls: dict[str, str] = {}
    existing_default_headers: dict[str, Any] = {}
    existing_auth_config: dict[str, Any] | None = None
    existing_decrypted: dict[str, str] = {}
    existing_masked: dict[str, str] = {}

    if payload.env_id is not None:
        env = db.get(Environment, payload.env_id)
        if env is None or env.project_id != project_id:
            raise DebugResourceNotFoundError(
                f"Environment {payload.env_id} not found in project {project_id}"
            )
        existing_id = env.id
        existing_base_url = env.base_url
        existing_verify_tls = bool(getattr(env, "verify_tls", True))
        existing_global_vars = copy.deepcopy(dict(env.global_vars or {}))
        existing_service_urls = dict(getattr(env, "service_urls", None) or {})
        existing_default_headers = copy.deepcopy(dict(getattr(env, "default_headers", None) or {}))
        raw_auth = getattr(env, "auth_config", None)
        existing_auth_config = copy.deepcopy(dict(raw_auth)) if isinstance(raw_auth, dict) else None
        raw_profiles = getattr(env, "auth_profiles", None)
        existing_auth_profiles = (
            copy.deepcopy(dict(raw_profiles)) if isinstance(raw_profiles, dict) else {}
        )
        if payload.profile_name and payload.profile_name.strip():
            prof_key = payload.profile_name.strip()
            prof_cfg = existing_auth_profiles.get(prof_key)
            if isinstance(prof_cfg, dict):
                existing_auth_config = copy.deepcopy(prof_cfg)
            elif payload.auth_config is None:
                raise DebugValidationError(
                    f"Environment does not define auth_profile '{prof_key}'",
                    status_code=400,
                )
        existing_decrypted = dict(env.decrypted_secret_vars)
        existing_masked = dict(env.secret_vars_masked)

    # 合并密钥（未显式传 dict 时保留全部既有密文；显式传 dict 时保留掩码占位符对应的原密文）
    if payload.secret_vars is None:
        merged_secrets = existing_decrypted
    else:
        merged_secrets = {}
        for k, v in payload.secret_vars.items():
            key_str = str(k).strip()
            if not key_str:
                continue
            val_str = str(v)
            if val_str in {"", "***", "****"} or (
                key_str in existing_masked and val_str == existing_masked[key_str]
            ):
                if key_str in existing_decrypted:
                    merged_secrets[key_str] = existing_decrypted[key_str]
            else:
                merged_secrets[key_str] = val_str

    merged_base_url = (payload.base_url or existing_base_url).strip()
    if not merged_base_url:
        raise DebugValidationError("base_url is required to test environment auth", status_code=400)

    merged_verify_tls = (
        existing_verify_tls if payload.verify_tls is None else bool(payload.verify_tls)
    )
    merged_global_vars = (
        dict(payload.global_vars)
        if payload.global_vars is not None
        else existing_global_vars
    )
    merged_service_urls = (
        dict(payload.service_urls)
        if payload.service_urls is not None
        else existing_service_urls
    )
    merged_auth_config = (
        payload.auth_config.model_dump()
        if payload.auth_config is not None
        else existing_auth_config
    )

    allow_private = active_settings.allow_private_network_urls
    allowed_hosts = tuple(parse_csv_list(active_settings.allowed_target_hosts))
    try:
        clean_base = validate_static_outbound_url(
            merged_base_url,
            allow_private_networks=allow_private,
            allowed_hosts=allowed_hosts,
        )
        clean_services = {
            alias: validate_static_outbound_url(
                url_val,
                allow_private_networks=allow_private,
                allowed_hosts=allowed_hosts,
            )
            for alias, url_val in merged_service_urls.items()
        }
        if isinstance(merged_auth_config, dict) and merged_auth_config.get("type"):
            auth_type = str(merged_auth_config["type"])
            if auth_type == "oauth2_client_credentials":
                _validate_auth_probe_target(
                    str(merged_auth_config.get("token_url") or ""),
                    base_url=clean_base,
                    service_urls=clean_services,
                    allow_private_networks=allow_private,
                    allowed_hosts=allowed_hosts,
                )
            elif auth_type == "http_login":
                _validate_auth_probe_target(
                    str(merged_auth_config.get("path_or_url") or ""),
                    base_url=clean_base,
                    service_urls=clean_services,
                    allow_private_networks=allow_private,
                    allowed_hosts=allowed_hosts,
                )
    except SSRFBlockedError as exc:
        raise DebugValidationError(str(exc), status_code=400) from exc

    exec_payload, _secret_keys = build_raw_env_execution_payload(
        env_id=existing_id,
        base_url=clean_base,
        global_vars=merged_global_vars,
        decrypted_secrets=merged_secrets,
        default_headers=existing_default_headers,
        verify_tls=merged_verify_tls,
        service_urls=clean_services,
        auth_config=merged_auth_config,
        cases=[],
        settings=active_settings,
        run_id=0,
        mode="test_auth",
    )
    if db.in_transaction():
        db.rollback()

    sem = _get_debug_semaphore(active_settings.max_concurrent_runs)
    try:
        async with sem:
            exec_result = await run_isolated_executor(exec_payload, timeout_seconds=30.0)
    except subprocess.TimeoutExpired as exc:
        raise DebugValidationError(
            "环境自动鉴权测试超时（超过 30 秒限制）",
            status_code=504,
        ) from exc
    except (RuntimeError, ValueError, OSError) as exc:
        sensitive_values = tuple(v for v in merged_secrets.values() if v)
        redacted = redact_sensitive_payload(
            str(exc),
            sensitive_values,
            mask_sensitive_keys=True,
        )
        logger.warning("环境自动鉴权子进程异常退出（project_id=%s）: %s", project_id, redacted)
        raise DebugValidationError(
            "环境自动鉴权子进程异常退出，请稍后重试或检查服务端日志",
            status_code=502,
        ) from exc

    return EnvironmentAuthTestResponse(
        ok=bool(exec_result.get("ok", False)),
        auth_type=exec_result.get("auth_type"),
        status_code=exec_result.get("status_code"),
        duration_ms=int(exec_result.get("duration_ms") or 0),
        inject_header=exec_result.get("inject_header"),
        export_var=exec_result.get("export_var"),
        token_preview=exec_result.get("token_preview"),
        error_msg=exec_result.get("error_msg"),
    )


async def test_environment_helper(
    db: Session,
    project_id: int,
    payload: EnvironmentHelperTestRequest,
    *,
    settings: Settings | None = None,
) -> EnvironmentHelperTestResponse:
    """在隔离子进程中自检外部 HTTP Helper Hook（保留加密头、严守 SSRF 与 256KiB 上限）。"""
    active_settings = settings or get_settings()

    existing_id: int | None = None
    existing_base_url = "http://127.0.0.1"
    existing_verify_tls = True
    existing_global_vars: dict[str, Any] = {}
    existing_decrypted: dict[str, str] = {}
    existing_masked: dict[str, str] = {}
    existing_hook_decrypted: dict[str, Any] | None = None
    existing_hook_masked_headers: dict[str, str] = {}

    if payload.env_id is not None:
        env = db.get(Environment, payload.env_id)
        if env is None or env.project_id != project_id:
            raise DebugResourceNotFoundError(
                f"Environment {payload.env_id} not found in project {project_id}"
            )
        existing_id = env.id
        existing_base_url = env.base_url
        existing_verify_tls = bool(getattr(env, "verify_tls", True))
        existing_global_vars = copy.deepcopy(dict(env.global_vars or {}))
        existing_decrypted = dict(env.decrypted_secret_vars)
        existing_masked = dict(env.secret_vars_masked)
        all_hooks = env.decrypted_helper_hooks
        if payload.helper_name in all_hooks:
            existing_hook_decrypted = copy.deepcopy(all_hooks[payload.helper_name])
        masked_hooks = env.helper_hooks_masked
        if payload.helper_name in masked_hooks:
            existing_hook_masked_headers = dict(
                masked_hooks[payload.helper_name].get("secret_headers_masked") or {}
            )

    if payload.secret_vars is None:
        merged_secrets = existing_decrypted
    else:
        merged_secrets = {}
        for k, v in payload.secret_vars.items():
            key_str = str(k).strip()
            if not key_str:
                continue
            val_str = str(v)
            if val_str in {"", "***", "****"} or (
                key_str in existing_masked and val_str == existing_masked[key_str]
            ):
                if key_str in existing_decrypted:
                    merged_secrets[key_str] = existing_decrypted[key_str]
            else:
                merged_secrets[key_str] = val_str

    if payload.helper_config is not None:
        merged_hook = payload.helper_config.model_dump()
        existing_sec_hdrs = (
            dict(existing_hook_decrypted.get("secret_headers") or {})
            if isinstance(existing_hook_decrypted, dict)
            else {}
        )
        next_sec_hdrs: dict[str, str] = {}
        for hk, hv in (merged_hook.get("secret_headers") or {}).items():
            hk_s = str(hk).strip()
            if not hk_s:
                continue
            hv_s = str(hv)
            if hv_s in {"", "***", "****"} or (
                hk_s in existing_hook_masked_headers
                and hv_s == existing_hook_masked_headers[hk_s]
            ):
                if hk_s in existing_sec_hdrs:
                    next_sec_hdrs[hk_s] = existing_sec_hdrs[hk_s]
            else:
                next_sec_hdrs[hk_s] = hv_s
        merged_hook["secret_headers"] = next_sec_hdrs
    elif existing_hook_decrypted is not None:
        merged_hook = existing_hook_decrypted
    else:
        raise DebugValidationError(
            f"Helper hook '{payload.helper_name}' is not configured",
            status_code=400,
        )

    allow_private = active_settings.allow_private_network_urls
    allowed_hosts = tuple(parse_csv_list(active_settings.allowed_target_hosts))
    try:
        clean_hook_url = validate_static_outbound_url(
            str(merged_hook.get("url") or ""),
            allow_private_networks=allow_private,
            allowed_hosts=allowed_hosts,
        )
    except SSRFBlockedError as exc:
        raise DebugValidationError(str(exc), status_code=400) from exc
    merged_hook["url"] = clean_hook_url

    merged_verify_tls = (
        existing_verify_tls if payload.verify_tls is None else bool(payload.verify_tls)
    )
    merged_global_vars = (
        dict(payload.global_vars)
        if payload.global_vars is not None
        else existing_global_vars
    )

    helper_probe_payload = {
        "helper_name": payload.helper_name,
        "helper_config": merged_hook,
        "path": payload.path,
        "query": dict(payload.query or {}),
        "json_body": payload.json_body,
        "extract": [dump_helper_extract_rule(r) for r in payload.extract],
    }
    exec_payload, _secret_keys = build_raw_env_execution_payload(
        env_id=existing_id,
        base_url=existing_base_url,
        global_vars=merged_global_vars,
        decrypted_secrets=merged_secrets,
        verify_tls=merged_verify_tls,
        helper_probe=helper_probe_payload,
        cases=[],
        settings=active_settings,
        run_id=0,
        mode="test_helper",
    )
    if db.in_transaction():
        db.rollback()

    sem = _get_debug_semaphore(active_settings.max_concurrent_runs)
    try:
        async with sem:
            exec_result = await run_isolated_executor(exec_payload, timeout_seconds=20.0)
    except subprocess.TimeoutExpired as exc:
        raise DebugValidationError(
            "受控外部 Helper 连通性自检超时（超过 20 秒限制）",
            status_code=504,
        ) from exc
    except (RuntimeError, ValueError, OSError) as exc:
        sec_vals = [
            *(v for v in merged_secrets.values() if v),
            *(v for v in (merged_hook.get("secret_headers") or {}).values() if v),
        ]
        redacted = redact_sensitive_payload(str(exc), sec_vals, mask_sensitive_keys=True)
        logger.warning("外部 Helper 自检子进程异常退出（project_id=%s）: %s", project_id, redacted)
        raise DebugValidationError(
            "受控外部 Helper 自检子进程异常退出，请稍后重试或检查服务端日志",
            status_code=502,
        ) from exc

    return EnvironmentHelperTestResponse(
        ok=bool(exec_result.get("ok", False)),
        helper_name=str(exec_result.get("helper_name") or payload.helper_name),
        status_code=exec_result.get("status_code"),
        duration_ms=int(exec_result.get("duration_ms") or 0),
        response_bytes=int(exec_result.get("response_bytes") or 0),
        extracted_vars=dict(exec_result.get("extracted_vars") or {}),
        error_msg=exec_result.get("error_msg"),
    )


__all__ = [
    "DebugResourceNotFoundError",
    "DebugValidationError",
    "build_sanitized_curl_command",
    "debug_single_case",
    "test_environment_auth",
    "test_environment_helper",
]
