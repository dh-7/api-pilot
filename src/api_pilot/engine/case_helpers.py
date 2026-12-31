"""单用例执行辅助：常量、脱敏、跳过条件、调试预览与响应收口。

严禁使用相对导入，确保同时兼容 ``pytest src/api_pilot/engine/test_executor.py``
与 ``python -B -m api_pilot.engine.test_executor`` 双入口及只读容器运行。
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
from collections.abc import Callable
from contextvars import ContextVar
from typing import Any

import httpx

from api_pilot.core.sec.redact import JsonDepthLimitError, bounded_json_loads
from api_pilot.core.security import (
    _is_sensitive_key_name,
    create_ssrf_safe_async_httpx_client,
    create_ssrf_safe_httpx_client,
    redact_sensitive_payload,
    sanitize_request_snapshot,
    sanitize_response_headers_snapshot,
)
from api_pilot.engine.env_auth import _EnvAuthManager
from api_pilot.engine.extractor import (
    evaluate_assertions,
    extract_variables,
    find_unresolved_placeholders,
    render_template,
)
from api_pilot.engine.http_transport import (
    _MAX_STREAM_EVENTS_JSON_TOTAL_BYTES,
    _MAX_STREAM_FRAME_JSON_BYTES,
    _MAX_STREAM_LAST_JSON_BYTES,
    _async_send_bounded_request,
    _bound_persisted_json,
    _bound_stream_frame_json,
    _disable_cookie_persistence,
    _parse_response_cookies,
    _prepare_request_kwargs,
)
from api_pilot.engine.load_runner import run_concurrent_load
from api_pilot.engine.pre_vars import evaluate_post_vars

_MAX_TEXT_PREVIEW = 4000
_DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024
_DATA_CHECK_RUNTIME_VAR: ContextVar[dict[str, Any] | None] = ContextVar(
    "apipilot_data_check_runtime",
    default=None,
)
_MAX_DDT_ROWS = 1000
_MAX_DDT_LOAD_ROWS = 5
_MAX_REPEAT_RESPONSES_STORED = 20
_MAX_WS_STORED_MESSAGES = 50
_MAX_WS_MESSAGE_SNAPSHOT_CHARS = 2048
_MAX_WS_CONCAT_SNAPSHOT_CHARS = 16_384
# 兜底脱敏 SSE 文本/截断 JSON 片段中未解析为 dict 的内联敏感键值对
_SSE_JSON_SECRET_PAIR_RE = re.compile(
    r'("(?P<key>[^"]*(?:token|password|secret|api_?key|authorization|'
    r'cookie|private_?key|credential)[^"]*)"\s*:\s*")(?P<val>(?:\\.|[^"\\])*)(")',
    re.IGNORECASE,
)
_DEBUG_MAX_EXTRACTED_VARS = 100
_DEBUG_MAX_EXTRACTED_PREVIEW_CHARS = 4096
_MAX_PERSISTED_ASSERTION_TOTAL_BYTES = 131_072
_MAX_PERSISTED_ASSERTION_FIELD_BYTES = 4096


def _collect_sensitive_values_from_obj(node: Any, out: list[str]) -> None:
    """从可解析的 JSON 对象中递归收集敏感键对应的非空字符串明文值。"""
    if isinstance(node, dict):
        for k, v in node.items():
            if _is_sensitive_key_name(str(k)) and isinstance(v, str) and len(v) >= 4:
                out.append(v)
            else:
                _collect_sensitive_values_from_obj(v, out)
    elif isinstance(node, list):
        for item in node:
            _collect_sensitive_values_from_obj(item, out)


def _redact_sse_text_field(text: str, sensitive_values: tuple[str, ...]) -> str:
    masked = str(
        redact_sensitive_payload(text, sensitive_values, mask_sensitive_keys=False)
        if sensitive_values
        else text
    )
    return _SSE_JSON_SECRET_PAIR_RE.sub(r"\1***\4", masked)


def _redact_sse_response_fields(
    actual_resp: dict[str, Any],
    base_sensitive: tuple[str, ...],
) -> tuple[str, ...]:
    """对 SSE 响应快照（含内嵌 JSON 字符串帧、concat_text 与 text 预览）执行全链路脱敏。"""
    sse_snap = actual_resp.get("sse")
    if not isinstance(sse_snap, dict):
        return base_sensitive
    local_sens: list[str] = list(base_sensitive)
    raw_events = sse_snap.get("events")
    if isinstance(raw_events, list):
        for ev in raw_events:
            if not isinstance(ev, dict):
                continue
            raw_data = ev.get("data")
            if isinstance(raw_data, str) and raw_data.strip().startswith(("{", "[")):
                try:
                    parsed = bounded_json_loads(raw_data, max_depth=64)
                except (JsonDepthLimitError, ValueError, RecursionError):
                    continue
                _collect_sensitive_values_from_obj(parsed, local_sens)
    if "last_event_json" in sse_snap:
        _collect_sensitive_values_from_obj(sse_snap["last_event_json"], local_sens)
    if "json" in actual_resp:
        _collect_sensitive_values_from_obj(actual_resp["json"], local_sens)

    sens_tuple = tuple(dict.fromkeys(v for v in local_sens if isinstance(v, str) and v))
    redacted_sse = redact_sensitive_payload(sse_snap, sens_tuple, mask_sensitive_keys=True)
    if isinstance(redacted_sse, dict):
        events_out = redacted_sse.get("events")
        if isinstance(events_out, list):
            for ev in events_out:
                if not isinstance(ev, dict):
                    continue
                ev_data = ev.get("data")
                if isinstance(ev_data, str):
                    stripped = ev_data.strip()
                    if stripped.startswith(("{", "[")):
                        try:
                            parsed = bounded_json_loads(stripped, max_depth=64)
                            masked_obj = redact_sensitive_payload(
                                parsed, sens_tuple, mask_sensitive_keys=True
                            )
                            ev["data"] = json.dumps(masked_obj, ensure_ascii=False)
                            continue
                        except (JsonDepthLimitError, ValueError, RecursionError):
                            pass
                    ev["data"] = _redact_sse_text_field(ev_data, sens_tuple)
        if isinstance(redacted_sse.get("concat_text"), str):
            redacted_sse["concat_text"] = _redact_sse_text_field(
                redacted_sse["concat_text"], sens_tuple
            )
        actual_resp["sse"] = redacted_sse
    if isinstance(actual_resp.get("text"), str):
        actual_resp["text"] = _redact_sse_text_field(actual_resp["text"], sens_tuple)
    if actual_resp.get("json") is not None:
        actual_resp["json"] = redact_sensitive_payload(
            actual_resp["json"], sens_tuple, mask_sensitive_keys=True
        )
    return sens_tuple


def _redact_ws_response_fields(
    actual_resp: dict[str, Any],
    base_sensitive: tuple[str, ...],
) -> tuple[str, ...]:
    """对 WebSocket 响应快照（每帧 data/JSON、concat_text 与 text）执行全链路脱敏。"""

    def _redact_ws_text_field(text: str, sens: tuple[str, ...]) -> str:
        return str(redact_sensitive_payload(text, sens, mask_sensitive_keys=True))

    ws_snap = actual_resp.get("websocket")
    if not isinstance(ws_snap, dict):
        return base_sensitive
    local_sens: list[str] = list(base_sensitive)
    raw_messages = ws_snap.get("messages")
    if isinstance(raw_messages, list):
        for msg in raw_messages:
            if not isinstance(msg, dict):
                continue
            raw_data = msg.get("data")
            if isinstance(raw_data, str) and raw_data.strip().startswith(("{", "[")):
                try:
                    parsed = bounded_json_loads(raw_data, max_depth=64)
                except (JsonDepthLimitError, ValueError, RecursionError):
                    continue
                _collect_sensitive_values_from_obj(parsed, local_sens)
            msg_json = msg.get("json")
            if msg_json is not None:
                _collect_sensitive_values_from_obj(msg_json, local_sens)
    if "last_json" in ws_snap:
        _collect_sensitive_values_from_obj(ws_snap["last_json"], local_sens)
    if "json" in actual_resp:
        _collect_sensitive_values_from_obj(actual_resp["json"], local_sens)

    sens_tuple = tuple(dict.fromkeys(v for v in local_sens if isinstance(v, str) and v))
    redacted_ws = redact_sensitive_payload(ws_snap, sens_tuple, mask_sensitive_keys=True)
    if isinstance(redacted_ws, dict):
        messages_out = redacted_ws.get("messages")
        if isinstance(messages_out, list):
            for msg in messages_out:
                if not isinstance(msg, dict):
                    continue
                msg_data = msg.get("data")
                if isinstance(msg_data, str):
                    stripped = msg_data.strip()
                    if stripped.startswith(("{", "[")):
                        try:
                            parsed = bounded_json_loads(stripped, max_depth=64)
                            masked_obj = redact_sensitive_payload(
                                parsed, sens_tuple, mask_sensitive_keys=True
                            )
                            msg["data"] = json.dumps(masked_obj, ensure_ascii=False)
                            continue
                        except (JsonDepthLimitError, ValueError, RecursionError):
                            pass
                    msg["data"] = _redact_ws_text_field(msg_data, sens_tuple)
                if msg.get("json") is not None:
                    msg["json"] = redact_sensitive_payload(
                        msg["json"], sens_tuple, mask_sensitive_keys=True
                    )
        if isinstance(redacted_ws.get("concat_text"), str):
            redacted_ws["concat_text"] = _redact_ws_text_field(
                redacted_ws["concat_text"], sens_tuple
            )
        if redacted_ws.get("last_json") is not None:
            redacted_ws["last_json"] = redact_sensitive_payload(
                redacted_ws["last_json"], sens_tuple, mask_sensitive_keys=True
            )
        actual_resp["websocket"] = redacted_ws
    if isinstance(actual_resp.get("text"), str):
        actual_resp["text"] = _redact_ws_text_field(actual_resp["text"], sens_tuple)
    if actual_resp.get("json") is not None:
        actual_resp["json"] = redact_sensitive_payload(
            actual_resp["json"], sens_tuple, mask_sensitive_keys=True
        )
    return sens_tuple


def _bound_ws_snapshot(
    raw_ws: Any,
    *,
    fallback_text: str,
) -> dict[str, Any] | None:
    """限制落库 WebSocket 快照至 50 帧、单帧 2048 字符与聚合 16384 字符。"""
    if not isinstance(raw_ws, dict):
        return None
    truncated = bool(raw_ws.get("truncated", False))
    messages_out: list[dict[str, Any]] = []
    ws_json_bytes_used = 0
    raw_messages = raw_ws.get("messages")
    if isinstance(raw_messages, list):
        if len(raw_messages) > _MAX_WS_STORED_MESSAGES:
            truncated = True
        for msg in raw_messages[:_MAX_WS_STORED_MESSAGES]:
            if not isinstance(msg, dict):
                continue
            item = dict(msg)
            msg_data = item.get("data")
            if isinstance(msg_data, str) and len(msg_data) > _MAX_WS_MESSAGE_SNAPSHOT_CHARS:
                item["data"] = msg_data[:_MAX_WS_MESSAGE_SNAPSHOT_CHARS]
                truncated = True
            if item.get("json") is not None:
                remaining_json = max(
                    0,
                    _MAX_STREAM_EVENTS_JSON_TOTAL_BYTES - ws_json_bytes_used,
                )
                bounded_json, used_json_bytes, json_truncated = (
                    _bound_stream_frame_json(
                        item["json"],
                        str(msg_data or ""),
                        max_bytes=_MAX_STREAM_FRAME_JSON_BYTES,
                        remaining_bytes=remaining_json,
                    )
                )
                item["json"] = bounded_json
                ws_json_bytes_used += used_json_bytes
                if json_truncated:
                    item["json_truncated"] = True
                    truncated = True
            messages_out.append(item)
    raw_concat = raw_ws.get("concat_text")
    concat_text = str(raw_concat) if raw_concat is not None else fallback_text
    if len(concat_text) > _MAX_WS_CONCAT_SNAPSHOT_CHARS:
        concat_text = concat_text[:_MAX_WS_CONCAT_SNAPSHOT_CHARS]
        truncated = True
    raw_count = raw_ws.get("message_count")
    message_count = (
        int(raw_count)
        if isinstance(raw_count, int) and not isinstance(raw_count, bool)
        else len(messages_out)
    )
    raw_close = raw_ws.get("close_code")
    close_code = (
        int(raw_close)
        if isinstance(raw_close, int) and not isinstance(raw_close, bool)
        else 1000
    )
    bounded_last_json, _last_json_bytes, last_json_truncated = (
        _bound_stream_frame_json(
            raw_ws.get("last_json"),
            concat_text,
            max_bytes=_MAX_STREAM_LAST_JSON_BYTES,
            remaining_bytes=_MAX_STREAM_LAST_JSON_BYTES,
        )
    )
    if last_json_truncated:
        truncated = True
    snapshot: dict[str, Any] = {
        "url": str(raw_ws.get("url") or ""),
        "subprotocol": raw_ws.get("subprotocol"),
        "close_code": close_code,
        "message_count": message_count,
        "truncated": truncated,
        "messages": messages_out,
        "concat_text": concat_text,
        "last_json": bounded_last_json,
    }
    ttfb_ms = raw_ws.get("ttfb_ms")
    if isinstance(ttfb_ms, (int, float)) and not isinstance(ttfb_ms, bool):
        snapshot["ttfb_ms"] = int(ttfb_ms)
    return snapshot


def _truncate_utf8(text: str, max_bytes: int) -> str:
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


def _truncated_persisted_field(
    value: Any,
    *,
    serialized_text: str,
    approx_bytes: int | None,
    max_bytes: int,
) -> Any:
    """构造不超过 max_bytes 的截断摘要，避免单条断言字段膨胀。"""
    preview = serialized_text[:1024]
    summary: dict[str, Any] = {
        "_truncated": True,
        "type": type(value).__name__,
        "approx_bytes": approx_bytes,
        "preview": preview,
    }
    while _serialized_json_bytes(summary) > max_bytes:
        if not preview:
            summary["type"] = str(summary["type"])[:16]
            summary.pop("approx_bytes", None)
            break
        preview = preview[: max(0, len(preview) // 2)]
        summary["preview"] = preview
    return summary


def _serialized_json_bytes(value: Any) -> int:
    try:
        return len(json.dumps(value, ensure_ascii=False, default=str).encode("utf-8"))
    except (TypeError, ValueError, RecursionError):
        return 1 << 30


def _compact_persisted_assertion_field(value: Any, *, max_bytes: int) -> Any:
    """将断言 actual/expected 压缩到字节上限内；小值保持原样兼容既有测试。"""
    if (
        isinstance(value, dict)
        and value.get("_truncated") is True
        and isinstance(value.get("preview"), str)
    ):
        compressed = dict(value)
        preview = str(compressed["preview"])
        while _serialized_json_bytes(compressed) > max_bytes and preview:
            preview = preview[: max(0, len(preview) // 2)]
            compressed["preview"] = preview
        if _serialized_json_bytes(compressed) <= max_bytes:
            return compressed
    try:
        serialized = json.dumps(value, ensure_ascii=False, default=str)
    except (TypeError, ValueError, RecursionError):
        try:
            fallback = str(value)
        except RecursionError:
            fallback = f"<unserializable {type(value).__name__}>"
        return _truncated_persisted_field(
            value,
            serialized_text=fallback,
            approx_bytes=None,
            max_bytes=max_bytes,
        )
    encoded_len = len(serialized.encode("utf-8"))
    if encoded_len <= max_bytes:
        return value
    return _truncated_persisted_field(
        value,
        serialized_text=serialized,
        approx_bytes=encoded_len,
        max_bytes=max_bytes,
    )


def _bound_persisted_assertion_results(
    results: list[dict[str, Any]],
    *,
    max_total_bytes: int = _MAX_PERSISTED_ASSERTION_TOTAL_BYTES,
    max_field_bytes: int = _MAX_PERSISTED_ASSERTION_FIELD_BYTES,
) -> list[dict[str, Any]]:
    """双重裁剪持久化断言结果：单字段摘要上限 + 总序列化体积上限。"""

    def _size(items: Any) -> int:
        return _serialized_json_bytes(items)

    staged: list[dict[str, Any]] = []
    for item in results:
        if not isinstance(item, dict):
            staged.append(item)
            continue
        row = dict(item)
        for field in ("actual", "expected"):
            if field in row:
                row[field] = _compact_persisted_assertion_field(
                    row[field], max_bytes=max_field_bytes
                )
        if isinstance(row.get("error"), str):
            row["error"] = _truncate_utf8(row["error"], max_field_bytes)
        if isinstance(row.get("target"), str):
            row["target"] = _truncate_utf8(row["target"], max_field_bytes)
        staged.append(row)
    if _size(staged) <= max_total_bytes:
        return staged

    compact: list[dict[str, Any]] = []
    for item in staged:
        if not isinstance(item, dict):
            compact.append(item)
            continue
        row = dict(item)
        for field in ("actual", "expected"):
            if field in row:
                row[field] = _compact_persisted_assertion_field(
                    row[field], max_bytes=512
                )
        if isinstance(row.get("error"), str):
            row["error"] = _truncate_utf8(row["error"], 512)
        if isinstance(row.get("target"), str):
            row["target"] = _truncate_utf8(row["target"], 512)
        compact.append(row)
    if _size(compact) <= max_total_bytes:
        return compact

    minimal: list[dict[str, Any]] = []
    for item in compact:
        if not isinstance(item, dict):
            minimal.append(
                {
                    "type": type(item).__name__,
                    "target": None,
                    "passed": False,
                    "error": _truncate_utf8(str(item), 256),
                }
            )
            continue
        minimal_row: dict[str, Any] = {
            "type": item.get("type"),
            "target": item.get("target"),
            "passed": item.get("passed"),
            "error": item.get("error"),
        }
        if "expected" in item:
            minimal_row["expected"] = _compact_persisted_assertion_field(
                item["expected"], max_bytes=256
            )
        if "actual" in item:
            minimal_row["actual"] = _compact_persisted_assertion_field(
                item["actual"], max_bytes=256
            )
        minimal.append(minimal_row)
    if _size(minimal) <= max_total_bytes:
        return minimal

    kept: list[dict[str, Any]] = []
    total_count = len(minimal)
    for row in minimal:
        narrow: dict[str, Any] = {
            "type": str(row.get("type") or "")[:64],
            "target": str(row.get("target") or "")[:128],
            "passed": bool(row.get("passed")),
            "error": (
                str(row.get("error"))[:256] if row.get("error") is not None else None
            ),
        }
        omitted = total_count - len(kept) - 1
        candidate = [*kept, narrow]
        if omitted > 0:
            candidate.append(
                {
                    "type": "assertion_results",
                    "target": "truncated",
                    "expected": None,
                    "actual": f"{omitted} assertion result(s) omitted",
                    "passed": True,
                    "error": None,
                }
            )
        if _size(candidate) > max_total_bytes:
            break
        kept.append(narrow)
    omitted = total_count - len(kept)
    if omitted > 0:
        kept.append(
            {
                "type": "assertion_results",
                "target": "truncated",
                "expected": None,
                "actual": f"{omitted} assertion result(s) omitted",
                "passed": True,
                "error": None,
            }
        )
    if _size(kept) > max_total_bytes:
        return [
            {
                "type": "assertion_results",
                "target": "truncated",
                "expected": None,
                "actual": f"{total_count} assertion result(s) omitted",
                "passed": True,
                "error": None,
            }
        ]
    return kept


def _finalize_case_outcome(
    assertion_results: list[dict[str, Any]],
    unresolved_vars: list[str],
    extra_errors: list[str] | None = None,
) -> tuple[bool, str | None]:
    """聚合断言结果、未解析占位符与渲染/提取错误，得出最终通过状态与错误信息。"""
    failed_messages = [
        str(item["error"])
        for item in assertion_results
        if not item.get("passed") and item.get("error")
    ]
    all_passed = all(bool(item.get("passed")) for item in assertion_results)
    if unresolved_vars:
        all_passed = False
        failed_messages.append(
            f"Unresolved template variable(s): {', '.join(unresolved_vars)}"
        )
    for err in extra_errors or []:
        if err:
            all_passed = False
            failed_messages.append(err)
    return all_passed, "; ".join(failed_messages) if failed_messages else None


def _make_skipped_result(
    case_payload: dict[str, Any],
    *,
    reason: str,
    case_name_override: str | None = None,
    dataset_row_index: int | None = None,
    coverage_points: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "case_id": case_payload.get("case_id"),
        "case_name": case_name_override or str(case_payload.get("name", "")),
        "status": "skipped",
        "duration_ms": 0,
        "actual_request": {},
        "actual_response": {},
        "assertion_results": [],
        "coverage_points": list(coverage_points or case_payload.get("coverage_points") or []),
        "attempts": 0,
        "dataset_row_index": dataset_row_index,
        "error_msg": reason,
    }


def _resolve_var_path(merged_vars: dict[str, Any], raw_expr: str) -> tuple[bool, Any]:
    """支持扁平变量名与 dot 路径（如 'data.items'）直接查找。"""
    key = raw_expr.strip()
    if key in merged_vars:
        return True, merged_vars[key]
    if "." in key:
        curr: Any = merged_vars
        for part in key.split("."):
            if isinstance(curr, dict) and part in curr:
                curr = curr[part]
            else:
                return False, None
        return True, curr
    return False, None


def _evaluate_skip_if(
    skip_if: dict[str, Any] | None,
    context_vars: dict[str, Any],
    global_vars: dict[str, Any],
) -> str | None:
    """在发包前求值声明式 skip_if 条件，命中时返回跳过原因，否则返回 None。"""
    if not isinstance(skip_if, dict) or not skip_if.get("left"):
        return None
    merged_vars = {**global_vars, **context_vars}
    raw_left = str(skip_if.get("left") or "").strip()
    op = str(skip_if.get("operator") or "eq").strip().lower()
    raw_right = skip_if.get("right", "")
    reason = str(skip_if.get("reason") or "").strip()

    if "{{" not in raw_left:
        found, direct_val = _resolve_var_path(merged_vars, raw_left)
        left_val: Any = direct_val if found else None
    else:
        left_val = render_template(raw_left, context_vars=context_vars, global_vars=global_vars)
        if isinstance(left_val, str) and find_unresolved_placeholders(left_val):
            left_val = None

    right_val = render_template(raw_right, context_vars=context_vars, global_vars=global_vars)

    def _is_empty(val: Any) -> bool:
        if val is None:
            return True
        if isinstance(val, str):
            return val.strip() == ""
        if isinstance(val, (list, dict, set, tuple)):
            return len(val) == 0
        return False

    matched = False
    if op == "empty":
        matched = _is_empty(left_val)
    elif op == "not_empty":
        matched = not _is_empty(left_val)
    elif op == "eq":
        matched = (
            left_val == right_val
            if type(left_val) is type(right_val)
            else str(left_val) == str(right_val)
        )
    elif op == "ne":
        matched = not (
            left_val == right_val
            if type(left_val) is type(right_val)
            else str(left_val) == str(right_val)
        )
    elif op == "contains":
        if isinstance(left_val, (list, tuple, set)):
            matched = right_val in left_val
        elif isinstance(left_val, dict):
            matched = str(right_val) in left_val
        elif left_val is not None:
            matched = str(right_val) in str(left_val)
    elif op == "not_contains":
        if isinstance(left_val, (list, tuple, set)):
            matched = right_val not in left_val
        elif isinstance(left_val, dict):
            matched = str(right_val) not in left_val
        else:
            matched = left_val is None or str(right_val) not in str(left_val)

    if matched:
        return reason or f"Skipped by skip_if ({raw_left} {op})"
    return None


def _build_debug_extracted_preview(
    step_extracted: dict[str, Any],
    extract_rules: list[dict[str, Any]],
    *,
    snap_sensitive: tuple[str, ...],
    secret_keys: frozenset[str] = frozenset(),
    auth_export_var: str = "",
    auth_export_vars: frozenset[str] = frozenset(),
) -> dict[str, dict[str, Any]]:
    """为单用例调试生成严格脱敏后的提取变量预览（仅包含本步提取变量，禁止混入环境变量）。"""
    if not step_extracted:
        return {}
    rule_sensitive_map: dict[str, bool] = {}
    rule_source_map: dict[str, str] = {}
    for rule in extract_rules:
        if not isinstance(rule, dict):
            continue
        vname = str(rule.get("var_name") or "").strip()
        if not vname:
            continue
        # 同名规则 sensitive 标记按 OR 合并，防止后续非敏感规则覆盖
        rule_sensitive_map[vname] = rule_sensitive_map.get(vname, False) or bool(
            rule.get("sensitive", False)
        )
        rule_source_map[vname] = str(rule.get("source") or "json")

    previews: dict[str, dict[str, Any]] = {}
    for idx, (var_name, raw_val) in enumerate(step_extracted.items()):
        if idx >= _DEBUG_MAX_EXTRACTED_VARS:
            break
        raw_str = "" if raw_val is None else str(raw_val)
        src = rule_source_map.get(var_name, "json")
        force_mask = (
            rule_sensitive_map.get(var_name, False)
            or _is_sensitive_key_name(var_name)
            or var_name in secret_keys
            or (bool(auth_export_var) and var_name == auth_export_var)
            or var_name in auth_export_vars
        )
        if force_mask:
            previews[var_name] = {
                "value": "***",
                "masked": True,
                "source": src,
                "length": len(raw_str),
            }
            continue

        redacted = redact_sensitive_payload(
            raw_val,
            snap_sensitive,
            mask_sensitive_keys=True,
        )
        was_masked = redacted != raw_val
        if isinstance(redacted, str):
            preview_val: Any = (
                redacted
                if len(redacted) <= _DEBUG_MAX_EXTRACTED_PREVIEW_CHARS
                else f"{redacted[:_DEBUG_MAX_EXTRACTED_PREVIEW_CHARS - 3]}..."
            )
        elif isinstance(redacted, (int, float, bool)) or redacted is None:
            preview_val = redacted
        else:
            try:
                encoded = json.dumps(redacted, ensure_ascii=False)
                if len(encoded) <= _DEBUG_MAX_EXTRACTED_PREVIEW_CHARS:
                    preview_val = redacted
                else:
                    preview_val = f"{encoded[:_DEBUG_MAX_EXTRACTED_PREVIEW_CHARS - 3]}..."
            except (TypeError, ValueError):
                fallback = str(redacted)
                preview_val = (
                    fallback
                    if len(fallback) <= _DEBUG_MAX_EXTRACTED_PREVIEW_CHARS
                    else f"{fallback[:_DEBUG_MAX_EXTRACTED_PREVIEW_CHARS - 3]}..."
                )
        previews[var_name] = {
            "value": preview_val,
            "masked": was_masked,
            "source": src,
            "length": len(raw_str),
        }
    return previews


async def _default_load_runner(
    base_url: str,
    raw_request: dict[str, Any],
    effective_context: dict[str, Any],
    global_vars: dict[str, Any],
    load_profile: dict[str, Any],
    *,
    allow_private_networks: bool = True,
    allowed_target_hosts: tuple[str, ...] = (),
    max_response_bytes: int = _DEFAULT_MAX_RESPONSE_BYTES,
    verify_tls: bool = True,
    service_urls: dict[str, Any] | None = None,
    rendered_default_headers: dict[str, str] | None = None,
    auth_header: tuple[str, str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], httpx.Response | None, int]:
    return await run_concurrent_load(
        base_url,
        raw_request,
        effective_context,
        global_vars,
        load_profile,
        async_client_factory=create_ssrf_safe_async_httpx_client,
        disable_cookie_persistence_fn=_disable_cookie_persistence,
        prepare_request_kwargs_fn=_prepare_request_kwargs,
        async_send_bounded_request_fn=_async_send_bounded_request,
        allow_private_networks=allow_private_networks,
        allowed_target_hosts=allowed_target_hosts,
        max_response_bytes=max_response_bytes,
        verify_tls=verify_tls,
        service_urls=service_urls,
        rendered_default_headers=rendered_default_headers,
        auth_header=auth_header,
    )


def _make_case_error_result(
    err_msg: str,
    *,
    case_id: Any,
    case_name: str,
    case_payload: dict[str, Any],
    dataset_row_index: int | None,
    mask_request_headers: bool,
    snapshot_sensitive: Callable[[], tuple[str, ...]],
    duration_ms: int = 0,
    actual_req: dict[str, Any] | None = None,
    actual_resp: dict[str, Any] | None = None,
    attempts: int = 1,
    cov_points: list[str] | None = None,
    mask_keys: bool = False,
) -> dict[str, Any]:
    """构建并脱敏 error 结果快照，供核心请求各失败分支复用。"""
    snap_sens = snapshot_sensitive()
    safe_req = (
        sanitize_request_snapshot(
            actual_req, mask_headers=mask_request_headers, sensitive_values=snap_sens
        )
        if actual_req is not None
        else {}
    )
    safe_resp = (
        redact_sensitive_payload(actual_resp, snap_sens)
        if snap_sens and actual_resp
        else (actual_resp or {})
    )
    safe_err = (
        redact_sensitive_payload(err_msg, snap_sens, mask_sensitive_keys=mask_keys)
        if (snap_sens or mask_keys)
        else err_msg
    )
    return {
        "case_id": case_id,
        "case_name": case_name,
        "status": "error",
        "duration_ms": duration_ms,
        "actual_request": safe_req,
        "actual_response": safe_resp,
        "assertion_results": [],
        "coverage_points": (
            cov_points
            if cov_points is not None
            else list(case_payload.get("coverage_points") or [])
        ),
        "attempts": attempts,
        "dataset_row_index": dataset_row_index,
        "error_msg": str(safe_err),
    }


def _run_case_load_profile(
    *,
    base_url: str,
    raw_request: dict[str, Any],
    effective_context: dict[str, Any],
    effective_global_vars: dict[str, Any],
    load_profile: dict[str, Any],
    allow_private_networks: bool,
    allowed_target_hosts: tuple[str, ...],
    max_response_bytes: int,
    verify_tls: bool,
    service_urls: dict[str, Any] | None,
    rendered_default_headers: dict[str, str],
    active_load_runner: Callable[..., Any],
    is_named_profile: bool,
    auth_manager: _EnvAuthManager | None,
    active_auth_header: tuple[str, str] | None,
) -> tuple[dict[str, Any], dict[str, Any], httpx.Response | None, int]:
    """执行 load_profile 压测分支，按命名档位与鉴权端点规则决定是否注入认证头。"""
    lp_auth_header = (
        None
        if (
            not is_named_profile
            and auth_manager is not None
            and auth_manager.is_auth_endpoint_request(
                raw_request,
                context_vars=effective_context,
                global_vars=effective_global_vars,
            )
        )
        else active_auth_header
    )
    result: tuple[dict[str, Any], dict[str, Any], httpx.Response | None, int] = asyncio.run(
        active_load_runner(
            base_url,
            raw_request,
            effective_context,
            effective_global_vars,
            load_profile,
            allow_private_networks=allow_private_networks,
            allowed_target_hosts=allowed_target_hosts,
            max_response_bytes=max_response_bytes,
            verify_tls=verify_tls,
            service_urls=service_urls,
            rendered_default_headers=rendered_default_headers,
            auth_header=lp_auth_header,
        )
    )
    return result


def _build_case_response_result(
    *,
    resp_obj: httpx.Response | None,
    actual_req: dict[str, Any],
    duration_ms: int,
    unresolved: list[str],
    attempts: int,
    cov_points: list[str],
    case_id: Any,
    case_name: str,
    case_payload: dict[str, Any],
    assertions: list[dict[str, Any]],
    extract_rules: list[dict[str, Any]],
    endpoint_response_schema: Any,
    extract_context_vars: dict[str, Any],
    effective_context: dict[str, Any],
    effective_global_vars: dict[str, Any],
    data_sources: dict[str, Any] | None,
    data_checks_fn: Callable[..., Any],
    snapshot_sensitive: Callable[[], tuple[str, ...]],
    record_sensitive: Callable[[list[str]], None],
    mask_request_headers: bool,
    dataset_row_index: int | None,
    allow_private_networks: bool,
    allowed_target_hosts: tuple[str, ...],
    include_extracted_vars: bool,
    secret_keys: frozenset[str],
    auth_export_var: str,
    auth_export_vars: frozenset[str],
    pre_var_computed_meta: dict[str, dict[str, Any]],
    post_var_runtime: dict[str, Any] | None = None,
    base_errors: list[str] | None = None,
    load_metrics: dict[str, Any] | None = None,
    extra_resp_fields: dict[str, Any] | None = None,
    repeat_statuses_val: list[int] | None = None,
    repeat_json_val: list[Any] | None = None,
    sse_runtime: dict[str, Any] | None = None,
    ws_result: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """汇总响应快照、断言与 data_checks 结果，生成全链路脱敏后的单用例结果。"""
    resp_json: Any = None
    resp_headers: dict[str, str] = {}
    resp_cookies: dict[str, str] = {}
    resp_status = 0
    resp_text_full = ""
    resp_bytes_raw = b""
    resp_sha256: str | None = None
    resp_byte_len: int | None = None
    ws_runtime: dict[str, Any] | None = None
    ws_assert_metrics: dict[str, Any] | None = None
    ws_concat_for_extract: str | None = None
    if ws_result is not None:
        raw_ws_snap = ws_result.get("websocket")
        raw_ws_dict = raw_ws_snap if isinstance(raw_ws_snap, dict) else {}
        ws_assert_metrics = dict(raw_ws_dict)
        raw_concat = raw_ws_dict.get("concat_text")
        raw_text_field = ws_result.get("text")
        ws_concat_for_extract = (
            str(raw_concat)
            if raw_concat is not None
            else (str(raw_text_field) if raw_text_field is not None else "")
        )
        ws_runtime = _bound_ws_snapshot(
            raw_ws_snap,
            fallback_text=(
                str(raw_text_field) if raw_text_field is not None else ""
            ),
        )
        if ws_runtime is None:
            ws_runtime = {
                "url": "",
                "subprotocol": None,
                "close_code": 1000,
                "message_count": 0,
                "truncated": False,
                "messages": [],
                "concat_text": str(raw_text_field or ""),
                "last_json": ws_result.get("json"),
            }
        raw_ttfb = ws_result.get("ttfb_ms")
        if (
            isinstance(raw_ttfb, (int, float))
            and not isinstance(raw_ttfb, bool)
            and "ttfb_ms" not in ws_runtime
        ):
            ws_runtime["ttfb_ms"] = int(raw_ttfb)
            ws_assert_metrics["ttfb_ms"] = int(raw_ttfb)
        raw_status = ws_result.get("status_code")
        resp_status = (
            int(raw_status)
            if isinstance(raw_status, (int, float)) and not isinstance(raw_status, bool)
            else 0
        )
        raw_headers = ws_result.get("headers")
        if isinstance(raw_headers, dict):
            resp_headers = {str(k): str(v) for k, v in raw_headers.items()}
        resp_json = ws_result.get("json")
        resp_text_full = str(ws_result.get("text") or "")
        resp_bytes_raw = resp_text_full.encode("utf-8")
        resp_byte_len = len(resp_bytes_raw)
        resp_sha256 = hashlib.sha256(resp_bytes_raw).hexdigest()
    elif resp_obj is not None:
        resp_status = (
            int(load_metrics.get("dominant_status") or resp_obj.status_code)
            if load_metrics is not None
            else resp_obj.status_code
        )
        resp_headers = dict(resp_obj.headers)
        resp_cookies = _parse_response_cookies(resp_obj)
        resp_bytes_raw = resp_obj.content
        resp_byte_len = len(resp_bytes_raw)
        resp_sha256 = hashlib.sha256(resp_bytes_raw).hexdigest()
        resp_text_full = resp_obj.text
        if (
            sse_runtime is not None
            and 200 <= resp_status < 300
            and sse_runtime.get("last_event_json") is not None
        ):
            resp_json = sse_runtime["last_event_json"]
        else:
            try:
                resp_json = (
                    bounded_json_loads(resp_text_full, max_depth=64)
                    if resp_text_full
                    else None
                )
            except (JsonDepthLimitError, ValueError, RecursionError):
                resp_json = None

    post_var_computed_meta: dict[str, dict[str, Any]] = {}
    post_var_err: str | None = None
    if case_payload.get("post_vars"):
        post_runtime = post_var_runtime if isinstance(post_var_runtime, dict) else {}
        post_var_computed_meta, post_var_err = evaluate_post_vars(
            case_payload.get("post_vars"),
            env_pre_var_presets=post_runtime.get("pre_var_presets"),
            env_helper_hooks=post_runtime.get("helper_hooks"),
            context_vars=effective_context,
            global_vars=effective_global_vars,
            response_status=resp_status,
            response_text=resp_text_full,
            response_headers=resp_headers,
            sensitive_snapshot_fn=snapshot_sensitive,
            record_sensitive_fn=record_sensitive,
            allow_private_networks=allow_private_networks,
            allowed_target_hosts=allowed_target_hosts,
            default_verify_tls=bool(post_runtime.get("verify_tls", True)),
            sync_client_factory=(
                post_runtime.get("sync_client_factory")
                or create_ssrf_safe_httpx_client
            ),
            secret_keys=secret_keys,
        )
        if post_var_err is None:
            for pv_name, pv_info in post_var_computed_meta.items():
                if pv_name in effective_context:
                    extract_context_vars[pv_name] = effective_context[pv_name]
                else:
                    extract_context_vars[pv_name] = pv_info.get("value")

    extraction_errors: list[str] = []
    local_sens: list[str] = []
    extracted = extract_variables(
        resp_json,
        extract_rules,
        extract_context_vars,
        response_headers=resp_headers,
        response_cookies=resp_cookies,
        response_text=resp_text_full,
        response_bytes=resp_bytes_raw,
        response_sha256=resp_sha256,
        response_byte_length=resp_byte_len,
        sse_concat_text=(
            str(sse_runtime.get("full_concat_text") or "")
            if sse_runtime is not None
            else None
        ),
        extraction_errors=extraction_errors,
        sensitive_values=local_sens,
        ws_concat_text=ws_concat_for_extract,
    )
    record_sensitive(local_sens)

    persisted_json = (
        _bound_persisted_json(
            resp_json,
            resp_text_full,
            max_bytes=_MAX_STREAM_LAST_JSON_BYTES,
        )
        if (ws_result is not None or sse_runtime is not None)
        else _bound_persisted_json(resp_json, resp_text_full)
    )
    actual_resp: dict[str, Any] = {
        "status_code": resp_status,
        "headers": sanitize_response_headers_snapshot(
            resp_headers, mask_headers=mask_request_headers
        ),
        "json": persisted_json,
        "text": resp_text_full[:_MAX_TEXT_PREVIEW],
        "duration_ms": duration_ms,
    }
    if load_metrics is not None:
        actual_resp["load_metrics"] = load_metrics
    if sse_runtime is not None and isinstance(sse_runtime.get("snapshot"), dict):
        actual_resp["sse"] = sse_runtime["snapshot"]
    if ws_runtime is not None:
        actual_resp["websocket"] = ws_runtime
        if "ttfb_ms" in ws_runtime:
            actual_resp["ttfb_ms"] = ws_runtime["ttfb_ms"]
    if resp_byte_len is not None:
        actual_resp["byte_length"] = resp_byte_len
    if resp_sha256 is not None:
        actual_resp["sha256"] = resp_sha256
    if extra_resp_fields:
        actual_resp.update(extra_resp_fields)

    assert_results: list[dict[str, Any]] = evaluate_assertions(
        assertions,
        status_code=resp_status,
        response_json=resp_json,
        duration_ms=duration_ms,
        response_headers=resp_headers,
        response_text=resp_text_full,
        response_byte_length=resp_byte_len,
        response_sha256=resp_sha256,
        endpoint_response_schema=(
            endpoint_response_schema if isinstance(endpoint_response_schema, dict) else None
        ),
        context_vars=effective_context,
        global_vars=effective_global_vars,
        load_metrics=load_metrics,
        repeat_statuses=repeat_statuses_val,
        repeat_responses_json=repeat_json_val,
        sse_metrics=sse_runtime,
        ws_metrics=ws_assert_metrics,
    )
    extra_errs: list[str] = [*(base_errors or ()), *extraction_errors]
    if post_var_err is not None:
        extra_errs.append(post_var_err)
    data_check_rules = list(case_payload.get("data_checks") or [])
    dc_runtime = _DATA_CHECK_RUNTIME_VAR.get() or {}
    if data_check_rules and dc_runtime.get("enabled", True):
        dc_extracted_vars: dict[str, Any] = {}
        dc_local_sens: list[str] = []
        dc_assertions, dc_errs = data_checks_fn(
            data_check_rules,
            data_sources,
            context_vars=effective_context,
            global_vars=effective_global_vars,
            sensitive_values=snapshot_sensitive(),
            allow_private_networks=allow_private_networks,
            allowed_target_hosts=allowed_target_hosts,
            sqlite_root=str(dc_runtime.get("sqlite_root") or ""),
            platform_db_path=dc_runtime.get("platform_db_path"),
            platform_redis_url=dc_runtime.get("platform_redis_url"),
            extracted_out=dc_extracted_vars,
            sensitive_out=dc_local_sens,
        )
        # 回写共享上下文与全局脱敏集，保证下游用例可引用 data_checks 提取变量且敏感列不泄露
        if dc_extracted_vars:
            extract_context_vars.update(dc_extracted_vars)
            extracted.update(dc_extracted_vars)
        if dc_local_sens:
            record_sensitive(dc_local_sens)
        assert_results.extend(dc_assertions)
        extra_errs.extend(dc_errs)

    all_passed, error_msg = _finalize_case_outcome(
        assert_results, unresolved, extra_errors=extra_errs
    )
    snap_sens = snapshot_sensitive()
    if "sse" in actual_resp:
        # SSE 事件样本快照、内嵌 JSON 帧、聚合文本与 text 预览强制全链路脱敏
        snap_sens = _redact_sse_response_fields(actual_resp, snap_sens)
    if "websocket" in actual_resp:
        # WebSocket 帧 data/内嵌 JSON、concat_text 与 text 预览强制全链路脱敏
        snap_sens = _redact_ws_response_fields(actual_resp, snap_sens)
    result: dict[str, Any] = {
        "case_id": case_id,
        "case_name": case_name,
        "status": "passed" if all_passed else "failed",
        "duration_ms": duration_ms,
        "actual_request": sanitize_request_snapshot(
            actual_req, mask_headers=mask_request_headers, sensitive_values=snap_sens
        ),
        "actual_response": (
            redact_sensitive_payload(actual_resp, snap_sens) if snap_sens else actual_resp
        ),
        "assertion_results": _bound_persisted_assertion_results(
            redact_sensitive_payload(assert_results, snap_sens)
            if snap_sens
            else assert_results
        ),
        "coverage_points": cov_points,
        "attempts": attempts,
        "dataset_row_index": dataset_row_index,
        "error_msg": (
            redact_sensitive_payload(error_msg, snap_sens)
            if snap_sens and error_msg is not None
            else error_msg
        ),
    }
    if include_extracted_vars:
        preview_values: dict[str, Any] = {}
        preview_extract_rules: list[dict[str, Any]] = []
        for pv_name, pv_info in pre_var_computed_meta.items():
            preview_values[pv_name] = pv_info.get("value")
            preview_extract_rules.append(
                {
                    "var_name": pv_name,
                    "source": str(pv_info.get("source") or "pre_var"),
                    "sensitive": bool(pv_info.get("sensitive", False)),
                }
            )
        for pv_name, pv_info in post_var_computed_meta.items():
            preview_values[pv_name] = pv_info.get("value")
            preview_extract_rules.append(
                {
                    "var_name": pv_name,
                    "source": str(pv_info.get("source") or "post_var"),
                    "sensitive": bool(pv_info.get("sensitive", False)),
                }
            )
        preview_values.update(extracted)
        preview_extract_rules.extend(extract_rules)
        for dc_rule in data_check_rules:
            if not isinstance(dc_rule, dict):
                continue
            for dc_ext in dc_rule.get("extract") or []:
                if isinstance(dc_ext, dict):
                    preview_extract_rules.append({**dc_ext, "source": "data_check"})
        result["extracted_vars"] = _build_debug_extracted_preview(
            preview_values,
            preview_extract_rules,
            snap_sensitive=snap_sens,
            secret_keys=secret_keys,
            auth_export_var=auth_export_var,
            auth_export_vars=auth_export_vars,
        )
    return result
