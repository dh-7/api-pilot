"""只读代码仓库业务上下文聚合器：汇总项目级与端点级 `DomainContextSpec` 并强制脱敏/预算裁剪。"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

from api_pilot.context_sync.generic_scanner import scan_generic_repository
from api_pilot.context_sync.python_ast_scanner import (
    normalize_route_path,
    scan_python_repository,
)
from api_pilot.core.sec.redact import _redact_inline_secret_text
from api_pilot.schemas.domain_context import (
    DOMAIN_CONTEXT_MAX_TOTAL_CHARS,
    DomainContextSpec,
)

_BUSINESS_RULE_MAX_ITEMS = 40
_BUSINESS_RULE_MAX_CHARS = 400
_STATE_MACHINE_MAX_ITEMS = 10
_STATE_MAX_ITEMS = 20
_STATE_MAX_CHARS = 60
_TRANSITION_MAX_ITEMS = 30
_TRANSITION_MAX_CHARS = 200
_ERROR_CODE_MAX_ITEMS = 40
_ERROR_CODE_MAX_CHARS = 64
_ERROR_MEANING_MAX_CHARS = 200
_ERROR_WHEN_MAX_CHARS = 250
_ROLE_MAX_ITEMS = 30
_ROLE_MAX_CHARS = 300
_CODE_SUMMARY_MAX_CHARS = 4000
_NOTES_MAX_CHARS = 500


def _redact_inline_text(value: str) -> str:
    """脱敏整段文本及斜杠分段，覆盖路径段内 `key=value` 形式的内联凭据。"""
    redacted = _redact_inline_secret_text(value)
    if "/" not in redacted:
        return redacted
    return "/".join(_redact_inline_secret_text(part) for part in redacted.split("/"))


def _redact_text(value: Any) -> str:
    text = str(value if value is not None else "")
    return _redact_inline_text(text).strip()


def _clip_text(value: Any, max_chars: int) -> str:
    redacted = _redact_text(value)
    if len(redacted) <= max_chars:
        return redacted
    if max_chars <= 1:
        return redacted[:max_chars]
    return f"{redacted[: max_chars - 1].rstrip()}…"


def _dedupe_clipped(values: Iterable[Any], *, max_items: int, max_chars: int) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in values:
        text = _clip_text(raw, max_chars)
        if not text or text in seen:
            continue
        seen.add(text)
        out.append(text)
        if len(out) >= max_items:
            break
    return out


def _merge_state_machines(
    machines: Iterable[dict[str, Any]],
    *,
    max_items: int = _STATE_MACHINE_MAX_ITEMS,
) -> list[dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for raw in machines:
        if not isinstance(raw, dict):
            continue
        entity = _clip_text(raw.get("entity") or "Entity", 80) or "Entity"
        key = entity.lower()
        if key not in merged:
            merged[key] = {
                "entity": entity,
                "states": [],
                "transitions": [],
                "forbidden_transitions": [],
                "notes": None,
            }
            order.append(key)
        target = merged[key]
        for field_name, max_items_field, max_chars in (
            ("states", _STATE_MAX_ITEMS, _STATE_MAX_CHARS),
            ("transitions", _TRANSITION_MAX_ITEMS, _TRANSITION_MAX_CHARS),
            ("forbidden_transitions", _TRANSITION_MAX_ITEMS, _TRANSITION_MAX_CHARS),
        ):
            existing: list[str] = target[field_name]
            for value in raw.get(field_name) or []:
                text = _clip_text(value, max_chars)
                if not text or text in existing or len(existing) >= max_items_field:
                    continue
                if field_name == "forbidden_transitions" and any(
                    text in prev for prev in existing
                ):
                    continue
                existing.append(text)
        notes = _clip_text(raw.get("notes") or "", _NOTES_MAX_CHARS)
        if notes and not target["notes"]:
            target["notes"] = notes
    return [merged[key] for key in order[:max_items]]


def _merge_error_codes(error_codes: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[tuple[int | None, str, str]] = set()
    for raw in error_codes:
        if not isinstance(raw, dict):
            continue
        raw_status = raw.get("http_status")
        status: int | None = None
        if isinstance(raw_status, int) and not isinstance(raw_status, bool):
            if 100 <= raw_status <= 599:
                status = raw_status
        code = _clip_text(raw.get("code") or (f"HTTP_{status}" if status else "BIZ_ERROR"), 64)
        code = code or "BIZ_ERROR"
        meaning = _clip_text(
            raw.get("meaning") or (f"HTTP {status}" if status else "业务异常"),
            _ERROR_MEANING_MAX_CHARS,
        )
        meaning = meaning or "业务异常"
        when_raw = raw.get("when")
        when = _clip_text(when_raw, _ERROR_WHEN_MAX_CHARS) if when_raw else None
        key = (status, code, meaning.lower())
        if key in seen:
            continue
        seen.add(key)
        item: dict[str, Any] = {"code": code, "http_status": status, "meaning": meaning}
        if when:
            item["when"] = when
        out.append(item)
        if len(out) >= _ERROR_CODE_MAX_ITEMS:
            break
    return out


def _clean_spec_payload(raw: dict[str, Any]) -> dict[str, Any]:
    business_rules = _dedupe_clipped(
        raw.get("business_rules") or [],
        max_items=_BUSINESS_RULE_MAX_ITEMS,
        max_chars=_BUSINESS_RULE_MAX_CHARS,
    )
    state_machines = _merge_state_machines(raw.get("state_machines") or [])
    error_codes = _merge_error_codes(raw.get("error_codes") or [])
    role_matrix = _dedupe_clipped(
        raw.get("role_matrix") or [],
        max_items=_ROLE_MAX_ITEMS,
        max_chars=_ROLE_MAX_CHARS,
    )
    raw_summary = raw.get("code_summary")
    summary = (
        _clip_text(raw_summary, _CODE_SUMMARY_MAX_CHARS)
        if isinstance(raw_summary, str) and raw_summary.strip()
        else None
    )
    return {
        "business_rules": business_rules,
        "state_machines": state_machines,
        "error_codes": error_codes,
        "role_matrix": role_matrix,
        "code_summary": summary,
    }


def _fit_domain_context(raw: dict[str, Any]) -> dict[str, Any]:
    """脱敏、校验并逐级裁剪至 `DomainContextSpec` 字符与条目预算硬上限内。"""
    cleaned = _clean_spec_payload(raw)
    spec = DomainContextSpec.model_validate(cleaned)
    while spec.serialized_chars() > DOMAIN_CONTEXT_MAX_TOTAL_CHARS:
        if spec.code_summary:
            summary = spec.code_summary
            if len(summary) > 200:
                new_summary = f"{summary[: max(120, len(summary) // 2)].rstrip()}…"
                spec = spec.model_copy(update={"code_summary": new_summary[:4000]})
            else:
                spec = spec.model_copy(update={"code_summary": None})
        elif spec.error_codes:
            spec = spec.model_copy(update={"error_codes": spec.error_codes[:-1]})
        elif spec.role_matrix:
            spec = spec.model_copy(update={"role_matrix": spec.role_matrix[:-1]})
        elif spec.business_rules:
            spec = spec.model_copy(update={"business_rules": spec.business_rules[:-1]})
        elif spec.state_machines:
            spec = spec.model_copy(update={"state_machines": spec.state_machines[:-1]})
        else:
            break
    # 最终以领域规范复核，确保输出 100% 合法且不超预算
    validated = DomainContextSpec.model_validate(spec.model_dump(mode="json"))
    return validated.model_dump(mode="json")


def _aggregate_endpoint_contexts(
    routes: Sequence[dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    """按 `(METHOD, path)` 合并路由并构建端点级 DomainContextSpec。"""
    grouped: dict[str, dict[str, Any]] = {}
    for route in routes:
        if not isinstance(route, dict):
            continue
        method = str(route.get("method") or "").strip().upper()
        raw_path = str(route.get("path") or "").strip()
        if not method or not raw_path:
            continue
        path = normalize_route_path("", raw_path)
        display_path = _redact_inline_text(path)
        key = f"{method} {display_path}"
        bucket = grouped.setdefault(
            key,
            {
                "business_rules": [],
                "state_machines": [],
                "error_codes": [],
                "role_matrix": [],
                "summaries": [],
            },
        )
        bucket["business_rules"].extend(route.get("business_rules") or [])
        bucket["state_machines"].extend(route.get("state_machines") or [])
        bucket["error_codes"].extend(route.get("error_codes") or [])
        bucket["role_matrix"].extend(route.get("role_matrix") or [])
        summary = route.get("code_summary") or route.get("docstring")
        if summary:
            bucket["summaries"].append(str(summary))

    endpoint_contexts: dict[str, dict[str, Any]] = {}
    for key, bucket in grouped.items():
        summary_text = " | ".join(dict.fromkeys(bucket["summaries"]))
        endpoint_contexts[key] = _fit_domain_context(
            {
                "business_rules": bucket["business_rules"],
                "state_machines": bucket["state_machines"],
                "error_codes": bucket["error_codes"],
                "role_matrix": bucket["role_matrix"],
                "code_summary": summary_text or None,
            }
        )
    return endpoint_contexts


def _build_project_context(
    python_scan: dict[str, Any],
    generic_scan: dict[str, Any],
    routes: Sequence[dict[str, Any]],
) -> dict[str, Any]:
    business_rules: list[Any] = [
        *(python_scan.get("business_rules") or []),
        *(generic_scan.get("business_rules") or []),
    ]
    state_machines: list[dict[str, Any]] = [
        *(python_scan.get("state_machines") or []),
        *(generic_scan.get("state_machines") or []),
    ]
    error_codes: list[dict[str, Any]] = [
        *(python_scan.get("error_codes") or []),
        *(generic_scan.get("error_codes") or []),
    ]
    role_matrix: list[Any] = [
        *(python_scan.get("role_rules") or []),
        *(generic_scan.get("role_rules") or []),
    ]
    summary_lines: list[str] = []
    for route in routes:
        if not isinstance(route, dict):
            continue
        business_rules.extend(route.get("business_rules") or [])
        state_machines.extend(route.get("state_machines") or [])
        error_codes.extend(route.get("error_codes") or [])
        role_matrix.extend(route.get("role_matrix") or [])
        method = str(route.get("method") or "").strip().upper()
        path = str(route.get("path") or "").strip()
        if not method or not path:
            continue
        display_path = _redact_inline_text(path)
        func = str(route.get("function") or "handler")
        summary_raw = str(route.get("code_summary") or route.get("docstring") or "").strip()
        summary = _clip_text(summary_raw, 220) if summary_raw else ""
        line = (
            f"{method} {display_path} ({func}): {summary}"
            if summary
            else f"{method} {display_path}"
        )
        if line not in summary_lines:
            summary_lines.append(line)
    code_summary = "\n".join(summary_lines)[:_CODE_SUMMARY_MAX_CHARS] if summary_lines else None
    return _fit_domain_context(
        {
            "business_rules": business_rules,
            "state_machines": state_machines,
            "error_codes": error_codes,
            "role_matrix": role_matrix,
            "code_summary": code_summary,
        }
    )


def scan_repo_domain_context(
    repo_dir: Path,
    *,
    max_files: int = 500,
) -> dict[str, Any]:
    """只读扫描代码仓库，返回项目级与端点级领域业务上下文（已脱敏且满足预算）。"""
    repo_path = Path(repo_dir)
    if not repo_path.exists():
        raise FileNotFoundError(f"代码仓库目录不存在: {repo_path}")
    if not repo_path.is_dir():
        raise NotADirectoryError(f"代码仓库路径不是目录: {repo_path}")

    python_scan = scan_python_repository(repo_path, max_files=max_files)
    remaining = max(0, max_files - int(python_scan.get("files_scanned") or 0))
    generic_scan = scan_generic_repository(repo_path, max_files=remaining)

    routes: list[dict[str, Any]] = [
        *(python_scan.get("routes") or []),
        *(generic_scan.get("routes") or []),
    ]
    project_context = _build_project_context(python_scan, generic_scan, routes)
    endpoint_contexts = _aggregate_endpoint_contexts(routes)
    return {
        "project_context": project_context,
        "endpoint_contexts": endpoint_contexts,
        "files_scanned": int(python_scan.get("files_scanned") or 0)
        + int(generic_scan.get("files_scanned") or 0),
    }


__all__ = ["scan_repo_domain_context"]
