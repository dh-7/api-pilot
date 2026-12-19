"""LLM 响应解析、用例预算裁剪、反幻觉断言清洗与批量落库。"""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path
from typing import Any

from pydantic import ValidationError
from sqlalchemy.orm import Session

from api_pilot.core.llm_client import LLMClient, LLMCompletionResult
from api_pilot.models import ApiEndpoint, TestCase
from api_pilot.schemas.test_case import (
    CaseType,
    TestCaseSpec,
    dump_request_spec,
    validate_strict_eight_elements,
)
from api_pilot.services.ai_gen.models import AIGenerationError, FailedCaseItem
from api_pilot.services.ai_gen.prompts import (
    build_partial_repair_prompt,
    build_repair_prompt,
)
from api_pilot.services.case_storage import (
    apply_spec_to_case,
    prepare_cases_yaml_batch,
)
from api_pilot.services.response_probe import (
    ProbeObservation,
    extract_schema_jsonpaths,
    normalize_jsonpath_for_comparison,
)

_CODE_FENCE_RE = re.compile(
    r"```(?:json|JSON)?\s*\n?(.*?)\n?```",
    re.DOTALL,
)

def strip_markdown_fences(raw_text: str) -> str:
    """Strip surrounding Markdown code fences (e.g. ```json ... ```) if present."""
    stripped = raw_text.strip()
    match = _CODE_FENCE_RE.search(stripped)
    if match:
        return match.group(1).strip()
    return stripped


def _extract_raw_cases_list(raw_text: str) -> list[Any]:
    """解析顶层 JSON 并提取非空的 cases 列表；结构非法时抛出 ValueError。"""
    cleaned = strip_markdown_fences(raw_text)
    if not cleaned:
        raise ValueError("LLM returned empty response text")

    try:
        parsed: Any = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"JSON decode error at line {exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from exc

    if isinstance(parsed, dict):
        if "cases" not in parsed:
            raise ValueError('JSON object must contain a \'cases\' key, e.g. {"cases": [...]}')
        raw_cases = parsed["cases"]
        if not isinstance(raw_cases, list):
            raise ValueError("'cases' field must be a JSON array")
    elif isinstance(parsed, list):
        raw_cases = parsed
    else:
        raise ValueError(
            'Expected JSON object {"cases": [...]} or JSON array [...], '
            f"got {type(parsed).__name__}"
        )

    if not raw_cases:
        raise ValueError("Generated 'cases' list must not be empty")
    return raw_cases


def parse_cases_partial(
    raw_text: str,
    *,
    require_eight_elements: bool = False,
) -> tuple[list[TestCaseSpec], list[FailedCaseItem]]:
    """逐条校验 LLM 输出的用例列表，将合格用例与失败用例拆分返回（不因单条错作废整批）。"""
    raw_cases = _extract_raw_cases_list(raw_text)
    validated: list[TestCaseSpec] = []
    failed_items: list[FailedCaseItem] = []

    for idx, item in enumerate(raw_cases):
        if not isinstance(item, dict):
            failed_items.append(
                FailedCaseItem(
                    index=idx,
                    case_code=None,
                    raw_item=item,
                    errors=[f"expected JSON object, got {type(item).__name__}"],
                )
            )
            continue
        raw_code = item.get("case_code")
        case_code = raw_code.strip() if isinstance(raw_code, str) and raw_code.strip() else None
        item_errors: list[str] = []
        if require_eight_elements:
            missing = validate_strict_eight_elements(item)
            if missing:
                item_errors.append("missing 8-element fields: " + ", ".join(missing))
        try:
            spec = TestCaseSpec.model_validate(item)
        except ValidationError as exc:
            detail_parts = [
                f"{'.'.join(str(loc) for loc in err['loc'])}: {err['msg']}"
                for err in exc.errors()
            ]
            item_errors.extend(detail_parts)
        else:
            if not item_errors:
                validated.append(spec)
                continue
        failed_items.append(
            FailedCaseItem(
                index=idx,
                case_code=case_code,
                raw_item=item,
                errors=item_errors,
            )
        )

    return validated, failed_items


def parse_and_validate_cases(
    raw_text: str,
    *,
    require_eight_elements: bool = False,
) -> list[TestCaseSpec]:
    """Extract JSON from LLM output and strictly validate against TestCaseSpec."""
    validated, failed_items = parse_cases_partial(
        raw_text,
        require_eight_elements=require_eight_elements,
    )
    if failed_items:
        errors = [
            f"cases[{item.index}]: " + "; ".join(item.errors)
            for item in failed_items
        ]
        raise ValueError("TestCaseSpec validation failed: " + " | ".join(errors))
    return validated

ProgressCallback = Callable[[str, str], Awaitable[None]]
CancelCheck = Callable[[], bool]

_PRIORITY_RANK: dict[str, int] = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
_TEMPLATE_VAR_RE = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")


def _raise_if_cancelled(cancel_check: CancelCheck | None) -> None:
    if cancel_check is not None and cancel_check():
        raise asyncio.CancelledError("AI generation cancelled by user")


async def _notify_progress(
    progress_callback: ProgressCallback | None,
    stage: str,
    message: str,
) -> None:
    if progress_callback is not None:
        await progress_callback(stage, message)

def enforce_single_endpoint_case_budget(
    specs: list[TestCaseSpec],
    strategies: Sequence[CaseType],
    budget: int,
) -> list[TestCaseSpec]:
    """按策略代表性 + 优先级对单接口生成用例做确定性裁剪，不超标且保留每类代表用例。"""
    if budget <= 0 or len(specs) <= budget:
        return specs

    chosen_indices: set[int] = set()

    def _rank(idx: int) -> tuple[int, int]:
        prio = str(specs[idx].priority or "P1")
        return (_PRIORITY_RANK.get(prio, 2), idx)

    # 第一轮：按请求的 strategies 为每种策略保底保留优先级最高的 1 条用例
    for strat in strategies:
        if len(chosen_indices) >= budget:
            break
        candidates = [
            idx
            for idx, s in enumerate(specs)
            if s.case_type == strat and idx not in chosen_indices
        ]
        if candidates:
            best_idx = min(candidates, key=_rank)
            chosen_indices.add(best_idx)

    # 第二轮：其余用例按优先级从高到低、原始顺序从前到后补齐至 budget
    remaining = [idx for idx in range(len(specs)) if idx not in chosen_indices]
    remaining.sort(key=_rank)
    for idx in remaining:
        if len(chosen_indices) >= budget:
            break
        chosen_indices.add(idx)

    return [specs[idx] for idx in sorted(chosen_indices)]


def enforce_flow_case_budget(
    specs: list[TestCaseSpec],
    max_cases: int,
) -> list[TestCaseSpec]:
    """按 max_cases 裁剪串联流用例，强制保护 setup/teardown、正向链与下游被引用变量步骤。"""
    if max_cases <= 0 or len(specs) <= max_cases:
        return specs

    # 统计每个变量被步骤引用的最大索引位置
    max_ref_idx: dict[str, int] = {}
    for idx, spec in enumerate(specs):
        raw_blob = json.dumps(
            {
                "request": dump_request_spec(spec.request),
                "assertions": [a.model_dump() for a in spec.assertions],
            },
            ensure_ascii=False,
        )
        for var_name in _TEMPLATE_VAR_RE.findall(raw_blob):
            prev = max_ref_idx.get(var_name, -1)
            if idx > prev:
                max_ref_idx[var_name] = idx

    protected: set[int] = set()
    code_to_idx: dict[str, int] = {}
    for idx, spec in enumerate(specs):
        if spec.case_code:
            code_to_idx[spec.case_code] = idx
        if spec.phase in {"setup", "teardown"} or spec.case_type == "positive":
            protected.add(idx)
        for ext in spec.extract:
            if max_ref_idx.get(ext.var_name, -1) > idx:
                protected.add(idx)
                break

    # 传递保护 depends_on 上游节点
    changed = True
    while changed:
        changed = False
        for idx in list(protected):
            for dep_code in specs[idx].depends_on:
                dep_idx = code_to_idx.get(dep_code)
                if dep_idx is not None and dep_idx not in protected:
                    protected.add(dep_idx)
                    changed = True

    if len(protected) >= max_cases:
        return [specs[idx] for idx in sorted(protected)]

    # 保留全部受保护步骤，剩余名额优先保留非受保护的高优先级探测步骤
    optional_indices = [idx for idx in range(len(specs)) if idx not in protected]
    optional_indices.sort(
        key=lambda idx: (_PRIORITY_RANK.get(str(specs[idx].priority or "P2"), 2), idx)
    )
    for idx in optional_indices[: max_cases - len(protected)]:
        protected.add(idx)

    return [specs[idx] for idx in sorted(protected)]

def _merge_accepted_specs(
    accepted_by_key: dict[str, TestCaseSpec],
    new_specs: Sequence[TestCaseSpec],
    *,
    attempt: int,
) -> None:
    """按 case_code 合并已合格用例（缺失 case_code 时按尝试轮次+序号分配唯一键）。"""
    for idx, spec in enumerate(new_specs):
        code = (spec.case_code or "").strip()
        key = f"code:{code}" if code else f"anon:{attempt}:{idx}"
        accepted_by_key[key] = spec


async def _run_generation_with_repair(
    db: Session,
    *,
    llm_client: LLMClient,
    messages: list[dict[str, str]],
    llm_config_id: int | None,
    mock_context: dict[str, Any],
    max_retries: int,
    require_eight_elements: bool | None = None,
    operation_type: str = "generate_cases",
    project_id: int | None = None,
    user_id: int | None = None,
    allow_partial: bool = False,
    progress_callback: ProgressCallback | None = None,
    cancel_check: CancelCheck | None = None,
) -> tuple[list[TestCaseSpec], int, LLMCompletionResult, list[dict[str, Any]]]:
    """Invoke LLMClient and retry with validation feedback up to max_retries."""
    if max_retries < 0:
        raise ValueError("max_retries must be non-negative")

    retries_used = 0
    specs: list[TestCaseSpec] = []
    last_completion: LLMCompletionResult | None = None
    accepted_by_key: dict[str, TestCaseSpec] = {}
    last_failed_items: list[FailedCaseItem] = []

    for attempt in range(max_retries + 1):
        _raise_if_cancelled(cancel_check)
        if attempt == 0:
            await _notify_progress(
                progress_callback,
                "generating",
                "正在调用大模型生成测试用例...",
            )
        else:
            await _notify_progress(
                progress_callback,
                "validating",
                f"正在执行第 {attempt} 轮结构化校验与局部修复...",
            )
        completion = await llm_client.chat_completion(
            db,
            messages,
            llm_config_id=llm_config_id,
            mock_context=mock_context,
            operation_type=operation_type,
            project_id=project_id,
            user_id=user_id,
            max_retries_override=1 if attempt > 0 else None,
        )
        last_completion = completion
        strict_8 = (
            require_eight_elements
            if require_eight_elements is not None
            else (not llm_client.has_custom_transport and completion.mode == "openai_compatible")
        )

        if not allow_partial:
            try:
                specs = parse_and_validate_cases(
                    completion.content,
                    require_eight_elements=strict_8,
                )
                break
            except ValueError as exc:
                error_detail = str(exc)
                if attempt >= max_retries:
                    raise AIGenerationError(
                        f"AI test case generation failed after {max_retries + 1} attempts "
                        f"({max_retries} retries): {error_detail}"
                    ) from exc

                retries_used += 1
                messages.append({"role": "assistant", "content": completion.content})
                messages.append({"role": "user", "content": build_repair_prompt(error_detail)})
            continue

        # 逐条容错解析：先保留合格用例，仅对失败用例发起局部定向修复
        try:
            valid_batch, failed_batch = parse_cases_partial(
                completion.content,
                require_eight_elements=strict_8,
            )
        except ValueError as exc:
            error_detail = str(exc)
            if attempt >= max_retries:
                if accepted_by_key:
                    specs = list(accepted_by_key.values())
                    break
                raise AIGenerationError(
                    f"AI test case generation failed after {max_retries + 1} attempts "
                    f"({max_retries} retries): {error_detail}"
                ) from exc

            retries_used += 1
            messages.append({"role": "assistant", "content": completion.content})
            messages.append({"role": "user", "content": build_repair_prompt(error_detail)})
            continue

        _merge_accepted_specs(accepted_by_key, valid_batch, attempt=attempt)
        last_failed_items = failed_batch
        if not failed_batch:
            specs = list(accepted_by_key.values())
            break

        if attempt >= max_retries:
            if accepted_by_key:
                specs = list(accepted_by_key.values())
                break
            err_summary = " | ".join(
                f"cases[{item.index}]: {'; '.join(item.errors)}" for item in failed_batch
            )
            raise AIGenerationError(
                f"AI test case generation failed after {max_retries + 1} attempts "
                f"({max_retries} retries): TestCaseSpec validation failed: {err_summary}"
            )

        retries_used += 1
        messages.append({"role": "assistant", "content": completion.content})
        messages.append({"role": "user", "content": build_partial_repair_prompt(failed_batch)})

    assert last_completion is not None
    dropped = [item.to_dropped_dict() for item in last_failed_items]
    return specs, retries_used, last_completion, dropped


def _match_endpoint_for_spec(
    spec: TestCaseSpec,
    endpoints: Sequence[ApiEndpoint],
    index: int,
) -> int | None:
    """Resolve the best matching endpoint_id for a generated flow case."""
    method = spec.request.method.upper()
    req_path = spec.request.path.split("?", 1)[0].rstrip("/") or "/"
    for ep in endpoints:
        ep_path = ep.path.rstrip("/") or "/"
        if ep.method.upper() == method and ep_path == req_path:
            return ep.id

    for ep in endpoints:
        if ep.method.upper() != method:
            continue
        pattern = "^" + re.sub(r"\{[^{}]+\}", r"[^/]+", ep.path.rstrip("/") or "/") + "$"
        if re.match(pattern, req_path):
            return ep.id

    if 0 <= index < len(endpoints):
        return endpoints[index].id
    return None


def _extract_top_jsonpath_key(target: str) -> str | None:
    cleaned = (target or "").strip()
    if not cleaned.startswith("$"):
        return None
    rest = cleaned[1:]
    if rest.startswith("."):
        rest = rest[1:]
        key = re.split(r"[.\[\]]", rest, maxsplit=1)[0].strip()
        return key or None
    if rest.startswith("['") or rest.startswith('["'):
        m = re.match(r"^\[['\"]([^'\"]+)['\"]\]", rest)
        return m.group(1) if m else None
    return None


def sanitize_ungrounded_error_assertions(
    specs: list[TestCaseSpec],
    endpoint: ApiEndpoint | None,
) -> list[TestCaseSpec]:
    """剥离 4xx/5xx 用例中未在 OpenAPI error_responses 契约中声明的响应体 JSONPath 臆测断言。"""
    if not specs:
        return specs
    resp_schema = dict(endpoint.response_schema or {}) if endpoint is not None else {}
    error_responses = resp_schema.get("error_responses")
    err_map = error_responses if isinstance(error_responses, dict) else {}

    cleaned_specs: list[TestCaseSpec] = []
    for spec in specs:
        expected_codes: list[int] = []
        for rule in spec.assertions:
            if rule.type == "status_code":
                if isinstance(rule.expected, int) and not isinstance(rule.expected, bool):
                    expected_codes.append(rule.expected)
                elif isinstance(rule.expected, list):
                    expected_codes.extend(
                        int(c)
                        for c in rule.expected
                        if isinstance(c, int) and not isinstance(c, bool)
                    )

        if not expected_codes or not all(code >= 400 for code in expected_codes):
            cleaned_specs.append(spec)
            continue

        prop_sets: list[set[str]] = []
        all_documented = True
        for code in expected_codes:
            doc_schema = err_map.get(str(code))
            props = doc_schema.get("properties") if isinstance(doc_schema, dict) else None
            if isinstance(props, dict) and props:
                prop_sets.append({str(k) for k in props})
            else:
                all_documented = False
                break

        documented_props = set.intersection(*prop_sets) if all_documented and prop_sets else set()
        filtered_assertions = []
        for rule in spec.assertions:
            if rule.type in {"jsonpath_eq", "jsonpath_contains", "jsonpath_exists"}:
                top_key = _extract_top_jsonpath_key(rule.target)
                if not documented_props or (
                    top_key is not None and top_key not in documented_props
                ):
                    continue
            filtered_assertions.append(rule)

        if not filtered_assertions:
            filtered_assertions = [
                r for r in spec.assertions if r.type == "status_code"
            ] or list(spec.assertions[:1])

        if len(filtered_assertions) != len(spec.assertions):
            spec = spec.model_copy(update={"assertions": filtered_assertions})
        cleaned_specs.append(spec)

    return cleaned_specs


_JSONPATH_ASSERTION_TYPES = frozenset(
    {
        "jsonpath_eq",
        "jsonpath_contains",
        "jsonpath_exists",
        "jsonpath_gt",
        "jsonpath_gte",
        "jsonpath_lt",
        "jsonpath_lte",
    }
)


def _collect_endpoint_2xx_schema_paths(endpoint: ApiEndpoint | None) -> tuple[set[str], set[str]]:
    """收集接口契约 2xx response_schema 中声明的所有合法 JSONPath 路径与自由结构前缀。"""
    if endpoint is None or not isinstance(endpoint.response_schema, dict):
        return set(), set()
    resp_schema = endpoint.response_schema
    paths: set[str] = set()
    open_prefixes: set[str] = set()

    responses = resp_schema.get("responses")
    if isinstance(responses, dict):
        for code_key, entry in responses.items():
            if not str(code_key).startswith("2"):
                continue
            if isinstance(entry, dict) and isinstance(entry.get("schema"), dict):
                p, op = extract_schema_jsonpaths(entry["schema"])
                paths.update(p)
                open_prefixes.update(op)

    primary = resp_schema.get("schema")
    if isinstance(primary, dict) and primary:
        p, op = extract_schema_jsonpaths(primary)
        paths.update(p)
        open_prefixes.update(op)
    elif "type" in resp_schema or "properties" in resp_schema:
        p, op = extract_schema_jsonpaths(resp_schema)
        paths.update(p)
        open_prefixes.update(op)

    return paths, open_prefixes


def _path_is_grounded(
    norm_path: str,
    allowed_paths: set[str],
    open_prefixes: set[str],
) -> bool:
    if not norm_path:
        return True
    if norm_path in allowed_paths:
        return True
    for prefix in open_prefixes:
        if (
            norm_path == prefix
            or norm_path.startswith(f"{prefix}.")
            or norm_path.startswith(f"{prefix}[")
        ):
            return True
    return False


def sanitize_ungrounded_success_assertions(
    specs: list[TestCaseSpec],
    endpoint: ApiEndpoint | None,
    observation: ProbeObservation | None = None,
) -> tuple[list[TestCaseSpec], list[dict[str, Any]]]:
    """基于实测骨架与 2xx 契约剥离 2xx 用例中的臆测 JSONPath 断言，并对可疑提取规则告警。"""
    if not specs:
        return specs, []

    allowed_paths, open_prefixes = _collect_endpoint_2xx_schema_paths(endpoint)
    if (
        observation is not None
        and observation.status == "ok"
        and observation.status_code is not None
        and 200 <= observation.status_code < 300
        and observation.skeleton
    ):
        allowed_paths.update(
            normalize_jsonpath_for_comparison(k) for k in observation.skeleton
        )
        open_prefixes.update(
            normalize_jsonpath_for_comparison(p) for p in observation.unknown_prefixes
        )

    if not allowed_paths:
        return specs, []

    cleaned_specs: list[TestCaseSpec] = []
    warnings: list[dict[str, Any]] = []

    for spec in specs:
        expected_codes: list[int] = []
        for rule in spec.assertions:
            if rule.type == "status_code":
                if isinstance(rule.expected, int) and not isinstance(rule.expected, bool):
                    expected_codes.append(rule.expected)
                elif isinstance(rule.expected, list):
                    expected_codes.extend(
                        int(c)
                        for c in rule.expected
                        if isinstance(c, int) and not isinstance(c, bool)
                    )

        if not expected_codes or not all(200 <= code < 300 for code in expected_codes):
            cleaned_specs.append(spec)
            continue

        kept_assertions = []
        for rule in spec.assertions:
            if rule.type in _JSONPATH_ASSERTION_TYPES:
                target = (rule.target or "").strip()
                # 含模板变量或复杂过滤/递归语法的 JSONPath 放行，避免误杀
                if "{{" not in target and ".." not in target and "[?(" not in target:
                    norm = normalize_jsonpath_for_comparison(target)
                    if not _path_is_grounded(norm, allowed_paths, open_prefixes):
                        warnings.append(
                            {
                                "rule": "ungrounded_jsonpath",
                                "case_code": spec.case_code,
                                "case_name": spec.name,
                                "message": (
                                    f"已移除 2xx 响应中未在实测骨架与契约中出现的臆测断言: "
                                    f"{rule.type}({target})"
                                ),
                                "auto_fixed": True,
                            }
                        )
                        continue
            kept_assertions.append(rule)

        if not kept_assertions:
            kept_assertions = [r for r in spec.assertions if r.type == "status_code"] or list(
                spec.assertions[:1]
            )

        # 提取规则只告警不删除，避免打断多接口串联上下文链
        for ext in spec.extract:
            if ext.source != "json":
                continue
            expr = (ext.expression or ext.jsonpath or "").strip()
            if expr and "{{" not in expr and ".." not in expr and "[?(" not in expr:
                norm_expr = normalize_jsonpath_for_comparison(expr)
                if not _path_is_grounded(norm_expr, allowed_paths, open_prefixes):
                    warnings.append(
                        {
                            "rule": "ungrounded_extract",
                            "case_code": spec.case_code,
                            "case_name": spec.name,
                            "message": (
                                f"变量提取 '{ext.var_name}' 的 JSONPath ({expr}) "
                                "未在实测骨架或 2xx 契约中出现，请人工核对"
                            ),
                            "auto_fixed": False,
                        }
                    )

        if len(kept_assertions) != len(spec.assertions):
            spec = spec.model_copy(update={"assertions": kept_assertions})
        cleaned_specs.append(spec)

    return cleaned_specs, warnings


def _persist_generated_cases(
    db: Session,
    project_id: int,
    endpoint_ids: Sequence[int | None],
    specs: Sequence[TestCaseSpec],
    *,
    cases_dir: Path | None = None,
) -> tuple[list[TestCase], list[tuple[Path, str, Path | None]]]:
    """Persist validated TestCaseSpec items into DB (default draft) and pending YAML writes."""
    rows: list[TestCase] = []
    for spec, ep_id in zip(specs, endpoint_ids, strict=True):
        row = TestCase(project_id=project_id, endpoint_id=ep_id)
        apply_spec_to_case(row, spec, is_ai_generated=True)
        row.review_status = "draft"
        rows.append(row)

    _paths, pending_writes = prepare_cases_yaml_batch(db, rows, cases_dir=cases_dir)
    return rows, pending_writes
