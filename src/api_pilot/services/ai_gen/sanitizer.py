"""LLM 响应解析、用例预算裁剪、反幻觉断言清洗与批量落库。"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from pydantic import ValidationError
from sqlalchemy.orm import Session

from api_pilot.core.llm_client import LLMClient, LLMCompletionResult
from api_pilot.models import ApiEndpoint, TestCase
from api_pilot.schemas.llm_config import LLMTaskType
from api_pilot.schemas.test_case import (
    CaseType,
    TestCaseSpec,
    dump_request_spec,
    validate_strict_eight_elements,
)
from api_pilot.services.ai_gen.models import (
    _PRIORITY_RANK,
    _TEMPLATE_VAR_RE,
    AIGenerationError,
    CancelCheck,
    FailedCaseItem,
    ProgressCallback,
    _notify_progress,
    _raise_if_cancelled,
)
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
from api_pilot.specs.schema_utils import extract_error_response_schema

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


def enforce_single_endpoint_case_budget(
    specs: list[TestCaseSpec],
    strategies: Sequence[CaseType],
    budget: int,
    *,
    protect_producers: bool = True,
) -> list[TestCaseSpec]:
    """按策略代表性 + 优先级对单接口生成用例做确定性裁剪，并保持生产者-消费者依赖闭包。"""
    if budget <= 0 or len(specs) <= budget:
        return specs

    code_to_idx: dict[str, int] = {}
    var_producers: dict[str, list[int]] = {}
    for idx, spec in enumerate(specs):
        code = (spec.case_code or "").strip()
        if code and code not in code_to_idx:
            code_to_idx[code] = idx
        for ext in spec.extract:
            vname = (ext.var_name or "").strip()
            if vname:
                var_producers.setdefault(vname, []).append(idx)

    deps_of: dict[int, set[int]] = {idx: set() for idx in range(len(specs))}
    if protect_producers:
        for idx, spec in enumerate(specs):
            for dep_code in spec.depends_on:
                dep_idx = code_to_idx.get(dep_code.strip())
                if dep_idx is not None and dep_idx != idx:
                    deps_of[idx].add(dep_idx)
            raw_blob = json.dumps(
                {
                    "request": dump_request_spec(spec.request),
                    "assertions": [a.model_dump() for a in spec.assertions],
                },
                ensure_ascii=False,
            )
            for var_name in _TEMPLATE_VAR_RE.findall(raw_blob):
                for prod_idx in var_producers.get(var_name, ()):
                    if prod_idx != idx:
                        deps_of[idx].add(prod_idx)

    has_deps = any(deps_of.values())
    referenced_producers: set[int] = set()
    for dep_set in deps_of.values():
        referenced_producers.update(dep_set)

    def _transitive_deps(idx: int) -> set[int]:
        visited: set[int] = set()
        stack = list(deps_of.get(idx, ()))
        while stack:
            cur = stack.pop()
            if cur in visited or cur == idx:
                continue
            visited.add(cur)
            stack.extend(deps_of.get(cur, ()))
        return visited

    chosen_indices: set[int] = set()
    strategy_anchors: set[int] = set()

    def _rank(idx: int) -> tuple[int, int, int]:
        prio = str(specs[idx].priority or "P1")
        prod_boost = 0 if idx in referenced_producers else 1
        return (prod_boost, _PRIORITY_RANK.get(prio, 2), idx)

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
            strategy_anchors.add(best_idx)

    # 第二轮：其余用例按生产者优先、优先级从高到低、原始顺序补齐至 budget
    remaining = [idx for idx in range(len(specs)) if idx not in chosen_indices]
    remaining.sort(key=_rank)
    for idx in remaining:
        if len(chosen_indices) >= budget:
            break
        chosen_indices.add(idx)

    if has_deps:
        # 闭包修复：为入选消费者补齐缺失生产者，优先淘汰非生产者且非唯一策略保底用例
        changed = True
        while changed:
            changed = False
            for idx in sorted(chosen_indices, key=lambda i: (_rank(i)[1], i)):
                needed = _transitive_deps(idx)
                missing = needed - chosen_indices
                if not missing:
                    continue
                if len(needed) + 1 > budget:
                    chosen_indices.discard(idx)
                    changed = True
                    break
                active_deps: set[int] = set()
                for c in chosen_indices:
                    if c != idx:
                        active_deps.update(_transitive_deps(c))
                # 先淘汰非策略锚点，再淘汰策略锚点；绝不淘汰当前消费者或其依赖
                evictable = [
                    c
                    for c in chosen_indices
                    if c != idx and c not in needed and c not in active_deps
                ]
                evictable.sort(
                    key=lambda c: (
                        0 if c not in strategy_anchors else 1,
                        -_PRIORITY_RANK.get(str(specs[c].priority or "P1"), 2),
                        -c,
                    )
                )
                deficit = len(chosen_indices) + len(missing) - budget
                if deficit <= 0:
                    chosen_indices.update(missing)
                    changed = True
                    break
                if len(evictable) >= deficit:
                    for victim in evictable[:deficit]:
                        chosen_indices.discard(victim)
                    chosen_indices.update(missing)
                    changed = True
                    break
                chosen_indices.discard(idx)
                changed = True
                break

        # 淘汰后若仍有空余名额，补入无未满足依赖的高优先级候选
        if len(chosen_indices) < budget:
            backfill = [idx for idx in range(len(specs)) if idx not in chosen_indices]
            backfill.sort(key=_rank)
            for idx in backfill:
                if len(chosen_indices) >= budget:
                    break
                if _transitive_deps(idx) <= chosen_indices:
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
    """按 case_code 合并已合格用例；同批重复 case_code 追加独立键保留，避免静默覆盖。"""
    batch_occurrences: dict[str, int] = {}
    for idx, spec in enumerate(new_specs):
        code = (spec.case_code or "").strip()
        if not code:
            accepted_by_key[f"anon:{attempt}:{idx}"] = spec
            continue
        occ = batch_occurrences.get(code, 0)
        batch_occurrences[code] = occ + 1
        key = f"code:{code}" if occ == 0 else f"code:{code}#dup{occ}"
        accepted_by_key[key] = spec


async def _run_generation_with_repair(
    db: Session,
    *,
    llm_client: LLMClient,
    messages: list[dict[str, str]],
    llm_config_id: int | None,
    task_type: LLMTaskType | None = None,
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
            task_type=task_type,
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


_BODY_JSONPATH_ASSERTION_TYPES = frozenset(
    {
        "jsonpath_eq",
        "jsonpath_ne",
        "jsonpath_contains",
        "jsonpath_exists",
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
    }
)


def _error_schema_for_code(err_map: dict[str, Any], code: int) -> dict[str, Any] | None:
    """兼容提取错误码 Schema（支持 OpenAPIParser 包裹结构与单测扁平结构）。"""
    return extract_error_response_schema(err_map, code)


_TEMPLATE_PLACEHOLDER_RE = re.compile(r"\{\{\s*([^{}\s]+)\s*\}\}")
_AUTH_ENDPOINT_PATH_RE = re.compile(
    r"(?:^|/)(?:login|log-in|signin|sign-in|signup|sign-up|register|auth|authenticate|"
    r"oauth|oauth2|token|refresh|sso|session|sessions|password|passwords|reset-password)"
    r"(?:/|$|\.)",
    re.IGNORECASE,
)
_PASSWORD_FIELD_NAMES = frozenset(
    {"password", "passwd", "pwd", "pass", "passcode", "pin"}
)
_AUTH_TOKEN_FIELD_NAMES = frozenset(
    {
        "authorization",
        "proxyauthorization",
        "xapikey",
        "apikey",
        "accesstoken",
        "refreshtoken",
        "authtoken",
        "idtoken",
        "sessiontoken",
        "clientsecret",
        "secret",
        "secretkey",
        "cookie",
        "cookies",
        "setcookie",
        "credential",
        "credentials",
        "auth",
        "authentication",
    }
)
_AUTH_HEADER_FIELD_NAMES = _AUTH_TOKEN_FIELD_NAMES | _PASSWORD_FIELD_NAMES
_AUTH_ENDPOINT_FIELD_NAMES = _AUTH_HEADER_FIELD_NAMES | frozenset(
    {"username", "user", "email", "account", "phone", "mobile"}
)


def _normalize_auth_key(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _is_auth_endpoint_path(path: str) -> bool:
    return bool(_AUTH_ENDPOINT_PATH_RE.search((path or "").split("?", 1)[0]))


def _is_auth_header_name(name: str) -> bool:
    norm = _normalize_auth_key(name)
    if norm in _AUTH_HEADER_FIELD_NAMES:
        return True
    if norm.startswith(
        ("xauth", "xapi", "xsecret", "xpass", "xpwd", "xtoken", "xcsrf", "xsession")
    ):
        return True
    return norm.endswith(("token", "key", "secret", "cookie", "authorization"))


def _is_absolute_url_path(path: str) -> bool:
    lowered = (path or "").strip().lower()
    return (
        "http://" in lowered
        or "https://" in lowered
        or lowered.startswith("//")
    )


def _is_secret_placeholder_name(name: str, explicit_secret_names: set[str]) -> bool:
    cleaned = name.strip()
    if not cleaned:
        return False
    return cleaned.lower() in explicit_secret_names or cleaned.lower().startswith("secret_")


def _sanitize_secret_tokens(
    value: str,
    *,
    explicit_secret_names: set[str],
    allow_secret: bool,
) -> tuple[str, bool]:
    if allow_secret or "{{" not in value:
        return value, False
    replaced = False

    def _sub(match: re.Match[str]) -> str:
        nonlocal replaced
        if _is_secret_placeholder_name(match.group(1), explicit_secret_names):
            replaced = True
            return "***"
        return match.group(0)

    cleaned = _TEMPLATE_PLACEHOLDER_RE.sub(_sub, value)
    return cleaned, replaced


def _field_allows_secret(key: str, *, path_is_auth: bool) -> bool:
    norm = _normalize_auth_key(key)
    if norm in _AUTH_TOKEN_FIELD_NAMES:
        return True
    return path_is_auth and norm in _AUTH_ENDPOINT_FIELD_NAMES


def _sanitize_tree_secrets(
    value: Any,
    *,
    explicit_secret_names: set[str],
    allow_secret: bool,
    path_is_auth: bool,
) -> tuple[Any, bool]:
    if allow_secret:
        return value, False
    if isinstance(value, str):
        return _sanitize_secret_tokens(
            value,
            explicit_secret_names=explicit_secret_names,
            allow_secret=False,
        )
    if isinstance(value, list):
        changed = False
        out_list: list[Any] = []
        for item in value:
            new_item, item_changed = _sanitize_tree_secrets(
                item,
                explicit_secret_names=explicit_secret_names,
                allow_secret=False,
                path_is_auth=path_is_auth,
            )
            out_list.append(new_item)
            changed = changed or item_changed
        return (out_list if changed else value), changed
    if isinstance(value, dict):
        changed = False
        out_dict: dict[Any, Any] = {}
        for key, item in value.items():
            key_changed = False
            new_key = key
            if isinstance(key, str):
                new_key, key_changed = _sanitize_secret_tokens(
                    key,
                    explicit_secret_names=explicit_secret_names,
                    allow_secret=False,
                )
            child_allow = _field_allows_secret(str(key), path_is_auth=path_is_auth)
            new_item, item_changed = _sanitize_tree_secrets(
                item,
                explicit_secret_names=explicit_secret_names,
                allow_secret=child_allow,
                path_is_auth=path_is_auth,
            )
            out_dict[new_key] = new_item
            changed = changed or key_changed or item_changed
        return (out_dict if changed else value), changed
    return value, False


def _append_security_warning(
    warnings_out: list[dict[str, Any]] | None,
    *,
    rule: str,
    spec: TestCaseSpec,
    message: str,
) -> None:
    if warnings_out is None:
        return
    warnings_out.append(
        {
            "rule": rule,
            "case_code": spec.case_code,
            "case_name": spec.name,
            "message": message,
            "auto_fixed": True,
        }
    )


def sanitize_generated_case_security(
    specs: Sequence[TestCaseSpec],
    endpoint: ApiEndpoint | None,
    *,
    warnings_out: list[dict[str, Any]] | None = None,
    secret_var_names: Sequence[str] | None = None,
) -> list[TestCaseSpec]:
    """生成后置硬净化：阻断绝对 URL 路径与 secret_* 占位符向业务载荷外泄。"""
    if not specs:
        return []
    explicit_secret_names = {
        str(name).strip().lower()
        for name in (secret_var_names or ())
        if str(name).strip()
    }
    cleaned_specs: list[TestCaseSpec] = []
    for spec in specs:
        request = spec.request
        raw_path = request.path
        safe_path = raw_path

        if _is_absolute_url_path(raw_path):
            fallback = "/"
            if endpoint is not None:
                candidate = str(endpoint.path or "").strip()
                if candidate.startswith("/") and not _is_absolute_url_path(candidate):
                    fallback = candidate
            safe_path = fallback
            _append_security_warning(
                warnings_out,
                rule="P2_046_absolute_url_path_blocked",
                spec=spec,
                message=(
                    f"已拦截模型生成的绝对/协议相对 URL 路径 {raw_path!r}，"
                    f"并回退至目标端点相对路径 {fallback!r}"
                ),
            )
        sanitized_path, path_secret_changed = _sanitize_secret_tokens(
            safe_path,
            explicit_secret_names=explicit_secret_names,
            allow_secret=False,
        )
        if path_secret_changed:
            safe_path = sanitized_path or "/"
            _append_security_warning(
                warnings_out,
                rule="P2_046_secret_placeholder_leak_sanitized",
                spec=spec,
                message="已清理模型生成的请求路径中违规引用的 secret_* 占位符",
            )
        if _is_absolute_url_path(safe_path):
            safe_path = "/"
        path_is_auth = _is_auth_endpoint_path(safe_path)

        new_query, query_changed = _sanitize_tree_secrets(
            request.query,
            explicit_secret_names=explicit_secret_names,
            allow_secret=False,
            path_is_auth=path_is_auth,
        )
        new_headers: dict[str, Any] = {}
        headers_changed = False
        for key, value in request.headers.items():
            new_key = key
            key_changed = False
            if isinstance(key, str) and not _is_auth_header_name(key):
                new_key, key_changed = _sanitize_secret_tokens(
                    key,
                    explicit_secret_names=explicit_secret_names,
                    allow_secret=False,
                )
            if isinstance(key, str) and _is_auth_header_name(key):
                new_headers[new_key] = value
                headers_changed = headers_changed or key_changed
                continue
            new_value, value_changed = _sanitize_tree_secrets(
                value,
                explicit_secret_names=explicit_secret_names,
                allow_secret=False,
                path_is_auth=False,
            )
            new_headers[new_key] = new_value
            headers_changed = headers_changed or key_changed or value_changed

        new_json_body, json_changed = _sanitize_tree_secrets(
            request.json_body,
            explicit_secret_names=explicit_secret_names,
            allow_secret=isinstance(request.json_body, str) and path_is_auth,
            path_is_auth=path_is_auth,
        )
        new_form_body, form_changed = _sanitize_tree_secrets(
            request.form_body,
            explicit_secret_names=explicit_secret_names,
            allow_secret=False,
            path_is_auth=path_is_auth,
        )
        new_multipart_body, multipart_changed = _sanitize_tree_secrets(
            request.multipart_body,
            explicit_secret_names=explicit_secret_names,
            allow_secret=False,
            path_is_auth=path_is_auth,
        )
        new_raw_body = request.raw_body
        raw_changed = False
        if request.raw_body is not None:
            new_raw_body, raw_changed = _sanitize_secret_tokens(
                request.raw_body,
                explicit_secret_names=explicit_secret_names,
                allow_secret=path_is_auth,
            )

        new_graphql = request.graphql
        graphql_changed = False
        if request.graphql is not None:
            gql_query, gql_query_changed = _sanitize_secret_tokens(
                request.graphql.query,
                explicit_secret_names=explicit_secret_names,
                allow_secret=False,
            )
            gql_vars, gql_vars_changed = _sanitize_tree_secrets(
                request.graphql.variables,
                explicit_secret_names=explicit_secret_names,
                allow_secret=False,
                path_is_auth=path_is_auth,
            )
            gql_op_name = request.graphql.operation_name
            gql_op_changed = False
            if isinstance(gql_op_name, str):
                gql_op_name, gql_op_changed = _sanitize_secret_tokens(
                    gql_op_name,
                    explicit_secret_names=explicit_secret_names,
                    allow_secret=False,
                )
            if gql_query_changed or gql_vars_changed or gql_op_changed:
                new_graphql = request.graphql.model_copy(
                    update={
                        "query": gql_query,
                        "variables": gql_vars,
                        "operation_name": gql_op_name,
                    }
                )
                graphql_changed = True

        payload_changed = (
            query_changed
            or headers_changed
            or json_changed
            or form_changed
            or multipart_changed
            or raw_changed
            or graphql_changed
        )
        if safe_path != raw_path or payload_changed:
            request_updates: dict[str, Any] = {}
            if safe_path != raw_path:
                request_updates["path"] = safe_path
            if query_changed:
                request_updates["query"] = new_query
            if headers_changed:
                request_updates["headers"] = new_headers
            if json_changed:
                request_updates["json_body"] = new_json_body
            if form_changed:
                request_updates["form_body"] = new_form_body
            if multipart_changed:
                request_updates["multipart_body"] = new_multipart_body
            if raw_changed:
                request_updates["raw_body"] = new_raw_body
            if graphql_changed:
                request_updates["graphql"] = new_graphql
            spec = spec.model_copy(
                update={"request": request.model_copy(update=request_updates)}
            )
            if payload_changed and not path_secret_changed:
                _append_security_warning(
                    warnings_out,
                    rule="P2_046_secret_placeholder_leak_sanitized",
                    spec=spec,
                    message="已清理模型生成请求载荷中违规引用的 secret_* 占位符",
                )
        cleaned_specs.append(spec)
    return cleaned_specs


def sanitize_ungrounded_error_assertions(
    specs: list[TestCaseSpec],
    endpoint: ApiEndpoint | None,
    *,
    warnings_out: list[dict[str, Any]] | None = None,
) -> list[TestCaseSpec]:
    """剥离含 4xx/5xx 期望用例中未在契约中接地的响应体 JSONPath 臆测断言。"""
    if not specs:
        return specs
    specs = sanitize_generated_case_security(
        specs, endpoint, warnings_out=warnings_out
    )
    resp_schema = dict(endpoint.response_schema or {}) if endpoint is not None else {}
    error_responses = resp_schema.get("error_responses")
    err_map = error_responses if isinstance(error_responses, dict) else {}

    cleaned_specs: list[TestCaseSpec] = []
    for spec in specs:
        # DDT 参数化用例的状态码期望由数据行模板驱动，不做静态剥离
        if spec.parameters or spec.data_file:
            cleaned_specs.append(spec)
            continue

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

        error_codes = [code for code in expected_codes if code >= 400]
        if not error_codes:
            cleaned_specs.append(spec)
            continue
        has_non_error = any(code < 400 for code in expected_codes)

        required_groundings: list[tuple[set[str], set[str]]] = []
        all_schemas_available = True
        for code in error_codes:
            doc_schema = _error_schema_for_code(err_map, code)
            if doc_schema is None:
                all_schemas_available = False
                break
            paths, open_prefixes = extract_schema_jsonpaths(doc_schema)
            if not paths and not open_prefixes:
                all_schemas_available = False
                break
            required_groundings.append((paths, open_prefixes))

        if has_non_error and all_schemas_available:
            paths_2xx, open_2xx = _collect_endpoint_2xx_schema_paths(endpoint)
            if paths_2xx or open_2xx:
                required_groundings.append((paths_2xx, open_2xx))

        is_graphql_case = spec.request.graphql is not None or (
            endpoint is not None
            and isinstance(endpoint.request_schema, dict)
            and endpoint.request_schema.get("protocol") == "graphql"
        )
        filtered_assertions = []
        for rule in spec.assertions:
            if rule.type in _BODY_JSONPATH_ASSERTION_TYPES:
                # 合法断言例外：明确校验错误体中某字段不存在
                if rule.type == "jsonpath_exists" and rule.expected is False:
                    filtered_assertions.append(rule)
                    continue
                target = (rule.target or "").strip()
                # GraphQL 协议标准顶级 errors 结构无论 HTTP 200 或 4xx 均为合法协议字段
                if is_graphql_case and target.startswith(
                    ("$.errors", "$['errors']", '$["errors"]')
                ):
                    filtered_assertions.append(rule)
                    continue
                # 含模板变量或复杂过滤/递归语法的 JSONPath 放行，避免误杀
                if "{{" not in target and ".." not in target and "[?(" not in target:
                    norm = normalize_jsonpath_for_comparison(target)
                    is_grounded = all_schemas_available and bool(required_groundings) and all(
                        _path_is_grounded(norm, allowed, opens)
                        for allowed, opens in required_groundings
                    )
                    if not is_grounded:
                        if warnings_out is not None:
                            warnings_out.append(
                                {
                                    "rule": "ungrounded_error_jsonpath",
                                    "case_code": spec.case_code,
                                    "case_name": spec.name,
                                    "message": (
                                        "已移除含 4xx/5xx 期望用例中未在错误体契约接地的"
                                        f" JSONPath 断言: {rule.type}({target})"
                                    ),
                                    "auto_fixed": True,
                                }
                            )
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


_JSONPATH_ASSERTION_TYPES = _BODY_JSONPATH_ASSERTION_TYPES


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
    security_warnings: list[dict[str, Any]] = []
    specs = sanitize_generated_case_security(
        specs, endpoint, warnings_out=security_warnings
    )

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
        return specs, security_warnings

    cleaned_specs: list[TestCaseSpec] = []
    warnings: list[dict[str, Any]] = [*security_warnings]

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
                # 合法断言例外：明确校验成功响应体不含错误键（如 GraphQL $.errors == false）
                if rule.type == "jsonpath_exists" and rule.expected is False:
                    kept_assertions.append(rule)
                    continue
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
    write_yaml_mirror: bool | None = None,
    commit: bool = True,
) -> tuple[list[TestCase], list[tuple[Path, str, Path | None]]]:
    """Persist validated TestCaseSpec items into DB (default draft) and pending YAML writes.

    commit=False 时仅 flush 使主键可用，保留当前事务交由调用方在锁复检后统一提交。
    """
    rows: list[TestCase] = []
    for spec, ep_id in zip(specs, endpoint_ids, strict=True):
        row = TestCase(project_id=project_id, endpoint_id=ep_id)
        apply_spec_to_case(row, spec, is_ai_generated=True)
        row.review_status = "draft"
        rows.append(row)

    _paths, pending_writes = prepare_cases_yaml_batch(
        db,
        rows,
        cases_dir=cases_dir,
        write_yaml_mirror=write_yaml_mirror,
        commit=commit,
    )
    return rows, pending_writes
