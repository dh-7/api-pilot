"""断言领域卫生规则：H3 / H4 / H10 / H11 / H13 / H14 / H15 / H18。"""

from __future__ import annotations

import copy
from typing import Any

from api_pilot.engine.extraction.assertions import _parse_exists_expected
from api_pilot.models import ApiEndpoint
from api_pilot.schemas.test_case import AssertionRule, TestCaseSpec, is_default_test_data
from api_pilot.services.hygiene.helpers import (
    _BODY_JSONPATH_ASSERTION_TYPES,
    _MAX_REPEAT_COUNT,
    _NO_BODY_STATUS_CODES,
    _REPEAT_ASSERTION_TYPES,
    _STACK_TRACE_SENTINEL,
    HygieneWarning,
    _collect_2xx_response_property_names,
    _expected_allows_2xx,
    _extract_expected_status_codes,
    _sync_default_test_data,
    _validate_or_rollback,
)
from api_pilot.services.response_probe import (
    ProbeObservation,
    normalize_jsonpath_for_comparison,
)
from api_pilot.specs.schema_utils import (
    extract_error_response_schema,
    extract_primary_2xx_status,
)


def _apply_h3_schema_assertion(
    spec: TestCaseSpec,
    observation: ProbeObservation | None,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    warnings: list[HygieneWarning] = []
    if spec.request.websocket is not None:
        return spec, warnings
    if spec.case_type != "positive":
        return spec, warnings
    if (
        observation is None
        or observation.status != "ok"
        or observation.schema_conformance is not True
    ):
        return spec, warnings
    if any(rule.type == "json_schema" for rule in spec.assertions):
        return spec, warnings
    if spec.request.method.upper() == "HEAD" or spec.request.stream_mode == "sse":
        return spec, warnings
    expected_codes = _extract_expected_status_codes(spec)
    if expected_codes and (
        any(c in _NO_BODY_STATUS_CODES for c in expected_codes)
        or not all(200 <= c < 300 for c in expected_codes)
    ):
        return spec, warnings

    new_assertions = [*spec.assertions, AssertionRule(type="json_schema", target="", expected={})]
    spec = spec.model_copy(update={"assertions": new_assertions})
    warnings.append(
        HygieneWarning(
            rule="H3_schema_assertion",
            case_code=spec.case_code,
            case_name=spec.name,
            message="实测响应已确认符合 OpenAPI response_schema，已自动补充 json_schema 契约断言",
            auto_fixed=True,
        )
    )
    return spec, warnings


def _apply_h4_negative_assertions(
    spec: TestCaseSpec,
    endpoint: ApiEndpoint,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    warnings: list[HygieneWarning] = []
    if spec.case_type not in {"negative", "boundary", "security"}:
        return spec, warnings

    # 检查是否存在预期 4xx/5xx 且契约写明了错误体但用例仅断言 status_code 的弱断言
    expected_codes: list[int] = []
    for rule in spec.assertions:
        if rule.type == "status_code":
            if isinstance(rule.expected, int) and not isinstance(rule.expected, bool):
                expected_codes.append(rule.expected)
            elif isinstance(rule.expected, list):
                expected_codes.extend(
                    int(c) for c in rule.expected if isinstance(c, int) and not isinstance(c, bool)
                )

    non_status_content_asserts = [
        r
        for r in spec.assertions
        if r.type not in {"status_code", "response_time_lt", "body_not_contains"}
    ]
    if expected_codes and all(c >= 400 for c in expected_codes) and not non_status_content_asserts:
        err_map = (endpoint.response_schema or {}).get("error_responses")
        if isinstance(err_map, dict):
            has_doc_err_props = False
            for code in expected_codes:
                doc_schema = extract_error_response_schema(err_map, code)
                if (
                    isinstance(doc_schema, dict)
                    and isinstance(doc_schema.get("properties"), dict)
                    and bool(doc_schema["properties"])
                ):
                    has_doc_err_props = True
                    break
            if has_doc_err_props:
                warnings.append(
                    HygieneWarning(
                        rule="H4_weak_negative_assertion",
                        case_code=spec.case_code,
                        case_name=spec.name,
                        message=(
                            "该异常用例仅校验了 HTTP 状态码，但接口契约已声明错误体字段，"
                            "建议补充错误码或错误消息断言以避免因非预期原因通过"
                        ),
                        auto_fixed=False,
                    )
                )

    # 补充防御型堆栈泄露检测断言（若尚无包含 traceback 的 body_not_contains）
    has_traceback_guard = False
    for rule in spec.assertions:
        if rule.type != "body_not_contains":
            continue
        if isinstance(rule.expected, str) and "traceback" in rule.expected.lower():
            has_traceback_guard = True
            break
        if isinstance(rule.expected, list) and any(
            isinstance(item, str) and "traceback" in item.lower() for item in rule.expected
        ):
            has_traceback_guard = True
            break

    if not has_traceback_guard:
        new_assertions = [
            *spec.assertions,
            AssertionRule(
                type="body_not_contains",
                target="",
                expected=_STACK_TRACE_SENTINEL,
            ),
        ]
        spec = spec.model_copy(update={"assertions": new_assertions})

    return spec, warnings


def _is_scalar_candidate_list(val: Any) -> bool:
    return (
        isinstance(val, list)
        and len(val) >= 2
        and all(v is None or isinstance(v, (bool, int, float, str)) for v in val)
    )


def _dedup_preserving_type(items: list[Any]) -> list[Any]:
    seen: set[tuple[type[Any], Any]] = set()
    out: list[Any] = []
    for item in items:
        key = (type(item), item)
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def _apply_h10_eq_candidate_list(
    spec: TestCaseSpec,
    path_types: dict[str, str],
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    """H10：将标量字段上误用 jsonpath_eq 传入候选列表的断言转为 jsonpath_in。"""
    if spec.parameters or spec.data_file:
        return spec, []
    warnings: list[HygieneWarning] = []
    new_assertions: list[AssertionRule] = []
    changed = False

    for rule in spec.assertions:
        if rule.type == "jsonpath_eq" and _is_scalar_candidate_list(rule.expected):
            norm_path = normalize_jsonpath_for_comparison(rule.target)
            field_type = path_types.get(norm_path)
            all_bools = all(isinstance(v, bool) for v in rule.expected)
            if field_type in {"boolean", "string", "integer", "number"} or (
                field_type is None and all_bools
            ):
                deduped = _dedup_preserving_type(rule.expected)
                new_assertions.append(
                    AssertionRule(type="jsonpath_in", target=rule.target, expected=deduped)
                )
                changed = True
                warnings.append(
                    HygieneWarning(
                        rule="H10_eq_candidate_list",
                        case_code=spec.case_code,
                        case_name=spec.name,
                        message=(
                            f"已将 '{rule.target}' 的 jsonpath_eq 候选列表"
                            f" {deduped!r} 改写为 jsonpath_in"
                        ),
                        auto_fixed=True,
                    )
                )
                continue
            warnings.append(
                HygieneWarning(
                    rule="H10_eq_candidate_list",
                    case_code=spec.case_code,
                    case_name=spec.name,
                    message=(
                        f"'{rule.target}' 类型为 {field_type or 'unknown'}，"
                        "未自动改写 jsonpath_eq 列表断言，请人工核对语义"
                    ),
                    auto_fixed=False,
                )
            )
        elif rule.type == "jsonpath_ne" and _is_scalar_candidate_list(rule.expected):
            warnings.append(
                HygieneWarning(
                    rule="H10_eq_candidate_list",
                    case_code=spec.case_code,
                    case_name=spec.name,
                    message=(
                        f"'{rule.target}' 对 jsonpath_ne 传入候选列表，"
                        "当前断言不支持集合排除语义，请人工拆分"
                    ),
                    auto_fixed=False,
                )
            )
        new_assertions.append(rule)

    if not changed:
        return spec, warnings
    candidate = spec.model_copy(update={"assertions": new_assertions})
    checked, ok = _validate_or_rollback(
        spec, candidate, rule="H10_eq_candidate_list", warnings=warnings
    )
    if not ok:
        return spec, [w for w in warnings if not w.auto_fixed]
    return checked, warnings


def _is_status_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 100 <= value <= 599


def _is_valid_status_slot(slot: Any) -> bool:
    if _is_status_int(slot):
        return True
    return (
        isinstance(slot, list)
        and len(slot) > 0
        and all(_is_status_int(item) for item in slot)
    )


def _is_distinct_status_set(items: list[Any]) -> bool:
    return (
        len(items) >= 2
        and all(_is_status_int(item) for item in items)
        and len(set(items)) == len(items)
    )


def _classify_repeat_statuses_expected(
    expected: Any,
    cur_repeat: int,
) -> str:
    """将 repeat_statuses_eq.expected 分类为标量/单元素/已对齐/候选集/固定序列/非法。"""
    if _is_status_int(expected):
        return "scalar"
    if not isinstance(expected, list) or len(expected) == 0:
        return "invalid"
    if len(expected) == 1:
        return "singleton" if _is_valid_status_slot(expected[0]) else "invalid"
    if len(expected) > _MAX_REPEAT_COUNT:
        return "invalid"
    if not all(_is_valid_status_slot(slot) for slot in expected):
        return "invalid"
    if cur_repeat >= 2 and len(expected) == cur_repeat:
        return "aligned"
    if _is_distinct_status_set(expected) and (
        (cur_repeat >= 2 and len(expected) != cur_repeat)
        or (cur_repeat == 1 and len(expected) >= 3)
    ):
        return "candidate_set"
    return "sequence"


def _apply_h11_repeat_assertion_guard(
    spec: TestCaseSpec,
    endpoint: ApiEndpoint | None,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    """H11：对齐 repeat_* 断言与 request.repeat，展开误写的标量/候选集或剥离互斥冲突。"""
    if spec.parameters or spec.data_file:
        return spec, []
    if not any(r.type in _REPEAT_ASSERTION_TYPES for r in spec.assertions):
        return spec, []

    warnings: list[HygieneWarning] = []
    primary_2xx = (
        extract_primary_2xx_status(endpoint.method, endpoint.response_schema or {})
        if endpoint is not None
        else 200
    )

    if spec.load_profile is not None or spec.request.poll_until is not None:
        kept = [r for r in spec.assertions if r.type not in _REPEAT_ASSERTION_TYPES]
        if not kept:
            kept = [AssertionRule(type="status_code", target="", expected=primary_2xx)]
        candidate = spec.model_copy(update={"assertions": kept})
        checked, ok = _validate_or_rollback(
            spec, candidate, rule="H11_repeat_assertion_guard", warnings=warnings
        )
        if ok:
            warnings.append(
                HygieneWarning(
                    rule="H11_repeat_assertion_guard",
                    case_code=spec.case_code,
                    case_name=spec.name,
                    message=(
                        "用例已配置 load_profile 或 poll_until，与重放断言互斥，"
                        "已剥离 repeat_statuses_eq / repeat_consistent_jsonpath"
                    ),
                    auto_fixed=True,
                )
            )
            return checked, warnings
        return spec, warnings

    cur_repeat = spec.request.repeat
    classifications: list[tuple[int, str]] = []
    fixed_lengths: set[int] = set()
    for idx, rule in enumerate(spec.assertions):
        if rule.type != "repeat_statuses_eq":
            continue
        kind = _classify_repeat_statuses_expected(rule.expected, cur_repeat)
        classifications.append((idx, kind))
        if kind in {"aligned", "sequence"}:
            fixed_lengths.add(len(rule.expected))

    if len(fixed_lengths) > 1:
        warnings.append(
            HygieneWarning(
                rule="H11_repeat_assertion_guard",
                case_code=spec.case_code,
                case_name=spec.name,
                message=(
                    f"同用例存在长度矛盾的多条 repeat_statuses_eq 断言（{sorted(fixed_lengths)}），"
                    "未自动修改，请人工核对"
                ),
                auto_fixed=False,
            )
        )
        return spec, warnings

    target_repeat = next(iter(fixed_lengths)) if len(fixed_lengths) == 1 else max(cur_repeat, 2)
    class_map = dict(classifications)
    new_assertions: list[AssertionRule] = []
    change_notes: list[str] = []
    assertions_changed = False

    for idx, rule in enumerate(spec.assertions):
        if rule.type != "repeat_statuses_eq":
            new_assertions.append(rule)
            continue
        kind = class_map[idx]
        exp = rule.expected
        if kind == "aligned":
            new_assertions.append(rule)
        elif kind == "sequence":
            new_assertions.append(rule)
        elif kind == "scalar":
            expanded = [exp] * target_repeat
            new_assertions.append(rule.model_copy(update={"expected": expanded}))
            assertions_changed = True
            change_notes.append(f"标量 {exp!r} 展开为 {expanded!r}")
        elif kind == "singleton":
            expanded = [copy.deepcopy(exp[0]) for _ in range(target_repeat)]
            new_assertions.append(rule.model_copy(update={"expected": expanded}))
            assertions_changed = True
            change_notes.append(f"单元素 {exp!r} 展开为 {expanded!r}")
        elif kind == "candidate_set":
            expanded = [list(exp) for _ in range(target_repeat)]
            new_assertions.append(rule.model_copy(update={"expected": expanded}))
            assertions_changed = True
            change_notes.append(f"候选集 {exp!r} 展开为 {target_repeat} 次重放序列")
        else:
            assertions_changed = True
            change_notes.append(f"剥离非法 repeat_statuses_eq 期望 {exp!r}")

    if not new_assertions:
        new_assertions = [AssertionRule(type="status_code", target="", expected=primary_2xx)]
        assertions_changed = True

    repeat_changed = target_repeat != cur_repeat
    if not repeat_changed and not assertions_changed:
        return spec, []

    old_td_was_default = is_default_test_data(spec.test_data, spec.request)
    candidate = spec.model_copy(update={"assertions": new_assertions})
    if repeat_changed:
        new_req = spec.request.model_copy(update={"repeat": target_repeat})
        candidate = _sync_default_test_data(candidate, new_req, old_td_was_default)
        change_notes.insert(0, f"request.repeat 由 {cur_repeat} 对齐为 {target_repeat}")

    checked, ok = _validate_or_rollback(
        spec, candidate, rule="H11_repeat_assertion_guard", warnings=warnings
    )
    if ok:
        warnings.append(
            HygieneWarning(
                rule="H11_repeat_assertion_guard",
                case_code=spec.case_code,
                case_name=spec.name,
                message="；".join(change_notes),
                auto_fixed=True,
            )
        )
        return checked, warnings
    return spec, warnings


def _apply_h13_no_body_status_guard(
    spec: TestCaseSpec,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    """H13：HEAD 或期望含 204/205/304 的用例剥离无意义 JSON/Schema 响应体断言。"""
    if spec.request.websocket is not None:
        return spec, []
    if spec.parameters or spec.data_file:
        return spec, []
    is_head = spec.request.method.upper() == "HEAD"
    expected_codes = _extract_expected_status_codes(spec)
    has_no_body_code = bool(set(expected_codes) & _NO_BODY_STATUS_CODES)
    if not is_head and not has_no_body_code:
        return spec, []

    strictly_no_body = is_head or (
        bool(expected_codes) and all(c in _NO_BODY_STATUS_CODES for c in expected_codes)
    )
    kept: list[AssertionRule] = []
    removed: list[str] = []
    for rule in spec.assertions:
        if rule.type == "json_schema":
            removed.append("json_schema")
            continue
        if rule.type in _BODY_JSONPATH_ASSERTION_TYPES:
            if rule.type == "jsonpath_exists":
                # 与 H14 共用解析口径，确保 "false"/"0"/0 不会被提前剥离（H14 随后规范为 bool）
                try:
                    expects_absent = _parse_exists_expected(rule.expected) is False
                except ValueError:
                    expects_absent = False
                if expects_absent:
                    kept.append(rule)
                    continue
            removed.append(f"{rule.type}({rule.target})")
            continue
        if strictly_no_body and rule.type in {"body_contains", "repeat_consistent_jsonpath"}:
            removed.append(rule.type)
            continue
        kept.append(rule)

    if not removed:
        return spec, []
    if not kept:
        kept = [r for r in spec.assertions if r.type == "status_code"] or list(
            spec.assertions[:1]
        )

    warnings: list[HygieneWarning] = []
    candidate = spec.model_copy(update={"assertions": kept})
    checked, ok = _validate_or_rollback(
        spec, candidate, rule="H13_no_body_status_guard", warnings=warnings
    )
    if ok:
        scope = "HEAD 请求" if is_head else f"期望状态码 {expected_codes} 含无体响应"
        warnings.append(
            HygieneWarning(
                rule="H13_no_body_status_guard",
                case_code=spec.case_code,
                case_name=spec.name,
                message=f"{scope}，已移除响应体断言：{', '.join(removed)}",
                auto_fixed=True,
            )
        )
        return checked, warnings
    return spec, warnings


def _apply_h14_exists_expected_normalize(
    spec: TestCaseSpec,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    """H14：将 jsonpath_exists / header_exists 的非布尔 expected 规范为显式 bool（跳过模板）。"""
    warnings: list[HygieneWarning] = []
    new_assertions: list[AssertionRule] = []
    changed = False
    for rule in spec.assertions:
        if rule.type in {"jsonpath_exists", "header_exists"} and not isinstance(
            rule.expected, bool
        ):
            if isinstance(rule.expected, str) and "{{" in rule.expected:
                new_assertions.append(rule)
                continue
            try:
                normalized = _parse_exists_expected(rule.expected)
            except ValueError:
                # 非法布尔字面量保留原值，交由后续校验阶段拦截，避免卫生管线崩溃
                new_assertions.append(rule)
                continue
            new_assertions.append(rule.model_copy(update={"expected": normalized}))
            changed = True
            warnings.append(
                HygieneWarning(
                    rule="H14_exists_expected_normalize",
                    case_code=spec.case_code,
                    case_name=spec.name,
                    message=(
                        f"{rule.type}({rule.target!r}) expected={rule.expected!r} "
                        f"已规范化为 {normalized!r}"
                    ),
                    auto_fixed=True,
                )
            )
        else:
            new_assertions.append(rule)
    if not changed:
        return spec, []
    candidate = spec.model_copy(update={"assertions": new_assertions})
    checked, ok = _validate_or_rollback(
        spec, candidate, rule="H14_exists_expected_normalize", warnings=[]
    )
    if not ok:
        return spec, []
    return checked, warnings


def _apply_h15_leak_pattern_schema_conflict(
    spec: TestCaseSpec,
    endpoint: ApiEndpoint | None,
    observation: ProbeObservation | None = None,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    """H15：预期允许 2xx 时，豁免与合法响应属性名子串冲突的 body_not_contains。"""
    if not _expected_allows_2xx(spec):
        return spec, []
    prop_names = _collect_2xx_response_property_names(endpoint, observation)
    if not prop_names:
        return spec, []

    def _conflicts(needle: str) -> str | None:
        low = needle.strip().lower()
        if len(low) < 3:
            return None
        return next((p for p in prop_names if low in p), None)

    new_assertions: list[AssertionRule] = []
    warnings: list[HygieneWarning] = []
    changed = False
    for rule in spec.assertions:
        if rule.type != "body_not_contains":
            new_assertions.append(rule)
            continue
        exp = rule.expected
        if isinstance(exp, str) and "{{" not in exp:
            hit_prop = _conflicts(exp)
            if hit_prop is not None:
                changed = True
                warnings.append(
                    HygieneWarning(
                        rule="H15_leak_pattern_schema_conflict",
                        case_code=spec.case_code,
                        case_name=spec.name,
                        message=(
                            f"body_not_contains({exp!r}) 与合法响应字段 {hit_prop!r} 冲突，已移除"
                        ),
                        auto_fixed=True,
                    )
                )
                continue
            new_assertions.append(rule)
        elif isinstance(exp, list):
            kept: list[Any] = []
            removed: list[str] = []
            for item in exp:
                if isinstance(item, str) and "{{" not in item:
                    hit_prop = _conflicts(item)
                    if hit_prop is not None:
                        removed.append(f"{item}->{hit_prop}")
                        continue
                kept.append(item)
            if removed:
                changed = True
                warnings.append(
                    HygieneWarning(
                        rule="H15_leak_pattern_schema_conflict",
                        case_code=spec.case_code,
                        case_name=spec.name,
                        message=(
                            "body_not_contains 列表中存在与合法响应字段冲突项 "
                            f"{removed!r}，已裁剪"
                        ),
                        auto_fixed=True,
                    )
                )
                if kept:
                    new_assertions.append(rule.model_copy(update={"expected": kept}))
                continue
            new_assertions.append(rule)
        else:
            new_assertions.append(rule)

    if not changed:
        return spec, []
    candidate = spec.model_copy(update={"assertions": new_assertions})
    checked, ok = _validate_or_rollback(
        spec, candidate, rule="H15_leak_pattern_schema_conflict", warnings=[]
    )
    if not ok:
        return spec, []
    return checked, warnings


def _apply_h18_body_text_assertion_hygiene(
    spec: TestCaseSpec,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    """H18：修复 body_not_contains / body_contains 的错位 target 与空 expected 无效断言。"""
    warnings: list[HygieneWarning] = []
    new_assertions: list[AssertionRule] = []
    changed = False

    for rule in spec.assertions:
        if rule.type == "body_not_contains":
            exp = rule.expected
            target_str = rule.target.strip() if isinstance(rule.target, str) else ""
            if isinstance(exp, list):
                cleaned_items = [
                    str(item) for item in exp if item is not None and str(item) != ""
                ]
                if cleaned_items:
                    if len(cleaned_items) != len(exp):
                        changed = True
                        new_assertions.append(rule.model_copy(update={"expected": cleaned_items}))
                        warnings.append(
                            HygieneWarning(
                                rule="H18_body_text_assertion_hygiene",
                                case_code=spec.case_code,
                                case_name=spec.name,
                                message="已过滤 body_not_contains 列表中的空值项",
                                auto_fixed=True,
                            )
                        )
                    else:
                        new_assertions.append(rule)
                    continue
                if target_str:
                    changed = True
                    new_assertions.append(
                        rule.model_copy(update={"target": "", "expected": target_str})
                    )
                    warnings.append(
                        HygieneWarning(
                            rule="H18_body_text_assertion_hygiene",
                            case_code=spec.case_code,
                            case_name=spec.name,
                            message=(
                                f"body_not_contains expected 为空，已将错位 target {target_str!r} "
                                "归位至 expected"
                            ),
                            auto_fixed=True,
                        )
                    )
                else:
                    changed = True
                    warnings.append(
                        HygieneWarning(
                            rule="H18_body_text_assertion_hygiene",
                            case_code=spec.case_code,
                            case_name=spec.name,
                            message="已移除无有效禁止子串的空 body_not_contains 断言",
                            auto_fixed=True,
                        )
                    )
                continue

            has_expected = exp is not None and str(exp) != ""
            if has_expected:
                new_assertions.append(rule)
            elif target_str:
                changed = True
                new_assertions.append(
                    rule.model_copy(update={"target": "", "expected": target_str})
                )
                warnings.append(
                    HygieneWarning(
                        rule="H18_body_text_assertion_hygiene",
                        case_code=spec.case_code,
                        case_name=spec.name,
                        message=(
                            f"body_not_contains expected 为空，已将错位 target {target_str!r} "
                            "归位至 expected"
                        ),
                        auto_fixed=True,
                    )
                )
            else:
                changed = True
                warnings.append(
                    HygieneWarning(
                        rule="H18_body_text_assertion_hygiene",
                        case_code=spec.case_code,
                        case_name=spec.name,
                        message="已移除无有效禁止子串的空 body_not_contains 断言",
                        auto_fixed=True,
                    )
                )
            continue

        if rule.type == "body_contains":
            exp = rule.expected
            target_str = rule.target.strip() if isinstance(rule.target, str) else ""
            has_expected = exp is not None and str(exp) != ""
            if has_expected:
                new_assertions.append(rule)
            elif target_str:
                changed = True
                new_assertions.append(
                    rule.model_copy(update={"target": "", "expected": target_str})
                )
                warnings.append(
                    HygieneWarning(
                        rule="H18_body_text_assertion_hygiene",
                        case_code=spec.case_code,
                        case_name=spec.name,
                        message=(
                            f"body_contains expected 为空，已将错位 target {target_str!r} "
                            "归位至 expected"
                        ),
                        auto_fixed=True,
                    )
                )
            else:
                changed = True
                warnings.append(
                    HygieneWarning(
                        rule="H18_body_text_assertion_hygiene",
                        case_code=spec.case_code,
                        case_name=spec.name,
                        message="已移除无有效子串的空 body_contains 断言",
                        auto_fixed=True,
                    )
                )
            continue

        new_assertions.append(rule)

    if not changed:
        return spec, []
    if not new_assertions:
        kept_status = [r for r in spec.assertions if r.type == "status_code"]
        new_assertions = kept_status or list(spec.assertions[:1])
    candidate = spec.model_copy(update={"assertions": new_assertions})
    checked, ok = _validate_or_rollback(
        spec, candidate, rule="H18_body_text_assertion_hygiene", warnings=[]
    )
    if not ok:
        return spec, []
    return checked, warnings


def _is_graphql_case(spec: TestCaseSpec, endpoint: ApiEndpoint | None) -> bool:
    if spec.request.graphql is not None:
        return True
    if endpoint is not None and isinstance(endpoint.request_schema, dict):
        if endpoint.request_schema.get("protocol") == "graphql":
            return True
    return False


def _has_graphql_errors_absent_assertion(spec: TestCaseSpec) -> bool:
    for rule in spec.assertions:
        tgt = (rule.target or "").strip()
        if tgt not in {"$.errors", "$['errors']", '$["errors"]'}:
            continue
        if rule.type == "jsonpath_exists":
            try:
                expects_absent = _parse_exists_expected(rule.expected) is False
            except ValueError:
                # 模板/非法布尔值无法判定为“明确不存在”，视为已有守卫避免重复改写
                return True
            if expects_absent:
                return True
        if rule.type == "jsonpath_len_eq" and rule.expected == 0:
            return True
    return False


def _has_graphql_errors_check_assertion(spec: TestCaseSpec) -> bool:
    for rule in spec.assertions:
        tgt = (rule.target or "").strip()
        if tgt.startswith(("$.errors", "$['errors']", '$["errors"]')):
            if rule.type == "jsonpath_exists":
                try:
                    expects_absent = _parse_exists_expected(rule.expected) is False
                except ValueError:
                    # 模板/非法布尔值视为已有校验，避免追加重复断言或崩溃
                    return True
                if expects_absent:
                    continue
            return True
    return False


def _ddt_row_is_success_only(row: dict[str, Any]) -> bool:
    raw_status = row.get("expected_status")
    if isinstance(raw_status, int) and not isinstance(raw_status, bool):
        return 200 <= raw_status < 300
    if isinstance(raw_status, list) and raw_status:
        codes = [
            int(c) for c in raw_status
            if isinstance(c, int) and not isinstance(c, bool)
        ]
        return bool(codes) and all(200 <= code < 300 for code in codes)
    return False


def _ddt_has_normal_rows(spec: TestCaseSpec) -> bool:
    """判断 DDT 用例是否混入正向/合法临界成功行（此类行不应统一断言 $.errors）。"""
    probe_points: list[str] = []
    for row in spec.parameters or []:
        if not isinstance(row, dict):
            continue
        if row.get("probe_point") is not None:
            probe_points.append(str(row.get("probe_point")))
        row_name = str(row.get("row_name") or "")
        if "OnPoint" in row_name or "合法" in row_name:
            return True
        if _ddt_row_is_success_only(row):
            return True
    probe_points.extend(str(pt) for pt in spec.coverage_points or [])
    return any(
        pp.startswith(("positive:", "boundary:on_point:")) or ":on_point:" in pp
        for pp in probe_points
    )


def _ddt_status_200_compat(
    spec: TestCaseSpec, expected_codes: list[int]
) -> tuple[bool, bool]:
    """返回 (任一行允许 200, 全部行均允许 200)；用于判断能否统一断言 $.errors。"""
    if expected_codes:
        allows = 200 in expected_codes
        return allows, allows
    row_lists: list[list[int]] = []
    for row in spec.parameters or []:
        if not isinstance(row, dict):
            continue
        raw_status = row.get("expected_status")
        if isinstance(raw_status, int) and not isinstance(raw_status, bool):
            row_lists.append([raw_status])
        elif isinstance(raw_status, list):
            codes = [
                int(c) for c in raw_status
                if isinstance(c, int) and not isinstance(c, bool)
            ]
            if codes:
                row_lists.append(codes)
    if not row_lists:
        return True, True
    return (
        any(200 in codes for codes in row_lists),
        all(200 in codes for codes in row_lists),
    )


def _apply_h20_graphql_ddt_guard(
    spec: TestCaseSpec,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    """H20 DDT 分支：纯负向 GraphQL DDT 补齐 $.errors 校验，混合成功行仅给出引导告警。"""
    expected_codes = _extract_expected_status_codes(spec)
    any_200, all_allow_200 = _ddt_status_200_compat(spec, expected_codes)
    if not any_200:
        return spec, []
    if _has_graphql_errors_check_assertion(spec):
        return spec, []

    warnings: list[HygieneWarning] = []
    if _ddt_has_normal_rows(spec) or not all_allow_200:
        warnings.append(
            HygieneWarning(
                rule="H20_graphql_errors_guard",
                case_code=spec.case_code,
                case_name=spec.name,
                message=(
                    "GraphQL 异常/边界 DDT 用例混入正常成功行或状态码非全量兼容 200，"
                    "无法统一断言 $.errors；建议拆分纯负向 DDT 并补充 $.errors 校验"
                ),
                auto_fixed=False,
            )
        )
        return spec, warnings

    base_assertions: list[AssertionRule] = []
    for rule in spec.assertions:
        if (
            rule.type == "jsonpath_exists"
            and (rule.target or "").strip() in {"$.errors", "$['errors']", '$["errors"]'}
        ):
            try:
                expects_absent = _parse_exists_expected(rule.expected) is False
            except ValueError:
                # 模板/非法布尔值保留原断言，交由校验阶段拦截
                expects_absent = False
            if expects_absent:
                continue
        base_assertions.append(rule)
    new_assertions = [
        *base_assertions,
        AssertionRule(type="jsonpath_exists", target="$.errors", expected=True),
    ]
    candidate = spec.model_copy(update={"assertions": new_assertions})
    checked, ok = _validate_or_rollback(
        spec, candidate, rule="H20_graphql_errors_guard", warnings=warnings
    )
    if not ok:
        return spec, warnings
    warnings.append(
        HygieneWarning(
            rule="H20_graphql_errors_guard",
            case_code=spec.case_code,
            case_name=spec.name,
            message=(
                "GraphQL 纯负向 DDT 用例允许 HTTP 200 但缺失 $.errors 校验，"
                "已自动补充 jsonpath_exists($.errors, true)"
            ),
            auto_fixed=True,
        )
    )
    return checked, warnings


def _apply_h20_graphql_errors_guard(
    spec: TestCaseSpec,
    endpoint: ApiEndpoint | None,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    """H20：GraphQL 正向用例自动补齐 $.errors 不存在校验，负向/安全 200 用例校验错误结构。"""
    is_ddt = bool(spec.parameters or spec.data_file)
    if is_ddt:
        if not _is_graphql_case(spec, endpoint):
            return spec, []
        if spec.case_type in {"negative", "boundary", "security"}:
            return _apply_h20_graphql_ddt_guard(spec)
        return spec, []
    if not _is_graphql_case(spec, endpoint):
        return spec, []

    warnings: list[HygieneWarning] = []
    if spec.case_type == "positive":
        if _has_graphql_errors_absent_assertion(spec):
            return spec, []
        new_assertions = [
            *spec.assertions,
            AssertionRule(type="jsonpath_exists", target="$.errors", expected=False),
        ]
        candidate = spec.model_copy(update={"assertions": new_assertions})
        checked, ok = _validate_or_rollback(
            spec, candidate, rule="H20_graphql_errors_guard", warnings=warnings
        )
        if ok:
            warnings.append(
                HygieneWarning(
                    rule="H20_graphql_errors_guard",
                    case_code=spec.case_code,
                    case_name=spec.name,
                    message=(
                        "GraphQL 正向用例缺失 $.errors 校验，"
                        "已自动补充 jsonpath_exists($.errors, false)"
                    ),
                    auto_fixed=True,
                )
            )
            return checked, warnings
        return spec, warnings

    if spec.case_type in {"negative", "boundary", "security"}:
        expected_codes = _extract_expected_status_codes(spec)
        allows_200 = not expected_codes or 200 in expected_codes
        if allows_200 and not _has_graphql_errors_check_assertion(spec):
            warnings.append(
                HygieneWarning(
                    rule="H20_graphql_errors_guard",
                    case_code=spec.case_code,
                    case_name=spec.name,
                    message=(
                        "GraphQL 异常/安全用例允许 HTTP 200 但未校验 $.errors 响应结构，"
                        "建议补充 jsonpath_exists($.errors, true) 或 $.errors[0].message 断言"
                    ),
                    auto_fixed=False,
                )
            )
    return spec, warnings
