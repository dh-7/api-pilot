"""鉴权领域卫生规则：H5 / H9 / H12 / H19。"""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping
from typing import Any

from api_pilot.models import ApiEndpoint
from api_pilot.schemas.test_case import (
    AssertionRule,
    TestCaseSpec,
    build_default_test_data,
    is_default_test_data,
)
from api_pilot.services.ai_gen.auth_posture import (
    _AUTH_PLACEHOLDER_TOKEN_RE,
    _DEFAULT_AUTH_PLACEHOLDER_RE,
    AuthPosture,
)
from api_pilot.services.hygiene.helpers import (
    _AUTH_EXCLUDE_RE,
    _BAD_TOKEN_INTENT_RE,
    _BODY_JSONPATH_ASSERTION_TYPES,
    _RBAC_EXCLUDE_RE,
    _UNAUTH_INTENT_RE,
    HygieneWarning,
    _endpoint_2xx_codes,
    _extract_expected_status_codes,
    _sync_default_test_data,
    _validate_or_rollback,
)


def _assertion_expects_only_unauthorized(spec: TestCaseSpec) -> bool:
    """判断 status_code 断言是否仅期望 401/403 未授权状态。"""
    codes: list[int] = []
    for rule in spec.assertions:
        if rule.type != "status_code":
            continue
        exp = rule.expected
        if isinstance(exp, bool):
            continue
        if isinstance(exp, int):
            codes.append(exp)
        elif isinstance(exp, list):
            for item in exp:
                if isinstance(item, bool):
                    continue
                if isinstance(item, int):
                    codes.append(item)
                elif isinstance(item, str) and item.strip().isdigit():
                    codes.append(int(item.strip()))
        elif isinstance(exp, str):
            codes.extend(int(tok) for tok in re.findall(r"\d+", exp))
    return bool(codes) and all(code in {401, 403} for code in codes)


def _lookup_profile_managed_headers(
    profile_name: str | None,
    profile_managed_headers: Mapping[str, Collection[str]] | None,
) -> Collection[str] | None:
    """按 auth_profile 查找槽位托管的鉴权头集合，兼容大小写与首尾空白。"""
    key = (profile_name or "").strip()
    if not key or not profile_managed_headers:
        return None
    if key in profile_managed_headers:
        return profile_managed_headers[key]
    lower_key = key.lower()
    for raw_key, raw_headers in profile_managed_headers.items():
        if str(raw_key).strip().lower() == lower_key:
            return raw_headers
    return None


def _build_clear_header_names(
    inject_header: str,
    *collections: Collection[str] | None,
) -> dict[str, str]:
    """合并主注入头与各托管头集合，返回 小写头名 -> 展示头名 的有序映射。"""
    ordered: dict[str, str] = {}
    primary = (inject_header or "").strip() or "Authorization"
    ordered[primary.lower()] = primary
    for collection in collections:
        if not collection:
            continue
        for raw_name in collection:
            name = str(raw_name).strip()
            if name:
                ordered.setdefault(name.lower(), name)
    return ordered


def _clear_auth_headers(
    headers: Mapping[str, Any],
    target_names: Mapping[str, str],
) -> tuple[dict[str, Any], list[str], bool]:
    """显式清零目标鉴权头，返回 (新请求头, 已清理头名列表, 是否有变更)。"""
    new_headers: dict[str, Any] = {}
    cleared: list[str] = []
    handled: set[str] = set()
    changed = False
    for raw_key, raw_value in headers.items():
        lower = str(raw_key).strip().lower()
        canonical = target_names.get(lower)
        if canonical is None:
            new_headers[raw_key] = raw_value
            continue
        if lower in handled:
            if raw_value != "":
                changed = True
                cleared.append(canonical)
            continue
        handled.add(lower)
        if raw_value != "":
            new_headers[canonical] = ""
            changed = True
            cleared.append(canonical)
        elif str(raw_key) != canonical:
            new_headers[canonical] = ""
            changed = True
            cleared.append(canonical)
        else:
            new_headers[raw_key] = ""
    for lower, canonical in target_names.items():
        if lower in handled:
            continue
        new_headers[canonical] = ""
        changed = True
        cleared.append(canonical)
    return new_headers, list(dict.fromkeys(cleared)), changed


def _apply_h5_unauth_header_guard(
    spec: TestCaseSpec,
    *,
    inject_header: str = "Authorization",
    managed_auth_headers: Collection[str] | None = None,
    profile_managed_headers: Mapping[str, Collection[str]] | None = None,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    """H5：未授权用例显式清零全部托管鉴权头，阻止环境静默注入合法凭据。"""
    if spec.case_type not in {"security", "negative"}:
        return spec, []
    if not _assertion_expects_only_unauthorized(spec):
        return spec, []

    combined_text = " ".join([spec.name, *spec.coverage_points])
    if not _UNAUTH_INTENT_RE.search(combined_text):
        return spec, []
    if _AUTH_EXCLUDE_RE.search(combined_text):
        return spec, []

    profile_headers = _lookup_profile_managed_headers(
        spec.auth_profile, profile_managed_headers
    )
    target_names = _build_clear_header_names(
        inject_header, profile_headers, managed_auth_headers
    )
    existing_headers = dict(spec.request.headers or {})
    cleared_headers, cleared_names, changed = _clear_auth_headers(
        existing_headers, target_names
    )
    if not changed:
        return spec, []

    new_req = spec.request.model_copy(update={"headers": cleared_headers})
    updates: dict[str, Any] = {"request": new_req}
    if is_default_test_data(spec.test_data, spec.request):
        updates["test_data"] = build_default_test_data(new_req)
    spec = spec.model_copy(update=updates)

    cleared_desc = ", ".join(f"'{name}'" for name in cleared_names)
    warning = HygieneWarning(
        rule="H5_unauth_header_guard",
        case_code=spec.case_code,
        case_name=spec.name,
        message=(
            f"未授权安全用例已显式清空托管鉴权头 {cleared_desc}，"
            "防止环境自动鉴权覆盖"
        ),
        auto_fixed=True,
    )
    return spec, [warning]


def _collect_h9_clear_targets(
    spec: TestCaseSpec,
    *,
    existing_headers: Mapping[str, Any],
    inject_header: str,
    managed_auth_headers: Collection[str] | None,
    profile_managed_headers: Mapping[str, Collection[str]] | None,
) -> dict[str, str]:
    """汇总 H9 公开接口须显式清零的全部托管鉴权头，并沿用请求头原始大小写。"""
    existing_display: dict[str, str] = {}
    for raw_key in existing_headers:
        name = str(raw_key).strip()
        if name:
            existing_display.setdefault(name.lower(), name)

    def _present(raw_headers: Collection[str | None] | None) -> list[str]:
        if not raw_headers:
            return []
        names: list[str] = []
        for raw_name in raw_headers:
            if raw_name is None:
                continue
            name = str(raw_name).strip()
            if name:
                names.append(name)
        return names

    profile_headers: list[str] = []
    if profile_managed_headers:
        current = _lookup_profile_managed_headers(
            spec.auth_profile, profile_managed_headers
        )
        profile_headers.extend(_present(current))
        for headers in profile_managed_headers.values():
            profile_headers.extend(_present(headers))

    primary = (inject_header or "Authorization").strip() or "Authorization"
    target_names = _build_clear_header_names(
        primary,
        managed_auth_headers,
        profile_headers,
    )
    for lower in list(target_names):
        display = existing_display.get(lower)
        if display is not None:
            target_names[lower] = display
    return target_names


def _h9_clear_managed_credentials(
    spec: TestCaseSpec,
    *,
    inject_header: str,
    managed_auth_headers: Collection[str] | None,
    profile_managed_headers: Mapping[str, Collection[str]] | None,
) -> tuple[dict[str, Any], list[str], bool, bool]:
    """H9：清零公开接口全部托管头，并判断是否需要把命名 auth_profile 重置为 none。"""
    existing_headers = dict(spec.request.headers or {})
    target_names = _collect_h9_clear_targets(
        spec,
        existing_headers=existing_headers,
        inject_header=inject_header,
        managed_auth_headers=managed_auth_headers,
        profile_managed_headers=profile_managed_headers,
    )
    cleared_headers, cleared_names, headers_changed = _clear_auth_headers(
        existing_headers, target_names
    )
    raw_profile = spec.auth_profile
    profile_reset = (
        raw_profile is not None and str(raw_profile).strip().lower() != "none"
    )
    return cleared_headers, cleared_names, headers_changed, profile_reset


def _apply_h9_public_ddt_cleanup(
    spec: TestCaseSpec,
    *,
    inject_header: str,
    managed_auth_headers: Collection[str] | None,
    profile_managed_headers: Mapping[str, Collection[str]] | None,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    """H9-DDT：公开接口参数化用例清零托管鉴权头并重置命名槽位，不改写参数化断言。"""
    raw_profile = spec.auth_profile
    profile_text = str(raw_profile).strip() if raw_profile is not None else ""
    profile_is_named = bool(profile_text) and profile_text.lower() != "none"
    unauthorized_case = spec.case_type in {"security", "negative"}
    header_name = (inject_header or "Authorization").strip() or "Authorization"
    existing_headers = dict(spec.request.headers or {})
    target_names = _collect_h9_clear_targets(
        spec,
        existing_headers=existing_headers,
        inject_header=header_name,
        managed_auth_headers=managed_auth_headers,
        profile_managed_headers=profile_managed_headers,
    )
    had_nonempty_managed = any(
        str(key).strip().lower() in target_names and str(value or "").strip() != ""
        for key, value in existing_headers.items()
    )
    if not profile_is_named and not unauthorized_case and not had_nonempty_managed:
        return spec, []
    (
        cleared_headers,
        cleared_names,
        headers_changed,
        profile_reset,
    ) = _h9_clear_managed_credentials(
        spec,
        inject_header=header_name,
        managed_auth_headers=managed_auth_headers,
        profile_managed_headers=profile_managed_headers,
    )
    has_managed_auth = bool(
        managed_auth_headers and any(str(name).strip() for name in managed_auth_headers)
    )
    force_none = profile_reset or (not profile_text and has_managed_auth)

    warnings: list[HygieneWarning] = []
    updates: dict[str, Any] = {}
    if headers_changed:
        new_req = spec.request.model_copy(update={"headers": cleared_headers})
        old_td_was_default = is_default_test_data(spec.test_data, spec.request)
        updates["request"] = new_req
        if old_td_was_default:
            updates["test_data"] = build_default_test_data(new_req)
    if force_none:
        updates["auth_profile"] = "none"
    if not updates:
        return spec, []
    candidate = spec.model_copy(update=updates)
    checked, ok = _validate_or_rollback(
        spec, candidate, rule="H9_public_endpoint_auth", warnings=warnings
    )
    if not ok or not (force_none or had_nonempty_managed):
        return checked, warnings
    cleared_desc = ", ".join(f"'{name}'" for name in cleared_names) or f"'{header_name}'"
    message = f"公开接口未声明鉴权，已清空 DDT 用例托管鉴权头 {cleared_desc}"
    if force_none:
        message += "，并将 auth_profile 重置为 'none' 以阻断执行期槽位注入"
    warnings.append(
        HygieneWarning(
            rule="H9_public_endpoint_auth",
            case_code=spec.case_code,
            case_name=spec.name,
            message=message,
            auto_fixed=True,
        )
    )
    return checked, warnings


def _apply_h9_public_endpoint_auth(
    spec: TestCaseSpec,
    endpoint: ApiEndpoint | None,
    *,
    auth_posture: AuthPosture,
    inject_header: str,
    managed_auth_headers: Collection[str] | None = None,
    profile_managed_headers: Mapping[str, Collection[str]] | None = None,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    """H9：将公开免鉴权接口上误生成的“须返回 401/403”用例改写为匿名/健壮性校验。"""
    if auth_posture != "public":
        return spec, []
    if spec.parameters or spec.data_file:
        return _apply_h9_public_ddt_cleanup(
            spec,
            inject_header=inject_header,
            managed_auth_headers=managed_auth_headers,
            profile_managed_headers=profile_managed_headers,
        )
    if spec.case_type not in {"security", "negative"}:
        return spec, []
    expected_codes = _extract_expected_status_codes(spec)
    if not expected_codes or not all(c in {401, 403} for c in expected_codes):
        return spec, []

    combined_text = " ".join([spec.name, *spec.coverage_points])
    ok_codes = _endpoint_2xx_codes(endpoint)
    ok_expected: int | list[int] = ok_codes[0] if len(ok_codes) == 1 else list(ok_codes)
    warnings: list[HygieneWarning] = []

    if _UNAUTH_INTENT_RE.search(combined_text) and not _AUTH_EXCLUDE_RE.search(combined_text):
        new_assertions: list[AssertionRule] = []
        for rule in spec.assertions:
            if rule.type in _BODY_JSONPATH_ASSERTION_TYPES:
                continue
            if rule.type == "status_code":
                new_assertions.append(rule.model_copy(update={"expected": ok_expected}))
            else:
                new_assertions.append(rule)
        if not any(r.type == "status_code" for r in new_assertions):
            new_assertions.insert(
                0, AssertionRule(type="status_code", target="", expected=ok_expected)
            )

        header_name = (inject_header or "Authorization").strip() or "Authorization"
        (
            cleared_headers,
            cleared_names,
            headers_changed,
            profile_reset,
        ) = _h9_clear_managed_credentials(
            spec,
            inject_header=header_name,
            managed_auth_headers=managed_auth_headers,
            profile_managed_headers=profile_managed_headers,
        )
        has_managed_auth = bool(
            managed_auth_headers and any(str(name).strip() for name in managed_auth_headers)
        )
        raw_profile_text = (
            str(spec.auth_profile).strip() if spec.auth_profile is not None else ""
        )
        force_none = profile_reset or (not raw_profile_text and has_managed_auth)
        old_td_was_default = is_default_test_data(spec.test_data, spec.request)
        new_req = (
            spec.request.model_copy(update={"headers": cleared_headers})
            if headers_changed
            else spec.request
        )

        new_cov = [pt for pt in spec.coverage_points if pt != "security:missing_auth"]
        candidate_updates: dict[str, Any] = {
            "assertions": new_assertions,
            "coverage_points": new_cov,
            "expected_result": (
                f"公开接口（契约未声明鉴权）清空凭据仍应正常返回 {ok_expected} 且不泄露堆栈"
            ),
        }
        if force_none:
            candidate_updates["auth_profile"] = "none"
        candidate = spec.model_copy(update=candidate_updates)
        candidate = _sync_default_test_data(candidate, new_req, old_td_was_default)
        checked, ok = _validate_or_rollback(
            spec, candidate, rule="H9_public_endpoint_auth", warnings=warnings
        )
        if ok:
            cleared_desc = (
                ", ".join(f"'{name}'" for name in cleared_names) or f"'{header_name}'"
            )
            profile_note = (
                "并将 auth_profile 重置为 'none' 以阻断执行期槽位注入"
                if force_none
                else ""
            )
            warnings.append(
                HygieneWarning(
                    rule="H9_public_endpoint_auth",
                    case_code=spec.case_code,
                    case_name=spec.name,
                    message=(
                        f"公开接口未声明鉴权，已将缺失凭据断言改写为 {ok_expected} "
                        f"并清空托管鉴权头 {cleared_desc}{profile_note}，"
                        "同时移除残留错误体 JSONPath 断言"
                    ),
                    auto_fixed=True,
                )
            )
        return checked, warnings

    if _BAD_TOKEN_INTENT_RE.search(combined_text) and not _RBAC_EXCLUDE_RE.search(combined_text):
        robust_codes = list(dict.fromkeys([*ok_codes, 401, 403]))
        new_assertions = []
        for rule in spec.assertions:
            if rule.type in _BODY_JSONPATH_ASSERTION_TYPES:
                continue
            if rule.type == "status_code":
                new_assertions.append(rule.model_copy(update={"expected": robust_codes}))
            else:
                new_assertions.append(rule)
        if not any(r.type == "status_code" for r in new_assertions):
            new_assertions.insert(
                0, AssertionRule(type="status_code", target="", expected=robust_codes)
            )
        header_name = (inject_header or "Authorization").strip() or "Authorization"
        (
            cleared_headers,
            cleared_names,
            headers_changed,
            profile_reset,
        ) = _h9_clear_managed_credentials(
            spec,
            inject_header=header_name,
            managed_auth_headers=managed_auth_headers,
            profile_managed_headers=profile_managed_headers,
        )
        has_managed_auth = bool(
            managed_auth_headers and any(str(name).strip() for name in managed_auth_headers)
        )
        raw_profile_text = (
            str(spec.auth_profile).strip() if spec.auth_profile is not None else ""
        )
        force_none = profile_reset or (not raw_profile_text and has_managed_auth)
        old_td_was_default = is_default_test_data(spec.test_data, spec.request)
        new_req = (
            spec.request.model_copy(update={"headers": cleared_headers})
            if headers_changed
            else spec.request
        )
        new_cov = [pt for pt in spec.coverage_points if pt != "security:invalid_token"]
        candidate_updates = {
            "assertions": new_assertions,
            "coverage_points": new_cov,
            "expected_result": (
                f"公开接口携带无效/过期凭据时应健壮返回 {robust_codes} 且不泄露堆栈"
            ),
        }
        if force_none:
            candidate_updates["auth_profile"] = "none"
        candidate = spec.model_copy(update=candidate_updates)
        if headers_changed:
            candidate = _sync_default_test_data(candidate, new_req, old_td_was_default)
        checked, ok = _validate_or_rollback(
            spec, candidate, rule="H9_public_endpoint_auth", warnings=warnings
        )
        if ok:
            cleared_desc = (
                ", ".join(f"'{name}'" for name in cleared_names) or f"'{header_name}'"
            )
            profile_note = (
                "并将 auth_profile 重置为 'none' 以阻断执行期槽位注入"
                if force_none
                else ""
            )
            warnings.append(
                HygieneWarning(
                    rule="H9_public_endpoint_auth",
                    case_code=spec.case_code,
                    case_name=spec.name,
                    message=(
                        f"公开接口未声明鉴权，已将无效凭据断言改写为健壮性集合 {robust_codes} "
                        f"并清空托管鉴权头 {cleared_desc}{profile_note}，"
                        "同时移除残留错误体 JSONPath 断言"
                    ),
                    auto_fixed=True,
                )
            )
        return checked, warnings

    return spec, []


def _apply_h12_env_managed_auth_header(
    spec: TestCaseSpec,
    *,
    managed_auth_headers: Collection[str] | None,
    extracted_vars: Collection[str] | None,
    profile_managed_headers: Mapping[str, Collection[str]] | None = None,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    """H12：移除环境已接管的冗余 {{auth_token}}/{{api_key}} 头，并固化拼接篡改头。"""
    if spec.parameters or spec.data_file:
        return spec, []
    if not spec.request.headers:
        return spec, []

    profile_key = (spec.auth_profile or "").strip()
    active_managed: Collection[str] | None
    if profile_key:
        matched = _lookup_profile_managed_headers(profile_key, profile_managed_headers)
        if matched is not None:
            active_managed = matched
        elif profile_key.lower() == "none":
            # 未显式声明 'none' 槽位时安全退回环境默认托管头
            active_managed = managed_auth_headers
        else:
            return spec, []
    else:
        active_managed = managed_auth_headers

    if not active_managed:
        return spec, []

    managed_lower = {str(h).strip().lower() for h in active_managed if str(h).strip()}
    if not managed_lower:
        return spec, []
    ext_set = {str(v).strip() for v in (extracted_vars or ()) if str(v).strip()}

    new_headers: dict[str, Any] = {}
    notes: list[str] = []
    changed = False
    for hk, hv in spec.request.headers.items():
        if str(hk).strip().lower() not in managed_lower or not isinstance(hv, str):
            new_headers[hk] = hv
            continue
        exact_m = _DEFAULT_AUTH_PLACEHOLDER_RE.match(hv)
        if exact_m is not None:
            vname = exact_m.group(1)
            if vname not in ext_set:
                changed = True
                notes.append(f"移除冗余环境接管头 '{hk}'")
                continue
            new_headers[hk] = hv
            continue
        if (
            not hv.lstrip().lower().startswith("basic ")
            and _AUTH_PLACEHOLDER_TOKEN_RE.search(hv)
        ):
            replaced_any = False

            def _replace_tok(match: re.Match[str]) -> str:
                nonlocal replaced_any
                tok_name = match.group(1)
                if tok_name in ext_set:
                    return match.group(0)
                replaced_any = True
                return "invalid_tampered_token"

            new_val = _AUTH_PLACEHOLDER_TOKEN_RE.sub(_replace_tok, hv)
            if replaced_any:
                new_headers[hk] = new_val
                changed = True
                notes.append(f"固化拼接篡改头 '{hk}' 中的未定义默认占位符")
                continue
        new_headers[hk] = hv

    if not changed:
        return spec, []

    old_td_was_default = is_default_test_data(spec.test_data, spec.request)
    new_req = spec.request.model_copy(update={"headers": new_headers})
    candidate = _sync_default_test_data(spec, new_req, old_td_was_default)
    warnings: list[HygieneWarning] = []
    checked, ok = _validate_or_rollback(
        spec, candidate, rule="H12_env_managed_auth_header", warnings=warnings
    )
    if ok:
        warnings.append(
            HygieneWarning(
                rule="H12_env_managed_auth_header",
                case_code=spec.case_code,
                case_name=spec.name,
                message="；".join(notes),
                auto_fixed=True,
            )
        )
        return checked, warnings
    return spec, warnings


def _apply_h19_auth_profile_hygiene(
    spec: TestCaseSpec,
    *,
    valid_auth_profiles: Collection[str] | None,
    has_default_auth: bool = False,
    recommended_auth_profile: str | None = None,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    """H19：对照目标环境已声明的 auth_profiles 归一化或回退非法 auth_profile。"""
    if valid_auth_profiles is None:
        return spec, []
    orig_profile = spec.auth_profile
    if orig_profile is None:
        return spec, []

    raw_profile = str(orig_profile).strip()
    if not raw_profile:
        return spec.model_copy(update={"auth_profile": None}), []

    if raw_profile.lower() == "none":
        if orig_profile == "none":
            return spec, []
        return (
            spec.model_copy(update={"auth_profile": "none"}),
            [
                HygieneWarning(
                    rule="H19_invalid_auth_profile",
                    case_code=spec.case_code,
                    case_name=spec.name,
                    message=f"已将 auth_profile {orig_profile!r} 规范化为 'none'",
                    auto_fixed=True,
                )
            ],
        )

    if raw_profile.lower() == "default":
        return (
            spec.model_copy(update={"auth_profile": None}),
            [
                HygieneWarning(
                    rule="H19_invalid_auth_profile",
                    case_code=spec.case_code,
                    case_name=spec.name,
                    message=(
                        f"已将 auth_profile {orig_profile!r} 归一化为默认鉴权（None），"
                        "避免执行器报 Unknown auth_profile 'default'"
                    ),
                    auto_fixed=True,
                )
            ],
        )

    valid_list = [str(p).strip() for p in valid_auth_profiles if str(p).strip()]
    if raw_profile in valid_list:
        if orig_profile == raw_profile:
            return spec, []
        return spec.model_copy(update={"auth_profile": raw_profile}), []

    lower_matches: dict[str, list[str]] = {}
    for pname in valid_list:
        lower_matches.setdefault(pname.lower(), []).append(pname)
    exact_ci = lower_matches.get(raw_profile.lower(), [])
    if len(exact_ci) == 1:
        canonical = exact_ci[0]
        return (
            spec.model_copy(update={"auth_profile": canonical}),
            [
                HygieneWarning(
                    rule="H19_invalid_auth_profile",
                    case_code=spec.case_code,
                    case_name=spec.name,
                    message=f"已修正 auth_profile 大小写：{orig_profile!r} -> {canonical!r}",
                    auto_fixed=True,
                )
            ],
        )

    # 未声明的未知槽位：按用例意图安全回退并留痕提示人工复核
    intent_text = " ".join(
        [
            spec.name,
            " ".join(spec.preconditions),
            " ".join(spec.coverage_points),
        ]
    )
    fallback: str | None
    fallback_desc: str
    if _UNAUTH_INTENT_RE.search(intent_text) and not _AUTH_EXCLUDE_RE.search(intent_text):
        fallback = "none"
        fallback_desc = "'none'（匿名未授权）"
    elif (
        recommended_auth_profile
        and recommended_auth_profile in valid_list
        and not _RBAC_EXCLUDE_RE.search(intent_text)
    ):
        fallback = recommended_auth_profile
        fallback_desc = repr(recommended_auth_profile)
    else:
        fallback = None
        fallback_desc = (
            "None（环境默认鉴权）" if has_default_auth else "None（无默认鉴权）"
        )

    avail_desc = ", ".join(valid_list) if valid_list else "(空)"
    return (
        spec.model_copy(update={"auth_profile": fallback}),
        [
            HygieneWarning(
                rule="H19_invalid_auth_profile",
                case_code=spec.case_code,
                case_name=spec.name,
                message=(
                    f"检测到目标环境未声明的 auth_profile {orig_profile!r}"
                    f"（可用槽位: [{avail_desc}]），已回退为 {fallback_desc}，请人工确认"
                ),
                auto_fixed=True,
            )
        ],
    )
