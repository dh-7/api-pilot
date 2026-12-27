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
    _assertion_expects_401,
    _endpoint_2xx_codes,
    _extract_expected_status_codes,
    _sync_default_test_data,
    _validate_or_rollback,
)


def _apply_h5_unauth_header_guard(
    spec: TestCaseSpec,
    *,
    inject_header: str = "Authorization",
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    """H5：为未携带凭据安全用例显式写入空注入头，阻止 env.auth_config 静默注入合法 Token。"""
    if spec.case_type not in {"security", "negative"}:
        return spec, []
    if (spec.auth_profile or "").strip().lower() == "none":
        return spec, []
    if not _assertion_expects_401(spec):
        return spec, []

    combined_text = " ".join([spec.name, *spec.coverage_points])
    if not _UNAUTH_INTENT_RE.search(combined_text):
        return spec, []
    if _AUTH_EXCLUDE_RE.search(combined_text):
        return spec, []

    header_name = (inject_header or "Authorization").strip() or "Authorization"
    header_lower = header_name.lower()
    existing_headers = dict(spec.request.headers or {})
    if any(str(k).strip().lower() == header_lower for k in existing_headers):
        return spec, []

    existing_headers[header_name] = ""
    new_req = spec.request.model_copy(update={"headers": existing_headers})
    updates: dict[str, Any] = {"request": new_req}
    if is_default_test_data(spec.test_data, spec.request):
        updates["test_data"] = build_default_test_data(new_req)
    spec = spec.model_copy(update=updates)

    warning = HygieneWarning(
        rule="H5_unauth_header_guard",
        case_code=spec.case_code,
        case_name=spec.name,
        message=f"未授权安全用例已自动补全空请求头 '{header_name}: \"\"'，防止环境自动鉴权覆盖",
        auto_fixed=True,
    )
    return spec, [warning]


def _apply_h9_public_endpoint_auth(
    spec: TestCaseSpec,
    endpoint: ApiEndpoint | None,
    *,
    auth_posture: AuthPosture,
    inject_header: str,
) -> tuple[TestCaseSpec, list[HygieneWarning]]:
    """H9：将公开免鉴权接口上误生成的“须返回 401/403”用例改写为匿名/健壮性校验。"""
    if auth_posture != "public":
        return spec, []
    if spec.parameters or spec.data_file:
        return spec, []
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
        existing_headers = dict(spec.request.headers or {})
        old_td_was_default = is_default_test_data(spec.test_data, spec.request)
        new_req = spec.request
        if not any(str(k).strip().lower() == header_name.lower() for k in existing_headers):
            existing_headers[header_name] = ""
            new_req = spec.request.model_copy(update={"headers": existing_headers})

        new_cov = [pt for pt in spec.coverage_points if pt != "security:missing_auth"]
        candidate = spec.model_copy(
            update={
                "assertions": new_assertions,
                "coverage_points": new_cov,
                "expected_result": (
                    f"公开接口（契约未声明鉴权）清空凭据仍应正常返回 {ok_expected} 且不泄露堆栈"
                ),
            }
        )
        candidate = _sync_default_test_data(candidate, new_req, old_td_was_default)
        checked, ok = _validate_or_rollback(
            spec, candidate, rule="H9_public_endpoint_auth", warnings=warnings
        )
        if ok:
            warnings.append(
                HygieneWarning(
                    rule="H9_public_endpoint_auth",
                    case_code=spec.case_code,
                    case_name=spec.name,
                    message=(
                        f"公开接口未声明鉴权，已将缺失凭据断言改写为 {ok_expected} "
                        f"并清空 '{header_name}'，同时移除残留错误体 JSONPath 断言"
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
        new_cov = [pt for pt in spec.coverage_points if pt != "security:invalid_token"]
        candidate = spec.model_copy(
            update={
                "assertions": new_assertions,
                "coverage_points": new_cov,
                "expected_result": (
                    f"公开接口携带无效/过期凭据时应健壮返回 {robust_codes} 且不泄露堆栈"
                ),
            }
        )
        checked, ok = _validate_or_rollback(
            spec, candidate, rule="H9_public_endpoint_auth", warnings=warnings
        )
        if ok:
            warnings.append(
                HygieneWarning(
                    rule="H9_public_endpoint_auth",
                    case_code=spec.case_code,
                    case_name=spec.name,
                    message=(
                        f"公开接口未声明鉴权，已将无效凭据断言改写为健壮性集合 {robust_codes} "
                        "并移除残留错误体 JSONPath 断言"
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
        if not profile_managed_headers or profile_key not in profile_managed_headers:
            return spec, []
        active_managed = profile_managed_headers[profile_key]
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
