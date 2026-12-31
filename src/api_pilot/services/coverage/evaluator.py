"""7 态可追溯覆盖率评估引擎与串联流程排序（通过回调注入规划器函数，保持无环 DAG）。"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from sqlalchemy import inspect, select
from sqlalchemy.exc import NoInspectionAvailable
from sqlalchemy.orm import Session

from api_pilot.models import ApiEndpoint, CaseResult, TestCase
from api_pilot.schemas.endpoint import (
    CategoryCoverageRead,
    CoveragePointRead,
    CoveragePointStatus,
    EndpointCoverageReport,
    ProjectCoverageReport,
)
from api_pilot.schemas.test_case import infer_module_from_path
from api_pilot.services.case_storage import (
    CaseYamlError,
    load_case_dataset_rows,
)
from api_pilot.services.coverage.models import PlannedCoveragePoint
from api_pilot.specs.schema_walker import walk_request_schema

PlanEndpointCoverageFn = Callable[..., list[PlannedCoveragePoint]]
PlanAdvisoryPointsFn = Callable[..., list[CoveragePointRead]]

_AUTH_HEADER_KEYS = frozenset(
    {
        "authorization",
        "api_key",
        "api-key",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-admin-token",
    }
)


def _has_missing_auth(headers: dict[str, Any]) -> bool:
    """仅当所有鉴权请求头均缺失或值为空（None/空白）时视为未携带认证。"""
    for raw_key, raw_value in headers.items():
        if str(raw_key).strip().lower() not in _AUTH_HEADER_KEYS:
            continue
        if raw_value is not None and str(raw_value).strip():
            return False
    return True


def _build_field_constraints(request_schema: Any) -> dict[str, dict[str, Any]]:
    """把 endpoint.request_schema 展平为 target -> 字段约束映射，供边界点真实判定。"""
    if not isinstance(request_schema, dict) or not request_schema:
        return {}
    walk = walk_request_schema(request_schema)
    constraints: dict[str, dict[str, Any]] = {}
    for field in walk.fields:
        key = f"{field.location}.{field.path}"
        constraints[key] = field.schema if isinstance(field.schema, dict) else {}
    return constraints


def _split_field_segments(field_path: str) -> list[str]:
    return [seg for seg in field_path.split(".") if seg]


def _is_path_missing(node: Any, segments: Sequence[str]) -> bool:
    """按点分路径逐层判定字段缺失（支持嵌套对象与 [] 数组段）。"""
    if not segments:
        return False
    head, *rest = segments
    if head.endswith("[]"):
        key = head[:-2]
        if not isinstance(node, dict) or key not in node:
            return True
        items = node[key]
        if not isinstance(items, list):
            return True
        if not rest:
            return False
        if not items:
            return True
        return any(_is_path_missing(item, rest) for item in items)
    if not isinstance(node, dict) or head not in node:
        return True
    if not rest:
        return False
    return _is_path_missing(node[head], rest)


def _get_path_value(node: Any, segments: Sequence[str]) -> tuple[bool, Any]:
    """按点分路径读取嵌套字段值，返回 (是否命中, 值)。"""
    if not segments:
        return True, node
    head, *rest = segments
    if head.endswith("[]"):
        key = head[:-2]
        if not isinstance(node, dict) or key not in node:
            return False, None
        items = node[key]
        if not isinstance(items, list) or not items:
            return False, None
        if not rest:
            return True, items
        return _get_path_value(items[0], rest)
    if not isinstance(node, dict) or head not in node:
        return False, None
    return _get_path_value(node[head], rest)


def _is_below_min(value: int | float, schema: dict[str, Any]) -> bool:
    minimum = schema.get("minimum")
    if isinstance(minimum, (int, float)) and not isinstance(minimum, bool):
        if schema.get("exclusiveMinimum") is True:
            return value <= minimum
        return value < minimum
    exclusive_min = schema.get("exclusiveMinimum")
    if isinstance(exclusive_min, (int, float)) and not isinstance(exclusive_min, bool):
        return value <= exclusive_min
    return value <= 0


def _is_above_max(value: int | float, schema: dict[str, Any]) -> bool:
    maximum = schema.get("maximum")
    if isinstance(maximum, (int, float)) and not isinstance(maximum, bool):
        if schema.get("exclusiveMaximum") is True:
            return value >= maximum
        return value > maximum
    exclusive_max = schema.get("exclusiveMaximum")
    if isinstance(exclusive_max, (int, float)) and not isinstance(exclusive_max, bool):
        return value >= exclusive_max
    return False


def _is_string_len_boundary(value: str, schema: dict[str, Any]) -> bool:
    min_len = schema.get("minLength")
    max_len = schema.get("maxLength")
    min_len_int: int | None = (
        min_len
        if isinstance(min_len, int) and not isinstance(min_len, bool) and min_len >= 0
        else None
    )
    max_len_int: int | None = (
        max_len
        if isinstance(max_len, int) and not isinstance(max_len, bool) and max_len >= 0
        else None
    )
    if min_len_int is not None or max_len_int is not None:
        if min_len_int is not None and len(value) < min_len_int:
            return True
        if max_len_int is not None and len(value) > max_len_int:
            return True
        return False
    return len(value) == 0 or len(value) <= 2 or len(value) >= 51


def _is_array_boundary(value: list[Any], schema: dict[str, Any]) -> bool:
    min_items = schema.get("minItems")
    max_items = schema.get("maxItems")
    min_items_int: int | None = (
        min_items
        if isinstance(min_items, int) and not isinstance(min_items, bool) and min_items >= 0
        else None
    )
    max_items_int: int | None = (
        max_items
        if isinstance(max_items, int) and not isinstance(max_items, bool) and max_items >= 0
        else None
    )
    if min_items_int is not None or max_items_int is not None:
        if min_items_int is not None and len(value) < min_items_int:
            return True
        if max_items_int is not None and len(value) > max_items_int:
            return True
        return False
    return len(value) == 0


def extract_case_coverage_signals(
    case: TestCase,
    *,
    cases_dir: Path | None = None,
) -> dict[str, Any]:
    """Extract normalized coverage signals from a TestCase and its DDT rows."""
    hydrated = case
    expected_statuses: set[int] = set()
    status_lists: list[list[int]] = []
    assertion_types: set[str] = set()
    for rule in hydrated.assertions or []:
        if not isinstance(rule, dict):
            continue
        atype = str(rule.get("type", ""))
        if atype:
            assertion_types.add(atype)
        if atype == "status_code":
            exp = rule.get("expected")
            if isinstance(exp, int) and not isinstance(exp, bool):
                expected_statuses.add(exp)
                status_lists.append([exp])
            elif isinstance(exp, list):
                cleaned = [val for val in exp if isinstance(val, int) and not isinstance(val, bool)]
                expected_statuses.update(cleaned)
                if cleaned:
                    status_lists.append(cleaned)

    explicit_points: set[str] = {
        str(pt) for pt in (hydrated.coverage_points or []) if isinstance(pt, str) and pt
    }
    row_statuses_by_point: dict[str, set[int]] = defaultdict(set)
    try:
        rows = load_case_dataset_rows(hydrated, cases_dir=cases_dir)
    except CaseYamlError:
        rows = list(hydrated.parameters or [])
    for row in rows:
        if not isinstance(row, dict):
            continue
        row_pt = row.get("probe_point")
        row_exp = row.get("expected_status")
        row_codes: list[int] = []
        if isinstance(row_exp, int) and not isinstance(row_exp, bool):
            row_codes = [row_exp]
        elif isinstance(row_exp, list):
            row_codes = [v for v in row_exp if isinstance(v, int) and not isinstance(v, bool)]
        expected_statuses.update(row_codes)
        if isinstance(row_pt, str) and row_pt:
            explicit_points.add(row_pt)
            row_statuses_by_point[row_pt].update(row_codes)

    req = dict(hydrated.request_data or {})
    raw_headers = req.get("headers")
    headers_dict: dict[str, Any] = raw_headers if isinstance(raw_headers, dict) else {}
    headers_str = " ".join(f"{k}:{v}" for k, v in headers_dict.items()).lower()
    serialized_req = str(req).lower()
    has_missing_auth = _has_missing_auth(headers_dict)
    has_invalid_token = (
        "invalid" in headers_str or "expired" in headers_str or "tamper" in headers_str
    )
    has_injection = any(
        sig in serialized_req for sig in ("' or ", "<script", "../", "union select", ";id")
    )
    raw_repeat = req.get("repeat")
    repeat_cnt = (
        int(raw_repeat)
        if isinstance(raw_repeat, int) and not isinstance(raw_repeat, bool)
        else 1
    )

    return {
        "case_id": hydrated.id,
        "label": f"{hydrated.case_code or f'#{hydrated.id}'}: {hydrated.name}",
        "case_type": hydrated.case_type,
        "expected_statuses": expected_statuses,
        "status_lists": status_lists,
        "row_statuses_by_point": row_statuses_by_point,
        "assertion_types": assertion_types,
        "explicit_points": explicit_points,
        "has_load": bool(hydrated.load_profile),
        "has_load_assertions": bool(
            assertion_types & {"p95_latency_lt", "p99_latency_lt", "rps_gt"}
        ),
        "has_idempotency_assertions": bool(
            assertion_types & {"repeat_statuses_eq", "repeat_consistent_jsonpath"}
        ),
        "has_race_assertions": bool(assertion_types & {"success_count_lte", "error_rate_lt"}),
        "has_body_not_contains": "body_not_contains" in assertion_types,
        "has_raw_body": req.get("raw_body") is not None,
        "has_non_json_body": any(
            bool(req.get(key)) for key in ("form_body", "multipart_body", "raw_body")
        ),
        "repeat": repeat_cnt,
        "has_missing_auth": has_missing_auth,
        "has_invalid_token": has_invalid_token,
        "has_injection": has_injection,
        "req_body": req.get("json_body"),
        "req_query": req.get("query") if isinstance(req.get("query"), dict) else {},
        "req_path": str(req.get("path") or ""),
        "has_flow_links": bool(hydrated.extract_rules) or "{{" in str(req),
    }


def match_case_against_point(
    point: PlannedCoveragePoint,
    cases_info: Sequence[dict[str, Any]],
    *,
    request_schema: dict[str, Any] | None = None,
    field_constraints: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Strictly match cases against a PlannedCoveragePoint without inflation."""
    matched_items: list[dict[str, Any]] = []
    seen_labels: set[str] = set()
    parts = point.key.split(":")
    constraints = (
        field_constraints
        if field_constraints is not None
        else _build_field_constraints(request_schema)
    )

    for item in cases_info:
        label = item["label"]
        case_type = item["case_type"]
        assertion_types = item["assertion_types"]
        explicit_points = item["explicit_points"]
        status_lists = item["status_lists"]
        row_statuses_by_point = item["row_statuses_by_point"]

        hit = False
        if point.key in explicit_points:
            hit = True
        elif point.category == "positive" and case_type == "positive":
            if point.key == "positive:valid":
                hit = True
            elif point.key == "positive:optional_params" and (
                bool(item["req_query"])
                or (isinstance(item["req_body"], dict) and len(item["req_body"]) > 1)
            ):
                hit = True
        elif point.category == "error_code":
            target_code = point.expected_statuses[0] if point.expected_statuses else None
            if target_code is not None:
                if any(
                    target_code in sl and len(sl) <= 2 and all(c >= 400 for c in sl)
                    for sl in status_lists
                ):
                    hit = True
                elif any(
                    target_code in codes and len(codes) <= 2 and all(c >= 400 for c in codes)
                    for codes in row_statuses_by_point.values()
                ):
                    hit = True
        elif point.category == "param_validation" and case_type in {"negative", "boundary"}:
            kind = parts[1] if len(parts) > 1 else ""
            target = parts[2] if len(parts) > 2 else ""
            loc, _, field_name = target.partition(".")
            segments = _split_field_segments(field_name)
            if kind == "missing":
                if loc == "body":
                    body_source = item["req_body"]
                    if body_source is None and not item.get("has_non_json_body", False):
                        body_source = {}
                    if isinstance(body_source, dict):
                        hit = bool(segments) and _is_path_missing(body_source, segments)
                elif loc == "query" and isinstance(item["req_query"], dict):
                    hit = bool(segments) and _is_path_missing(item["req_query"], segments)
            elif (
                kind == "type"
                and case_type == "negative"
                and loc == "path"
                and any(seg in item["req_path"] for seg in ("invalid", "abc", "bad"))
            ):
                hit = True
        elif point.category == "boundary" and case_type == "boundary":
            kind = parts[1] if len(parts) > 1 else ""
            target = parts[2] if len(parts) > 2 else ""
            loc, _, field_name = target.partition(".")
            segments = _split_field_segments(field_name)
            if loc in {"body", "query"}:
                source = (
                    item["req_body"]
                    if loc == "body" and isinstance(item["req_body"], dict)
                    else item["req_query"]
                    if loc == "query" and isinstance(item["req_query"], dict)
                    else None
                )
                found, val = (
                    _get_path_value(source, segments) if source is not None else (False, None)
                )
                if found:
                    schema = constraints.get(target, {})
                    if (
                        kind in {"below_min", "non_positive"}
                        and isinstance(val, (int, float))
                        and not isinstance(val, bool)
                    ):
                        hit = _is_below_min(val, schema) if kind == "below_min" else val <= 0
                    elif (
                        kind == "above_max"
                        and isinstance(val, (int, float))
                        and not isinstance(val, bool)
                    ):
                        hit = _is_above_max(val, schema)
                    elif kind == "string_len" and isinstance(val, str):
                        hit = _is_string_len_boundary(val, schema)
                    elif kind == "array" and isinstance(val, list):
                        hit = _is_array_boundary(val, schema)
            elif loc == "path" and any(seg in item["req_path"] for seg in ("/0", "/-1")):
                hit = True
        elif point.category == "negative" and case_type == "negative":
            if point.key.startswith("negative:not_found:") and 404 in item["expected_statuses"]:
                hit = True
            elif point.key == "negative:malformed_body" and item["has_raw_body"]:
                hit = True
            elif point.key == "negative:method_or_payload":
                hit = any(c in item["expected_statuses"] for c in point.expected_statuses)
        elif point.category == "security" and case_type == "security":
            if point.key == "security:missing_auth" and item["has_missing_auth"]:
                hit = True
            elif point.key == "security:invalid_token" and item["has_invalid_token"]:
                hit = True
            elif point.key == "security:injection_probe" and item["has_injection"]:
                hit = True
            elif point.key == "security:info_leak" and item["has_body_not_contains"]:
                hit = True
        elif point.category == "performance":
            if point.key == "performance:load":
                if item["has_load"] or item["has_load_assertions"]:
                    hit = True
            elif item["has_load"] or bool(
                assertion_types
                & {"response_time_lt", "p95_latency_lt", "p99_latency_lt", "rps_gt"}
            ):
                hit = True
        elif point.category == "idempotency":
            if point.key == "idempotency:replay" and (
                item["repeat"] > 1 or item["has_idempotency_assertions"]
            ):
                hit = True
            elif (
                point.key == "idempotency:concurrent_race"
                and item["has_load"]
                and (item["has_race_assertions"] or case_type == "idempotency")
            ):
                hit = True

        if hit and label not in seen_labels:
            seen_labels.add(label)
            matched_items.append(item)

    return matched_items


def load_latest_case_results_by_case(
    db: Session,
    case_ids: Sequence[int],
) -> tuple[dict[tuple[int, str], CaseResult], dict[int, CaseResult]]:
    """Fetch latest CaseResult per (case_id, probe_point) and per case_id."""
    if not case_ids:
        return {}, {}
    rows = list(
        db.scalars(
            select(CaseResult)
            .where(CaseResult.case_id.in_(set(case_ids)))
            .order_by(CaseResult.id.desc())
        ).all()
    )
    by_case_point: dict[tuple[int, str], CaseResult] = {}
    by_case: dict[int, CaseResult] = {}
    for cr in rows:
        if cr.case_id is None:
            continue
        if cr.case_id not in by_case:
            by_case[cr.case_id] = cr
        for pt in cr.coverage_points or []:
            if isinstance(pt, str) and pt and (cr.case_id, pt) not in by_case_point:
                by_case_point[(cr.case_id, pt)] = cr
    return by_case_point, by_case


def is_overly_permissive_contract_check(
    point: PlannedCoveragePoint,
    case_signal: dict[str, Any],
) -> bool:
    """Detect when a contract-violation point accepts 2xx status codes (false-positive risk)."""
    if point.source != "contract":
        return False
    if point.category not in {"param_validation", "boundary", "error_code", "security"}:
        return False
    if not point.expected_statuses or any(c < 400 for c in point.expected_statuses):
        return False
    row_codes = case_signal["row_statuses_by_point"].get(point.key)
    codes_to_check = row_codes if row_codes else case_signal["expected_statuses"]
    return any(200 <= c < 300 for c in codes_to_check)


def _is_db_persisted_case(tc: TestCase) -> bool:
    """区分真实已入库用例与单接口预览构造的未入库临时 TestCase。"""
    if tc.yaml_path is not None:
        return True
    if getattr(tc, "updated_at", None) is not None:
        return True
    try:
        state = inspect(tc)
    except NoInspectionAvailable:
        return False
    return bool(state.persistent or state.detached)


def evaluate_endpoint_coverage(
    db: Session,
    endpoint: ApiEndpoint,
    *,
    plan_endpoint_coverage_fn: PlanEndpointCoverageFn | None = None,
    plan_advisory_points_fn: PlanAdvisoryPointsFn | None = None,
    cases: Sequence[TestCase] | None = None,
    cases_are_persisted: bool | None = None,
    cases_dir: Path | None = None,
    sibling_methods: Sequence[str] | None = None,
    business_rules: Sequence[str] | None = None,
    role_matrix: Sequence[str] | None = None,
) -> EndpointCoverageReport:
    """Evaluate contract coverage with 7-state traceability for a single ApiEndpoint."""
    if plan_endpoint_coverage_fn is None or plan_advisory_points_fn is None:
        raise ValueError(
            "plan_endpoint_coverage_fn and plan_advisory_points_fn must be provided"
        )

    if cases is None:
        linked_cases = list(
            db.scalars(
                select(TestCase)
                .where(TestCase.endpoint_id == endpoint.id)
                .order_by(TestCase.id)
            ).all()
        )
    else:
        linked_cases = list(cases)

    resolved_siblings: list[str]
    if sibling_methods is not None:
        resolved_siblings = [str(m).upper() for m in sibling_methods]
    elif endpoint.project_id:
        resolved_siblings = [
            str(m).upper()
            for m in db.scalars(
                select(ApiEndpoint.method).where(
                    ApiEndpoint.project_id == endpoint.project_id,
                    ApiEndpoint.path == endpoint.path,
                    ApiEndpoint.is_deprecated.is_(False),
                    ApiEndpoint.is_spec_deprecated.is_(False),
                )
            ).all()
        ]
    else:
        resolved_siblings = [endpoint.method.upper()]

    planned = plan_endpoint_coverage_fn(
        endpoint,
        sibling_methods=resolved_siblings,
        business_rules=business_rules,
        role_matrix=role_matrix,
    )
    advisory_points = plan_advisory_points_fn(
        endpoint,
        has_business_rules=bool([r for r in (business_rules or []) if str(r).strip()]),
        has_role_matrix=bool([r for r in (role_matrix or []) if str(r).strip()]),
    )
    case_signals = [extract_case_coverage_signals(tc, cases_dir=cases_dir) for tc in linked_cases]
    field_constraints = _build_field_constraints(getattr(endpoint, "request_schema", None))

    persisted_case_ids: list[int]
    if cases is None or cases_are_persisted is True:
        # 已确认来自数据库的用例直接按主键关联结果，绝不依赖 yaml_mirror 的 yaml_path
        persisted_case_ids = [
            tc.id for tc in linked_cases if isinstance(tc.id, int) and tc.id > 0
        ]
    elif cases_are_persisted is False:
        persisted_case_ids = []
    else:
        persisted_case_ids = [
            tc.id
            for tc in linked_cases
            if isinstance(tc.id, int) and tc.id > 0 and _is_db_persisted_case(tc)
        ]
    by_case_point, by_case = load_latest_case_results_by_case(db, persisted_case_ids)

    point_reads: list[CoveragePointRead] = []
    by_cat_total: dict[str, int] = defaultdict(int)
    by_cat_cov: dict[str, int] = defaultdict(int)
    by_cat_exec: dict[str, int] = defaultdict(int)
    by_cat_pass: dict[str, int] = defaultdict(int)
    by_cat_fail: dict[str, int] = defaultdict(int)
    by_cat_indet: dict[str, int] = defaultdict(int)
    status_counts: dict[str, int] = {
        "planned": 0,
        "generated": 0,
        "passed": 0,
        "failed": 0,
        "uncovered": 0,
        "indeterminate": 0,
    }

    for pt in planned:
        matched_signals = match_case_against_point(
            pt, case_signals, field_constraints=field_constraints
        )
        matched_labels = [m["label"] for m in matched_signals]
        covered = bool(matched_signals)

        passed_labels: list[str] = []
        failed_labels: list[str] = []
        skipped_seen = False
        overly_permissive = False

        for sig in matched_signals:
            if is_overly_permissive_contract_check(pt, sig):
                overly_permissive = True
            cid = sig.get("case_id")
            if not isinstance(cid, int):
                continue
            cr = by_case_point.get((cid, pt.key)) or by_case.get(cid)
            if cr is None:
                continue
            if cr.status == "passed":
                passed_labels.append(sig["label"])
            elif cr.status in {"failed", "error"}:
                failed_labels.append(sig["label"])
            elif cr.status == "skipped":
                skipped_seen = True

        executed = bool(passed_labels or failed_labels)
        indet_reason = pt.indeterminate_reason
        status_val: CoveragePointStatus
        if pt.indeterminate_reason:
            status_val = "indeterminate"
        elif not covered:
            status_val = "uncovered"
        elif overly_permissive:
            status_val = "indeterminate"
            indet_reason = "Case expected_status permits 2xx for a contract-violating input"
        elif failed_labels:
            status_val = "failed"
        elif passed_labels:
            status_val = "passed"
        elif skipped_seen:
            status_val = "indeterminate"
            indet_reason = "Latest execution was skipped"
        else:
            status_val = "generated"

        by_cat_total[pt.category] += 1
        if covered and status_val != "indeterminate":
            by_cat_cov[pt.category] += 1
        elif covered and pt.indeterminate_reason is None:
            by_cat_cov[pt.category] += 1
        if executed:
            by_cat_exec[pt.category] += 1
        if status_val == "passed":
            by_cat_pass[pt.category] += 1
        elif status_val == "failed":
            by_cat_fail[pt.category] += 1
        elif status_val == "indeterminate":
            by_cat_indet[pt.category] += 1
        status_counts[status_val] = status_counts.get(status_val, 0) + 1

        point_reads.append(
            CoveragePointRead(
                key=pt.key,
                category=pt.category,
                title=pt.title,
                description=pt.description,
                source=pt.source,
                expected_statuses=list(pt.expected_statuses),
                covered=covered,
                executed=executed,
                status=status_val,
                matched_cases=matched_labels,
                passed_cases=passed_labels,
                failed_cases=failed_labels,
                indeterminate_reason=indet_reason,
            )
        )

    total_points = len(point_reads)
    covered_points = sum(1 for p in point_reads if p.covered)
    executed_points = sum(1 for p in point_reads if p.executed)
    passed_points = sum(1 for p in point_reads if p.status == "passed")
    failed_points = sum(1 for p in point_reads if p.status == "failed")
    indeterminate_points = sum(1 for p in point_reads if p.status == "indeterminate")

    design_rate = round((covered_points / total_points) * 100.0, 2) if total_points else 100.0
    verified_rate = round((passed_points / total_points) * 100.0, 2) if total_points else 0.0

    categories = [
        CategoryCoverageRead(
            category=cat,
            total=by_cat_total[cat],
            covered=by_cat_cov[cat],
            rate=round((by_cat_cov[cat] / by_cat_total[cat]) * 100.0, 2)
            if by_cat_total[cat]
            else 100.0,
            executed=by_cat_exec[cat],
            passed=by_cat_pass[cat],
            failed=by_cat_fail[cat],
            indeterminate=by_cat_indet[cat],
            verified_pass_rate=round((by_cat_pass[cat] / by_cat_total[cat]) * 100.0, 2)
            if by_cat_total[cat]
            else 0.0,
        )
        for cat in by_cat_total
    ]
    missing = [p for p in point_reads if not p.covered]

    return EndpointCoverageReport(
        endpoint_id=endpoint.id,
        method=endpoint.method,
        path=endpoint.path,
        total_points=total_points,
        covered_points=covered_points,
        coverage_rate=design_rate,
        design_coverage_rate=design_rate,
        verified_pass_rate=verified_rate,
        executed_points=executed_points,
        passed_points=passed_points,
        failed_points=failed_points,
        indeterminate_points=indeterminate_points,
        status_counts=status_counts,
        linked_case_count=len(linked_cases),
        categories=categories,
        points=point_reads,
        missing_points=missing,
        advisory_points=advisory_points,
    )


def evaluate_project_coverage(
    db: Session,
    project_id: int,
    *,
    plan_endpoint_coverage_fn: PlanEndpointCoverageFn | None = None,
    plan_advisory_points_fn: PlanAdvisoryPointsFn | None = None,
    cases_dir: Path | None = None,
    include_spec_deprecated: bool = False,
) -> ProjectCoverageReport:
    """Aggregate multi-dimensional 7-state coverage metrics across active project endpoints."""
    stmt = select(ApiEndpoint).where(
        ApiEndpoint.project_id == project_id,
        ApiEndpoint.is_deprecated.is_(False),
    )
    if not include_spec_deprecated:
        stmt = stmt.where(ApiEndpoint.is_spec_deprecated.is_(False))
    endpoints = list(db.scalars(stmt.order_by(ApiEndpoint.id)).all())

    all_cases = list(
        db.scalars(
            select(TestCase)
            .where(TestCase.project_id == project_id)
            .order_by(TestCase.id)
        ).all()
    )
    cases_by_ep: dict[int, list[TestCase]] = defaultdict(list)
    for tc in all_cases:
        if tc.endpoint_id is not None:
            cases_by_ep[tc.endpoint_id].append(tc)

    ep_reports: list[EndpointCoverageReport] = []
    cat_total: dict[str, int] = defaultdict(int)
    cat_cov: dict[str, int] = defaultdict(int)
    cat_exec: dict[str, int] = defaultdict(int)
    cat_pass: dict[str, int] = defaultdict(int)
    cat_fail: dict[str, int] = defaultdict(int)
    cat_indet: dict[str, int] = defaultdict(int)
    status_counts: dict[str, int] = {
        "planned": 0,
        "generated": 0,
        "passed": 0,
        "failed": 0,
        "uncovered": 0,
        "indeterminate": 0,
    }

    siblings_by_path: dict[str, list[str]] = defaultdict(list)
    for ep in endpoints:
        siblings_by_path[ep.path].append(ep.method.upper())

    for ep in endpoints:
        rep = evaluate_endpoint_coverage(
            db,
            ep,
            plan_endpoint_coverage_fn=plan_endpoint_coverage_fn,
            plan_advisory_points_fn=plan_advisory_points_fn,
            cases=cases_by_ep.get(ep.id, []),
            cases_are_persisted=True,
            cases_dir=cases_dir,
            sibling_methods=siblings_by_path.get(ep.path, [ep.method.upper()]),
        )
        ep_reports.append(rep)
        for st_key, st_cnt in rep.status_counts.items():
            status_counts[st_key] = status_counts.get(st_key, 0) + st_cnt
        for c in rep.categories:
            cat_total[c.category] += c.total
            cat_cov[c.category] += c.covered
            cat_exec[c.category] += c.executed
            cat_pass[c.category] += c.passed
            cat_fail[c.category] += c.failed
            cat_indet[c.category] += c.indeterminate

    if endpoints:
        domain_eps: dict[str, list[ApiEndpoint]] = defaultdict(list)
        for ep in endpoints:
            domain_key = infer_module_from_path(ep.path, None).lower()
            domain_eps[domain_key].append(ep)
        multi_ep_domains = {dom: eps for dom, eps in domain_eps.items() if len(eps) >= 2}
        flow_cases = [
            tc
            for tc in all_cases
            if bool(tc.extract_rules) or "{{" in str(tc.request_data or {})
        ]
        if multi_ep_domains:
            for dom, eps_in_dom in multi_ep_domains.items():
                cat_total["flow"] += 1
                dom_ep_ids = {ep.id for ep in eps_in_dom}
                matched_flow = any(
                    (tc.endpoint_id in dom_ep_ids)
                    or f"/{dom}" in str((tc.request_data or {}).get("path", "")).lower()
                    for tc in flow_cases
                )
                if matched_flow:
                    cat_cov["flow"] += 1
                    status_counts["generated"] += 1
                else:
                    status_counts["uncovered"] += 1
        else:
            cat_total["flow"] += 1
            if flow_cases:
                cat_cov["flow"] += 1
                status_counts["generated"] += 1
            else:
                status_counts["uncovered"] += 1

    total_points = sum(cat_total.values())
    covered_points = sum(cat_cov.values())
    executed_points = sum(cat_exec.values())
    passed_points = sum(cat_pass.values())
    failed_points = sum(cat_fail.values())
    indeterminate_points = sum(cat_indet.values())

    design_rate = round((covered_points / total_points) * 100.0, 2) if total_points else 0.0
    verified_rate = round((passed_points / total_points) * 100.0, 2) if total_points else 0.0

    categories = [
        CategoryCoverageRead(
            category=cat,
            total=cat_total[cat],
            covered=cat_cov[cat],
            rate=round((cat_cov[cat] / cat_total[cat]) * 100.0, 2) if cat_total[cat] else 0.0,
            executed=cat_exec[cat],
            passed=cat_pass[cat],
            failed=cat_fail[cat],
            indeterminate=cat_indet[cat],
            verified_pass_rate=round((cat_pass[cat] / cat_total[cat]) * 100.0, 2)
            if cat_total[cat]
            else 0.0,
        )
        for cat in cat_total
    ]

    return ProjectCoverageReport(
        project_id=project_id,
        endpoint_count=len(endpoints),
        total_cases=len(all_cases),
        total_points=total_points,
        covered_points=covered_points,
        coverage_rate=design_rate,
        design_coverage_rate=design_rate,
        verified_pass_rate=verified_rate,
        executed_points=executed_points,
        passed_points=passed_points,
        failed_points=failed_points,
        indeterminate_points=indeterminate_points,
        status_counts=status_counts,
        categories=categories,
        endpoints=ep_reports,
    )


def recommend_flow_order(endpoints: Sequence[ApiEndpoint]) -> list[ApiEndpoint]:
    """Heuristically sort endpoints into a natural lifecycle execution order."""

    def _priority_key(item: tuple[int, ApiEndpoint]) -> tuple[int, int, int]:
        idx, ep = item
        method = ep.method.upper()
        lower_path = ep.path.lower()
        param_count = len(re.findall(r"\{[^{}]+\}", lower_path))

        if method == "POST" and any(kw in lower_path for kw in ("register", "signup")):
            bucket = 0
        elif method == "POST" and any(kw in lower_path for kw in ("login", "token", "signin")):
            bucket = 1
        elif method == "POST" and param_count == 0:
            bucket = 2
        elif method == "GET" and param_count == 0:
            bucket = 3
        elif method == "POST":
            bucket = 4
        elif method == "GET":
            bucket = 5
        elif method in {"PUT", "PATCH"}:
            bucket = 6
        elif method == "DELETE":
            bucket = 7
        else:
            bucket = 8
        return (bucket, param_count, idx)

    return [ep for _, ep in sorted(enumerate(endpoints), key=_priority_key)]


__all__ = [
    "evaluate_endpoint_coverage",
    "evaluate_project_coverage",
    "extract_case_coverage_signals",
    "is_overly_permissive_contract_check",
    "load_latest_case_results_by_case",
    "match_case_against_point",
    "recommend_flow_order",
]
