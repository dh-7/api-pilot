"""Controlled AI self-healing repair workflow: patch proposal, isolated verify, apply & rollback."""

from __future__ import annotations

import difflib
import json
import math
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import yaml
from pydantic import ValidationError
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from api_pilot.core.async_utils import LoopSemaphoreCache
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.llm_client import LLMClient, LLMClientError, resolve_llm_config
from api_pilot.core.sec.redact import redact_prompt_context
from api_pilot.models import (
    ApiEndpoint,
    CaseRepairProposal,
    CaseResult,
    CaseRevision,
    Environment,
    Project,
    TestCase,
    TestRun,
    TestSuite,
)
from api_pilot.models.base import utc_now
from api_pilot.schemas.test_case import TestCaseSpec
from api_pilot.services.ai_diagnoser import (
    NON_REPAIRABLE_CATEGORIES,
    REPAIRABLE_CATEGORIES,
    _collect_sensitive_assertion_values,
)
from api_pilot.services.ai_gen.models import (
    CancelCheck,
    ProgressCallback,
    _notify_progress,
    _raise_if_cancelled,
)
from api_pilot.services.case_risk import assess_single_case_risk_with_db
from api_pilot.services.case_storage import (
    CaseYamlError,
    apply_spec_to_case,
    build_yaml_payload,
    load_case_execution_payload,
    prepare_project_data_file_write,
    read_project_data_file,
    resolve_cases_dir,
    save_case_yaml,
    write_yaml_mirrors_sync,
)
from api_pilot.services.domain_context import merge_and_render_domain_context
from api_pilot.services.isolated_executor import (
    build_env_execution_payload,
    run_isolated_executor,
)
from api_pilot.specs.schema_utils import prune_schema_for_prompt, serialize_bounded_json

_REPAIR_SYSTEM_PROMPT = """You are a senior QA automation engineer maintaining OpenAPI test suites.
Given a failed test case, its diagnosis (contract_change / outdated_case / invalid_test_data),
and the latest OpenAPI endpoint contract, propose a minimal, safe JSON patch.

STRICT GUARDRAILS:
1. NEVER weaken assertions: never remove all assertions, never replace 4xx error expectations with
   2xx success codes on negative/boundary/security cases, and never delete json_schema assertions.
2. NEVER output executable code or shell commands.
3. Keep "summary" concise (<= 2 sentences) and output compact JSON only.
4. For scope='case_spec', return raw JSON: {"summary": "...", "patched_case": {...}}.
5. For scope='data_file', return raw JSON: {"summary": "...", "dataset_row_patch": {...}}.
6. Fields auth_profile, data_checks, load_profile, pre_vars, post_vars (including external helper
   hooks), and request.method are locked by platform guardrails and cannot be changed. When the
   diagnosis root_cause cites a bound auth_profile mismatch, describe it accurately in "summary"
   rather than fabricating environment slot bugs."""


class RepairNotFoundError(LookupError):
    """Raised when a repair proposal, case result, case, or revision does not exist."""


class RepairNotAllowedError(ValueError):
    """Raised when repair is forbidden (e.g. real_bug) or violates guardrails."""


class HighRiskRepairApprovalRequiredError(RepairNotAllowedError):
    """应用自愈提案或回滚高危用例前缺少显式人工高危确认时抛出。"""

    def __init__(
        self,
        message: str,
        *,
        risk_reports: list[dict[str, Any]],
    ) -> None:
        super().__init__(message)
        self.risk_reports = risk_reports


def _high_risk_report(case: TestCase, risk_reasons: list[str]) -> dict[str, Any]:
    """构造与人工审批 409 契约一致的高危用例风险摘要。"""
    return {
        "id": case.id,
        "case_code": case.case_code,
        "name": case.name,
        "risk_reasons": risk_reasons,
    }


def _unwrap_json_fence(raw_text: str) -> str:
    text = raw_text.strip()
    if text.startswith("```") and text.endswith("```"):
        lines = text.splitlines()
        if len(lines) >= 3:
            inner = "\n".join(lines[1:-1]).strip()
            if inner:
                return inner
    return text


def _extract_expected_status_codes(assertions: list[dict[str, Any]]) -> set[int]:
    codes: set[int] = set()
    for rule in assertions:
        if not isinstance(rule, dict) or rule.get("type") != "status_code":
            continue
        exp = rule.get("expected")
        if isinstance(exp, int):
            codes.add(exp)
        elif isinstance(exp, list):
            codes.update(x for x in exp if isinstance(x, int))
    return codes


_ASSERTION_STRENGTH_WEIGHT: dict[str, int] = {
    "status_code": 1,
    "response_time_lt": 1,
    "ttfb_lt": 1,
    "header_exists": 1,
    "jsonpath_exists": 1,
    "sse_event_count_gte": 2,
    "sse_any_data_contains": 2,
    "sse_concat_contains": 2,
    "sse_last_jsonpath_eq": 3,
    "ws_message_count_gte": 2,
    "ws_any_message_contains": 2,
    "ws_last_jsonpath_eq": 3,
    "ws_close_code_eq": 2,
    "jsonpath_ne": 2,
    "jsonpath_contains": 2,
    "jsonpath_any_eq": 2,
    "jsonpath_in": 2,
    "jsonpath_len_eq": 2,
    "jsonpath_len_gte": 2,
    "jsonpath_len_lte": 2,
    "jsonpath_type": 2,
    "header_eq": 2,
    "header_contains": 2,
    "body_contains": 2,
    "body_not_contains": 2,
    "binary_size_gte": 2,
    "jsonpath_gt": 2,
    "jsonpath_gte": 2,
    "jsonpath_lt": 2,
    "jsonpath_lte": 2,
    "p95_latency_lt": 2,
    "p99_latency_lt": 2,
    "error_rate_lt": 2,
    "rps_gt": 2,
    "success_count_lte": 2,
    "repeat_statuses_eq": 2,
    "jsonpath_eq": 3,
    "jsonpath_all_eq": 3,
    "jsonpath_regex": 3,
    "json_schema": 3,
    "binary_sha256_eq": 3,
    "repeat_consistent_jsonpath": 3,
    "var_eq": 3,
    "var_contains": 3,
    "var_jsonpath_eq": 3,
}


def _normalize_schema_target(target: Any) -> str:
    cleaned = str(target or "").strip()
    return "$" if cleaned in {"", "$"} else cleaned


def _inline_json_schema(rule: dict[str, Any]) -> dict[str, Any] | None:
    expected = rule.get("expected")
    return expected if isinstance(expected, dict) and expected else None


_SCHEMA_MAX_DEPTH = 32
_SCHEMA_LOWER_BOUND_CONSTRAINTS = (
    "minimum",
    "minLength",
    "minItems",
    "minProperties",
)
_SCHEMA_UPPER_BOUND_CONSTRAINTS = (
    "maximum",
    "maxLength",
    "maxItems",
    "maxProperties",
)


def _schema_guard_error(where: str, reason: str) -> RepairNotAllowedError:
    return RepairNotAllowedError(
        "Anti-weakening guard rejected patch: "
        f"json_schema assertion at {where} {reason}"
    )


def _schema_type_set(raw_type: Any) -> set[str] | None:
    if isinstance(raw_type, str):
        cleaned = raw_type.strip()
        return {cleaned} if cleaned else None
    if isinstance(raw_type, list):
        names = {
            item.strip()
            for item in raw_type
            if isinstance(item, str) and item.strip()
        }
        return names or None
    return None


def _schema_effective_types(node: dict[str, Any]) -> set[str] | None:
    types = _schema_type_set(node.get("type"))
    if types is not None and node.get("nullable") is True:
        types.add("null")
    return types


def _is_json_number(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    if isinstance(value, float) and not math.isfinite(value):
        return False
    return True


def _json_values_equal(left: Any, right: Any) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return (
            isinstance(left, bool)
            and isinstance(right, bool)
            and bool(left == right)
        )
    if _is_json_number(left) and _is_json_number(right):
        return bool(left == right)
    if isinstance(left, dict) and isinstance(right, dict):
        if left.keys() != right.keys():
            return False
        return all(_json_values_equal(left[k], right[k]) for k in left)
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(
            _json_values_equal(a, b) for a, b in zip(left, right, strict=True)
        )
    return bool(left == right)


def _json_list_contains(values: list[Any], target: Any) -> bool:
    return any(_json_values_equal(item, target) for item in values)


def _is_positive_integer_multiple(value: Any, base: Any) -> bool:
    if not (_is_json_number(value) and _is_json_number(base)):
        return False
    if value <= 0 or base <= 0:
        return False
    if isinstance(value, int) and isinstance(base, int):
        return bool(value % base == 0)
    try:
        quotient = float(value) / float(base)
    except (OverflowError, ValueError):
        return False
    if not math.isfinite(quotient):
        return False
    rounded = round(quotient)
    return rounded >= 1 and math.isclose(
        quotient,
        float(rounded),
        rel_tol=1e-9,
        abs_tol=1e-9,
    )


def _validate_schema_type_and_nullable(
    orig_node: dict[str, Any],
    new_node: dict[str, Any],
    *,
    where: str,
) -> None:
    orig_raw_types = _schema_type_set(orig_node.get("type"))
    if (
        new_node.get("nullable") is True
        and orig_node.get("nullable") is not True
        and "null" not in (orig_raw_types or set())
    ):
        raise _schema_guard_error(where, "cannot add nullable to widen type")
    orig_types = _schema_effective_types(orig_node)
    if orig_types is None:
        return
    new_types = _schema_effective_types(new_node)
    if new_types is None:
        raise _schema_guard_error(where, "cannot remove type")
    if new_types - orig_types:
        raise _schema_guard_error(where, "cannot widen type")


def _validate_schema_exclusive_bound(
    orig_node: dict[str, Any],
    new_node: dict[str, Any],
    key: str,
    *,
    where: str,
    lower: bool,
) -> None:
    if key not in orig_node or orig_node[key] is None:
        return
    if key not in new_node or new_node[key] is None:
        raise _schema_guard_error(where, f"cannot remove '{key}' constraint")
    orig_val = orig_node[key]
    new_val = new_node[key]
    if isinstance(orig_val, bool):
        if not isinstance(new_val, bool):
            raise _schema_guard_error(where, f"cannot loosen '{key}' constraint")
        if orig_val and new_val is not True:
            raise _schema_guard_error(where, f"cannot loosen '{key}' constraint")
        return
    if _is_json_number(orig_val):
        if not _is_json_number(new_val):
            raise _schema_guard_error(where, f"cannot loosen '{key}' constraint")
        if lower and new_val < orig_val:
            raise _schema_guard_error(where, f"cannot loosen '{key}' constraint")
        if not lower and new_val > orig_val:
            raise _schema_guard_error(where, f"cannot loosen '{key}' constraint")
        return
    if not _json_values_equal(new_val, orig_val):
        raise _schema_guard_error(where, f"cannot change '{key}' constraint")


def _validate_schema_scalar_constraints(
    orig_node: dict[str, Any],
    new_node: dict[str, Any],
    *,
    where: str,
) -> None:
    if "const" in orig_node:
        if "const" not in new_node:
            raise _schema_guard_error(where, "cannot remove 'const' constraint")
        if not _json_values_equal(orig_node["const"], new_node["const"]):
            raise _schema_guard_error(where, "cannot change 'const' constraint")

    if "enum" in orig_node and orig_node["enum"] is not None:
        orig_enum = orig_node["enum"]
        new_has_enum = "enum" in new_node and new_node["enum"] is not None
        new_has_const = "const" in new_node
        if not new_has_enum:
            if not (
                new_has_const
                and isinstance(orig_enum, list)
                and _json_list_contains(orig_enum, new_node["const"])
            ):
                raise _schema_guard_error(where, "cannot remove 'enum' constraint")
        else:
            new_enum = new_node["enum"]
            if not isinstance(new_enum, list) or not new_enum:
                raise _schema_guard_error(where, "cannot weaken 'enum' constraint")
            if isinstance(orig_enum, list):
                if any(
                    not _json_list_contains(orig_enum, item) for item in new_enum
                ):
                    raise _schema_guard_error(where, "cannot widen 'enum' constraint")
                if new_has_const and not _json_list_contains(
                    orig_enum, new_node["const"]
                ):
                    raise _schema_guard_error(where, "cannot widen 'enum' constraint")
            elif not _json_values_equal(new_enum, orig_enum):
                raise _schema_guard_error(where, "cannot weaken 'enum' constraint")

    for key in ("format", "pattern"):
        if key not in orig_node or orig_node[key] is None:
            continue
        if key not in new_node or new_node[key] is None:
            raise _schema_guard_error(where, f"cannot remove '{key}' constraint")
        if not _json_values_equal(orig_node[key], new_node[key]):
            raise _schema_guard_error(where, f"cannot change '{key}' constraint")

    if "multipleOf" in orig_node and orig_node["multipleOf"] is not None:
        orig_val = orig_node["multipleOf"]
        if "multipleOf" not in new_node or new_node["multipleOf"] is None:
            raise _schema_guard_error(where, "cannot remove 'multipleOf' constraint")
        new_val = new_node["multipleOf"]
        if _is_json_number(orig_val) and orig_val > 0:
            if not _is_positive_integer_multiple(new_val, orig_val):
                raise _schema_guard_error(
                    where, "cannot loosen 'multipleOf' constraint"
                )
        elif not _json_values_equal(new_val, orig_val):
            raise _schema_guard_error(where, "cannot change 'multipleOf' constraint")

    if (
        orig_node.get("uniqueItems") is True
        and new_node.get("uniqueItems") is not True
    ):
        raise _schema_guard_error(where, "cannot relax 'uniqueItems' constraint")

    for key in _SCHEMA_LOWER_BOUND_CONSTRAINTS:
        if key not in orig_node or orig_node[key] is None:
            continue
        if key not in new_node or new_node[key] is None:
            raise _schema_guard_error(where, f"cannot remove '{key}' constraint")
        orig_val = orig_node[key]
        new_val = new_node[key]
        if _is_json_number(orig_val) and _is_json_number(new_val):
            if new_val < orig_val:
                raise _schema_guard_error(where, f"cannot loosen '{key}' constraint")
        elif not _json_values_equal(new_val, orig_val):
            raise _schema_guard_error(where, f"cannot loosen '{key}' constraint")

    for key in _SCHEMA_UPPER_BOUND_CONSTRAINTS:
        if key not in orig_node or orig_node[key] is None:
            continue
        if key not in new_node or new_node[key] is None:
            raise _schema_guard_error(where, f"cannot remove '{key}' constraint")
        orig_val = orig_node[key]
        new_val = new_node[key]
        if _is_json_number(orig_val) and _is_json_number(new_val):
            if new_val > orig_val:
                raise _schema_guard_error(where, f"cannot loosen '{key}' constraint")
        elif not _json_values_equal(new_val, orig_val):
            raise _schema_guard_error(where, f"cannot loosen '{key}' constraint")

    _validate_schema_exclusive_bound(
        orig_node, new_node, "exclusiveMinimum", where=where, lower=True
    )
    _validate_schema_exclusive_bound(
        orig_node, new_node, "exclusiveMaximum", where=where, lower=False
    )


def _validate_schema_substructures(
    orig_node: dict[str, Any],
    new_node: dict[str, Any],
    *,
    where: str,
    depth: int,
) -> None:
    orig_required = orig_node.get("required")
    if isinstance(orig_required, list):
        new_required = new_node.get("required")
        new_required_names: set[str] = (
            {str(x) for x in new_required} if isinstance(new_required, list) else set()
        )
        missing_required = {str(x) for x in orig_required} - new_required_names
        if missing_required:
            raise _schema_guard_error(where, "cannot shrink required fields")

    orig_props = orig_node.get("properties")
    if isinstance(orig_props, dict) and orig_props:
        new_props = new_node.get("properties")
        if not isinstance(new_props, dict) or not new_props:
            raise _schema_guard_error(where, "cannot empty existing properties")
        for prop_name, orig_prop in orig_props.items():
            if prop_name not in new_props:
                raise _schema_guard_error(
                    where, f"cannot remove property '{prop_name}'"
                )
            new_prop = new_props[prop_name]
            if new_prop is None:
                raise _schema_guard_error(
                    where, f"property '{prop_name}' cannot be emptied"
                )
            _validate_schema_node_not_weakened(
                orig_prop,
                new_prop,
                where=f"{where}.properties.{prop_name}",
                depth=depth + 1,
            )

    orig_pattern_props = orig_node.get("patternProperties")
    if isinstance(orig_pattern_props, dict) and orig_pattern_props:
        new_pattern_props = new_node.get("patternProperties")
        if not isinstance(new_pattern_props, dict) or not new_pattern_props:
            raise _schema_guard_error(
                where, "cannot empty existing patternProperties"
            )
        for pattern, orig_child in orig_pattern_props.items():
            if pattern not in new_pattern_props:
                raise _schema_guard_error(
                    where, f"cannot remove patternProperties pattern '{pattern}'"
                )
            new_child = new_pattern_props[pattern]
            if new_child is None:
                raise _schema_guard_error(
                    where, f"patternProperties pattern '{pattern}' cannot be emptied"
                )
            _validate_schema_node_not_weakened(
                orig_child,
                new_child,
                where=f"{where}.patternProperties.{pattern}",
                depth=depth + 1,
            )

    orig_items = orig_node.get("items")
    if "items" in orig_node and orig_items is not None:
        if "items" not in new_node or new_node["items"] is None:
            raise _schema_guard_error(where, "cannot remove 'items' constraint")
        new_items = new_node["items"]
        if isinstance(orig_items, dict):
            if new_items is False:
                pass
            elif isinstance(new_items, dict):
                _validate_schema_node_not_weakened(
                    orig_items,
                    new_items,
                    where=f"{where}.items",
                    depth=depth + 1,
                )
            else:
                raise _schema_guard_error(where, "cannot weaken 'items' constraint")
        elif isinstance(orig_items, list):
            if not isinstance(new_items, list) or len(new_items) < len(orig_items):
                raise _schema_guard_error(where, "cannot shorten 'items' tuple")
            for index, orig_item in enumerate(orig_items):
                _validate_schema_node_not_weakened(
                    orig_item,
                    new_items[index],
                    where=f"{where}.items[{index}]",
                    depth=depth + 1,
                )
            orig_ai = orig_node.get("additionalItems")
            if len(new_items) > len(orig_items) and "additionalItems" in orig_node:
                if orig_ai is False:
                    raise _schema_guard_error(
                        where,
                        "cannot extend 'items' tuple when additionalItems is false",
                    )
                if isinstance(orig_ai, dict):
                    for index in range(len(orig_items), len(new_items)):
                        _validate_schema_node_not_weakened(
                            orig_ai,
                            new_items[index],
                            where=f"{where}.items[{index}]",
                            depth=depth + 1,
                        )
        else:
            _validate_schema_node_not_weakened(
                orig_items,
                new_items,
                where=f"{where}.items",
                depth=depth + 1,
            )

    orig_ai_node = orig_node.get("additionalItems")
    if "additionalItems" in orig_node and orig_ai_node is not None:
        new_ai_present = "additionalItems" in new_node
        new_ai = new_node.get("additionalItems")
        if orig_ai_node is False:
            if not new_ai_present or new_ai is not False:
                raise _schema_guard_error(
                    where, "cannot relax 'additionalItems' constraint"
                )
        elif isinstance(orig_ai_node, dict):
            if not new_ai_present:
                raise _schema_guard_error(
                    where, "cannot remove 'additionalItems' constraint"
                )
            if new_ai is False:
                pass
            elif isinstance(new_ai, dict):
                _validate_schema_node_not_weakened(
                    orig_ai_node,
                    new_ai,
                    where=f"{where}.additionalItems",
                    depth=depth + 1,
                )
            else:
                raise _schema_guard_error(
                    where, "cannot relax 'additionalItems' constraint"
                )

    orig_prefix_items = orig_node.get("prefixItems")
    if isinstance(orig_prefix_items, list):
        if "prefixItems" not in new_node:
            raise _schema_guard_error(where, "cannot remove 'prefixItems'")
        new_prefix_items = new_node["prefixItems"]
        if (
            not isinstance(new_prefix_items, list)
            or len(new_prefix_items) < len(orig_prefix_items)
        ):
            raise _schema_guard_error(where, "cannot shorten 'prefixItems'")
        for index, orig_item in enumerate(orig_prefix_items):
            _validate_schema_node_not_weakened(
                orig_item,
                new_prefix_items[index],
                where=f"{where}.prefixItems[{index}]",
                depth=depth + 1,
            )

    # 跨键不变量：新增或延长 prefixItems 时不得绕过原 items 约束（false 或子 Schema）
    new_prefix_any = new_node.get("prefixItems")
    if isinstance(new_prefix_any, list) and "items" in orig_node and orig_items is not None:
        orig_prefix_len = len(orig_prefix_items) if isinstance(orig_prefix_items, list) else 0
        if len(new_prefix_any) > orig_prefix_len:
            if orig_items is False:
                raise _schema_guard_error(
                    where, "cannot extend 'prefixItems' when items is false"
                )
            if isinstance(orig_items, dict):
                for index in range(orig_prefix_len, len(new_prefix_any)):
                    _validate_schema_node_not_weakened(
                        orig_items,
                        new_prefix_any[index],
                        where=f"{where}.prefixItems[{index}]",
                        depth=depth + 1,
                    )

    orig_contains = orig_node.get("contains")
    if "contains" in orig_node and orig_contains is not None:
        if "contains" not in new_node or new_node["contains"] is None:
            raise _schema_guard_error(where, "cannot remove 'contains' constraint")
        _validate_schema_node_not_weakened(
            orig_contains,
            new_node["contains"],
            where=f"{where}.contains",
            depth=depth + 1,
        )

    orig_ap = orig_node.get("additionalProperties")
    if "additionalProperties" in orig_node and orig_ap is not None:
        new_ap_present = "additionalProperties" in new_node
        new_ap = new_node.get("additionalProperties")
        if orig_ap is False:
            if not new_ap_present or new_ap is not False:
                raise _schema_guard_error(
                    where, "cannot relax 'additionalProperties' constraint"
                )
        elif isinstance(orig_ap, dict):
            if not new_ap_present:
                raise _schema_guard_error(
                    where, "cannot remove 'additionalProperties' constraint"
                )
            if new_ap is False:
                pass
            elif isinstance(new_ap, dict):
                _validate_schema_node_not_weakened(
                    orig_ap,
                    new_ap,
                    where=f"{where}.additionalProperties",
                    depth=depth + 1,
                )
            else:
                raise _schema_guard_error(
                    where, "cannot relax 'additionalProperties' constraint"
                )

        # 跨键不变量：新增 properties/patternProperties 不得绕过原 additionalProperties 约束
        orig_prop_keys = set(orig_props.keys()) if isinstance(orig_props, dict) else set()
        new_props_map = new_node.get("properties")
        if isinstance(new_props_map, dict):
            for prop_name, new_prop in new_props_map.items():
                if prop_name in orig_prop_keys:
                    continue
                if orig_ap is False:
                    raise _schema_guard_error(
                        where,
                        f"cannot add property '{prop_name}' when additionalProperties is false",
                    )
                if isinstance(orig_ap, dict):
                    _validate_schema_node_not_weakened(
                        orig_ap,
                        new_prop,
                        where=f"{where}.properties.{prop_name}",
                        depth=depth + 1,
                    )

        orig_pat_keys = (
            set(orig_pattern_props.keys()) if isinstance(orig_pattern_props, dict) else set()
        )
        new_pat_map = new_node.get("patternProperties")
        if isinstance(new_pat_map, dict):
            for pattern, new_child in new_pat_map.items():
                if pattern in orig_pat_keys:
                    continue
                if orig_ap is False:
                    raise _schema_guard_error(
                        where,
                        f"cannot add patternProperties '{pattern}' "
                        "when additionalProperties is false",
                    )
                if isinstance(orig_ap, dict):
                    _validate_schema_node_not_weakened(
                        orig_ap,
                        new_child,
                        where=f"{where}.patternProperties.{pattern}",
                        depth=depth + 1,
                    )


def _has_perfect_bipartite_matching(adj: list[list[int]], right_size: int) -> bool:
    """检查二分图是否存在覆盖全部左顶点的完美匹配（用于 oneOf 严格一一双射校验）。"""
    matched_right: list[int] = [-1] * right_size

    def _dfs(left_idx: int, seen: list[bool]) -> bool:
        for right_idx in adj[left_idx]:
            if seen[right_idx]:
                continue
            seen[right_idx] = True
            if matched_right[right_idx] == -1 or _dfs(matched_right[right_idx], seen):
                matched_right[right_idx] = left_idx
                return True
        return False

    for left_idx in range(len(adj)):
        if not _dfs(left_idx, [False] * right_size):
            return False
    return True


def _validate_schema_combinators(
    orig_node: dict[str, Any],
    new_node: dict[str, Any],
    *,
    where: str,
    depth: int,
) -> None:
    orig_all_of = orig_node.get("allOf")
    if isinstance(orig_all_of, list):
        new_all_of = new_node.get("allOf")
        if not isinstance(new_all_of, list):
            raise _schema_guard_error(where, "cannot remove 'allOf' constraint")
        if len(new_all_of) < len(orig_all_of):
            raise _schema_guard_error(where, "cannot shorten 'allOf' branches")
        for index, orig_branch in enumerate(orig_all_of):
            matched = False
            for new_branch in new_all_of:
                try:
                    _validate_schema_node_not_weakened(
                        orig_branch,
                        new_branch,
                        where=f"{where}.allOf[{index}]",
                        depth=depth + 1,
                    )
                except RepairNotAllowedError:
                    continue
                matched = True
                break
            if not matched:
                raise _schema_guard_error(where, "cannot weaken 'allOf' branch")

    orig_any_of = orig_node.get("anyOf")
    if isinstance(orig_any_of, list):
        new_any_of = new_node.get("anyOf")
        if not isinstance(new_any_of, list):
            raise _schema_guard_error(where, "cannot remove 'anyOf' constraint")
        if not new_any_of:
            raise _schema_guard_error(where, "cannot empty 'anyOf' constraint")
        if len(new_any_of) > len(orig_any_of):
            raise _schema_guard_error(where, "cannot widen 'anyOf' branches")
        for index, new_branch in enumerate(new_any_of):
            matched = False
            for orig_branch in orig_any_of:
                try:
                    _validate_schema_node_not_weakened(
                        orig_branch,
                        new_branch,
                        where=f"{where}.anyOf[{index}]",
                        depth=depth + 1,
                    )
                except RepairNotAllowedError:
                    continue
                matched = True
                break
            if not matched:
                raise _schema_guard_error(where, "cannot weaken 'anyOf' branch")

    orig_one_of = orig_node.get("oneOf")
    if isinstance(orig_one_of, list):
        new_one_of = new_node.get("oneOf")
        if not isinstance(new_one_of, list):
            raise _schema_guard_error(where, "cannot remove 'oneOf' constraint")
        if not new_one_of:
            raise _schema_guard_error(where, "cannot empty 'oneOf' constraint")
        if len(new_one_of) != len(orig_one_of):
            # 排他 oneOf 删除重叠分支会放行原同时命中多分支的非法值，须保持分支数严格一致
            raise _schema_guard_error(
                where, "cannot add or remove 'oneOf' branches"
            )
        adj: list[list[int]] = []
        for index, new_branch in enumerate(new_one_of):
            candidates: list[int] = []
            for orig_idx, orig_branch in enumerate(orig_one_of):
                try:
                    _validate_schema_node_not_weakened(
                        orig_branch,
                        new_branch,
                        where=f"{where}.oneOf[{index}]",
                        depth=depth + 1,
                    )
                except RepairNotAllowedError:
                    continue
                candidates.append(orig_idx)
            adj.append(candidates)
        if not _has_perfect_bipartite_matching(adj, len(orig_one_of)):
            raise _schema_guard_error(where, "cannot weaken or collapse 'oneOf' branches")

    orig_not = orig_node.get("not")
    if "not" in orig_node and orig_not is not None:
        if "not" not in new_node or new_node["not"] is None:
            raise _schema_guard_error(where, "cannot remove 'not' constraint")
        new_not = new_node["not"]
        if not isinstance(new_not, (dict, bool)):
            raise _schema_guard_error(where, "cannot relax 'not' constraint")
        _validate_schema_node_not_weakened(
            new_not,
            orig_not,
            where=f"{where}.not",
            depth=depth + 1,
        )


def _validate_schema_node_not_weakened(
    orig_node: Any,
    new_node: Any,
    *,
    where: str,
    depth: int = 0,
) -> None:
    """递归拦截 json_schema 节点删除约束、放宽边界或扩大允许值集合。"""
    if depth > _SCHEMA_MAX_DEPTH:
        raise _schema_guard_error(
            where, f"exceeds maximum nesting depth ({_SCHEMA_MAX_DEPTH})"
        )
    if isinstance(orig_node, bool):
        if orig_node is False:
            if new_node is not False:
                raise _schema_guard_error(where, "cannot relax false schema")
        elif not isinstance(new_node, (dict, bool)):
            raise _schema_guard_error(where, "must remain a schema")
        return
    if not isinstance(orig_node, dict):
        if new_node is None or not _json_values_equal(orig_node, new_node):
            raise _schema_guard_error(where, "cannot change schema")
        return
    if new_node is False:
        return
    if not isinstance(new_node, dict):
        raise _schema_guard_error(where, "cannot replace schema with non-object")

    _validate_schema_type_and_nullable(orig_node, new_node, where=where)
    _validate_schema_scalar_constraints(orig_node, new_node, where=where)
    _validate_schema_substructures(
        orig_node, new_node, where=where, depth=depth
    )
    _validate_schema_combinators(
        orig_node, new_node, where=where, depth=depth
    )


def _validate_json_schema_not_weakened(
    orig_assertions: list[dict[str, Any]],
    new_assertions: list[dict[str, Any]],
) -> None:
    """禁止把内联 json_schema 缩水为空壳，或删减 required/properties 与属性约束。"""
    orig_schemas = [
        rule
        for rule in orig_assertions
        if rule.get("type") == "json_schema" and _inline_json_schema(rule) is not None
    ]
    if not orig_schemas:
        return
    new_schemas_by_target: dict[str, dict[str, Any]] = {}
    for rule in new_assertions:
        if rule.get("type") != "json_schema":
            continue
        schema = _inline_json_schema(rule)
        if schema is None:
            continue
        key = _normalize_schema_target(rule.get("target"))
        new_schemas_by_target.setdefault(key, schema)

    for rule in orig_schemas:
        orig_schema = _inline_json_schema(rule)
        assert orig_schema is not None
        key = _normalize_schema_target(rule.get("target"))
        patched_schema = new_schemas_by_target.get(key)
        if patched_schema is None:
            raise RepairNotAllowedError(
                "Anti-weakening guard rejected patch: "
                "cannot remove or empty existing json_schema assertion"
            )
        _validate_schema_node_not_weakened(
            orig_schema,
            patched_schema,
            where=key,
        )


def _max_strength_by_target(assertions: list[dict[str, Any]]) -> dict[str, int]:
    strengths: dict[str, int] = {}
    for rule in assertions:
        target = str(rule.get("target") or "").strip()
        weight = _ASSERTION_STRENGTH_WEIGHT.get(str(rule.get("type") or ""), 1)
        if weight > strengths.get(target, 0):
            strengths[target] = weight
    return strengths


def validate_no_assertion_weakening(
    original_spec: TestCaseSpec,
    patched_spec: TestCaseSpec,
) -> None:
    """反放宽护栏：严禁清空断言、删除/缩水 schema、逐目标降级强度、放宽 4xx/2xx 或清空强断言。"""
    orig_assertions = [r.model_dump() for r in original_spec.assertions]
    new_assertions = [r.model_dump() for r in patched_spec.assertions]

    if orig_assertions and not new_assertions:
        raise RepairNotAllowedError(
            "Anti-weakening guard rejected patch: cannot remove all assertions"
        )

    orig_has_schema = any(a.get("type") == "json_schema" for a in orig_assertions)
    new_has_schema = any(a.get("type") == "json_schema" for a in new_assertions)
    if orig_has_schema and not new_has_schema:
        raise RepairNotAllowedError(
            "Anti-weakening guard rejected patch: cannot delete existing json_schema assertion"
        )

    _validate_json_schema_not_weakened(orig_assertions, new_assertions)

    orig_strong_count = sum(
        1
        for a in orig_assertions
        if _ASSERTION_STRENGTH_WEIGHT.get(str(a.get("type") or ""), 1) >= 2
    )
    new_strong_count = sum(
        1
        for a in new_assertions
        if _ASSERTION_STRENGTH_WEIGHT.get(str(a.get("type") or ""), 1) >= 2
    )
    if orig_strong_count > 0 and new_strong_count == 0:
        raise RepairNotAllowedError(
            "Anti-weakening guard rejected patch: "
            "cannot strip all content/contract assertions down to status/latency only"
        )

    orig_strength = _max_strength_by_target(orig_assertions)
    new_strength = _max_strength_by_target(new_assertions)
    for target, orig_weight in orig_strength.items():
        if orig_weight < 2:
            continue
        new_weight = new_strength.get(target)
        if new_weight is not None and new_weight < orig_weight:
            raise RepairNotAllowedError(
                "Anti-weakening guard rejected patch: "
                f"assertion strength for target '{target}' cannot downgrade "
                f"from {orig_weight} to {new_weight}"
            )
    if new_strong_count < orig_strong_count:
        raise RepairNotAllowedError(
            "Anti-weakening guard rejected patch: "
            "cannot downgrade or remove strong content/contract assertions "
            f"({orig_strong_count} -> {new_strong_count})"
        )

    orig_codes = _extract_expected_status_codes(orig_assertions)
    new_codes = _extract_expected_status_codes(new_assertions)
    is_non_positive = original_spec.case_type in {"negative", "boundary", "security"}
    orig_all_4xx = bool(orig_codes) and all(400 <= c < 500 for c in orig_codes)

    if (is_non_positive or orig_all_4xx) and any(200 <= c < 300 for c in new_codes):
        raise RepairNotAllowedError(
            "Anti-weakening guard rejected patch: cannot widen 4xx/negative expectation to 2xx"
        )

    # 禁止把原先纯 2xx 正向用例强行改成允许 4xx/5xx 宽泛状态码掩盖失败
    orig_all_2xx = bool(orig_codes) and all(200 <= c < 300 for c in orig_codes)
    if original_spec.case_type == "positive" and orig_all_2xx:
        if any(c >= 400 for c in new_codes):
            raise RepairNotAllowedError(
                "Anti-weakening guard rejected patch: cannot widen positive 2xx to 4xx/5xx"
            )


def _enforce_repair_invariants(
    orig_spec: dict[str, Any],
    patched_spec: dict[str, Any],
) -> dict[str, Any]:
    """锁定 AI 修复补丁的高敏字段（含 phase/depends_on/pre_vars/post_vars）与 HTTP 方法。"""
    enforced = dict(patched_spec)
    for locked_key in (
        "auth_profile",
        "data_checks",
        "load_profile",
        "phase",
        "depends_on",
        "pre_vars",
        "post_vars",
    ):
        if locked_key in orig_spec:
            enforced[locked_key] = orig_spec[locked_key]
        else:
            enforced.pop(locked_key, None)

    orig_req = orig_spec.get("request")
    patched_req = enforced.get("request")
    if isinstance(orig_req, dict) and isinstance(patched_req, dict):
        next_req = dict(patched_req)
        if orig_req.get("method"):
            next_req["method"] = orig_req["method"]
        if "stream_mode" in orig_req:
            next_req["stream_mode"] = orig_req["stream_mode"]
        else:
            next_req.pop("stream_mode", None)
        if orig_req.get("websocket") is not None:
            next_req["websocket"] = orig_req["websocket"]
        else:
            next_req.pop("websocket", None)
        enforced["request"] = next_req
    return enforced


def _case_to_spec_dict(case: TestCase) -> dict[str, Any]:
    hydrated = case
    payload = build_yaml_payload(hydrated)
    for drop_key in ("id", "project_id", "endpoint_id", "is_ai_generated", "updated_at"):
        payload.pop(drop_key, None)
    return payload


def _build_unified_diff(before_obj: Any, after_obj: Any, *, label: str) -> str:
    before_text = str(
        yaml.safe_dump(before_obj, allow_unicode=True, sort_keys=False, default_flow_style=False)
    )
    after_text = str(
        yaml.safe_dump(after_obj, allow_unicode=True, sort_keys=False, default_flow_style=False)
    )
    diff_lines = difflib.unified_diff(
        before_text.splitlines(),
        after_text.splitlines(),
        fromfile=f"a/{label}",
        tofile=f"b/{label}",
        lineterm="",
    )
    return "\n".join(diff_lines)


def _normalize_data_filename(data_file: str) -> str:
    cleaned = data_file.strip()
    return cleaned[5:] if cleaned.startswith("data/") else cleaned


def _create_revision_snapshot(
    db: Session,
    case: TestCase,
    *,
    version: int,
    change_summary: str,
    source: str,
    data_file_row: dict[str, Any] | None = None,
    dataset_row_index: int | None = None,
) -> CaseRevision:
    snapshot: dict[str, Any] = {
        "case_spec": _case_to_spec_dict(case),
        "endpoint_id": case.endpoint_id,
        "contract_fingerprint": case.contract_fingerprint,
    }
    if data_file_row is not None and dataset_row_index is not None and case.data_file:
        snapshot["data_file"] = case.data_file
        snapshot["dataset_row_index"] = dataset_row_index
        snapshot["dataset_row"] = dict(data_file_row)

    rev = CaseRevision(
        case_id=case.id,
        version=version,
        snapshot_json=snapshot,
        change_summary=change_summary,
        source=source,
    )
    db.add(rev)
    return rev


def _ensure_baseline_revision_snapshot(
    db: Session,
    rev: CaseRevision,
    case: TestCase,
    *,
    data_file_row: dict[str, Any] | None = None,
    dataset_row_index: int | None = None,
) -> None:
    """补齐既有基线快照缺失的契约指纹与当前 DDT 行，保障回滚可完整恢复。"""
    snapshot = dict(rev.snapshot_json or {})
    changed = False
    if "contract_fingerprint" not in snapshot:
        snapshot["contract_fingerprint"] = case.contract_fingerprint
        changed = True
    if data_file_row is not None and dataset_row_index is not None and case.data_file:
        normalized_target = _normalize_data_filename(case.data_file)
        existing_file = snapshot.get("data_file")
        existing_norm = (
            _normalize_data_filename(str(existing_file))
            if isinstance(existing_file, str) and existing_file
            else ""
        )
        if not (
            existing_norm == normalized_target
            and snapshot.get("dataset_row_index") == dataset_row_index
            and isinstance(snapshot.get("dataset_row"), dict)
        ):
            snapshot["data_file"] = case.data_file
            snapshot["dataset_row_index"] = dataset_row_index
            snapshot["dataset_row"] = dict(data_file_row)
            changed = True
    if changed:
        rev.snapshot_json = snapshot
        db.add(rev)


def _build_patched_risk_probe(
    test_case: TestCase,
    *,
    patched_spec: TestCaseSpec | None = None,
    patched_rows: list[dict[str, Any]] | None = None,
) -> Any:
    """构造内存补丁态用例代理对象供高危风险评估，绝不修改持久化用例。"""
    if patched_spec is not None:
        from api_pilot.schemas.test_case import dump_request_spec

        return SimpleNamespace(
            id=None,
            project_id=test_case.project_id,
            endpoint_id=test_case.endpoint_id,
            name=patched_spec.name,
            case_type=patched_spec.case_type,
            phase=patched_spec.phase,
            request_data=dump_request_spec(patched_spec.request),
            assertions=[r.model_dump() for r in patched_spec.assertions],
            parameters=[dict(row) for row in patched_spec.parameters],
            data_file=patched_spec.data_file,
            depends_on=list(patched_spec.depends_on),
            coverage_points=list(patched_spec.coverage_points),
            auth_profile=(
                patched_spec.auth_profile
                if patched_spec.auth_profile is not None
                else getattr(test_case, "auth_profile", None)
            ),
        )
    return SimpleNamespace(
        id=None,
        project_id=test_case.project_id,
        endpoint_id=test_case.endpoint_id,
        name=test_case.name,
        case_type=test_case.case_type,
        phase=getattr(test_case, "phase", "main") or "main",
        request_data=dict(getattr(test_case, "request_data", None) or {}),
        assertions=list(getattr(test_case, "assertions", None) or []),
        parameters=[dict(row) for row in (patched_rows or [])],
        data_file=getattr(test_case, "data_file", None),
        depends_on=list(getattr(test_case, "depends_on", None) or []),
        coverage_points=list(getattr(test_case, "coverage_points", None) or []),
        auth_profile=getattr(test_case, "auth_profile", None),
    )


def _parse_case_spec_for_repair(
    raw_spec: dict[str, Any],
    *,
    context: str,
) -> TestCaseSpec:
    """将历史畸形用例的 Pydantic 校验失败转为明确领域异常，避免路由返回 500。"""
    try:
        return TestCaseSpec.model_validate(raw_spec)
    except ValidationError as exc:
        raise RepairNotAllowedError(
            f"Cannot repair {context}: linked case spec failed validation ({exc})"
        ) from exc


def _read_data_file_for_repair(
    project_id: int,
    filename: str,
    *,
    db: Session,
    cases_dir: Path,
) -> list[dict[str, Any]]:
    """读取 DDT 数据文件并将缺失/畸形的 CaseYamlError 转为明确领域异常。"""
    try:
        return read_project_data_file(
            project_id,
            filename,
            db=db,
            cases_dir=cases_dir,
        )
    except CaseYamlError as exc:
        raise RepairNotAllowedError(
            f"Cannot repair case: data file '{filename}' is missing or malformed ({exc})"
        ) from exc


def _load_case_payload_for_repair(
    test_case: TestCase,
    *,
    db: Session,
    cases_dir: Path,
    endpoint_response_schema: dict[str, Any] | None,
) -> dict[str, Any]:
    """组装执行载荷并将数据文件读取异常转为明确领域异常。"""
    try:
        return load_case_execution_payload(
            test_case,
            db=db,
            cases_dir=cases_dir,
            endpoint_response_schema=endpoint_response_schema,
        )
    except CaseYamlError as exc:
        raise RepairNotAllowedError(
            f"Cannot repair case {test_case.id}: "
            f"data file is missing or malformed ({exc})"
        ) from exc


def _require_patch_mapping(
    proposal: CaseRepairProposal,
    key: str,
) -> dict[str, Any]:
    """校验提案 patch_json 中的目标对象形态，避免畸形历史数据触发 500。"""
    raw_patch = proposal.patch_json if isinstance(proposal.patch_json, dict) else {}
    value = raw_patch.get(key)
    if not isinstance(value, dict):
        raise RepairNotAllowedError(
            f"Repair proposal {proposal.id} is missing valid '{key}' object"
        )
    return dict(value)


async def generate_repair_proposal(
    db: Session,
    crid: int,
    *,
    llm_config_id: int | None = None,
    llm_client: LLMClient | None = None,
    cases_dir: Path | None = None,
    user_id: int | None = None,
    progress_callback: ProgressCallback | None = None,
    cancel_check: CancelCheck | None = None,
) -> CaseRepairProposal:
    """基于诊断归因生成受控 AI 增量修复提案（严格拦截 real_bug 与断言放宽）。"""
    _raise_if_cancelled(cancel_check)
    case_result = db.get(CaseResult, crid)
    if case_result is None:
        raise RepairNotFoundError(f"Case result {crid} not found")
    if case_result.status not in {"failed", "error"}:
        raise RepairNotAllowedError(
            f"Case result {crid} status is '{case_result.status}'; "
            "only failed/error can be repaired"
        )
    if case_result.case_id is None:
        raise RepairNotAllowedError(
            f"Case result {crid} is not linked to a persisted TestCase"
        )

    category = (case_result.diagnosis_category or "").strip()
    diag_not_repairable = False
    if case_result.ai_diagnosis:
        try:
            parsed_diag = json.loads(case_result.ai_diagnosis)
        except json.JSONDecodeError:
            parsed_diag = None
        if isinstance(parsed_diag, dict):
            if not category and isinstance(parsed_diag.get("category"), str):
                category = parsed_diag["category"].strip()
            if parsed_diag.get("is_repairable_by_case_update") is False:
                diag_not_repairable = True

    if not category:
        raise RepairNotAllowedError(
            f"Case result {crid} has not been diagnosed yet; run AI diagnosis first"
        )
    if category in NON_REPAIRABLE_CATEGORIES or category not in REPAIRABLE_CATEGORIES:
        raise RepairNotAllowedError(
            f"Auto-repair is forbidden for diagnosis category '{category}'. "
            "Only outdated_case, contract_change, or invalid_test_data may generate repair patches."
        )
    if diag_not_repairable:
        raise RepairNotAllowedError(
            f"Auto-repair is forbidden for case result {crid}: "
            "diagnosis is marked as not repairable by case update"
        )

    test_case = db.get(TestCase, case_result.case_id)
    if test_case is None:
        raise RepairNotFoundError(f"Linked test case {case_result.case_id} not found")
    hydrated_case = test_case
    endpoint = (
        db.get(ApiEndpoint, hydrated_case.endpoint_id)
        if hydrated_case.endpoint_id is not None
        else None
    )
    project_row = db.get(Project, hydrated_case.project_id)
    merged_domain = merge_and_render_domain_context(
        project_context=getattr(project_row, "domain_context", None) if project_row else None,
        endpoint_contexts=[getattr(endpoint, "domain_context", None)] if endpoint else (),
        purpose="repair",
    )

    active_cases_dir = cases_dir or resolve_cases_dir()
    orig_spec_dict = _case_to_spec_dict(hydrated_case)
    orig_spec = _parse_case_spec_for_repair(
        orig_spec_dict,
        context=f"case result {crid}",
    )

    # 判断是否命中 DDT 外部数据文件行级修复边界
    target_scope = "case_spec"
    dataset_row_index: int | None = None
    target_data_row: dict[str, Any] | None = None
    if hydrated_case.data_file and case_result.dataset_row_index is not None:
        fname = _normalize_data_filename(hydrated_case.data_file)
        rows = _read_data_file_for_repair(
            hydrated_case.project_id,
            fname,
            db=db,
            cases_dir=active_cases_dir,
        )
        idx = int(case_result.dataset_row_index)
        if 0 <= idx < len(rows):
            target_scope = "data_file"
            dataset_row_index = idx
            target_data_row = dict(rows[idx])

    endpoint_ctx = (
        {
            "method": endpoint.method.upper(),
            "path": endpoint.path,
            "request_schema": dict(endpoint.request_schema or {}),
            "response_schema": dict(endpoint.response_schema or {}),
        }
        if endpoint is not None
        else {}
    )
    safe_actual_req = redact_prompt_context(dict(case_result.actual_request or {}))
    safe_actual_resp = redact_prompt_context(dict(case_result.actual_response or {}))
    safe_assertions = redact_prompt_context(list(case_result.assertion_results or []))
    safe_error_msg = (
        redact_prompt_context(case_result.error_msg) if case_result.error_msg else None
    )
    diagnosis_root_cause: str | None = None
    diagnosis_suggestion: str | None = None
    raw_diag_text = (case_result.ai_diagnosis or "").strip()
    if raw_diag_text:
        try:
            diag_obj = json.loads(raw_diag_text)
        except json.JSONDecodeError:
            diag_obj = None
        if isinstance(diag_obj, dict):
            raw_rc = str(diag_obj.get("root_cause") or "").strip()
            raw_sg = str(diag_obj.get("suggestion") or "").strip()
            if raw_rc:
                diagnosis_root_cause = str(redact_prompt_context(raw_rc))[:1000]
            if raw_sg:
                diagnosis_suggestion = str(redact_prompt_context(raw_sg))[:500]
        else:
            diagnosis_root_cause = str(redact_prompt_context(raw_diag_text))[:1000]

    # 外发上下文一律使用脱敏副本，严禁原地改写原始用例/数据行影响后续补丁计算
    assertion_secret_values = _collect_sensitive_assertion_values(
        orig_spec_dict.get("assertions")
    )
    if assertion_secret_values:
        safe_assertions = redact_prompt_context(
            safe_assertions,
            sensitive_values=assertion_secret_values,
        )
    safe_orig_spec = redact_prompt_context(
        orig_spec_dict,
        sensitive_values=assertion_secret_values,
    )
    safe_target_data_row = (
        redact_prompt_context(target_data_row) if target_data_row is not None else None
    )
    safe_endpoint_ctx = redact_prompt_context(endpoint_ctx)
    safe_domain_structured = redact_prompt_context(merged_domain.structured_payload)

    mock_context: dict[str, Any] = {
        "task": "repair_case",
        "target_scope": target_scope,
        "diagnosis_category": category,
        "diagnosis_root_cause": diagnosis_root_cause,
        "diagnosis_suggestion": diagnosis_suggestion,
        "case_spec": safe_orig_spec,
        "dataset_row": safe_target_data_row,
        "dataset_row_index": dataset_row_index,
        "endpoint": safe_endpoint_ctx,
        "actual_request": safe_actual_req,
        "actual_response": safe_actual_resp,
        "assertion_results": safe_assertions,
        "error_msg": safe_error_msg,
        "domain_context": safe_domain_structured,
    }
    prompt_endpoint_ctx = (
        {
            "method": endpoint.method.upper(),
            "path": endpoint.path,
            "request_schema": prune_schema_for_prompt(endpoint.request_schema, max_chars=8000),
            "response_schema": prune_schema_for_prompt(endpoint.response_schema, max_chars=8000),
        }
        if endpoint is not None
        else {}
    )
    safe_prompt_endpoint_ctx = redact_prompt_context(prompt_endpoint_ctx)
    safe_domain_prompt = str(redact_prompt_context(merged_domain.prompt_text or ""))
    diag_root_line = (
        f"Diagnosis root_cause (read-only context): {diagnosis_root_cause}\n"
        if diagnosis_root_cause
        else ""
    )
    diag_suggest_line = (
        f"Diagnosis suggestion (read-only context): {diagnosis_suggestion}\n"
        if diagnosis_suggestion
        else ""
    )
    domain_ctx_section = (
        f"\nDomain Knowledge Context (read-only business invariants):\n"
        f"{safe_domain_prompt}\n\n"
        if merged_domain.prompt_text
        else ""
    )
    messages = [
        {"role": "system", "content": _REPAIR_SYSTEM_PROMPT},
        {
            "role": "user",
            "content": (
                f"Diagnosis category: {category}\n"
                f"{diag_root_line}"
                f"{diag_suggest_line}"
                f"Target scope: {target_scope}\n"
                f"Endpoint contract:\n"
                f"{json.dumps(safe_prompt_endpoint_ctx, ensure_ascii=False, indent=2)}\n"
                f"{domain_ctx_section}"
                f"Original case spec:\n"
                f"{serialize_bounded_json(safe_orig_spec, max_chars=8000)}\n\n"
                f"Target dataset row (if data_file): "
                f"{serialize_bounded_json(safe_target_data_row, max_chars=4000, indent=None)}\n\n"
                f"Actual response:\n"
                f"{serialize_bounded_json(safe_actual_resp, max_chars=8000)}\n\n"
                f"Assertion results:\n"
                f"{serialize_bounded_json(safe_assertions, max_chars=6000)}\n"
            ),
        },
    ]

    _raise_if_cancelled(cancel_check)
    await _notify_progress(
        progress_callback,
        "repairing",
        "正在结合领域上下文与接口契约生成受控修复提案...",
    )
    active_client = llm_client or LLMClient()
    resolved_repair_cfg = resolve_llm_config(
        db,
        llm_config_id=llm_config_id,
        task_type="repair",
        settings=active_client._settings,
    )
    # 显式传入 max_tokens 保障默认 <= 4096 控量，同时允许任务路由/模型配置覆盖为更精细预算
    repair_max_tokens = (
        resolved_repair_cfg.max_tokens if resolved_repair_cfg.max_tokens is not None else 4096
    )
    if db.in_transaction():
        db.commit()
    completion = await active_client.chat_completion(
        db,
        messages,
        llm_config_id=llm_config_id,
        task_type="repair",
        max_tokens=repair_max_tokens,
        mock_context=mock_context,
        operation_type="repair",
        project_id=hydrated_case.project_id,
        user_id=user_id,
    )

    _raise_if_cancelled(cancel_check)
    await _notify_progress(
        progress_callback,
        "validating",
        "正在执行反断言放宽护栏与 Unified Diff 校验...",
    )

    try:
        raw_patch = json.loads(_unwrap_json_fence(completion.content))
    except json.JSONDecodeError as exc:
        raise LLMClientError(f"LLM repair output is not valid JSON: {exc}") from exc
    if not isinstance(raw_patch, dict):
        raise LLMClientError("LLM repair output must be a JSON object")

    summary = str(raw_patch.get("summary") or "AI 自动修复提案").strip()
    if target_scope == "data_file":
        patched_row = raw_patch.get("dataset_row_patch")
        if not isinstance(patched_row, dict):
            raise RepairNotAllowedError(
                "Repair proposal for data_file scope must provide 'dataset_row_patch' object"
            )
        patch_json: dict[str, Any] = {
            "data_file": hydrated_case.data_file,
            "dataset_row_index": dataset_row_index,
            "dataset_row_patch": patched_row,
        }
        unified_diff = _build_unified_diff(
            target_data_row,
            patched_row,
            label=f"{hydrated_case.data_file}[row:{dataset_row_index}]",
        )
    else:
        raw_patched_case = raw_patch.get("patched_case")
        if not isinstance(raw_patched_case, dict):
            raise RepairNotAllowedError(
                "Repair proposal for case_spec scope must provide 'patched_case' object"
            )
        locked_raw_patch = _enforce_repair_invariants(orig_spec_dict, raw_patched_case)
        try:
            patched_spec = TestCaseSpec.model_validate(locked_raw_patch)
        except ValidationError as exc:
            raise RepairNotAllowedError(f"Patched case failed Pydantic validation: {exc}") from exc
        validate_no_assertion_weakening(orig_spec, patched_spec)
        normalized_patched = _enforce_repair_invariants(
            orig_spec_dict,
            patched_spec.model_dump(),
        )
        patch_json = {"patched_case": normalized_patched}
        unified_diff = _build_unified_diff(
            orig_spec_dict,
            normalized_patched,
            label=f"{hydrated_case.case_code or f'case_{hydrated_case.id}'}.yaml",
        )

    now_iso = utc_now().isoformat()
    proposal = CaseRepairProposal(
        case_result_id=case_result.id,
        case_id=hydrated_case.id,
        diagnosis_category=category,
        status="draft",
        target_scope=target_scope,
        dataset_row_index=dataset_row_index,
        summary=summary,
        patch_json=patch_json,
        unified_diff=unified_diff,
        verification_result=None,
        audit_log=[
            {
                "action": "created",
                "timestamp": now_iso,
                "category": category,
                "target_scope": target_scope,
                "summary": summary,
                "llm_mode": completion.mode,
                "llm_provider": completion.config.provider,
                "llm_model": completion.config.model,
            }
        ],
    )
    db.add(proposal)
    db.commit()
    db.refresh(proposal)
    return proposal


_VERIFY_SEMAPHORES = LoopSemaphoreCache()


async def _run_isolated_executor_subprocess(
    payload: dict[str, Any],
    *,
    timeout_seconds: float = 60.0,
) -> dict[str, Any]:
    """在独立子进程中执行验证用例，严禁在主进程调用 pytest.main()。"""
    return await run_isolated_executor(payload, timeout_seconds=timeout_seconds)


async def verify_repair_proposal(
    db: Session,
    proposal_id: int,
    *,
    env_id: int,
    override_vars: dict[str, Any] | None = None,
    replay_prerequisites: bool = True,
    cases_dir: Path | None = None,
    settings: Settings | None = None,
) -> CaseRepairProposal:
    """隔离回归验证修复提案（支持前置链路回放重建动态上下文，绝不修改原始用例）。"""
    proposal = db.get(CaseRepairProposal, proposal_id)
    if proposal is None:
        raise RepairNotFoundError(f"Repair proposal {proposal_id} not found")
    if proposal.status in {"applied", "rejected"}:
        raise RepairNotAllowedError(
            f"Repair proposal {proposal_id} is already '{proposal.status}' "
            "and cannot be re-verified"
        )

    proposal_category = (proposal.diagnosis_category or "").strip()
    if proposal_category in NON_REPAIRABLE_CATEGORIES or (
        proposal_category and proposal_category not in REPAIRABLE_CATEGORIES
    ):
        raise RepairNotAllowedError(
            f"Auto-repair verification is forbidden for diagnosis category "
            f"'{proposal_category}'"
        )

    live_cr = (
        db.get(CaseResult, proposal.case_result_id)
        if proposal.case_result_id is not None
        else None
    )
    live_category = ""
    if live_cr is not None:
        live_category = (live_cr.diagnosis_category or "").strip()
        if not live_category and live_cr.ai_diagnosis:
            try:
                live_diag = json.loads(live_cr.ai_diagnosis)
            except json.JSONDecodeError:
                live_diag = None
            if isinstance(live_diag, dict) and isinstance(live_diag.get("category"), str):
                live_category = live_diag["category"].strip()
    if live_category and (
        live_category in NON_REPAIRABLE_CATEGORIES
        or live_category not in REPAIRABLE_CATEGORIES
    ):
        raise RepairNotAllowedError(
            f"Verification is forbidden: latest diagnosis category '{live_category}' "
            "is non-repairable"
        )

    test_case = db.get(TestCase, proposal.case_id)
    if test_case is None:
        raise RepairNotFoundError(f"Linked test case {proposal.case_id} not found")
    env = db.get(Environment, env_id)
    if env is None or env.project_id != test_case.project_id:
        raise RepairNotFoundError(
            f"Environment {env_id} not found in project {test_case.project_id}"
        )

    active_cases_dir = cases_dir or resolve_cases_dir(settings)
    active_settings = settings or get_settings()

    # 收集需回放的前置依赖用例（含 setup_suite_id 公共前置，不修改原用例）
    prereq_cases: list[TestCase] = []
    prereq_phase_overrides: dict[int, str] = {}
    persist_cookies = False
    setup_failure_policy = "fail_fast"
    if replay_prerequisites:
        cr = live_cr
        run = db.get(TestRun, cr.run_id) if cr is not None else None
        suite = db.get(TestSuite, run.suite_id) if run is not None else None
        if suite is not None:
            persist_cookies = bool(getattr(suite, "persist_cookies", False))
            raw_policy = str(getattr(suite, "setup_failure_policy", "fail_fast") or "fail_fast")
            setup_failure_policy = (
                raw_policy if raw_policy in {"fail_fast", "dependents_only"} else "fail_fast"
            )
            from api_pilot.services.runner_service import expand_suite_execution_cases

            try:
                expanded_cases, prereq_phase_overrides = expand_suite_execution_cases(db, suite)
            except Exception:
                expanded_cases = []
            if expanded_cases:
                target_idx = next(
                    (i for i, item in enumerate(expanded_cases) if item.id == test_case.id),
                    None,
                )
                candidates = (
                    expanded_cases[:target_idx]
                    if target_idx is not None
                    else expanded_cases
                )
                prereq_cases = [item for item in candidates if item.id != test_case.id]

    ep_ids = {
        tc.endpoint_id
        for tc in [*prereq_cases, test_case]
        if tc.endpoint_id is not None
    }
    schemas_by_ep: dict[int, dict[str, Any]] = {}
    if ep_ids:
        eps = list(db.scalars(select(ApiEndpoint).where(ApiEndpoint.id.in_(ep_ids))).all())
        schemas_by_ep = {
            ep.id: dict(ep.response_schema or {}) for ep in eps if ep.response_schema
        }

    execution_cases: list[dict[str, Any]] = []
    for pre_tc in prereq_cases:
        pre_payload = _load_case_payload_for_repair(
            pre_tc,
            db=db,
            cases_dir=active_cases_dir,
            endpoint_response_schema=(
                schemas_by_ep.get(pre_tc.endpoint_id) if pre_tc.endpoint_id is not None else None
            ),
        )
        if pre_tc.id in prereq_phase_overrides:
            pre_payload["phase"] = prereq_phase_overrides[pre_tc.id]
        execution_cases.append(pre_payload)

    # 构造内存态补丁后的目标用例载荷（不碰 DB / 文件系统）
    target_payload = _load_case_payload_for_repair(
        test_case,
        db=db,
        cases_dir=active_cases_dir,
        endpoint_response_schema=(
            schemas_by_ep.get(test_case.endpoint_id)
            if test_case.endpoint_id is not None
            else None
        ),
    )
    risk_probe: Any = None
    if proposal.target_scope == "data_file":
        patched_row = _require_patch_mapping(proposal, "dataset_row_patch")
        target_payload["dataset_rows"] = [patched_row]
        probe_rows = [dict(patched_row)]
        if test_case.data_file:
            existing_rows = _read_data_file_for_repair(
                test_case.project_id,
                test_case.data_file,
                db=db,
                cases_dir=active_cases_dir,
            )
            row_idx = proposal.dataset_row_index
            if isinstance(row_idx, int) and 0 <= row_idx < len(existing_rows):
                probe_rows = list(existing_rows)
                probe_rows[row_idx] = dict(patched_row)
        risk_probe = _build_patched_risk_probe(test_case, patched_rows=probe_rows)
    else:
        orig_spec_dict = _case_to_spec_dict(test_case)
        orig_spec = _parse_case_spec_for_repair(
            orig_spec_dict,
            context=f"repair proposal {proposal_id}",
        )
        locked_verify_patch = _enforce_repair_invariants(
            orig_spec_dict,
            _require_patch_mapping(proposal, "patched_case"),
        )
        patched_spec = _parse_case_spec_for_repair(
            locked_verify_patch,
            context=f"repair proposal {proposal_id} patched_case",
        )
        validate_no_assertion_weakening(orig_spec, patched_spec)
        from api_pilot.schemas.test_case import dump_extract_rule, dump_request_spec

        target_payload["name"] = patched_spec.name
        target_payload["case_type"] = patched_spec.case_type
        target_payload["phase"] = patched_spec.phase
        target_payload["request"] = dump_request_spec(patched_spec.request)
        target_payload["extract"] = [dump_extract_rule(r) for r in patched_spec.extract]
        target_payload["assertions"] = [r.model_dump() for r in patched_spec.assertions]
        target_payload["coverage_points"] = list(patched_spec.coverage_points)
        target_payload["depends_on"] = list(patched_spec.depends_on)
        target_payload["skip_if"] = (
            patched_spec.skip_if.model_dump() if patched_spec.skip_if is not None else None
        )
        target_payload["for_each"] = (
            patched_spec.for_each.model_dump() if patched_spec.for_each is not None else None
        )
        # 按 patched_spec 的 data_file/parameters 同步重建 DDT 行，确保 verify 与 apply 一致
        rebuilt_rows: list[dict[str, Any]] = []
        if patched_spec.data_file:
            rebuilt_rows.extend(
                _read_data_file_for_repair(
                    test_case.project_id,
                    patched_spec.data_file,
                    db=db,
                    cases_dir=active_cases_dir,
                )
            )
        for row in patched_spec.parameters:
            if isinstance(row, dict):
                rebuilt_rows.append(dict(row))
        if rebuilt_rows:
            target_payload["dataset_rows"] = rebuilt_rows
        else:
            target_payload.pop("dataset_rows", None)
        target_payload["test_data"] = dict(patched_spec.test_data)
        # 保留原用例高敏与前置/后置管道字段，严禁补丁篡改外部 Hook
        orig_auth_profile = getattr(test_case, "auth_profile", None)
        if orig_auth_profile:
            target_payload["auth_profile"] = orig_auth_profile
        orig_data_checks = list(getattr(test_case, "data_checks", None) or [])
        if orig_data_checks:
            target_payload["data_checks"] = orig_data_checks
        orig_load_profile = getattr(test_case, "load_profile", None)
        if orig_load_profile:
            target_payload["load_profile"] = orig_load_profile
        orig_pre_vars = list(getattr(test_case, "pre_vars", None) or [])
        if orig_pre_vars:
            target_payload["pre_vars"] = orig_pre_vars
        else:
            target_payload.pop("pre_vars", None)
        orig_post_vars = list(getattr(test_case, "post_vars", None) or [])
        if orig_post_vars:
            target_payload["post_vars"] = orig_post_vars
        else:
            target_payload.pop("post_vars", None)
        risk_probe = _build_patched_risk_probe(test_case, patched_spec=patched_spec)

    before_risk = assess_single_case_risk_with_db(db, test_case)
    after_risk = assess_single_case_risk_with_db(db, risk_probe)
    before_high = before_risk.risk_level == "high"
    after_high = after_risk.risk_level == "high"
    review_status = str(getattr(test_case, "review_status", "approved") or "approved")
    if (not before_high and after_high) or (before_high and review_status != "approved"):
        reasons = list(after_risk.risk_reasons or before_risk.risk_reasons)
        raise HighRiskRepairApprovalRequiredError(
            "Repair verification blocked: patch escalates risk to high or targets an "
            "unapproved high risk case; explicit high-risk acknowledgement is required",
            risk_reports=[_high_risk_report(test_case, reasons)],
        )

    execution_cases.append(target_payload)

    verify_payload, _secret_keys = build_env_execution_payload(
        env,
        execution_cases,
        settings=active_settings,
        run_id=0,
        override_vars=override_vars,
        persist_cookies=persist_cookies,
        setup_failure_policy=setup_failure_policy,
    )
    target_case_id = int(test_case.id)
    prereq_count = len(prereq_cases)
    # 启动长达 60s 的隔离子进程验证前释放 DB 事务，归还连接池连接，并经事件循环信号量限制并发
    if db.in_transaction():
        db.rollback()
    verify_sem = _VERIFY_SEMAPHORES.get(max(1, min(int(active_settings.max_concurrent_runs), 4)))
    async with verify_sem:
        exec_result = await _run_isolated_executor_subprocess(verify_payload)

    target_results = [
        r for r in exec_result.get("case_results") or [] if r.get("case_id") == target_case_id
    ]
    target_passed = bool(target_results) and all(
        r.get("status") == "passed" for r in target_results
    )

    refreshed_proposal = db.get(CaseRepairProposal, proposal_id)
    if refreshed_proposal is None:
        raise RepairNotFoundError(f"Repair proposal {proposal_id} not found")
    new_status = "verified" if target_passed else "verification_failed"
    verification_payload = {
        "env_id": env_id,
        "replay_prerequisites": replay_prerequisites,
        "prerequisites_replayed": prereq_count,
        "target_passed": target_passed,
        "target_results": target_results,
        "total": exec_result.get("total", 0),
        "passed": exec_result.get("passed", 0),
        "failed": exec_result.get("failed", 0),
        "duration_ms": exec_result.get("duration_ms", 0),
    }
    audit = list(refreshed_proposal.audit_log or [])
    audit.append(
        {
            "action": new_status,
            "timestamp": utc_now().isoformat(),
            "env_id": env_id,
            "prerequisites_replayed": prereq_count,
            "target_passed": target_passed,
        }
    )
    # 终态 CAS 保护：严禁将验证期间已被应用/拒绝的提案回退为 verified 重新开放二次 apply
    upd = db.execute(
        update(CaseRepairProposal)
        .where(
            CaseRepairProposal.id == proposal_id,
            CaseRepairProposal.status.notin_(("applied", "rejected")),
        )
        .values(
            status=new_status,
            verification_result=verification_payload,
            audit_log=audit,
            updated_at=utc_now(),
        )
        .execution_options(synchronize_session=False)
    )
    if int(getattr(upd, "rowcount", 0) or 0) != 1:
        db.rollback()
        latest = db.get(CaseRepairProposal, proposal_id)
        current_st = latest.status if latest is not None else "unknown"
        raise RepairNotAllowedError(
            f"Repair proposal {proposal_id} is already in terminal status '{current_st}'"
        )
    db.commit()
    db.expire_all()
    final_proposal = db.get(CaseRepairProposal, proposal_id)
    if final_proposal is None:
        raise RepairNotFoundError(f"Repair proposal {proposal_id} not found")
    return final_proposal


def apply_repair_proposal(
    db: Session,
    proposal_id: int,
    *,
    force: bool = False,
    operator: str = "user",
    operator_user_id: int | None = None,
    note: str = "",
    acknowledge_high_risk: bool = False,
    cases_dir: Path | None = None,
) -> CaseRepairProposal:
    """人工审核后应用修复提案：CAS 抢占、单事务落库与提交后统一写镜像。"""
    proposal = db.get(CaseRepairProposal, proposal_id)
    if proposal is None:
        raise RepairNotFoundError(f"Repair proposal {proposal_id} not found")
    if proposal.status == "applied":
        raise RepairNotAllowedError(f"Repair proposal {proposal_id} has already been applied")
    if proposal.status == "rejected":
        raise RepairNotAllowedError(f"Repair proposal {proposal_id} was rejected")
    if proposal.status != "verified" and not force:
        raise RepairNotAllowedError(
            f"Repair proposal {proposal_id} must pass isolated verification before apply "
            "(current status: "
            f"'{proposal.status}')"
        )

    test_case = db.get(TestCase, proposal.case_id)
    if test_case is None:
        raise RepairNotFoundError(f"Linked test case {proposal.case_id} not found")

    allowed_statuses = (
        ("draft", "verification_failed", "verified")
        if force
        else ("verified",)
    )
    claim = db.execute(
        update(CaseRepairProposal)
        .where(
            CaseRepairProposal.id == proposal_id,
            CaseRepairProposal.status.in_(allowed_statuses),
        )
        .values(status="applied", updated_at=utc_now())
        .execution_options(synchronize_session=False)
    )
    if int(getattr(claim, "rowcount", 0) or 0) != 1:
        db.rollback()
        latest = db.get(CaseRepairProposal, proposal_id)
        if latest is None:
            raise RepairNotFoundError(f"Repair proposal {proposal_id} not found")
        if latest.status == "applied":
            raise RepairNotAllowedError(
                f"Repair proposal {proposal_id} has already been applied"
            )
        if latest.status == "rejected":
            raise RepairNotAllowedError(f"Repair proposal {proposal_id} was rejected")
        raise RepairNotAllowedError(
            f"Repair proposal {proposal_id} must pass isolated verification before apply "
            f"(current status: '{latest.status}')"
        )
    proposal.status = "applied"

    active_cases_dir = cases_dir or resolve_cases_dir()
    hydrated_case = test_case
    current_version = max(1, int(hydrated_case.version or 1))
    pending_writes: list[tuple[Path, str, Path | None]] = []

    try:
        existing_rev = db.scalars(
            select(CaseRevision).where(
                CaseRevision.case_id == hydrated_case.id,
                CaseRevision.version == current_version,
            )
        ).first()
        before_risk = assess_single_case_risk_with_db(db, hydrated_case)
        acknowledged_high_risk = False
        acknowledged_risk_reasons: list[str] = []
        if proposal.target_scope == "data_file":
            if not hydrated_case.data_file or proposal.dataset_row_index is None:
                raise RepairNotAllowedError("Invalid data_file scope metadata on proposal")
            fname = _normalize_data_filename(hydrated_case.data_file)
            rows = _read_data_file_for_repair(
                hydrated_case.project_id,
                fname,
                db=db,
                cases_dir=active_cases_dir,
            )
            idx = int(proposal.dataset_row_index)
            if not (0 <= idx < len(rows)):
                raise RepairNotAllowedError(
                    f"Dataset row index {idx} out of bounds for {hydrated_case.data_file}"
                )
            old_row = dict(rows[idx])
            if existing_rev is None:
                _create_revision_snapshot(
                    db,
                    hydrated_case,
                    version=current_version,
                    change_summary="Baseline snapshot before AI repair",
                    source="manual",
                    data_file_row=old_row,
                    dataset_row_index=idx,
                )
            else:
                _ensure_baseline_revision_snapshot(
                    db,
                    existing_rev,
                    hydrated_case,
                    data_file_row=old_row,
                    dataset_row_index=idx,
                )
            new_row = _require_patch_mapping(proposal, "dataset_row_patch")
            updated_rows = list(rows)
            updated_rows[idx] = new_row
            # 先在内存中评估修改后的风险等级，避免先落库/写盘后再回滚残留脏状态
            prev_params = list(hydrated_case.parameters or [])
            hydrated_case.parameters = updated_rows
            after_risk = assess_single_case_risk_with_db(db, hydrated_case)
            hydrated_case.parameters = prev_params
            involved_high_risk = (
                after_risk.risk_level == "high" or before_risk.risk_level == "high"
            )
            if involved_high_risk and not acknowledge_high_risk:
                reasons = list(after_risk.risk_reasons or before_risk.risk_reasons)
                raise HighRiskRepairApprovalRequiredError(
                    "Repair targets or escalates a high risk case; "
                    "explicit high-risk acknowledgement is required",
                    risk_reports=[_high_risk_report(hydrated_case, reasons)],
                )
            if involved_high_risk:
                acknowledged_high_risk = True
                acknowledged_risk_reasons = list(
                    after_risk.risk_reasons or before_risk.risk_reasons
                )
            _summary, pending = prepare_project_data_file_write(
                hydrated_case.project_id,
                fname,
                updated_rows,
                db=db,
                cases_dir=active_cases_dir,
                commit=False,
            )
            if pending is not None:
                pending_writes.append(pending)
            hydrated_case.version = current_version + 1
            db.add(hydrated_case)
            _create_revision_snapshot(
                db,
                hydrated_case,
                version=hydrated_case.version,
                change_summary=f"AI repair #{proposal.id}: {proposal.summary}",
                source="ai_repair",
                data_file_row=new_row,
                dataset_row_index=idx,
            )
        else:
            orig_spec_dict = _case_to_spec_dict(hydrated_case)
            orig_spec = _parse_case_spec_for_repair(
                orig_spec_dict,
                context=f"repair proposal {proposal_id}",
            )
            locked_apply_patch = _enforce_repair_invariants(
                orig_spec_dict,
                _require_patch_mapping(proposal, "patched_case"),
            )
            patched_spec = _parse_case_spec_for_repair(
                locked_apply_patch,
                context=f"repair proposal {proposal_id} patched_case",
            )
            validate_no_assertion_weakening(orig_spec, patched_spec)
            if existing_rev is None:
                _create_revision_snapshot(
                    db,
                    hydrated_case,
                    version=current_version,
                    change_summary="Baseline snapshot before AI repair",
                    source="manual",
                )
            else:
                _ensure_baseline_revision_snapshot(db, existing_rev, hydrated_case)
            apply_spec_to_case(
                hydrated_case,
                patched_spec,
                is_ai_generated=bool(hydrated_case.is_ai_generated),
            )
            db.flush()
            after_risk = assess_single_case_risk_with_db(db, hydrated_case)
            involved_high_risk = (
                after_risk.risk_level == "high" or before_risk.risk_level == "high"
            )
            if involved_high_risk and not acknowledge_high_risk:
                reasons = list(after_risk.risk_reasons or before_risk.risk_reasons)
                raise HighRiskRepairApprovalRequiredError(
                    "Repair targets or escalates a high risk case; "
                    "explicit high-risk acknowledgement is required",
                    risk_reports=[_high_risk_report(hydrated_case, reasons)],
                )
            if involved_high_risk:
                acknowledged_high_risk = True
                acknowledged_risk_reasons = list(
                    after_risk.risk_reasons or before_risk.risk_reasons
                )
            hydrated_case.version = current_version + 1
            if hydrated_case.endpoint_id is not None:
                ep = db.get(ApiEndpoint, hydrated_case.endpoint_id)
                if ep is not None and ep.contract_hash:
                    hydrated_case.contract_fingerprint = ep.contract_hash
            case_write = save_case_yaml(
                db,
                hydrated_case,
                cases_dir=active_cases_dir,
                commit=False,
                write_yaml_mirror=False,
            )
            if isinstance(case_write, tuple):
                pending_writes.append(case_write)
            _create_revision_snapshot(
                db,
                hydrated_case,
                version=hydrated_case.version,
                change_summary=f"AI repair #{proposal.id}: {proposal.summary}",
                source="ai_repair",
            )

        proposal.status = "applied"
        hydrated_case.review_status = "approved"
        hydrated_case.reviewed_at = utc_now()
        if operator_user_id is not None:
            hydrated_case.reviewed_by = operator_user_id
        db.add(hydrated_case)
        audit = list(proposal.audit_log or [])
        applied_entry: dict[str, Any] = {
            "action": "applied",
            "timestamp": utc_now().isoformat(),
            "operator": operator,
            "note": note,
            "new_version": hydrated_case.version,
        }
        if acknowledged_high_risk:
            applied_entry["high_risk_acknowledged"] = True
            applied_entry["risk_reasons"] = acknowledged_risk_reasons
        audit.append(applied_entry)
        proposal.audit_log = audit
        db.add(proposal)
        db.commit()
    except Exception:
        db.rollback()
        raise

    if pending_writes:
        write_yaml_mirrors_sync(pending_writes)
    db.refresh(proposal)
    return proposal


def reject_repair_proposal(
    db: Session,
    proposal_id: int,
    *,
    reason: str = "",
    operator: str = "user",
) -> CaseRepairProposal:
    """人工拒绝修复提案并记录审计日志。"""
    proposal = db.get(CaseRepairProposal, proposal_id)
    if proposal is None:
        raise RepairNotFoundError(f"Repair proposal {proposal_id} not found")
    if proposal.status == "applied":
        raise RepairNotAllowedError(f"Repair proposal {proposal_id} was already applied")
    proposal.status = "rejected"
    audit = list(proposal.audit_log or [])
    audit.append(
        {
            "action": "rejected",
            "timestamp": utc_now().isoformat(),
            "operator": operator,
            "reason": reason,
        }
    )
    proposal.audit_log = audit
    db.add(proposal)
    db.commit()
    db.refresh(proposal)
    return proposal


def list_case_repair_proposals(db: Session, case_id: int) -> list[CaseRepairProposal]:
    """查询指定用例的全部历史修复提案（倒序）。"""
    if db.get(TestCase, case_id) is None:
        raise RepairNotFoundError(f"Test case {case_id} not found")
    return list(
        db.scalars(
            select(CaseRepairProposal)
            .where(CaseRepairProposal.case_id == case_id)
            .order_by(CaseRepairProposal.id.desc())
        ).all()
    )


def list_case_revisions(db: Session, case_id: int) -> list[CaseRevision]:
    """查询指定用例的版本快照列表（版本号倒序）。"""
    if db.get(TestCase, case_id) is None:
        raise RepairNotFoundError(f"Test case {case_id} not found")
    return list(
        db.scalars(
            select(CaseRevision)
            .where(CaseRevision.case_id == case_id)
            .order_by(CaseRevision.version.desc(), CaseRevision.id.desc())
        ).all()
    )


def rollback_case_to_version(
    db: Session,
    case_id: int,
    target_version: int,
    *,
    cases_dir: Path | None = None,
    acknowledge_high_risk: bool = False,
) -> tuple[TestCase, CaseRevision]:
    """一键回滚测试用例到指定历史版本快照并原子同步 YAML / DDT 数据文件。"""
    test_case = db.get(TestCase, case_id)
    if test_case is None:
        raise RepairNotFoundError(f"Test case {case_id} not found")

    target_rev = db.scalars(
        select(CaseRevision).where(
            CaseRevision.case_id == case_id,
            CaseRevision.version == target_version,
        )
    ).first()
    if target_rev is None:
        raise RepairNotFoundError(
            f"Revision v{target_version} not found for test case {case_id}"
        )

    active_cases_dir = cases_dir or resolve_cases_dir()
    snapshot = dict(target_rev.snapshot_json or {})
    raw_spec = snapshot.get("case_spec")
    if not isinstance(raw_spec, dict):
        raise RepairNotAllowedError(f"Revision v{target_version} contains invalid snapshot")

    was_approved = test_case.review_status == "approved"
    restored_spec = _parse_case_spec_for_repair(
        raw_spec,
        context=f"case {case_id} revision v{target_version}",
    )
    pending_writes: list[tuple[Path, str, Path | None]] = []
    new_rev: CaseRevision | None = None
    try:
        apply_spec_to_case(
            test_case,
            restored_spec,
            is_ai_generated=bool(test_case.is_ai_generated),
        )
        if "contract_fingerprint" in snapshot:
            raw_fingerprint = snapshot.get("contract_fingerprint")
            test_case.contract_fingerprint = (
                str(raw_fingerprint) if raw_fingerprint is not None else None
            )

        # 若快照记录了 DDT 行级数据，先在内存模拟恢复后的数据行用于风险门禁评估
        restored_row: dict[str, Any] | None = None
        restored_idx: int | None = None
        restored_fname: str | None = None
        restored_rows: list[dict[str, Any]] | None = None
        if (
            isinstance(snapshot.get("data_file"), str)
            and isinstance(snapshot.get("dataset_row_index"), int)
            and isinstance(snapshot.get("dataset_row"), dict)
        ):
            fname = _normalize_data_filename(snapshot["data_file"])
            rows = _read_data_file_for_repair(
                test_case.project_id,
                fname,
                db=db,
                cases_dir=active_cases_dir,
            )
            idx = int(snapshot["dataset_row_index"])
            if 0 <= idx < len(rows):
                restored_rows = list(rows)
                restored_rows[idx] = dict(snapshot["dataset_row"])
                restored_row = dict(snapshot["dataset_row"])
                restored_idx = idx
                restored_fname = fname

        if restored_rows is not None:
            prev_params = list(test_case.parameters or [])
            test_case.parameters = restored_rows
            after_risk = assess_single_case_risk_with_db(db, test_case)
            test_case.parameters = prev_params
        else:
            after_risk = assess_single_case_risk_with_db(db, test_case)

        if was_approved and after_risk.risk_level == "high" and not acknowledge_high_risk:
            report = _high_risk_report(test_case, list(after_risk.risk_reasons))
            raise HighRiskRepairApprovalRequiredError(
                "Rollback restores a high risk approved case; "
                "explicit high-risk acknowledgement is required",
                risk_reports=[report],
            )

        if restored_rows is not None and restored_fname is not None:
            _summary, pending = prepare_project_data_file_write(
                test_case.project_id,
                restored_fname,
                restored_rows,
                db=db,
                cases_dir=active_cases_dir,
                commit=False,
            )
            if pending is not None:
                pending_writes.append(pending)

        test_case.version = max(1, int(test_case.version or 1)) + 1
        case_write = save_case_yaml(
            db,
            test_case,
            cases_dir=active_cases_dir,
            commit=False,
            write_yaml_mirror=False,
        )
        if isinstance(case_write, tuple):
            pending_writes.append(case_write)

        new_rev = _create_revision_snapshot(
            db,
            test_case,
            version=test_case.version,
            change_summary=f"Rollback to version v{target_version}",
            source="rollback",
            data_file_row=restored_row,
            dataset_row_index=restored_idx,
        )
        db.commit()
    except Exception:
        db.rollback()
        raise

    if pending_writes:
        write_yaml_mirrors_sync(pending_writes)
    assert new_rev is not None
    db.refresh(test_case)
    db.refresh(new_rev)
    return test_case, new_rev
