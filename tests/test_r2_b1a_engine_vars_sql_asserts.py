"""R2-B1a 回归：pre_vars 脱敏截断、Helper 联合预算、SQL % 双写与断言 unresolved 校验。"""

from __future__ import annotations

from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from api_pilot.engine import pre_vars
from api_pilot.engine.data_checker import (
    DataCheckError,
    _convert_named_params_for_psycopg,
)
from api_pilot.engine.extraction.assertions import (
    _parse_exists_expected,
    evaluate_assertions,
)
from api_pilot.engine.pre_vars import (
    evaluate_post_vars,
    evaluate_pre_vars_pipeline,
)
from api_pilot.schemas.pre_vars import (
    MAX_HELPER_CALLS_PER_CASE,
    validate_combined_case_helper_budget,
)
from api_pilot.schemas.test_case import CaseDebugDraft, TestCaseSpec


def _helper_step(var_name: str, *, when_false: bool = False) -> dict[str, Any]:
    step: dict[str, Any] = {
        "kind": "helper",
        "helper": "signer",
        "extract": [{"var_name": var_name, "jsonpath": "$.value"}],
    }
    if when_false:
        step["when"] = {"left": "1", "operator": "eq", "right": "2"}
    return step


def _spec_payload(
    pre: list[dict[str, Any]],
    post: list[dict[str, Any]],
) -> dict[str, Any]:
    return {
        "name": "联合 Helper 预算",
        "case_type": "positive",
        "request": {"method": "GET", "path": "/x"},
        "pre_vars": pre,
        "post_vars": post,
    }


# ---------------------------------------------------------------------------
# FINAL-P2-019：Helper 非 2xx 响应先完整脱敏再截断
# ---------------------------------------------------------------------------


def test_p2_019_helper_non_2xx_redacts_full_body_before_truncation() -> None:
    token = "R2B1ASECRET_" + "Z" * 228
    assert len(token) == 240
    body = "A" * 150 + token + " tail"

    def _handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text=body)

    def _factory(**_kwargs: Any) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(_handler))

    _extracted, _meta, status_code, _resp_len, err = pre_vars._invoke_single_helper_hook(
        helper_name="leaker",
        hook_cfg={"url": "http://127.0.0.1:9000/helper", "method": "GET"},
        rel_path=None,
        raw_query=None,
        raw_json_body=None,
        extract_rules=[],
        step_sensitive=False,
        context_vars={},
        global_vars={},
        sensitive_snapshot_fn=lambda: (token,),
        record_sensitive_fn=lambda _values: None,
        allow_private_networks=True,
        allowed_target_hosts=(),
        default_verify_tls=True,
        sync_client_factory=_factory,
        secret_keys=frozenset(),
    )

    assert status_code == 500
    assert err is not None
    assert "HTTP 500" in err
    assert token not in err
    assert token[:20] not in err
    assert "Z" * 10 not in err
    assert "***" in err


# ---------------------------------------------------------------------------
# FINAL-P2-020：单用例 pre_vars + post_vars Helper 合计 <= 5
# ---------------------------------------------------------------------------


def test_p2_020_schema_rejects_combined_helper_calls_over_limit() -> None:
    pre = [_helper_step(f"pre_{i}") for i in range(3)]
    post = [_helper_step(f"post_{i}") for i in range(3)]

    expected_match = "Combined pre_vars and post_vars helper calls"
    with pytest.raises(ValidationError, match=expected_match):
        TestCaseSpec.model_validate(_spec_payload(pre, post))
    with pytest.raises(ValidationError, match=expected_match):
        CaseDebugDraft.model_validate(_spec_payload(pre, post))
    with pytest.raises(ValueError, match=expected_match):
        validate_combined_case_helper_budget(pre, post)

    # 合计刚好 5 次允许通过，且无 kind 的极简声明也会被正确计数
    spec_ok = TestCaseSpec.model_validate(_spec_payload(pre[:2], post))
    assert len(spec_ok.pre_vars) == 2
    assert len(spec_ok.post_vars) == 3
    draft_ok = CaseDebugDraft.model_validate(_spec_payload(pre[:2], post))
    assert len(draft_ok.pre_vars) == 2
    validate_combined_case_helper_budget(pre[:2], post)
    shorthand_pre = [{"helper": "signer", "extract": []} for _ in range(3)]
    with pytest.raises(ValueError, match=expected_match):
        validate_combined_case_helper_budget(shorthand_pre, post)


def test_p2_020_runtime_combined_helper_budget_caps_at_five() -> None:
    pre = [_helper_step(f"pre_{i}", when_false=True) for i in range(3)]
    post = [_helper_step(f"post_{i}", when_false=True) for i in range(3)]
    ctx: dict[str, Any] = {}

    meta, err = evaluate_pre_vars_pipeline(
        pre,
        env_pre_var_presets={},
        env_helper_hooks={},
        context_vars=ctx,
        global_vars={},
        sensitive_snapshot_fn=lambda: (),
        record_sensitive_fn=lambda _values: None,
    )
    assert err is None
    assert meta == {}

    post_meta, post_err = evaluate_post_vars(
        post,
        env_pre_var_presets={},
        env_helper_hooks={},
        context_vars=ctx,
        global_vars={},
    )
    assert post_meta == {}
    assert post_err is not None
    assert "Combined pre_vars and post_vars helper hook calls (6)" in post_err
    assert str(MAX_HELPER_CALLS_PER_CASE) in post_err
    assert "_apipilot_helper_calls_used" not in ctx

    # 合计恰好 5 次允许执行并正常返回
    ctx_ok: dict[str, Any] = {}
    pre_ok = [_helper_step(f"ok_pre_{i}", when_false=True) for i in range(2)]
    post_ok = [_helper_step(f"ok_post_{i}", when_false=True) for i in range(3)]
    _, pre_ok_err = evaluate_pre_vars_pipeline(
        pre_ok,
        env_pre_var_presets={},
        env_helper_hooks={},
        context_vars=ctx_ok,
        global_vars={},
        sensitive_snapshot_fn=lambda: (),
        record_sensitive_fn=lambda _values: None,
    )
    assert pre_ok_err is None
    _, post_ok_err = evaluate_post_vars(
        post_ok,
        env_pre_var_presets={},
        env_helper_hooks={},
        context_vars=ctx_ok,
        global_vars={},
    )
    assert post_ok_err is None
    assert "_apipilot_helper_calls_used" not in ctx_ok

    # 显式 prior_helper_calls 入口同样受联合上限约束
    ctx_direct: dict[str, Any] = {}
    _, direct_err = evaluate_post_vars(
        post,
        env_pre_var_presets={},
        env_helper_hooks={},
        context_vars=ctx_direct,
        global_vars={},
        prior_helper_calls=3,
    )
    assert direct_err is not None
    assert "Combined pre_vars and post_vars helper hook calls (6)" in direct_err


def test_p2_020_runtime_counts_expanded_auto_apply_preset_helpers() -> None:
    presets = {
        "auto_helpers": {
            "auto_apply": True,
            "steps": [
                _helper_step("auto_1", when_false=True),
                _helper_step("auto_2", when_false=True),
            ],
        }
    }
    post = [_helper_step(f"post_{i}", when_false=True) for i in range(4)]
    ctx: dict[str, Any] = {}
    _, pre_err = evaluate_pre_vars_pipeline(
        [],
        env_pre_var_presets=presets,
        env_helper_hooks={},
        context_vars=ctx,
        global_vars={},
        sensitive_snapshot_fn=lambda: (),
        record_sensitive_fn=lambda _values: None,
    )
    assert pre_err is None
    _, post_err = evaluate_post_vars(
        post,
        env_pre_var_presets=presets,
        env_helper_hooks={},
        context_vars=ctx,
        global_vars={},
    )
    assert post_err is not None
    assert "Combined pre_vars and post_vars helper hook calls (6)" in post_err


# ---------------------------------------------------------------------------
# FINAL-P2-021：SQL 单引号字面量内 % 双写兼容 psycopg 3
# ---------------------------------------------------------------------------


def test_p2_021_sql_percent_doubling_for_psycopg_placeholders() -> None:
    bound, params = _convert_named_params_for_psycopg(
        "SELECT * FROM users WHERE name LIKE '%foo%' AND uid = :uid",
        {"uid": 7},
    )
    assert (
        bound
        == "SELECT * FROM users WHERE name LIKE '%%foo%%' AND uid = %(uid)s"
    )
    assert params == {"uid": 7}

    bound_cast, _ = _convert_named_params_for_psycopg(
        "SELECT '100%'::text, :a",
        {"a": "x"},
    )
    assert bound_cast == "SELECT '100%%'::text, %(a)s"

    bound_escaped, _ = _convert_named_params_for_psycopg(
        "SELECT 'it''s 50%' AS v, :a",
        {"a": "x"},
    )
    assert bound_escaped == "SELECT 'it''s 50%%' AS v, %(a)s"

    bound_ident, _ = _convert_named_params_for_psycopg(
        'SELECT "a%b" FROM t WHERE id = :id',
        {"id": 1},
    )
    assert bound_ident == 'SELECT "a%%b" FROM t WHERE id = %(id)s'

    bound_literal, _ = _convert_named_params_for_psycopg(
        "SELECT ':uid' AS lit, :uid AS real FROM t WHERE id = :uid",
        {"uid": 1},
    )
    assert (
        bound_literal
        == "SELECT ':uid' AS lit, %(uid)s AS real FROM t WHERE id = %(uid)s"
    )

    # 注释与美元引号内不解析命名参数，% 仍双写
    bound_comment, _ = _convert_named_params_for_psycopg(
        "-- 50% :ignored\nSELECT $$50% :ignored$$ WHERE id = :id",
        {"id": 1},
    )
    assert (
        bound_comment
        == "-- 50%% :ignored\nSELECT $$50%% :ignored$$ WHERE id = %(id)s"
    )

    with pytest.raises(DataCheckError, match="Missing SQL parameter"):
        _convert_named_params_for_psycopg("SELECT :missing", {"uid": 1})


def test_p2_021_psycopg_parser_accepts_doubled_percent_and_named_placeholder() -> None:
    pytest.importorskip("psycopg")
    from psycopg import _queries as psycopg_queries

    bound, _params = _convert_named_params_for_psycopg(
        "SELECT * FROM users WHERE name LIKE '%foo%' AND id = :uid",
        {"uid": 7},
    )
    pg_query, formats, order, _parts = psycopg_queries._query2pg_nocache(
        bound.encode("utf-8"), "utf-8"
    )
    assert pg_query == b"SELECT * FROM users WHERE name LIKE '%foo%' AND id = $1"
    assert order == ["uid"]
    assert len(formats) == 1

    bound_cast, _ = _convert_named_params_for_psycopg(
        "SELECT '100%'::text, :a",
        {"a": "x"},
    )
    pg_cast, _formats_cast, order_cast, _parts_cast = psycopg_queries._query2pg_nocache(
        bound_cast.encode("utf-8"), "utf-8"
    )
    assert pg_cast == b"SELECT '100%'::text, $1"
    assert order_cast == ["a"]


# ---------------------------------------------------------------------------
# FINAL-P2-024：断言渲染收集 unresolved 占位符防静默误通过
# ---------------------------------------------------------------------------


def test_p2_024_exists_assertions_fail_on_unresolved_placeholders() -> None:
    results = evaluate_assertions(
        [
            {
                "type": "jsonpath_exists",
                "target": "$.flag",
                "expected": "{{missing_flag}}",
            },
            {
                "type": "header_exists",
                "target": "X-Flag",
                "expected": "{{missing_flag}}",
            },
            {
                "type": "jsonpath_exists",
                "target": "$.{{missing_key}}",
                "expected": True,
            },
            {
                "type": "header_exists",
                "target": "{{missing_header}}",
                "expected": True,
            },
        ],
        status_code=200,
        response_json={"flag": True, "data": {"id": 1}},
        duration_ms=5,
        response_headers={"x-flag": "1"},
        context_vars={},
        global_vars={},
    )
    assert len(results) == 4
    assert all(item["passed"] is False for item in results), results
    assert "Unresolved template variable(s) in assertion" in results[0]["error"]
    assert "missing_flag" in results[0]["error"]
    assert "missing_flag" in results[1]["error"]
    assert "missing_key" in results[2]["error"]
    assert "missing_header" in results[3]["error"]


def test_p2_024_exists_assertions_still_pass_with_resolved_templates() -> None:
    results = evaluate_assertions(
        [
            {
                "type": "jsonpath_exists",
                "target": "$.{{field}}",
                "expected": "{{want}}",
            },
            {
                "type": "header_exists",
                "target": "{{header_name}}",
                "expected": False,
            },
        ],
        status_code=200,
        response_json={"flag": True},
        duration_ms=5,
        response_headers={"x-other": "1"},
        context_vars={
            "field": "flag",
            "want": True,
            "header_name": "X-Missing",
        },
        global_vars={},
    )
    assert [item["passed"] for item in results] == [True, True], results


def test_p2_024_parse_exists_expected_rejects_unresolved_and_invalid() -> None:
    with pytest.raises(ValueError, match="Unresolved template variable"):
        _parse_exists_expected("{{missing_flag}}")
    with pytest.raises(ValueError, match="Invalid boolean expected"):
        _parse_exists_expected("not-a-bool")
    assert _parse_exists_expected("") is True
    assert _parse_exists_expected("false") is False
    assert _parse_exists_expected(True) is True
    assert _parse_exists_expected(0) is False


def test_p2_024_render_errors_fail_assertion_instead_of_silent_pass() -> None:
    results = evaluate_assertions(
        [{"type": "status_code", "target": "", "expected": "{{loop_a}}"}],
        status_code=200,
        response_json={},
        duration_ms=1,
        context_vars={"loop_a": "{{loop_b}}", "loop_b": "{{loop_a}}"},
        global_vars={},
    )
    assert results[0]["passed"] is False
    assert "render failed" in str(results[0]["error"]).lower()
