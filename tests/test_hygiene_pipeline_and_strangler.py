"""声明式 hygiene 规则管线顺序与核心巨石文件绞杀者拆包契约单测。"""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml

from api_pilot import cli as cli_mod
from api_pilot.engine import case_runner, suite_runner, test_executor as test_executor_mod
from api_pilot.models import ApiEndpoint
from api_pilot.schemas.test_case import AssertionRule, RequestSpec, TestCaseSpec
from api_pilot.services import case_hygiene, hygiene
from api_pilot.services.hygiene import (
    HYGIENE_RULES,
    HygieneRule,
    HygieneWarning,
    apply_case_hygiene,
    apply_pre_grounding_hygiene,
    get_stage_rules,
)
from api_pilot.services.response_probe import ProbeObservation


def _make_spec(**overrides: Any) -> TestCaseSpec:
    base: dict[str, Any] = {
        "case_code": "TC_PIPE_001",
        "module": "orders",
        "name": "基础用例",
        "case_type": "positive",
        "priority": "P1",
        "preconditions": [],
        "steps": ["发送请求"],
        "expected_result": "返回 200",
        "request": RequestSpec(method="GET", path="/api/orders"),
        "extract": [],
        "assertions": [AssertionRule(type="status_code", target="", expected=200)],
    }
    base.update(overrides)
    return TestCaseSpec(**base)


def test_hygiene_pipeline_registry_completeness_and_ordering() -> None:
    """校验 HYGIENE_RULES 声明式注册表覆盖全部 H1~H20 且 pre/post 顺序严格锁定。"""
    assert len(HYGIENE_RULES) == 20
    rule_ids = [r.id for r in HYGIENE_RULES]
    assert len(set(rule_ids)) == 20
    assert set(rule_ids) == {f"H{i}" for i in range(1, 21)}

    pre_rules = get_stage_rules("pre")
    post_rules = get_stage_rules("post")
    assert [r.id for r in pre_rules] == [
        "H7",
        "H19",
        "H9",
        "H10",
        "H8",
        "H11",
        "H13",
        "H14",
        "H18",
        "H16",
    ]
    assert [r.id for r in post_rules] == [
        "H2",
        "H1",
        "H3",
        "H4",
        "H15",
        "H6",
        "H12",
        "H5",
        "H17",
        "H20",
    ]

    for stage_rules in (pre_rules, post_rules):
        orders = [r.order for r in stage_rules]
        assert orders == sorted(orders)
        assert len(set(orders)) == len(orders)
        for rule in stage_rules:
            assert isinstance(rule, HygieneRule)
            if rule.scope == "batch":
                assert rule.apply_batch is not None
            else:
                assert rule.apply_case is not None

    # 薄 Facade case_hygiene 必须与 hygiene 包保持对象身份完全一致
    assert case_hygiene.HYGIENE_RULES is hygiene.HYGIENE_RULES
    assert case_hygiene.HygieneWarning is HygieneWarning
    assert case_hygiene.apply_pre_grounding_hygiene is apply_pre_grounding_hygiene
    assert case_hygiene.apply_case_hygiene is apply_case_hygiene


def test_hygiene_pipeline_inter_rule_ordering_invariants() -> None:
    """校验跨规则强依赖顺序：H2->H1、H4->H15、H6->H12->H5、H7(single)、H8让位H11。"""
    # 1. H2 -> H1：创建接口负向用例同时含非法 quantity 与缺失 email；
    #    H2 先恢复背景 email 基线，随后 H1 对恢复后的合法 email 进行随机化模板替换。
    create_ep = ApiEndpoint(
        id=1,
        project_id=1,
        method="POST",
        path="/api/users",
        request_schema={
            "body": {
                "content_type": "application/json",
                "schema": {
                    "type": "object",
                    "required": ["email", "age"],
                    "properties": {
                        "email": {"type": "string", "format": "email"},
                        "age": {"type": "integer", "minimum": 18},
                    },
                },
            }
        },
        response_schema={"status_code": 201, "responses": {"201": {"schema": {"type": "object"}}}},
    )
    coupled_spec = _make_spec(
        case_code="TC_H2_H1",
        name="创建用户-age 非法边界值",
        case_type="negative",
        coverage_points=["body:age:min"],
        request=RequestSpec(method="POST", path="/api/users", json_body={"age": 10}),
        assertions=[AssertionRule(type="status_code", target="", expected=422)],
    )
    post_specs, post_warns = apply_case_hygiene(
        [coupled_spec],
        create_ep,
        baseline={"body_payload": {"email": "seed@example.com", "age": 25}},
        mode="single",
    )
    body = post_specs[0].request.json_body
    assert isinstance(body, dict)
    assert body["age"] == 10
    assert body["email"] == "{{$random_email}}"
    warn_rules = [w.rule for w in post_warns]
    assert warn_rules.index("H2_multi_variable") < warn_rules.index("H1_unique_literal")

    # 2. H4 -> H15：期望含 2xx 且契约字段含 traceback 相关名称时，H15 在 H4 之后触发豁免
    ep_with_tb_field = ApiEndpoint(
        id=2,
        project_id=1,
        method="GET",
        path="/api/diag",
        request_schema={},
        response_schema={
            "responses": {
                "200": {
                    "schema": {
                        "type": "object",
                        "properties": {"traceback_summary": {"type": "string"}},
                    }
                }
            }
        },
    )
    spec_2xx_sec = _make_spec(
        case_code="TC_H4_H15",
        name="含 2xx 的安全检查",
        case_type="security",
        assertions=[
            AssertionRule(type="status_code", target="", expected=[200, 400]),
            AssertionRule(type="body_not_contains", target="", expected="traceback"),
        ],
    )
    cleaned_h15, warns_h15 = apply_case_hygiene([spec_2xx_sec], ep_with_tb_field)
    assert all(r.expected != "traceback" for r in cleaned_h15[0].assertions)
    assert any(w.rule == "H15_leak_pattern_schema_conflict" for w in warns_h15)

    # 3. H6 -> H12 -> H5：脏头名先归一化再被 H12 识别移除，未授权用例再由 H5 补全空注入头
    dirty_unauth = _make_spec(
        case_code="TC_H6_H12_H5",
        name="未携带 token 访问受保护接口返回 401",
        case_type="security",
        coverage_points=["security:missing_auth"],
        request=RequestSpec(
            method="GET",
            path="/api/orders",
            headers={" Authorization ": "Bearer {{auth_token}}"},
        ),
        assertions=[AssertionRule(type="status_code", target="", expected=401)],
    )
    cleaned_auth, warns_auth = apply_case_hygiene(
        [dirty_unauth],
        None,
        inject_header="Authorization",
        managed_auth_headers={"authorization"},
    )
    assert cleaned_auth[0].request.headers == {"Authorization": ""}
    auth_rules = [w.rule for w in warns_auth]
    assert auth_rules.index("H6_header_syntax") < auth_rules.index("H12_env_managed_auth_header")
    assert auth_rules.index("H12_env_managed_auth_header") < auth_rules.index(
        "H5_unauth_header_guard"
    )

    # 4. H7 仅在 single 模式生效；flow 模式下保留 phase="setup"
    setup_spec = _make_spec(case_code="TC_SETUP", name="前置准备", phase="setup")
    flow_out, flow_warns = apply_pre_grounding_hygiene([setup_spec], None, mode="flow")
    assert flow_out[0].phase == "setup"
    assert not any(w.rule == "H7_single_setup_demoted" for w in flow_warns)

    single_out, single_warns = apply_pre_grounding_hygiene([setup_spec], None, mode="single")
    assert single_out[0].phase == "main"
    assert any(w.rule == "H7_single_setup_demoted" for w in single_warns)

    # 5. H8 在 idempotency 含 repeat_* 断言时让位 H11，且 H11 对齐 request.repeat=2
    idem_spec = _make_spec(
        case_code="TC_IDEM",
        name="幂等重放",
        case_type="idempotency",
        request=RequestSpec(method="POST", path="/api/orders", repeat=1),
        assertions=[
            AssertionRule(type="repeat_statuses_eq", target="", expected=200),
            AssertionRule(type="error_rate_lt", target="", expected=0.01),
        ],
    )
    pre_idem, warns_idem = apply_pre_grounding_hygiene([idem_spec], None, mode="single")
    assert pre_idem[0].load_profile is None
    assert pre_idem[0].request.repeat == 2
    assert any(
        r.type == "repeat_statuses_eq" and r.expected == [200, 200]
        for r in pre_idem[0].assertions
    )
    idem_rules = [w.rule for w in warns_idem]
    assert idem_rules.index("H8_load_assertion_guard") < idem_rules.index(
        "H11_repeat_assertion_guard"
    )

    # 6. endpoint=None 时跳过 requires_endpoint 规则，仍执行 H3 与 H17
    obs = ProbeObservation(
        endpoint_id=1,
        method="DELETE",
        path="/api/users/1",
        status="ok",
        status_code=200,
        schema_conformance=True,
    )
    del_spec = _make_spec(
        case_code="TC_DEL_NO_EP",
        name="删除用户",
        request=RequestSpec(method="DELETE", path="/api/users/1"),
    )
    no_ep_out, no_ep_warns = apply_case_hygiene([del_spec], None, observation=obs)
    assert any(r.type == "json_schema" for r in no_ep_out[0].assertions)
    assert any(w.rule == "H17_high_risk_mutation" for w in no_ep_warns)


def test_executor_strangler_line_budget_and_facade_exports() -> None:
    """校验 test_executor 主文件瘦身 < 600 行、零相对导入且 Facade 符号 100% 一致。"""
    repo_root = Path(__file__).resolve().parents[1]
    exec_path = repo_root / "src/api_pilot/engine/test_executor.py"
    case_path = repo_root / "src/api_pilot/engine/case_runner.py"
    suite_path = repo_root / "src/api_pilot/engine/suite_runner.py"

    assert len(exec_path.read_text(encoding="utf-8").splitlines()) < 600
    assert case_path.is_file()
    assert suite_path.is_file()
    engine_files = sorted((repo_root / "src/api_pilot/engine").rglob("*.py"))
    assert len(engine_files) >= 19
    for p in engine_files:
        rel_path = p.relative_to(repo_root).as_posix()
        tree = ast.parse(p.read_text(encoding="utf-8"), filename=rel_path)
        relative_imports = [
            node.lineno
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom) and node.level > 0
        ]
        assert relative_imports == [], f"{rel_path} 存在相对导入行号：{relative_imports}"

    assert test_executor_mod._DATA_CHECK_RUNTIME_VAR is case_runner._DATA_CHECK_RUNTIME_VAR
    assert test_executor_mod._extract_referenced_vars is suite_runner._extract_referenced_vars
    assert test_executor_mod._is_stateless_independent is suite_runner._is_stateless_independent
    assert test_executor_mod._make_skipped_result is case_runner._make_skipped_result


def test_executor_monkeypatch_penetrates_ddt_for_each_repeat_poll_and_parallel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """校验 monkeypatch 穿透覆盖 DDT / for_each / repeat / poll_until / 并发套件全路径。"""
    poll_hits = 0
    seen_paths: list[str] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal poll_hits
        seen_paths.append(request.url.path)
        if request.url.path == "/seed":
            return httpx.Response(200, json={"ids": ["a", "b"]})
        if request.url.path.startswith("/loop/"):
            return httpx.Response(200, json={"item": request.url.path.rsplit("/", 1)[-1]})
        if request.url.path == "/repeat":
            return httpx.Response(200, json={"ok": True})
        if request.url.path == "/poll":
            poll_hits += 1
            return httpx.Response(200, json={"state": "ready" if poll_hits >= 2 else "pending"})
        if request.url.path.startswith("/ddt/"):
            return httpx.Response(200, json={"tag": request.url.path.rsplit("/", 1)[-1]})
        if request.url.path.startswith("/par/"):
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(404)

    monkeypatch.setattr(
        test_executor_mod,
        "create_ssrf_safe_httpx_client",
        lambda **_kw: httpx.Client(transport=httpx.MockTransport(_handler), follow_redirects=False),
    )

    result = test_executor_mod.execute_run(
        {
            "run_id": 901,
            "base_url": "http://127.0.0.1:8080",
            "global_vars": {},
            "parallelism": 2,
            "cases": [
                {
                    "case_id": 1,
                    "case_code": "S_SEED",
                    "name": "seed ids",
                    "phase": "setup",
                    "request": {"method": "GET", "path": "/seed"},
                    "extract": [{"var_name": "ids", "jsonpath": "$.ids"}],
                    "assertions": [{"type": "status_code", "expected": 200}],
                },
                {
                    "case_id": 2,
                    "case_code": "M_LOOP",
                    "name": "for_each items",
                    "for_each": {"items_var": "ids", "item_alias": "cur"},
                    "request": {"method": "GET", "path": "/loop/{{cur}}"},
                    "assertions": [{"type": "status_code", "expected": 200}],
                },
                {
                    "case_id": 3,
                    "case_code": "M_REP",
                    "name": "repeat twice",
                    "request": {"method": "GET", "path": "/repeat", "repeat": 2},
                    "assertions": [
                        {"type": "status_code", "expected": 200},
                        {"type": "repeat_statuses_eq", "expected": [200, 200]},
                    ],
                },
                {
                    "case_id": 4,
                    "case_code": "M_POLL",
                    "name": "poll ready",
                    "request": {
                        "method": "GET",
                        "path": "/poll",
                        "poll_until": {
                            "interval_ms": 50,
                            "timeout_ms": 2000,
                            "until_assertions": [
                                {"type": "jsonpath_eq", "target": "$.state", "expected": "ready"}
                            ],
                        },
                    },
                    "assertions": [
                        {"type": "jsonpath_eq", "target": "$.state", "expected": "ready"}
                    ],
                },
                {
                    "case_id": 5,
                    "case_code": "M_DDT",
                    "name": "ddt rows",
                    "dataset_rows": [{"row_name": "r1", "v": "x"}, {"row_name": "r2", "v": "y"}],
                    "request": {"method": "GET", "path": "/ddt/{{v}}"},
                    "assertions": [{"type": "status_code", "expected": 200}],
                },
                {
                    "case_id": 6,
                    "case_code": "M_PAR1",
                    "name": "parallel 1",
                    "request": {"method": "GET", "path": "/par/1"},
                    "assertions": [{"type": "status_code", "expected": 200}],
                },
                {
                    "case_id": 7,
                    "case_code": "M_PAR2",
                    "name": "parallel 2",
                    "request": {"method": "GET", "path": "/par/2"},
                    "assertions": [{"type": "status_code", "expected": 200}],
                },
            ],
        }
    )

    assert result["total"] == 8
    assert result["passed"] == 8
    assert result["failed"] == 0
    assert result["skipped"] == 0
    assert poll_hits == 2
    assert "/loop/a" in seen_paths and "/loop/b" in seen_paths
    assert "/ddt/x" in seen_paths and "/ddt/y" in seen_paths
    assert "/par/1" in seen_paths and "/par/2" in seen_paths


def test_executor_readonly_minus_b_and_cli_package_contracts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """校验 test_executor 只读 -B 子进程入口与 cli/ 包导出、monkeypatch 及 -m 入口。"""
    repo_root = Path(__file__).resolve().parents[1]
    assert not (repo_root / "src/api_pilot/cli.py").exists()
    assert (repo_root / "src/api_pilot/cli/__init__.py").is_file()
    assert (repo_root / "src/api_pilot/cli/__main__.py").is_file()

    # 1. test_executor -B 子进程入口（stdin 模式，不产生字节码）
    out_file = tmp_path / "exec_out.json"
    proc_exec = subprocess.run(
        [sys.executable, "-B", "-m", "api_pilot.engine.test_executor", "-", str(out_file)],
        input=json.dumps({"run_id": 1, "base_url": "http://127.0.0.1:9", "cases": []}),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert proc_exec.returncode == 0, proc_exec.stderr
    assert json.loads(out_file.read_text(encoding="utf-8"))["total"] == 0

    # 2. python -B -m api_pilot.cli --help 正常响应
    proc_cli = subprocess.run(
        [sys.executable, "-B", "-m", "api_pilot.cli", "--help"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert proc_cli.returncode == 0, proc_cli.stderr
    for subcmd in ("run", "run-yaml", "run-bundle", "trigger", "worker", "eval-llm", "migrate"):
        assert subcmd in proc_cli.stdout

    # 3. monkeypatch.setattr("api_pilot.cli._execute_run_with_timeout", ...) 穿透至 cli.main
    proj_dir = tmp_path / "proj_yaml"
    proj_dir.mkdir()
    (proj_dir / "TC_CLI_001.yaml").write_text(
        yaml.safe_dump(
            {
                "case_code": "TC_CLI_001",
                "module": "smoke",
                "name": "cli smoke",
                "case_type": "positive",
                "request": {"method": "GET", "path": "/health"},
                "assertions": [{"type": "status_code", "target": "", "expected": 200}],
            },
            allow_unicode=True,
        ),
        encoding="utf-8",
    )
    captured: list[dict[str, Any]] = []

    def _fake_exec(
        payload: dict[str, Any],
        *,
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        captured.append({"payload": payload, "timeout": timeout_seconds})
        return {
            "total": 1,
            "passed": 1,
            "failed": 0,
            "skipped": 0,
            "duration_ms": 5,
            "case_results": [
                {
                    "case_id": 1,
                    "case_name": "cli smoke",
                    "status": "passed",
                    "duration_ms": 5,
                    "actual_request": {},
                    "actual_response": {"status_code": 200},
                    "assertion_results": [],
                }
            ],
        }

    monkeypatch.setattr("api_pilot.cli._execute_run_with_timeout", _fake_exec)
    rc = cli_mod.main(
        [
            "run-yaml",
            "--project-dir",
            str(proj_dir),
            "--base-url",
            "http://127.0.0.1:9",
            "--timeout",
            "15",
        ]
    )
    assert rc == cli_mod.EXIT_SUCCESS
    assert len(captured) == 1
    assert captured[0]["timeout"] == 15.0
