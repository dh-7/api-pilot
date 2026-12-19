"""Phase 19 专项测试：Prompt Schema 裁剪器、巨石文件 Facade 拆包与死代码清零。"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import api_pilot.core.security as sec_mod
import api_pilot.engine.extractor as ext_mod
import api_pilot.services.ai_generator as ai_gen_mod
import api_pilot.services.case_storage as case_storage_mod
import api_pilot.services.runner_service as runner_mod
from api_pilot.specs.schema_utils import prune_schema_for_prompt, serialize_bounded_json


def test_t19_1_large_dto_pruner_preserves_required_and_never_mutates() -> None:
    props: dict[str, object] = {}
    for i in range(120):
        props[f"optional_field_{i:03d}"] = {
            "type": "string",
            "description": "超长说明" * 60,
            "examples": ["ex1", "ex2"],
            "x-internal-meta": "drop-me",
        }
    props["order_id"] = {"type": "string", "minLength": 4}
    props["amount"] = {"type": "number", "minimum": 0.01, "maximum": 99999}
    props["channel"] = {"type": "string", "enum": ["web", "app"]}
    props["deep"] = {
        "type": "object",
        "properties": {
            "l2": {
                "type": "object",
                "properties": {
                    "l3": {
                        "type": "object",
                        "properties": {
                            "l4": {
                                "type": "object",
                                "properties": {
                                    "l5": {
                                        "type": "object",
                                        "properties": {"l6": {"type": "string"}},
                                    }
                                },
                            }
                        },
                    }
                },
            }
        },
    }
    raw_schema = {
        "type": "object",
        "required": ["order_id"],
        "properties": props,
    }
    snapshot = copy.deepcopy(raw_schema)

    pruned = prune_schema_for_prompt(raw_schema, max_depth=5, max_properties=20, max_chars=6000)
    rendered = json.dumps(pruned, ensure_ascii=False)
    assert len(rendered) <= 6000
    parsed = json.loads(rendered)
    assert parsed["__pruned_optional_fields__"] > 0
    assert "order_id" in parsed["properties"]
    assert "x-internal-meta" not in rendered
    # 绝对不变量：原始 Schema 不得被篡改
    assert raw_schema == snapshot


def test_t19_1_serialize_bounded_json_always_valid_json() -> None:
    huge = {"items": [{"idx": i, "text": "x" * 200} for i in range(200)]}
    out = serialize_bounded_json(huge, max_chars=2000)
    assert len(out) <= 2000
    decoded = json.loads(out)
    assert isinstance(decoded, dict)


def test_t19_2_backend_facade_line_limits_and_exports() -> None:
    targets = {
        "src/api_pilot/core/security.py": 350,
        "src/api_pilot/engine/extractor.py": 450,
        "src/api_pilot/services/ai_generator.py": 550,
        "src/api_pilot/services/runner_service.py": 650,
    }
    for rel, limit in targets.items():
        line_count = len(Path(rel).read_text(encoding="utf-8").splitlines())
        assert line_count < limit, f"{rel} has {line_count} lines (limit < {limit})"

    assert hasattr(sec_mod, "resolve_and_pin_host_ips")
    assert hasattr(sec_mod, "redact_sensitive_payload")
    assert hasattr(sec_mod, "safe_load_yaml_bounded")
    assert hasattr(ext_mod, "render_template")
    assert hasattr(ext_mod, "evaluate_assertions")
    assert hasattr(ext_mod, "extract_variables")
    assert hasattr(ai_gen_mod, "generate_test_cases_for_endpoint")
    assert hasattr(ai_gen_mod, "generate_flow_for_endpoints")
    assert hasattr(runner_mod, "create_and_schedule_suite_run_async")
    assert hasattr(runner_mod, "build_run_execution_context")


def test_t19_3_dead_code_removed() -> None:
    assert not hasattr(sec_mod, "SlidingWindowRateLimiter")
    assert not hasattr(sec_mod, "rate_limiter")
    assert not hasattr(case_storage_mod, "hydrate_case_from_yaml")
