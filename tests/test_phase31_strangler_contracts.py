"""Phase 31 绞杀者拆包契约回归单测。

覆盖门面导出对象身份、模板源码静态语法、引擎模块零相对导入与巨石文件行数门禁。
"""

from __future__ import annotations

import ast
from pathlib import Path

from api_pilot.engine import case_helpers, case_runner, test_executor
from api_pilot.services import ai_job_service, pytest_exporter
from api_pilot.services.ai_jobs import locks as ai_jobs_locks
from api_pilot.services.pytest_export import (
    packager as pytest_export_packager,
    templates as pytest_export_templates,
)

_REPO_ROOT = Path(__file__).resolve().parents[1]


def test_phase31_facade_exports_object_identity() -> None:
    """校验薄门面导出的符号与拆分子模块保持同一对象身份（is）。"""
    assert ai_job_service._active_ai_jobs is ai_jobs_locks._active_ai_jobs
    assert ai_job_service._ActiveAiJobHandle is ai_jobs_locks._ActiveAiJobHandle
    assert test_executor._DATA_CHECK_RUNTIME_VAR is case_runner._DATA_CHECK_RUNTIME_VAR
    assert case_runner._make_skipped_result is case_helpers._make_skipped_result
    assert pytest_exporter._HELPERS_PY is pytest_export_templates._HELPERS_PY
    assert (
        pytest_exporter.export_suite_as_pytest_zip
        is pytest_export_packager.export_suite_as_pytest_zip
    )


def test_phase31_export_templates_are_valid_python() -> None:
    """校验导出模板内嵌的 Python 源码均通过静态语法解析。"""
    templates = {
        "_HOOKS_PY": pytest_export_templates._HOOKS_PY,
        "_HELPERS_PY": pytest_export_templates._HELPERS_PY,
        "_CONFTEST_PY": pytest_export_templates._CONFTEST_PY,
    }
    for name, source in templates.items():
        assert source.strip(), f"{name} 模板内容不得为空"
        ast.parse(source, filename=name)


def test_phase31_engine_modules_have_no_relative_imports() -> None:
    """校验引擎拆包模块零相对导入，保障 pytest 与 python -B -m 双入口兼容。"""
    targets = (
        "src/api_pilot/engine/case_runner.py",
        "src/api_pilot/engine/case_helpers.py",
        "src/api_pilot/engine/case_loops.py",
    )
    for rel_path in targets:
        path = _REPO_ROOT / rel_path
        assert path.is_file(), f"缺少拆包模块：{rel_path}"
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel_path)
        relative_imports = [
            node.lineno
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom) and node.level != 0
        ]
        assert relative_imports == [], f"{rel_path} 存在相对导入行号：{relative_imports}"


def test_phase31_giant_module_line_budgets() -> None:
    """防巨石回潮行数门禁：拆包后各主文件必须严格低于预算上限。"""
    budgets = {
        "src/api_pilot/services/ai_job_service.py": 250,
        "src/api_pilot/engine/case_runner.py": 800,
        "src/api_pilot/services/pytest_exporter.py": 120,
    }
    for rel_path, limit in budgets.items():
        path = _REPO_ROOT / rel_path
        assert path.is_file(), f"缺少门禁目标文件：{rel_path}"
        line_count = len(path.read_text(encoding="utf-8").splitlines())
        assert line_count < limit, f"{rel_path} 当前 {line_count} 行，超出上限 {limit} 行"
