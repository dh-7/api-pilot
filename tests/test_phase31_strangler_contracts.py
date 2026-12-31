"""Phase 31 绞杀者拆包契约回归单测。

覆盖门面导出对象身份、模板源码静态语法、引擎模块零相对导入与巨石文件行数门禁。
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from api_pilot.engine import case_helpers, case_runner, test_executor
from api_pilot.services import ai_job_service, pytest_exporter
from api_pilot.services.ai_jobs import locks as ai_jobs_locks
from api_pilot.services.pytest_export import (
    packager as pytest_export_packager,
    templates as pytest_export_templates,
)

_REPO_ROOT = Path(__file__).resolve().parents[1]
_FORBIDDEN_STATIC_IMPORTS = frozenset(
    {"builtins", "ctypes", "importlib", "runpy", "subprocess"}
)
_FORBIDDEN_BUILTIN_CALLS = frozenset({"__import__", "compile", "eval", "exec"})
_FORBIDDEN_OS_CALLS = frozenset({"popen", "system"})
_FORBIDDEN_OS_PREFIXES = ("exec", "spawn")
_BUILTINS_MODULES = frozenset({"__builtins__", "builtins"})


def _assert_engine_relative_imports_source(source: str, filename: str) -> None:
    tree = ast.parse(source, filename=filename)
    relative_imports = [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.level > 0
    ]
    assert relative_imports == [], f"{filename} 存在相对导入行号：{relative_imports}"


def _assert_engine_package_has_no_relative_imports(package_dir: Path) -> int:
    files = sorted(package_dir.rglob("*.py"))
    assert files, f"引擎包不存在 Python 文件：{package_dir}"
    for path in files:
        rel_path = path.relative_to(_REPO_ROOT).as_posix()
        _assert_engine_relative_imports_source(
            path.read_text(encoding="utf-8"), rel_path
        )
    return len(files)


def _is_forbidden_os_attr(attr: str) -> bool:
    return attr in _FORBIDDEN_OS_CALLS or attr.startswith(_FORBIDDEN_OS_PREFIXES)


def _resolve_dotted_name(node: ast.expr, alias_map: dict[str, str]) -> str | None:
    if isinstance(node, ast.Name):
        return alias_map.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        base = _resolve_dotted_name(node.value, alias_map)
        if base is None:
            return None
        return f"{base}.{node.attr}"
    return None


def _static_readonly_violations(source: str, filename: str) -> list[str]:
    tree = ast.parse(source, filename=filename)
    violations: list[str] = []
    alias_map: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_name = alias.name.split(".", 1)[0]
                local_name = alias.asname or root_name
                alias_map[local_name] = alias.name if alias.asname else root_name
                if root_name in _FORBIDDEN_STATIC_IMPORTS:
                    violations.append(f"line {node.lineno}: import {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            root_name = module.split(".", 1)[0]
            if node.level == 0 and root_name in _FORBIDDEN_STATIC_IMPORTS:
                violations.append(f"line {node.lineno}: from {module} import ...")
            if node.level == 0:
                for alias in node.names:
                    if alias.name == "*":
                        continue
                    local_name = alias.asname or alias.name
                    alias_map[local_name] = (
                        f"{module}.{alias.name}" if module else alias.name
                    )
                    if root_name == "os" and _is_forbidden_os_attr(alias.name):
                        violations.append(
                            f"line {node.lineno}: from {module} import {alias.name}"
                        )
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        resolved = _resolve_dotted_name(node.func, alias_map)
        if resolved is not None:
            parts = resolved.split(".")
            if resolved in _FORBIDDEN_BUILTIN_CALLS:
                violations.append(f"line {node.lineno}: call {resolved}()")
            elif (
                len(parts) == 2
                and parts[0] in _BUILTINS_MODULES
                and parts[1] in _FORBIDDEN_BUILTIN_CALLS
            ):
                violations.append(f"line {node.lineno}: call {resolved}()")
            elif len(parts) == 2 and parts[0] == "os" and _is_forbidden_os_attr(parts[1]):
                violations.append(f"line {node.lineno}: call {resolved}()")
        if resolved in {"builtins.getattr", "getattr"} and node.args:
            target = _resolve_dotted_name(node.args[0], alias_map)
            if target in _BUILTINS_MODULES:
                violations.append(f"line {node.lineno}: getattr on {target}")
            elif target == "os" and len(node.args) >= 2:
                attr_arg = node.args[1]
                if isinstance(attr_arg, ast.Constant) and isinstance(attr_arg.value, str):
                    if _is_forbidden_os_attr(attr_arg.value):
                        violations.append(
                            f"line {node.lineno}: getattr on os.{attr_arg.value}"
                        )
    return violations


def _assert_context_sync_static_readonly_source(source: str, filename: str) -> None:
    violations = _static_readonly_violations(source, filename)
    assert violations == [], f"{filename} 违反 context_sync 静态只读边界：{violations}"


def _assert_context_sync_static_readonly(package_dir: Path) -> int:
    files = sorted(package_dir.rglob("*.py"))
    assert files, f"context_sync 包不存在 Python 文件：{package_dir}"
    for path in files:
        rel_path = path.relative_to(_REPO_ROOT).as_posix()
        _assert_context_sync_static_readonly_source(
            path.read_text(encoding="utf-8"), rel_path
        )
    return len(files)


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
    """校验引擎拆包全包模块零相对导入，保障 pytest 与 python -B -m 双入口兼容。"""
    engine_dir = _REPO_ROOT / "src/api_pilot/engine"
    checked = _assert_engine_package_has_no_relative_imports(engine_dir)
    assert checked >= 19, f"引擎包 Python 文件数异常：{checked}"


def test_phase31_context_sync_modules_are_static_readonly() -> None:
    """校验 context_sync 全包静态只读：禁止动态导入、子进程与 eval 类调用。"""
    package_dir = _REPO_ROOT / "src/api_pilot/context_sync"
    checked = _assert_context_sync_static_readonly(package_dir)
    assert checked >= 4, f"context_sync 包 Python 文件数异常：{checked}"


def test_phase31_ast_guards_detect_injected_violations() -> None:
    """合成源码反例自测：注入相对导入、subprocess 或 eval 时守卫必须抛 AssertionError。"""
    with pytest.raises(AssertionError):
        _assert_engine_relative_imports_source(
            "from .sibling import helper\n", "<synthetic-relative>"
        )
    with pytest.raises(AssertionError):
        _assert_context_sync_static_readonly_source(
            "import subprocess\n", "<synthetic-subprocess>"
        )
    with pytest.raises(AssertionError):
        _assert_context_sync_static_readonly_source(
            "eval('1 + 1')\n", "<synthetic-eval>"
        )
    with pytest.raises(AssertionError):
        _assert_context_sync_static_readonly_source(
            "import os\nos.system('echo hi')\n", "<synthetic-os-system>"
        )
    with pytest.raises(AssertionError):
        _assert_context_sync_static_readonly_source(
            "from os import system\nsystem('echo hi')\n", "<synthetic-os-import-alias>"
        )
    with pytest.raises(AssertionError):
        _assert_context_sync_static_readonly_source(
            "import os as _os\n_os.system('echo hi')\n", "<synthetic-os-module-alias>"
        )
    with pytest.raises(AssertionError):
        _assert_context_sync_static_readonly_source(
            "import builtins\nbuiltins.eval('1 + 1')\n", "<synthetic-builtins-module>"
        )
    with pytest.raises(AssertionError):
        _assert_context_sync_static_readonly_source(
            "from builtins import eval as e\ne('1 + 1')\n", "<synthetic-builtins-alias>"
        )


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
