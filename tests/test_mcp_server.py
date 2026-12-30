"""Phase 27 阶段 A 专项测试：薄层原生 MCP Server 架构隔离、安全脱敏、鉴权与 8 工具全链路。"""

from __future__ import annotations

import ast
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import anyio
import httpx
import pytest
from httpx import ASGITransport
from mcp.client.session import ClientSession
from mcp.shared.memory import create_client_server_memory_streams
from sqlalchemy import Engine
from sqlalchemy.orm import sessionmaker

from api_pilot.cli import EXIT_CONFIG_ERROR, main as cli_main
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db
from api_pilot.core.sec.crypto import encrypt_secret_dict
from api_pilot.main import app
from api_pilot.mcp_server import (
    ApiPilotHttpClient,
    McpConfigError,
    McpServerConfig,
    SecretToken,
    build_mcp_config,
    build_transport_security_settings,
    create_mcp_server,
    validate_apipilot_server_url,
    validate_http_bind_host,
)
from api_pilot.models import (
    CaseResult,
    Environment,
    Project,
    ProjectMember,
    TestCase,
    TestRun,
    TestSuite,
)
from api_pilot.services.auth_service import (
    ensure_initial_admin,
    issue_project_api_token,
)
from target_app.main import app as target_app

_MCP_FORBIDDEN_IMPORT_PREFIXES = (
    "sqlalchemy",
    "api_pilot.core.db",
    "api_pilot.models",
    "api_pilot.services",
    "importlib",
)
_MCP_ALLOWED_EXTERNAL_MODULES = frozenset(
    {
        "__future__",
        "asyncio",
        "collections",
        "contextlib",
        "dataclasses",
        "httpx",
        "ipaddress",
        "json",
        "logging",
        "mcp",
        "os",
        "pydantic",
        "re",
        "sys",
        "time",
        "typing",
        "urllib",
    }
)
_MCP_ALLOWED_INTERNAL_PREFIXES = (
    "api_pilot.core.sec",
    "api_pilot.mcp_server",
    "api_pilot.schemas.domain_context",
)
_MCP_ALLOWED_DUNDER_ATTRS = frozenset({"__init__", "__name__"})
_MCP_PROTECTED_REBIND_NAMES = frozenset({"re", "logging", "sys"})
_MCP_SENSITIVE_IMPORT_MODULES = frozenset({"httpx", "logging", "re", "sys"})
_MCP_FORBIDDEN_SYS_ATTRS = frozenset(
    {
        "modules",
        "_getframe",
        "_current_frames",
        "meta_path",
        "path_hooks",
        "settrace",
        "setprofile",
    }
)
_MCP_HTTP_VERB_ATTRS = frozenset(
    {"request", "get", "post", "put", "patch", "delete", "send", "stream"}
)
_MCP_HTTP_CLIENT_CLASS_NAMES = frozenset({"AsyncClient", "Client"})
_FORBIDDEN_DYNAMIC_NAMES = frozenset(
    {
        "eval",
        "exec",
        "compile",
        "__import__",
        "import_module",
        "setattr",
        "delattr",
        "builtins",
        "__builtins__",
        "globals",
        "locals",
        "vars",
        "__subclasses__",
        "__loader__",
        "__spec__",
    }
)
_FORBIDDEN_IMPORT_ALIAS_NAMES = _FORBIDDEN_DYNAMIC_NAMES | {"getattr"}
_FORBIDDEN_IMPORT_STRING_LITERALS = frozenset({"__import__", "import_module"})
_ALLOWED_REQUEST_METHODS = frozenset({"GET", "POST", "PUT"})
_ALLOWED_SERVER_GETATTR_OWNER = "logging"


def _matches_forbidden_module(module_name: str, prefixes: tuple[str, ...]) -> bool:
    return any(
        module_name == prefix or module_name.startswith(f"{prefix}.")
        for prefix in prefixes
    )


def _is_allowed_mcp_module(module_name: str) -> bool:
    """Fail-Closed 白名单：仅放行指定标准库/第三方根模块与内部受控前缀。"""
    if not module_name:
        return False
    root = module_name.split(".", 1)[0]
    if root in _MCP_ALLOWED_EXTERNAL_MODULES:
        return True
    return any(
        module_name == prefix or module_name.startswith(f"{prefix}.")
        for prefix in _MCP_ALLOWED_INTERNAL_PREFIXES
    )


def _is_re_compile_attribute(node: ast.Attribute) -> bool:
    """仅放行标准库 re.compile 正则编译，不构成动态代码执行。"""
    return (
        node.attr == "compile"
        and isinstance(node.value, ast.Name)
        and node.value.id == "re"
    )


def _allowed_getattr_name_ids(tree: ast.AST, is_client: bool) -> set[int]:
    """Fail-Closed 白名单：client.py 零 getattr，其余文件仅允许 getattr(logging, ...)。"""
    if is_client:
        return set()
    allowed: set[int] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "getattr"
            and len(node.args) >= 2
            and isinstance(node.args[0], ast.Name)
            and node.args[0].id == _ALLOWED_SERVER_GETATTR_OWNER
        ):
            allowed.add(id(node.func))
    return allowed


def _is_request_json_func(expr: ast.expr) -> bool:
    if isinstance(expr, ast.Attribute):
        return expr.attr == "_request_json"
    return isinstance(expr, ast.Name) and expr.id == "_request_json"


def _collect_docstring_node_ids(tree: ast.AST) -> set[int]:
    doc_ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = node.body
            if (
                body
                and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)
                and isinstance(body[0].value.value, str)
            ):
                doc_ids.add(id(body[0].value))
    return doc_ids


def _looks_like_url_path_literal(value: str) -> bool:
    stripped = value.strip()
    if not stripped or any(ch.isspace() for ch in stripped):
        return False
    if stripped.startswith(("http://", "https://")):
        return True
    if not stripped.startswith("/"):
        return False
    allowed_punct = "/-_.{}:?=&%~+@;,[]"
    return all(
        ch.isascii() and (ch.isalnum() or ch in allowed_punct)
        for ch in stripped
    )


def _assignment_value(node: ast.AST) -> ast.expr | None:
    if isinstance(node, ast.Assign):
        return node.value
    if isinstance(node, ast.AnnAssign):
        return node.value
    if isinstance(node, ast.AugAssign):
        return node.value
    if isinstance(node, ast.NamedExpr):
        return node.value
    return None


def _assert_no_apply_literals(tree: ast.AST, filename: str) -> None:
    """封堵 /apply 字面量赋值与 URL 路径片段，跳过 docstring 与中文提示文本。"""
    docstring_ids = _collect_docstring_node_ids(tree)
    for node in ast.walk(tree):
        value = _assignment_value(node)
        if value is not None:
            for sub in ast.walk(value):
                if (
                    isinstance(sub, ast.Constant)
                    and isinstance(sub.value, str)
                    and "/apply" in sub.value.lower()
                ):
                    raise AssertionError(
                        f"{filename} 禁止将含 /apply 的字符串赋给变量"
                    )
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if id(node) in docstring_ids:
                continue
            if (
                "/apply" in node.value.lower()
                and _looks_like_url_path_literal(node.value)
            ):
                raise AssertionError(
                    f"{filename} 禁止在表达式中出现 repair /apply 路径字面量"
                )


def _binding_target_names(target: ast.expr) -> set[str]:
    if isinstance(target, ast.Name):
        return {target.id}
    if isinstance(target, (ast.Tuple, ast.List)):
        names: set[str] = set()
        for element in target.elts:
            names |= _binding_target_names(element)
        return names
    if isinstance(target, ast.Starred):
        return _binding_target_names(target.value)
    if isinstance(target, (ast.Attribute, ast.Subscript)):
        return _binding_target_names(target.value)
    return set()


def _assert_no_protected_rebinding(tree: ast.AST, filename: str) -> None:
    """禁止对 re/logging/sys 做任何绑定层重绑定（赋值、for/with、参数、异常名等）。"""

    def check_target(target: ast.expr) -> None:
        rebound = _binding_target_names(target) & _MCP_PROTECTED_REBIND_NAMES
        assert not rebound, (
            f"{filename} 禁止重绑定受保护模块名 {sorted(rebound)}"
        )

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                check_target(target)
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
            check_target(node.target)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            check_target(node.target)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None:
                    check_target(item.optional_vars)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = node.args
            all_args = [*args.posonlyargs, *args.args, *args.kwonlyargs]
            if args.vararg is not None:
                all_args.append(args.vararg)
            if args.kwarg is not None:
                all_args.append(args.kwarg)
            for arg in all_args:
                assert arg.arg not in _MCP_PROTECTED_REBIND_NAMES, (
                    f"{filename} 禁止用受保护模块名 {arg.arg} 作为参数名"
                )
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            rebound = set(node.names) & _MCP_PROTECTED_REBIND_NAMES
            assert not rebound, (
                f"{filename} 禁止声明受保护模块名 {sorted(rebound)}"
            )
        elif isinstance(node, ast.ExceptHandler):
            if node.name is not None:
                assert node.name not in _MCP_PROTECTED_REBIND_NAMES, (
                    f"{filename} 禁止用受保护模块名 {node.name} 作为异常变量"
                )


def _assert_import_alias_binding(alias: ast.alias, filename: str) -> None:
    if alias.asname:
        assert alias.asname not in _MCP_PROTECTED_REBIND_NAMES, (
            f"{filename} 禁止通过导入别名覆盖受保护模块名 {alias.asname}"
        )
        assert alias.asname not in _FORBIDDEN_IMPORT_ALIAS_NAMES, (
            f"{filename} 禁止导入危险别名 {alias.asname}"
        )


def _assert_import_node(node: ast.Import, filename: str) -> None:
    for alias in node.names:
        assert not _matches_forbidden_module(
            alias.name, _MCP_FORBIDDEN_IMPORT_PREFIXES
        ), f"{filename} 违规导入 {alias.name}"
        assert _is_allowed_mcp_module(alias.name), (
            f"{filename} 导入模块不在 Fail-Closed 白名单内: {alias.name}"
        )
        root = alias.name.split(".", 1)[0]
        if root == "httpx":
            assert alias.name == "httpx", (
                f"{filename} 禁止导入 httpx 子模块 {alias.name}"
            )
        if root in _MCP_SENSITIVE_IMPORT_MODULES:
            assert alias.asname is None, (
                f"{filename} 禁止为敏感模块 {alias.name} 设置导入别名"
            )
        _assert_import_alias_binding(alias, filename)


def _assert_import_from_node(node: ast.ImportFrom, filename: str) -> None:
    assert node.level < 2, (
        f"{filename} 违规跨包相对导入 (level={node.level})"
    )
    module = node.module or ""
    is_relative = node.level == 1
    if not is_relative:
        assert module, f"{filename} 禁止空模块绝对导入"
        assert not _matches_forbidden_module(
            module, _MCP_FORBIDDEN_IMPORT_PREFIXES
        ), f"{filename} 违规从 {module} 导入"
        assert _is_allowed_mcp_module(module), (
            f"{filename} 导入模块不在 Fail-Closed 白名单内: {module}"
        )
        root = module.split(".", 1)[0]
        assert root not in _MCP_SENSITIVE_IMPORT_MODULES, (
            f"{filename} 禁止从敏感模块 {module} 属性导入"
        )
    for alias in node.names:
        assert alias.name != "*", f"{filename} 禁止通配符导入"
        full_name = f"{module}.{alias.name}" if module else alias.name
        assert not _matches_forbidden_module(
            full_name, _MCP_FORBIDDEN_IMPORT_PREFIXES
        ), f"{filename} 违规导入完整模块名 {full_name}"
        if not is_relative:
            assert _is_allowed_mcp_module(full_name), (
                f"{filename} 导入成员不在 Fail-Closed 白名单内: {full_name}"
            )
        assert alias.name not in _FORBIDDEN_IMPORT_ALIAS_NAMES, (
            f"{filename} 禁止导入危险符号 {alias.name}"
        )
        _assert_import_alias_binding(alias, filename)


def _assert_no_dynamic_import_reflection(tree: ast.AST, filename: str) -> None:
    """Fail-Closed 封堵动态执行/反射原语、双下划线逃逸与 _request_json 非直接引用。"""
    is_client = Path(filename).name == "client.py"
    direct_request_json_funcs = {
        id(node.func)
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and _is_request_json_func(node.func)
    }
    allowed_getattr_ids = _allowed_getattr_name_ids(tree, is_client)
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            if node.id in _FORBIDDEN_DYNAMIC_NAMES:
                raise AssertionError(
                    f"{filename} 禁止引用动态执行/反射标识符 {node.id}"
                )
            if node.id == "getattr" and id(node) not in allowed_getattr_ids:
                raise AssertionError(
                    f"{filename} 仅允许 getattr(logging, ...) 白名单用法"
                )
            if node.id == "_request_json":
                if not is_client:
                    raise AssertionError(
                        f"{filename} 仅 client.py 允许引用 _request_json"
                    )
                if id(node) not in direct_request_json_funcs:
                    raise AssertionError(
                        f"{filename} 禁止将 _request_json 作为非直接调用引用"
                    )
        elif isinstance(node, ast.Attribute):
            if (
                node.attr.startswith("__")
                and node.attr.endswith("__")
                and node.attr not in _MCP_ALLOWED_DUNDER_ATTRS
            ):
                raise AssertionError(
                    f"{filename} 禁止访问未授权双下划线属性 .{node.attr}"
                )
            if node.attr in _FORBIDDEN_DYNAMIC_NAMES:
                if not (node.attr == "compile" and _is_re_compile_attribute(node)):
                    raise AssertionError(
                        f"{filename} 禁止引用动态执行/反射属性 .{node.attr}"
                    )
            if node.attr == "getattr":
                raise AssertionError(
                    f"{filename} 禁止通过属性形式引用 getattr"
                )
            if (
                isinstance(node.value, ast.Name)
                and node.value.id == "sys"
                and node.attr in _MCP_FORBIDDEN_SYS_ATTRS
            ):
                raise AssertionError(
                    f"{filename} 禁止访问危险系统属性 sys.{node.attr}"
                )
            if (
                isinstance(node.value, ast.Name)
                and node.value.id == "re"
                and node.attr != "compile"
            ):
                raise AssertionError(
                    f"{filename} re 模块仅允许 re.compile 白名单用法"
                )
            if node.attr == "_request_json":
                if not is_client:
                    raise AssertionError(
                        f"{filename} 仅 client.py 允许引用 _request_json"
                    )
                if id(node) not in direct_request_json_funcs:
                    raise AssertionError(
                        f"{filename} 禁止将 _request_json 作为非直接调用引用"
                    )
        elif isinstance(node, ast.Subscript):
            slice_node = node.slice
            if isinstance(slice_node, ast.Constant) and isinstance(
                slice_node.value, str
            ):
                if slice_node.value in _FORBIDDEN_IMPORT_STRING_LITERALS:
                    raise AssertionError(
                        f"{filename} 禁止通过下标反射获取 {slice_node.value!r}"
                    )
                if is_client and "_request_json" in slice_node.value:
                    raise AssertionError(
                        f"{filename} 禁止通过下标反射获取 _request_json"
                    )
        elif isinstance(node, ast.Constant):
            if isinstance(node.value, str):
                if node.value in _FORBIDDEN_IMPORT_STRING_LITERALS:
                    raise AssertionError(
                        f"{filename} 禁止出现动态导入/反射字符串常量 {node.value!r}"
                    )
                if is_client and "_request_json" in node.value:
                    raise AssertionError(
                        f"{filename} 禁止出现 _request_json 字符串常量"
                    )


def _is_verify_tail(tail: list[ast.expr]) -> bool:
    if len(tail) != 2 or not isinstance(tail[0], ast.FormattedValue):
        return False
    trailing = tail[1]
    if not (isinstance(trailing, ast.Constant) and isinstance(trailing.value, str)):
        return False
    return trailing.value.lower() == "/verify"


def _assert_safe_request_path(path_expr: ast.expr, filename: str) -> None:
    """Fail-Closed 白名单校验 _request_json path 格式。"""
    if isinstance(path_expr, ast.Constant):
        assert isinstance(path_expr.value, str), (
            f"{filename} _request_json path 常量必须为字符串"
        )
        assert path_expr.value.startswith("/api/v1/"), (
            f"{filename} _request_json path 必须以 /api/v1/ 开头"
        )
        assert "/apply" not in path_expr.value.lower(), (
            f"{filename} 禁止封装 repair /apply 路径"
        )
        return
    if not isinstance(path_expr, ast.JoinedStr):
        raise AssertionError(
            f"{filename} _request_json path 必须为字符串常量或 f-string"
        )
    parts = path_expr.values
    leading_parts: list[str] = []
    for part in parts:
        if isinstance(part, ast.Constant) and isinstance(part.value, str):
            leading_parts.append(part.value)
        else:
            break
    leading = "".join(leading_parts)
    assert leading.startswith("/api/v1/"), (
        f"{filename} _request_json 动态路径静态起始段必须以 /api/v1/ 开头"
    )
    for part in ast.walk(path_expr):
        if isinstance(part, ast.FormattedValue):
            assert isinstance(part.value, (ast.Name, ast.Attribute)), (
                f"{filename} f-string 动态路径仅允许 Name/Attribute 插值"
            )
    constants: list[str] = []
    for idx, part in enumerate(parts):
        if not (isinstance(part, ast.Constant) and isinstance(part.value, str)):
            continue
        constants.append(part.value)
        lowered = part.value.lower()
        assert "/apply" not in lowered, (
            f"{filename} 禁止封装 repair /apply 路径"
        )
        next_is_formatted = (
            idx + 1 < len(parts) and isinstance(parts[idx + 1], ast.FormattedValue)
        )
        assert not (next_is_formatted and lowered.endswith("/app")), (
            f"{filename} 禁止 /app 前缀拼接动态片段绕过 /apply 检查"
        )
    joined = "".join(constants).lower()
    assert "/apply" not in joined, f"{filename} 禁止封装 repair /apply 路径"
    for idx, part in enumerate(parts):
        if not (
            isinstance(part, ast.Constant)
            and isinstance(part.value, str)
            and "repair-proposals" in part.value.lower()
        ):
            continue
        tail = parts[idx + 1 :]
        if not tail:
            continue
        assert _is_verify_tail(tail), (
            f"{filename} repair-proposals 后仅允许 /{{id}}/verify 静态安全动作段"
        )


def _build_parent_map(tree: ast.AST) -> dict[int, ast.AST]:
    parents: dict[int, ast.AST] = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parents[id(child)] = parent
    return parents


def _enclosing_function_name(node: ast.AST, parents: dict[int, ast.AST]) -> str | None:
    current = parents.get(id(node))
    while current is not None:
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return current.name
        current = parents.get(id(current))
    return None


def _collect_annotation_node_ids(tree: ast.AST) -> set[int]:
    annotation_ids: set[int] = set()
    for node in ast.walk(tree):
        annotations: list[ast.expr] = []
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.returns is not None:
                annotations.append(node.returns)
            args = node.args
            for arg in [*args.posonlyargs, *args.args, *args.kwonlyargs]:
                if arg.annotation is not None:
                    annotations.append(arg.annotation)
            if args.vararg is not None and args.vararg.annotation is not None:
                annotations.append(args.vararg.annotation)
            if args.kwarg is not None and args.kwarg.annotation is not None:
                annotations.append(args.kwarg.annotation)
        elif isinstance(node, ast.AnnAssign) and node.annotation is not None:
            annotations.append(node.annotation)
        for annotation in annotations:
            for sub in ast.walk(annotation):
                annotation_ids.add(id(sub))
    return annotation_ids


def _call_func_name(func: ast.expr) -> str | None:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def _is_httpx_module_attr(node: ast.Attribute) -> bool:
    current: ast.expr = node.value
    while isinstance(current, ast.Attribute):
        current = current.value
    return isinstance(current, ast.Name) and current.id == "httpx"


def _is_http_like_receiver(expr: ast.expr, http_names: set[str]) -> bool:
    if isinstance(expr, ast.Name):
        lowered = expr.id.lower()
        if expr.id in http_names:
            return True
        if lowered in {"httpx", "client", "http_client", "async_client", "session"}:
            return True
        return "client" in lowered
    if isinstance(expr, ast.Attribute):
        if "client" in expr.attr.lower() or expr.attr == "httpx":
            return True
        if _is_httpx_module_attr(expr):
            return True
        return _is_http_like_receiver(expr.value, http_names)
    if isinstance(expr, ast.Call):
        func = expr.func
        if isinstance(func, ast.Name):
            return func.id == "_get_client" or "client" in func.id.lower()
        if isinstance(func, ast.Attribute):
            if func.attr == "_get_client" or "client" in func.attr.lower():
                return True
            return _is_httpx_module_attr(func)
        return False
    if isinstance(expr, ast.Subscript):
        return _is_http_like_receiver(expr.value, http_names)
    return False


def _collect_http_alias_names(tree: ast.AST) -> set[str]:
    names = {"httpx", "client", "http_client", "async_client", "session"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            if _is_http_like_receiver(node.value, names):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        names.add(target.id)
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            if _is_http_like_receiver(node.value, names) and isinstance(node.target, ast.Name):
                names.add(node.target.id)
        elif isinstance(node, ast.NamedExpr):
            if _is_http_like_receiver(node.value, names) and isinstance(node.target, ast.Name):
                names.add(node.target.id)
    return names


def _assert_request_json_call(node: ast.Call, filename: str) -> None:
    method_exprs: list[ast.expr] = []
    path_exprs: list[ast.expr] = []
    if len(node.args) >= 1:
        method_exprs.append(node.args[0])
    if len(node.args) >= 2:
        path_exprs.append(node.args[1])
    for kw in node.keywords:
        if kw.arg == "method":
            method_exprs.append(kw.value)
        elif kw.arg == "path":
            path_exprs.append(kw.value)
    assert method_exprs and path_exprs, (
        f"{filename} _request_json 必须显式传入 method 与 path"
    )
    for method_expr in method_exprs:
        assert isinstance(method_expr, ast.Constant) and isinstance(
            method_expr.value, str
        ), f"{filename} _request_json method 必须为字符串常量"
        assert method_expr.value.upper() in _ALLOWED_REQUEST_METHODS, (
            f"{filename} _request_json method 仅允许 GET/POST/PUT"
        )
    for path_expr in path_exprs:
        _assert_safe_request_path(path_expr, filename)


def _assert_mcp_http_guard(tree: ast.AST, filename: str) -> None:
    """全包 HTTP 安全通道守卫：唯一合法出站经 client.py _request_json 受控白名单。"""
    is_client = Path(filename).name == "client.py"
    parents = _build_parent_map(tree)
    annotation_ids = _collect_annotation_node_ids(tree)
    http_names = _collect_http_alias_names(tree)
    function_names = [
        node.name
        for node in ast.walk(tree)
        if isinstance(node, (ast.AsyncFunctionDef, ast.FunctionDef))
    ]
    assert not any(
        "apply" in name.lower() or "delete" in name.lower()
        for name in function_names
    ), f"{filename} 禁止定义 apply/delete 相关客户端方法"
    allowed_get_client_ids: set[int] = set()
    allowed_factory_ids: set[int] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func_name = _call_func_name(node.func)
        if func_name is None:
            continue
        enclosing = _enclosing_function_name(node, parents)
        if func_name == "_get_client" and is_client and enclosing == "_request_json":
            allowed_get_client_ids.add(id(node.func))
        if (
            func_name == "create_ssrf_safe_async_httpx_client"
            and is_client
            and enclosing == "_get_client"
        ):
            allowed_factory_ids.add(id(node.func))
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            if node.id == "_get_client" and id(node) not in allowed_get_client_ids:
                raise AssertionError(
                    f"{filename} 仅允许 client.py 的 _request_json 调用 _get_client"
                )
            if (
                node.id == "create_ssrf_safe_async_httpx_client"
                and id(node) not in allowed_factory_ids
            ):
                raise AssertionError(
                    f"{filename} 禁止绕过受控 SSRF 安全 HTTP 客户端工厂"
                )
        elif isinstance(node, ast.Attribute):
            if node.attr == "_get_client" and id(node) not in allowed_get_client_ids:
                raise AssertionError(
                    f"{filename} 仅允许 client.py 的 _request_json 调用 _get_client"
                )
            if (
                node.attr == "create_ssrf_safe_async_httpx_client"
                and id(node) not in allowed_factory_ids
            ):
                raise AssertionError(
                    f"{filename} 禁止绕过受控 SSRF 安全 HTTP 客户端工厂"
                )
            if _is_httpx_module_attr(node) and node.attr in _MCP_HTTP_VERB_ATTRS:
                raise AssertionError(
                    f"{filename} 禁止直接引用 httpx 请求方法 .{node.attr}"
                )
            if (
                _is_httpx_module_attr(node)
                and node.attr in _MCP_HTTP_CLIENT_CLASS_NAMES
                and id(node) not in annotation_ids
            ):
                raise AssertionError(
                    f"{filename} 禁止新建 httpx 客户端 .{node.attr}"
                )
        elif isinstance(node, ast.Call):
            if _is_request_json_func(node.func):
                _assert_request_json_call(node, filename)
            func = node.func
            func_name = _call_func_name(func)
            if func_name in _MCP_HTTP_CLIENT_CLASS_NAMES and (
                isinstance(func, ast.Name)
                or (
                    isinstance(func, ast.Attribute)
                    and _is_httpx_module_attr(func)
                )
            ):
                raise AssertionError(
                    f"{filename} 禁止新建 httpx 客户端 {func_name}"
                )
            if isinstance(func, ast.Name) and func.id in _MCP_HTTP_VERB_ATTRS:
                raise AssertionError(
                    f"{filename} 禁止直接调用 HTTP 请求方法 {func.id}"
                )
            if isinstance(func, ast.Attribute) and func.attr in _MCP_HTTP_VERB_ATTRS:
                enclosing = _enclosing_function_name(node, parents)
                if (
                    func.attr == "stream"
                    and is_client
                    and enclosing == "_request_json"
                    and isinstance(func.value, ast.Name)
                    and func.value.id == "client"
                ):
                    continue
                if func.attr == "get" and not _is_http_like_receiver(func.value, http_names):
                    continue
                raise AssertionError(
                    f"{filename} 禁止直接调用 HTTP 请求方法 .{func.attr}"
                )


def assert_mcp_package_import_boundaries(source: str, filename: str) -> None:
    """递归 AST 守卫：Fail-Closed 封堵动态执行/反射、越权导入与 repair 写操作封装。"""
    tree = ast.parse(source, filename=filename)
    _assert_no_dynamic_import_reflection(tree, filename)
    _assert_no_protected_rebinding(tree, filename)
    _assert_no_apply_literals(tree, filename)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            _assert_import_node(node, filename)
        elif isinstance(node, ast.ImportFrom):
            _assert_import_from_node(node, filename)
    _assert_mcp_http_guard(tree, filename)


def assert_mcp_directory_boundaries(mcp_dir: Path) -> None:
    py_files = sorted(mcp_dir.rglob("*.py"))
    assert py_files, "mcp_server 包不能为空"
    for py_file in py_files:
        source = py_file.read_text(encoding="utf-8")
        assert_mcp_package_import_boundaries(source, str(py_file))


def test_mcp_server_strict_thin_wrapper_no_db_or_apply_imports() -> None:
    """静态架构守卫：MCP Server 严禁导入 DB/ORM/SQLAlchemy，且严禁封装 repair /apply。"""
    mcp_dir = Path(__file__).resolve().parents[1] / "src" / "api_pilot" / "mcp_server"
    assert_mcp_directory_boundaries(mcp_dir)


@pytest.mark.parametrize(
    ("filename", "source"),
    [
        ("client.py", "from api_pilot import models\n"),
        ("client.py", "from api_pilot.core import db\n"),
        ("client.py", "from api_pilot import services as svc\n"),
        ("client.py", "from .. import models\n"),
        ("client.py", "from importlib import import_module\n"),
        ("client.py", "import importlib\nimportlib.import_module('sqlalchemy')\n"),
        ("client.py", "importlib.import_module('sqlalchemy')\n"),
        ("client.py", "__import__('api_pilot.models')\n"),
        (
            "client.py",
            "def f():\n"
            "    return _request_json(method='DELETE', path='/repairs/1/apply')\n",
        ),
        ("client.py", "def f():\n    return _request_json('GET', '/repairs/1/apply')\n"),
        ("client.py", "def f():\n    return _request_json('DELETE', '/repairs/1')\n"),
        (
            "client.py",
            "def f(x):\n"
            "    return _request_json('GET', f'/repairs/{x}/apply')\n",
        ),
        (
            "client.py",
            "def f(method):\n    return _request_json(method, '/api/v1/x')\n",
        ),
        ("client.py", "def f(path):\n    return _request_json('GET', path)\n"),
        (
            "client.py",
            "def f():\n"
            "    return getattr(builtins, '__import__')('api_pilot.models')\n",
        ),
        ("client.py", "_imp = __import__\n_imp('api_pilot.models')\n"),
        (
            "client.py",
            "import builtins\nf = builtins.__import__\nf('sqlalchemy')\n",
        ),
        (
            "client.py",
            "async def bad(self):\n"
            "    fn = getattr(self, '_request_json')\n"
            "    return await fn('DELETE', '/api/v1/repairs/1/apply')\n",
        ),
        (
            "client.py",
            "async def bad2(self):\n"
            "    fn = self._request_json\n"
            "    return await fn('DELETE', '/api/v1/repairs/1/apply')\n",
        ),
        (
            "client.py",
            'eval("__import__(\'api_pilot.models\')")\n',
        ),
        (
            "client.py",
            'exec("import sqlalchemy")\n',
        ),
        (
            "client.py",
            "async def b(self):\n"
            '    return await getattr(self, "_request" + "_json")('
            '"DELETE", "/api/v1/repairs/1/apply")\n',
        ),
        (
            "client.py",
            "async def b2(self, rid):\n"
            '    return await self._request_json('
            '"POST", f"/api/v1/repairs/{rid}/app{\'ly\'}")\n',
        ),
        (
            "client.py",
            "async def b3(self):\n"
            '    return await self._request_json("POST", '
            '"/api/v1/repairs/1/" + "apply")\n',
        ),
    ],
)
def test_mcp_ast_boundary_guard_rejects_bypass_samples(
    filename: str, source: str
) -> None:
    """负例回归：各类导入/动态导入/HTTP 绕过样本必须被公共 AST 守卫拦截。"""
    with pytest.raises(AssertionError):
        assert_mcp_package_import_boundaries(source, filename)


@pytest.mark.parametrize(
    ("filename", "source"),
    [
        # 1) 未入白名单导入与危险别名
        ("client.py", "from builtins import eval as _e\n"),
        ("client.py", "from builtins import getattr as _g\n"),
        ("client.py", "from builtins import eval\n"),
        ("client.py", "import functools, operator\n"),
        # 2) 双下划线属性逃逸
        (
            "client.py",
            'object.__getattribute__(self, "_request" + "_json")\n',
        ),
        (
            "client.py",
            'self.__dict__["_request_json"]\n',
        ),
        # 3) operator/functools 反射构造属性名
        (
            "client.py",
            "import functools, operator\n"
            'operator.attrgetter("_request_json")(self)()\n',
        ),
        # 4) /apply 路径字面量赋值后以 f"{p}" 整段变量绕过
        (
            "client.py",
            'p = "/api/v1/repair-proposals/1/apply"\n'
            "async def f(self):\n"
            '    await self._request_json("POST", f"{p}")\n',
        ),
        # 5) 变量起始的动态路径（未以 /api/v1/ 静态段开头）
        (
            "client.py",
            'p = "/api/v1/repair-proposals"\n'
            "async def f(self):\n"
            '    await self._request_json("POST", f"{p}/1")\n',
        ),
        # 6) repair-proposals 后紧跟未验证动作插值
        (
            "client.py",
            "async def f(self, pid, action):\n"
            '    await self._request_json("POST", '
            'f"/api/v1/repair-proposals/{pid}/{action}")\n',
        ),
        # 7) sys 反射与受保护模块名重绑定
        (
            "client.py",
            'import sys\nsys.modules["builtins"].eval("1")\n',
        ),
        (
            "client.py",
            'import sys\nre = sys.modules["builtins"]\nre.compile("x")\n',
        ),
        (
            "client.py",
            'import sys\nlogging = sys.stderr\n',
        ),
        # 8) _get_client 链式直调与 httpx 客户端绕过
        (
            "client.py",
            "async def f(self):\n"
            '    await self._get_client().post("/api/v1/repair-proposals/1/apply")\n',
        ),
        (
            "client.py",
            "import httpx\n"
            "async def f():\n"
            '    return await httpx.AsyncClient().post("/api/v1/x")\n',
        ),
        (
            "client.py",
            "import httpx\n"
            "def f():\n"
            '    return httpx.get("/api/v1/x")\n',
        ),
        # 9) 非 client.py 内直调 _request_json 或 DELETE 方法
        (
            "tools.py",
            "async def f(client):\n"
            '    return await client._request_json("DELETE", "/api/v1/repair-proposals/1")\n',
        ),
        (
            "client.py",
            "async def f(self):\n"
            '    return await self._request_json("DELETE", "/api/v1/repair-proposals/1")\n',
        ),
    ],
)
def test_mcp_ast_boundary_guard_rejects_red_team_round3_bypasses(
    filename: str, source: str
) -> None:
    """三轮红队回归：严格白名单、双下划线、sys/重绑定与全包 HTTP 通道绕过全部 Fail-Closed。"""
    with pytest.raises(AssertionError):
        assert_mcp_package_import_boundaries(source, filename)


def test_mcp_ast_boundary_guard_accepts_safe_request_sample() -> None:
    """正例回归：合法常量方法 + f-string 路径不得被 AST 守卫误报。"""
    source = (
        "import json\n"
        "def f(client, project_id):\n"
        "    return client._request_json('GET', f'/api/v1/projects/{project_id}/x')\n"
    )
    assert_mcp_package_import_boundaries(source, "client.py")


def test_mcp_ast_boundary_guard_accepts_real_safe_patterns() -> None:
    """正例回归：受控客户端工厂/stream 与中文 apply 提示文本不得被误杀。"""
    client_source = (
        "import httpx\n"
        "from api_pilot.core.sec.ssrf import create_ssrf_safe_async_httpx_client\n"
        "class C:\n"
        '    """刻意不实现 DELETE 与 repair/apply。"""\n'
        "    def _get_client(self) -> httpx.AsyncClient:\n"
        "        return create_ssrf_safe_async_httpx_client()\n"
        "    async def _request_json(self, method, path):\n"
        "        client = self._get_client()\n"
        "        async with client.stream(method, path) as response:\n"
        "            return response\n"
    )
    assert_mcp_package_import_boundaries(client_source, "client.py")
    tools_source = (
        "def f(proposal_id):\n"
        "    return {\n"
        '        "next_step": (\n'
        '            "请通过 " f"POST /api/v1/repair-proposals/{proposal_id}/apply 手动应用。"\n'
        "        )\n"
        "    }\n"
    )
    assert_mcp_package_import_boundaries(tools_source, "tools.py")


def test_mcp_ast_directory_guard_scans_subpackages(tmp_path: Path) -> None:
    """递归扫描：子目录中的违规 Python 模块同样必须被目录守卫拦截。"""
    nested = tmp_path / "nested"
    nested.mkdir()
    (nested / "evil.py").write_text("from api_pilot import models\n", encoding="utf-8")
    with pytest.raises(AssertionError):
        assert_mcp_directory_boundaries(tmp_path)


def test_mcp_config_security_and_url_validation() -> None:
    """校验基址合法性、云元数据硬拦截、默认 Token 强约束、回环绑定与 SecretToken 零回显。"""
    assert (
        validate_apipilot_server_url("http://127.0.0.1:8000/subpath/")
        == "http://127.0.0.1:8000/subpath"
    )
    for bad_url in (
        "",
        "file:///etc/passwd",
        "ftp://127.0.0.1/api",
        "http://user:pass@127.0.0.1:8000",
        "http://127.0.0.1:8000?token=abc",
        "http://127.0.0.1:8000#frag",
        "http://169.254.169.254/latest/meta-data",
        "http://100.100.100.200/latest/meta-data",
        "http://metadata.google.internal",
        "http://[fd00:ec2::254]",
    ):
        with pytest.raises(McpConfigError):
            validate_apipilot_server_url(bad_url)

    # 默认无 Token 时 Fail-Fast，仅显式 allow_anonymous 放行
    with pytest.raises(McpConfigError, match="API Token"):
        build_mcp_config(server="http://127.0.0.1:8000", environ={})

    anon_cfg = build_mcp_config(
        server="http://127.0.0.1:8000",
        allow_anonymous=True,
        environ={},
    )
    assert anon_cfg.api_token is None

    # Token 包装对象严禁通过 str/repr 泄露明文
    raw_secret = "ap_live_super_secret_token_987654321"
    tok = SecretToken(raw_secret)
    assert raw_secret not in str(tok)
    assert raw_secret not in repr(tok)
    assert tok.is_project_live_token

    # Streamable HTTP 默认禁止非回环绑定，开启后附带 DNS Rebinding 防护
    with pytest.raises(McpConfigError, match="回环地址"):
        validate_http_bind_host("0.0.0.0", allow_remote_bind=False)
    assert validate_http_bind_host("127.0.0.1") == "127.0.0.1"
    assert validate_http_bind_host("0.0.0.0", allow_remote_bind=True) == "0.0.0.0"

    http_cfg = build_mcp_config(
        server="http://127.0.0.1:8000",
        api_token=raw_secret,
        transport="streamable-http",
        host="127.0.0.1",
        port=8091,
        environ={},
    )
    sec = build_transport_security_settings(http_cfg)
    assert sec.enable_dns_rebinding_protection is True
    assert "127.0.0.1:8091" in sec.allowed_hosts

    # CLI 缺少 server / token 返回退出码 2
    assert cli_main(["mcp", "--server", "http://169.254.169.254"]) == EXIT_CONFIG_ERROR


async def test_mcp_http_client_redaction_redirect_block_and_error_mapping() -> None:
    """验证 3xx 防重定向泄露、响应体积上限、HTTP 状态码映射及全量 Token/密钥脱敏。"""
    token_raw = "ap_live_leak_probe_token_abcdef123456"
    env_secret = "sk-deepseek-env-secret-99998888"

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/projects/1/endpoints":
            # 模拟上游返回 401 且错误体意外回显 Token 与环境密钥
            return httpx.Response(
                401,
                json={
                    "detail": (
                        f"Invalid token {token_raw} with key {env_secret} "
                        "and Bearer eyJhbGciOiJIUzI1NiJ9.abcdef123456"
                    )
                },
            )
        if request.url.path == "/api/v1/projects/2/endpoints":
            return httpx.Response(302, headers={"Location": "https://evil.example/steal"})
        if request.url.path == "/api/v1/projects/3/endpoints":
            return httpx.Response(429, json={"detail": "Daily LLM quota exceeded"})
        if request.url.path == "/api/v1/projects/4/endpoints":
            return httpx.Response(200, content=b"x" * 2048)
        return httpx.Response(502, text=f"Upstream error leaked {token_raw}")

    cfg = McpServerConfig(
        server_url="http://127.0.0.1:8000",
        api_token=SecretToken(token_raw),
        max_response_bytes=1024,
        extra_redacted_values=(token_raw, env_secret),
    )
    server, http_client = create_mcp_server(cfg, http_transport=httpx.MockTransport(_handler))
    try:
        # 1) 401 错误映射 + 绝对零明文 Token/环境密钥回显
        res_401 = await server.call_tool("list_project_endpoints", {"params": {"project_id": 1}})
        assert res_401.is_error is True
        text_401 = res_401.content[0].text  # type: ignore[union-attr]
        assert token_raw not in text_401
        assert env_secret not in text_401
        assert "eyJhbGciOiJIUzI1NiJ9" not in text_401
        parsed_401 = json.loads(text_401)
        assert parsed_401["error_code"] == "UNAUTHORIZED"
        assert parsed_401["http_status"] == 401

        # 2) 3xx 重定向直接阻断（不跟随跳转泄露 Bearer Token）
        res_302 = await server.call_tool("list_project_endpoints", {"params": {"project_id": 2}})
        assert res_302.is_error is True
        parsed_302 = json.loads(res_302.content[0].text)  # type: ignore[union-attr]
        assert parsed_302["error_code"] == "REDIRECT_BLOCKED"

        # 3) 429 配额/限流映射
        res_429 = await server.call_tool("list_project_endpoints", {"params": {"project_id": 3}})
        assert res_429.is_error is True
        parsed_429 = json.loads(res_429.content[0].text)  # type: ignore[union-attr]
        assert parsed_429["error_code"] == "RATE_OR_QUOTA_LIMITED"

        # 4) 超大响应体拦截
        res_big = await server.call_tool("list_project_endpoints", {"params": {"project_id": 4}})
        assert res_big.is_error is True
        parsed_big = json.loads(res_big.content[0].text)  # type: ignore[union-attr]
        assert parsed_big["error_code"] == "RESPONSE_TOO_LARGE"
    finally:
        await http_client.aclose()


async def test_mcp_server_end_to_end_protocol_rbac_tools_and_repair_guardrails(
    db_engine: Engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    live_target_base_url: str,
) -> None:
    """离线端到端走真实 MCP 协议会话 + FastAPI AUTH_ENABLED=true + ap_live_ Token 验证全 8 工具。"""
    runs_dir = tmp_path / "runs"
    cases_dir = tmp_path / "cases"
    monkeypatch.setenv("RUNS_DIR", str(runs_dir))
    monkeypatch.setenv("CASES_DIR", str(cases_dir))
    monkeypatch.setenv("LLM_MODE", "mock")
    monkeypatch.setenv("AUTH_ENABLED", "true")
    monkeypatch.setenv("ALLOW_PRIVATE_NETWORK_URLS", "true")
    get_settings.cache_clear()

    factory = sessionmaker(
        bind=db_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    active_settings = Settings(
        runs_dir=str(runs_dir),
        cases_dir=str(cases_dir),
        llm_mode="mock",
        auth_enabled=True,
        allow_private_network_urls=True,
    )

    # 初始化双项目、带加密 secret_vars 的测试环境与项目级 maintainer / viewer ap_live_ Token
    env_secret_plain = "super_secret_env_api_key_998877"
    with factory() as db:
        admin = ensure_initial_admin(db, settings=active_settings)
        proj_a = Project(name="MCP Project A", description="Primary target")
        proj_b = Project(name="MCP Project B", description="Isolated project")
        db.add_all([proj_a, proj_b])
        db.commit()
        db.refresh(proj_a)
        db.refresh(proj_b)

        db.add(ProjectMember(project_id=proj_a.id, user_id=admin.id, role="admin"))
        db.commit()

        env_a = Environment(
            project_id=proj_a.id,
            name="Local Target",
            base_url=live_target_base_url,
            global_vars={"tenant": "qa"},
            secret_vars=encrypt_secret_dict({"service_secret": env_secret_plain}, force=True),
        )
        db.add(env_a)
        db.commit()
        db.refresh(env_a)

        # 构造 1 条通过用例、1 条可自修失败用例（状态码过时 201 vs 200）
        case_ok = TestCase(
            project_id=proj_a.id,
            case_code="TC_MCP_OK",
            module="products",
            name="查询商品列表正常",
            case_type="positive",
            priority="P0",
            preconditions=["靶场就绪"],
            steps=["GET /products"],
            test_data={"headers": {}, "query": {}, "json_body": None},
            expected_result="HTTP 200",
            request_data={"method": "GET", "path": "/products", "headers": {}, "query": {}},
            extract_rules=[],
            assertions=[{"type": "status_code", "target": "", "expected": 200}],
            review_status="approved",
        )
        case_outdated = TestCase(
            project_id=proj_a.id,
            case_code="TC_MCP_OUTDATED",
            module="products",
            name="商品列表过时断言",
            case_type="positive",
            priority="P1",
            preconditions=["靶场就绪"],
            steps=["GET /products"],
            test_data={"headers": {}, "query": {}, "json_body": None},
            expected_result="HTTP 201",
            request_data={"method": "GET", "path": "/products", "headers": {}, "query": {}},
            extract_rules=[],
            assertions=[
                {"type": "status_code", "target": "", "expected": 201},
                {"type": "jsonpath_exists", "target": "$[0].id", "expected": True},
            ],
            review_status="approved",
        )
        db.add_all([case_ok, case_outdated])
        db.commit()
        db.refresh(case_ok)
        db.refresh(case_outdated)

        suite_a = TestSuite(
            project_id=proj_a.id,
            name="MCP Regression Suite",
            case_ids=[case_ok.id, case_outdated.id],
        )
        db.add(suite_a)
        db.commit()
        db.refresh(suite_a)

        # 预置一条已判定为 real_bug 的失败结果用于验证 MCP 硬锁禁修护栏
        hist_run = TestRun(
            suite_id=suite_a.id,
            env_id=env_a.id,
            status="completed",
            total=1,
            passed=0,
            failed=1,
            skipped=0,
            duration_ms=25,
        )
        db.add(hist_run)
        db.commit()
        db.refresh(hist_run)

        real_bug_cr = CaseResult(
            run_id=hist_run.id,
            case_id=case_outdated.id,
            case_name="订单负数量真实缺陷",
            status="failed",
            duration_ms=12,
            actual_request={"method": "POST", "path": "/orders"},
            actual_response={"status_code": 200, "json": {"id": 1}},
            assertion_results=[
                {
                    "type": "status_code",
                    "target": "",
                    "expected": [400, 422],
                    "actual": 200,
                    "passed": False,
                    "message": "expected 4xx got 200",
                }
            ],
            diagnosis_category="real_bug",
            ai_diagnosis=json.dumps(
                {
                    "category": "real_bug",
                    "root_cause": "后端未校验 quantity <= 0",
                    "suggestion": "修复后端订单校验逻辑",
                },
                ensure_ascii=False,
            ),
        )
        db.add(real_bug_cr)
        db.commit()
        db.refresh(real_bug_cr)

        _, maintainer_token = issue_project_api_token(
            db,
            project_id=proj_a.id,
            user_id=admin.id,
            name="mcp-maintainer",
            role="maintainer",
        )
        _, viewer_token = issue_project_api_token(
            db,
            project_id=proj_a.id,
            user_id=admin.id,
            name="mcp-viewer",
            role="viewer",
        )

        pid_a, pid_b = proj_a.id, proj_b.id
        env_a_id, suite_a_id = env_a.id, suite_a.id
        case_outdated_id, real_bug_cr_id = case_outdated.id, real_bug_cr.id

    def _override_get_db() -> Iterator[Any]:
        db = factory()
        try:
            yield db
        finally:
            db.close()

    def _override_get_settings() -> Settings:
        return active_settings

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_settings] = _override_get_settings
    try:
        cfg_maint = McpServerConfig(
            server_url="http://test",
            api_token=SecretToken(maintainer_token),
            default_project_id=pid_a,
            extra_redacted_values=(maintainer_token,),
        )
        mcp_srv, http_client = create_mcp_server(cfg_maint, http_transport=ASGITransport(app=app))

        # 通过官方 MCP 内存双工流建立真实 ClientSession 验证协议握手与全部 8 个工具
        async with create_client_server_memory_streams() as (client_streams, server_streams):
            client_read, client_write = client_streams
            server_read, server_write = server_streams

            async def _run_server() -> None:
                await mcp_srv._lowlevel_server.run(
                    server_read,
                    server_write,
                    mcp_srv._lowlevel_server.create_initialization_options(),
                )

            async with anyio.create_task_group() as tg:
                tg.start_soon(_run_server)
                async with ClientSession(client_read, client_write) as session:
                    await session.initialize()

                    # 1) 验证全部 10 个工具注册与注解
                    tools_resp = await session.list_tools()
                    tool_names = {t.name for t in tools_resp.tools}
                    assert tool_names == {
                        "list_project_resources",
                        "list_project_endpoints",
                        "import_or_diff_openapi",
                        "import_recorded_har",
                        "debug_case",
                        "run_suite",
                        "get_run_summary",
                        "diagnose_case_result",
                        "propose_and_verify_repair",
                        "sync_domain_context",
                    }

                    # 2) list_project_resources：发现环境与套件且绝不泄露 secret_vars 明文
                    res_resources = await session.call_tool(
                        "list_project_resources", {"params": {}}
                    )
                    assert not res_resources.is_error
                    res_text = res_resources.content[0].text  # type: ignore[union-attr]
                    assert env_secret_plain not in res_text
                    assert maintainer_token not in res_text
                    data_resources = json.loads(res_text)
                    assert data_resources["environments"][0]["id"] == env_a_id
                    assert "service_secret" in data_resources["environments"][0]["secret_keys"]
                    assert data_resources["suites"]["items"][0]["id"] == suite_a_id
                    assert data_resources["suites"]["items"][0]["persist_cookies"] is False

                    # 3) 跨项目越权必须被服务端 RBAC 拦截返回 NOT_FOUND
                    res_cross = await session.call_tool(
                        "list_project_endpoints",
                        {"params": {"project_id": pid_b}},
                    )
                    assert res_cross.is_error is True
                    cross_err = json.loads(res_cross.content[0].text)  # type: ignore[union-attr]
                    assert cross_err["error_code"] == "NOT_FOUND"

                    # 4) import_or_diff_openapi（先 import 再 diff）
                    openapi_json = json.dumps(target_app.openapi(), ensure_ascii=False)
                    res_imp = await session.call_tool(
                        "import_or_diff_openapi",
                        {
                            "params": {
                                "mode": "import",
                                "spec_content": openapi_json,
                                "filename": "target.json",
                            }
                        },
                    )
                    assert not res_imp.is_error
                    imp_data = json.loads(res_imp.content[0].text)  # type: ignore[union-attr]
                    assert imp_data["created"] >= 5
                    assert imp_data["removed"] == 0

                    res_diff = await session.call_tool(
                        "import_or_diff_openapi",
                        {
                            "params": {
                                "mode": "diff",
                                "spec_content": openapi_json,
                                "filename": "target.json",
                            }
                        },
                    )
                    assert not res_diff.is_error
                    diff_data = json.loads(res_diff.content[0].text)  # type: ignore[union-attr]
                    assert diff_data["mode"] == "diff"
                    assert diff_data["unchanged_count"] >= 5

                    # 5) list_project_endpoints 分页检索
                    res_eps = await session.call_tool(
                        "list_project_endpoints",
                        {"params": {"method": "GET", "limit": 2, "offset": 0}},
                    )
                    assert not res_eps.is_error
                    eps_data = json.loads(res_eps.content[0].text)  # type: ignore[union-attr]
                    assert eps_data["count"] <= 2
                    assert eps_data["total"] >= 2
                    assert all(ep["method"] == "GET" for ep in eps_data["endpoints"])

                    # 6) debug_case 试跑草稿（走服务端隔离子进程）
                    res_dbg = await session.call_tool(
                        "debug_case",
                        {
                            "params": {
                                "env_id": env_a_id,
                                "draft_case": {
                                    "name": "MCP 试跑商品列表",
                                    "request": {"method": "GET", "path": "/products"},
                                    "assertions": [
                                        {"type": "status_code", "target": "", "expected": 200}
                                    ],
                                },
                            }
                        },
                    )
                    assert not res_dbg.is_error
                    dbg_data = json.loads(res_dbg.content[0].text)  # type: ignore[union-attr]
                    assert dbg_data["status"] == "passed"
                    assert env_secret_plain not in res_dbg.content[0].text  # type: ignore[union-attr]

                    # 7) run_suite (wait=True) + get_run_summary
                    res_run = await session.call_tool(
                        "run_suite",
                        {
                            "params": {
                                "suite_id": suite_a_id,
                                "env_id": env_a_id,
                                "wait": True,
                                "timeout_seconds": 60,
                                "poll_interval_seconds": 0.1,
                            }
                        },
                    )
                    assert not res_run.is_error
                    run_data = json.loads(res_run.content[0].text)  # type: ignore[union-attr]
                    assert run_data["run"]["status"] == "completed"
                    assert run_data["run"]["passed"] == 1
                    assert run_data["run"]["failed"] == 1
                    run_id = int(run_data["run"]["run_id"])
                    failed_cr_id = int(run_data["failed_cases"]["items"][0]["case_result_id"])

                    res_sum = await session.call_tool(
                        "get_run_summary",
                        {"params": {"run_id": run_id, "failed_limit": 10}},
                    )
                    assert not res_sum.is_error
                    sum_data = json.loads(res_sum.content[0].text)  # type: ignore[union-attr]
                    assert sum_data["failed_cases"]["total"] == 1
                    assert sum_data["failed_cases"]["items"][0]["case_result_id"] == failed_cr_id
                    assert len(sum_data["failed_cases"]["items"][0]["failed_assertions"]) >= 1

                    # 8) diagnose_case_result 触发 7 类归因诊断
                    res_diag = await session.call_tool(
                        "diagnose_case_result",
                        {"params": {"case_result_id": failed_cr_id}},
                    )
                    assert not res_diag.is_error
                    diag_data = json.loads(res_diag.content[0].text)  # type: ignore[union-attr]
                    assert diag_data["triggered_new_diagnosis"] is True
                    assert diag_data["diagnosis_category"] in {
                        "outdated_case",
                        "contract_change",
                        "invalid_test_data",
                        "real_bug",
                        "env_issue",
                        "network_error",
                        "indeterminate",
                    }

                    # 9) propose_and_verify_repair 护栏一：real_bug 严禁自修
                    res_rb = await session.call_tool(
                        "propose_and_verify_repair",
                        {
                            "params": {
                                "case_result_id": real_bug_cr_id,
                                "verify_env_id": env_a_id,
                            }
                        },
                    )
                    assert res_rb.is_error is True
                    rb_data = json.loads(res_rb.content[0].text)  # type: ignore[union-attr]
                    assert rb_data["error_code"] == "REPAIR_FORBIDDEN_BY_GUARDRAIL"

                    # 设为可自修归因 outdated_case，验证生成 Diff + 沙箱验证且绝不自动 apply
                    with factory() as db:
                        cr_row = db.get(CaseResult, failed_cr_id)
                        assert cr_row is not None
                        cr_row.diagnosis_category = "outdated_case"
                        db.commit()

                    res_rep = await session.call_tool(
                        "propose_and_verify_repair",
                        {
                            "params": {
                                "case_result_id": failed_cr_id,
                                "verify_env_id": env_a_id,
                                "run_verify": True,
                            }
                        },
                    )
                    assert not res_rep.is_error
                    rep_data = json.loads(res_rep.content[0].text)  # type: ignore[union-attr]
                    assert rep_data["applied"] is False
                    assert rep_data["human_review_required"] is True
                    assert rep_data["verified_in_sandbox"] is True
                    assert isinstance(rep_data["unified_diff"], str) and rep_data["unified_diff"]
                    assert rep_data["verification_summary"] is not None

                    # 核验数据库原用例绝未被自动修改
                    with factory() as db:
                        orig_tc = db.get(TestCase, case_outdated_id)
                        assert orig_tc is not None
                        assert orig_tc.version == 1
                        assert orig_tc.assertions[0]["expected"] == 201

                tg.cancel_scope.cancel()
        await http_client.aclose()

        # 10) viewer 角色 Token 调只读工具成功，调写/调试工具被 RBAC 403 拦截
        cfg_viewer = McpServerConfig(
            server_url="http://test",
            api_token=SecretToken(viewer_token),
            default_project_id=pid_a,
            extra_redacted_values=(viewer_token,),
        )
        viewer_srv, viewer_client = create_mcp_server(
            cfg_viewer, http_transport=ASGITransport(app=app)
        )
        try:
            v_ok = await viewer_srv.call_tool("list_project_endpoints", {"params": {"limit": 5}})
            assert v_ok.is_error is False
            v_denied = await viewer_srv.call_tool(
                "debug_case",
                {
                    "params": {
                        "env_id": env_a_id,
                        "draft_case": {
                            "request": {"method": "GET", "path": "/products"},
                        },
                    }
                },
            )
            assert v_denied.is_error is True
            v_err = json.loads(v_denied.content[0].text)  # type: ignore[union-attr]
            assert v_err["error_code"] == "FORBIDDEN"
        finally:
            await viewer_client.aclose()
    finally:
        app.dependency_overrides.clear()
        get_settings.cache_clear()
        # 校验 ApiPilotHttpClient 公开 API 中不含任何 apply/delete 危险方法
        assert not hasattr(ApiPilotHttpClient, "apply_repair_proposal")


async def test_mcp_streamable_http_dns_rebinding_protection_and_forbid_file_path() -> None:
    """验证 Streamable HTTP DNS Rebinding 防护及 import_or_diff_openapi 拒绝本地文件路径。"""
    from pydantic import ValidationError

    from api_pilot.mcp_server.schemas import ImportOrDiffOpenApiInput

    # 禁止传入服务端本地文件路径（防远程 LFI）
    with pytest.raises(ValidationError):
        ImportOrDiffOpenApiInput.model_validate(
            {
                "mode": "diff",
                "spec_content": "openapi: 3.0.3",
                "spec_file_path": "/etc/passwd",
            }
        )

    cfg = McpServerConfig(
        server_url="http://127.0.0.1:8000",
        api_token=SecretToken("ap_live_streamable_http_test_token_123"),
        transport="streamable-http",
        host="127.0.0.1",
        port=8095,
    )
    mcp_srv, http_client = create_mcp_server(cfg)
    try:
        security = build_transport_security_settings(cfg)
        http_app = mcp_srv.streamable_http_app(
            streamable_http_path="/mcp",
            json_response=True,
            stateless_http=True,
            transport_security=security,
            host=cfg.host,
        )
        async with http_app.router.lifespan_context(http_app):
            async with httpx.AsyncClient(
                transport=ASGITransport(app=http_app),
                base_url="http://127.0.0.1:8095",
            ) as client:
                # 伪造恶意外域 Host / Origin 必须被 DNS Rebinding 中间件拦截
                evil_resp = await client.post(
                    "/mcp",
                    headers={
                        "Host": "evil.attacker.com",
                        "Origin": "https://evil.attacker.com",
                        "Content-Type": "application/json",
                        "Accept": "application/json, text/event-stream",
                    },
                    json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                )
                assert evil_resp.status_code in {403, 421}

                # 合法回环 Host + Origin 可正常进入 MCP JSON-RPC 握手
                ok_resp = await client.post(
                    "/mcp",
                    headers={
                        "Host": "127.0.0.1:8095",
                        "Origin": "http://127.0.0.1:8095",
                        "Content-Type": "application/json",
                        "Accept": "application/json, text/event-stream",
                    },
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-03-26",
                            "capabilities": {},
                            "clientInfo": {"name": "pytest", "version": "1.0"},
                        },
                    },
                )
                assert ok_resp.status_code == 200
                body = ok_resp.json()
                assert body["result"]["serverInfo"]["name"] == "apipilot_mcp"
    finally:
        await http_client.aclose()
