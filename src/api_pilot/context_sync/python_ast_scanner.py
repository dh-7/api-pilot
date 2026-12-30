"""纯 `ast.parse` 静态只读 Python 代码扫描器（FastAPI / Flask 路由、状态机、权限与错误码）。

安全边界：
- 仅使用 `ast.parse` 读取语法树，绝不 `import`、`exec`、`eval` 或执行目标仓库任何代码；
- 跳过 `.git`/`.venv`/`node_modules`/`__pycache__` 与测试目录；
- 单文件体积上限 512 KiB、扫描文件总数默认上限 500，防止恶意仓库资源耗尽。
"""

from __future__ import annotations

import ast
import os
import re
from pathlib import Path
from typing import Any

MAX_FILE_BYTES = 512 * 1024
_SKIP_DIR_NAMES = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        "dist",
        "build",
        "tests",
        "test",
        "__tests__",
    }
)
_HTTP_METHOD_ATTRS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})
_ROUTE_ATTRS = _HTTP_METHOD_ATTRS | {"route", "api_route"}
_ENUM_BASE_NAMES = frozenset({"Enum", "IntEnum", "StrEnum", "Flag", "IntFlag"})
_STATUS_CODE_NAMES = {
    "BAD_REQUEST": 400,
    "UNAUTHORIZED": 401,
    "FORBIDDEN": 403,
    "NOT_FOUND": 404,
    "METHOD_NOT_ALLOWED": 405,
    "CONFLICT": 409,
    "GONE": 410,
    "UNPROCESSABLE_ENTITY": 422,
    "TOO_MANY_REQUESTS": 429,
    "INTERNAL_SERVER_ERROR": 500,
    "BAD_GATEWAY": 502,
    "SERVICE_UNAVAILABLE": 503,
    "GATEWAY_TIMEOUT": 504,
}
_PATH_PARAM_BRACES_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)(?::[^}]{1,40})?\}")
_FLASK_PARAM_RE = re.compile(r"<(?:(?:[A-Za-z_][A-Za-z0-9_]*):)?([A-Za-z_][A-Za-z0-9_]*)>")
_MULTI_SLASH_RE = re.compile(r"/{2,}")
_HTTP_STATUS_ATTR_RE = re.compile(r"^HTTP_(\d{3})(?:_|$)")


def _skip_dir(name: str) -> bool:
    lowered = name.lower()
    return lowered in _SKIP_DIR_NAMES or lowered.endswith("_test") or lowered.endswith("tests")


def _is_test_file(path: Path) -> bool:
    name = path.name.lower()
    return name.startswith("test_") or name.endswith("_test.py") or name == "conftest.py"


def iter_python_files(repo_dir: Path, *, max_files: int) -> list[Path]:
    """按确定性顺序收集受大小与数量上限约束的 Python 源文件列表。"""
    collected: list[Path] = []
    if max_files <= 0:
        return collected
    for root, dirnames, filenames in os.walk(repo_dir, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if not _skip_dir(d))
        for filename in sorted(filenames):
            if not filename.endswith(".py"):
                continue
            path = Path(root) / filename
            if _is_test_file(path) or path.is_symlink():
                continue
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            collected.append(path)
            if len(collected) >= max_files:
                return collected
    return collected


def normalize_route_path(prefix: str, path: str) -> str:
    """拼接并规范化路由路径：统一前导斜杠、收敛重复斜杠、转换 Flask/Gin 参数语法。"""
    raw_prefix = str(prefix or "").strip()
    raw_path = str(path or "").strip()
    joined = f"{raw_prefix.rstrip('/')}/{raw_path.lstrip('/')}" if raw_prefix else raw_path
    if not joined.startswith("/"):
        joined = f"/{joined}"
    joined = _FLASK_PARAM_RE.sub(r"{\1}", joined)
    joined = _PATH_PARAM_BRACES_RE.sub(r"{\1}", joined)
    joined = _MULTI_SLASH_RE.sub("/", joined)
    if len(joined) > 1:
        joined = joined.rstrip("/")
    return joined[:300] or "/"


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _const_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _const_int(node: ast.AST | None) -> int | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, int):
        if not isinstance(node.value, bool):
            return int(node.value)
    return None


def _safe_unparse(node: ast.AST | None) -> str:
    if node is None:
        return ""
    try:
        return ast.unparse(node)
    except Exception:
        return ""


def _entity_from_name(name: str) -> str:
    cleaned = re.sub(r"(?:Status|State|Enum)$", "", str(name or "").strip())
    if not cleaned:
        cleaned = str(name or "Entity").strip() or "Entity"
    return cleaned[:80]


def _entity_from_hint(hint: str) -> str:
    lowered = str(hint or "").strip().lower()
    lowered = re.sub(r"_(?:status|state)$", "", lowered)
    parts = [part for part in re.split(r"[^a-zA-Z0-9]+", lowered) if part]
    if not parts:
        return "Entity"
    base = parts[0]
    if base == "current" and len(parts) > 1:
        base = parts[1]
    if len(base) > 3 and base.endswith("s"):
        base = base[:-1]
    return _entity_from_name(base.capitalize())


def _entity_from_route(route_paths: list[str]) -> str | None:
    for route_path in route_paths:
        for segment in route_path.split("/"):
            cleaned = segment.strip()
            if not cleaned or cleaned.startswith("{") or cleaned.startswith("<"):
                continue
            if cleaned.lower() in {"api", "v1", "v2", "v3"}:
                continue
            return _entity_from_hint(cleaned)
    return None


def _collect_router_prefixes(tree: ast.Module) -> tuple[dict[str, str], dict[str, list[str]]]:
    """提取 APIRouter(prefix=...) 与 include_router(prefix=...) 的前缀映射。"""
    router_prefixes: dict[str, str] = {}
    include_prefixes: dict[str, list[str]] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            value = node.value
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if not isinstance(value, ast.Call) or _call_name(value.func) != "APIRouter":
                continue
            prefix = ""
            for kw in value.keywords:
                if kw.arg == "prefix":
                    prefix = _const_str(kw.value) or ""
            if not prefix and value.args:
                prefix = _const_str(value.args[0]) or ""
            for target in targets:
                if isinstance(target, ast.Name):
                    router_prefixes[target.id] = prefix
        elif isinstance(node, ast.Call) and _call_name(node.func) == "include_router":
            if not node.args or not isinstance(node.args[0], ast.Name):
                continue
            router_name = node.args[0].id
            inc_prefix = ""
            for kw in node.keywords:
                if kw.arg == "prefix":
                    inc_prefix = _const_str(kw.value) or ""
            if not inc_prefix and len(node.args) >= 2:
                inc_prefix = _const_str(node.args[1]) or ""
            if inc_prefix:
                include_prefixes.setdefault(router_name, []).append(inc_prefix)
    return router_prefixes, include_prefixes


def _collect_http_exception_aliases(tree: ast.Module) -> set[str]:
    aliases = {"HTTPException"}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module in {
            "fastapi",
            "starlette.exceptions",
        }:
            for alias in node.names:
                if alias.name == "HTTPException":
                    aliases.add(alias.asname or alias.name)
    return aliases


def _collect_enums(
    tree: ast.Module,
) -> tuple[dict[str, dict[str, str]], list[dict[str, Any]]]:
    """提取 Enum 定义：return (class_name -> {member_name: value}, 状态机基础列表)。"""
    enum_lookup: dict[str, dict[str, str]] = {}
    enums: list[dict[str, Any]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        base_names = {_call_name(base) for base in node.bases}
        if not (base_names & _ENUM_BASE_NAMES):
            continue
        member_map: dict[str, str] = {}
        states: list[str] = []
        for stmt in node.body:
            value_node: ast.expr | None = None
            if isinstance(stmt, ast.Assign):
                targets = [t.id for t in stmt.targets if isinstance(t, ast.Name)]
                value_node = stmt.value
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                targets = [stmt.target.id]
                value_node = stmt.value
            else:
                continue
            for target in targets:
                if target.startswith("_"):
                    continue
                raw_value: Any = None
                if isinstance(value_node, ast.Constant) and isinstance(
                    value_node.value, (str, int)
                ):
                    raw_value = value_node.value
                value = (
                    str(raw_value)
                    if raw_value is not None
                    else target
                )
                if value not in states:
                    states.append(value)
                member_map[target] = value
        if not member_map:
            continue
        enum_lookup[node.name] = member_map
        enums.append(
            {
                "entity": _entity_from_name(node.name),
                "enum_class": node.name,
                "states": states,
                "transitions": [],
                "forbidden_transitions": [],
                "notes": f"来自枚举类 {node.name}",
            }
        )
    return enum_lookup, enums


def _state_value(
    expr: ast.AST,
    enum_lookup: dict[str, dict[str, str]],
    enum_refs: list[str],
) -> str:
    if isinstance(expr, ast.Constant) and isinstance(expr.value, (str, int)):
        return str(expr.value)
    if isinstance(expr, ast.Attribute):
        owner = _call_name(expr.value)
        if owner in enum_lookup:
            if owner not in enum_refs:
                enum_refs.append(owner)
            return enum_lookup[owner].get(expr.attr, expr.attr)
        return expr.attr
    if isinstance(expr, ast.Name):
        return expr.id
    return _safe_unparse(expr) or "unknown"


def _status_expr_hint(expr: ast.AST) -> str | None:
    """判定表达式是否指向业务状态字段（如 `order.status` / `state`）。"""
    if isinstance(expr, ast.Attribute):
        attr_lower = expr.attr.lower()
        if "status" in attr_lower or attr_lower == "state":
            if isinstance(expr.value, ast.Name):
                return expr.value.id
            return expr.attr
    if isinstance(expr, ast.Name):
        lowered = expr.id.lower()
        if "status" in lowered or lowered == "state":
            return re.sub(r"_(?:status|state)$", "", expr.id) or expr.id
    return None


def _status_code_from_expr(expr: ast.AST | None) -> int | None:
    if expr is None:
        return None
    direct = _const_int(expr)
    if direct is not None and 100 <= direct <= 599:
        return direct
    text = _safe_unparse(expr)
    name = text.rsplit(".", 1)[-1]
    match = _HTTP_STATUS_ATTR_RE.match(name)
    if match:
        code = int(match.group(1))
        if 100 <= code <= 599:
            return code
    return _STATUS_CODE_NAMES.get(name.upper())


def _detail_from_expr(expr: ast.AST | None) -> str:
    if expr is None:
        return ""
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return " ".join(expr.value.split())
    if isinstance(expr, ast.JoinedStr):
        parts: list[str] = []
        for value in expr.values:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                parts.append(value.value)
            elif isinstance(value, ast.FormattedValue):
                parts.append("{" + (_safe_unparse(value.value) or "arg") + "}")
        return " ".join("".join(parts).split())
    return " ".join((_safe_unparse(expr) or "").split())


def _extract_http_exception(
    call: ast.Call,
    *,
    function_name: str,
    when: str | None = None,
) -> dict[str, Any] | None:
    status_expr: ast.AST | None = None
    detail_expr: ast.AST | None = None
    for kw in call.keywords:
        if kw.arg == "status_code":
            status_expr = kw.value
        elif kw.arg == "detail":
            detail_expr = kw.value
    if status_expr is None and call.args:
        status_expr = call.args[0]
    if detail_expr is None and len(call.args) >= 2:
        detail_expr = call.args[1]
    status_code = _status_code_from_expr(status_expr)
    detail = _detail_from_expr(detail_expr)
    meaning = detail or (f"HTTP {status_code}" if status_code else "业务异常")
    code = f"HTTP_{status_code}" if status_code else "BIZ_ERROR"
    return {
        "code": code[:64],
        "http_status": status_code,
        "meaning": meaning[:200],
        "when": (when or function_name or "")[:250] or None,
    }


def _iter_nodes_in_function(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[ast.AST]:
    """遍历函数体节点但不进入嵌套函数/类，避免跨作用域误归属。"""
    result: list[ast.AST] = []
    stack: list[ast.AST] = list(node.body)
    while stack:
        current = stack.pop()
        result.append(current)
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        children = list(ast.iter_child_nodes(current))
        stack.extend(reversed(children))
    return result


def _find_raise_http_call(
    stmts: list[ast.stmt],
    aliases: set[str],
) -> tuple[ast.Call, dict[str, Any]] | None:
    stack: list[ast.AST] = list(stmts)
    while stack:
        current = stack.pop()
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        if isinstance(current, ast.Raise) and isinstance(current.exc, ast.Call):
            call = current.exc
            func_name = _call_name(call.func)
            if func_name in aliases or func_name.endswith("HTTPException"):
                return call, {}
        stack.extend(ast.iter_child_nodes(current))
    return None


def _extract_function_errors(
    nodes: list[ast.AST],
    *,
    function_name: str,
    aliases: set[str],
) -> list[dict[str, Any]]:
    errors: list[dict[str, Any]] = []
    for item in nodes:
        if not isinstance(item, ast.Raise) or not isinstance(item.exc, ast.Call):
            continue
        call = item.exc
        func_name = _call_name(call.func)
        if func_name not in aliases and not func_name.endswith("HTTPException"):
            continue
        ec = _extract_http_exception(call, function_name=function_name)
        if ec is not None:
            errors.append(ec)
    return errors


def _extract_guards(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    *,
    function_name: str,
    enum_lookup: dict[str, dict[str, str]],
    enum_states: dict[str, list[str]],
    aliases: set[str],
    route_paths: list[str],
) -> list[dict[str, Any]]:
    """提取函数内状态守卫分支（如 `if obj.status in (...)` / `!=` 后 raise HTTPException）。"""
    guards: list[dict[str, Any]] = []
    action = function_name
    if route_paths:
        last_segment = route_paths[0].rstrip("/").rsplit("/", 1)[-1]
        if last_segment and not last_segment.startswith("{"):
            action = last_segment
    for item in _iter_nodes_in_function(node):
        if not isinstance(item, ast.If):
            continue
        cond = item.test
        negated = False
        if isinstance(cond, ast.UnaryOp) and isinstance(cond.op, ast.Not):
            negated = True
            cond = cond.operand
        if not isinstance(cond, ast.Compare) or len(cond.ops) != 1 or len(cond.comparators) != 1:
            continue
        left = cond.left
        hint = _status_expr_hint(left)
        if hint is None:
            continue
        op = cond.ops[0]
        comparator = cond.comparators[0]
        if negated:
            # `not (status in X)` / `not (status == X)` 语义反转
            if isinstance(op, (ast.In, ast.Eq)):
                op = ast.NotIn() if isinstance(op, ast.In) else ast.NotEq()
            elif isinstance(op, (ast.NotIn, ast.NotEq)):
                op = ast.In() if isinstance(op, ast.NotIn) else ast.Eq()

        body_hit = _find_raise_http_call(item.body, aliases)
        orelse_hit = _find_raise_http_call(item.orelse, aliases)
        branch_hit: tuple[ast.Call, dict[str, Any]] | None = None
        forbidden_states: list[str] = []
        condition_state_override: list[str] | None = None
        enum_refs: list[str] = []

        if isinstance(op, ast.In):
            raw_items = (
                comparator.elts
                if isinstance(comparator, (ast.Tuple, ast.List, ast.Set))
                else [comparator]
            )
            listed = [_state_value(e, enum_lookup, enum_refs) for e in raw_items]
            if body_hit is not None:
                branch_hit = body_hit
                forbidden_states = listed
            elif orelse_hit is not None:
                branch_hit = orelse_hit
                condition_state_override = listed
        elif isinstance(op, ast.NotIn):
            raw_items = (
                comparator.elts
                if isinstance(comparator, (ast.Tuple, ast.List, ast.Set))
                else [comparator]
            )
            allowed = [_state_value(e, enum_lookup, enum_refs) for e in raw_items]
            if body_hit is not None:
                branch_hit = body_hit
                condition_state_override = allowed
        elif isinstance(op, ast.NotEq):
            allowed = [_state_value(comparator, enum_lookup, enum_refs)]
            if body_hit is not None:
                branch_hit = body_hit
                condition_state_override = allowed
        elif isinstance(op, ast.Eq):
            forbidden = [_state_value(comparator, enum_lookup, enum_refs)]
            if body_hit is not None:
                branch_hit = body_hit
                forbidden_states = forbidden
            elif orelse_hit is not None:
                branch_hit = orelse_hit
                condition_state_override = forbidden

        if branch_hit is None:
            continue
        call, _meta = branch_hit
        condition_text = _safe_unparse(item.test)[:200]
        ec = _extract_http_exception(
            call,
            function_name=function_name,
            when=f"{function_name}: {condition_text}",
        )
        if ec is None:
            status_code = None
            detail = ""
        else:
            status_code = ec.get("http_status")
            detail = str(ec.get("meaning") or "")

        enum_class = enum_refs[0] if enum_refs else None
        entity = ""
        if enum_class is not None:
            entity = _entity_from_name(enum_class)
        else:
            # 尝试按字面量（忽略大小写）匹配已声明 Enum 状态值
            probe_states = forbidden_states or condition_state_override or []
            probe_lower = {str(s).lower() for s in probe_states}
            for cls_name, states in enum_states.items():
                if any(str(s).lower() in probe_lower for s in states):
                    enum_class = cls_name
                    entity = _entity_from_name(cls_name)
                    break
        if not entity:
            entity = _entity_from_hint(hint)
            if entity.lower() in {
                "current",
                "status",
                "state",
                "entity",
                "item",
                "obj",
                "record",
                "data",
            }:
                route_entity = _entity_from_route(route_paths)
                if route_entity:
                    entity = route_entity

        base_states: list[str] = []
        state_lookup: dict[str, str] = {}
        if enum_class and enum_class in enum_states:
            base_states = list(enum_states[enum_class])
            state_lookup = {str(s).lower(): str(s) for s in base_states}
            if forbidden_states:
                forbidden_states = [
                    state_lookup.get(str(s).lower(), str(s)) for s in forbidden_states
                ]
            if condition_state_override is not None:
                condition_state_override = [
                    state_lookup.get(str(s).lower(), str(s))
                    for s in condition_state_override
                ]
        if not base_states and condition_state_override:
            base_states = list(condition_state_override)
        if condition_state_override is not None:
            condition_states = {
                str(s).lower() for s in condition_state_override
            }
            if base_states:
                forbidden_states = [
                    s for s in base_states if str(s).lower() not in condition_states
                ]
            else:
                # 无枚举定义时，将条件文本本身作为禁止规则描述
                forbidden_states = []
        if not forbidden_states and condition_state_override is not None:
            rule_text = _format_guard_rule(
                action=action,
                forbidden_states=[],
                condition=condition_text,
                http_status=status_code,
                detail=detail,
            )
        else:
            rule_text = _format_guard_rule(
                action=action,
                forbidden_states=forbidden_states,
                condition=condition_text,
                http_status=status_code,
                detail=detail,
            )

        guards.append(
            {
                "entity": entity,
                "enum_class": enum_class,
                "base_states": base_states,
                "forbidden_states": forbidden_states,
                "condition": condition_text,
                "detail": detail,
                "http_status": status_code,
                "action": action,
                "function": function_name,
                "rule_text": rule_text,
                "error_code": ec,
            }
        )
    return guards


def _format_guard_rule(
    *,
    action: str,
    forbidden_states: list[str],
    condition: str,
    http_status: int | None,
    detail: str,
) -> str:
    state_part = "/".join(forbidden_states[:6])
    if state_part:
        base = f"{state_part} 状态下禁止 {action}"
    else:
        base = f"{condition} 时禁止 {action}"
    suffix_parts: list[str] = []
    if http_status is not None:
        suffix_parts.append(f"HTTP {http_status}")
    if detail:
        suffix_parts.append(detail)
    suffix = f"（{'；'.join(suffix_parts)}）" if suffix_parts else ""
    return f"{base}{suffix}"[:190]


def _apply_guards_to_state_machines(
    base_machines: dict[str, dict[str, Any]],
    guards: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    machines: dict[str, dict[str, Any]] = {
        key: {
            "entity": sm["entity"],
            "states": list(sm.get("states") or []),
            "transitions": list(sm.get("transitions") or []),
            "forbidden_transitions": list(sm.get("forbidden_transitions") or []),
            "notes": sm.get("notes"),
        }
        for key, sm in base_machines.items()
    }
    for guard in guards:
        entity = str(guard["entity"])
        key = entity.lower()
        if key not in machines:
            machines[key] = {
                "entity": entity,
                "states": list(guard.get("base_states") or []),
                "transitions": [],
                "forbidden_transitions": [],
                "notes": f"由函数 {guard['function']} 的状态守卫分支推导",
            }
        sm = machines[key]
        for state in guard.get("base_states") or []:
            if state not in sm["states"] and len(sm["states"]) < 20:
                sm["states"].append(state)
        for state in guard.get("forbidden_states") or []:
            if state not in sm["states"] and len(sm["states"]) < 20:
                sm["states"].append(state)
        rule = str(guard["rule_text"])
        if rule and rule not in sm["forbidden_transitions"]:
            if len(sm["forbidden_transitions"]) < 30:
                sm["forbidden_transitions"].append(rule)
    return list(machines.values())


def _depends_role(expr: ast.AST) -> list[tuple[str, str]]:
    """从函数参数默认值（Depends(...)）解析鉴权角色依赖。"""
    roles: list[tuple[str, str]] = []
    if not isinstance(expr, ast.Call):
        return roles
    dep_name = _call_name(expr.func)
    target: ast.expr | None
    if dep_name != "Depends":
        target = expr
    else:
        target = expr.args[0] if expr.args else None
        if target is None:
            for kw in expr.keywords:
                if kw.arg == "dependency":
                    target = kw.value
    if target is None:
        return roles
    if isinstance(target, ast.Call):
        target_name = _call_name(target.func)
        if target_name in {"require_role", "require_roles", "roles_required"}:
            for arg in target.args:
                text = _const_str(arg)
                if text:
                    roles.append((text.strip().lower(), target_name))
        elif target_name == "require_project_access":
            for kw in target.keywords:
                if kw.arg == "min_role":
                    text = _const_str(kw.value)
                    if text:
                        roles.append((text.strip().lower(), target_name))
            if target.args and len(target.args) >= 3:
                text = _const_str(target.args[2])
                if text:
                    roles.append((text.strip().lower(), target_name))
        elif "admin" in target_name.lower():
            roles.append(("admin", target_name))
        elif "maintainer" in target_name.lower():
            roles.append(("maintainer", target_name))
        elif "viewer" in target_name.lower():
            roles.append(("viewer", target_name))
        elif target_name.startswith("require_") or target_name in {
            "get_current_user",
            "get_current_principal",
        }:
            roles.append(("authenticated", target_name))
        return roles
    target_name = _call_name(target)
    lowered = target_name.lower()
    if "admin" in lowered:
        roles.append(("admin", target_name))
    elif "maintainer" in lowered:
        roles.append(("maintainer", target_name))
    elif "viewer" in lowered:
        roles.append(("viewer", target_name))
    elif (
        "require" in lowered
        or lowered in {"get_current_user", "get_current_principal", "require_project_access"}
    ):
        roles.append(("authenticated", target_name))
    return roles


def _role_from_name(name: str) -> list[tuple[str, str]]:
    lowered = name.lower()
    if not lowered:
        return []
    if "superadmin" in lowered or "super_admin" in lowered:
        return [("admin", name)]
    if "admin" in lowered:
        return [("admin", name)]
    if "maintainer" in lowered:
        return [("maintainer", name)]
    if "viewer" in lowered:
        return [("viewer", name)]
    if lowered in {"login_required", "jwt_required", "auth_required"} or "current_user" in lowered:
        return [("authenticated", name)]
    if lowered in {"get_current_principal", "get_current_user", "require_project_access"}:
        return [("authenticated", name)]
    if lowered.startswith("require_"):
        return [(lowered.removeprefix("require_").strip("_") or "authenticated", name)]
    return []


def _collect_depends_calls(expr: ast.AST | None) -> list[ast.Call]:
    calls: list[ast.Call] = []
    if expr is None:
        return calls
    for item in ast.walk(expr):
        if isinstance(item, ast.Call) and _call_name(item.func) == "Depends":
            calls.append(item)
    return calls


def _extract_roles(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []

    def _add(role: str, evidence: str) -> None:
        cleaned_role = str(role or "").strip().lower()
        if not cleaned_role or len(cleaned_role) > 40:
            return
        pair = (cleaned_role, evidence[:60])
        if pair not in found:
            found.append(pair)

    # 1) 装饰器鉴权依赖（含 @router.get(..., dependencies=[Depends(require_admin)])）
    for decorator in node.decorator_list:
        dec_name = _call_name(decorator.func if isinstance(decorator, ast.Call) else decorator)
        for role, _evidence in _role_from_name(dec_name):
            _add(role, f"@{dec_name}")
        if isinstance(decorator, ast.Call) and dec_name in {
            "require_role",
            "require_roles",
            "roles_required",
        }:
            for arg in decorator.args:
                text = _const_str(arg)
                if text:
                    _add(text, f"@{dec_name}")
        for dep_call in _collect_depends_calls(decorator):
            for role, evidence in _depends_role(dep_call):
                _add(role, f"Depends({evidence})")

    # 2) 参数 Depends(...) 鉴权依赖（兼容默认值写法与 Annotated[..., Depends(...)] 写法）
    all_defaults = [*node.args.defaults, *node.args.kw_defaults]
    for default in all_defaults:
        if default is None:
            continue
        for role, evidence in _depends_role(default):
            _add(role, f"Depends({evidence})")
    all_arg_nodes = [
        *node.args.posonlyargs,
        *node.args.args,
        *node.args.kwonlyargs,
    ]
    for arg_node in all_arg_nodes:
        for dep_call in _collect_depends_calls(arg_node.annotation):
            for role, evidence in _depends_role(dep_call):
                _add(role, f"Depends({evidence})")

    # 3) 函数体调用与角色比较判断
    for item in _iter_nodes_in_function(node):
        if isinstance(item, ast.Call):
            call_name = _call_name(item.func)
            if call_name == "require_project_access":
                for kw in item.keywords:
                    if kw.arg == "min_role":
                        text = _const_str(kw.value)
                        if text:
                            _add(text, "require_project_access(min_role=...)")
                for arg in item.args:
                    text = _const_str(arg)
                    if text and text.lower() in {"admin", "maintainer", "viewer"}:
                        _add(text, "require_project_access")
            elif call_name in {"require_role", "require_roles", "roles_required"}:
                for arg in item.args:
                    text = _const_str(arg)
                    if text:
                        _add(text, call_name)
            elif call_name in {"require_admin", "admin_required"}:
                _add("admin", call_name)
        elif isinstance(item, ast.Compare):
            left = item.left
            left_text = _safe_unparse(left).lower()
            if "role" not in left_text:
                continue
            role_texts: list[str] = []
            for comparator in item.comparators:
                text = _const_str(comparator)
                if text:
                    role_texts.append(text)
                elif isinstance(comparator, (ast.Set, ast.List, ast.Tuple)):
                    for elt in comparator.elts:
                        elt_text = _const_str(elt)
                        if elt_text:
                            role_texts.append(elt_text)
            for role_text in role_texts:
                if len(role_text) <= 40:
                    _add(role_text, f"{_safe_unparse(left)} 判断")
        elif isinstance(item, ast.Attribute):
            lowered_attr = item.attr.lower()
            if lowered_attr in {"is_admin", "is_superadmin"}:
                _add("admin", lowered_attr)
    return found


def _collect_roles_for_routes(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    routes: list[tuple[str, str]],
) -> list[str]:
    if not routes:
        return []
    extracted = _extract_roles(node)
    rules: list[str] = []
    for role, evidence in extracted:
        for method, path in routes:
            if role == "authenticated":
                rule = f"{method} {path}: 需要已登录用户（{evidence}）"
            else:
                rule = f"{method} {path}: 需要 {role} 角色权限（{evidence}）"
            if rule not in rules:
                rules.append(rule[:300])
    return rules


def _extract_routes(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    *,
    router_prefixes: dict[str, str],
    include_prefixes: dict[str, list[str]],
) -> list[tuple[str, str]]:
    routes: list[tuple[str, str]] = []
    for decorator in node.decorator_list:
        if not isinstance(decorator, ast.Call):
            continue
        if not isinstance(decorator.func, ast.Attribute):
            continue
        attr = decorator.func.attr
        if attr not in _ROUTE_ATTRS:
            continue
        receiver = decorator.func.value
        receiver_name = receiver.id if isinstance(receiver, ast.Name) else ""
        raw_path = ""
        if decorator.args:
            raw_path = _const_str(decorator.args[0]) or ""
        if not raw_path:
            for kw in decorator.keywords:
                if kw.arg in {"path", "rule"}:
                    raw_path = _const_str(kw.value) or ""
        methods: list[str]
        if attr in _HTTP_METHOD_ATTRS:
            methods = [attr.upper()]
        else:
            methods = []
            for kw in decorator.keywords:
                if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)):
                    for elt in kw.value.elts:
                        text = _const_str(elt)
                        if text:
                            methods.append(text.upper())
            if not methods:
                methods = ["GET"]

        base_prefix = router_prefixes.get(receiver_name, "")
        combined_prefixes: list[str] = [base_prefix]
        for extra in include_prefixes.get(receiver_name, []):
            combined_prefixes.append(normalize_route_path(extra, base_prefix))
        seen_paths: set[str] = set()
        for prefix in combined_prefixes:
            full_path = normalize_route_path(prefix, raw_path)
            if full_path in seen_paths:
                continue
            seen_paths.add(full_path)
            for method in methods:
                candidate = (method.upper(), full_path)
                if candidate not in routes:
                    routes.append(candidate)
    return routes


def _route_code_summary(
    docstring: str,
    guards: list[dict[str, Any]],
    errors: list[dict[str, Any]],
) -> str:
    parts: list[str] = []
    if docstring:
        parts.append(docstring[:600])
    if guards:
        rules = [str(g["rule_text"]) for g in guards]
        parts.append("状态校验: " + "；".join(rules[:5]))
    if errors:
        err_texts: list[str] = []
        for ec in errors[:8]:
            status = ec.get("http_status")
            text = f"{status} {ec.get('meaning') or ec.get('code')}"
            if text not in err_texts:
                err_texts.append(text)
        parts.append("错误码: " + "；".join(err_texts))
    return " | ".join(parts)[:1200]


def _analyze_file_impl(
    path: Path,
    repo_dir: Path,
    *,
    route_accumulator: list[dict[str, Any]],
    project_state_machines: list[dict[str, Any]],
    project_error_codes: list[dict[str, Any]],
    project_role_rules: list[str],
    project_business_rules: list[str],
    repo_enum_lookup: dict[str, dict[str, str]] | None = None,
) -> bool:
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(source, filename=str(path))
    except (OSError, SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    rel_source = str(path.relative_to(repo_dir)).replace("\\", "/")
    router_prefixes, include_prefixes = _collect_router_prefixes(tree)
    aliases = _collect_http_exception_aliases(tree)
    local_enum_lookup, enums = _collect_enums(tree)
    enum_lookup = {
        **(repo_enum_lookup or {}),
        **local_enum_lookup,
    }
    enum_states = {
        name: list(dict.fromkeys(mapping.values()))
        for name, mapping in enum_lookup.items()
    }
    base_machines: dict[str, dict[str, Any]] = {}
    for enum_sm in enums:
        key = str(enum_sm["entity"]).lower()
        base_machines[key] = {
            "entity": enum_sm["entity"],
            "enum_class": enum_sm.get("enum_class"),
            "states": list(enum_sm["states"]),
            "transitions": [],
            "forbidden_transitions": [],
            "notes": enum_sm.get("notes"),
        }
    project_state_machines.extend(enums)

    functions = [
        item for item in ast.walk(tree)
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    all_guards: list[dict[str, Any]] = []
    for func in functions:
        routes = _extract_routes(
            func,
            router_prefixes=router_prefixes,
            include_prefixes=include_prefixes,
        )
        route_paths = [route_path for _method, route_path in routes]
        guards = _extract_guards(
            func,
            function_name=func.name,
            enum_lookup=enum_lookup,
            enum_states=enum_states,
            aliases=aliases,
            route_paths=route_paths,
        )
        all_guards.extend(guards)
        func_nodes = _iter_nodes_in_function(func)
        errors = _extract_function_errors(
            func_nodes,
            function_name=func.name,
            aliases=aliases,
        )
        project_error_codes.extend(errors)
        for guard in guards:
            if guard.get("error_code"):
                ec = guard["error_code"]
                if isinstance(ec, dict) and ec.get("when"):
                    ec = dict(ec)
                    ec["when"] = f"{func.name}: {guard.get('condition')}"[:250]
                    project_error_codes.append(ec)
            rule = str(guard.get("rule_text") or "")
            if rule and rule not in project_business_rules:
                project_business_rules.append(rule)
        docstring = " ".join((ast.get_docstring(func) or "").split())
        role_rules = _collect_roles_for_routes(func, routes)
        for rule in role_rules:
            if rule not in project_role_rules:
                project_role_rules.append(rule)
        if not routes:
            continue
        func_machines = _apply_guards_to_state_machines(base_machines, guards)
        code_summary = _route_code_summary(docstring, guards, errors)
        guard_rules = [str(g["rule_text"]) for g in guards if g.get("rule_text")]
        for method, full_path in routes:
            route_accumulator.append(
                {
                    "method": method,
                    "path": full_path,
                    "function": func.name,
                    "source": rel_source,
                    "docstring": docstring[:600],
                    "business_rules": list(dict.fromkeys(guard_rules)),
                    "state_machines": func_machines,
                    "error_codes": [dict(ec) for ec in errors],
                    "role_matrix": list(role_rules),
                    "code_summary": code_summary,
                }
            )

    if all_guards:
        guard_machines = _apply_guards_to_state_machines(base_machines, all_guards)
        project_state_machines.extend(guard_machines)
    else:
        project_state_machines.extend(
            _apply_guards_to_state_machines(base_machines, [])
        )
    return True


def _analyze_file(
    path: Path,
    repo_dir: Path,
    *,
    route_accumulator: list[dict[str, Any]],
    project_state_machines: list[dict[str, Any]],
    project_error_codes: list[dict[str, Any]],
    project_role_rules: list[str],
    project_business_rules: list[str],
    repo_enum_lookup: dict[str, dict[str, str]] | None = None,
) -> bool:
    """AST 遍历兜底：深层嵌套触发栈/内存保护时回滚本文件副作用并跳过。"""
    lengths = (
        len(route_accumulator),
        len(project_state_machines),
        len(project_error_codes),
        len(project_role_rules),
        len(project_business_rules),
    )
    try:
        return _analyze_file_impl(
            path,
            repo_dir,
            route_accumulator=route_accumulator,
            project_state_machines=project_state_machines,
            project_error_codes=project_error_codes,
            project_role_rules=project_role_rules,
            project_business_rules=project_business_rules,
            repo_enum_lookup=repo_enum_lookup,
        )
    except (RecursionError, MemoryError):
        del route_accumulator[lengths[0]:]
        del project_state_machines[lengths[1]:]
        del project_error_codes[lengths[2]:]
        del project_role_rules[lengths[3]:]
        del project_business_rules[lengths[4]:]
        return False


def scan_python_repository(repo_dir: Path, *, max_files: int = 500) -> dict[str, Any]:
    """静态扫描仓库 Python 代码并返回路由级与项目级原始上下文条目。"""
    files = iter_python_files(repo_dir, max_files=max_files)
    repo_enum_lookup: dict[str, dict[str, str]] = {}
    for path in files:
        try:
            source = path.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(source, filename=str(path))
            file_enums, _enum_defs = _collect_enums(tree)
        except (OSError, SyntaxError, ValueError, RecursionError, MemoryError):
            continue
        repo_enum_lookup.update(file_enums)

    routes: list[dict[str, Any]] = []
    state_machines: list[dict[str, Any]] = []
    error_codes: list[dict[str, Any]] = []
    role_rules: list[str] = []
    business_rules: list[str] = []
    scanned = 0
    for path in files:
        ok = _analyze_file(
            path,
            repo_dir,
            route_accumulator=routes,
            project_state_machines=state_machines,
            project_error_codes=error_codes,
            project_role_rules=role_rules,
            project_business_rules=business_rules,
            repo_enum_lookup=repo_enum_lookup,
        )
        if ok:
            scanned += 1
    return {
        "routes": routes,
        "state_machines": state_machines,
        "error_codes": error_codes,
        "role_rules": role_rules,
        "business_rules": business_rules,
        "files_scanned": scanned,
    }


__all__ = [
    "MAX_FILE_BYTES",
    "iter_python_files",
    "normalize_route_path",
    "scan_python_repository",
]
