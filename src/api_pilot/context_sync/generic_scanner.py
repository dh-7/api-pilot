"""面向 TypeScript/Express、Java/Spring Boot 与 Go/Gin 的无回溯线性正则静态扫描器。

安全边界：
- 所有正则为线性匹配且带长度上限，禁止嵌套量词回溯源，避免 ReDoS；
- 仅只读文本，绝不 import/exec/eval 目标仓库代码；
- 与 Python 扫描器保持一致的原始结果结构，供 builder 统一脱敏与预算裁剪。
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from api_pilot.context_sync.python_ast_scanner import (
    MAX_FILE_BYTES,
    normalize_route_path,
)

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
_GENERIC_SUFFIXES = frozenset({".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".java", ".go"})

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

# ── TypeScript / Express ────────────────────────────────────────────────────
_TS_ROUTE_RE = re.compile(
    r"\b([A-Za-z_$][\w$]*)\.(get|post|put|patch|delete|head|options|all)\s*\(\s*"
    r"""['"`]([^'"`\n]{1,300})['"`]""",
    re.IGNORECASE,
)
_TS_PREFIX_RE = re.compile(
    r"""\b[A-Za-z_$][\w$]*\.use\(\s*['"]([^'"\n]{1,200})['"]\s*,\s*([A-Za-z_$][\w$]*)\b"""
)
_TS_ENUM_RE = re.compile(r"\benum\s+([A-Za-z_]\w*)\s*\{([^{}]{0,4000})\}", re.S)
_TS_CONST_OBJ_RE = re.compile(
    r"\b(?:const|let)\s+([A-Za-z_]\w*(?:Status|State)\w*)\s*=\s*\{([^{}]{0,3000})\}"
)
_TS_MEMBER_RE = re.compile(
    r"""([A-Za-z_]\w*)\s*(?:=\s*(?:['"]([^'"\n]{1,60})['"]|(-?\d{1,12})))?\s*(?:,|$)""",
    re.M,
)
_TS_KEY_VAL_RE = re.compile(r"""([A-Za-z_]\w*)\s*:\s*['"]([^'"\n]{1,60})['"]""")
_TS_STATUS_RE = re.compile(r"\.status\(\s*(\d{3})\s*\)")
_TS_STATUS_MSG_RE = re.compile(
    r"""['"]?(?:error|message|detail|msg)['"]?\s*:\s*['"]([^'"\n]{1,200})['"]"""
)
_TS_ROLE_CALL_RE = re.compile(
    r"""\b(requireRole|requireRoles|roles?Required|authorizeRole|hasRole)\s*\(\s*"""
    r"""\[?\s*['"]([A-Za-z_][\w-]{0,40})['"]"""
)
_TS_ROLE_MIDDLEWARE_RE = re.compile(
    r"""\b([A-Za-z_$][\w$]*(?:admin|Admin|maintainer|Maintainer|role|Role|auth|Auth)[\w$]*)\b"""
)
_TS_COMMENT_RE = re.compile(r"//\s*([^\n]{1,120})")

# ── Java / Spring Boot ──────────────────────────────────────────────────────
_JAVA_MAPPING_RE = re.compile(
    r"@(Get|Post|Put|Patch|Delete|Request)Mapping(?:\s*\(([^()]{0,600})\))?"
)
_JAVA_CLASS_RE = re.compile(r"\bclass\s+([A-Za-z_]\w*)")
_JAVA_VALUE_RE = re.compile(r"""(?:value|path)\s*=\s*['"]([^'"\n]{0,300})['"]""")
_JAVA_QUOTED_RE = re.compile(r"""['"]([^'"\n]{0,300})['"]""")
_JAVA_REQUEST_METHOD_RE = re.compile(r"RequestMethod\.(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)")
_JAVA_PREAUTH_RE = re.compile(
    r"@(?:PreAuthorize|PostAuthorize|Secured|RolesAllowed)\s*\(([^)]{0,400})\)"
)
_JAVA_ROLE_STR_RE = re.compile(
    r"""(?:hasRole|hasAuthority|hasAnyRole|hasAnyAuthority)\s*\(\s*['"]([^'"\n]{1,60})['"]"""
)
_JAVA_QUOTED_ROLE_RE = re.compile(r"""['"](?:ROLE_)?([A-Za-z_][\w-]{0,40})['"]""")
_JAVA_ENUM_RE = re.compile(r"\benum\s+([A-Za-z_]\w*)\s*\{([^{}]{0,4000})\}", re.S)
_JAVA_ENUM_MEMBER_RE = re.compile(
    r"""^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(\s*['"]([^'"\n]{1,60})['"]\s*\))?"""
)
_JAVA_STATUS_EXC_RE = re.compile(
    r"""\b(?:ResponseStatusException|status)\s*\(\s*HttpStatus\.([A-Z_]+)"""
    r"""(?:\s*,\s*['"]([^'"\n]{1,200})['"])?"""
)
_JAVA_STATUS_MSG_RE = re.compile(
    r"""HttpStatus\.([A-Z_]+)[^\n]{0,120}?['"]([^'"\n]{1,200})['"]"""
)
_JAVA_COMMENT_RE = re.compile(r"(?://|/\*+)\s*([^\n*]{1,120})")

# ── Go / Gin ────────────────────────────────────────────────────────────────
_GO_GROUP_RE = re.compile(
    r'''\b([A-Za-z_]\w*)\s*:?=\s*([A-Za-z_]\w*)\.Group\(\s*"([^"\n]{1,300})"'''
)
_GO_ROUTE_RE = re.compile(
    r'''\b([A-Za-z_]\w*)\.(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|Any)\s*\(\s*'''
    r'''"([^"\n]{1,300})"'''
)
_GO_ROLE_RE = re.compile(
    r'''(?:RequireRole|requireRole|RequireAdmin|requireAdmin|role\s*[!=]=\s*)\s*\(?\s*'''
    r'''"([A-Za-z_][\w-]{0,40})"'''
)
_GO_CONST_BLOCK_RE = re.compile(r"\bconst\s*\(([^)]{0,4000})\)", re.S)
_GO_CONST_LINE_RE = re.compile(
    r'''^\s*([A-Za-z_]\w*)\s*(?:([A-Za-z_][\w.]*)\s*)?=\s*"([^"\n]{1,60})"''',
    re.M,
)
_GO_SINGLE_CONST_RE = re.compile(
    r'''\bconst\s+([A-Za-z_]\w*)\s*(?:([A-Za-z_][\w.]*)\s*)?=\s*"([^"\n]{1,60})"'''
)
_GO_STATUS_MSG_RE = re.compile(
    r"""http\.Status([A-Za-z]+)[^"\n]{0,140}?['"]?(?:error|message|msg)['"]?\s*:\s*"""
    r"""['"]([^'"\n]{1,200})['"]"""
)
_GO_STATUS_TEXT_RE = re.compile(
    r"""http\.Status([A-Za-z]+)\s*,\s*["'`]([^"'`\n]{1,200})["'`]"""
)
_GO_COMMENT_RE = re.compile(r"//\s*([^\n]{1,120})")
_GO_ENTITY_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*?)(?:Status|State)([A-Za-z0-9_]*)$")
_GO_COLON_PARAM_RE = re.compile(r"/:([A-Za-z_][A-Za-z0-9_]*)")
_GO_STAR_PARAM_RE = re.compile(r"/\*([A-Za-z_][A-Za-z0-9_]*)")


def _skip_dir(name: str) -> bool:
    lowered = name.lower()
    return lowered in _SKIP_DIR_NAMES or lowered.endswith("_test") or lowered.endswith("tests")


def _is_test_file(path: Path) -> bool:
    name = path.name.lower()
    if name.endswith((".test.ts", ".test.tsx", ".spec.ts", ".spec.tsx", ".test.js", ".spec.js")):
        return True
    if name.endswith("test.java") or name.endswith("tests.java") or name.endswith("_test.go"):
        return True
    return name.startswith("test_")


def iter_generic_files(repo_dir: Path, *, max_files: int) -> list[Path]:
    """按确定性顺序收集受大小与数量上限约束的 TS/Java/Go 源文件。"""
    collected: list[Path] = []
    if max_files <= 0:
        return collected
    for root, dirnames, filenames in os.walk(repo_dir, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if not _skip_dir(d))
        for filename in sorted(filenames):
            path = Path(root) / filename
            if path.suffix.lower() not in _GENERIC_SUFFIXES:
                continue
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


def _normalize_generic_path(prefix: str, raw_path: str) -> str:
    converted = _GO_COLON_PARAM_RE.sub(r"/{\1}", raw_path)
    converted = _GO_STAR_PARAM_RE.sub(r"/{\1}", converted)
    return normalize_route_path(prefix, converted)


def _status_number(name: str) -> int | None:
    camel_to_snake = re.sub(r"(?<!^)(?=[A-Z])", "_", name).upper()
    return _STATUS_CODE_NAMES.get(camel_to_snake)


def _entity_from_enum_name(name: str) -> str:
    cleaned = re.sub(r"(?:Status|State|Enum)$", "", name).strip()
    return (cleaned or name or "Entity")[:80]


def _clean_text(text: str, *, max_chars: int = 400) -> str:
    return " ".join(str(text or "").split())[:max_chars]


def _make_error_code(status: int | None, meaning: str, when: str) -> dict[str, Any]:
    clean_meaning = _clean_text(meaning, max_chars=200) or (
        f"HTTP {status}" if status is not None else "业务异常"
    )
    return {
        "code": f"HTTP_{status}" if status is not None else "BIZ_ERROR",
        "http_status": status,
        "meaning": clean_meaning,
        "when": _clean_text(when, max_chars=250) or None,
    }


def _role_rule(method: str, path: str, role: str, evidence: str) -> str:
    clean_role = re.sub(r"^ROLE_", "", str(role or "").strip(), flags=re.IGNORECASE).lower()
    if not clean_role:
        return ""
    return f"{method} {path}: 需要 {clean_role} 角色权限（{evidence}）"[:300]


def _nearest_route(route_positions: list[int], position: int, *, max_distance: int) -> int | None:
    if not route_positions:
        return None
    best_index = min(range(len(route_positions)), key=lambda i: abs(route_positions[i] - position))
    if abs(route_positions[best_index] - position) > max_distance:
        return None
    return best_index


def _preceding_comment(source: str, position: int, pattern: re.Pattern[str]) -> str:
    window_start = max(0, position - 400)
    window = source[window_start:position]
    matches = list(pattern.finditer(window))
    if not matches:
        return ""
    return _clean_text(matches[-1].group(1), max_chars=160)


def _scan_ts(
    source: str,
    rel_source: str,
    *,
    routes_out: list[dict[str, Any]],
    state_machines_out: list[dict[str, Any]],
    error_codes_out: list[dict[str, Any]],
    role_rules_out: list[str],
) -> None:
    prefixes: dict[str, str] = {}
    for match in _TS_PREFIX_RE.finditer(source):
        prefixes[match.group(2)] = _clean_text(match.group(1), max_chars=200)
    route_records: list[dict[str, Any]] = []
    route_positions: list[int] = []
    for match in _TS_ROUTE_RE.finditer(source):
        receiver = match.group(1)
        http_method = match.group(2).upper()
        if http_method == "ALL":
            http_method = "GET"
        raw_path = match.group(3)
        path = _normalize_generic_path(prefixes.get(receiver, ""), raw_path)
        comment = _preceding_comment(source, match.start(), _TS_COMMENT_RE)
        summary = comment or f"Express 路由 {http_method} {path}"
        route_record: dict[str, Any] = {
            "method": http_method,
            "path": path,
            "function": receiver,
            "source": rel_source,
            "docstring": summary,
            "business_rules": [],
            "state_machines": [],
            "error_codes": [],
            "role_matrix": [],
            "code_summary": summary[:1200],
        }
        route_records.append(route_record)
        route_positions.append(match.start())

    # 角色/权限中间件与装饰调用
    for match in _TS_ROLE_CALL_RE.finditer(source):
        idx = _nearest_route(route_positions, match.start(), max_distance=1200)
        role = match.group(2)
        if idx is None:
            generic_rule = f"需要 {role.lower()} 角色权限（{match.group(1)}）"[:300]
            if generic_rule not in role_rules_out:
                role_rules_out.append(generic_rule)
            continue
        route = route_records[idx]
        rule = _role_rule(route["method"], route["path"], role, match.group(1))
        if rule and rule not in route["role_matrix"]:
            route["role_matrix"].append(rule)
            if rule not in role_rules_out:
                role_rules_out.append(rule)
    for match in _TS_ROLE_MIDDLEWARE_RE.finditer(source):
        token = match.group(1)
        lowered = token.lower()
        inferred = ""
        if "admin" in lowered:
            inferred = "admin"
        elif "maintainer" in lowered:
            inferred = "maintainer"
        elif "viewer" in lowered:
            inferred = "viewer"
        elif lowered in {"requireauth", "require_auth", "authmiddleware", "authenticate"}:
            inferred = "authenticated"
        if not inferred:
            continue
        idx = _nearest_route(route_positions, match.start(), max_distance=300)
        if idx is None:
            continue
        route = route_records[idx]
        rule = _role_rule(route["method"], route["path"], inferred, token)
        if rule and rule not in route["role_matrix"]:
            route["role_matrix"].append(rule)
            if rule not in role_rules_out:
                role_rules_out.append(rule)

    # 错误码
    for match in _TS_STATUS_RE.finditer(source):
        status = int(match.group(1))
        if not 100 <= status <= 599:
            continue
        tail = source[match.end() : match.end() + 240]
        msg_match = _TS_STATUS_MSG_RE.search(tail)
        meaning = msg_match.group(1) if msg_match else f"HTTP {status}"
        ec = _make_error_code(status, meaning, f"{rel_source}:LINE")
        idx = _nearest_route(route_positions, match.start(), max_distance=2500)
        if idx is not None:
            route_records[idx]["error_codes"].append(ec)
        else:
            error_codes_out.append(ec)

    # 枚举与状态常量
    file_machines: list[dict[str, Any]] = []
    for match in _TS_ENUM_RE.finditer(source):
        enum_name = match.group(1)
        body = match.group(2)
        states: list[str] = []
        for member in _TS_MEMBER_RE.finditer(body):
            value = member.group(2) or member.group(3) or member.group(1)
            if value and value not in states and len(states) < 20:
                states.append(value[:60])
        if states:
            file_machines.append(
                {
                    "entity": _entity_from_enum_name(enum_name),
                    "states": states,
                    "transitions": [],
                    "forbidden_transitions": [],
                    "notes": f"来自 {rel_source} 的 {enum_name} 枚举",
                }
            )
    for match in _TS_CONST_OBJ_RE.finditer(source):
        obj_name = match.group(1)
        states = []
        for item in _TS_KEY_VAL_RE.finditer(match.group(2)):
            value = item.group(2)
            if value not in states and len(states) < 20:
                states.append(value[:60])
        if states:
            file_machines.append(
                {
                    "entity": _entity_from_enum_name(obj_name),
                    "states": states,
                    "transitions": [],
                    "forbidden_transitions": [],
                    "notes": f"来自 {rel_source} 的 {obj_name} 常量对象",
                }
            )
    for machine in file_machines:
        state_machines_out.append(machine)
        for route in route_records:
            route["state_machines"].append(dict(machine))
    routes_out.extend(route_records)


def _java_mapping_path(annotation_text: str) -> str:
    value_match = _JAVA_VALUE_RE.search(annotation_text)
    if value_match:
        return value_match.group(1)
    quoted = _JAVA_QUOTED_RE.search(annotation_text)
    return quoted.group(1) if quoted else ""


def _scan_java(
    source: str,
    rel_source: str,
    *,
    routes_out: list[dict[str, Any]],
    state_machines_out: list[dict[str, Any]],
    error_codes_out: list[dict[str, Any]],
    role_rules_out: list[str],
) -> None:
    class_match = _JAVA_CLASS_RE.search(source)
    class_pos = class_match.start() if class_match else len(source)
    class_prefix = ""
    route_records: list[dict[str, Any]] = []
    route_positions: list[int] = []
    for match in _JAVA_MAPPING_RE.finditer(source):
        kind = match.group(1)
        annotation_text = match.group(2) or ""
        raw_path = _java_mapping_path(annotation_text) or ""
        is_class_level = (
            kind == "Request"
            and match.start() < class_pos
            and class_pos - match.start() < 2000
        )
        if is_class_level:
            if raw_path:
                class_prefix = raw_path
            continue
        if kind == "Request":
            methods = _JAVA_REQUEST_METHOD_RE.findall(annotation_text)
            if not methods:
                methods = ["GET"]
        else:
            methods = [kind.upper()]
        path = _normalize_generic_path(class_prefix, raw_path or "/")
        for http_method in methods:
            comment = _preceding_comment(source, match.start(), _JAVA_COMMENT_RE)
            summary = comment or f"Spring 路由 {http_method.upper()} {path}"
            record: dict[str, Any] = {
                "method": http_method.upper(),
                "path": path,
                "function": class_match.group(1) if class_match else "",
                "source": rel_source,
                "docstring": summary,
                "business_rules": [],
                "state_machines": [],
                "error_codes": [],
                "role_matrix": [],
                "code_summary": summary[:1200],
            }
            route_records.append(record)
            route_positions.append(match.start())

    # 权限注解（@PreAuthorize / @Secured / @RolesAllowed）
    for match in _JAVA_PREAUTH_RE.finditer(source):
        annotation_text = match.group(1)
        roles: list[str] = []
        for role_match in _JAVA_ROLE_STR_RE.finditer(annotation_text):
            roles.append(role_match.group(1))
        if not roles:
            for quoted in _JAVA_QUOTED_ROLE_RE.finditer(annotation_text):
                roles.append(quoted.group(1))
        idx = _nearest_route(route_positions, match.start(), max_distance=1200)
        if idx is None:
            for role in roles[:5]:
                generic_rule = (
                    f"需要 {role.lower()} 角色权限（@PreAuthorize/Secured）"[:300]
                )
                if generic_rule not in role_rules_out:
                    role_rules_out.append(generic_rule)
            continue
        route = route_records[idx]
        for role in roles[:5]:
            rule = _role_rule(route["method"], route["path"], role, "@PreAuthorize/Secured")
            if rule and rule not in route["role_matrix"]:
                route["role_matrix"].append(rule)
                if rule not in role_rules_out:
                    role_rules_out.append(rule)

    # 业务错误码
    seen_positions: set[int] = set()
    for pattern in (_JAVA_STATUS_EXC_RE, _JAVA_STATUS_MSG_RE):
        for match in pattern.finditer(source):
            if match.start() in seen_positions:
                continue
            seen_positions.add(match.start())
            name = match.group(1)
            status = _STATUS_CODE_NAMES.get(name.upper())
            if status is None:
                status = _status_number(name)
            meaning = match.group(2) if match.lastindex and match.lastindex >= 2 else ""
            ec = _make_error_code(status, meaning or f"HTTP {status}", rel_source)
            idx = _nearest_route(route_positions, match.start(), max_distance=2500)
            if idx is not None:
                route_records[idx]["error_codes"].append(ec)
            else:
                error_codes_out.append(ec)

    # Java enum
    file_machines: list[dict[str, Any]] = []
    for match in _JAVA_ENUM_RE.finditer(source):
        enum_name = match.group(1)
        body = match.group(2).split(";", 1)[0]
        states: list[str] = []
        for token in body.split(","):
            member = _JAVA_ENUM_MEMBER_RE.match(token)
            if not member:
                continue
            name = member.group(1)
            value = member.group(2) or name
            if value and value not in states and len(states) < 20:
                states.append(value[:60])
        if states:
            file_machines.append(
                {
                    "entity": _entity_from_enum_name(enum_name),
                    "states": states,
                    "transitions": [],
                    "forbidden_transitions": [],
                    "notes": f"来自 {rel_source} 的 {enum_name} 枚举",
                }
            )
    for machine in file_machines:
        state_machines_out.append(machine)
        for route in route_records:
            route["state_machines"].append(dict(machine))
    routes_out.extend(route_records)


def _scan_go(
    source: str,
    rel_source: str,
    *,
    routes_out: list[dict[str, Any]],
    state_machines_out: list[dict[str, Any]],
    error_codes_out: list[dict[str, Any]],
    role_rules_out: list[str],
) -> None:
    group_prefixes: dict[str, str] = {}
    group_matches = list(_GO_GROUP_RE.finditer(source))
    for _ in range(3):
        changed = False
        for match in group_matches:
            var_name = match.group(1)
            parent = match.group(2)
            path = match.group(3)
            prefix = group_prefixes.get(parent, "")
            full = _normalize_generic_path(prefix, path)
            if group_prefixes.get(var_name) != full:
                group_prefixes[var_name] = full
                changed = True
        if not changed:
            break

    route_records: list[dict[str, Any]] = []
    route_positions: list[int] = []
    for match in _GO_ROUTE_RE.finditer(source):
        receiver = match.group(1)
        method = match.group(2).upper()
        raw_path = match.group(3)
        path = _normalize_generic_path(group_prefixes.get(receiver, ""), raw_path)
        if method == "ANY":
            methods = ["GET", "POST", "PUT", "PATCH", "DELETE"]
        else:
            methods = [method]
        handler_match = re.match(r"\s*,\s*([A-Za-z_]\w*)", source[match.end() : match.end() + 120])
        handler = handler_match.group(1) if handler_match else receiver
        comment = _preceding_comment(source, match.start(), _GO_COMMENT_RE)
        summary = comment or f"Gin 路由 {method} {path}"
        for http_method in methods:
            route_record: dict[str, Any] = {
                "method": http_method,
                "path": path,
                "function": handler,
                "source": rel_source,
                "docstring": summary,
                "business_rules": [],
                "state_machines": [],
                "error_codes": [],
                "role_matrix": [],
                "code_summary": summary[:1200],
            }
            route_records.append(route_record)
            route_positions.append(match.start())

    for match in _GO_ROLE_RE.finditer(source):
        role = match.group(1)
        idx = _nearest_route(route_positions, match.start(), max_distance=1200)
        if idx is None:
            generic_rule = f"需要 {role.lower()} 角色权限（Go 角色检查）"[:300]
            if generic_rule not in role_rules_out:
                role_rules_out.append(generic_rule)
            continue
        route = route_records[idx]
        rule = _role_rule(route["method"], route["path"], role, "Go 角色检查")
        if rule and rule not in route["role_matrix"]:
            route["role_matrix"].append(rule)
            if rule not in role_rules_out:
                role_rules_out.append(rule)

    seen_positions: set[int] = set()
    for pattern in (_GO_STATUS_MSG_RE, _GO_STATUS_TEXT_RE):
        for match in pattern.finditer(source):
            if match.start() in seen_positions:
                continue
            seen_positions.add(match.start())
            camel = match.group(1)
            status = _status_number(camel)
            meaning = match.group(2)
            ec = _make_error_code(status, meaning, rel_source)
            idx = _nearest_route(route_positions, match.start(), max_distance=2500)
            if idx is not None:
                route_records[idx]["error_codes"].append(ec)
            else:
                error_codes_out.append(ec)

    grouped_states: dict[str, list[str]] = {}

    def _record_go_const(const_name: str, type_name: str, value: str) -> None:
        entity = ""
        entity_match = _GO_ENTITY_RE.match(const_name)
        if entity_match and entity_match.group(2):
            raw_entity = entity_match.group(1)
            entity = raw_entity.capitalize() if raw_entity else "Entity"
        elif type_name:
            type_tail = type_name.rsplit(".", 1)[-1]
            type_match = _GO_ENTITY_RE.match(type_tail)
            if type_match:
                raw_entity = type_match.group(1)
                entity = raw_entity.capitalize() if raw_entity else "Entity"
            elif type_tail in {"Status", "State"}:
                entity = "Entity"
        if not entity:
            return
        bucket = grouped_states.setdefault(entity, [])
        if value not in bucket and len(bucket) < 20:
            bucket.append(value[:60])

    for block in _GO_CONST_BLOCK_RE.finditer(source):
        for line in _GO_CONST_LINE_RE.finditer(block.group(1)):
            _record_go_const(line.group(1), line.group(2) or "", line.group(3))
    for single in _GO_SINGLE_CONST_RE.finditer(source):
        _record_go_const(single.group(1), single.group(2) or "", single.group(3))
    file_machines: list[dict[str, Any]] = []
    for entity, states in grouped_states.items():
        if not states:
            continue
        file_machines.append(
            {
                "entity": entity,
                "states": states,
                "transitions": [],
                "forbidden_transitions": [],
                "notes": f"来自 {rel_source} 的 Go 状态常量",
            }
        )
    for machine in file_machines:
        state_machines_out.append(machine)
        for route in route_records:
            route["state_machines"].append(dict(machine))
    routes_out.extend(route_records)


def scan_generic_repository(repo_dir: Path, *, max_files: int = 500) -> dict[str, Any]:
    """线性正则扫描 TS/Express、Java/Spring Boot、Go/Gin 仓库文件。"""
    files = iter_generic_files(repo_dir, max_files=max_files)
    routes: list[dict[str, Any]] = []
    state_machines: list[dict[str, Any]] = []
    error_codes: list[dict[str, Any]] = []
    role_rules: list[str] = []
    scanned = 0
    for path in files:
        try:
            source = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel_source = str(path.relative_to(repo_dir)).replace("\\", "/")
        suffix = path.suffix.lower()
        try:
            if suffix in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}:
                _scan_ts(
                    source,
                    rel_source,
                    routes_out=routes,
                    state_machines_out=state_machines,
                    error_codes_out=error_codes,
                    role_rules_out=role_rules,
                )
            elif suffix == ".java":
                _scan_java(
                    source,
                    rel_source,
                    routes_out=routes,
                    state_machines_out=state_machines,
                    error_codes_out=error_codes,
                    role_rules_out=role_rules,
                )
            elif suffix == ".go":
                _scan_go(
                    source,
                    rel_source,
                    routes_out=routes,
                    state_machines_out=state_machines,
                    error_codes_out=error_codes,
                    role_rules_out=role_rules,
                )
        except (ValueError, IndexError):
            continue
        scanned += 1
    return {
        "routes": routes,
        "state_machines": state_machines,
        "error_codes": error_codes,
        "role_rules": role_rules,
        "business_rules": [],
        "files_scanned": scanned,
    }


__all__ = ["iter_generic_files", "scan_generic_repository"]
