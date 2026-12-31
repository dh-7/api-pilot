"""零重型依赖 GraphQL 契约解析器（支持标准 Introspection JSON 与常见 SDL）。

将 Query / Mutation 下的每个操作映射为独立 ``ParsedEndpoint``（``POST <path>#<op>.<field>``），
完整保留入参/出参结构以复用既有 ``contract_hash`` 与字段级 Diff 影响分析；
明确不解析 Subscription（WS 双向流保持 Non-Goal）。
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from api_pilot.core.sec.redact import JsonDepthLimitError, bounded_json_loads
from api_pilot.specs.openapi_parser import ParsedEndpoint
from api_pilot.specs.schema_utils import compute_contract_hash

_MAX_GRAPHQL_BYTES = 10 * 1024 * 1024
_MAX_GRAPHQL_OPERATIONS = 500
_MAX_GRAPHQL_TYPES = 1000
_MAX_FIELDS_PER_TYPE = 500
_MAX_ARGS_PER_FIELD = 100
_MAX_ENUM_VALUES = 500
_MAX_TOTAL_SCHEMA_NODES = 10_000
_MAX_TOTAL_SERIALIZED_BYTES = 20 * 1024 * 1024
_MAX_INTROSPECTION_DEPTH = 64
_MAX_INTROSPECTION_NODES = 100_000
_MAX_SDL_TOKENS = 200_000
_MAX_SCHEMA_DEPTH = 6
_MAX_SELECTION_DEPTH = 3
_MAX_SELECTION_FIELDS = 12
_MAX_DESCRIPTION_LEN = 2000
_MAX_ENDPOINT_SUMMARY_LEN = 500
_MAX_ENDPOINT_PATH_LEN = 500

GRAPHQL_INTROSPECTION_QUERY = """query ApiPilotIntrospectionQuery {
  __schema {
    queryType { name }
    mutationType { name }
    types {
      kind
      name
      description
      fields(includeDeprecated: true) {
        name
        description
        isDeprecated
        args {
          name
          description
          defaultValue
          type { ...TypeRef }
        }
        type { ...TypeRef }
      }
      inputFields {
        name
        description
        defaultValue
        type { ...TypeRef }
      }
      enumValues(includeDeprecated: true) {
        name
        description
        isDeprecated
      }
    }
  }
}

fragment TypeRef on __Type {
  kind
  name
  ofType {
    kind
    name
    ofType {
      kind
      name
      ofType {
        kind
        name
        ofType {
          kind
          name
          ofType {
            kind
            name
            ofType {
              kind
              name
            }
          }
        }
      }
    }
  }
}"""


class GraphQLParseError(ValueError):
    """GraphQL Introspection JSON 或 SDL 格式非法、超限或无可执行操作时抛出。"""


@dataclass(slots=True)
class _GqlTypeRef:
    kind: str  # NON_NULL | LIST | NAMED
    name: str | None = None
    of_type: _GqlTypeRef | None = None

    def unwrap_named(self) -> str:
        cur: _GqlTypeRef | None = self
        depth = 0
        while cur is not None and depth < 16:
            if cur.name:
                return cur.name
            cur = cur.of_type
            depth += 1
        return "String"

    def is_non_null(self) -> bool:
        return self.kind == "NON_NULL"

    def to_gql_str(self, depth: int = 0) -> str:
        if depth > 12:
            return "String"
        if self.kind == "NON_NULL":
            inner = self.of_type.to_gql_str(depth + 1) if self.of_type else "String"
            return f"{inner}!"
        if self.kind == "LIST":
            inner = self.of_type.to_gql_str(depth + 1) if self.of_type else "String"
            return f"[{inner}]"
        return self.name or "String"


@dataclass(slots=True)
class _GqlInputValue:
    name: str
    type_ref: _GqlTypeRef
    description: str | None = None
    default_value: str | None = None


@dataclass(slots=True)
class _GqlFieldDef:
    name: str
    type_ref: _GqlTypeRef
    args: list[_GqlInputValue] = field(default_factory=list)
    description: str | None = None
    is_deprecated: bool = False


@dataclass(slots=True)
class _GqlTypeDef:
    name: str
    kind: str  # SCALAR | OBJECT | INTERFACE | UNION | ENUM | INPUT_OBJECT
    description: str | None = None
    fields: list[_GqlFieldDef] = field(default_factory=list)
    input_fields: list[_GqlInputValue] = field(default_factory=list)
    enum_values: list[str] = field(default_factory=list)


@dataclass(slots=True)
class _GqlSchema:
    query_type: str | None = None
    mutation_type: str | None = None
    types: dict[str, _GqlTypeDef] = field(default_factory=dict)


def normalize_graphql_endpoint_path(endpoint_path: str | None) -> str:
    """将用户配置的 GraphQL HTTP 路径规范化为不含 fragment 与空白的绝对路径。"""
    raw = (endpoint_path or "/graphql").strip()
    raw = raw.split("#", 1)[0].split("?", 1)[0].strip()
    if not raw:
        return "/graphql"
    if not raw.startswith("/"):
        raw = "/" + raw
    if any(ch.isspace() for ch in raw):
        raise GraphQLParseError(f"Invalid GraphQL endpoint path: {endpoint_path!r}")
    if any(ch == "\x00" or ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise GraphQLParseError(
            f"Invalid GraphQL endpoint path: {endpoint_path!r} contains control characters"
        )
    if len(raw) > 300:
        raise GraphQLParseError(
            f"Invalid GraphQL endpoint path: exceeds maximum length (300 chars): "
            f"{endpoint_path!r}"
        )
    return raw


def _strip_control_chars(raw: str) -> str:
    """移除 NUL/DEL 等控制字符（保留换行与制表），避免写库触发 PostgreSQL DataError。"""
    return "".join(
        ch
        for ch in raw
        if ch != "\x00"
        and ord(ch) != 127
        and (ord(ch) >= 32 or ch in {"\n", "\r", "\t"})
    )


def _clean_desc(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    cleaned = _strip_control_chars(raw).strip()
    return cleaned[:_MAX_DESCRIPTION_LEN] if cleaned else None


# ---------------------------------------------------------------------------
# Introspection JSON 解析
# ---------------------------------------------------------------------------


def _parse_introspection_type_ref(raw: Any, *, depth: int = 0) -> _GqlTypeRef:
    if depth > 12 or not isinstance(raw, dict):
        return _GqlTypeRef(kind="NAMED", name="String")
    kind = str(raw.get("kind") or "").upper()
    name = raw.get("name")
    of_type = raw.get("ofType")
    if kind in {"NON_NULL", "LIST"}:
        return _GqlTypeRef(
            kind=kind,
            name=None,
            of_type=_parse_introspection_type_ref(of_type, depth=depth + 1),
        )
    return _GqlTypeRef(kind="NAMED", name=str(name) if name else "String")


def _parse_introspection_schema(doc: dict[str, Any]) -> _GqlSchema:
    raw_schema = doc.get("__schema")
    if raw_schema is None and isinstance(doc.get("data"), dict):
        raw_schema = doc["data"].get("__schema")
    if not isinstance(raw_schema, dict):
        raise GraphQLParseError(
            "Invalid GraphQL Introspection JSON: missing '__schema' or 'data.__schema'"
        )

    raw_types = raw_schema.get("types")
    if not isinstance(raw_types, list):
        raise GraphQLParseError(
            "Invalid GraphQL Introspection JSON: '__schema.types' must be a list"
        )

    query_type_obj = raw_schema.get("queryType")
    mutation_type_obj = raw_schema.get("mutationType")
    query_name = (
        str(query_type_obj["name"]).strip()
        if isinstance(query_type_obj, dict) and query_type_obj.get("name")
        else None
    )
    mutation_name = (
        str(mutation_type_obj["name"]).strip()
        if isinstance(mutation_type_obj, dict) and mutation_type_obj.get("name")
        else None
    )

    types_map: dict[str, _GqlTypeDef] = {}
    for raw_t in raw_types:
        if not isinstance(raw_t, dict):
            continue
        t_name = str(raw_t.get("name") or "").strip()
        t_kind = str(raw_t.get("kind") or "").upper()
        if not t_name or t_name.startswith("__"):
            continue
        if t_name not in types_map and len(types_map) >= _MAX_GRAPHQL_TYPES:
            raise GraphQLParseError(
                f"GraphQL schema exceeds max type count ({_MAX_GRAPHQL_TYPES})"
            )
        t_def = _GqlTypeDef(
            name=t_name,
            kind=t_kind or "OBJECT",
            description=_clean_desc(raw_t.get("description")),
        )
        raw_fields = raw_t.get("fields")
        if isinstance(raw_fields, list):
            if len(raw_fields) > _MAX_FIELDS_PER_TYPE:
                raise GraphQLParseError(
                    f"GraphQL type '{t_name}' exceeds max field count "
                    f"({_MAX_FIELDS_PER_TYPE})"
                )
            for raw_f in raw_fields:
                if not isinstance(raw_f, dict):
                    continue
                fname = str(raw_f.get("name") or "").strip()
                if not fname or fname.startswith("__"):
                    continue
                raw_args = raw_f.get("args")
                if isinstance(raw_args, list) and len(raw_args) > _MAX_ARGS_PER_FIELD:
                    raise GraphQLParseError(
                        f"GraphQL field '{t_name}.{fname}' exceeds max argument count "
                        f"({_MAX_ARGS_PER_FIELD})"
                    )
                arg_entries = raw_args if isinstance(raw_args, list) else []
                args: list[_GqlInputValue] = []
                for raw_arg in arg_entries:
                    if not isinstance(raw_arg, dict) or not raw_arg.get("name"):
                        continue
                    args.append(
                        _GqlInputValue(
                            name=str(raw_arg["name"]).strip(),
                            type_ref=_parse_introspection_type_ref(raw_arg.get("type")),
                            description=_clean_desc(raw_arg.get("description")),
                            default_value=(
                                str(raw_arg["defaultValue"])
                                if raw_arg.get("defaultValue") is not None
                                else None
                            ),
                        )
                    )
                t_def.fields.append(
                    _GqlFieldDef(
                        name=fname,
                        type_ref=_parse_introspection_type_ref(raw_f.get("type")),
                        args=args,
                        description=_clean_desc(raw_f.get("description")),
                        is_deprecated=bool(raw_f.get("isDeprecated", False)),
                    )
                )

        raw_in_fields = raw_t.get("inputFields")
        if isinstance(raw_in_fields, list):
            if len(raw_in_fields) > _MAX_FIELDS_PER_TYPE:
                raise GraphQLParseError(
                    f"GraphQL input type '{t_name}' exceeds max input field count "
                    f"({_MAX_FIELDS_PER_TYPE})"
                )
            for raw_in in raw_in_fields:
                if not isinstance(raw_in, dict) or not raw_in.get("name"):
                    continue
                t_def.input_fields.append(
                    _GqlInputValue(
                        name=str(raw_in["name"]).strip(),
                        type_ref=_parse_introspection_type_ref(raw_in.get("type")),
                        description=_clean_desc(raw_in.get("description")),
                        default_value=(
                            str(raw_in["defaultValue"])
                            if raw_in.get("defaultValue") is not None
                            else None
                        ),
                    )
                )

        raw_enums = raw_t.get("enumValues")
        if isinstance(raw_enums, list):
            if len(raw_enums) > _MAX_ENUM_VALUES:
                raise GraphQLParseError(
                    f"GraphQL enum '{t_name}' exceeds max enum value count "
                    f"({_MAX_ENUM_VALUES})"
                )
            for raw_ev in raw_enums:
                if isinstance(raw_ev, dict) and raw_ev.get("name"):
                    t_def.enum_values.append(str(raw_ev["name"]).strip())

        types_map[t_name] = t_def

    return _GqlSchema(query_type=query_name, mutation_type=mutation_name, types=types_map)


# ---------------------------------------------------------------------------
# 轻量零依赖 GraphQL SDL 词法 + 递归下降解析器
# ---------------------------------------------------------------------------

_SDL_NAME_RE = re.compile(r"[_A-Za-z][_0-9A-Za-z]*")
_SDL_NUM_RE = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
_SDL_PUNCT = frozenset("{}()[]:!=|&@")


@dataclass(slots=True)
class _SdlToken:
    kind: str  # NAME | STRING | NUMBER | PUNCT | EOF
    value: str
    line: int


def _tokenize_sdl(source: str) -> list[_SdlToken]:
    tokens: list[_SdlToken] = []
    i = 0
    n = len(source)
    line = 1
    while i < n:
        if len(tokens) >= _MAX_SDL_TOKENS:
            raise GraphQLParseError(f"GraphQL SDL exceeds max token budget ({_MAX_SDL_TOKENS})")
        ch = source[i]
        if ch in {" ", "\t", ",", "\ufeff"}:
            i += 1
            continue
        if ch == "\r":
            if i + 1 < n and source[i + 1] == "\n":
                i += 2
            else:
                i += 1
            line += 1
            continue
        if ch == "\n":
            i += 1
            line += 1
            continue
        if ch == "#":
            end = source.find("\n", i)
            if end == -1:
                break
            i = end
            continue
        if source.startswith('"""', i):
            start_line = line
            i += 3
            buf: list[str] = []
            closed = False
            while i < n:
                if source.startswith('"""', i):
                    i += 3
                    closed = True
                    break
                if source[i] == "\\" and source.startswith('\\"""', i):
                    buf.append('"""')
                    i += 4
                    continue
                if source[i] == "\n":
                    line += 1
                buf.append(source[i])
                i += 1
            if not closed:
                raise GraphQLParseError(f"Unterminated block string at line {start_line}")
            tokens.append(_SdlToken("STRING", "".join(buf).strip(), start_line))
            continue
        if ch == '"':
            start_line = line
            i += 1
            buf = []
            closed = False
            while i < n:
                c = source[i]
                if c == '"':
                    i += 1
                    closed = True
                    break
                if c == "\\" and i + 1 < n:
                    nxt = source[i + 1]
                    esc_map = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}
                    buf.append(esc_map.get(nxt, nxt))
                    i += 2
                    continue
                if c in {"\n", "\r"}:
                    raise GraphQLParseError(f"Unterminated string literal at line {start_line}")
                buf.append(c)
                i += 1
            if not closed:
                raise GraphQLParseError(f"Unterminated string literal at line {start_line}")
            tokens.append(_SdlToken("STRING", "".join(buf), start_line))
            continue
        if ch in _SDL_PUNCT:
            tokens.append(_SdlToken("PUNCT", ch, line))
            i += 1
            continue
        m_name = _SDL_NAME_RE.match(source, i)
        if m_name:
            tokens.append(_SdlToken("NAME", m_name.group(0), line))
            i = m_name.end()
            continue
        m_num = _SDL_NUM_RE.match(source, i)
        if m_num:
            tokens.append(_SdlToken("NUMBER", m_num.group(0), line))
            i = m_num.end()
            continue
        raise GraphQLParseError(f"Unexpected character {ch!r} in GraphQL SDL at line {line}")
    tokens.append(_SdlToken("EOF", "", line))
    return tokens


class _SdlParser:
    """支持常见 GraphQL SDL 声明的轻量递归下降解析器。"""

    def __init__(self, tokens: list[_SdlToken]) -> None:
        self._tokens = tokens
        self._pos = 0

    def _peek(self, offset: int = 0) -> _SdlToken:
        idx = self._pos + offset
        if idx >= len(self._tokens):
            return self._tokens[-1]
        return self._tokens[idx]

    def _next(self) -> _SdlToken:
        tok = self._peek()
        if self._pos < len(self._tokens) - 1:
            self._pos += 1
        return tok

    def _expect_punct(self, ch: str) -> None:
        tok = self._next()
        if tok.kind != "PUNCT" or tok.value != ch:
            raise GraphQLParseError(
                f"Expected {ch!r} at line {tok.line}, got {tok.value or tok.kind!r}"
            )

    def _expect_name(self) -> str:
        tok = self._next()
        if tok.kind != "NAME":
            raise GraphQLParseError(
                f"Expected identifier at line {tok.line}, got {tok.value or tok.kind!r}"
            )
        return tok.value

    def _skip_value(self, depth: int = 0) -> str:
        if depth > 16:
            raise GraphQLParseError("GraphQL SDL default value nesting too deep")
        tok = self._next()
        if tok.kind in {"STRING", "NUMBER", "NAME"}:
            return tok.value
        if tok.kind == "PUNCT" and tok.value == "[":
            items: list[str] = []
            while self._peek().kind != "EOF" and not (
                self._peek().kind == "PUNCT" and self._peek().value == "]"
            ):
                items.append(self._skip_value(depth + 1))
            self._expect_punct("]")
            return "[" + ", ".join(items) + "]"
        if tok.kind == "PUNCT" and tok.value == "{":
            pairs: list[str] = []
            while self._peek().kind != "EOF" and not (
                self._peek().kind == "PUNCT" and self._peek().value == "}"
            ):
                k = self._expect_name()
                self._expect_punct(":")
                v = self._skip_value(depth + 1)
                pairs.append(f"{k}: {v}")
            self._expect_punct("}")
            return "{" + ", ".join(pairs) + "}"
        raise GraphQLParseError(f"Unexpected value token {tok.value!r} at line {tok.line}")

    def _consume_directives(self) -> bool:
        """消费紧随声明的 @directive(...) 列表，若命中 @deprecated 返回 True。"""
        deprecated = False
        while self._peek().kind == "PUNCT" and self._peek().value == "@":
            self._next()
            d_name = self._expect_name()
            if d_name == "deprecated":
                deprecated = True
            if self._peek().kind == "PUNCT" and self._peek().value == "(":
                self._next()
                while self._peek().kind != "EOF" and not (
                    self._peek().kind == "PUNCT" and self._peek().value == ")"
                ):
                    self._expect_name()
                    self._expect_punct(":")
                    self._skip_value()
                self._expect_punct(")")
        return deprecated

    def _parse_type_ref(self, depth: int = 0) -> _GqlTypeRef:
        if depth > 12:
            raise GraphQLParseError("GraphQL SDL type nesting too deep")
        if self._peek().kind == "PUNCT" and self._peek().value == "[":
            self._next()
            inner = self._parse_type_ref(depth + 1)
            self._expect_punct("]")
            ref = _GqlTypeRef(kind="LIST", of_type=inner)
        else:
            name = self._expect_name()
            ref = _GqlTypeRef(kind="NAMED", name=name)
        if self._peek().kind == "PUNCT" and self._peek().value == "!":
            self._next()
            ref = _GqlTypeRef(kind="NON_NULL", of_type=ref)
        return ref

    def _parse_input_values(
        self,
        open_ch: str,
        close_ch: str,
        *,
        limit: int = _MAX_ARGS_PER_FIELD,
    ) -> list[_GqlInputValue]:
        self._expect_punct(open_ch)
        values: list[_GqlInputValue] = []
        while self._peek().kind != "EOF" and not (
            self._peek().kind == "PUNCT" and self._peek().value == close_ch
        ):
            if len(values) >= limit:
                raise GraphQLParseError(
                    f"GraphQL SDL argument/input field count exceeds limit ({limit})"
                )
            desc: str | None = None
            if self._peek().kind == "STRING":
                desc = _clean_desc(self._next().value)
            name = self._expect_name()
            self._expect_punct(":")
            t_ref = self._parse_type_ref()
            default_val: str | None = None
            if self._peek().kind == "PUNCT" and self._peek().value == "=":
                self._next()
                default_val = self._skip_value()
            self._consume_directives()
            values.append(
                _GqlInputValue(
                    name=name,
                    type_ref=t_ref,
                    description=desc,
                    default_value=default_val,
                )
            )
        self._expect_punct(close_ch)
        return values

    def _parse_object_fields(self) -> list[_GqlFieldDef]:
        self._expect_punct("{")
        fields: list[_GqlFieldDef] = []
        while self._peek().kind != "EOF" and not (
            self._peek().kind == "PUNCT" and self._peek().value == "}"
        ):
            if len(fields) >= _MAX_FIELDS_PER_TYPE:
                raise GraphQLParseError(
                    f"GraphQL SDL type exceeds max field count ({_MAX_FIELDS_PER_TYPE})"
                )
            desc: str | None = None
            if self._peek().kind == "STRING":
                desc = _clean_desc(self._next().value)
            fname = self._expect_name()
            args: list[_GqlInputValue] = []
            if self._peek().kind == "PUNCT" and self._peek().value == "(":
                args = self._parse_input_values("(", ")")
            self._expect_punct(":")
            t_ref = self._parse_type_ref()
            is_dep = self._consume_directives()
            fields.append(
                _GqlFieldDef(
                    name=fname,
                    type_ref=t_ref,
                    args=args,
                    description=desc,
                    is_deprecated=is_dep,
                )
            )
        self._expect_punct("}")
        return fields

    @staticmethod
    def _ensure_type_budget(schema: _GqlSchema, t_name: str) -> None:
        if t_name not in schema.types and len(schema.types) >= _MAX_GRAPHQL_TYPES:
            raise GraphQLParseError(
                f"GraphQL schema exceeds max type count ({_MAX_GRAPHQL_TYPES})"
            )

    def parse(self) -> _GqlSchema:
        schema = _GqlSchema()
        while self._peek().kind != "EOF":
            desc: str | None = None
            if self._peek().kind == "STRING":
                desc = _clean_desc(self._next().value)
            tok = self._peek()
            if tok.kind == "EOF":
                break
            kw = self._expect_name()
            is_extend = False
            if kw == "extend":
                is_extend = True
                kw = self._expect_name()

            if kw == "schema":
                self._consume_directives()
                self._expect_punct("{")
                while self._peek().kind != "EOF" and not (
                    self._peek().kind == "PUNCT" and self._peek().value == "}"
                ):
                    op_kind = self._expect_name()
                    self._expect_punct(":")
                    op_type_name = self._expect_name()
                    if op_kind == "query":
                        schema.query_type = op_type_name
                    elif op_kind == "mutation":
                        schema.mutation_type = op_type_name
                self._expect_punct("}")
            elif kw in {"type", "interface"}:
                t_name = self._expect_name()
                if self._peek().kind == "NAME" and self._peek().value == "implements":
                    self._next()
                    if self._peek().kind == "PUNCT" and self._peek().value == "&":
                        self._next()
                    self._expect_name()
                    while self._peek().kind == "PUNCT" and self._peek().value == "&":
                        self._next()
                        self._expect_name()
                self._consume_directives()
                parsed_fields = (
                    self._parse_object_fields()
                    if self._peek().kind == "PUNCT" and self._peek().value == "{"
                    else []
                )
                existing = schema.types.get(t_name)
                if is_extend and existing is not None:
                    if (
                        len(existing.fields) + len(parsed_fields)
                        > _MAX_FIELDS_PER_TYPE
                    ):
                        raise GraphQLParseError(
                            f"GraphQL SDL type exceeds max field count "
                            f"({_MAX_FIELDS_PER_TYPE})"
                        )
                    existing.fields.extend(parsed_fields)
                else:
                    self._ensure_type_budget(schema, t_name)
                    schema.types[t_name] = _GqlTypeDef(
                        name=t_name,
                        kind="OBJECT" if kw == "type" else "INTERFACE",
                        description=desc,
                        fields=parsed_fields,
                    )
            elif kw == "input":
                t_name = self._expect_name()
                self._consume_directives()
                in_fields = (
                    self._parse_input_values("{", "}", limit=_MAX_FIELDS_PER_TYPE)
                    if self._peek().kind == "PUNCT" and self._peek().value == "{"
                    else []
                )
                existing = schema.types.get(t_name)
                if is_extend and existing is not None:
                    if (
                        len(existing.input_fields) + len(in_fields)
                        > _MAX_FIELDS_PER_TYPE
                    ):
                        raise GraphQLParseError(
                            f"GraphQL SDL input type exceeds max input field count "
                            f"({_MAX_FIELDS_PER_TYPE})"
                        )
                    existing.input_fields.extend(in_fields)
                else:
                    self._ensure_type_budget(schema, t_name)
                    schema.types[t_name] = _GqlTypeDef(
                        name=t_name,
                        kind="INPUT_OBJECT",
                        description=desc,
                        input_fields=in_fields,
                    )
            elif kw == "enum":
                t_name = self._expect_name()
                self._consume_directives()
                vals: list[str] = []
                if self._peek().kind == "PUNCT" and self._peek().value == "{":
                    self._expect_punct("{")
                    while self._peek().kind != "EOF" and not (
                        self._peek().kind == "PUNCT" and self._peek().value == "}"
                    ):
                        if len(vals) >= _MAX_ENUM_VALUES:
                            raise GraphQLParseError(
                                f"GraphQL SDL enum exceeds max value count "
                                f"({_MAX_ENUM_VALUES})"
                            )
                        if self._peek().kind == "STRING":
                            self._next()
                        vals.append(self._expect_name())
                        self._consume_directives()
                    self._expect_punct("}")
                existing = schema.types.get(t_name)
                if is_extend and existing is not None:
                    if len(existing.enum_values) + len(vals) > _MAX_ENUM_VALUES:
                        raise GraphQLParseError(
                            f"GraphQL SDL enum exceeds max value count ({_MAX_ENUM_VALUES})"
                        )
                    existing.enum_values.extend(vals)
                else:
                    self._ensure_type_budget(schema, t_name)
                    schema.types[t_name] = _GqlTypeDef(
                        name=t_name,
                        kind="ENUM",
                        description=desc,
                        enum_values=vals,
                    )
            elif kw == "scalar":
                t_name = self._expect_name()
                self._consume_directives()
                self._ensure_type_budget(schema, t_name)
                schema.types.setdefault(
                    t_name,
                    _GqlTypeDef(name=t_name, kind="SCALAR", description=desc),
                )
            elif kw == "union":
                t_name = self._expect_name()
                self._consume_directives()
                if self._peek().kind == "PUNCT" and self._peek().value == "=":
                    self._next()
                    if self._peek().kind == "PUNCT" and self._peek().value == "|":
                        self._next()
                    self._expect_name()
                    while self._peek().kind == "PUNCT" and self._peek().value == "|":
                        self._next()
                        self._expect_name()
                self._ensure_type_budget(schema, t_name)
                schema.types.setdefault(
                    t_name,
                    _GqlTypeDef(name=t_name, kind="UNION", description=desc),
                )
            elif kw == "directive":
                self._expect_punct("@")
                self._expect_name()
                if self._peek().kind == "PUNCT" and self._peek().value == "(":
                    self._parse_input_values("(", ")")
                if self._peek().kind == "NAME" and self._peek().value == "repeatable":
                    self._next()
                if self._peek().kind == "NAME" and self._peek().value == "on":
                    self._next()
                    if self._peek().kind == "PUNCT" and self._peek().value == "|":
                        self._next()
                    self._expect_name()
                    while self._peek().kind == "PUNCT" and self._peek().value == "|":
                        self._next()
                        self._expect_name()
            else:
                raise GraphQLParseError(
                    f"Unsupported GraphQL SDL definition keyword {kw!r} at line {tok.line}"
                )

        if schema.query_type is None and "Query" in schema.types:
            schema.query_type = "Query"
        if schema.mutation_type is None and "Mutation" in schema.types:
            schema.mutation_type = "Mutation"
        return schema


# ---------------------------------------------------------------------------
# 类型转 JSON Schema + 默认查询文档合成 + ParsedEndpoint 映射
# ---------------------------------------------------------------------------

_BUILTIN_SCALAR_SCHEMAS: dict[str, dict[str, Any]] = {
    "ID": {"type": "string"},
    "String": {"type": "string"},
    "Int": {"type": "integer"},
    "Float": {"type": "number"},
    "Boolean": {"type": "boolean"},
    "JSON": {},
    "JSONObject": {"type": "object"},
}


@dataclass(slots=True)
class _SchemaBudget:
    """跨操作累计的 GraphQL Schema 展开节点与序列化字节预算。"""

    nodes: int = 0
    serialized_bytes: int = 0

    def charge(self, *, nodes: int = 0, byte_count: int = 0) -> None:
        self.nodes += nodes
        if self.nodes > _MAX_TOTAL_SCHEMA_NODES:
            raise GraphQLParseError(
                "GraphQL schema expansion exceeds max node budget "
                f"({_MAX_TOTAL_SCHEMA_NODES})"
            )
        self.serialized_bytes += byte_count
        if self.serialized_bytes > _MAX_TOTAL_SERIALIZED_BYTES:
            raise GraphQLParseError(
                "GraphQL schema expansion exceeds max serialized size "
                f"({_MAX_TOTAL_SERIALIZED_BYTES} bytes)"
            )


_TypeCacheKey = tuple[str, bool, int]


def _measure_schema_cost(schema: dict[str, Any]) -> tuple[int, int]:
    """估算单个缓存 Schema 子树的节点数与序列化字节数，用于缓存复用计费。"""
    nodes = 0
    stack: list[Any] = [schema]
    while stack:
        node = stack.pop()
        if not isinstance(node, dict):
            continue
        nodes += 1
        props = node.get("properties")
        if isinstance(props, dict):
            nodes += len(props)
            stack.extend(props.values())
        items = node.get("items")
        if isinstance(items, dict):
            stack.append(items)
    rendered = json.dumps(schema, ensure_ascii=False, separators=(",", ":"))
    return nodes, len(rendered.encode("utf-8"))


def _store_schema_cache(
    key: _TypeCacheKey,
    schema: dict[str, Any],
    cache: dict[_TypeCacheKey, dict[str, Any]],
    cache_cost: dict[_TypeCacheKey, tuple[int, int]],
) -> None:
    cache[key] = schema
    cache_cost[key] = _measure_schema_cost(schema)


def _build_type_schema(
    ref: _GqlTypeRef,
    types: dict[str, _GqlTypeDef],
    *,
    is_input: bool,
    depth: int,
    visited: frozenset[str],
    budget: _SchemaBudget,
    cache: dict[_TypeCacheKey, dict[str, Any]],
    cache_cost: dict[_TypeCacheKey, tuple[int, int]],
) -> tuple[dict[str, Any], bool]:
    """构建类型引用对应的 JSON Schema，并返回是否因环引用截断（决定可否缓存）。"""
    if ref.kind == "NON_NULL" and ref.of_type is not None:
        return _build_type_schema(
            ref.of_type,
            types,
            is_input=is_input,
            depth=depth,
            visited=visited,
            budget=budget,
            cache=cache,
            cache_cost=cache_cost,
        )
    if ref.kind == "LIST" and ref.of_type is not None:
        item_schema, cyclic = _build_type_schema(
            ref.of_type,
            types,
            is_input=is_input,
            depth=depth + 1,
            visited=visited,
            budget=budget,
            cache=cache,
            cache_cost=cache_cost,
        )
        budget.charge(nodes=1, byte_count=16)
        return {"type": "array", "items": item_schema}, cyclic

    name = ref.name or "String"
    if name in _BUILTIN_SCALAR_SCHEMAS:
        budget.charge(nodes=1, byte_count=24)
        return dict(_BUILTIN_SCALAR_SCHEMAS[name]), False

    t_def = types.get(name)
    if t_def is None or t_def.kind == "SCALAR":
        budget.charge(nodes=1, byte_count=24)
        return {"type": "string"}, False
    if t_def.kind == "ENUM":
        budget.charge(nodes=1, byte_count=24)
        if t_def.enum_values:
            budget.charge(
                nodes=len(t_def.enum_values),
                byte_count=sum(len(v) for v in t_def.enum_values),
            )
            return {"type": "string", "enum": list(t_def.enum_values)}, False
        return {"type": "string"}, False
    if depth >= _MAX_SCHEMA_DEPTH or name in visited:
        budget.charge(nodes=1, byte_count=16)
        return {"type": "object"}, name in visited

    cache_key = (name, is_input, depth)
    cached = cache.get(cache_key)
    if cached is not None:
        cost = cache_cost.get(cache_key)
        if cost is None:
            cost = _measure_schema_cost(cached)
            cache_cost[cache_key] = cost
        budget.charge(nodes=cost[0], byte_count=cost[1])
        return dict(cached), False

    next_visited = visited | {name}
    if t_def.kind == "INPUT_OBJECT" or is_input:
        budget.charge(nodes=1, byte_count=24)
        props: dict[str, Any] = {}
        required: list[str] = []
        has_cycle = False
        for fld in t_def.input_fields:
            f_schema, child_cyclic = _build_type_schema(
                fld.type_ref,
                types,
                is_input=True,
                depth=depth + 1,
                visited=next_visited,
                budget=budget,
                cache=cache,
                cache_cost=cache_cost,
            )
            has_cycle = has_cycle or child_cyclic
            if fld.description:
                f_schema = {**f_schema, "description": fld.description}
            budget.charge(
                nodes=1,
                byte_count=12 + len(fld.name) + len(fld.description or ""),
            )
            props[fld.name] = f_schema
            if fld.type_ref.is_non_null() and fld.default_value is None:
                required.append(fld.name)
        out: dict[str, Any] = {"type": "object", "properties": props}
        if required:
            out["required"] = required
        if not has_cycle:
            _store_schema_cache(cache_key, out, cache, cache_cost)
        return out, has_cycle

    if t_def.kind in {"OBJECT", "INTERFACE"}:
        budget.charge(nodes=1, byte_count=24)
        props = {}
        required = []
        has_cycle = False
        for obj_f in t_def.fields:
            f_schema, child_cyclic = _build_type_schema(
                obj_f.type_ref,
                types,
                is_input=False,
                depth=depth + 1,
                visited=next_visited,
                budget=budget,
                cache=cache,
                cache_cost=cache_cost,
            )
            has_cycle = has_cycle or child_cyclic
            if obj_f.description:
                f_schema = {**f_schema, "description": obj_f.description}
            budget.charge(
                nodes=1,
                byte_count=12 + len(obj_f.name) + len(obj_f.description or ""),
            )
            props[obj_f.name] = f_schema
            if obj_f.type_ref.is_non_null():
                required.append(obj_f.name)
        out = {"type": "object", "properties": props}
        if required:
            out["required"] = required
        if not has_cycle:
            _store_schema_cache(cache_key, out, cache, cache_cost)
        return out, has_cycle

    budget.charge(nodes=1, byte_count=16)
    out = {"type": "object"}
    _store_schema_cache(cache_key, out, cache, cache_cost)
    return out, False


def _type_ref_to_json_schema(
    ref: _GqlTypeRef,
    types: dict[str, _GqlTypeDef],
    *,
    is_input: bool,
    depth: int = 0,
    visited: frozenset[str] = frozenset(),
    budget: _SchemaBudget | None = None,
    cache: dict[_TypeCacheKey, dict[str, Any]] | None = None,
    cache_cost: dict[_TypeCacheKey, tuple[int, int]] | None = None,
) -> dict[str, Any]:
    active_budget: _SchemaBudget = budget if budget is not None else _SchemaBudget()
    active_cache: dict[_TypeCacheKey, dict[str, Any]] = (
        cache if cache is not None else {}
    )
    active_cache_cost: dict[_TypeCacheKey, tuple[int, int]] = (
        cache_cost if cache_cost is not None else {}
    )
    schema, _cyclic = _build_type_schema(
        ref,
        types,
        is_input=is_input,
        depth=depth,
        visited=visited,
        budget=active_budget,
        cache=active_cache,
        cache_cost=active_cache_cost,
    )
    return schema


def _build_selection_set(
    ref: _GqlTypeRef,
    types: dict[str, _GqlTypeDef],
    *,
    indent: int = 4,
    depth: int = 0,
    visited: frozenset[str] = frozenset(),
) -> str:
    """为对象返回类型合成紧凑合法的字段选择集（防循环引用与深层展开膨胀）。"""
    named = ref.unwrap_named()
    t_def = types.get(named)
    if t_def is None or t_def.kind in {"SCALAR", "ENUM"}:
        return ""
    if t_def.kind == "UNION":
        return " {\n" + (" " * indent) + "__typename\n" + (" " * max(0, indent - 2)) + "}"
    if depth >= _MAX_SELECTION_DEPTH or named in visited or not t_def.fields:
        return " {\n" + (" " * indent) + "__typename\n" + (" " * max(0, indent - 2)) + "}"

    next_visited = visited | {named}
    lines: list[str] = []
    # 优先挑选无必填参数的标量/枚举字段，其次展开少量对象字段
    scalar_fields: list[_GqlFieldDef] = []
    nested_fields: list[_GqlFieldDef] = []
    for fld in t_def.fields:
        if any(a.type_ref.is_non_null() and a.default_value is None for a in fld.args):
            continue
        f_named = fld.type_ref.unwrap_named()
        f_def = types.get(f_named)
        if f_named in _BUILTIN_SCALAR_SCHEMAS or f_def is None or f_def.kind in {"SCALAR", "ENUM"}:
            scalar_fields.append(fld)
        else:
            nested_fields.append(fld)

    selected = scalar_fields[:_MAX_SELECTION_FIELDS]
    remaining = max(0, _MAX_SELECTION_FIELDS - len(selected))
    if remaining > 0 and depth + 1 < _MAX_SELECTION_DEPTH:
        selected.extend(nested_fields[: min(remaining, 3)])

    pad = " " * indent
    for fld in selected:
        sub = _build_selection_set(
            fld.type_ref,
            types,
            indent=indent + 2,
            depth=depth + 1,
            visited=next_visited,
        )
        lines.append(f"{pad}{fld.name}{sub}")
    if not lines:
        lines.append(f"{pad}__typename")
    closing_pad = " " * max(0, indent - 2)
    return " {\n" + "\n".join(lines) + f"\n{closing_pad}}}"


def _build_default_operation_query(
    op_type: str,
    field_def: _GqlFieldDef,
    types: dict[str, _GqlTypeDef],
) -> str:
    if field_def.args:
        var_decls = ", ".join(
            f"${arg.name}: {arg.type_ref.to_gql_str()}" for arg in field_def.args
        )
        call_args = ", ".join(f"{arg.name}: ${arg.name}" for arg in field_def.args)
        header = f"{op_type} {field_def.name}({var_decls})"
        call = f"{field_def.name}({call_args})"
    else:
        header = f"{op_type} {field_def.name}"
        call = field_def.name
    sel = _build_selection_set(field_def.type_ref, types, indent=4, depth=0)
    return f"{header} {{\n  {call}{sel}\n}}"


def _schema_to_parsed_endpoints(
    schema: _GqlSchema,
    *,
    endpoint_path: str = "/graphql",
) -> list[ParsedEndpoint]:
    clean_path = normalize_graphql_endpoint_path(endpoint_path)
    endpoints: list[ParsedEndpoint] = []
    budget = _SchemaBudget()
    type_cache: dict[_TypeCacheKey, dict[str, Any]] = {}
    cache_cost: dict[_TypeCacheKey, tuple[int, int]] = {}

    root_specs: list[tuple[str, str | None]] = [
        ("query", schema.query_type),
        ("mutation", schema.mutation_type),
    ]
    for op_type, root_name in root_specs:
        if not root_name:
            continue
        root_def = schema.types.get(root_name)
        if root_def is None or not root_def.fields:
            continue
        for fld in root_def.fields:
            if len(endpoints) >= _MAX_GRAPHQL_OPERATIONS:
                raise GraphQLParseError(
                    f"GraphQL schema exceeds max operation count ({_MAX_GRAPHQL_OPERATIONS})"
                )
            if any(ch == "\x00" or ord(ch) < 32 for ch in fld.name):
                raise GraphQLParseError(
                    f"Invalid GraphQL field name {fld.name[:64]!r}: "
                    "control characters are not allowed"
                )
            ep_path = f"{clean_path}#{op_type}.{fld.name}"
            if len(ep_path) > _MAX_ENDPOINT_PATH_LEN:
                raise GraphQLParseError(
                    "GraphQL endpoint path exceeds maximum length "
                    f"({_MAX_ENDPOINT_PATH_LEN})"
                )
            var_props: dict[str, Any] = {}
            var_required: list[str] = []
            args_meta: dict[str, Any] = {}
            for arg in fld.args:
                arg_schema = _type_ref_to_json_schema(
                    arg.type_ref,
                    schema.types,
                    is_input=True,
                    depth=0,
                    budget=budget,
                    cache=type_cache,
                    cache_cost=cache_cost,
                )
                if arg.description:
                    arg_schema = {**arg_schema, "description": arg.description}
                var_props[arg.name] = arg_schema
                is_req = arg.type_ref.is_non_null() and arg.default_value is None
                if is_req:
                    var_required.append(arg.name)
                args_meta[arg.name] = {
                    "graphql_type": arg.type_ref.to_gql_str(),
                    "required": is_req,
                    "schema": arg_schema,
                }

            variables_schema: dict[str, Any] = {
                "type": "object",
                "properties": var_props,
            }
            if var_required:
                variables_schema["required"] = var_required

            default_query = _build_default_operation_query(op_type, fld, schema.types)
            body_required = ["query", "variables"] if var_required else ["query"]
            request_schema: dict[str, Any] = {
                "protocol": "graphql",
                "graphql": {
                    "endpoint_path": clean_path,
                    "operation_type": op_type,
                    "operation_name": fld.name,
                    "field_name": fld.name,
                    "default_query": default_query,
                    "arguments": args_meta,
                },
                "body": {
                    "required": True,
                    "content_type": "application/json",
                    "schema": {
                        "type": "object",
                        "required": body_required,
                        "properties": {
                            "query": {"type": "string", "default": default_query},
                            "operationName": {"type": "string", "default": fld.name},
                            "variables": variables_schema,
                        },
                    },
                },
            }

            return_schema = _type_ref_to_json_schema(
                fld.type_ref,
                schema.types,
                is_input=False,
                depth=0,
                budget=budget,
                cache=type_cache,
                cache_cost=cache_cost,
            )
            envelope_schema: dict[str, Any] = {
                "type": "object",
                "properties": {
                    "data": {
                        "type": "object",
                        "properties": {fld.name: return_schema},
                    },
                    "errors": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "message": {"type": "string"},
                                "path": {"type": "array"},
                                "extensions": {"type": "object"},
                            },
                        },
                    },
                },
            }
            response_schema: dict[str, Any] = {
                "status_code": "200",
                "content_type": "application/json",
                "schema": envelope_schema,
                "responses": {
                    "200": {
                        "content_type": "application/json",
                        "schema": envelope_schema,
                    }
                },
            }

            serialized_payload = json.dumps(
                {"request_schema": request_schema, "response_schema": response_schema},
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )
            budget.charge(
                nodes=1,
                byte_count=len(serialized_payload.encode("utf-8")),
            )

            summary = f"GraphQL {op_type.capitalize()} {fld.name}"
            if fld.description:
                first_line = fld.description.splitlines()[0].strip()
                if first_line:
                    summary = f"{summary} - {first_line}"
            summary = _strip_control_chars(summary)[:_MAX_ENDPOINT_SUMMARY_LEN]
            endpoints.append(
                ParsedEndpoint(
                    method="POST",
                    path=ep_path,
                    summary=summary,
                    description=fld.description,
                    tags=["graphql", op_type],
                    request_schema=request_schema,
                    response_schema=response_schema,
                    is_spec_deprecated=fld.is_deprecated,
                    contract_version="graphql",
                    contract_hash=compute_contract_hash(request_schema, response_schema),
                )
            )

    if not endpoints:
        raise GraphQLParseError(
            "No Query or Mutation operations found in GraphQL schema "
            "(Subscriptions are intentionally unsupported)"
        )
    return endpoints


def _validate_introspection_document(document: Any) -> None:
    """显式栈预算遍历：拦截绕过字节限额的超深或超大 Introspection dict。"""
    stack: list[tuple[Any, int]] = [(document, 0)]
    discovered = 1
    string_bytes = 0

    def _account_string(text: str) -> None:
        nonlocal string_bytes
        if len(text) > _MAX_GRAPHQL_BYTES - string_bytes:
            raise GraphQLParseError(
                f"GraphQL schema exceeds maximum size of {_MAX_GRAPHQL_BYTES} bytes"
            )
        string_bytes += len(text.encode("utf-8", errors="ignore"))
        if string_bytes > _MAX_GRAPHQL_BYTES:
            raise GraphQLParseError(
                f"GraphQL schema exceeds maximum size of {_MAX_GRAPHQL_BYTES} bytes"
            )

    while stack:
        value, depth = stack.pop()
        if isinstance(value, str):
            _account_string(value)
            continue
        if isinstance(value, dict):
            if depth >= _MAX_INTROSPECTION_DEPTH:
                raise GraphQLParseError(
                    "GraphQL Introspection JSON nesting depth exceeds limit "
                    f"({_MAX_INTROSPECTION_DEPTH})"
                )
            if discovered + len(value) > _MAX_INTROSPECTION_NODES:
                raise GraphQLParseError(
                    "GraphQL Introspection document exceeds node budget "
                    f"({_MAX_INTROSPECTION_NODES})"
                )
            discovered += len(value)
            for key, child in value.items():
                if isinstance(key, str):
                    _account_string(key)
                stack.append((child, depth + 1))
            continue
        if isinstance(value, list):
            if depth >= _MAX_INTROSPECTION_DEPTH:
                raise GraphQLParseError(
                    "GraphQL Introspection JSON nesting depth exceeds limit "
                    f"({_MAX_INTROSPECTION_DEPTH})"
                )
            if discovered + len(value) > _MAX_INTROSPECTION_NODES:
                raise GraphQLParseError(
                    "GraphQL Introspection document exceeds node budget "
                    f"({_MAX_INTROSPECTION_NODES})"
                )
            discovered += len(value)
            for item in value:
                stack.append((item, depth + 1))


def parse_graphql_introspection_dict(
    document: dict[str, Any],
    *,
    endpoint_path: str = "/graphql",
) -> list[ParsedEndpoint]:
    """解析标准 GraphQL Introspection JSON 对象为标准化 ParsedEndpoint 列表。"""
    if not isinstance(document, dict):
        raise GraphQLParseError("GraphQL Introspection document must be a JSON object")
    _validate_introspection_document(document)
    schema = _parse_introspection_schema(document)
    return _schema_to_parsed_endpoints(schema, endpoint_path=endpoint_path)


def parse_graphql_sdl(
    sdl_text: str,
    *,
    endpoint_path: str = "/graphql",
) -> list[ParsedEndpoint]:
    """解析常见 GraphQL SDL 文本为标准化 ParsedEndpoint 列表。"""
    if not isinstance(sdl_text, str) or not sdl_text.strip():
        raise GraphQLParseError("GraphQL SDL content is empty")
    if len(sdl_text.encode("utf-8")) > _MAX_GRAPHQL_BYTES:
        raise GraphQLParseError(
            f"GraphQL schema exceeds maximum size of {_MAX_GRAPHQL_BYTES} bytes"
        )
    tokens = _tokenize_sdl(sdl_text)
    schema = _SdlParser(tokens).parse()
    return _schema_to_parsed_endpoints(schema, endpoint_path=endpoint_path)


def parse_graphql_text(
    raw_text: str,
    *,
    endpoint_path: str = "/graphql",
) -> list[ParsedEndpoint]:
    """自动识别 GraphQL Introspection JSON 或 SDL 文本并解析为 ParsedEndpoint 列表。"""
    if not isinstance(raw_text, str) or not raw_text.strip():
        raise GraphQLParseError("GraphQL schema content is empty")
    if len(raw_text.encode("utf-8")) > _MAX_GRAPHQL_BYTES:
        raise GraphQLParseError(
            f"GraphQL schema exceeds maximum size of {_MAX_GRAPHQL_BYTES} bytes"
        )
    stripped = raw_text.lstrip()
    if stripped.startswith("{"):
        try:
            doc = bounded_json_loads(
                stripped,
                max_depth=64,
                max_bytes=_MAX_GRAPHQL_BYTES,
            )
        except (JsonDepthLimitError, ValueError, RecursionError) as exc:
            raise GraphQLParseError(
                f"Invalid GraphQL Introspection JSON: {exc}"
            ) from exc
        if not isinstance(doc, dict):
            raise GraphQLParseError("GraphQL Introspection JSON root must be an object")
        return parse_graphql_introspection_dict(doc, endpoint_path=endpoint_path)
    return parse_graphql_sdl(raw_text, endpoint_path=endpoint_path)


def parse_graphql_bytes(
    raw_bytes: bytes,
    *,
    endpoint_path: str = "/graphql",
) -> list[ParsedEndpoint]:
    """从原始 UTF-8 字节流解析 GraphQL Introspection JSON 或 SDL 契约。"""
    if not raw_bytes or not raw_bytes.strip():
        raise GraphQLParseError("Uploaded GraphQL schema file is empty")
    if len(raw_bytes) > _MAX_GRAPHQL_BYTES:
        raise GraphQLParseError(
            f"GraphQL schema exceeds maximum size of {_MAX_GRAPHQL_BYTES} bytes"
        )
    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise GraphQLParseError("GraphQL schema file must be valid UTF-8 text") from exc
    return parse_graphql_text(text, endpoint_path=endpoint_path)
