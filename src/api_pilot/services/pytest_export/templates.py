"""导出 ZIP 内置的独立可执行模板代码常量（hooks / helpers / conftest）。

这些常量会被直接写入导出 ZIP 并在 `ast.parse` 语法门禁中校验，
因此必须保持与导出契约完全一致，禁止改写其中的任何字符。
"""

from __future__ import annotations

_HOOKS_PY = '''"""用户自定义本地扩展钩子（代码逃生舱）。

ApiPilot 平台本身严格保持零 eval/exec 与纯数据驱动安全边界；
导出独立 pytest + httpx 工程后，您可在此文件自由编写私有加密/国密硬件签名/本地造数逻辑，
无需修改 test_suite.py 或 helpers.py。
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import httpx


def register_custom_functions() -> dict[str, Callable[..., str]]:
    """注册自定义模板动态函数，供 {{$my_func(arg1, arg2)}} 语法在本地包中调用。

    示例:
        return {
            "my_sign": lambda secret, payload: ...,
        }
    """
    return {}


def before_case(
    case_def: dict[str, Any],
    ctx: dict[str, Any],
    config: dict[str, Any],
) -> None:
    """每条用例执行 pre_vars 与发包前调用，可向 ctx 注入自定义动态变量。"""
    _ = (case_def, ctx, config)


def before_request(
    request_kwargs: dict[str, Any],
    case_def: dict[str, Any],
    ctx: dict[str, Any],
) -> None:
    """最终发送 HTTP 请求前调用，可直接修改 request_kwargs（如加密 body 或追加签名头）。"""
    _ = (request_kwargs, case_def, ctx)


def after_response(
    response: httpx.Response,
    case_def: dict[str, Any],
    ctx: dict[str, Any],
) -> None:
    """收到响应后、执行断言前调用，可用于解密响应或记录审计信息。"""
    _ = (response, case_def, ctx)
'''

_HELPERS_PY = '''"""自包含 HTTP 测试执行辅助库（零平台依赖，自动挂载 hooks.py 扩展钩子）。"""

from __future__ import annotations

import ast
import base64
import hashlib
import hmac
import json
import math
import os
import random
import re
import string
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, NamedTuple
from urllib.parse import (
    parse_qsl,
    quote,
    unquote,
    urlencode,
    urljoin,
    urlsplit,
    urlunsplit,
)

import httpx
from jsonpath_ng.ext import parse as jsonpath_parse

try:
    import hooks as _user_hooks
except ImportError:
    _user_hooks = None  # type: ignore[assignment]

_FUNC_RE = re.compile(r"^\\$([a-zA-Z_][a-zA-Z0-9_]*)(?:\\((.*)\\))?$", re.DOTALL)
_MAX_HELPER_TIMEOUT_SECONDS = 10.0
_MAX_HELPER_RESPONSE_BYTES = 262_144
_MAX_COMBINED_CASE_HELPER_STEPS = 8
MAX_COMBINED_CASE_HELPER_STEPS = _MAX_COMBINED_CASE_HELPER_STEPS
_MAX_ARG_LEN = 1_048_576
_MAX_CALC_EXPR_LEN = 500
_MAX_CALC_AST_NODES = 64
_MAX_REGEX_EXPRESSION_LEN = 500
_MAX_REGEX_INPUT_CHARS = 65_536
_MAX_STRICT_DEEP_EQUAL_DEPTH = 64
_MAX_MULTIPART_B64_CHARS = 14_000_000
_MAX_JSON_DEPTH = 64
_MAX_SCHEMA_NORMALIZE_DEPTH = 32
_MAX_SCHEMA_DEPTH = 32
_MAX_SCHEMA_NODES = 2000
_IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "PUT", "DELETE"})
_JWT_ALLOWED_ALGS = frozenset(
    {
        "HS256",
        "HS384",
        "HS512",
        "RS256",
        "RS384",
        "RS512",
        "ES256",
        "ES384",
        "ES512",
    }
)
_ALLOWED_STRFTIME_CODES = frozenset("aAwdbBmyYHIpMSfZzjUWcxXGuV")
_ALLOWED_KWARGS: dict[str, frozenset[str]] = {
    "random_str": frozenset({"length"}),
    "random_int": frozenset({"min", "max"}),
    "random_date": frozenset({"fmt"}),
    "date_offset": frozenset({"days", "hours", "fmt"}),
    "hmac_sha1": frozenset({"key", "msg"}),
    "hmac_sha256": frozenset({"key", "msg"}),
    "hmac_sha512": frozenset({"key", "msg"}),
    "hmac_sha256_b64": frozenset({"secret", "message", "key", "msg"}),
    "hmac_sha512_b64": frozenset({"secret", "message", "key", "msg"}),
    "json_dumps": frozenset({"value"}),
    "aes_gcm_encrypt": frozenset({"key", "plaintext"}),
    "aes_gcm_decrypt": frozenset(
        {"key", "nonce_b64", "cipher_b64", "ciphertext", "aad"}
    ),
    "aes_cbc_encrypt": frozenset({"key", "plaintext", "iv"}),
    "aes_cbc_decrypt": frozenset({"key", "ciphertext", "iv", "cipher_b64"}),
    "sm4_cbc_encrypt": frozenset({"key", "plaintext", "iv"}),
    "sm4_cbc_decrypt": frozenset(
        {
            "key",
            "ciphertext",
            "cipher_b64",
            "iv",
            "key_hex",
            "iv_hex",
            "cipher_hex",
        }
    ),
    "rsa_oaep_encrypt": frozenset({"public_key_pem", "plaintext"}),
    "rsa_pss_sign": frozenset({"private_key_pem", "message"}),
    "rsa_pkcs1_sign": frozenset({"private_key_pem", "message"}),
    "jwt_sign": frozenset({"payload_json", "secret_or_key", "alg"}),
    "json_get": frozenset({"json_str", "path", "default"}),
    "substr": frozenset({"text", "start", "end"}),
}
_SUPPORTED_DYNAMIC_FUNCTIONS = frozenset(
    {
        "calc",
        "canonical_query",
        "canonical_json",
        "random_phone",
        "random_email",
        "random_str",
        "timestamp",
        "timestamp_ms",
        "uuid",
        "random_int",
        "random_date",
        "date_offset",
        "md5",
        "sha256",
        "sm3",
        "hmac_sha1",
        "hmac_sha256",
        "hmac_sha512",
        "hmac_sha256_b64",
        "hmac_sha512_b64",
        "url_encode",
        "url_decode",
        "base64_encode",
        "base64_decode",
        "b64_decode",
        "b64_encode",
        "json_dumps",
        "regex_extract",
        "aes_gcm_encrypt",
        "aes_gcm_decrypt",
        "aes_cbc_encrypt",
        "aes_cbc_decrypt",
        "sm4_cbc_encrypt",
        "sm4_cbc_decrypt",
        "rsa_oaep_encrypt",
        "rsa_pss_sign",
        "rsa_pkcs1_sign",
        "jwt_sign",
        "json_get",
        "join",
        "lower",
        "upper",
        "substr",
        "hex_to_base64",
    }
)
SUPPORTED_DYNAMIC_FUNCTIONS = _SUPPORTED_DYNAMIC_FUNCTIONS


def _split_func_args(raw: str) -> list[str]:
    text = raw.strip()
    if not text:
        return []
    out: list[str] = []
    buf: list[str] = []
    quote_char: str | None = None
    escaped = False
    brace_depth = 0
    bracket_depth = 0
    for ch in text:
        nested = brace_depth > 0 or bracket_depth > 0
        if escaped:
            if nested:
                buf.append("\\\\")
                buf.append(ch)
            elif ch == "n":
                buf.append("\\n")
            elif ch == "r":
                buf.append("\\r")
            elif ch == "t":
                buf.append("\\t")
            elif ch in {"\\\\", "'", '"'}:
                buf.append(ch)
            else:
                buf.append("\\\\")
                buf.append(ch)
            escaped = False
            continue
        if ch == "\\\\" and quote_char is not None:
            escaped = True
            continue
        if quote_char is not None:
            if ch == quote_char:
                quote_char = None
                if nested:
                    buf.append(ch)
            else:
                buf.append(ch)
            continue
        if ch in {"'", '"'}:
            quote_char = ch
            if nested:
                buf.append(ch)
            continue
        if ch == "{":
            brace_depth += 1
            buf.append(ch)
            continue
        if ch == "}":
            if brace_depth > 0:
                brace_depth -= 1
            buf.append(ch)
            continue
        if ch == "[":
            bracket_depth += 1
            buf.append(ch)
            continue
        if ch == "]":
            if bracket_depth > 0:
                bracket_depth -= 1
            buf.append(ch)
            continue
        if ch == "," and not nested:
            out.append("".join(buf).strip())
            buf = []
            continue
        buf.append(ch)
    out.append("".join(buf).strip())
    return out


def _split_args(
    raw: str,
    *,
    allowed_kwargs: frozenset[str] = frozenset(),
) -> tuple[list[str], dict[str, str]]:
    text = raw.strip()
    if not text:
        return [], {}

    tokens: list[tuple[str, bool]] = []
    buf: list[str] = []
    quote_char: str | None = None
    escaped = False
    seen_eq = False
    key_quoted = False
    brace_depth = 0
    bracket_depth = 0

    for ch in text:
        nested = brace_depth > 0 or bracket_depth > 0
        if escaped:
            if nested:
                buf.append("\\\\")
                buf.append(ch)
            elif ch == "n":
                buf.append("\\n")
            elif ch == "r":
                buf.append("\\r")
            elif ch == "t":
                buf.append("\\t")
            elif ch in {"\\\\", "'", '"'}:
                buf.append(ch)
            else:
                buf.append("\\\\")
                buf.append(ch)
            escaped = False
            continue
        if ch == "\\\\" and quote_char is not None:
            escaped = True
            continue
        if quote_char is not None:
            if ch == quote_char:
                quote_char = None
                if nested:
                    buf.append(ch)
            else:
                buf.append(ch)
            continue
        if ch in {"'", '"'}:
            quote_char = ch
            if nested:
                buf.append(ch)
            elif not seen_eq:
                key_quoted = True
            continue
        if ch == "{":
            brace_depth += 1
            buf.append(ch)
            continue
        if ch == "}":
            if brace_depth > 0:
                brace_depth -= 1
            buf.append(ch)
            continue
        if ch == "[":
            bracket_depth += 1
            buf.append(ch)
            continue
        if ch == "]":
            if bracket_depth > 0:
                bracket_depth -= 1
            buf.append(ch)
            continue
        if ch == "=" and not seen_eq and not nested:
            seen_eq = True
            buf.append(ch)
            continue
        if ch == "," and not nested:
            tokens.append(("".join(buf).strip(), key_quoted))
            buf = []
            seen_eq = False
            key_quoted = False
            continue
        buf.append(ch)

    if quote_char is not None:
        raise ValueError("Unterminated string literal in function arguments")
    if brace_depth != 0 or bracket_depth != 0:
        raise ValueError("Unbalanced braces or brackets in function arguments")
    tokens.append(("".join(buf).strip(), key_quoted))

    pos_args: list[str] = []
    kw_args: dict[str, str] = {}
    for tok, tok_key_quoted in tokens:
        if not tok_key_quoted and allowed_kwargs and "=" in tok:
            key, val = tok.split("=", 1)
            k_clean = key.strip()
            if k_clean in allowed_kwargs:
                kw_args[k_clean] = val.strip()
                continue
        pos_args.append(tok)
    return pos_args, kw_args


def _quantifier_bounds(pattern: str, idx: int) -> tuple[int, bool, int, int | None] | None:
    if idx >= len(pattern):
        return None
    ch = pattern[idx]
    if ch == "+":
        extra = 1 if idx + 1 < len(pattern) and pattern[idx + 1] in {"?", "+"} else 0
        return 1 + extra, True, 1, None
    if ch == "*":
        extra = 1 if idx + 1 < len(pattern) and pattern[idx + 1] in {"?", "+"} else 0
        return 1 + extra, True, 0, None
    if ch == "?":
        extra = 1 if idx + 1 < len(pattern) and pattern[idx + 1] in {"?", "+"} else 0
        return 1 + extra, False, 0, 1
    if ch == "{":
        close = pattern.find("}", idx + 1)
        if close != -1:
            body = pattern[idx + 1 : close]
            if body and all(c.isdigit() or c == "," for c in body):
                is_unbounded = False
                min_repeat = 0
                max_repeat: int | None = 1
                if "," in body:
                    min_part, max_part = body.split(",", 1)
                    if min_part.isdigit():
                        min_repeat = int(min_part)
                    if min_part.isdigit() and max_part == "":
                        is_unbounded = True
                        max_repeat = None
                    elif max_part.isdigit():
                        max_repeat = int(max_part)
                elif body.isdigit():
                    min_repeat = int(body)
                    max_repeat = int(body)
                extra = 1 if close + 1 < len(pattern) and pattern[close + 1] in {"?", "+"} else 0
                return (close - idx + 1) + extra, is_unbounded, min_repeat, max_repeat
    return None


_ASCII_ORDINALS = frozenset(range(128))
_DIGIT_ORDS = frozenset(range(ord("0"), ord("9") + 1))
_UPPER_ORDS = frozenset(range(ord("A"), ord("Z") + 1))
_LOWER_ORDS = frozenset(range(ord("a"), ord("z") + 1))
_WORD_ORDS = _DIGIT_ORDS | _UPPER_ORDS | _LOWER_ORDS | frozenset({ord("_")})
_SPACE_ORDS = frozenset({9, 10, 11, 12, 13, 32})


class _CharBucket(NamedTuple):
    wildcard: bool
    ascii_ords: frozenset[int]
    non_ascii: bool
    shorthand: str | None = None


_WILDCARD_BUCKET = _CharBucket(True, frozenset(), False)
_DISJOINT_SHORTHAND_PAIRS = frozenset(
    {
        frozenset({r"\\d", r"\\s"}),
        frozenset({r"\\d", r"\\W"}),
        frozenset({r"\\w", r"\\s"}),
        frozenset({r"\\w", r"\\W"}),
        frozenset({r"\\s", r"\\S"}),
        frozenset({r"\\d", r"\\D"}),
    }
)


def _shorthand_bucket(atom: str) -> _CharBucket:
    if atom == r"\\d":
        return _CharBucket(False, _DIGIT_ORDS, True, atom)
    if atom == r"\\D":
        return _CharBucket(False, _ASCII_ORDINALS - _DIGIT_ORDS, True, atom)
    if atom == r"\\w":
        return _CharBucket(False, _WORD_ORDS, True, atom)
    if atom == r"\\W":
        return _CharBucket(False, _ASCII_ORDINALS - _WORD_ORDS, True, atom)
    if atom == r"\\s":
        return _CharBucket(False, _SPACE_ORDS, True, atom)
    if atom == r"\\S":
        return _CharBucket(False, _ASCII_ORDINALS - _SPACE_ORDS, True, atom)
    return _WILDCARD_BUCKET


def _read_class_element(inner: str, idx: int) -> tuple[str, Any, int] | None:
    ch = inner[idx]
    if ch != "\\\\":
        code = ord(ch)
        if code > 127:
            return None
        return ("char", code, idx + 1)
    if idx + 1 >= len(inner):
        return None
    nxt = inner[idx + 1]
    if nxt in {"d", "D", "w", "W", "s", "S"}:
        return ("set", _shorthand_bucket(f"\\\\{nxt}"), idx + 2)
    simple_escapes = {"n": 10, "r": 13, "t": 9, "f": 12, "v": 11, "0": 0}
    if nxt in simple_escapes:
        return ("char", simple_escapes[nxt], idx + 2)
    if nxt in {"\\\\", "]", "-", "^", "[", "/", "."}:
        return ("char", ord(nxt), idx + 2)
    if nxt == "x" and idx + 3 < len(inner):
        hex_part = inner[idx + 2 : idx + 4]
        if all(c in "0123456789abcdefABCDEF" for c in hex_part):
            val = int(hex_part, 16)
            if val <= 127:
                return ("char", val, idx + 4)
    return None


def _parse_char_class_bucket(raw: str) -> _CharBucket:
    inner = raw[1:-1]
    if not inner:
        return _WILDCARD_BUCKET
    idx = 0
    negated = False
    if inner[0] == "^":
        negated = True
        idx = 1
    if idx >= len(inner):
        return _WILDCARD_BUCKET
    included: set[int] = set()
    non_ascii = False
    while idx < len(inner):
        parsed = _read_class_element(inner, idx)
        if parsed is None:
            return _WILDCARD_BUCKET
        kind, value, next_idx = parsed
        if kind == "set":
            bucket: _CharBucket = value
            included.update(bucket.ascii_ords)
            non_ascii = non_ascii or bucket.non_ascii
            idx = next_idx
            continue
        start_ord = int(value)
        if next_idx < len(inner) and inner[next_idx] == "-":
            if next_idx + 1 < len(inner):
                end_parsed = _read_class_element(inner, next_idx + 1)
                if end_parsed is None:
                    return _WILDCARD_BUCKET
                end_kind, end_value, after_end = end_parsed
                if end_kind != "char":
                    return _WILDCARD_BUCKET
                end_ord = int(end_value)
                if start_ord > end_ord:
                    return _WILDCARD_BUCKET
                included.update(range(start_ord, end_ord + 1))
                idx = after_end
                continue
        included.add(start_ord)
        idx = next_idx
    if negated:
        return _CharBucket(False, _ASCII_ORDINALS - frozenset(included), True)
    return _CharBucket(False, frozenset(included), non_ascii)


def _atom_char_bucket(atom: str) -> _CharBucket:
    if atom == ".":
        return _WILDCARD_BUCKET
    if atom in {r"\\w", r"\\W", r"\\s", r"\\S", r"\\d", r"\\D"}:
        return _shorthand_bucket(atom)
    if atom.startswith("[") and atom.endswith("]"):
        return _parse_char_class_bucket(atom)
    if atom.startswith(r"\\1") or atom.startswith(r"\\2") or atom.startswith(r"\\3"):
        return _WILDCARD_BUCKET
    if len(atom) == 2 and atom.startswith("\\\\"):
        escaped = {"n": 10, "r": 13, "t": 9, "f": 12, "v": 11}.get(atom[1])
        if escaped is not None:
            return _CharBucket(False, frozenset({escaped}), False)
        code = ord(atom[1])
        if code > 127:
            return _WILDCARD_BUCKET
        return _CharBucket(False, frozenset({code}), False)
    if len(atom) == 1:
        code = ord(atom)
        if code > 127:
            return _WILDCARD_BUCKET
        return _CharBucket(False, frozenset({code}), False)
    return _WILDCARD_BUCKET


def _buckets_can_overlap(b1: _CharBucket, b2: _CharBucket) -> bool:
    if b1.wildcard or b2.wildcard:
        return True
    if (
        b1.shorthand is not None
        and b2.shorthand is not None
        and frozenset({b1.shorthand, b2.shorthand}) in _DISJOINT_SHORTHAND_PAIRS
    ):
        return False
    if b1.ascii_ords & b2.ascii_ords:
        return True
    return bool(b1.non_ascii and b2.non_ascii)


def _matches_prev_unbounded(prev_bucket: _CharBucket | None, bucket: _CharBucket) -> bool:
    return prev_bucket is not None and _buckets_can_overlap(prev_bucket, bucket)


def _record_frame_atom(stack: list[dict[str, Any]], bucket: _CharBucket) -> None:
    if not stack:
        return
    frame = stack[-1]
    if frame["first_bucket"] is None:
        frame["first_bucket"] = bucket
    frame["last_bucket"] = bucket


def _is_unsafe_regex_pattern(pattern: str) -> bool:
    stack: list[dict[str, Any]] = []
    in_char_class = False
    class_start = -1
    prev_unbounded_bucket: _CharBucket | None = None
    i = 0
    n = len(pattern)

    while i < n:
        ch = pattern[i]
        if in_char_class:
            if ch == "\\\\" and i + 1 < n:
                i += 2
                continue
            if ch == "]":
                in_char_class = False
                atom_tok = pattern[class_start : i + 1]
                bucket = _atom_char_bucket(atom_tok)
                _record_frame_atom(stack, bucket)
                q = _quantifier_bounds(pattern, i + 1)
                if q is not None:
                    q_len, unbounded, min_repeat, max_repeat = q
                    if stack:
                        if unbounded:
                            stack[-1]["has_unbounded"] = True
                        stack[-1]["has_quantifier"] = True
                        if unbounded or max_repeat is None or min_repeat != max_repeat:
                            stack[-1]["has_variable_quantifier"] = True
                        if max_repeat is None or max_repeat >= 2:
                            stack[-1]["has_multi_quantifier"] = True
                    if unbounded:
                        if _matches_prev_unbounded(prev_unbounded_bucket, bucket):
                            return True
                        prev_unbounded_bucket = bucket
                    else:
                        prev_unbounded_bucket = None
                    i += 1 + q_len
                    continue
                prev_unbounded_bucket = None
            i += 1
            continue

        if ch == "[":
            in_char_class = True
            class_start = i
            i += 1
            continue

        if ch == "(":
            if pattern[i : i + 4] == "(?P=":
                prev_unbounded_bucket = None
                close = pattern.find(")", i + 4)
                if close != -1:
                    q = _quantifier_bounds(pattern, close + 1)
                    if q is not None and (q[1] or (q[3] is not None and q[3] >= 2)):
                        return True
                    if stack:
                        stack[-1]["has_backref"] = True
                    i = close + 1 + (q[0] if q is not None else 0)
                    continue
            stack.append(
                {
                    "has_quantifier": False,
                    "has_variable_quantifier": False,
                    "has_multi_quantifier": False,
                    "has_unbounded": False,
                    "has_alt": False,
                    "has_backref": False,
                    "nested_repeat_product": 1,
                    "outer_prev_bucket": prev_unbounded_bucket,
                    "branch_trailing": [],
                    "first_bucket": None,
                    "last_bucket": None,
                }
            )
            if i + 1 < n and pattern[i + 1] == "?":
                if pattern[i : i + 3] in {"(?:", "(?=", "(?!"}:
                    i += 3
                    continue
                if pattern[i : i + 4] in {"(?<=", "(?<!"}:
                    i += 4
                    continue
                if pattern[i : i + 4] == "(?P<":
                    gt = pattern.find(">", i + 4)
                    if gt != -1:
                        i = gt + 1
                        continue
            i += 1
            continue

        if ch == ")":
            if stack:
                frame = stack.pop()
                q = _quantifier_bounds(pattern, i + 1)
                is_unbounded = q is not None and q[1]
                min_repeat = q[2] if q is not None else 1
                max_repeat = q[3] if q is not None else 1
                is_group_variable = is_unbounded or (min_repeat != max_repeat)
                is_multi_bounded = q is not None and not is_unbounded and (
                    max_repeat is None or max_repeat >= 2
                )
                outer_prev = frame["outer_prev_bucket"]
                group_product = (
                    frame["nested_repeat_product"] * max_repeat
                    if (is_multi_bounded and max_repeat is not None)
                    else frame["nested_repeat_product"]
                )
                if is_unbounded and (
                    frame["has_unbounded"]
                    or frame["has_quantifier"]
                    or frame["has_alt"]
                    or frame["has_backref"]
                ):
                    return True
                if is_multi_bounded and (
                    frame["has_unbounded"]
                    or frame["has_backref"]
                    or (
                        max_repeat is not None
                        and max_repeat >= 5
                        and (
                            frame["has_variable_quantifier"]
                            or frame["has_multi_quantifier"]
                            or frame["has_alt"]
                        )
                    )
                    or (frame["nested_repeat_product"] >= 2 and group_product >= 8)
                ):
                    return True
                if stack:
                    stack[-1]["has_unbounded"] = (
                        stack[-1]["has_unbounded"] or frame["has_unbounded"] or is_unbounded
                    )
                    stack[-1]["has_quantifier"] = (
                        stack[-1]["has_quantifier"] or frame["has_quantifier"] or (q is not None)
                    )
                    stack[-1]["has_variable_quantifier"] = (
                        stack[-1]["has_variable_quantifier"]
                        or frame["has_variable_quantifier"]
                        or is_group_variable
                    )
                    stack[-1]["has_multi_quantifier"] = (
                        stack[-1]["has_multi_quantifier"]
                        or frame["has_multi_quantifier"]
                        or is_unbounded
                        or is_multi_bounded
                    )
                    stack[-1]["has_alt"] = stack[-1]["has_alt"] or frame["has_alt"]
                    stack[-1]["has_backref"] = stack[-1]["has_backref"] or frame["has_backref"]
                    if is_multi_bounded and (
                        frame["has_variable_quantifier"]
                        or frame["has_multi_quantifier"]
                        or frame["has_alt"]
                        or frame["nested_repeat_product"] >= 2
                        or is_group_variable
                    ):
                        stack[-1]["nested_repeat_product"] = max(
                            stack[-1]["nested_repeat_product"], group_product
                        )
                    else:
                        stack[-1]["nested_repeat_product"] = max(
                            stack[-1]["nested_repeat_product"], frame["nested_repeat_product"]
                        )
                    if frame["first_bucket"] is not None:
                        if stack[-1]["first_bucket"] is None:
                            stack[-1]["first_bucket"] = frame["first_bucket"]
                        if frame["last_bucket"] is not None:
                            stack[-1]["last_bucket"] = frame["last_bucket"]
                outcomes = [*frame["branch_trailing"], prev_unbounded_bucket]
                distinct = {bucket for bucket in outcomes if bucket is not None}
                if not distinct:
                    group_trailing: _CharBucket | None = None
                elif len(distinct) == 1:
                    group_trailing = next(iter(distinct))
                else:
                    group_trailing = _WILDCARD_BUCKET
                if is_unbounded:
                    leading_bucket = frame["first_bucket"]
                    if (
                        leading_bucket is not None
                        and outer_prev is not None
                        and _buckets_can_overlap(outer_prev, leading_bucket)
                    ):
                        return True
                    if frame["last_bucket"] is not None:
                        group_trailing = frame["last_bucket"]
                if q is not None and min_repeat == 0 and outer_prev is not None:
                    if group_trailing is None:
                        group_trailing = outer_prev
                    elif group_trailing != outer_prev:
                        group_trailing = _WILDCARD_BUCKET
                prev_unbounded_bucket = group_trailing
                i += 1 + (q[0] if q is not None else 0)
                continue
            prev_unbounded_bucket = None
            i += 1
            continue

        if ch == "|":
            if stack:
                stack[-1]["branch_trailing"].append(prev_unbounded_bucket)
                stack[-1]["has_alt"] = True
                prev_unbounded_bucket = stack[-1]["outer_prev_bucket"]
            else:
                prev_unbounded_bucket = None
            i += 1
            continue

        if ch in {"^", "$"}:
            prev_unbounded_bucket = None
            i += 1
            continue

        if ch == "\\\\" and i + 1 < n:
            next_ch = pattern[i + 1]
            atom_tok = pattern[i : i + 2]
            is_backref = next_ch.isdigit() and next_ch != "0"
            if is_backref and stack:
                stack[-1]["has_backref"] = True
            bucket = _atom_char_bucket(atom_tok)
            _record_frame_atom(stack, bucket)
            q = _quantifier_bounds(pattern, i + 2)
            if q is not None:
                q_len, unbounded, min_repeat, max_repeat = q
                if is_backref and (unbounded or (max_repeat is not None and max_repeat >= 2)):
                    return True
                if stack:
                    if unbounded:
                        stack[-1]["has_unbounded"] = True
                    stack[-1]["has_quantifier"] = True
                    if unbounded or max_repeat is None or min_repeat != max_repeat:
                        stack[-1]["has_variable_quantifier"] = True
                    if max_repeat is None or max_repeat >= 2:
                        stack[-1]["has_multi_quantifier"] = True
                if unbounded:
                    if _matches_prev_unbounded(prev_unbounded_bucket, bucket):
                        return True
                    prev_unbounded_bucket = bucket
                else:
                    prev_unbounded_bucket = None
                i += 2 + q_len
                continue
            prev_unbounded_bucket = None
            i += 2
            continue

        atom_tok = ch
        bucket = _atom_char_bucket(atom_tok)
        _record_frame_atom(stack, bucket)
        q = _quantifier_bounds(pattern, i + 1)
        if q is not None:
            q_len, unbounded, min_repeat, max_repeat = q
            if stack:
                if unbounded:
                    stack[-1]["has_unbounded"] = True
                stack[-1]["has_quantifier"] = True
                if unbounded or max_repeat is None or min_repeat != max_repeat:
                    stack[-1]["has_variable_quantifier"] = True
                if max_repeat is None or max_repeat >= 2:
                    stack[-1]["has_multi_quantifier"] = True
            if unbounded:
                if _matches_prev_unbounded(prev_unbounded_bucket, bucket):
                    return True
                prev_unbounded_bucket = bucket
            else:
                prev_unbounded_bucket = None
            i += 1 + q_len
            continue

        prev_unbounded_bucket = None
        i += 1

    return False


def _canonicalize_obj(val: Any) -> Any:
    if isinstance(val, dict):
        return {
            str(k): _canonicalize_obj(v)
            for k, v in sorted(val.items(), key=lambda i: str(i[0]))
        }
    if isinstance(val, list):
        return [_canonicalize_obj(item) for item in val]
    return val


def _safe_json_loads(raw: str) -> Any:
    try:
        loaded = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise ValueError("invalid JSON input") from exc
    stack: list[tuple[Any, int]] = [(loaded, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > _MAX_JSON_DEPTH:
            raise ValueError("JSON nesting depth exceeds maximum limit")
        if isinstance(node, dict):
            for child in node.values():
                if isinstance(child, (dict, list)):
                    stack.append((child, depth + 1))
        elif isinstance(node, list):
            for child in node:
                if isinstance(child, (dict, list)):
                    stack.append((child, depth + 1))
    return loaded


def _check_len(raw: str, name: str) -> str:
    if len(raw) > _MAX_ARG_LEN:
        raise ValueError(f"Argument '{name}' exceeds maximum length {_MAX_ARG_LEN}")
    return raw


def _parse_int_arg(
    raw: str, name: str, lo: int = -10**9, hi: int = 10**9
) -> int:
    try:
        val = int(raw.strip())
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Argument '{name}' must be an integer") from exc
    if val < lo or val > hi:
        raise ValueError(f"Argument '{name}' out of allowed range [{lo}, {hi}]")
    return val


def _pair_args(
    pos: list[str],
    kw: dict[str, str],
    k1: str,
    k2: str,
    func_name: str,
) -> tuple[str, str]:
    if len(pos) == 2 and not kw:
        return pos[0], pos[1]
    if not pos and k1 in kw and k2 in kw and len(kw) == 2:
        return kw[k1], kw[k2]
    raise ValueError(f"${func_name} requires ({k1}, {k2})")


def _cbc_args(
    pos: list[str],
    kw: dict[str, str],
    data_kw: str,
    func_name: str,
) -> tuple[str, str, str | None]:
    if len(pos) == 2 and not kw:
        return pos[0], pos[1], None
    if len(pos) == 3 and not kw:
        return pos[0], pos[1], pos[2]
    if not pos and "key" in kw and data_kw in kw:
        return kw["key"], kw[data_kw], kw.get("iv")
    raise ValueError(f"${func_name} requires (key, {data_kw}[, iv])")


def _validate_strftime_format(fmt: str, func_name: str) -> None:
    i = 0
    length = len(fmt)
    while i < length:
        if fmt[i] != "%":
            i += 1
            continue
        if i + 1 >= length:
            raise ValueError(f"${func_name} invalid format: trailing '%'")
        nxt = fmt[i + 1]
        if nxt == "%":
            i += 2
            continue
        if nxt == ":" and i + 2 < length and fmt[i + 2] == "z":
            i += 3
            continue
        if nxt not in _ALLOWED_STRFTIME_CODES:
            raise ValueError(f"${func_name} invalid format: unsupported directive")
        i += 2


_SAFE_CALC_BINOPS = {
    ast.Add: lambda a, b: a + b,
    ast.Sub: lambda a, b: a - b,
    ast.Mult: lambda a, b: a * b,
    ast.Div: lambda a, b: a / b,
    ast.FloorDiv: lambda a, b: a // b,
    ast.Mod: lambda a, b: a % b,
}


def _eval_calc(expr: str) -> str:
    clean = expr.strip()
    if not clean:
        raise ValueError("$calc requires a non-empty arithmetic expression")
    if len(clean) > _MAX_CALC_EXPR_LEN:
        raise ValueError(
            f"$calc expression exceeds max length ({_MAX_CALC_EXPR_LEN})"
        )
    try:
        tree = ast.parse(clean, mode="eval")
    except SyntaxError as exc:
        raise ValueError("$calc invalid arithmetic syntax") from exc

    node_count = sum(1 for _ in ast.walk(tree))
    if node_count > _MAX_CALC_AST_NODES:
        raise ValueError(
            f"$calc expression exceeds max AST nodes ({_MAX_CALC_AST_NODES})"
        )

    def _visit(node: ast.AST) -> int | float:
        if isinstance(node, ast.Expression):
            return _visit(node.body)
        if isinstance(node, ast.Constant):
            if isinstance(node.value, bool) or not isinstance(node.value, (int, float)):
                raise ValueError("$calc only supports numeric literals")
            if isinstance(node.value, float) and not math.isfinite(node.value):
                raise ValueError("$calc numeric literal must be finite")
            return node.value
        if isinstance(node, ast.UnaryOp):
            operand = _visit(node.operand)
            if isinstance(node.op, ast.UAdd):
                return +operand
            if isinstance(node.op, ast.USub):
                return -operand
            raise ValueError("$calc unsupported unary operator")
        if isinstance(node, ast.BinOp):
            op_fn = _SAFE_CALC_BINOPS.get(type(node.op))
            if op_fn is None:
                raise ValueError(
                    f"$calc unsupported operator: {type(node.op).__name__}"
                )
            left = _visit(node.left)
            right = _visit(node.right)
            try:
                res = op_fn(left, right)
            except ZeroDivisionError as exc:
                raise ValueError("$calc division by zero") from exc
            except OverflowError as exc:
                raise ValueError("$calc numeric overflow") from exc
            if isinstance(res, float) and not math.isfinite(res):
                raise ValueError("$calc result is not finite")
            return int(res) if isinstance(res, int) and not isinstance(res, bool) else float(res)
        if isinstance(node, ast.Call):
            if (
                not isinstance(node.func, ast.Name)
                or node.func.id != "round"
                or node.keywords
                or not (1 <= len(node.args) <= 2)
            ):
                raise ValueError("$calc only allows round(x[, ndigits]) calls")
            val = _visit(node.args[0])
            if len(node.args) == 1:
                return int(round(val))
            digits = _visit(node.args[1])
            if isinstance(digits, float) and not digits.is_integer():
                raise ValueError("$calc round ndigits must be an integer")
            ndigits = int(digits)
            if ndigits < -10 or ndigits > 12:
                raise ValueError("$calc round ndigits out of range [-10, 12]")
            return round(val, ndigits)
        raise ValueError(f"$calc disallowed AST node: {type(node).__name__}")

    result = _visit(tree)
    if isinstance(result, int) and not isinstance(result, bool):
        try:
            return str(result)
        except ValueError as exc:
            raise ValueError("$calc integer formatting failed") from exc
    cleaned = round(float(result), 10)
    if cleaned == 0:
        return "0"
    if cleaned.is_integer():
        return str(int(cleaned))
    return f"{cleaned:.10f}".rstrip("0").rstrip(".")


def _decode_symmetric_key(
    raw_key: str,
    *,
    allowed_sizes: set[int],
    func_name: str,
    allow_hex: bool = False,
) -> bytes:
    _check_len(raw_key, "key")
    cleaned = raw_key.strip()
    if allow_hex and len(cleaned) % 2 == 0 and cleaned:
        try:
            decoded_hex = bytes.fromhex(cleaned)
            if len(decoded_hex) in allowed_sizes:
                return decoded_hex
        except ValueError:
            pass
    try:
        decoded = base64.b64decode(cleaned.encode("ascii"), validate=True)
        if len(decoded) in allowed_sizes:
            return decoded
    except Exception:
        pass
    raw_bytes = raw_key.encode("utf-8")
    if len(raw_bytes) in allowed_sizes:
        return raw_bytes
    sizes_text = "/".join(str(s) for s in sorted(allowed_sizes))
    raise ValueError(f"${func_name} key must be {sizes_text} bytes (base64 or utf-8)")


def _decode_iv(raw_iv: str, *, func_name: str, allow_hex: bool = False) -> bytes:
    _check_len(raw_iv, "iv")
    cleaned = raw_iv.strip()
    if allow_hex and len(cleaned) == 32:
        try:
            decoded_hex = bytes.fromhex(cleaned)
            if len(decoded_hex) == 16:
                return decoded_hex
        except ValueError:
            pass
    try:
        decoded = base64.b64decode(cleaned.encode("ascii"), validate=True)
        if len(decoded) == 16:
            return decoded
    except Exception:
        pass
    raw_bytes = raw_iv.encode("utf-8")
    if len(raw_bytes) == 16:
        return raw_bytes
    raise ValueError(f"${func_name} iv must be 16 bytes (base64 or utf-8)")


def _normalize_pem(raw_pem: str) -> bytes:
    cleaned = raw_pem.replace("\\\\n", "\\n").strip()
    return cleaned.encode("utf-8")


def _sm3_rotl(value: int, bits: int) -> int:
    bits %= 32
    if bits == 0:
        return value & 0xFFFFFFFF
    return ((value << bits) | (value >> (32 - bits))) & 0xFFFFFFFF


def _sm3_hex(text: str) -> str:
    data = text.encode("utf-8")
    bit_len = len(data) * 8
    padded = bytearray(data)
    padded.append(0x80)
    while len(padded) % 64 != 56:
        padded.append(0)
    padded.extend(bit_len.to_bytes(8, "big"))
    v = [
        0x7380166F,
        0x4914B2B9,
        0x172442D7,
        0xDA8A0600,
        0xA96F30BC,
        0x163138AA,
        0xE38DEE4D,
        0xB0FB0E4E,
    ]
    mask = 0xFFFFFFFF
    for offset in range(0, len(padded), 64):
        block = padded[offset : offset + 64]
        w = [
            int.from_bytes(block[i * 4 : i * 4 + 4], "big")
            for i in range(16)
        ]
        for j in range(16, 68):
            t = (w[j - 16] ^ w[j - 9] ^ _sm3_rotl(w[j - 3], 15)) & mask
            p1 = (t ^ _sm3_rotl(t, 15) ^ _sm3_rotl(t, 23)) & mask
            w.append(
                (p1 ^ _sm3_rotl(w[j - 13], 7) ^ w[j - 6]) & mask
            )
        w1 = [(w[j] ^ w[j + 4]) & mask for j in range(64)]
        a, b, c, d, e, f, g, h = v
        for j in range(64):
            if j < 16:
                t_j = 0x79CC4519
                ff = a ^ b ^ c
                gg = e ^ f ^ g
            else:
                t_j = 0x7A879D8A
                ff = (a & b) | (a & c) | (b & c)
                gg = (e & f) | ((~e & mask) & g)
            ss1 = _sm3_rotl(
                (_sm3_rotl(a, 12) + e + _sm3_rotl(t_j, j)) & mask, 7
            )
            ss2 = ss1 ^ _sm3_rotl(a, 12)
            tt1 = (ff + d + ss2 + w1[j]) & mask
            tt2 = (gg + h + ss1 + w[j]) & mask
            d = c
            c = _sm3_rotl(b, 9)
            b = a
            a = tt1
            h = g
            g = _sm3_rotl(f, 19)
            f = e
            e = (tt2 ^ _sm3_rotl(tt2, 9) ^ _sm3_rotl(tt2, 17)) & mask
        v = [
            v[0] ^ a,
            v[1] ^ b,
            v[2] ^ c,
            v[3] ^ d,
            v[4] ^ e,
            v[5] ^ f,
            v[6] ^ g,
            v[7] ^ h,
        ]
    return "".join(f"{word:08x}" for word in v)


def _is_hex_string(
    raw: str, *, exact_bytes: int | None = None, min_bytes: int = 1
) -> bool:
    cleaned = raw.strip()
    if not cleaned or len(cleaned) % 2 != 0:
        return False
    if any(ch not in "0123456789abcdefABCDEF" for ch in cleaned):
        return False
    byte_len = len(cleaned) // 2
    if exact_bytes is not None and byte_len != exact_bytes:
        return False
    return byte_len >= min_bytes


_SM4_SBOX = (
    0xD6, 0x90, 0xE9, 0xFE, 0xCC, 0xE1, 0x3D, 0xB7, 0x16, 0xB6, 0x14, 0xC2, 0x28, 0xFB, 0x2C,
    0x05, 0x2B, 0x67, 0x9A, 0x76, 0x2A, 0xBE, 0x04, 0xC3, 0xAA, 0x44, 0x13, 0x26, 0x49, 0x86,
    0x06, 0x99, 0x9C, 0x42, 0x50, 0xF4, 0x91, 0xEF, 0x98, 0x7A, 0x33, 0x54, 0x0B, 0x43, 0xED,
    0xCF, 0xAC, 0x62, 0xE4, 0xB3, 0x1C, 0xA9, 0xC9, 0x08, 0xE8, 0x95, 0x80, 0xDF, 0x94, 0xFA,
    0x75, 0x8F, 0x3F, 0xA6, 0x47, 0x07, 0xA7, 0xFC, 0xF3, 0x73, 0x17, 0xBA, 0x83, 0x59, 0x3C,
    0x19, 0xE6, 0x85, 0x4F, 0xA8, 0x68, 0x6B, 0x81, 0xB2, 0x71, 0x64, 0xDA, 0x8B, 0xF8, 0xEB,
    0x0F, 0x4B, 0x70, 0x56, 0x9D, 0x35, 0x1E, 0x24, 0x0E, 0x5E, 0x63, 0x58, 0xD1, 0xA2, 0x25,
    0x22, 0x7C, 0x3B, 0x01, 0x21, 0x78, 0x87, 0xD4, 0x00, 0x46, 0x57, 0x9F, 0xD3, 0x27, 0x52,
    0x4C, 0x36, 0x02, 0xE7, 0xA0, 0xC4, 0xC8, 0x9E, 0xEA, 0xBF, 0x8A, 0xD2, 0x40, 0xC7, 0x38,
    0xB5, 0xA3, 0xF7, 0xF2, 0xCE, 0xF9, 0x61, 0x15, 0xA1, 0xE0, 0xAE, 0x5D, 0xA4, 0x9B, 0x34,
    0x1A, 0x55, 0xAD, 0x93, 0x32, 0x30, 0xF5, 0x8C, 0xB1, 0xE3, 0x1D, 0xF6, 0xE2, 0x2E, 0x82,
    0x66, 0xCA, 0x60, 0xC0, 0x29, 0x23, 0xAB, 0x0D, 0x53, 0x4E, 0x6F, 0xD5, 0xDB, 0x37, 0x45,
    0xDE, 0xFD, 0x8E, 0x2F, 0x03, 0xFF, 0x6A, 0x72, 0x6D, 0x6C, 0x5B, 0x51, 0x8D, 0x1B, 0xAF,
    0x92, 0xBB, 0xDD, 0xBC, 0x7F, 0x11, 0xD9, 0x5C, 0x41, 0x1F, 0x10, 0x5A, 0xD8, 0x0A, 0xC1,
    0x31, 0x88, 0xA5, 0xCD, 0x7B, 0xBD, 0x2D, 0x74, 0xD0, 0x12, 0xB8, 0xE5, 0xB4, 0xB0, 0x89,
    0x69, 0x97, 0x4A, 0x0C, 0x96, 0x77, 0x7E, 0x65, 0xB9, 0xF1, 0x09, 0xC5, 0x6E, 0xC6, 0x84,
    0x18, 0xF0, 0x7D, 0xEC, 0x3A, 0xDC, 0x4D, 0x20, 0x79, 0xEE, 0x5F, 0x3E, 0xD7, 0xCB, 0x39,
    0x48,
)
_SM4_FK = (0xA3B1BAC6, 0x56AA3350, 0x677D9197, 0xB27022DC)


def _build_sm4_ck() -> tuple[int, ...]:
    out: list[int] = []
    for i in range(32):
        word = 0
        for j in range(4):
            word = (word << 8) | (((i * 4 + j) * 7) & 0xFF)
        out.append(word)
    return tuple(out)


_SM4_CK = _build_sm4_ck()


def _sm4_rotl(value: int, bits: int) -> int:
    return ((value << bits) | (value >> (32 - bits))) & 0xFFFFFFFF


def _sm4_tau(value: int) -> int:
    return (
        (_SM4_SBOX[(value >> 24) & 0xFF] << 24)
        | (_SM4_SBOX[(value >> 16) & 0xFF] << 16)
        | (_SM4_SBOX[(value >> 8) & 0xFF] << 8)
        | _SM4_SBOX[value & 0xFF]
    )


def _sm4_round_keys(key: bytes) -> list[int]:
    if len(key) != 16:
        raise ValueError("SM4 key must be 16 bytes")
    mk = [int.from_bytes(key[i : i + 4], "big") for i in range(0, 16, 4)]
    k = [mk[i] ^ _SM4_FK[i] for i in range(4)]
    round_keys: list[int] = []
    for i in range(32):
        t = k[i + 1] ^ k[i + 2] ^ k[i + 3] ^ _SM4_CK[i]
        t = _sm4_tau(t)
        t = t ^ _sm4_rotl(t, 13) ^ _sm4_rotl(t, 23)
        k_next = k[i] ^ t
        k.append(k_next)
        round_keys.append(k_next)
    return round_keys


def _sm4_crypt_block(block: bytes, round_keys: list[int]) -> bytes:
    if len(block) != 16:
        raise ValueError("SM4 block must be 16 bytes")
    x = [int.from_bytes(block[i : i + 4], "big") for i in range(0, 16, 4)]
    for i in range(32):
        t = x[i + 1] ^ x[i + 2] ^ x[i + 3] ^ round_keys[i]
        t = _sm4_tau(t)
        t = (
            t
            ^ _sm4_rotl(t, 2)
            ^ _sm4_rotl(t, 10)
            ^ _sm4_rotl(t, 18)
            ^ _sm4_rotl(t, 24)
        )
        x.append(x[i] ^ t)
    return b"".join(v.to_bytes(4, "big") for v in (x[35], x[34], x[33], x[32]))


def _sm4_cbc_encrypt_bytes(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    if len(key) != 16 or len(iv) != 16:
        raise ValueError("SM4 key/iv must be 16 bytes")
    pad_len = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([pad_len]) * pad_len
    round_keys = _sm4_round_keys(key)
    prev = iv
    out = bytearray()
    for offset in range(0, len(padded), 16):
        block = padded[offset : offset + 16]
        xored = bytes(a ^ b for a, b in zip(block, prev, strict=True))
        encrypted = _sm4_crypt_block(xored, round_keys)
        out.extend(encrypted)
        prev = encrypted
    return bytes(out)


def _sm4_cbc_decrypt_bytes(key: bytes, iv: bytes, cipher: bytes) -> str:
    if len(key) != 16 or len(iv) != 16:
        raise ValueError("SM4 key/iv must be 16 bytes")
    if not cipher or len(cipher) % 16 != 0:
        raise ValueError(
            "SM4 ciphertext length must be a positive multiple of 16"
        )
    round_keys = list(reversed(_sm4_round_keys(key)))
    prev = iv
    plain = bytearray()
    for offset in range(0, len(cipher), 16):
        block = cipher[offset : offset + 16]
        decrypted = _sm4_crypt_block(block, round_keys)
        plain.extend(a ^ b for a, b in zip(decrypted, prev, strict=True))
        prev = block
    pad_len = plain[-1]
    if pad_len < 1 or pad_len > 16:
        raise ValueError("invalid PKCS7 padding")
    if any(byte != pad_len for byte in plain[-pad_len:]):
        raise ValueError("invalid PKCS7 padding")
    return bytes(plain[:-pad_len]).decode("utf-8")


def _aes_cbc_encrypt_fn(pos: list[str], kw: dict[str, str]) -> str:
    key_raw, plaintext, iv_raw = _cbc_args(
        pos, kw, "plaintext", "aes_cbc_encrypt"
    )
    key_bytes = _decode_symmetric_key(
        key_raw,
        allowed_sizes={16, 24, 32},
        func_name="aes_cbc_encrypt",
    )
    _check_len(plaintext, "plaintext")
    from cryptography.hazmat.primitives import padding as _padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    if iv_raw is not None and iv_raw != "":
        iv_bytes = _decode_iv(iv_raw, func_name="aes_cbc_encrypt")
    else:
        iv_bytes = os.urandom(16)
    padder = _padding.PKCS7(128).padder()
    padded = padder.update(plaintext.encode("utf-8")) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key_bytes), modes.CBC(iv_bytes)).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    if iv_raw is not None and iv_raw != "":
        return base64.b64encode(ciphertext).decode("ascii")
    return base64.b64encode(iv_bytes + ciphertext).decode("ascii")


def _aes_cbc_decrypt_core(
    key_bytes: bytes,
    cipher_raw: str,
    explicit_iv: str | None,
    func_name: str,
) -> str:
    _check_len(cipher_raw, "ciphertext_b64")
    from cryptography.hazmat.primitives import padding as _padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    try:
        raw_blob = base64.b64decode(cipher_raw.strip().encode("ascii"), validate=True)
    except Exception as exc:
        raise ValueError(f"${func_name} invalid base64 ciphertext") from exc
    if explicit_iv is not None and explicit_iv != "":
        iv_bytes = _decode_iv(explicit_iv, func_name=func_name, allow_hex=True)
        ct_bytes = raw_blob
    else:
        if len(raw_blob) <= 16:
            raise ValueError(f"${func_name} ciphertext payload too short")
        iv_bytes, ct_bytes = raw_blob[:16], raw_blob[16:]
    if not ct_bytes or len(ct_bytes) % 16 != 0:
        raise ValueError(f"${func_name} invalid ciphertext block length")
    try:
        decryptor = Cipher(algorithms.AES(key_bytes), modes.CBC(iv_bytes)).decryptor()
        padded = decryptor.update(ct_bytes) + decryptor.finalize()
        unpadder = _padding.PKCS7(128).unpadder()
        plain = unpadder.update(padded) + unpadder.finalize()
        return plain.decode("utf-8")
    except Exception as exc:
        raise ValueError(f"${func_name} decryption failed") from exc


def _aes_cbc_decrypt_fn(pos: list[str], kw: dict[str, str]) -> str:
    func_name = "aes_cbc_decrypt"
    key_raw = ""
    cipher_raw = ""
    iv_raw: str | None = None
    if len(pos) == 2 and not kw:
        key_raw, cipher_raw = pos
    elif len(pos) == 2 and not (set(kw) - {"iv"}):
        key_raw, cipher_raw = pos
        iv_raw = kw.get("iv")
    elif len(pos) == 3 and not kw:
        key_raw, first_arg, second_arg = pos
        key_bytes = _decode_symmetric_key(
            key_raw,
            allowed_sizes={16, 24, 32},
            func_name=func_name,
            allow_hex=True,
        )
        first_err: ValueError | None = None
        try:
            return _aes_cbc_decrypt_core(
                key_bytes, second_arg, first_arg, func_name
            )
        except ValueError as exc:
            first_err = exc
        try:
            return _aes_cbc_decrypt_core(
                key_bytes, first_arg, second_arg, func_name
            )
        except ValueError:
            if first_err is not None:
                raise first_err from None
            raise
    elif not pos and "key" in kw:
        key_raw = kw["key"]
        if "iv" in kw and "cipher_b64" in kw:
            iv_raw = kw["iv"]
            cipher_raw = kw["cipher_b64"]
        elif "iv" in kw and "ciphertext" in kw:
            iv_raw = kw["iv"]
            cipher_raw = kw["ciphertext"]
        elif "ciphertext" in kw:
            iv_raw = kw.get("iv")
            cipher_raw = kw["ciphertext"]
        elif "cipher_b64" in kw:
            iv_raw = kw.get("iv")
            cipher_raw = kw["cipher_b64"]
        else:
            raise ValueError(
                f"${func_name} requires key and ciphertext/cipher_b64"
            )
    else:
        raise ValueError(
            f"${func_name} requires (key, ciphertext_b64[, iv]) or "
            "(key, iv, cipher_b64)"
        )
    key_bytes = _decode_symmetric_key(
        key_raw,
        allowed_sizes={16, 24, 32},
        func_name=func_name,
        allow_hex=True,
    )
    return _aes_cbc_decrypt_core(key_bytes, cipher_raw, iv_raw, func_name)


def _aes_gcm_encrypt_fn(pos: list[str], kw: dict[str, str]) -> str:
    key_raw, plaintext = _pair_args(
        pos, kw, "key", "plaintext", "aes_gcm_encrypt"
    )
    _check_len(key_raw, "key")
    _check_len(plaintext, "plaintext")
    try:
        key_bytes = base64.b64decode(key_raw.encode("ascii"), validate=True)
    except Exception as exc:
        raise ValueError("$aes_gcm_encrypt invalid base64 key") from exc
    if len(key_bytes) not in {16, 24, 32}:
        raise ValueError(
            "$aes_gcm_encrypt key must decode to 16, 24, or 32 bytes"
        )
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce = os.urandom(12)
    cipher = AESGCM(key_bytes).encrypt(nonce, plaintext.encode("utf-8"), None)
    return base64.b64encode(nonce + cipher).decode("ascii")


def _aes_gcm_decrypt_fn(pos: list[str], kw: dict[str, str]) -> str:
    func_name = "aes_gcm_decrypt"
    aad_raw: Any = ""
    key_raw = ""
    blob_raw = ""
    nonce_raw: str | None = None
    if not pos and "key" in kw:
        key_raw = kw["key"]
        if "nonce_b64" in kw and "cipher_b64" in kw:
            nonce_raw = _check_len(kw["nonce_b64"], "nonce_b64").strip()
            blob_raw = _check_len(kw["cipher_b64"], "cipher_b64").strip()
        elif "ciphertext" in kw or "cipher_b64" in kw:
            nonce_raw = None
            raw_blob = kw.get("ciphertext", kw.get("cipher_b64", ""))
            blob_raw = _check_len(raw_blob, "cipher_b64").strip()
        else:
            raise ValueError(f"${func_name} requires ciphertext/cipher_b64")
        aad_raw = kw.get("aad", "")
    elif len(pos) == 4 and not kw:
        key_raw = pos[0]
        nonce_raw = _check_len(pos[1], "nonce_b64").strip()
        blob_raw = _check_len(pos[2], "cipher_b64").strip()
        aad_raw = pos[3]
    elif len(pos) == 3 and not (set(kw) - {"aad"}):
        key_raw = pos[0]
        nonce_raw = _check_len(pos[1], "nonce_b64").strip()
        blob_raw = _check_len(pos[2], "cipher_b64").strip()
        aad_raw = kw.get("aad", "")
    elif len(pos) == 2 and not kw:
        key_raw = pos[0]
        nonce_raw = None
        blob_raw = _check_len(pos[1], "cipher_b64").strip()
    else:
        raise ValueError(
            f"${func_name} requires (key, ciphertext_b64) or "
            "(key, nonce_b64, cipher_b64[, aad])"
        )
    key_bytes = _decode_symmetric_key(
        key_raw,
        allowed_sizes={16, 24, 32},
        func_name=func_name,
        allow_hex=True,
    )
    try:
        blob = base64.b64decode(blob_raw.encode("ascii"), validate=True)
    except Exception as exc:
        raise ValueError(f"${func_name} invalid base64 input") from exc
    if nonce_raw is None:
        if len(blob) <= 12:
            raise ValueError(f"${func_name} ciphertext payload too short")
        nonce, cipher_bytes = blob[:12], blob[12:]
    else:
        try:
            nonce = base64.b64decode(nonce_raw.encode("ascii"), validate=True)
        except Exception as exc:
            raise ValueError(f"${func_name} invalid nonce") from exc
        if not nonce:
            raise ValueError(f"${func_name} nonce must not be empty")
        cipher_bytes = blob
    if not cipher_bytes:
        raise ValueError(f"${func_name} ciphertext must not be empty")
    aad_bytes = None if aad_raw == "" else str(aad_raw).encode("utf-8")
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    try:
        plain = AESGCM(key_bytes).decrypt(nonce, cipher_bytes, aad_bytes)
        return plain.decode("utf-8")
    except Exception as exc:
        raise ValueError(f"${func_name} decryption failed") from exc


def _sm4_cbc_encrypt_fn(pos: list[str], kw: dict[str, str]) -> str:
    key_raw, plaintext, iv_raw = _cbc_args(
        pos, kw, "plaintext", "sm4_cbc_encrypt"
    )
    key_bytes = _decode_symmetric_key(
        key_raw, allowed_sizes={16}, func_name="sm4_cbc_encrypt"
    )
    _check_len(plaintext, "plaintext")
    if iv_raw is not None and iv_raw != "":
        iv_bytes = _decode_iv(iv_raw, func_name="sm4_cbc_encrypt")
    else:
        iv_bytes = os.urandom(16)
    ciphertext = _sm4_cbc_encrypt_bytes(
        key_bytes, iv_bytes, plaintext.encode("utf-8")
    )
    if iv_raw is not None and iv_raw != "":
        return base64.b64encode(ciphertext).decode("ascii")
    return base64.b64encode(iv_bytes + ciphertext).decode("ascii")


def _sm4_cbc_decrypt_from_b64(
    key_bytes: bytes,
    cipher_raw: str,
    explicit_iv: str | None,
    func_name: str,
) -> str:
    _check_len(cipher_raw, "ciphertext_b64")
    try:
        raw_blob = base64.b64decode(cipher_raw.strip().encode("ascii"), validate=True)
    except Exception as exc:
        raise ValueError(f"${func_name} invalid base64 ciphertext") from exc
    if explicit_iv is not None and explicit_iv != "":
        iv_bytes = _decode_iv(explicit_iv, func_name=func_name)
        ct_bytes = raw_blob
    else:
        if len(raw_blob) <= 16:
            raise ValueError(f"${func_name} ciphertext payload too short")
        iv_bytes, ct_bytes = raw_blob[:16], raw_blob[16:]
    if not ct_bytes or len(ct_bytes) % 16 != 0:
        raise ValueError(f"${func_name} invalid ciphertext block length")
    try:
        return _sm4_cbc_decrypt_bytes(key_bytes, iv_bytes, ct_bytes)
    except Exception as exc:
        raise ValueError(f"${func_name} decryption failed") from exc


def _sm4_cbc_decrypt_fn(pos: list[str], kw: dict[str, str]) -> str:
    func_name = "sm4_cbc_decrypt"
    if len(pos) == 2 and not kw:
        key_raw, cipher_raw = pos
        key_bytes = _decode_symmetric_key(
            key_raw,
            allowed_sizes={16},
            func_name=func_name,
            allow_hex=True,
        )
        return _sm4_cbc_decrypt_from_b64(
            key_bytes, cipher_raw, None, func_name
        )
    if len(pos) == 2 and not (set(kw) - {"iv"}):
        key_raw, cipher_raw = pos
        key_bytes = _decode_symmetric_key(
            key_raw,
            allowed_sizes={16},
            func_name=func_name,
            allow_hex=True,
        )
        return _sm4_cbc_decrypt_from_b64(
            key_bytes, cipher_raw, kw.get("iv"), func_name
        )
    if len(pos) == 3 and not kw:
        key_raw, arg1, arg2 = pos
        if (
            _is_hex_string(key_raw, exact_bytes=16)
            and _is_hex_string(arg1, exact_bytes=16)
            and _is_hex_string(arg2, min_bytes=16)
        ):
            try:
                return _sm4_cbc_decrypt_bytes(
                    bytes.fromhex(key_raw.strip()),
                    bytes.fromhex(arg1.strip()),
                    bytes.fromhex(arg2.strip()),
                )
            except Exception as exc:
                raise ValueError(f"${func_name} decryption failed") from exc
        key_bytes = _decode_symmetric_key(
            key_raw,
            allowed_sizes={16},
            func_name=func_name,
            allow_hex=True,
        )
        first_err: ValueError | None = None
        try:
            return _sm4_cbc_decrypt_from_b64(
                key_bytes, arg2, arg1, func_name
            )
        except ValueError as exc:
            first_err = exc
        try:
            return _sm4_cbc_decrypt_from_b64(
                key_bytes, arg1, arg2, func_name
            )
        except ValueError:
            if first_err is not None:
                raise first_err from None
            raise
    if not pos and kw:
        if "key_hex" in kw and "iv_hex" in kw and "cipher_hex" in kw:
            try:
                return _sm4_cbc_decrypt_bytes(
                    bytes.fromhex(kw["key_hex"].strip()),
                    bytes.fromhex(kw["iv_hex"].strip()),
                    bytes.fromhex(kw["cipher_hex"].strip()),
                )
            except Exception as exc:
                raise ValueError(f"${func_name} decryption failed") from exc
        kw_key = kw.get("key")
        kw_cipher = kw.get("ciphertext")
        if kw_cipher is None:
            kw_cipher = kw.get("cipher_b64")
        kw_iv = kw.get("iv")
        if kw_key is None or kw_cipher is None:
            raise ValueError(
                f"${func_name} requires key/ciphertext or "
                "key_hex/iv_hex/cipher_hex"
            )
        key_bytes = _decode_symmetric_key(
            kw_key,
            allowed_sizes={16},
            func_name=func_name,
            allow_hex=True,
        )
        return _sm4_cbc_decrypt_from_b64(
            key_bytes, kw_cipher, kw_iv, func_name
        )
    raise ValueError(
        f"${func_name} requires (key, ciphertext_b64[, iv]) or "
        "(key_hex, iv_hex, cipher_hex)"
    )


def _rsa_load_public_key(pem_raw: str, func_name: str) -> Any:
    _check_len(pem_raw, "public_key_pem")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    try:
        pub = serialization.load_pem_public_key(_normalize_pem(pem_raw))
    except Exception as exc:
        raise ValueError(f"${func_name} invalid RSA public key") from exc
    if not isinstance(pub, rsa.RSAPublicKey):
        raise ValueError(f"${func_name} requires an RSA public key")
    return pub


def _rsa_load_private_key(pem_raw: str, func_name: str) -> Any:
    _check_len(pem_raw, "private_key_pem")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    try:
        priv = serialization.load_pem_private_key(
            _normalize_pem(pem_raw), password=None
        )
    except Exception as exc:
        raise ValueError(f"${func_name} invalid RSA private key") from exc
    if not isinstance(priv, rsa.RSAPrivateKey):
        raise ValueError(f"${func_name} requires an RSA private key")
    return priv


def _rsa_oaep_encrypt_fn(pos: list[str], kw: dict[str, str]) -> str:
    pem_raw, plaintext = _pair_args(
        pos, kw, "public_key_pem", "plaintext", "rsa_oaep_encrypt"
    )
    _check_len(plaintext, "plaintext")
    pub = _rsa_load_public_key(pem_raw, "rsa_oaep_encrypt")
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
    try:
        cipher = pub.encrypt(
            plaintext.encode("utf-8"),
            asym_padding.OAEP(
                mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        return base64.b64encode(cipher).decode("ascii")
    except Exception as exc:
        raise ValueError("$rsa_oaep_encrypt encryption failed") from exc


def _rsa_pss_sign_fn(pos: list[str], kw: dict[str, str]) -> str:
    pem_raw, message = _pair_args(
        pos, kw, "private_key_pem", "message", "rsa_pss_sign"
    )
    _check_len(message, "message")
    priv = _rsa_load_private_key(pem_raw, "rsa_pss_sign")
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
    try:
        sig = priv.sign(
            message.encode("utf-8"),
            asym_padding.PSS(
                mgf=asym_padding.MGF1(hashes.SHA256()),
                salt_length=asym_padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return base64.b64encode(sig).decode("ascii")
    except Exception as exc:
        raise ValueError("$rsa_pss_sign signing failed") from exc


def _rsa_pkcs1_sign_fn(pos: list[str], kw: dict[str, str]) -> str:
    pem_raw, message = _pair_args(
        pos, kw, "private_key_pem", "message", "rsa_pkcs1_sign"
    )
    _check_len(message, "message")
    priv = _rsa_load_private_key(pem_raw, "rsa_pkcs1_sign")
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
    try:
        sig = priv.sign(
            message.encode("utf-8"),
            asym_padding.PKCS1v15(),
            hashes.SHA256(),
        )
        return base64.b64encode(sig).decode("ascii")
    except Exception as exc:
        raise ValueError("$rsa_pkcs1_sign signing failed") from exc


def _jwt_sign_fn(pos: list[str], kw: dict[str, str]) -> str:
    if len(pos) in {2, 3} and not kw:
        payload_raw = pos[0]
        secret_or_key = pos[1]
        alg = (pos[2] if len(pos) == 3 else "HS256").strip().upper()
    elif not pos and "payload_json" in kw and "secret_or_key" in kw:
        payload_raw = kw["payload_json"]
        secret_or_key = kw["secret_or_key"]
        alg = kw.get("alg", "HS256").strip().upper()
    else:
        raise ValueError(
            "$jwt_sign requires (payload_json, secret_or_key[, alg])"
        )
    if alg not in _JWT_ALLOWED_ALGS:
        raise ValueError("$jwt_sign unsupported or disallowed algorithm")
    _check_len(payload_raw, "payload_json")
    _check_len(secret_or_key, "secret_or_key")
    try:
        claims = _safe_json_loads(payload_raw)
    except ValueError as exc:
        raise ValueError("$jwt_sign payload must be valid JSON object") from exc
    if not isinstance(claims, dict):
        raise ValueError("$jwt_sign payload must be a JSON object")
    signing_key: Any = secret_or_key
    if alg.startswith(("RS", "ES")):
        signing_key = secret_or_key.replace("\\\\n", "\\n")
    import jwt
    try:
        token = jwt.encode(claims, signing_key, algorithm=alg)
    except Exception as exc:
        raise ValueError("$jwt_sign signing failed") from exc
    return token if isinstance(token, str) else token.decode("utf-8")


def _b64_decode_text(raw: str) -> str:
    cleaned = raw.strip()
    if not cleaned:
        return ""
    normalized = cleaned.replace("-", "+").replace("_", "/")
    remainder = len(normalized) % 4
    if remainder == 1:
        raise ValueError("invalid base64 length")
    if remainder:
        normalized = normalized + "=" * (4 - remainder)
    try:
        decoded = base64.b64decode(normalized.encode("ascii"), validate=True)
        return decoded.decode("utf-8")
    except Exception as exc:
        raise ValueError("$b64_decode failed: invalid base64 or UTF-8 input") from exc


def _parse_literal_ast(node: ast.AST, _depth: int = 0) -> Any:
    if _depth > 64:
        raise ValueError("literal nesting depth exceeds maximum limit")
    if isinstance(node, ast.Constant):
        if node.value is None or isinstance(node.value, (str, int, float, bool)):
            return node.value
        raise ValueError("unsupported literal constant")
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        operand = _parse_literal_ast(node.operand, _depth=_depth + 1)
        if isinstance(operand, (int, float)) and not isinstance(operand, bool):
            return -operand if isinstance(node.op, ast.USub) else +operand
        raise ValueError("unsupported unary literal")
    if isinstance(node, (ast.List, ast.Tuple)):
        return [_parse_literal_ast(elt, _depth=_depth + 1) for elt in node.elts]
    if isinstance(node, ast.Dict):
        mapping: dict[str, Any] = {}
        for key_node, val_node in zip(node.keys, node.values, strict=True):
            if key_node is None:
                raise ValueError("unsupported dict unpacking")
            key_val = _parse_literal_ast(key_node, _depth=_depth + 1)
            if not isinstance(key_val, str):
                raise ValueError("literal dict keys must be strings")
            mapping[key_val] = _parse_literal_ast(val_node, _depth=_depth + 1)
        return mapping
    raise ValueError("unsupported literal node")


def _eval_func(token: str) -> str:
    m = _FUNC_RE.match(token.strip())
    if not m:
        raise ValueError(f"Unsupported function syntax: {token}")
    name = m.group(1)
    raw = (m.group(2) or "").strip()
    if name == "calc":
        if not raw:
            raise ValueError("$calc requires arguments")
        return _eval_calc(raw)
    if name == "canonical_json":
        if not raw:
            raise ValueError("$canonical_json requires a JSON argument")
        obj = _canonicalize_obj(_safe_json_loads(raw))
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    if name == "canonical_query":
        pairs: list[tuple[str, str]] = []
        if raw.startswith("{"):
            loaded_query = _safe_json_loads(raw)
            if not isinstance(loaded_query, dict):
                raise ValueError("$canonical_query JSON input must be an object")
            for k, v in loaded_query.items():
                if v is not None:
                    pairs.append((str(k), str(v)))
        else:
            for tok in _split_args(raw)[0]:
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    if k.strip():
                        pairs.append((k.strip(), v.strip().strip("'\\"")))
        pairs.sort(key=lambda item: item[0])
        return "&".join(f"{k}={v}" for k, v in pairs)

    allowed_kw = _ALLOWED_KWARGS.get(name, frozenset())
    pos_args, kw_args = (
        _split_args(raw, allowed_kwargs=allowed_kw) if raw else ([], {})
    )
    args = pos_args
    if _user_hooks is not None and hasattr(_user_hooks, "register_custom_functions"):
        custom_map = _user_hooks.register_custom_functions() or {}
        if name in custom_map and callable(custom_map[name]):
            if kw_args:
                return str(custom_map[name](*args, **kw_args))
            return str(custom_map[name](*args))

    if name == "timestamp":
        if pos_args or kw_args:
            raise ValueError("$timestamp takes no arguments")
        return str(int(time.time()))
    if name == "timestamp_ms":
        if pos_args or kw_args:
            raise ValueError("$timestamp_ms takes no arguments")
        return str(int(time.time() * 1000))
    if name == "uuid":
        if pos_args or kw_args:
            raise ValueError("$uuid takes no arguments")
        return str(uuid.uuid4())
    if name == "random_str":
        length_raw = (
            pos_args[0]
            if pos_args
            else kw_args.get("length", str(random.randint(8, 12)))
        )
        length = _parse_int_arg(length_raw, "length", 1, 256)
        return "".join(
            random.choices(string.ascii_letters + string.digits, k=length)
        )
    if name == "random_int":
        min_raw = pos_args[0] if len(pos_args) >= 1 else kw_args.get("min", "1")
        max_raw = pos_args[1] if len(pos_args) >= 2 else kw_args.get("max", "1000")
        lo = _parse_int_arg(min_raw, "min")
        hi = _parse_int_arg(max_raw, "max")
        if lo > hi:
            raise ValueError("$random_int requires min <= max")
        return str(random.randint(lo, hi))
    if name == "random_date":
        fmt = pos_args[0] if pos_args else kw_args.get("fmt", "%Y-%m-%d")
        _check_len(fmt, "fmt")
        _validate_strftime_format(fmt, "random_date")
        now = datetime.now(timezone.utc)
        start = now - timedelta(days=5 * 365)
        end = now + timedelta(days=365)
        span = max(0, int((end - start).total_seconds()))
        dt = start + timedelta(seconds=random.randint(0, span))
        try:
            return dt.strftime(fmt)
        except ValueError as exc:
            raise ValueError("$random_date invalid format") from exc
    if name == "date_offset":
        days_raw = (
            pos_args[0] if len(pos_args) >= 1 else kw_args.get("days", "0")
        )
        hours_raw = (
            pos_args[1] if len(pos_args) >= 2 else kw_args.get("hours", "0")
        )
        fmt = (
            pos_args[2]
            if len(pos_args) >= 3
            else kw_args.get("fmt", "%Y-%m-%d")
        )
        days = _parse_int_arg(days_raw, "days", -36500, 36500)
        hours = _parse_int_arg(hours_raw, "hours", -876000, 876000)
        _check_len(fmt, "fmt")
        _validate_strftime_format(fmt, "date_offset")
        target = datetime.now(timezone.utc) + timedelta(days=days, hours=hours)
        try:
            return target.strftime(fmt)
        except ValueError as exc:
            raise ValueError("$date_offset invalid format") from exc
    if name == "random_email":
        if pos_args or kw_args:
            raise ValueError("$random_email takes no arguments")
        return f"qa_{uuid.uuid4().hex[:8]}@example.com"
    if name == "random_phone":
        if pos_args or kw_args:
            raise ValueError("$random_phone takes no arguments")
        return "138" + "".join(random.choices(string.digits, k=8))
    if name in {"md5", "sha256", "sm3"}:
        if len(pos_args) != 1 or kw_args:
            raise ValueError(f"${name} requires exactly 1 argument")
        payload = _check_len(pos_args[0], "text")
        if name == "md5":
            return hashlib.md5(payload.encode("utf-8")).hexdigest()
        if name == "sha256":
            return hashlib.sha256(payload.encode("utf-8")).hexdigest()
        return _sm3_hex(payload)
    if name in {"hmac_sha1", "hmac_sha256", "hmac_sha512"}:
        key_raw, msg_raw = _pair_args(
            pos_args, kw_args, "key", "msg", name
        )
        _check_len(key_raw, "key")
        _check_len(msg_raw, "message")
        digest_mod = {
            "hmac_sha1": hashlib.sha1,
            "hmac_sha256": hashlib.sha256,
            "hmac_sha512": hashlib.sha512,
        }[name]
        return hmac.new(
            key_raw.encode("utf-8"), msg_raw.encode("utf-8"), digest_mod
        ).hexdigest()
    if name == "url_encode" and len(args) == 1:
        return quote(args[0], safe="")
    if name == "url_decode" and len(args) == 1:
        return unquote(args[0])
    if name == "base64_encode" and len(args) == 1:
        return base64.b64encode(args[0].encode("utf-8")).decode("ascii")
    if name == "base64_decode":
        if len(pos_args) != 1 or kw_args:
            raise ValueError("$base64_decode requires exactly 1 argument")
        payload = _check_len(pos_args[0], "text")
        try:
            return base64.b64decode(
                payload.encode("ascii"), validate=True
            ).decode("utf-8")
        except Exception as exc:
            raise ValueError("$base64_decode failed") from exc
    if name == "lower" and len(args) == 1:
        return args[0].lower()
    if name == "upper" and len(args) == 1:
        return args[0].upper()
    if name == "hex_to_base64" and len(args) == 1:
        return base64.b64encode(bytes.fromhex("".join(args[0].split()))).decode("ascii")
    if name == "join":
        if kw_args or len(pos_args) < 2:
            raise ValueError("$join requires (sep, item1[, item2, ...])")
        if len(pos_args) > 65:
            raise ValueError("$join accepts at most 64 items")
        sep = _check_len(pos_args[0], "sep")
        parts = [_check_len(item, "item") for item in pos_args[1:]]
        result = sep.join(parts)
        if len(result) > _MAX_ARG_LEN:
            raise ValueError(f"$join output exceeds maximum length {_MAX_ARG_LEN}")
        return result
    if name == "substr":
        if len(pos_args) in {2, 3} and not kw_args:
            text = pos_args[0]
            start_raw = pos_args[1]
            end_raw: str | None = pos_args[2] if len(pos_args) == 3 else None
        elif not pos_args and "text" in kw_args and "start" in kw_args:
            text = kw_args["text"]
            start_raw = kw_args["start"]
            end_raw = kw_args.get("end")
        else:
            raise ValueError("$substr requires (text, start[, end])")
        _check_len(text, "text")
        start = _parse_int_arg(start_raw, "start", -_MAX_ARG_LEN, _MAX_ARG_LEN)
        if end_raw is not None and end_raw != "":
            end = _parse_int_arg(end_raw, "end", -_MAX_ARG_LEN, _MAX_ARG_LEN)
            return text[start:end]
        return text[start:]
    if name == "json_get":
        if len(pos_args) in {2, 3} and not kw_args:
            raw_json = pos_args[0]
            raw_path = pos_args[1]
            has_default = len(pos_args) == 3
            default_val = pos_args[2] if has_default else ""
        elif not pos_args and "json_str" in kw_args and "path" in kw_args:
            raw_json = kw_args["json_str"]
            raw_path = kw_args["path"]
            has_default = "default" in kw_args
            default_val = kw_args.get("default", "")
        else:
            raise ValueError("$json_get requires (json_str, path[, default])")
        _check_len(raw_json, "json_str")
        if not raw_path.strip() or len(raw_path) > 256:
            raise ValueError("$json_get path must be 1..256 characters")
        try:
            loaded = _safe_json_loads(raw_json)
        except ValueError as exc:
            raise ValueError("$json_get invalid JSON input") from exc
        expr = raw_path if raw_path.strip().startswith("$") else f"$.{raw_path}"
        vals = _jsonpath_values(loaded, expr)
        if not vals:
            if has_default:
                return default_val
            raise ValueError("$json_get path not found")
        v = vals[0]
        if v is None:
            return ""
        if isinstance(v, bool):
            return "true" if v else "false"
        if isinstance(v, (int, float, str)):
            return str(v)
        encoded = json.dumps(v, ensure_ascii=False, separators=(",", ":"))
        if len(encoded) > _MAX_ARG_LEN:
            raise ValueError(f"$json_get output exceeds maximum length {_MAX_ARG_LEN}")
        return encoded
    if name == "b64_decode":
        if len(pos_args) != 1 or kw_args:
            raise ValueError("$b64_decode requires exactly 1 argument")
        return _b64_decode_text(str(pos_args[0]))
    if name == "b64_encode":
        if len(pos_args) != 1 or kw_args:
            raise ValueError("$b64_encode requires exactly 1 argument")
        return base64.b64encode(str(pos_args[0]).encode("utf-8")).decode("ascii")
    if name == "json_dumps":
        if len(pos_args) == 1 and not kw_args:
            raw_val = pos_args[0]
        elif not pos_args and "value" in kw_args and len(kw_args) == 1:
            raw_val = kw_args["value"]
        else:
            raise ValueError("$json_dumps requires exactly 1 value argument")
        _check_len(raw_val, "value")
        cleaned = raw_val.strip()
        value: Any
        try:
            value = _safe_json_loads(cleaned)
        except ValueError:
            try:
                value = _parse_literal_ast(ast.parse(cleaned, mode="eval").body)
            except Exception:
                if cleaned[:1] in {"{", "[", '"'}:
                    raise ValueError("$json_dumps invalid JSON value") from None
                value = raw_val
        try:
            encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        except (TypeError, ValueError, RecursionError) as exc:
            raise ValueError("$json_dumps value is not JSON serializable") from exc
        if len(encoded) > _MAX_ARG_LEN:
            raise ValueError(f"$json_dumps output exceeds maximum length {_MAX_ARG_LEN}")
        return encoded
    if name == "regex_extract":
        if kw_args or len(pos_args) not in {2, 3}:
            raise ValueError("$regex_extract requires (text, pattern[, group])")
        text = _check_len(pos_args[0], "text")[:_MAX_REGEX_INPUT_CHARS]
        pattern = _check_len(pos_args[1], "pattern")
        if not pattern:
            raise ValueError("$regex_extract pattern must not be empty")
        if len(pattern) > _MAX_REGEX_EXPRESSION_LEN:
            raise ValueError(
                f"$regex_extract pattern exceeds max length ({_MAX_REGEX_EXPRESSION_LEN})"
            )
        if _is_unsafe_regex_pattern(pattern):
            raise ValueError("$regex_extract rejected unsafe regex pattern")
        try:
            match = re.search(pattern, text)
        except re.error as exc:
            raise ValueError("$regex_extract invalid regex pattern") from exc
        if match is None:
            raise ValueError("$regex_extract pattern matched nothing")
        group_arg = str(pos_args[2]).strip() if len(pos_args) == 3 else "0"
        if group_arg.startswith("group="):
            group_arg = group_arg.split("=", 1)[1].strip()
        group: int | str
        if group_arg.lstrip("-").isdigit():
            group = int(group_arg)
            if group < 0:
                raise ValueError("$regex_extract group must be non-negative")
        else:
            group = group_arg
        try:
            result = match.group(group)
        except (IndexError, KeyError) as exc:
            raise ValueError("$regex_extract group not found") from exc
        return "" if result is None else str(result)
    if name in {"hmac_sha256_b64", "hmac_sha512_b64"}:
        secret: str
        msg: str
        if len(pos_args) == 2 and not kw_args:
            secret, msg = pos_args
        elif not pos_args and kw_args:
            hmac_secret = kw_args.get("secret")
            if hmac_secret is None:
                hmac_secret = kw_args.get("key")
            raw_msg = kw_args.get("message")
            if raw_msg is None:
                raw_msg = kw_args.get("msg")
            if hmac_secret is None or raw_msg is None:
                raise ValueError(f"${name} requires (secret, message)")
            secret, msg = hmac_secret, raw_msg
        else:
            raise ValueError(f"${name} requires (secret, message)")
        _check_len(secret, "secret")
        _check_len(msg, "message")
        digest_mod = (
            hashlib.sha256 if name == "hmac_sha256_b64" else hashlib.sha512
        )
        digest = hmac.new(
            secret.encode("utf-8"), msg.encode("utf-8"), digest_mod
        ).digest()
        return base64.b64encode(digest).decode("ascii")
    if name == "aes_cbc_decrypt":
        return _aes_cbc_decrypt_fn(pos_args, kw_args)
    if name == "aes_cbc_encrypt":
        return _aes_cbc_encrypt_fn(pos_args, kw_args)
    if name == "aes_gcm_decrypt":
        return _aes_gcm_decrypt_fn(pos_args, kw_args)
    if name == "aes_gcm_encrypt":
        return _aes_gcm_encrypt_fn(pos_args, kw_args)
    if name == "sm4_cbc_decrypt":
        return _sm4_cbc_decrypt_fn(pos_args, kw_args)
    if name == "sm4_cbc_encrypt":
        return _sm4_cbc_encrypt_fn(pos_args, kw_args)
    if name == "rsa_oaep_encrypt":
        return _rsa_oaep_encrypt_fn(pos_args, kw_args)
    if name == "rsa_pss_sign":
        return _rsa_pss_sign_fn(pos_args, kw_args)
    if name == "rsa_pkcs1_sign":
        return _rsa_pkcs1_sign_fn(pos_args, kw_args)
    if name == "jwt_sign":
        return _jwt_sign_fn(pos_args, kw_args)
    raise ValueError(f"Unsupported dynamic function: ${name}")


def _find_innermost_placeholder(text: str) -> tuple[int, int, str] | None:
    length = len(text)
    search_pos = 0
    while search_pos < length:
        open_idx = text.find("{{", search_pos)
        if open_idx == -1:
            return None
        i = open_idx + 2
        brace_depth = 0
        quote_char: str | None = None
        escaped = False
        restarted = False
        while i < length:
            ch = text[i]
            if escaped:
                escaped = False
                i += 1
                continue
            if quote_char is not None:
                if ch == "\\\\":
                    escaped = True
                elif ch == quote_char:
                    quote_char = None
                i += 1
                continue
            if ch in {"'", '"'}:
                quote_char = ch
                i += 1
                continue
            if ch == "{" and i + 1 < length and text[i + 1] == "{" and brace_depth == 0:
                search_pos = i
                restarted = True
                break
            if ch == "{":
                brace_depth += 1
                i += 1
                continue
            if ch == "}":
                if brace_depth > 0:
                    brace_depth -= 1
                    i += 1
                    continue
                if i + 1 < length and text[i + 1] == "}":
                    return open_idx, i + 2, text[open_idx + 2 : i].strip()
            i += 1
        if not restarted:
            return None
    return None


def _resolve_var(token: str, ctx: dict[str, Any]) -> tuple[bool, Any]:
    if token.startswith("$"):
        return True, _eval_func(token)
    if token in ctx:
        return True, ctx[token]
    if "." in token:
        curr: Any = ctx
        for part in token.split("."):
            if isinstance(curr, dict) and part in curr:
                curr = curr[part]
            else:
                return False, None
        return True, curr
    return False, None


def render(value: Any, ctx: dict[str, Any]) -> Any:
    if isinstance(value, dict):
        return {k: render(v, ctx) for k, v in value.items()}
    if isinstance(value, list):
        return [render(v, ctx) for v in value]
    if not isinstance(value, str):
        return value
    stripped = value.strip()
    if stripped.startswith("{{") and stripped.endswith("}}") and stripped.count("{{") == 1:
        ok, resolved = _resolve_var(stripped[2:-2].strip(), ctx)
        return resolved if ok else value

    rendered = value
    for _ in range(8):
        changed = False
        search_from = 0
        out_parts: list[str] = []
        while True:
            span = _find_innermost_placeholder(rendered[search_from:])
            if span is None:
                out_parts.append(rendered[search_from:])
                break
            rel_s, rel_e, tok = span
            abs_s = search_from + rel_s
            abs_e = search_from + rel_e
            out_parts.append(rendered[search_from:abs_s])
            ok, resolved = _resolve_var(tok, ctx)
            if ok:
                out_parts.append(str(resolved))
                changed = True
            else:
                out_parts.append(rendered[abs_s:abs_e])
            search_from = abs_e
        rendered = "".join(out_parts)
        if not changed:
            break
    return rendered


def _collect_unresolved(value: Any, seen: list[str]) -> None:
    """使用显式迭代栈收集未解析的 {{var}}/{{$fn}} 占位符，避免递归爆栈。"""
    stack: list[Any] = [value]
    visited: set[int] = set()
    seen_set: set[str] = set(seen)
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            pos = 0
            while True:
                span = _find_innermost_placeholder(cur[pos:])
                if span is None:
                    break
                _rel_s, rel_e, token = span
                if token and token not in seen_set:
                    seen_set.add(token)
                    seen.append(token)
                pos += rel_e
        elif isinstance(cur, list):
            obj_id = id(cur)
            if obj_id in visited:
                continue
            visited.add(obj_id)
            stack.extend(reversed(cur))
        elif isinstance(cur, dict):
            obj_id = id(cur)
            if obj_id in visited:
                continue
            visited.add(obj_id)
            stack.extend(reversed(list(cur.values())))


def find_unresolved_placeholders(value: Any) -> list[str]:
    """返回渲染后仍残留 {{...}} 的变量/函数 token（保序去重）。"""
    seen: list[str] = []
    _collect_unresolved(value, seen)
    return seen


def resolve_url(base_url: str, service_urls: dict[str, str], raw_path: str) -> str:
    if raw_path.startswith(("http://", "https://")):
        return raw_path
    if raw_path.startswith("@") and "/" in raw_path:
        alias, rest = raw_path[1:].split("/", 1)
        if alias in service_urls:
            return f"{service_urls[alias].rstrip('/')}/{rest}"
    return f"{base_url.rstrip('/')}/{raw_path.lstrip('/')}"


def _resolve_ws_url(
    base_url: str,
    service_urls: dict[str, str],
    raw_path: str,
    query: Any,
) -> str:
    if raw_path.lower().startswith(("ws://", "wss://")):
        base_ws = raw_path
    else:
        resolved = resolve_url(base_url, service_urls, raw_path)
        parts = urlsplit(resolved)
        scheme_map = {"http": "ws", "https": "wss", "ws": "ws", "wss": "wss"}
        mapped = scheme_map.get(parts.scheme.lower())
        if mapped is None:
            raise ValueError(f"Unsupported WebSocket scheme: {parts.scheme!r}")
        base_ws = urlunsplit((mapped, parts.netloc, parts.path or "/", parts.query, ""))
    parts = urlsplit(base_ws)
    query_pairs = list(parse_qsl(parts.query, keep_blank_values=True))
    if isinstance(query, dict):
        for key, value in query.items():
            if value is None:
                continue
            if isinstance(value, (list, tuple)):
                for item in value:
                    if item is not None:
                        query_pairs.append((str(key), str(item)))
            else:
                query_pairs.append((str(key), str(value)))
    final_query = urlencode(query_pairs, doseq=True) if query_pairs else ""
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", final_query, ""))


def _ws_json_equal(left: Any, right: Any) -> bool:
    if isinstance(left, bool) != isinstance(right, bool):
        return False
    return bool(left == right)


def _resolve_ws_metrics(ws_metrics: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(ws_metrics, dict):
        return None
    inner = ws_metrics.get("websocket")
    if isinstance(inner, dict):
        merged = dict(inner)
        if ws_metrics.get("ttfb_ms") is not None and merged.get("ttfb_ms") is None:
            merged["ttfb_ms"] = ws_metrics.get("ttfb_ms")
        return merged
    return ws_metrics


def _ws_empty_result(
    ws_url: str,
    status_code: int,
    headers: dict[str, str],
    duration_ms: int,
) -> dict[str, Any]:
    return {
        "status_code": status_code,
        "ttfb_ms": duration_ms,
        "duration_ms": duration_ms,
        "headers": headers,
        "text": "",
        "json": None,
        "websocket": {
            "url": ws_url,
            "subprotocol": None,
            "close_code": 1000,
            "message_count": 0,
            "truncated": False,
            "messages": [],
            "concat_text": "",
            "last_json": None,
            "ttfb_ms": duration_ms,
        },
    }


def _execute_ws_session(
    ws_url: str,
    ws_cfg: dict[str, Any],
    headers: dict[str, str],
    ctx: dict[str, Any],
) -> dict[str, Any]:
    import websockets.exceptions
    import websockets.sync.client

    started = time.perf_counter()
    raw_steps = ws_cfg.get("steps")
    steps = raw_steps if isinstance(raw_steps, list) else []
    connect_timeout_s = max(
        0.1,
        float(ws_cfg.get("connect_timeout_ms") or 5000) / 1000.0,
    )
    max_messages = max(1, int(ws_cfg.get("max_messages") or 100))
    max_bytes = max(1024, int(ws_cfg.get("max_message_bytes") or 262144))
    raw_subprotocols = ws_cfg.get("subprotocols")
    subprotocols = (
        [str(item).strip() for item in raw_subprotocols if str(item).strip()]
        if isinstance(raw_subprotocols, list)
        else []
    )
    messages: list[dict[str, Any]] = []
    concat_parts: list[str] = []
    last_json: Any = None
    truncated = False
    close_code: int | None = None
    response_headers: dict[str, str] = {}
    negotiated: str | None = None
    handshake_ms = 0

    def _close_code_of(exc: Any, ws_obj: Any) -> int:
        rcvd = getattr(exc, "rcvd", None)
        code = getattr(rcvd, "code", None)
        if isinstance(code, int):
            return code
        ws_code = getattr(ws_obj, "close_code", None)
        if isinstance(ws_code, int):
            return ws_code
        return 1000

    try:
        with websockets.sync.client.connect(
            ws_url,
            additional_headers=headers or None,
            subprotocols=subprotocols or None,
            proxy=None,
            max_size=max_bytes,
            open_timeout=connect_timeout_s,
            close_timeout=5,
        ) as ws:
            handshake_ms = max(0, int(round((time.perf_counter() - started) * 1000)))
            handshake_resp = getattr(ws, "response", None)
            raw_headers = getattr(handshake_resp, "headers", None)
            if raw_headers is not None:
                try:
                    response_headers = {str(k): str(v) for k, v in raw_headers.items()}
                except (TypeError, ValueError):
                    response_headers = {}
            subproto = getattr(ws, "subprotocol", None)
            negotiated = subproto if isinstance(subproto, str) else None
            for raw_step in steps:
                if not isinstance(raw_step, dict):
                    continue
                action = str(raw_step.get("action") or "").strip()
                raw_timeout = raw_step.get("timeout_ms")
                if (
                    isinstance(raw_timeout, (int, float))
                    and not isinstance(raw_timeout, bool)
                    and raw_timeout > 0
                ):
                    step_timeout_s = max(0.1, float(raw_timeout) / 1000.0)
                else:
                    step_timeout_s = connect_timeout_s
                if action == "wait_ms":
                    raw_wait = raw_step.get("data")
                    if (
                        isinstance(raw_wait, int)
                        and not isinstance(raw_wait, bool)
                        and raw_wait > 0
                    ):
                        time.sleep(min(raw_wait, 60000) / 1000.0)
                    continue
                if action == "send_text":
                    rendered = render(raw_step.get("data"), ctx)
                    if isinstance(rendered, str):
                        text_out = rendered
                    elif rendered is None:
                        text_out = ""
                    else:
                        text_out = str(rendered)
                    if len(text_out.encode("utf-8")) > max_bytes:
                        raise ValueError(
                            "WebSocket outbound message exceeds max_message_bytes "
                            f"({max_bytes})"
                        )
                    try:
                        ws.send(text_out)
                    except websockets.exceptions.ConnectionClosed as exc:
                        close_code = _close_code_of(exc, ws)
                        break
                    continue
                if action == "send_json":
                    payload_out = render(raw_step.get("data"), ctx)
                    text_out = json.dumps(payload_out, ensure_ascii=False, allow_nan=False)
                    if len(text_out.encode("utf-8")) > max_bytes:
                        raise ValueError(
                            "WebSocket outbound message exceeds max_message_bytes "
                            f"({max_bytes})"
                        )
                    try:
                        ws.send(text_out)
                    except websockets.exceptions.ConnectionClosed as exc:
                        close_code = _close_code_of(exc, ws)
                        break
                    continue
                if action == "recv":
                    if len(messages) >= max_messages:
                        truncated = True
                        break
                    try:
                        incoming = ws.recv(timeout=step_timeout_s)
                    except TimeoutError as exc:
                        raise TimeoutError(
                            f"WebSocket recv timed out after {int(step_timeout_s * 1000)}ms"
                        ) from exc
                    except websockets.exceptions.ConnectionClosed as exc:
                        close_code = _close_code_of(exc, ws)
                        if close_code == 1009:
                            truncated = True
                        break
                    if isinstance(incoming, bytes):
                        frame_type = "binary"
                        if len(incoming) > max_bytes:
                            truncated = True
                            incoming = incoming[:max_bytes]
                        data_text = incoming.decode("utf-8", errors="replace")
                    else:
                        frame_type = "text"
                        data_text = str(incoming)
                        encoded = data_text.encode("utf-8")
                        if len(encoded) > max_bytes:
                            truncated = True
                            data_text = encoded[:max_bytes].decode("utf-8", errors="replace")
                    expect_contains = raw_step.get("expect_contains")
                    if isinstance(expect_contains, str) and expect_contains:
                        rendered_expect = render(expect_contains, ctx)
                        expect_text = (
                            rendered_expect
                            if isinstance(rendered_expect, str)
                            else str(rendered_expect)
                        )
                        if expect_text and expect_text not in data_text:
                            raise ValueError(
                                "WebSocket recv message does not contain expected substring "
                                f"{expect_text!r}"
                            )
                    parsed_frame = None
                    if data_text.strip():
                        try:
                            parsed_frame = json.loads(data_text.strip())
                        except ValueError:
                            parsed_frame = None
                    last_json = parsed_frame
                    offset_ms = max(
                        0,
                        int(round((time.perf_counter() - started) * 1000)),
                    )
                    messages.append(
                        {
                            "index": len(messages),
                            "type": frame_type,
                            "data": data_text,
                            "json": parsed_frame,
                            "offset_ms": offset_ms,
                        }
                    )
                    concat_parts.append(data_text)
                    if len(messages) >= max_messages:
                        truncated = True
                        break
                    continue
                raise ValueError(f"Unsupported WebSocket step action: {action!r}")
            ws_close = getattr(ws, "close_code", None)
            if close_code is None and isinstance(ws_close, int):
                close_code = ws_close
        after_close = getattr(ws, "close_code", None)
        if close_code is None and isinstance(after_close, int):
            close_code = after_close
    except websockets.exceptions.InvalidStatus as exc:
        duration_ms = max(0, int(round((time.perf_counter() - started) * 1000)))
        response_obj = getattr(exc, "response", None)
        status_code = int(getattr(response_obj, "status_code", 0) or 0)
        raw_headers = getattr(response_obj, "headers", None)
        headers_out: dict[str, str] = {}
        if raw_headers is not None:
            try:
                headers_out = {str(k): str(v) for k, v in raw_headers.items()}
            except (TypeError, ValueError):
                headers_out = {}
        return _ws_empty_result(ws_url, status_code, headers_out, duration_ms)
    except ValueError as exc:
        redirect_cause = exc.__cause__
        if isinstance(redirect_cause, websockets.exceptions.InvalidStatus):
            duration_ms = max(0, int(round((time.perf_counter() - started) * 1000)))
            response_obj = redirect_cause.response
            raw_headers = getattr(response_obj, "headers", None)
            headers_out = {}
            if raw_headers is not None:
                try:
                    headers_out = {str(k): str(v) for k, v in raw_headers.items()}
                except (TypeError, ValueError):
                    headers_out = {}
            return _ws_empty_result(
                ws_url,
                int(getattr(response_obj, "status_code", 0) or 0),
                headers_out,
                duration_ms,
            )
        raise

    duration_ms = max(0, int(round((time.perf_counter() - started) * 1000)))
    concat_text = "".join(concat_parts)
    final_close = close_code if close_code is not None else 1000
    return {
        "status_code": 101,
        "ttfb_ms": handshake_ms,
        "duration_ms": duration_ms,
        "headers": response_headers,
        "text": concat_text[:16384],
        "json": last_json,
        "websocket": {
            "url": ws_url,
            "subprotocol": negotiated,
            "close_code": final_close,
            "message_count": len(messages),
            "truncated": truncated,
            "messages": messages,
            "concat_text": concat_text,
            "last_json": last_json,
            "ttfb_ms": handshake_ms,
        },
    }


def _sanitize_multipart_header_value(raw: Any) -> str:
    parts: list[str] = []
    for ch in str(raw or ""):
        code = ord(ch)
        if code == 0x7F or (code < 0x20 and ch != "\\t"):
            continue
        if code > 0x7E:
            parts.append(quote(ch, safe=""))
        else:
            parts.append(ch)
    return "".join(parts).strip(" \\t")


def _decode_multipart_file_item(
    key: str, raw_val: dict[str, Any]
) -> tuple[str, bytes, str]:
    filename = _sanitize_multipart_header_value(
        raw_val.get("filename") or f"{key}.bin"
    ) or f"{key}.bin"
    content_type = _sanitize_multipart_header_value(
        raw_val.get("content_type") or "application/octet-stream"
    ) or "application/octet-stream"
    if "content_base64" in raw_val and raw_val["content_base64"] is not None:
        raw_b64 = str(raw_val["content_base64"])
        if len(raw_b64) > _MAX_MULTIPART_B64_CHARS:
            raise ValueError(
                f"Multipart field '{key}' content_base64 exceeds max limit "
                f"({_MAX_MULTIPART_B64_CHARS} chars)"
            )
        try:
            raw_bytes = base64.b64decode(raw_b64, validate=True)
        except Exception as exc:
            raise ValueError(
                f"Multipart field '{key}' has invalid content_base64"
            ) from exc
    else:
        text_content = raw_val.get("content")
        raw_bytes = ("" if text_content is None else str(text_content)).encode("utf-8")
    return filename, raw_bytes, content_type


def _build_multipart_payload(
    multipart_body: dict[str, Any], ctx: dict[str, Any]
) -> tuple[dict[str, str], list[tuple[str, tuple[str, bytes, str]]]]:
    rendered = render(multipart_body, ctx)
    if not isinstance(rendered, dict):
        raise ValueError("multipart_body must be an object")
    form_fields: dict[str, str] = {}
    file_parts: list[tuple[str, tuple[str, bytes, str]]] = []
    for field_name, raw_val in rendered.items():
        key = str(field_name)
        if isinstance(raw_val, dict) and (
            "filename" in raw_val
            or "content" in raw_val
            or "content_base64" in raw_val
        ):
            file_parts.append((key, _decode_multipart_file_item(key, raw_val)))
        elif isinstance(raw_val, list):
            for item in raw_val:
                if isinstance(item, dict) and (
                    "filename" in item
                    or "content" in item
                    or "content_base64" in item
                ):
                    file_parts.append(
                        (key, _decode_multipart_file_item(key, item))
                    )
        elif raw_val is not None:
            form_fields[key] = str(raw_val)
    return form_fields, file_parts


def _parse_content_disposition_filename(
    headers_lower: dict[str, str]
) -> str | None:
    cd = headers_lower.get("content-disposition") or ""
    if not cd:
        return None
    lower = cd.lower()
    star_idx = lower.find("filename*=")
    if star_idx != -1:
        raw_star = cd[star_idx + len("filename*=") :].split(";", 1)[0].strip()
        if "''" in raw_star:
            raw_star = raw_star.split("''", 1)[1]
        raw_star = unquote(raw_star.strip().strip('"'))
        if raw_star:
            return raw_star
    plain_idx = lower.find("filename=")
    if plain_idx != -1:
        raw_plain = cd[plain_idx + len("filename=") :].split(";", 1)[0].strip()
        if raw_plain.startswith('"') and raw_plain.endswith('"') and len(raw_plain) >= 2:
            raw_plain = raw_plain[1:-1]
        elif " " in raw_plain:
            raw_plain = raw_plain.split(" ", 1)[0]
        raw_plain = raw_plain.strip()
        if raw_plain:
            return raw_plain
    return None


def _strict_deep_equal(actual: Any, expected: Any, _depth: int = 0) -> bool:
    if _depth > _MAX_STRICT_DEEP_EQUAL_DEPTH:
        return False
    if isinstance(actual, bool) != isinstance(expected, bool):
        return False
    if isinstance(actual, dict) and isinstance(expected, dict):
        if actual.keys() != expected.keys():
            return False
        return all(
            _strict_deep_equal(actual[key], expected[key], _depth=_depth + 1)
            for key in actual
        )
    if isinstance(actual, (list, tuple)) and isinstance(expected, (list, tuple)):
        if isinstance(actual, tuple) != isinstance(expected, tuple):
            return False
        if len(actual) != len(expected):
            return False
        return all(
            _strict_deep_equal(a_item, e_item, _depth=_depth + 1)
            for a_item, e_item in zip(actual, expected, strict=True)
        )
    return bool(actual == expected)


def _json_values_equal(actual: Any, expected: Any) -> bool:
    return _strict_deep_equal(actual, expected)


def _var_values_equal(actual: Any, expected: Any) -> bool:
    if isinstance(actual, bool) != isinstance(expected, bool):
        return False
    if isinstance(actual, (dict, list, tuple)) or isinstance(
        expected, (dict, list, tuple)
    ):
        return _strict_deep_equal(actual, expected)
    if type(actual) is type(expected):
        return bool(actual == expected)
    if isinstance(actual, (int, float, str)) and isinstance(
        expected, (int, float, str)
    ):
        return str(actual) == str(expected)
    return bool(actual == expected)


def _as_finite_number(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        num = float(value)
        return num if math.isfinite(num) else None
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return None
        try:
            num = float(stripped)
        except ValueError:
            return None
        return num if math.isfinite(num) else None
    return None


def _match_status_code(
    got: int, expected: Any, *, strict_list: bool = False
) -> bool:
    if isinstance(expected, list):
        allowed: list[int] = []
        for item in expected:
            if not isinstance(item, bool) and isinstance(item, (int, float, str)):
                try:
                    allowed.append(int(item))
                except (TypeError, ValueError):
                    if strict_list:
                        return False
                    continue
        return bool(allowed) and got in allowed
    if isinstance(expected, bool) or not isinstance(expected, (int, float, str)):
        return False
    try:
        return got == int(expected)
    except (TypeError, ValueError):
        return False


def _body_text(response_text: str | None, response_json: Any) -> str:
    if response_text is not None:
        return response_text
    return (
        json.dumps(response_json, ensure_ascii=False)
        if response_json is not None
        else ""
    )


def _evaluate_jsonpath_target(
    response_json: Any, target: str
) -> tuple[bool, Any, str | None]:
    if response_json is None:
        return False, None, "Response body is not valid JSON"
    if not target:
        return False, None, "Assertion target JSONPath is empty"
    try:
        matches = jsonpath_parse(target).find(response_json)
    except Exception as exc:
        return False, None, f"Invalid JSONPath '{target}': {exc}"
    if not matches:
        return False, None, f"JSONPath '{target}' matched no value"
    return True, matches[0].value, None


def _normalize_openapi_schema_for_jsonschema(
    node: Any,
    _depth: int = 0,
    _max_depth: int = _MAX_SCHEMA_NORMALIZE_DEPTH,
) -> Any:
    if _depth > _max_depth:
        return node
    if isinstance(node, list):
        return [
            _normalize_openapi_schema_for_jsonschema(
                item, _depth=_depth + 1, _max_depth=_max_depth
            )
            for item in node
        ]
    if not isinstance(node, dict):
        return node
    normalized: dict[str, Any] = {}
    for key, val in node.items():
        if key == "nullable":
            continue
        normalized[key] = _normalize_openapi_schema_for_jsonschema(
            val, _depth=_depth + 1, _max_depth=_max_depth
        )
    if node.get("nullable") is True:
        schema_type = normalized.get("type")
        if isinstance(schema_type, str):
            if schema_type != "null":
                normalized["type"] = [schema_type, "null"]
        elif isinstance(schema_type, list):
            if "null" not in schema_type:
                normalized["type"] = [*schema_type, "null"]
        else:
            for composite_key in ("anyOf", "oneOf"):
                variants = normalized.get(composite_key)
                if isinstance(variants, list):
                    if not any(
                        isinstance(v, dict) and v.get("type") == "null"
                        for v in variants
                    ):
                        variants.append({"type": "null"})
                    break
    return normalized


def _assert_safe_local_json_schema(
    schema_obj: Any,
    *,
    max_depth: int = _MAX_SCHEMA_DEPTH,
    max_nodes: int = _MAX_SCHEMA_NODES,
) -> str | None:
    stack: list[tuple[Any, int]] = [(schema_obj, 0)]
    visited = 0
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            return f"JSON Schema exceeds maximum nesting depth ({max_depth})"
        visited += 1
        if visited > max_nodes:
            return f"JSON Schema exceeds maximum node budget ({max_nodes})"
        if isinstance(node, dict):
            for ref_key in ("$ref", "$dynamicRef"):
                if ref_key not in node:
                    continue
                ref_val = node[ref_key]
                is_local_ref = (
                    isinstance(ref_val, str)
                    and ref_val.strip().startswith("#")
                    and "://" not in ref_val
                )
                if not is_local_ref:
                    return (
                        f"External or unsupported JSON Schema {ref_key} "
                        f"is forbidden: {ref_val!r}"
                    )
            if "pattern" in node:
                pattern_val = node.get("pattern")
                if isinstance(pattern_val, str):
                    if len(pattern_val) > _MAX_REGEX_EXPRESSION_LEN:
                        return (
                            "JSON Schema rejected regex pattern exceeding maximum "
                            f"length ({_MAX_REGEX_EXPRESSION_LEN}) in 'pattern'"
                        )
                    if _is_unsafe_regex_pattern(pattern_val):
                        return "JSON Schema rejected unsafe regex pattern in 'pattern'"
            if "patternProperties" in node:
                pat_props = node.get("patternProperties")
                if isinstance(pat_props, dict):
                    if len(pat_props) > max_nodes:
                        return f"JSON Schema exceeds maximum node budget ({max_nodes})"
                    for pat_key in pat_props:
                        key_text = str(pat_key)
                        if len(key_text) > _MAX_REGEX_EXPRESSION_LEN:
                            return (
                                "JSON Schema rejected regex pattern exceeding maximum "
                                f"length ({_MAX_REGEX_EXPRESSION_LEN}) in "
                                "'patternProperties'"
                            )
                        if _is_unsafe_regex_pattern(key_text):
                            return (
                                "JSON Schema rejected unsafe regex pattern in "
                                "'patternProperties'"
                            )
            for child in node.values():
                stack.append((child, depth + 1))
        elif isinstance(node, list):
            for child in node:
                stack.append((child, depth + 1))
    return None


def _resolve_json_schema_for_assertion(
    expected: Any,
    status_code: int,
    endpoint_response_schema: dict[str, Any] | None,
) -> tuple[dict[str, Any] | None, str | None]:
    raw_schema: dict[str, Any] | None = None
    if isinstance(expected, dict) and expected:
        raw_schema = expected
    else:
        if (
            expected is not None
            and expected != ""
            and expected != "endpoint"
            and expected != {}
        ):
            return None, f"Invalid json_schema expected value: {expected!r}"
        if (
            not isinstance(endpoint_response_schema, dict)
            or not endpoint_response_schema
        ):
            return None, "No response_schema available on endpoint or assertion expected"
        responses = endpoint_response_schema.get("responses")
        error_responses = endpoint_response_schema.get("error_responses")
        for source_map in (responses, error_responses):
            if not isinstance(source_map, dict):
                continue
            for candidate_code in (
                str(status_code),
                str(endpoint_response_schema.get("status_code", "")),
                "default",
            ):
                if not candidate_code:
                    continue
                entry = source_map.get(candidate_code)
                if (
                    isinstance(entry, dict)
                    and isinstance(entry.get("schema"), dict)
                    and entry["schema"]
                ):
                    raw_schema = entry["schema"]
                    break
            if raw_schema is not None:
                break
        if raw_schema is None:
            primary_schema = endpoint_response_schema.get("schema")
            if isinstance(primary_schema, dict) and primary_schema:
                raw_schema = primary_schema
            elif (
                "type" in endpoint_response_schema
                or "properties" in endpoint_response_schema
            ):
                raw_schema = endpoint_response_schema
            else:
                return (
                    None,
                    "Endpoint response_schema contains no JSON Schema definition",
                )
    safety_err = _assert_safe_local_json_schema(raw_schema)
    if safety_err is not None:
        return None, safety_err
    return _normalize_openapi_schema_for_jsonschema(raw_schema), None


_NUM_OPS: dict[str, tuple[Any, str]] = {
    "eq": (lambda a, b: a == b, "equal to"),
    "gt": (lambda a, b: a > b, "greater than"),
    "gte": (lambda a, b: a >= b, "greater than or equal to"),
    "lt": (lambda a, b: a < b, "less than"),
    "lte": (lambda a, b: a <= b, "less than or equal to"),
}
_LOAD_METRIC_MAP: dict[str, tuple[str, str]] = {
    "p95_latency_lt": ("p95_ms", "lt"),
    "p99_latency_lt": ("p99_ms", "lt"),
    "error_rate_lt": ("error_rate", "lt"),
    "rps_gt": ("rps", "gt"),
    "success_count_lte": ("success_count", "lte"),
}
_TYPE_NAME_MAP = {
    bool: "boolean",
    int: "integer",
    float: "number",
    str: "string",
    list: "array",
    dict: "object",
}
_ALLOWED_JSON_TYPES = frozenset(
    {
        "string",
        "integer",
        "number",
        "boolean",
        "array",
        "object",
        "null",
        "not_null",
    }
)


def _parse_exists_expected(expected: Any) -> bool:
    if expected is None:
        return True
    if isinstance(expected, bool):
        return expected
    if isinstance(expected, str):
        unresolved = find_unresolved_placeholders(expected)
        if unresolved:
            raise ValueError(
                "Unresolved template variable(s) in assertion: "
                + ", ".join(unresolved[:6])
            )
        norm = expected.strip().lower()
        if norm in {"", "true", "1", "yes"}:
            return True
        if norm in {"false", "0", "no"}:
            return False
        raise ValueError(
            f"Invalid boolean expected value for exists assertion: {expected!r}"
        )
    return bool(expected)


def _resolve_var_path(ctx: dict[str, Any], raw_expr: str) -> tuple[bool, Any]:
    """支持扁平变量名与点路径（dict 键/list 下标）查找。"""
    key = str(raw_expr or "").strip()
    if key in ctx:
        return True, ctx[key]
    if "." in key:
        curr: Any = ctx
        for part in key.split("."):
            if isinstance(curr, dict) and part in curr:
                curr = curr[part]
            elif isinstance(curr, (list, tuple)):
                try:
                    idx = int(part)
                except ValueError:
                    return False, None
                if idx < -len(curr) or idx >= len(curr):
                    return False, None
                curr = curr[idx]
            else:
                return False, None
        return True, curr
    return False, None


def _jsonpath_values(data: Any, expr: str) -> list[Any]:
    if data is None or not expr:
        return []
    return [m.value for m in jsonpath_parse(expr).find(data)]


def _lookup_ctx_var(ctx: dict[str, Any], raw_key: str) -> tuple[bool, Any]:
    key = str(raw_key or "").strip()
    if key in ctx:
        return True, ctx[key]
    if "." in key:
        curr: Any = ctx
        for part in key.split("."):
            if isinstance(curr, dict) and part in curr:
                curr = curr[part]
            else:
                return False, None
        return True, curr
    return False, None


def _when_matches(when: Any, ctx: dict[str, Any]) -> bool:
    if not isinstance(when, dict):
        return True
    raw_left = str(when.get("left") or "").strip()
    if not raw_left:
        return True
    if "{{" in raw_left:
        left_val = render(raw_left, ctx)
        if isinstance(left_val, str) and "{{" in left_val:
            left_val = None
    else:
        found, direct = _lookup_ctx_var(ctx, raw_left)
        left_val = direct if found else None
    right_val = render(when.get("right", ""), ctx)
    op = str(when.get("operator") or "eq").strip().lower()
    def _empty(val: Any) -> bool:
        if val is None:
            return True
        if isinstance(val, str):
            return val.strip() == ""
        if isinstance(val, (list, dict, set, tuple)):
            return len(val) == 0
        return False
    def _eq(a: Any, b: Any) -> bool:
        return a == b if type(a) is type(b) else str(a) == str(b)
    if op == "empty":
        return _empty(left_val)
    if op == "not_empty":
        return not _empty(left_val)
    if op == "eq":
        return _eq(left_val, right_val)
    if op == "ne":
        return not _eq(left_val, right_val)
    if op == "contains":
        if isinstance(left_val, (list, tuple, set)):
            return right_val in left_val
        if isinstance(left_val, dict):
            return str(right_val) in left_val
        return left_val is not None and str(right_val) in str(left_val)
    if op == "not_contains":
        if isinstance(left_val, (list, tuple, set)):
            return right_val not in left_val
        if isinstance(left_val, dict):
            return str(right_val) not in left_val
        return left_val is None or str(right_val) not in str(left_val)
    return False


def extract_vars(
    rules: list[dict[str, Any]],
    resp: httpx.Response,
    resp_json: Any,
    ctx: dict[str, Any],
    *,
    sse_concat_text: str | None = None,
    ws_concat_text: str | None = None,
) -> None:
    for rule in rules or []:
        if not isinstance(rule, dict):
            continue
        var_name = str(rule.get("var_name") or "").strip()
        if not var_name:
            continue
        source = str(rule.get("source") or "json").strip().lower()
        expr = str(rule.get("expression") or rule.get("jsonpath") or "").strip()
        match_mode = str(rule.get("match_mode") or "first").strip().lower()
        if match_mode not in {"first", "all", "count", "last"}:
            match_mode = "first"
        found: list[Any] = []
        validation_error: str | None = None
        extract_error: str | None = None
        if source == "json":
            if resp_json is None:
                extract_error = f"Extract '{var_name}': response body is not valid JSON"
            elif not expr:
                extract_error = f"Extract '{var_name}': empty JSONPath expression"
            else:
                try:
                    found = _jsonpath_values(resp_json, expr)
                except Exception as exc:
                    extract_error = (
                        f"Extract '{var_name}': invalid JSONPath '{expr}': {exc}"
                    )
        elif source == "header":
            if not expr:
                extract_error = f"Extract '{var_name}': empty header name"
            else:
                headers_lower = {
                    str(k).strip().lower(): str(v) for k, v in resp.headers.items()
                }
                if expr.lower() in headers_lower:
                    found = [headers_lower[expr.lower()]]
        elif source == "cookie":
            if not expr:
                extract_error = f"Extract '{var_name}': empty cookie name"
            else:
                try:
                    val = resp.cookies.get(expr)
                except RuntimeError:
                    val = None
                if val is None:
                    for sc in resp.headers.get_list("set-cookie"):
                        first_pair = sc.split(";", 1)[0].strip()
                        if "=" in first_pair:
                            ck_name, ck_val = first_pair.split("=", 1)
                            if ck_name.strip() == expr:
                                val = ck_val.strip()
                                break
                if val is not None:
                    found = [val]
        elif source == "regex":
            if not expr:
                validation_error = f"Extract '{var_name}': empty regex pattern"
            elif len(expr) > _MAX_REGEX_EXPRESSION_LEN:
                validation_error = (
                    f"Extract '{var_name}': regex pattern exceeds max length "
                    f"({_MAX_REGEX_EXPRESSION_LEN})"
                )
            elif _is_unsafe_regex_pattern(expr):
                validation_error = (
                    f"Extract '{var_name}': rejected regex with unsafe "
                    "nested quantifiers"
                )
            else:
                try:
                    m = re.search(expr, resp.text[:_MAX_REGEX_INPUT_CHARS])
                except re.error as exc:
                    validation_error = (
                        f"Extract '{var_name}': invalid regex '{expr}': {exc}"
                    )
                else:
                    if m:
                        group_val = (
                            m.group(1)
                            if m.lastindex and m.lastindex >= 1
                            else m.group(0)
                        )
                        found = [group_val]
        elif source == "text":
            expr_low = expr.lower()
            if expr_low == "sse_concat":
                if sse_concat_text is not None:
                    found = [sse_concat_text]
                else:
                    extract_error = (
                        f"Extract '{var_name}': sse_concat requires stream_mode='sse'"
                    )
            elif expr_low == "ws_concat":
                if ws_concat_text is not None:
                    found = [ws_concat_text]
                else:
                    extract_error = (
                        f"Extract '{var_name}': ws_concat requires websocket request"
                    )
            else:
                found = [resp.text.strip() if expr_low == "strip" else resp.text]
        elif source == "binary":
            key_expr = (expr or "sha256").strip().lower()
            if key_expr == "sha256":
                found = [hashlib.sha256(resp.content).hexdigest()]
            elif key_expr == "byte_length":
                found = [len(resp.content)]
            elif key_expr == "filename":
                headers_lower = {
                    str(k).strip().lower(): str(v)
                    for k, v in resp.headers.items()
                }
                fname = _parse_content_disposition_filename(headers_lower)
                if fname:
                    found = [fname]
            else:
                validation_error = (
                    f"Extract '{var_name}': unsupported binary expression "
                    f"'{expr}'"
                )
        else:
            validation_error = (
                f"Extract '{var_name}': unsupported extract source '{source}'"
            )
        if validation_error is not None:
            raise ValueError(validation_error)
        if match_mode == "count" and extract_error is None:
            ctx[var_name] = len(found)
            continue
        if not found:
            if "default" in rule and rule["default"] is not None:
                ctx[var_name] = rule["default"]
            elif rule.get("required"):
                raise AssertionError(
                    extract_error
                    or f"Required extract var {var_name!r} not found ({source}:{expr})"
                )
            continue
        if match_mode == "all":
            ctx[var_name] = found
        elif match_mode == "last":
            ctx[var_name] = found[-1]
        else:
            ctx[var_name] = found[0]


def check_assertions(
    assertions: list[dict[str, Any]],
    resp: httpx.Response,
    resp_json: Any,
    duration_ms: float,
    ctx: dict[str, Any],
    repeat_statuses: list[int] | None = None,
    sse_metrics: dict[str, Any] | None = None,
    ws_metrics: dict[str, Any] | None = None,
    load_metrics: dict[str, Any] | None = None,
    repeat_responses_json: list[Any] | None = None,
    endpoint_response_schema: dict[str, Any] | None = None,
) -> None:
    headers_lower = {
        str(k).strip().lower(): str(v) for k, v in resp.headers.items()
    }
    for rule in assertions or []:
        if not isinstance(rule, dict):
            raise AssertionError(f"Invalid assertion rule: {rule!r}")
        a_type = rule.get("type")
        target = str(render(rule.get("target", ""), ctx))
        expected = render(rule.get("expected"), ctx)
        unresolved_tokens = find_unresolved_placeholders(
            {"target": target, "expected": expected}
        )
        if unresolved_tokens:
            raise AssertionError(
                "Unresolved template variable(s) in assertion: "
                + ", ".join(str(tok) for tok in unresolved_tokens[:6])
            )
        if a_type == "status_code":
            norm_exp: Any = expected
            if isinstance(expected, str) and expected.strip().startswith("["):
                try:
                    parsed_codes = _safe_json_loads(expected)
                    if isinstance(parsed_codes, list):
                        norm_exp = parsed_codes
                except ValueError:
                    pass
            assert _match_status_code(resp.status_code, norm_exp), (
                f"Expected status_code {expected!r}, got {resp.status_code}"
            )
        elif a_type == "jsonpath_eq":
            matched, actual, err = _evaluate_jsonpath_target(resp_json, target)
            assert matched, err or "JSONPath lookup failed"
            assert _json_values_equal(actual, expected), (
                f"JSONPath '{target}' expected {expected!r}, got {actual!r}"
            )
        elif a_type == "jsonpath_ne":
            matched, actual, err = _evaluate_jsonpath_target(resp_json, target)
            assert matched, err or "JSONPath lookup failed"
            assert not _json_values_equal(actual, expected), (
                f"JSONPath '{target}' expected not equal to {expected!r}, "
                f"got {actual!r}"
            )
        elif a_type == "jsonpath_in":
            matched, actual, err = _evaluate_jsonpath_target(resp_json, target)
            assert matched, err or "JSONPath lookup failed"
            assert isinstance(expected, list) and bool(expected), (
                f"jsonpath_in requires a non-empty list as expected, got {expected!r}"
            )
            assert any(_json_values_equal(actual, item) for item in expected), (
                f"JSONPath '{target}' value {actual!r} not in expected set {expected!r}"
            )
        elif a_type == "jsonpath_contains":
            matched, actual, err = _evaluate_jsonpath_target(resp_json, target)
            assert matched, err or "JSONPath lookup failed"
            contains_ok = False
            if isinstance(actual, str):
                contains_ok = str(expected) in actual
            elif isinstance(actual, (list, tuple, set)):
                contains_ok = any(
                    _json_values_equal(item, expected) for item in actual
                )
            elif isinstance(actual, dict):
                contains_ok = (
                    all(
                        k in actual and _json_values_equal(actual[k], v)
                        for k, v in expected.items()
                    )
                    if isinstance(expected, dict)
                    else expected in actual
                )
            else:
                raise AssertionError(
                    f"JSONPath '{target}' value of type {type(actual).__name__} "
                    "does not support contains check"
                )
            assert contains_ok, (
                f"JSONPath '{target}' value {actual!r} does not contain {expected!r}"
            )
        elif a_type == "jsonpath_exists":
            try:
                want_exists = _parse_exists_expected(expected)
            except ValueError as exc:
                raise AssertionError(str(exc)) from None
            if resp_json is None:
                passed = not want_exists
                assert passed, "Response body is not valid JSON"
            elif not target:
                raise AssertionError("Assertion target JSONPath is empty")
            else:
                try:
                    actual_exists = bool(jsonpath_parse(target).find(resp_json))
                except Exception as exc:
                    raise AssertionError(
                        f"Invalid JSONPath '{target}': {exc}"
                    ) from None
                assert actual_exists is want_exists, (
                    f"JSONPath '{target}' existence expected {want_exists}, "
                    f"got {actual_exists}"
                )
        elif a_type == "response_time_lt":
            if isinstance(expected, bool) or not isinstance(
                expected, (int, float, str)
            ):
                raise AssertionError(
                    f"Invalid response_time_lt threshold: {expected!r}"
                )
            try:
                exp_float = float(expected)
            except (TypeError, ValueError):
                raise AssertionError(
                    f"Invalid response_time_lt threshold: {expected!r}"
                ) from None
            assert float(duration_ms) < exp_float, (
                f"Response time {duration_ms}ms was not less than {expected}ms"
            )
        elif a_type == "json_schema":
            schema_obj, schema_err = _resolve_json_schema_for_assertion(
                expected, resp.status_code, endpoint_response_schema
            )
            assert schema_err is None and schema_obj is not None, (
                schema_err or "Missing JSON Schema"
            )
            if target.strip() and target.strip() != "$":
                matched, target_data, lookup_err = _evaluate_jsonpath_target(
                    resp_json, target
                )
                assert matched, lookup_err or "JSONPath lookup failed"
            elif resp_json is None:
                raise AssertionError("Response body is not valid JSON")
            else:
                target_data = resp_json
            safety_err = _assert_safe_local_json_schema(schema_obj)
            assert safety_err is None, safety_err or "Unsafe JSON Schema"
            from jsonschema import Draft202012Validator
            from jsonschema.exceptions import SchemaError
            from referencing import Registry
            from referencing.exceptions import Unresolvable
            try:
                Draft202012Validator.check_schema(schema_obj)
                validator = Draft202012Validator(
                    schema_obj, registry=Registry()
                )
                schema_errors = sorted(
                    validator.iter_errors(target_data),
                    key=lambda err: list(err.path),
                )
            except SchemaError as exc:
                raise AssertionError(
                    f"Invalid JSON Schema definition: {exc.message}"
                ) from None
            except (Unresolvable, RecursionError) as exc:
                raise AssertionError(
                    f"JSON Schema resolution failed: {exc}"
                ) from None
            if schema_errors:
                first_err = schema_errors[0]
                err_path = ".".join(str(p) for p in first_err.path) or "$"
                raise AssertionError(
                    f"JSON Schema mismatch at '{err_path}': {first_err.message}"
                )
        elif a_type in {"header_eq", "header_exists", "header_contains"}:
            header_name = target.strip()
            assert header_name, "Assertion target header name is empty"
            if a_type == "header_exists":
                try:
                    want_exists = _parse_exists_expected(expected)
                except ValueError as exc:
                    raise AssertionError(str(exc)) from None
                has_hdr = target.lower() in {k.lower() for k in resp.headers}
                assert has_hdr == want_exists, (
                    f"Header '{header_name}' existence expected {want_exists}, "
                    f"got {has_hdr}"
                )
            elif header_name.lower() not in headers_lower:
                raise AssertionError(f"Response header '{header_name}' not found")
            else:
                actual_hdr = headers_lower[header_name.lower()]
                exp_s = "" if expected is None else str(expected)
                if a_type == "header_eq":
                    assert actual_hdr == exp_s, (
                        f"Header '{header_name}' expected {exp_s!r}, "
                        f"got {actual_hdr!r}"
                    )
                else:
                    assert exp_s.lower() in actual_hdr.lower(), (
                        f"Header '{header_name}' value {actual_hdr!r} "
                        f"does not contain {exp_s!r}"
                    )
        elif a_type == "body_not_contains":
            eff_text = _body_text(resp.text, resp_json)
            if isinstance(expected, list):
                needles = [
                    str(item)
                    for item in expected
                    if item is not None and str(item)
                ]
            elif expected is not None and str(expected):
                needles = [str(expected)]
            else:
                needles = []
            assert needles, (
                "body_not_contains requires non-empty forbidden substring(s)"
            )
            lowered = eff_text.lower()
            hits = [n for n in needles if n.lower() in lowered]
            assert not hits, (
                "Response body contains forbidden leak/error pattern(s): "
                + ", ".join(repr(x) for x in hits)
            )
        elif a_type == "body_contains":
            eff_text = _body_text(resp.text, resp_json)
            needle = "" if expected is None else str(expected)
            assert needle, "body_contains requires a non-empty expected substring"
            assert needle in eff_text, f"Response body does not contain {needle!r}"
        elif a_type in {"jsonpath_all_eq", "jsonpath_any_eq"}:
            if resp_json is None:
                raise AssertionError("Response body is not valid JSON")
            assert target, "Assertion target JSONPath is empty"
            try:
                values = [
                    m.value for m in jsonpath_parse(target).find(resp_json)
                ]
            except Exception as exc:
                raise AssertionError(
                    f"Invalid JSONPath '{target}': {exc}"
                ) from None
            assert values, f"JSONPath '{target}' matched no elements"
            fn = all if a_type == "jsonpath_all_eq" else any
            desc = (
                "all elements"
                if a_type == "jsonpath_all_eq"
                else "at least one element"
            )
            assert fn(_json_values_equal(v, expected) for v in values), (
                f"JSONPath '{target}' expected {desc} == {expected!r}, "
                f"got {values!r}"
            )
        elif a_type in {
            "jsonpath_len_eq",
            "jsonpath_len_gte",
            "jsonpath_len_lte",
        }:
            matched, value, err = _evaluate_jsonpath_target(resp_json, target)
            assert matched, err or "JSONPath lookup failed"
            if not isinstance(value, (list, dict, str)):
                raise AssertionError(
                    f"JSONPath '{target}' value of type "
                    f"{type(value).__name__} has no length"
                )
            actual_len = len(value)
            exp_num = _as_finite_number(expected)
            assert exp_num is not None and exp_num.is_integer(), (
                f"Invalid integer length threshold {expected!r} for {a_type}"
            )
            op_fn, op_txt = _NUM_OPS[a_type.removeprefix("jsonpath_len_")]
            assert op_fn(actual_len, int(exp_num)), (
                f"JSONPath '{target}' length {actual_len} was not {op_txt} "
                f"{int(exp_num)}"
            )
        elif a_type == "jsonpath_regex":
            matched, value, err = _evaluate_jsonpath_target(resp_json, target)
            assert matched, err or "JSONPath lookup failed"
            pattern = "" if expected is None else str(expected)
            assert pattern, "jsonpath_regex requires a non-empty regex pattern"
            assert len(pattern) <= _MAX_REGEX_EXPRESSION_LEN, (
                f"Regex pattern exceeds max length ({_MAX_REGEX_EXPRESSION_LEN})"
            )
            assert not _is_unsafe_regex_pattern(pattern), (
                "Rejected regex with unsafe nested quantifiers"
            )
            assert isinstance(value, str), (
                f"JSONPath '{target}' value of type {type(value).__name__} "
                "cannot match regex"
            )
            try:
                passed_regex = (
                    re.search(pattern, value[:_MAX_REGEX_INPUT_CHARS]) is not None
                )
            except re.error as exc:
                raise AssertionError(
                    f"Invalid regex '{pattern}': {exc}"
                ) from None
            assert passed_regex, (
                f"JSONPath '{target}' value {value!r} did not match regex "
                f"{pattern!r}"
            )
        elif a_type == "jsonpath_type":
            matched, value, err = _evaluate_jsonpath_target(resp_json, target)
            assert matched, err or "JSONPath lookup failed"
            exp_type = str(expected or "").strip().lower()
            actual_type = (
                "null"
                if value is None
                else _TYPE_NAME_MAP.get(type(value), type(value).__name__)
            )
            assert exp_type in _ALLOWED_JSON_TYPES, (
                f"Unsupported jsonpath_type expected value: {expected!r}"
            )
            passed_type = (
                value is not None
                if exp_type == "not_null"
                else (
                    actual_type in {"integer", "number"}
                    if exp_type == "number"
                    else actual_type == exp_type
                )
            )
            assert passed_type, (
                f"JSONPath '{target}' expected type '{exp_type}', "
                f"got '{actual_type}'"
            )
        elif a_type == "binary_sha256_eq":
            exp_hex = str(expected or "").strip().lower()
            assert exp_hex, (
                "binary_sha256_eq requires an expected SHA-256 hex digest"
            )
            actual_sha = hashlib.sha256(resp.content).hexdigest()
            assert actual_sha == exp_hex, (
                f"Binary SHA-256 expected {exp_hex!r}, got {actual_sha!r}"
            )
        elif a_type == "binary_size_gte":
            exp_num = _as_finite_number(expected)
            assert exp_num is not None and exp_num >= 0, (
                f"Invalid binary_size_gte threshold: {expected!r}"
            )
            actual_size = len(resp.content)
            assert float(actual_size) >= exp_num, (
                f"Response byte size {actual_size} was less than {expected!r}"
            )
        elif a_type == "repeat_statuses_eq":
            statuses = list(repeat_statuses or [])
            assert len(statuses) >= 2, (
                "repeat_statuses_eq requires repeat >= 2 execution"
            )
            assert isinstance(expected, list) and len(expected) == len(statuses), (
                f"repeat_statuses_eq expected sequence length {len(statuses)}, "
                f"got {expected!r}"
            )
            bad_idx = next(
                (
                    i
                    for i, (g, e) in enumerate(
                        zip(statuses, expected, strict=True)
                    )
                    if not _match_status_code(g, e, strict_list=True)
                ),
                None,
            )
            assert bad_idx is None, (
                f"Repeat attempt #{bad_idx + 1} expected status "
                f"{expected[bad_idx]!r}, got {statuses[bad_idx]}"
            )
        elif a_type == "repeat_consistent_jsonpath":
            statuses = list(repeat_statuses or [])
            resp_jsons = list(repeat_responses_json or [])
            assert len(statuses) >= 2 and len(resp_jsons) >= 2, (
                "repeat_consistent_jsonpath requires repeat >= 2 execution"
            )
            assert target.strip(), "Assertion target JSONPath is empty"
            ok_indices = [
                i for i, code in enumerate(statuses) if 200 <= code < 300
            ]
            assert ok_indices, (
                "repeat_consistent_jsonpath found no 2xx responses across repeat: "
                f"{statuses!r}"
            )
            vals: list[Any] = []
            for idx in ok_indices:
                rj = resp_jsons[idx] if idx < len(resp_jsons) else None
                matched, val, lookup_err = _evaluate_jsonpath_target(rj, target)
                if not matched:
                    raise AssertionError(f"Repeat #{idx + 1}: {lookup_err}")
                vals.append(val)
            if len(ok_indices) >= 2:
                assert all(
                    _json_values_equal(vals[0], item) for item in vals[1:]
                ), f"Repeat responses for '{target}' were inconsistent: {vals!r}"
            else:
                non_ok = [
                    c for i, c in enumerate(statuses) if i not in ok_indices
                ]
                if str(expected or "").strip().lower() == "strict":
                    raise AssertionError(
                        "Strict repeat consistency expected all 2xx, "
                        f"got {statuses!r}"
                    )
                assert ok_indices[0] == 0 and all(
                    c in {304, 400, 409, 422} for c in non_ok
                ), (
                    "Repeat responses did not stay consistent or reject "
                    f"duplicates cleanly: {statuses!r}"
                )
        elif a_type in {
            "jsonpath_gt",
            "jsonpath_gte",
            "jsonpath_lt",
            "jsonpath_lte",
        }:
            matched, value, err = _evaluate_jsonpath_target(resp_json, target)
            assert matched, err or "JSONPath lookup failed"
            a_num = _as_finite_number(value)
            e_num = _as_finite_number(expected)
            assert a_num is not None, (
                f"JSONPath '{target}' value {value!r} is not a finite number "
                f"for {a_type}"
            )
            assert e_num is not None, (
                f"Invalid numeric threshold {expected!r} for {a_type}"
            )
            op_fn, op_desc = _NUM_OPS[a_type.removeprefix("jsonpath_")]
            assert op_fn(a_num, e_num), (
                f"JSONPath '{target}' value {value!r} was not {op_desc} "
                f"{expected!r}"
            )
        elif a_type in _LOAD_METRIC_MAP:
            metrics = load_metrics if isinstance(load_metrics, dict) else {}
            metric_key, op = _LOAD_METRIC_MAP[a_type]
            assert metric_key in metrics, (
                f"Load metric '{metric_key}' not available "
                "(requires load_profile)"
            )
            metric_val = metrics[metric_key]
            a_num = _as_finite_number(metric_val)
            e_num = _as_finite_number(expected)
            assert a_num is not None and e_num is not None, (
                f"Invalid numeric values for {a_type}: "
                f"actual={metric_val!r}, expected={expected!r}"
            )
            op_fn, op_desc = _NUM_OPS[op]
            assert op_fn(a_num, e_num), (
                f"{metric_key}={a_num} was not {op_desc} {e_num}"
            )
        elif a_type == "ttfb_lt":
            actual_ttfb: Any = None
            ttfb_source: str | None = None
            ws_info = _resolve_ws_metrics(ws_metrics)
            if sse_metrics is not None and sse_metrics.get("ttfb_ms") is not None:
                ttfb_source = "SSE"
                actual_ttfb = sse_metrics.get("ttfb_ms")
            elif ws_info is not None and ws_info.get("ttfb_ms") is not None:
                ttfb_source = "WebSocket"
                actual_ttfb = ws_info.get("ttfb_ms")
            assert ttfb_source is not None, (
                "TTFB metric 'ttfb_ms' not available "
                "(requires stream_mode='sse' or websocket)"
            )
            a_num = _as_finite_number(actual_ttfb)
            e_num = _as_finite_number(expected)
            assert a_num is not None and e_num is not None and e_num > 0, (
                f"Invalid ttfb_lt threshold: {expected!r}"
            )
            assert a_num < e_num, (
                f"{ttfb_source} TTFB {a_num}ms was not less than {e_num}ms"
            )
        elif a_type == "sse_event_count_gte":
            assert (
                isinstance(sse_metrics, dict)
                and sse_metrics.get("event_count") is not None
            ), (
                "SSE metric 'event_count' not available "
                "(requires stream_mode='sse')"
            )
            actual_count = int(sse_metrics["event_count"])
            e_num = _as_finite_number(expected)
            assert e_num is not None and e_num >= 0 and e_num.is_integer(), (
                f"Invalid integer threshold for sse_event_count_gte: {expected!r}"
            )
            assert actual_count >= int(e_num), (
                f"SSE event_count {actual_count} was less than {int(e_num)}"
            )
        elif a_type == "sse_any_data_contains":
            assert isinstance(sse_metrics, dict), (
                "SSE events not available (requires stream_mode='sse')"
            )
            needle = "" if expected is None else str(expected)
            assert needle, (
                "sse_any_data_contains requires a non-empty expected substring"
            )
            raw_events = (
                sse_metrics.get("all_events")
                if isinstance(sse_metrics.get("all_events"), list)
                else sse_metrics.get("events")
            )
            events_list = raw_events if isinstance(raw_events, list) else []
            event_filter = target.strip()
            matched_data: str | None = None
            for ev in events_list:
                if not isinstance(ev, dict) or ev.get("is_sentinel"):
                    continue
                if (
                    event_filter
                    and str(ev.get("event") or "message") != event_filter
                ):
                    continue
                ev_data = str(ev.get("data") or "")
                if needle in ev_data:
                    matched_data = ev_data[:500]
                    break
            scope = f"event='{event_filter}' " if event_filter else ""
            assert matched_data is not None, (
                f"No SSE {scope}event data contained {needle!r}"
            )
        elif a_type == "sse_concat_contains":
            assert isinstance(sse_metrics, dict), (
                "SSE concat_text not available (requires stream_mode='sse')"
            )
            needle = "" if expected is None else str(expected)
            assert needle, (
                "sse_concat_contains requires a non-empty expected substring"
            )
            full_concat = str(
                sse_metrics.get("full_concat_text")
                if sse_metrics.get("full_concat_text") is not None
                else sse_metrics.get("concat_text") or ""
            )
            assert needle in full_concat, (
                f"SSE concatenated text does not contain {needle!r}"
            )
        elif a_type == "sse_last_jsonpath_eq":
            assert isinstance(sse_metrics, dict), (
                "SSE last_event_json not available (requires stream_mode='sse')"
            )
            last_json = sse_metrics.get("last_event_json")
            assert last_json is not None, "No valid JSON frame found in SSE stream"
            matched, value, lookup_err = _evaluate_jsonpath_target(
                last_json, target
            )
            assert matched, lookup_err or "JSONPath lookup failed"
            assert _json_values_equal(value, expected), (
                f"SSE last JSONPath '{target}' expected {expected!r}, "
                f"got {value!r}"
            )
        elif a_type == "ws_message_count_gte":
            ws_info = _resolve_ws_metrics(ws_metrics)
            assert ws_info is not None, (
                "WebSocket metrics not available (requires websocket request)"
            )
            raw_count = ws_info.get("message_count")
            if raw_count is None and isinstance(ws_info.get("messages"), list):
                raw_count = len(ws_info["messages"])
            count_num = _as_finite_number(raw_count)
            assert count_num is not None and count_num.is_integer(), (
                "WebSocket message_count not available"
            )
            e_num = _as_finite_number(expected)
            assert e_num is not None and e_num >= 0 and e_num.is_integer(), (
                f"Invalid integer threshold for ws_message_count_gte: "
                f"{expected!r}"
            )
            actual_count = int(count_num)
            assert actual_count >= int(e_num), (
                f"WebSocket message_count {actual_count} was less than "
                f"{int(e_num)}"
            )
        elif a_type == "ws_any_message_contains":
            ws_info = _resolve_ws_metrics(ws_metrics)
            assert ws_info is not None, (
                "ws_any_message_contains requires websocket request"
            )
            needle = "" if expected is None else str(expected)
            assert needle, (
                "ws_any_message_contains requires a non-empty expected substring"
            )
            raw_messages = ws_info.get("messages")
            message_list = raw_messages if isinstance(raw_messages, list) else []
            matched = False
            for msg in message_list:
                if isinstance(msg, str):
                    if needle in msg:
                        matched = True
                        break
                    continue
                if not isinstance(msg, dict):
                    continue
                candidates: list[str] = []
                msg_data = msg.get("data")
                if msg_data is None:
                    msg_data = msg.get("text")
                if msg_data is not None:
                    candidates.append(str(msg_data))
                msg_json = msg.get("json")
                if msg_json is not None:
                    try:
                        candidates.append(
                            json.dumps(msg_json, ensure_ascii=False)
                        )
                    except (TypeError, ValueError):
                        pass
                if any(needle in candidate for candidate in candidates):
                    matched = True
                    break
            assert matched, f"No WebSocket message contained {needle!r}"
        elif a_type == "ws_last_jsonpath_eq":
            ws_info = _resolve_ws_metrics(ws_metrics)
            assert ws_info is not None, (
                "ws_last_jsonpath_eq requires websocket request"
            )
            if "last_json" in ws_info:
                last_ws_json = ws_info.get("last_json")
            else:
                last_ws_json = resp_json
            assert last_ws_json is not None, (
                "No valid JSON frame found in WebSocket session"
            )
            matched, value, lookup_err = _evaluate_jsonpath_target(
                last_ws_json, target
            )
            assert matched, lookup_err or "JSONPath lookup failed"
            assert _json_values_equal(value, expected), (
                f"WebSocket last JSONPath '{target}' expected {expected!r}, "
                f"got {value!r}"
            )
        elif a_type == "ws_close_code_eq":
            ws_info = _resolve_ws_metrics(ws_metrics)
            assert ws_info is not None, (
                "ws_close_code_eq requires websocket request"
            )
            raw_close = ws_info.get("close_code")
            close_num = _as_finite_number(raw_close)
            assert close_num is not None and close_num.is_integer(), (
                f"WebSocket close_code unavailable: {raw_close!r}"
            )
            actual_close = int(close_num)
            assert _match_status_code(actual_close, expected), (
                f"WebSocket close_code expected {expected!r}, got {actual_close}"
            )
        elif a_type == "var_eq":
            found_var, actual_var = _lookup_ctx_var(ctx, target)
            assert found_var, f"Variable '{target}' not found in context"
            assert _var_values_equal(actual_var, expected), (
                f"Variable '{target}' expected {expected!r}, got {actual_var!r}"
            )
        elif a_type == "var_contains":
            found_var, actual_var = _lookup_ctx_var(ctx, target)
            assert found_var, f"Variable '{target}' not found in context"
            contains_ok = False
            if isinstance(actual_var, str):
                contains_ok = str(expected) in actual_var
            elif isinstance(actual_var, (list, tuple, set)):
                contains_ok = any(
                    _json_values_equal(item, expected) for item in actual_var
                )
            elif isinstance(actual_var, dict):
                contains_ok = (
                    all(
                        k in actual_var
                        and _json_values_equal(actual_var[k], v)
                        for k, v in expected.items()
                    )
                    if isinstance(expected, dict)
                    else expected in actual_var
                )
            else:
                raise AssertionError(
                    f"Variable '{target}' value of type "
                    f"{type(actual_var).__name__} does not support contains check"
                )
            assert contains_ok, (
                f"Variable '{target}' value {actual_var!r} "
                f"does not contain {expected!r}"
            )
        elif a_type == "var_jsonpath_eq":
            assert ":" in target, (
                "var_jsonpath_eq requires target format 'var_name:$.a.b', "
                f"got {target!r}"
            )
            var_name_raw, expr_raw = target.split(":", 1)
            variable_name = var_name_raw.strip()
            jsonpath_expr = expr_raw.strip()
            assert variable_name and jsonpath_expr, (
                "var_jsonpath_eq requires target format 'var_name:$.a.b', "
                f"got {target!r}"
            )
            found_var, raw_var_val = _lookup_ctx_var(ctx, variable_name)
            assert found_var, f"Variable '{variable_name}' not found in context"
            parsed_var = raw_var_val
            if isinstance(raw_var_val, str):
                try:
                    parsed_var = _safe_json_loads(raw_var_val)
                except ValueError:
                    raise AssertionError(
                        f"Variable '{variable_name}' is not valid JSON"
                    ) from None
            matched, value, lookup_err = _evaluate_jsonpath_target(
                parsed_var, jsonpath_expr
            )
            assert matched, lookup_err or "JSONPath lookup failed"
            assert _json_values_equal(value, expected), (
                f"Variable '{variable_name}' JSONPath '{jsonpath_expr}' "
                f"expected {expected!r}, got {value!r}"
            )
        else:
            raise AssertionError(f"Unsupported assertion type: {a_type}")


def _skip_is_empty(val: Any) -> bool:
    if val is None:
        return True
    if isinstance(val, str):
        return val.strip() == ""
    if isinstance(val, (list, dict, set, tuple)):
        return len(val) == 0
    return False


def _skip_eq(left: Any, right: Any) -> bool:
    return left == right if type(left) is type(right) else str(left) == str(right)


def _skip_in(left_val: Any, right_val: Any) -> bool:
    if isinstance(right_val, (list, tuple, set)):
        return any(_skip_eq(left_val, item) for item in right_val)
    if isinstance(right_val, dict):
        try:
            if left_val in right_val:
                return True
        except TypeError:
            pass
        return str(left_val) in right_val
    if isinstance(right_val, str):
        return str(left_val) in right_val
    return False


def _eval_skip_condition(left_val: Any, op: str, right_val: Any) -> bool:
    if op == "exists":
        return left_val is not None
    if op == "not_exists":
        return left_val is None
    if op == "empty":
        return _skip_is_empty(left_val)
    if op == "not_empty":
        return not _skip_is_empty(left_val)
    if op == "eq":
        return _skip_eq(left_val, right_val)
    if op == "ne":
        return not _skip_eq(left_val, right_val)
    if op == "in":
        return _skip_in(left_val, right_val)
    if op == "not_in":
        return not _skip_in(left_val, right_val)
    if op == "contains":
        if isinstance(left_val, (list, tuple, set)):
            return right_val in left_val
        if isinstance(left_val, dict):
            return str(right_val) in left_val
        if left_val is not None:
            return str(right_val) in str(left_val)
        return False
    if op == "not_contains":
        if isinstance(left_val, (list, tuple, set)):
            return right_val not in left_val
        if isinstance(left_val, dict):
            return str(right_val) not in left_val
        return left_val is None or str(right_val) not in str(left_val)
    return False


def _should_skip(skip_if: dict[str, Any] | None, ctx: dict[str, Any]) -> str | None:
    if not isinstance(skip_if, dict):
        return None
    raw_left = str(skip_if.get("left") or "").strip()
    if raw_left:
        op = str(skip_if.get("operator") or "eq").strip().lower()
        raw_right = skip_if.get("right", "")
        reason = str(skip_if.get("reason") or "").strip()
        if "{{" not in raw_left:
            found, direct_val = _lookup_ctx_var(ctx, raw_left)
            left_val: Any = direct_val if found else None
        else:
            left_val = render(raw_left, ctx)
            if isinstance(left_val, str) and "{{" in left_val:
                left_val = None
        right_val = render(raw_right, ctx)
        if _eval_skip_condition(left_val, op, right_val):
            return reason or f"Skipped by skip_if ({raw_left} {op})"
        return None
    var_name = skip_if.get("var")
    if not var_name:
        return None
    legacy_op = str(skip_if.get("op", "not_exists"))
    val = ctx.get(var_name)
    legacy_reason = str(skip_if.get("reason") or "").strip()
    if legacy_op == "exists" and var_name in ctx and val is not None:
        return legacy_reason or f"skip_if: {var_name} exists"
    if legacy_op == "not_exists" and (var_name not in ctx or val is None):
        return legacy_reason or f"skip_if: {var_name} missing"
    if legacy_op == "eq" and val == skip_if.get("value"):
        return legacy_reason or f"skip_if: {var_name} == {skip_if.get('value')!r}"
    if legacy_op == "ne" and val != skip_if.get("value"):
        return legacy_reason or f"skip_if: {var_name} != {skip_if.get('value')!r}"
    return None


def acquire_auth_token(
    client: httpx.Client,
    cfg: dict[str, Any] | None,
    base_url: str,
    service_urls: dict[str, str],
    ctx: dict[str, Any],
) -> tuple[str, str] | None:
    if not isinstance(cfg, dict) or not cfg.get("type"):
        return None
    auth_type = cfg["type"]
    inject_header = str(cfg.get("inject_header") or "Authorization")
    prefix = str(cfg.get("token_prefix") or "Bearer").strip()
    export_var = str(cfg.get("export_var") or "access_token")
    if auth_type == "oauth2_client_credentials":
        url = resolve_url(base_url, service_urls, str(render(cfg.get("token_url", ""), ctx)))
        secret = os.environ.get(str(cfg.get("client_secret_key", "")), "")
        form = {
            "grant_type": "client_credentials",
            "client_id": str(render(cfg.get("client_id", ""), ctx)),
            "client_secret": secret,
        }
        if cfg.get("scope"):
            form["scope"] = str(cfg["scope"])
        resp = client.post(url, data=form)
        resp.raise_for_status()
        tok = str(resp.json().get("access_token") or "")
    elif auth_type == "http_login":
        url = resolve_url(base_url, service_urls, str(render(cfg.get("path_or_url", ""), ctx)))
        method = str(cfg.get("method") or "POST").upper()
        headers = render(cfg.get("headers") or {}, ctx)
        kwargs: dict[str, Any] = {"headers": headers}
        if cfg.get("form_body"):
            kwargs["data"] = render(cfg["form_body"], ctx)
        elif cfg.get("json_body") is not None:
            kwargs["json"] = render(cfg["json_body"], ctx)
        resp = client.request(method, url, **kwargs)
        resp.raise_for_status()
        src = str(cfg.get("extract_source") or "json")
        expr = str(cfg.get("extract_expr") or "$.access_token")
        if src == "header":
            tok = resp.headers.get(expr, "")
        elif src == "cookie":
            tok = resp.cookies.get(expr, "")
        else:
            vals = _jsonpath_values(resp.json(), expr)
            tok = str(vals[0]) if vals else ""
    else:
        return None
    if not tok:
        raise RuntimeError(f"Auth handshake returned empty token for {auth_type}")
    ctx[export_var] = tok
    header_val = f"{prefix} {tok}".strip() if prefix else tok
    return inject_header, header_val


_APIPILOT_HELPER_CALLS_KEY = "_apipilot_helper_calls_used"


def _helper_steps_count(steps: list[dict[str, Any]]) -> int:
    count = 0
    for st in steps:
        inferred = (
            "preset" if "preset" in st else "helper" if "helper" in st else "expr"
        )
        kind = str(st.get("kind") or inferred)
        if kind == "helper":
            count += 1
    return count


def _check_combined_helper_budget(
    helper_budget: dict[str, int],
    phase: str,
    step_count: int,
) -> None:
    prior = int(helper_budget.get(phase) or 0)
    if step_count > prior:
        helper_budget[phase] = step_count
    combined = int(helper_budget.get("pre") or 0) + int(
        helper_budget.get("post") or 0
    )
    if combined > _MAX_COMBINED_CASE_HELPER_STEPS:
        raise RuntimeError(
            f"Combined pre_vars and post_vars helper hook calls ({combined}) "
            f"exceeded maximum limit ({_MAX_COMBINED_CASE_HELPER_STEPS})"
        )


def _resolve_helper_budget(
    helper_budget: dict[str, int] | None,
    ctx: dict[str, Any],
    phase: str,
) -> tuple[dict[str, int], bool]:
    if isinstance(helper_budget, dict):
        return helper_budget, False
    budget: dict[str, int] = {"pre": 0, "post": 0}
    prior = ctx.pop(_APIPILOT_HELPER_CALLS_KEY, 0)
    if phase == "post" and isinstance(prior, int) and not isinstance(prior, bool):
        budget["pre"] = max(0, prior)
    return budget, True


def eval_pre_vars(
    client: httpx.Client,
    case_def: dict[str, Any],
    bundle_config: dict[str, Any],
    ctx: dict[str, Any],
    helper_budget: dict[str, int] | None = None,
) -> None:
    presets = bundle_config.get("pre_var_presets") or {}
    hooks_cfg = bundle_config.get("helper_hooks") or {}
    steps: list[dict[str, Any]] = []
    for pname in sorted(presets.keys()):
        pobj = presets[pname]
        if isinstance(pobj, dict) and pobj.get("auto_apply"):
            for st in pobj.get("steps") or []:
                if isinstance(st, dict):
                    steps.append(st)
    for raw_st in case_def.get("pre_vars") or []:
        if not isinstance(raw_st, dict):
            continue
        inferred = (
            "preset" if "preset" in raw_st else "helper" if "helper" in raw_st else "expr"
        )
        kind = str(raw_st.get("kind") or inferred)
        if kind == "preset":
            pname = str(raw_st.get("preset") or "")
            pobj = presets.get(pname)
            if not isinstance(pobj, dict):
                raise RuntimeError(f"Unknown pre_var preset: {pname}")
            for st in pobj.get("steps") or []:
                if isinstance(st, dict):
                    if raw_st.get("when") is not None and st.get("when") is None:
                        st = {**st, "when": raw_st["when"]}
                    steps.append(st)
        else:
            steps.append(raw_st)
    shared_budget, owns_ctx_budget = _resolve_helper_budget(
        helper_budget, ctx, "pre"
    )
    if not steps:
        return
    _check_combined_helper_budget(
        shared_budget, "pre", _helper_steps_count(steps)
    )
    req = case_def.get("request") or {}
    step_ctx = {
        **ctx,
        "_req_method": str(req.get("method") or "GET").upper(),
        "_req_path": str(req.get("path") or "/"),
    }
    for st in steps:
        if not _when_matches(st.get("when"), step_ctx):
            continue
        kind = str(st.get("kind") or ("helper" if "helper" in st else "expr"))
        if kind == "expr":
            name = str(st.get("name") or "").strip()
            val = render(st.get("expr", ""), step_ctx)
            ctx[name] = val
            step_ctx[name] = val
        elif kind == "helper":
            hname = str(st.get("helper") or "").strip()
            hcfg = hooks_cfg.get(hname)
            if not isinstance(hcfg, dict):
                raise RuntimeError(f"Unknown helper_hook: {hname}")
            base_hurl = str(hcfg.get("url") or "")
            rel = str(st.get("path") or "").strip()
            if rel:
                if rel.startswith("/"):
                    parts = urlsplit(base_hurl)
                    hurl = f"{parts.scheme}://{parts.netloc}{rel}"
                else:
                    hurl = urljoin(base_hurl if base_hurl.endswith("/") else f"{base_hurl}/", rel)
            else:
                hurl = base_hurl
            method = str(hcfg.get("method") or "POST").upper()
            timeout_s = min(_MAX_HELPER_TIMEOUT_SECONDS, float(hcfg.get("timeout_seconds") or 5.0))
            hdrs = render(hcfg.get("headers") or {}, step_ctx)
            sec_hdrs = render(hcfg.get("secret_headers") or {}, step_ctx)
            hdr_items = hdrs.items() if isinstance(hdrs, dict) else []
            sec_items = sec_hdrs.items() if isinstance(sec_hdrs, dict) else []
            merged_hdrs = {
                **{str(k): str(v) for k, v in hdr_items},
                **{str(k): str(v) for k, v in sec_items},
            }
            req_kw: dict[str, Any] = {
                "headers": merged_hdrs or None,
                "params": render(st.get("query") or {}, step_ctx) or None,
                "timeout": timeout_s,
            }
            if method == "POST" and st.get("json_body") is not None:
                req_kw["json"] = render(st["json_body"], step_ctx)
            h_resp = client.request(method, hurl, **req_kw)
            if len(h_resp.content) > _MAX_HELPER_RESPONSE_BYTES:
                raise RuntimeError(f"Helper hook '{hname}' response exceeded 256 KiB limit")
            h_resp.raise_for_status()
            try:
                h_json = h_resp.json()
            except ValueError:
                h_json = None
            extract_vars(st.get("extract") or [], h_resp, h_json, ctx)
            step_ctx.update(ctx)
    if owns_ctx_budget:
        pre_used = int(shared_budget.get("pre") or 0)
        if pre_used > 0:
            ctx[_APIPILOT_HELPER_CALLS_KEY] = pre_used


def eval_post_vars(
    client: httpx.Client,
    case_def: dict[str, Any],
    bundle_config: dict[str, Any],
    ctx: dict[str, Any],
    resp: httpx.Response,
    resp_json: Any,
    helper_budget: dict[str, int] | None = None,
) -> None:
    presets = bundle_config.get("pre_var_presets") or {}
    hooks_cfg = bundle_config.get("helper_hooks") or {}
    steps: list[dict[str, Any]] = []
    for raw_st in case_def.get("post_vars") or []:
        if not isinstance(raw_st, dict):
            continue
        inferred = (
            "preset" if "preset" in raw_st else "helper" if "helper" in raw_st else "expr"
        )
        kind = str(raw_st.get("kind") or inferred)
        if kind == "preset":
            pname = str(raw_st.get("preset") or "")
            pobj = presets.get(pname)
            if not isinstance(pobj, dict):
                raise RuntimeError(f"Unknown post_var preset: {pname}")
            for st in pobj.get("steps") or []:
                if isinstance(st, dict):
                    if raw_st.get("when") is not None and st.get("when") is None:
                        st = {**st, "when": raw_st["when"]}
                    steps.append(st)
        else:
            steps.append(raw_st)
    shared_budget, _ = _resolve_helper_budget(
        helper_budget, ctx, "post"
    )
    _check_combined_helper_budget(
        shared_budget, "post", _helper_steps_count(steps)
    )
    if not steps:
        return
    headers_json = json.dumps(
        {str(k): str(v) for k, v in resp.headers.items()},
        ensure_ascii=False,
        separators=(",", ":"),
    )
    step_ctx = {
        **ctx,
        "_resp_status": resp.status_code,
        "_resp_text": resp.text,
        "_resp_headers_json": headers_json,
    }
    for st in steps:
        if not _when_matches(st.get("when"), step_ctx):
            continue
        kind = str(st.get("kind") or ("helper" if "helper" in st else "expr"))
        if kind == "expr":
            name = str(st.get("name") or "").strip()
            if not name or name.startswith("_resp_"):
                raise RuntimeError(f"Invalid post_var name: {name}")
            val = render(st.get("expr", ""), step_ctx)
            ctx[name] = val
            step_ctx[name] = val
        elif kind == "helper":
            hname = str(st.get("helper") or "").strip()
            hcfg = hooks_cfg.get(hname)
            if not isinstance(hcfg, dict):
                raise RuntimeError(f"Unknown helper_hook: {hname}")
            base_hurl = str(hcfg.get("url") or "")
            rel = str(st.get("path") or "").strip()
            if rel:
                if rel.startswith("/"):
                    parts = urlsplit(base_hurl)
                    hurl = f"{parts.scheme}://{parts.netloc}{rel}"
                else:
                    hurl = urljoin(
                        base_hurl if base_hurl.endswith("/") else f"{base_hurl}/", rel
                    )
            else:
                hurl = base_hurl
            method = str(hcfg.get("method") or "POST").upper()
            timeout_s = min(
                _MAX_HELPER_TIMEOUT_SECONDS,
                float(hcfg.get("timeout_seconds") or 5.0),
            )
            hdrs = render(hcfg.get("headers") or {}, step_ctx)
            sec_hdrs = render(hcfg.get("secret_headers") or {}, step_ctx)
            merged_hdrs = {
                **{str(k): str(v) for k, v in (hdrs.items() if isinstance(hdrs, dict) else [])},
                **{
                    str(k): str(v)
                    for k, v in (sec_hdrs.items() if isinstance(sec_hdrs, dict) else [])
                },
            }
            req_kw: dict[str, Any] = {
                "headers": merged_hdrs or None,
                "params": render(st.get("query") or {}, step_ctx) or None,
                "timeout": timeout_s,
            }
            if method == "POST" and st.get("json_body") is not None:
                req_kw["json"] = render(st["json_body"], step_ctx)
            h_resp = client.request(method, hurl, **req_kw)
            if len(h_resp.content) > _MAX_HELPER_RESPONSE_BYTES:
                raise RuntimeError(f"Helper hook '{hname}' response exceeded 256 KiB limit")
            h_resp.raise_for_status()
            try:
                h_json = h_resp.json()
            except ValueError:
                h_json = None
            extract_vars(st.get("extract") or [], h_resp, h_json, ctx)
            step_ctx.update(ctx)


def run_case(
    client: httpx.Client,
    case_def: dict[str, Any],
    *,
    base_url: str,
    service_urls: dict[str, str],
    default_headers: dict[str, str],
    ctx: dict[str, Any],
    auth_header: tuple[str, str] | None = None,
    bundle_config: dict[str, Any] | None = None,
    _clear_cookies: bool = True,
) -> None:
    active_cfg = bundle_config or {}
    persist_cookies = bool(active_cfg.get("persist_cookies", False))
    if not persist_cookies:
        client.cookies.clear()
    skip_reason = _should_skip(case_def.get("skip_if"), ctx)
    if skip_reason:
        import pytest

        pytest.skip(skip_reason)

    for_each = case_def.get("for_each")
    if isinstance(for_each, dict):
        items_var = str(for_each.get("items_var") or "").strip()
        if not items_var:
            raise AssertionError("for_each items_var must not be empty")
        found_items, items = _resolve_var_path(ctx, items_var)
        if not found_items or items is None or items == []:
            import pytest

            pytest.skip(f"for_each items_var '{items_var}' is empty")
        if not isinstance(items, list):
            raise AssertionError(
                f"for_each items_var '{items_var}' must resolve to a list"
            )
        item_alias = str(
            for_each.get("item_alias") or for_each.get("item_var") or "item"
        ).strip() or "item"
        index_alias = str(for_each.get("index_alias") or "loop_index").strip()
        max_iter = max(1, min(50, int(for_each.get("max_iterations") or 20)))
        sub = {k: v for k, v in case_def.items() if k != "for_each"}
        for idx, entry in enumerate(items[:max_iter]):
            local_ctx = {**ctx, item_alias: entry}
            if index_alias:
                local_ctx[index_alias] = idx
            run_case(
                client,
                sub,
                base_url=base_url,
                service_urls=service_urls,
                default_headers=default_headers,
                ctx=local_ctx,
                auth_header=auth_header,
                bundle_config=bundle_config,
                _clear_cookies=False,
            )
            excluded = {item_alias, index_alias} if index_alias else {item_alias}
            ctx.update(
                {k: v for k, v in local_ctx.items() if k not in excluded}
            )
        return

    endpoint_schema = case_def.get("endpoint_response_schema")
    if not isinstance(endpoint_schema, dict):
        endpoint_schema = None
    helper_budget: dict[str, int] = {"pre": 0, "post": 0}
    if _user_hooks is not None and hasattr(_user_hooks, "before_case"):
        _user_hooks.before_case(case_def, ctx, active_cfg)
    eval_pre_vars(
        client, case_def, active_cfg, ctx, helper_budget=helper_budget
    )

    req = case_def.get("request") or {}
    method = str(req.get("method") or "GET").upper()
    timeout_s = float(req["timeout_ms"]) / 1000.0 if req.get("timeout_ms") else 30.0
    repeat_n = max(1, int(req.get("repeat") or 1))
    repeat_rerender = bool(req.get("repeat_rerender", False))
    retry_cfg = req.get("retry") if isinstance(req.get("retry"), dict) else {}
    poll_cfg = req.get("poll_until")
    is_sse = str(req.get("stream_mode") or "").strip().lower() == "sse"

    def _render_request() -> dict[str, Any]:
        rendered_path = str(render(req.get("path") or "/", ctx))
        rendered_default_headers = render(default_headers or {}, ctx)
        raw_headers = render(req.get("headers") or {}, ctx)
        headers = {
            **{k: str(v) for k, v in rendered_default_headers.items()},
            **{k: str(v) for k, v in raw_headers.items()},
        }
        if auth_header is not None and not any(
            k.lower() == auth_header[0].lower() for k in headers
        ):
            headers[auth_header[0]] = auth_header[1]
        if is_sse and not any(k.lower() == "accept" for k in headers):
            headers["Accept"] = "text/event-stream"
        return {
            "path": rendered_path,
            "url": resolve_url(base_url, service_urls, rendered_path),
            "headers": headers,
            "query": render(req.get("query") or {}, ctx),
            "cookies": render(req.get("cookies") or {}, ctx),
        }

    def _render_body() -> dict[str, Any]:
        body: dict[str, Any] = {}
        if req.get("multipart_body") is not None:
            mp_data, mp_files = _build_multipart_payload(
                req["multipart_body"], ctx
            )
            if mp_data:
                body["data"] = mp_data
            if mp_files:
                body["files"] = mp_files
            elif not mp_data:
                body["files"] = {}
        elif req.get("raw_body") is not None:
            body["content"] = str(render(req["raw_body"], ctx)).encode("utf-8")
        elif req.get("form_body") is not None:
            body["data"] = render(req["form_body"], ctx)
        elif isinstance(req.get("graphql"), dict):
            gql = render(req["graphql"], ctx)
            gql_payload: dict[str, Any] = {
                "query": str(gql.get("query") or ""),
                "variables": dict(gql.get("variables") or {}),
            }
            if gql.get("operation_name"):
                gql_payload["operationName"] = str(gql["operation_name"])
            body["json"] = gql_payload
        elif req.get("json_body") is not None:
            body["json"] = render(req["json_body"], ctx)
        return body

    rendered_req = _render_request()
    delay_before_ms = req.get("delay_before_ms")
    if isinstance(delay_before_ms, (int, float)) and delay_before_ms > 0:
        time.sleep(float(delay_before_ms) / 1000.0)

    max_retries = 0
    backoff_ms = 200
    backoff_multiplier = 2.0
    retry_on_network = True
    retry_statuses: set[int] = {502, 503, 504}
    if isinstance(retry_cfg, dict) and int(retry_cfg.get("max_retries") or 0) > 0:
        allow_non_idempotent = bool(
            retry_cfg.get("allow_non_idempotent", False)
        )
        if method in _IDEMPOTENT_METHODS or allow_non_idempotent:
            max_retries = min(5, max(0, int(retry_cfg.get("max_retries") or 0)))
            raw_backoff = retry_cfg.get("backoff_ms")
            backoff_ms = max(
                0, int(raw_backoff if raw_backoff is not None else 200)
            )
            raw_mult = retry_cfg.get("backoff_multiplier")
            backoff_multiplier = max(
                1.0,
                min(5.0, float(2.0 if raw_mult is None else raw_mult)),
            )
            retry_on_network = bool(
                retry_cfg.get("retry_on_network_error", True)
            )
            raw_codes = retry_cfg.get("retry_on_status_codes")
            if isinstance(raw_codes, list):
                retry_statuses = {
                    int(c) for c in raw_codes if isinstance(c, int)
                }

    def _backoff_delay(attempt: int) -> float:
        return backoff_ms * (backoff_multiplier**attempt) / 1000.0

    def _build_kwargs(
        cur_req: dict[str, Any],
        cur_body: dict[str, Any],
        timeout_val: Any,
    ) -> dict[str, Any]:
        kwargs: dict[str, Any] = {
            "headers": dict(cur_req["headers"]),
            "params": cur_req["query"] or None,
            "cookies": cur_req["cookies"] or None,
            "timeout": timeout_val,
        }
        kwargs.update(cur_body)
        if _user_hooks is not None and hasattr(_user_hooks, "before_request"):
            _user_hooks.before_request(kwargs, case_def, ctx)
        return kwargs

    ws_cfg = req.get("websocket")
    if isinstance(ws_cfg, dict) and ws_cfg:
        ws_url = _resolve_ws_url(
            base_url,
            service_urls,
            rendered_req["path"],
            rendered_req["query"],
        )
        ws_result = _execute_ws_session(
            ws_url, ws_cfg, rendered_req["headers"], ctx
        )
        ws_metrics = ws_result.get("websocket")
        if not isinstance(ws_metrics, dict):
            ws_metrics = {}
        ws_headers = ws_result.get("headers")
        ws_resp = httpx.Response(
            status_code=int(ws_result.get("status_code") or 0),
            headers=ws_headers if isinstance(ws_headers, dict) else {},
            content=str(ws_result.get("text") or "").encode("utf-8"),
        )
        ws_duration = float(ws_result.get("duration_ms") or 0)
        eval_post_vars(
            client,
            case_def,
            active_cfg,
            ctx,
            ws_resp,
            ws_result.get("json"),
            helper_budget=helper_budget,
        )
        extract_vars(
            case_def.get("extract") or [],
            ws_resp,
            ws_result.get("json"),
            ctx,
            ws_concat_text=str(ws_metrics.get("concat_text") or ""),
        )
        check_assertions(
            case_def.get("assertions") or [],
            ws_resp,
            ws_result.get("json"),
            ws_duration,
            ctx,
            ws_metrics=ws_metrics,
            endpoint_response_schema=endpoint_schema,
        )
        if case_def.get("data_checks"):
            import pytest

            pytest.skip("Requires external data_source configuration for data_checks")
        return

    def _send_sse_once(
        cur_req: dict[str, Any],
        cur_body: dict[str, Any],
    ) -> tuple[httpx.Response, dict[str, Any], float]:
        max_events = max(1, min(500, int(req.get("max_events") or 100)))
        stream_to_s = (
            float(req["stream_timeout_ms"]) / 1000.0
            if req.get("stream_timeout_ms")
            else timeout_s
        )
        stop_raw = render(req.get("stop_on_data"), ctx) if req.get("stop_on_data") else None
        sentinel = str(stop_raw).strip() if stop_raw else None
        for attempt in range(max_retries + 1):
            t0 = time.perf_counter()
            stream_timeout = httpx.Timeout(
                connect=min(10.0, stream_to_s),
                read=stream_to_s,
                write=min(10.0, stream_to_s),
                pool=min(10.0, stream_to_s),
            )
            kwargs = _build_kwargs(cur_req, cur_body, stream_timeout)
            retry_status_hit = False
            if not persist_cookies:
                client.cookies.clear()
            try:
                with client.stream(
                    cur_req.get("method", method), cur_req["url"], **kwargs
                ) as r:
                    if attempt < max_retries and r.status_code in retry_statuses:
                        retry_status_hit = True
                    else:
                        deadline = time.monotonic() + stream_to_s
                        events: list[dict[str, Any]] = []
                        concat_parts: list[str] = []
                        raw_lines: list[str] = []
                        last_json: Any = None
                        ttfb_ms: float | None = None
                        ev_type = "message"
                        data_lines: list[str] = []
                        ev_id: str | None = None

                        def _flush_frame() -> bool:
                            nonlocal ev_type, data_lines, last_json
                            if not data_lines:
                                ev_type = "message"
                                return False
                            data_str = "\\n".join(data_lines)
                            data_lines = []
                            cur_ev = ev_type or "message"
                            ev_type = "message"
                            if sentinel is not None and data_str.strip() == sentinel:
                                events.append(
                                    {
                                        "event": cur_ev,
                                        "id": ev_id,
                                        "data": data_str,
                                        "is_sentinel": True,
                                    }
                                )
                                return True
                            parsed = None
                            if data_str.strip().startswith(("{", "[")):
                                try:
                                    parsed = json.loads(data_str)
                                    last_json = parsed
                                except ValueError:
                                    parsed = None
                            concat_parts.append(data_str)
                            events.append(
                                {
                                    "event": cur_ev,
                                    "id": ev_id,
                                    "data": data_str,
                                    "json": parsed,
                                    "is_sentinel": False,
                                }
                            )
                            current = [
                                e for e in events if not e.get("is_sentinel")
                            ]
                            return len(current) >= max_events

                        hdr_ms = (time.perf_counter() - t0) * 1000.0
                        try:
                            for line in r.iter_lines():
                                if ttfb_ms is None:
                                    ttfb_ms = (
                                        (time.perf_counter() - t0) * 1000.0
                                    )
                                raw_lines.append(line)
                                if line == "":
                                    if _flush_frame():
                                        break
                                elif not line.startswith(":"):
                                    fld, sep, val = line.partition(":")
                                    if sep == ":" and val.startswith(" "):
                                        val = val[1:]
                                    if fld == "event":
                                        ev_type = val or "message"
                                    elif fld == "data":
                                        data_lines.append(val)
                                    elif fld == "id":
                                        ev_id = val
                                if time.monotonic() >= deadline:
                                    break
                            else:
                                _flush_frame()
                        except httpx.ReadTimeout:
                            pass
                        resp_out = httpx.Response(
                            status_code=r.status_code,
                            headers=list(r.headers.multi_items()),
                            content="\\n".join(raw_lines).encode("utf-8"),
                            request=r.request,
                        )
            except httpx.HTTPError:
                if attempt < max_retries and retry_on_network:
                    time.sleep(_backoff_delay(attempt))
                    continue
                raise
            finally:
                if not persist_cookies:
                    client.cookies.clear()
            if retry_status_hit:
                time.sleep(_backoff_delay(attempt))
                continue
            if _user_hooks is not None and hasattr(_user_hooks, "after_response"):
                _user_hooks.after_response(resp_out, case_def, ctx)
            non_sentinel = [e for e in events if not e.get("is_sentinel")]
            metrics = {
                "ttfb_ms": hdr_ms if ttfb_ms is None else ttfb_ms,
                "event_count": len(non_sentinel),
                "concat_text": "".join(concat_parts),
                "full_concat_text": "".join(concat_parts),
                "last_event_json": last_json,
                "events": events,
            }
            return resp_out, metrics, (time.perf_counter() - t0) * 1000.0
        raise RuntimeError("SSE retry loop exhausted")

    def _send_once(
        cur_req: dict[str, Any],
        cur_body: dict[str, Any],
    ) -> tuple[httpx.Response, float]:
        t0 = time.perf_counter()
        last_exc: Exception | None = None
        for attempt in range(max_retries + 1):
            if not persist_cookies:
                client.cookies.clear()
            kwargs = _build_kwargs(cur_req, cur_body, timeout_s)
            try:
                r = client.request(
                    cur_req.get("method", method), cur_req["url"], **kwargs
                )
            except httpx.HTTPError as exc:
                last_exc = exc
                if attempt < max_retries and retry_on_network:
                    time.sleep(_backoff_delay(attempt))
                    continue
                raise
            finally:
                if not persist_cookies:
                    client.cookies.clear()
            if attempt < max_retries and r.status_code in retry_statuses:
                time.sleep(_backoff_delay(attempt))
                continue
            if _user_hooks is not None and hasattr(_user_hooks, "after_response"):
                _user_hooks.after_response(r, case_def, ctx)
            return r, (time.perf_counter() - t0) * 1000.0
        assert last_exc is not None
        raise last_exc

    sse_metrics: dict[str, Any] | None = None
    repeat_responses_json: list[Any] = []
    cached_body: dict[str, Any] | None = (
        None if repeat_rerender else _render_body()
    )
    if is_sse:
        cur_body = cached_body if cached_body is not None else _render_body()
        resp, sse_metrics, duration_ms = _send_sse_once(rendered_req, cur_body)
        resp_json = sse_metrics.get("last_event_json")
        repeat_statuses = [resp.status_code]
    elif isinstance(poll_cfg, dict) and poll_cfg.get("until_assertions"):
        deadline = time.monotonic() + float(poll_cfg.get("timeout_ms") or 10000) / 1000.0
        interval_s = float(poll_cfg.get("interval_ms") or 500) / 1000.0
        while True:
            cur_body = cached_body if cached_body is not None else _render_body()
            resp, duration_ms = _send_once(rendered_req, cur_body)
            try:
                resp_json = resp.json()
            except ValueError:
                resp_json = None
            try:
                check_assertions(
                    poll_cfg["until_assertions"],
                    resp,
                    resp_json,
                    duration_ms,
                    ctx,
                    endpoint_response_schema=endpoint_schema,
                )
                break
            except AssertionError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(interval_s)
        repeat_statuses = [resp.status_code]
    else:
        repeat_statuses = []
        repeat_responses_json = []
        resp = None  # type: ignore[assignment]
        duration_ms = 0.0
        for rep_idx in range(repeat_n):
            if repeat_rerender:
                if rep_idx > 0:
                    eval_pre_vars(
                        client, case_def, active_cfg, ctx, helper_budget=helper_budget
                    )
                    rendered_req = _render_request()
                cur_body = _render_body()
            else:
                cur_body = (
                    cached_body if cached_body is not None else _render_body()
                )
            resp, duration_ms = _send_once(rendered_req, cur_body)
            repeat_statuses.append(resp.status_code)
            try:
                repeat_responses_json.append(resp.json())
            except ValueError:
                repeat_responses_json.append(None)
        try:
            resp_json = resp.json()
        except ValueError:
            resp_json = None

    eval_post_vars(
        client, case_def, active_cfg, ctx, resp, resp_json, helper_budget=helper_budget
    )
    extract_vars(
        case_def.get("extract") or [],
        resp,
        resp_json,
        ctx,
        sse_concat_text=(
            str(sse_metrics.get("concat_text") or "") if sse_metrics is not None else None
        ),
    )
    check_assertions(
        case_def.get("assertions") or [],
        resp,
        resp_json,
        duration_ms,
        ctx,
        repeat_statuses=repeat_statuses if repeat_n > 1 else None,
        sse_metrics=sse_metrics,
        repeat_responses_json=(
            repeat_responses_json if repeat_n > 1 else None
        ),
        endpoint_response_schema=endpoint_schema,
    )
    if case_def.get("data_checks"):
        import pytest

        pytest.skip("Requires external data_source configuration for data_checks")
'''

_CONFTEST_PY = '''"""Pytest 共享上下文与环境初始化夹具（自动从 .env / 环境变量加载）。"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import httpx
import pytest

from helpers import acquire_auth_token

_BUNDLE_DIR = Path(__file__).resolve().parent


def _load_dotenv_if_present() -> None:
    env_path = _BUNDLE_DIR / ".env"
    if not env_path.is_file():
        return
    try:
        raw_lines = env_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return
    for raw_line in raw_lines:
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        key, _, value = line.partition("=")
        key = key.strip()
        if not key:
            continue
        value = value.strip()
        if (
            len(value) >= 2
            and value[0] == value[-1]
            and value[0] in {"'", '"'}
        ):
            value = value[1:-1]
        os.environ.setdefault(key, value)


_load_dotenv_if_present()


@pytest.fixture(scope="session")
def bundle_config() -> dict[str, Any]:
    return json.loads((_BUNDLE_DIR / "config.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def base_url(bundle_config: dict[str, Any]) -> str:
    return os.environ.get("API_BASE_URL") or str(bundle_config.get("base_url") or "")


@pytest.fixture(scope="session")
def http_client(bundle_config: dict[str, Any]) -> httpx.Client:
    verify_tls = bool(bundle_config.get("verify_tls", True))
    with httpx.Client(verify=verify_tls, timeout=30.0) as client:
        yield client


@pytest.fixture(scope="session")
def shared_ctx(bundle_config: dict[str, Any]) -> dict[str, Any]:
    ctx: dict[str, Any] = dict(bundle_config.get("global_vars") or {})
    for key in bundle_config.get("secret_keys") or []:
        if key in os.environ:
            ctx[key] = os.environ[key]
    return ctx


@pytest.fixture(scope="session")
def auth_cache() -> dict[str, tuple[str, str] | None]:
    return {}


@pytest.fixture(scope="session")
def setup_state(bundle_config: dict[str, Any]) -> dict[str, Any]:
    raw_policy = str(bundle_config.get("setup_failure_policy") or "fail_fast").strip()
    policy = raw_policy if raw_policy in {"fail_fast", "dependents_only"} else "fail_fast"
    return {
        "policy": policy,
        "failed_setup": None,
        "failed_codes": set(),
        "missing_vars": set(),
    }


@pytest.fixture(scope="session")
def get_auth_header(
    http_client: httpx.Client,
    bundle_config: dict[str, Any],
    base_url: str,
    shared_ctx: dict[str, Any],
    auth_cache: dict[str, Any],
):
    def _resolve(profile: str | None) -> tuple[str, str] | None:
        if profile == "none":
            return None
        cache_key = profile or "__default__"
        if cache_key in auth_cache:
            entry = auth_cache[cache_key]
            if isinstance(entry, dict) and entry.get("_auth_failed"):
                pytest.skip(
                    f"Skipped due to failed auth profile '{cache_key}': {entry.get('error')}"
                )
            return entry
        if profile is None:
            cfg = bundle_config.get("auth_config")
        else:
            profiles = bundle_config.get("auth_profiles") or {}
            if profile not in profiles:
                err_msg = f"Unknown auth_profile: {profile}"
                auth_cache[cache_key] = {"_auth_failed": True, "error": err_msg}
                raise RuntimeError(err_msg)
            cfg = profiles[profile]
        local_ctx = dict(shared_ctx) if profile is not None else shared_ctx
        try:
            hdr = acquire_auth_token(
                http_client,
                cfg,
                base_url,
                bundle_config.get("service_urls") or {},
                local_ctx,
            )
        except Exception as exc:
            auth_cache[cache_key] = {"_auth_failed": True, "error": str(exc)}
            raise
        auth_cache[cache_key] = hdr
        return hdr

    return _resolve
'''
