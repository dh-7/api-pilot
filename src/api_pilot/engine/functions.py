"""Strict allow-listed dynamic template functions (zero eval/exec)."""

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
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote, unquote

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from faker import Faker

_faker = Faker()
_FUNC_CALL_RE = re.compile(r"^\$([a-zA-Z_][a-zA-Z0-9_]*)(?:\((.*)\))?$", re.DOTALL)
_MAX_ARG_LEN = 1_048_576  # 1 MiB safety cap for encoding/hashing inputs
_MAX_CALC_EXPR_LEN = 500
_MAX_CALC_AST_NODES = 64
_SAFE_CALC_BINOPS: dict[type[ast.operator], Any] = {
    ast.Add: lambda a, b: a + b,
    ast.Sub: lambda a, b: a - b,
    ast.Mult: lambda a, b: a * b,
    ast.Div: lambda a, b: a / b,
    ast.FloorDiv: lambda a, b: a // b,
    ast.Mod: lambda a, b: a % b,
}


class TemplateFunctionError(ValueError):
    """Raised when a dynamic template function name or its arguments are invalid."""


_ALLOWED_KWARGS: dict[str, frozenset[str]] = {
    "random_str": frozenset({"length"}),
    "random_int": frozenset({"min", "max"}),
    "random_date": frozenset({"fmt"}),
    "date_offset": frozenset({"days", "hours", "fmt"}),
    "hmac_sha1": frozenset({"key", "msg"}),
    "hmac_sha256": frozenset({"key", "msg"}),
    "hmac_sha512": frozenset({"key", "msg"}),
    "aes_gcm_encrypt": frozenset({"key", "plaintext"}),
}


def _eval_calc_ast(expr: str) -> str:
    """基于 ast.parse 的纯数值安全算术求值器（零 eval/exec）。"""
    clean = expr.strip()
    if not clean:
        raise TemplateFunctionError("$calc requires a non-empty arithmetic expression")
    if len(clean) > _MAX_CALC_EXPR_LEN:
        raise TemplateFunctionError(
            f"$calc expression exceeds max length ({_MAX_CALC_EXPR_LEN})"
        )
    try:
        tree = ast.parse(clean, mode="eval")
    except SyntaxError as exc:
        raise TemplateFunctionError(f"$calc invalid arithmetic syntax: {exc}") from exc

    node_count = sum(1 for _ in ast.walk(tree))
    if node_count > _MAX_CALC_AST_NODES:
        raise TemplateFunctionError(
            f"$calc expression exceeds max AST nodes ({_MAX_CALC_AST_NODES})"
        )

    def _visit(node: ast.AST) -> int | float:
        if isinstance(node, ast.Expression):
            return _visit(node.body)
        if isinstance(node, ast.Constant):
            if isinstance(node.value, bool) or not isinstance(node.value, (int, float)):
                raise TemplateFunctionError("$calc only supports numeric literals")
            if isinstance(node.value, float) and not math.isfinite(node.value):
                raise TemplateFunctionError("$calc numeric literal must be finite")
            return node.value
        if isinstance(node, ast.UnaryOp):
            operand = _visit(node.operand)
            if isinstance(node.op, ast.UAdd):
                return +operand
            if isinstance(node.op, ast.USub):
                return -operand
            raise TemplateFunctionError("$calc unsupported unary operator")
        if isinstance(node, ast.BinOp):
            op_fn = _SAFE_CALC_BINOPS.get(type(node.op))
            if op_fn is None:
                raise TemplateFunctionError(
                    f"$calc unsupported operator: {type(node.op).__name__}"
                )
            left = _visit(node.left)
            right = _visit(node.right)
            try:
                res = op_fn(left, right)
            except ZeroDivisionError as exc:
                raise TemplateFunctionError("$calc division by zero") from exc
            except OverflowError as exc:
                raise TemplateFunctionError("$calc numeric overflow") from exc
            if isinstance(res, float) and not math.isfinite(res):
                raise TemplateFunctionError("$calc result is not finite")
            return int(res) if isinstance(res, int) and not isinstance(res, bool) else float(res)
        if isinstance(node, ast.Call):
            if (
                not isinstance(node.func, ast.Name)
                or node.func.id != "round"
                or node.keywords
                or not (1 <= len(node.args) <= 2)
            ):
                raise TemplateFunctionError("$calc only allows round(x[, ndigits]) calls")
            val = _visit(node.args[0])
            if len(node.args) == 1:
                return int(round(val))
            digits = _visit(node.args[1])
            if isinstance(digits, float) and not digits.is_integer():
                raise TemplateFunctionError("$calc round ndigits must be an integer")
            ndigits = int(digits)
            if ndigits < -10 or ndigits > 12:
                raise TemplateFunctionError("$calc round ndigits out of range [-10, 12]")
            return round(val, ndigits)
        raise TemplateFunctionError(f"$calc disallowed AST node: {type(node).__name__}")

    result = _visit(tree)
    if isinstance(result, int) and not isinstance(result, bool):
        try:
            return str(result)
        except ValueError as exc:
            raise TemplateFunctionError(f"$calc integer formatting failed: {exc}") from exc
    cleaned = round(float(result), 10)
    if cleaned == 0:
        return "0"
    if cleaned.is_integer():
        return str(int(cleaned))
    return f"{cleaned:.10f}".rstrip("0").rstrip(".")


def _eval_canonical_query(raw_args: str) -> str:
    """将 JSON 对象或 key=value 参数列表按 ASCII 键升序规范化为查询字符串。"""
    stripped = raw_args.strip()
    if not stripped:
        return ""
    pairs: list[tuple[str, str]] = []
    if stripped.startswith("{"):
        try:
            loaded = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise TemplateFunctionError(f"$canonical_query invalid JSON mapping: {exc}") from exc
        if not isinstance(loaded, dict):
            raise TemplateFunctionError("$canonical_query JSON input must be an object")
        for k, v in loaded.items():
            if v is not None:
                pairs.append((str(k), str(v)))
    else:
        pos_args, _kw = _split_args(stripped)
        for token in pos_args:
            if "=" not in token:
                raise TemplateFunctionError(
                    f"$canonical_query expected 'key=value' or JSON object, got {token!r}"
                )
            k, v = token.split("=", 1)
            k_clean = k.strip()
            v_clean = v.strip().strip("'\"")
            if k_clean:
                pairs.append((k_clean, v_clean))
    pairs.sort(key=lambda item: item[0])
    return "&".join(f"{k}={v}" for k, v in pairs)


def _split_args(
    raw_args: str,
    *,
    allowed_kwargs: frozenset[str] = frozenset(),
) -> tuple[list[str], dict[str, str]]:
    """安全解析逗号分隔的位置参数与白名单关键字参数（支持引号转义，避免误拆 Base64 '='）。"""
    text = raw_args.strip()
    if not text:
        return [], {}

    tokens: list[tuple[str, bool]] = []
    buf: list[str] = []
    quote_char: str | None = None
    escaped = False
    seen_eq = False
    key_quoted = False

    for ch in text:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and quote_char is not None:
            escaped = True
            continue
        if quote_char is not None:
            if ch == quote_char:
                quote_char = None
            else:
                buf.append(ch)
            continue
        if ch in {"'", '"'}:
            quote_char = ch
            if not seen_eq:
                key_quoted = True
            continue
        if ch == "=" and not seen_eq:
            seen_eq = True
            buf.append(ch)
            continue
        if ch == ",":
            tokens.append(("".join(buf).strip(), key_quoted))
            buf = []
            seen_eq = False
            key_quoted = False
            continue
        buf.append(ch)

    if quote_char is not None:
        raise TemplateFunctionError("Unterminated string literal in function arguments")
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


def _parse_int(raw: str, *, name: str, lo: int = -10**9, hi: int = 10**9) -> int:
    try:
        val = int(raw.strip())
    except ValueError as exc:
        raise TemplateFunctionError(f"Argument '{name}' must be an integer, got {raw!r}") from exc
    if val < lo or val > hi:
        raise TemplateFunctionError(f"Argument '{name}'={val} out of allowed range [{lo}, {hi}]")
    return val


_ALLOWED_STRFTIME_CODES = frozenset("aAwdbBmyYHIpMSfZzjUWcxXGuV")


def _validate_strftime_format(fmt: str, *, func_name: str) -> None:
    """跨平台校验 strftime 格式指令，阻断 glibc 下 %q 等非法/平台相关指令静默透传。"""
    i = 0
    length = len(fmt)
    while i < length:
        if fmt[i] != "%":
            i += 1
            continue
        if i + 1 >= length:
            raise TemplateFunctionError(
                f"${func_name} invalid format {fmt!r}: trailing '%'"
            )
        nxt = fmt[i + 1]
        if nxt == "%":
            i += 2
            continue
        if nxt == ":" and i + 2 < length and fmt[i + 2] == "z":
            i += 3
            continue
        if nxt not in _ALLOWED_STRFTIME_CODES:
            raise TemplateFunctionError(
                f"${func_name} invalid format {fmt!r}: unsupported directive %{nxt}"
            )
        i += 2


def _check_len(raw: str, *, name: str) -> str:
    if len(raw) > _MAX_ARG_LEN:
        raise TemplateFunctionError(f"Argument '{name}' exceeds maximum length {_MAX_ARG_LEN}")
    return raw


def evaluate_dynamic_function(expr: str) -> str:
    """Evaluate a strictly allow-listed $function expression without eval/exec."""
    stripped = expr.strip()
    match = _FUNC_CALL_RE.match(stripped)
    if not match:
        raise TemplateFunctionError(f"Invalid dynamic function syntax: {expr!r}")

    func_name = match.group(1)
    raw_args = match.group(2)
    if func_name == "calc":
        if raw_args is None:
            raise TemplateFunctionError("$calc requires an arithmetic expression argument")
        return _eval_calc_ast(raw_args)
    if func_name == "canonical_query":
        if raw_args is None:
            raise TemplateFunctionError("$canonical_query requires arguments")
        return _eval_canonical_query(raw_args)

    allowed_kw = _ALLOWED_KWARGS.get(func_name, frozenset())
    pos_args, kw_args = (
        _split_args(raw_args, allowed_kwargs=allowed_kw) if raw_args is not None else ([], {})
    )

    if func_name == "random_phone":
        if pos_args or kw_args:
            raise TemplateFunctionError("$random_phone takes no arguments")
        return str(_faker.phone_number())

    if func_name == "random_email":
        if pos_args or kw_args:
            raise TemplateFunctionError("$random_email takes no arguments")
        return str(_faker.email())

    if func_name == "random_str":
        if not pos_args and not kw_args:
            return str(_faker.pystr(min_chars=8, max_chars=12))
        length_raw = pos_args[0] if pos_args else kw_args.get("length", "10")
        length = _parse_int(length_raw, name="length", lo=1, hi=256)
        return str(_faker.pystr(min_chars=length, max_chars=length))

    if func_name == "timestamp":
        if pos_args or kw_args:
            raise TemplateFunctionError("$timestamp takes no arguments")
        return str(int(time.time()))

    if func_name == "timestamp_ms":
        if pos_args or kw_args:
            raise TemplateFunctionError("$timestamp_ms takes no arguments")
        return str(int(time.time() * 1000))

    if func_name == "uuid":
        if pos_args or kw_args:
            raise TemplateFunctionError("$uuid takes no arguments")
        return str(uuid.uuid4())

    if func_name == "random_int":
        min_raw = pos_args[0] if len(pos_args) >= 1 else kw_args.get("min", "1")
        max_raw = pos_args[1] if len(pos_args) >= 2 else kw_args.get("max", "1000")
        lo = _parse_int(min_raw, name="min")
        hi = _parse_int(max_raw, name="max")
        if lo > hi:
            raise TemplateFunctionError(f"$random_int requires min <= max, got {lo} > {hi}")
        return str(random.randint(lo, hi))

    if func_name == "random_date":
        fmt = pos_args[0] if pos_args else kw_args.get("fmt", "%Y-%m-%d")
        _check_len(fmt, name="fmt")
        _validate_strftime_format(fmt, func_name="random_date")
        dt = _faker.date_time_between(start_date="-5y", end_date="+1y", tzinfo=UTC)
        try:
            return dt.strftime(fmt)
        except ValueError as exc:
            raise TemplateFunctionError(f"$random_date invalid format {fmt!r}: {exc}") from exc

    if func_name == "date_offset":
        days_raw = pos_args[0] if len(pos_args) >= 1 else kw_args.get("days", "0")
        hours_raw = pos_args[1] if len(pos_args) >= 2 else kw_args.get("hours", "0")
        fmt = pos_args[2] if len(pos_args) >= 3 else kw_args.get("fmt", "%Y-%m-%d")
        days = _parse_int(days_raw, name="days", lo=-36500, hi=36500)
        hours = _parse_int(hours_raw, name="hours", lo=-876000, hi=876000)
        _check_len(fmt, name="fmt")
        _validate_strftime_format(fmt, func_name="date_offset")
        target = datetime.now(UTC) + timedelta(days=days, hours=hours)
        try:
            return target.strftime(fmt)
        except ValueError as exc:
            raise TemplateFunctionError(f"$date_offset invalid format {fmt!r}: {exc}") from exc

    if func_name == "md5":
        if len(pos_args) != 1 or kw_args:
            raise TemplateFunctionError("$md5 requires exactly 1 positional argument")
        payload = _check_len(pos_args[0], name="text")
        return hashlib.md5(payload.encode("utf-8")).hexdigest()

    if func_name == "sha256":
        if len(pos_args) != 1 or kw_args:
            raise TemplateFunctionError("$sha256 requires exactly 1 positional argument")
        payload = _check_len(pos_args[0], name="text")
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    if func_name == "hmac_sha256":
        if len(pos_args) == 2 and not kw_args:
            key, msg = pos_args[0], pos_args[1]
        elif not pos_args and "key" in kw_args and "msg" in kw_args:
            key, msg = kw_args["key"], kw_args["msg"]
        else:
            raise TemplateFunctionError("$hmac_sha256 requires (key, message)")
        _check_len(key, name="key")
        _check_len(msg, name="message")
        return hmac.new(key.encode("utf-8"), msg.encode("utf-8"), hashlib.sha256).hexdigest()

    if func_name == "hmac_sha1":
        if len(pos_args) == 2 and not kw_args:
            key, msg = pos_args[0], pos_args[1]
        elif not pos_args and "key" in kw_args and "msg" in kw_args:
            key, msg = kw_args["key"], kw_args["msg"]
        else:
            raise TemplateFunctionError("$hmac_sha1 requires (key, message)")
        _check_len(key, name="key")
        _check_len(msg, name="message")
        return hmac.new(key.encode("utf-8"), msg.encode("utf-8"), hashlib.sha1).hexdigest()

    if func_name == "hmac_sha512":
        if len(pos_args) == 2 and not kw_args:
            key, msg = pos_args[0], pos_args[1]
        elif not pos_args and "key" in kw_args and "msg" in kw_args:
            key, msg = kw_args["key"], kw_args["msg"]
        else:
            raise TemplateFunctionError("$hmac_sha512 requires (key, message)")
        _check_len(key, name="key")
        _check_len(msg, name="message")
        return hmac.new(key.encode("utf-8"), msg.encode("utf-8"), hashlib.sha512).hexdigest()

    if func_name == "url_encode":
        if len(pos_args) != 1 or kw_args:
            raise TemplateFunctionError("$url_encode requires exactly 1 argument")
        payload = _check_len(pos_args[0], name="text")
        return quote(payload, safe="")

    if func_name == "url_decode":
        if len(pos_args) != 1 or kw_args:
            raise TemplateFunctionError("$url_decode requires exactly 1 argument")
        payload = _check_len(pos_args[0], name="text")
        return unquote(payload)

    if func_name == "aes_gcm_encrypt":
        if len(pos_args) == 2 and not kw_args:
            key_b64, plaintext = pos_args[0], pos_args[1]
        elif not pos_args and "key" in kw_args and "plaintext" in kw_args:
            key_b64, plaintext = kw_args["key"], kw_args["plaintext"]
        else:
            raise TemplateFunctionError("$aes_gcm_encrypt requires (key_b64, plaintext)")
        _check_len(key_b64, name="key")
        _check_len(plaintext, name="plaintext")
        try:
            key_bytes = base64.b64decode(key_b64.encode("ascii"), validate=True)
        except Exception as exc:
            raise TemplateFunctionError(f"$aes_gcm_encrypt invalid base64 key: {exc}") from exc
        if len(key_bytes) not in {16, 24, 32}:
            raise TemplateFunctionError(
                "$aes_gcm_encrypt key must decode to 16, 24, or 32 bytes"
            )
        nonce = os.urandom(12)
        cipher = AESGCM(key_bytes).encrypt(nonce, plaintext.encode("utf-8"), None)
        return base64.b64encode(nonce + cipher).decode("ascii")

    if func_name == "base64_encode":
        if len(pos_args) != 1 or kw_args:
            raise TemplateFunctionError("$base64_encode requires exactly 1 argument")
        payload = _check_len(pos_args[0], name="text")
        return base64.b64encode(payload.encode("utf-8")).decode("ascii")

    if func_name == "base64_decode":
        if len(pos_args) != 1 or kw_args:
            raise TemplateFunctionError("$base64_decode requires exactly 1 argument")
        payload = _check_len(pos_args[0], name="text")
        try:
            decoded = base64.b64decode(payload.encode("ascii"), validate=True)
            return decoded.decode("utf-8")
        except Exception as exc:
            raise TemplateFunctionError(f"$base64_decode failed: {exc}") from exc

    raise TemplateFunctionError(f"Unsupported dynamic function: ${func_name}")


def is_dynamic_function_token(token: str) -> bool:
    """Return True if token starts with '$' indicating a dynamic function invocation."""
    return token.strip().startswith("$")
