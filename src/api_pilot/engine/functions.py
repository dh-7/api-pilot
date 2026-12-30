"""严格白名单化的动态模板函数注册表（零 eval/exec，异常零密钥回显）。"""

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
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote, unquote

import jwt
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from faker import Faker

from api_pilot.core.sec.redact import JsonDepthLimitError, bounded_json_loads

_faker = Faker()
_FUNC_CALL_RE = re.compile(r"^\$([a-zA-Z_][a-zA-Z0-9_]*)(?:\((.*)\))?$", re.DOTALL)
_MAX_ARG_LEN = 1_048_576  # 1 MiB 安全上限，防止超大输入拖垮执行进程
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


class TemplateFunctionError(ValueError):
    """动态模板函数名称非法或参数校验失败时抛出（消息严禁包含密钥或原始参数）。"""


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
        {"key", "ciphertext", "iv", "key_hex", "iv_hex", "cipher_hex"}
    ),
    "rsa_oaep_encrypt": frozenset({"public_key_pem", "plaintext"}),
    "rsa_pss_sign": frozenset({"private_key_pem", "message"}),
    "rsa_pkcs1_sign": frozenset({"private_key_pem", "message"}),
    "jwt_sign": frozenset({"payload_json", "secret_or_key", "alg"}),
    "json_get": frozenset({"json_str", "path", "default"}),
    "substr": frozenset({"text", "start", "end"}),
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
        raise TemplateFunctionError("$calc invalid arithmetic syntax") from exc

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
            raise TemplateFunctionError("$calc integer formatting failed") from exc
    cleaned = round(float(result), 10)
    if cleaned == 0:
        return "0"
    if cleaned.is_integer():
        return str(int(cleaned))
    return f"{cleaned:.10f}".rstrip("0").rstrip(".")


def _canonicalize_obj(value: Any) -> Any:
    """递归按字典键升序规范化 JSON 结构，保证签名输入字节序确定。"""
    if isinstance(value, dict):
        return {
            str(k): _canonicalize_obj(v)
            for k, v in sorted(value.items(), key=lambda i: str(i[0]))
        }
    if isinstance(value, list):
        return [_canonicalize_obj(item) for item in value]
    return value


def _eval_canonical_json(raw_args: str) -> str:
    """直接接收原始 JSON 文本，按键升序输出紧凑规范化 JSON。"""
    stripped = raw_args.strip()
    if not stripped:
        raise TemplateFunctionError("$canonical_json requires a JSON argument")
    _check_len(stripped, name="json_str")
    try:
        loaded = bounded_json_loads(stripped, max_depth=64)
    except (JsonDepthLimitError, ValueError, RecursionError) as exc:
        raise TemplateFunctionError("$canonical_json invalid JSON input") from exc
    return json.dumps(_canonicalize_obj(loaded), ensure_ascii=False, separators=(",", ":"))


def _eval_canonical_query(raw_args: str) -> str:
    """将 JSON 对象或 key=value 参数列表按 ASCII 键升序规范化为查询字符串。"""
    stripped = raw_args.strip()
    if not stripped:
        return ""
    pairs: list[tuple[str, str]] = []
    if stripped.startswith("{"):
        try:
            loaded = bounded_json_loads(stripped, max_depth=64)
        except (JsonDepthLimitError, ValueError, RecursionError) as exc:
            raise TemplateFunctionError("$canonical_query invalid JSON mapping") from exc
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
                    "$canonical_query expected 'key=value' or JSON object"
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
    """安全解析位置与白名单关键字参数（追踪引号转义与 {}/[] 嵌套深度，保留 JSON 双引号）。"""
    text = raw_args.strip()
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
                buf.append("\\")
                buf.append(ch)
            elif ch == "n":
                buf.append("\n")
            elif ch == "r":
                buf.append("\r")
            elif ch == "t":
                buf.append("\t")
            elif ch in {"\\", "'", '"'}:
                buf.append(ch)
            else:
                buf.append("\\")
                buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and quote_char is not None:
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
                # 嵌套 JSON 对象或数组内部必须保留原始引号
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
        raise TemplateFunctionError("Unterminated string literal in function arguments")
    if brace_depth != 0 or bracket_depth != 0:
        raise TemplateFunctionError("Unbalanced braces or brackets in function arguments")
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
        raise TemplateFunctionError(f"Argument '{name}' must be an integer") from exc
    if val < lo or val > hi:
        raise TemplateFunctionError(f"Argument '{name}' out of allowed range [{lo}, {hi}]")
    return val


def _validate_strftime_format(fmt: str, *, func_name: str) -> None:
    """跨平台校验 strftime 格式指令，阻断 %q 等平台相关指令静默透传。"""
    i = 0
    length = len(fmt)
    while i < length:
        if fmt[i] != "%":
            i += 1
            continue
        if i + 1 >= length:
            raise TemplateFunctionError(f"${func_name} invalid format: trailing '%'")
        nxt = fmt[i + 1]
        if nxt == "%":
            i += 2
            continue
        if nxt == ":" and i + 2 < length and fmt[i + 2] == "z":
            i += 3
            continue
        if nxt not in _ALLOWED_STRFTIME_CODES:
            raise TemplateFunctionError(f"${func_name} invalid format: unsupported directive")
        i += 2


def _check_len(raw: str, *, name: str) -> str:
    if len(raw) > _MAX_ARG_LEN:
        raise TemplateFunctionError(f"Argument '{name}' exceeds maximum length {_MAX_ARG_LEN}")
    return raw


def _decode_symmetric_key(
    raw_key: str,
    *,
    allowed_sizes: set[int],
    func_name: str,
    allow_hex: bool = False,
) -> bytes:
    """解析对称加密密钥（优先 Base64/可选 Hex，否则校验 UTF-8 原始字节长度）。"""
    _check_len(raw_key, name="key")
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
    raise TemplateFunctionError(f"${func_name} key must be {sizes_text} bytes (base64 or utf-8)")


def _decode_iv(raw_iv: str, *, func_name: str, allow_hex: bool = False) -> bytes:
    _check_len(raw_iv, name="iv")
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
    raise TemplateFunctionError(f"${func_name} iv must be 16 bytes (base64 or utf-8)")


def _normalize_pem(raw_pem: str) -> bytes:
    """还原单行 YAML/JSON 传递的字面 '\\n' 换行并编码为 UTF-8 PEM 字节。"""
    cleaned = raw_pem.replace("\\n", "\n").strip()
    return cleaned.encode("utf-8")


def _extract_pair_args(
    pos_args: list[str],
    kw_args: dict[str, str],
    *,
    k1: str,
    k2: str,
    func_name: str,
) -> tuple[str, str]:
    if len(pos_args) == 2 and not kw_args:
        return pos_args[0], pos_args[1]
    if not pos_args and k1 in kw_args and k2 in kw_args and len(kw_args) == 2:
        return kw_args[k1], kw_args[k2]
    raise TemplateFunctionError(f"${func_name} requires ({k1}, {k2})")


def _extract_cbc_args(
    pos_args: list[str],
    kw_args: dict[str, str],
    *,
    data_kw: str,
    func_name: str,
) -> tuple[str, str, str | None]:
    if len(pos_args) == 2 and not kw_args:
        return pos_args[0], pos_args[1], None
    if len(pos_args) == 3 and not kw_args:
        return pos_args[0], pos_args[1], pos_args[2]
    if not pos_args and "key" in kw_args and data_kw in kw_args:
        return kw_args["key"], kw_args[data_kw], kw_args.get("iv")
    raise TemplateFunctionError(f"${func_name} requires (key, {data_kw}[, iv])")


def _cbc_encrypt(
    algorithm_factory: Callable[[bytes], Any],
    *,
    key_bytes: bytes,
    plaintext: str,
    explicit_iv: str | None,
    func_name: str,
) -> str:
    """执行 CBC+PKCS7 加密：省略 IV 时强制 os.urandom(16) 并封装 Base64(iv || ct)。"""
    iv_bytes = (
        _decode_iv(explicit_iv, func_name=func_name)
        if explicit_iv is not None and explicit_iv != ""
        else os.urandom(16)
    )
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext.encode("utf-8")) + padder.finalize()
    encryptor = Cipher(algorithm_factory(key_bytes), modes.CBC(iv_bytes)).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    if explicit_iv is not None and explicit_iv != "":
        return base64.b64encode(ciphertext).decode("ascii")
    return base64.b64encode(iv_bytes + ciphertext).decode("ascii")


def _cbc_decrypt(
    algorithm_factory: Callable[[bytes], Any],
    *,
    key_bytes: bytes,
    ciphertext_b64: str,
    explicit_iv: str | None,
    func_name: str,
    allow_hex: bool = False,
) -> str:
    """执行 CBC+PKCS7 解密：省略 IV 时自动拆取 Base64 解码后的前 16 字节作为 IV。"""
    try:
        raw_blob = base64.b64decode(
            ciphertext_b64.strip().encode("ascii"), validate=True
        )
    except Exception as exc:
        raise TemplateFunctionError(f"${func_name} invalid base64 ciphertext") from exc
    if explicit_iv is not None and explicit_iv != "":
        iv_bytes = _decode_iv(explicit_iv, func_name=func_name, allow_hex=allow_hex)
        ct_bytes = raw_blob
    else:
        if len(raw_blob) <= 16:
            raise TemplateFunctionError(f"${func_name} ciphertext payload too short")
        iv_bytes, ct_bytes = raw_blob[:16], raw_blob[16:]
    if not ct_bytes or len(ct_bytes) % 16 != 0:
        raise TemplateFunctionError(f"${func_name} invalid ciphertext block length")
    try:
        decryptor = Cipher(algorithm_factory(key_bytes), modes.CBC(iv_bytes)).decryptor()
        padded = decryptor.update(ct_bytes) + decryptor.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        plain = unpadder.update(padded) + unpadder.finalize()
        return plain.decode("utf-8")
    except Exception as exc:
        raise TemplateFunctionError(f"${func_name} decryption failed") from exc


def _fn_random_phone(pos: list[str], kw: dict[str, str]) -> str:
    if pos or kw:
        raise TemplateFunctionError("$random_phone takes no arguments")
    return str(_faker.phone_number())


def _fn_random_email(pos: list[str], kw: dict[str, str]) -> str:
    if pos or kw:
        raise TemplateFunctionError("$random_email takes no arguments")
    return str(_faker.email())


def _fn_random_str(pos: list[str], kw: dict[str, str]) -> str:
    if not pos and not kw:
        return str(_faker.pystr(min_chars=8, max_chars=12))
    length_raw = pos[0] if pos else kw.get("length", "10")
    length = _parse_int(length_raw, name="length", lo=1, hi=256)
    return str(_faker.pystr(min_chars=length, max_chars=length))


def _fn_timestamp(pos: list[str], kw: dict[str, str]) -> str:
    if pos or kw:
        raise TemplateFunctionError("$timestamp takes no arguments")
    return str(int(time.time()))


def _fn_timestamp_ms(pos: list[str], kw: dict[str, str]) -> str:
    if pos or kw:
        raise TemplateFunctionError("$timestamp_ms takes no arguments")
    return str(int(time.time() * 1000))


def _fn_uuid(pos: list[str], kw: dict[str, str]) -> str:
    if pos or kw:
        raise TemplateFunctionError("$uuid takes no arguments")
    return str(uuid.uuid4())


def _fn_random_int(pos: list[str], kw: dict[str, str]) -> str:
    min_raw = pos[0] if len(pos) >= 1 else kw.get("min", "1")
    max_raw = pos[1] if len(pos) >= 2 else kw.get("max", "1000")
    lo = _parse_int(min_raw, name="min")
    hi = _parse_int(max_raw, name="max")
    if lo > hi:
        raise TemplateFunctionError("$random_int requires min <= max")
    return str(random.randint(lo, hi))


def _fn_random_date(pos: list[str], kw: dict[str, str]) -> str:
    fmt = pos[0] if pos else kw.get("fmt", "%Y-%m-%d")
    _check_len(fmt, name="fmt")
    _validate_strftime_format(fmt, func_name="random_date")
    dt = _faker.date_time_between(start_date="-5y", end_date="+1y", tzinfo=UTC)
    try:
        return dt.strftime(fmt)
    except ValueError as exc:
        raise TemplateFunctionError("$random_date invalid format") from exc


def _fn_date_offset(pos: list[str], kw: dict[str, str]) -> str:
    days_raw = pos[0] if len(pos) >= 1 else kw.get("days", "0")
    hours_raw = pos[1] if len(pos) >= 2 else kw.get("hours", "0")
    fmt = pos[2] if len(pos) >= 3 else kw.get("fmt", "%Y-%m-%d")
    days = _parse_int(days_raw, name="days", lo=-36500, hi=36500)
    hours = _parse_int(hours_raw, name="hours", lo=-876000, hi=876000)
    _check_len(fmt, name="fmt")
    _validate_strftime_format(fmt, func_name="date_offset")
    target = datetime.now(UTC) + timedelta(days=days, hours=hours)
    try:
        return target.strftime(fmt)
    except ValueError as exc:
        raise TemplateFunctionError("$date_offset invalid format") from exc


def _make_unary_fn(
    func_name: str, transform: Callable[[str], str], *, error_msg: str | None = None
) -> Callable[[list[str], dict[str, str]], str]:
    def _impl(pos: list[str], kw: dict[str, str]) -> str:
        if len(pos) != 1 or kw:
            raise TemplateFunctionError(f"${func_name} requires exactly 1 argument")
        payload = _check_len(pos[0], name="text")
        if error_msg is None:
            return transform(payload)
        try:
            return transform(payload)
        except Exception as exc:
            raise TemplateFunctionError(error_msg) from exc

    return _impl


def _sm3_hex(text: str) -> str:
    digest = hashes.Hash(hashes.SM3())
    digest.update(text.encode("utf-8"))
    return digest.finalize().hex()


def _make_hmac_fn(func_name: str, digest_mod: Any) -> Callable[[list[str], dict[str, str]], str]:
    def _impl(pos: list[str], kw: dict[str, str]) -> str:
        key, msg = _extract_pair_args(pos, kw, k1="key", k2="msg", func_name=func_name)
        _check_len(key, name="key")
        _check_len(msg, name="message")
        return hmac.new(key.encode("utf-8"), msg.encode("utf-8"), digest_mod).hexdigest()

    return _impl


def _make_cbc_fn(
    func_name: str, algo: Any, allowed_sizes: set[int], *, encrypt: bool
) -> Callable[[list[str], dict[str, str]], str]:
    data_kw = "plaintext" if encrypt else "ciphertext"

    def _impl(pos: list[str], kw: dict[str, str]) -> str:
        key_raw, data_val, iv_raw = _extract_cbc_args(pos, kw, data_kw=data_kw, func_name=func_name)
        key_bytes = _decode_symmetric_key(key_raw, allowed_sizes=allowed_sizes, func_name=func_name)
        _check_len(data_val, name=data_kw)
        if encrypt:
            return _cbc_encrypt(
                algo, key_bytes=key_bytes, plaintext=data_val, explicit_iv=iv_raw,
                func_name=func_name,
            )
        return _cbc_decrypt(
            algo, key_bytes=key_bytes, ciphertext_b64=data_val, explicit_iv=iv_raw,
            func_name=func_name,
        )

    return _impl


_fn_md5 = _make_unary_fn("md5", lambda s: hashlib.md5(s.encode("utf-8")).hexdigest())
_fn_sha256 = _make_unary_fn("sha256", lambda s: hashlib.sha256(s.encode("utf-8")).hexdigest())
_fn_sm3 = _make_unary_fn("sm3", _sm3_hex)
_fn_url_encode = _make_unary_fn("url_encode", lambda s: quote(s, safe=""))
_fn_url_decode = _make_unary_fn("url_decode", unquote)
_fn_base64_encode = _make_unary_fn(
    "base64_encode", lambda s: base64.b64encode(s.encode("utf-8")).decode("ascii")
)
_fn_base64_decode = _make_unary_fn(
    "base64_decode",
    lambda s: base64.b64decode(s.encode("ascii"), validate=True).decode("utf-8"),
    error_msg="$base64_decode failed",
)
_fn_lower = _make_unary_fn("lower", lambda s: s.lower())
_fn_upper = _make_unary_fn("upper", lambda s: s.upper())


def _hex_to_base64(raw_hex: str) -> str:
    cleaned = "".join(raw_hex.split())
    if not cleaned:
        raise ValueError("empty hex")
    return base64.b64encode(bytes.fromhex(cleaned)).decode("ascii")


_fn_hex_to_base64 = _make_unary_fn(
    "hex_to_base64",
    _hex_to_base64,
    error_msg="$hex_to_base64 invalid hexadecimal input",
)


def _fn_join(pos: list[str], kw: dict[str, str]) -> str:
    if kw or len(pos) < 2:
        raise TemplateFunctionError("$join requires (sep, item1[, item2, ...])")
    if len(pos) > 65:
        raise TemplateFunctionError("$join accepts at most 64 items")
    sep = _check_len(pos[0], name="sep")
    parts = [_check_len(item, name="item") for item in pos[1:]]
    result = sep.join(parts)
    if len(result) > _MAX_ARG_LEN:
        raise TemplateFunctionError(f"$join output exceeds maximum length {_MAX_ARG_LEN}")
    return result


def _fn_substr(pos: list[str], kw: dict[str, str]) -> str:
    if len(pos) in {2, 3} and not kw:
        text = pos[0]
        start_raw = pos[1]
        end_raw: str | None = pos[2] if len(pos) == 3 else None
    elif not pos and "text" in kw and "start" in kw:
        text = kw["text"]
        start_raw = kw["start"]
        end_raw = kw.get("end")
    else:
        raise TemplateFunctionError("$substr requires (text, start[, end])")
    _check_len(text, name="text")
    start = _parse_int(start_raw, name="start", lo=-_MAX_ARG_LEN, hi=_MAX_ARG_LEN)
    if end_raw is not None and end_raw != "":
        end = _parse_int(end_raw, name="end", lo=-_MAX_ARG_LEN, hi=_MAX_ARG_LEN)
        return text[start:end]
    return text[start:]


def _resolve_simple_json_path(data: Any, path: str) -> tuple[bool, Any]:
    """按点路径/下标（如 a.b[0].c 或 $.a.b.0）从 JSON 对象安全取值。"""
    cleaned = path.strip()
    if cleaned.startswith("$"):
        cleaned = cleaned[1:]
    if cleaned.startswith("."):
        cleaned = cleaned[1:]
    if not cleaned:
        return True, data
    tokens: list[str | int] = []
    for raw_seg in cleaned.split("."):
        seg = raw_seg.strip()
        if not seg:
            continue
        # 解析 key[0][1] 或裸 [0]
        idx_pos = seg.find("[")
        if idx_pos == -1:
            tokens.append(int(seg) if seg.isdigit() else seg)
            continue
        head = seg[:idx_pos]
        if head:
            tokens.append(head)
        rest = seg[idx_pos:]
        while rest:
            if not rest.startswith("["):
                return False, None
            close = rest.find("]")
            if close == -1:
                return False, None
            raw_idx = rest[1:close].strip().strip("'\"")
            if not raw_idx:
                return False, None
            if raw_idx.lstrip("-").isdigit():
                tokens.append(int(raw_idx))
            else:
                tokens.append(raw_idx)
            rest = rest[close + 1 :]
    curr = data
    for tok in tokens:
        if isinstance(tok, int):
            if isinstance(curr, list) and -len(curr) <= tok < len(curr):
                curr = curr[tok]
            elif isinstance(curr, dict) and str(tok) in curr:
                curr = curr[str(tok)]
            else:
                return False, None
        else:
            if isinstance(curr, dict) and tok in curr:
                curr = curr[tok]
            else:
                return False, None
    return True, curr


def _fn_json_get(pos: list[str], kw: dict[str, str]) -> str:
    if len(pos) in {2, 3} and not kw:
        raw_json = pos[0]
        raw_path = pos[1]
        has_default = len(pos) == 3
        default_val = pos[2] if has_default else ""
    elif not pos and "json_str" in kw and "path" in kw:
        raw_json = kw["json_str"]
        raw_path = kw["path"]
        has_default = "default" in kw
        default_val = kw.get("default", "")
    else:
        raise TemplateFunctionError("$json_get requires (json_str, path[, default])")
    _check_len(raw_json, name="json_str")
    if not raw_path.strip() or len(raw_path) > 256:
        raise TemplateFunctionError("$json_get path must be 1..256 characters")
    try:
        loaded = bounded_json_loads(raw_json, max_depth=64)
    except (JsonDepthLimitError, ValueError, RecursionError) as exc:
        raise TemplateFunctionError("$json_get invalid JSON input") from exc

    found, value = _resolve_simple_json_path(loaded, raw_path)
    if not found and raw_path.strip().startswith("$"):
        try:
            from jsonpath_ng.ext import parse as jsonpath_parse  # noqa: PLC0415

            matches = jsonpath_parse(raw_path.strip()).find(loaded)
            if matches:
                found, value = True, matches[0].value
        except Exception as exc:
            raise TemplateFunctionError("$json_get invalid JSONPath expression") from exc
    if not found:
        if has_default:
            return default_val
        raise TemplateFunctionError("$json_get path not found")
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float, str)):
        return str(value)
    encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if len(encoded) > _MAX_ARG_LEN:
        raise TemplateFunctionError(f"$json_get output exceeds maximum length {_MAX_ARG_LEN}")
    return encoded


def _fn_aes_gcm_encrypt(pos: list[str], kw: dict[str, str]) -> str:
    key_b64, plaintext = _extract_pair_args(
        pos, kw, k1="key", k2="plaintext", func_name="aes_gcm_encrypt"
    )
    _check_len(key_b64, name="key")
    _check_len(plaintext, name="plaintext")
    try:
        key_bytes = base64.b64decode(key_b64.encode("ascii"), validate=True)
    except Exception as exc:
        raise TemplateFunctionError("$aes_gcm_encrypt invalid base64 key") from exc
    if len(key_bytes) not in {16, 24, 32}:
        raise TemplateFunctionError("$aes_gcm_encrypt key must decode to 16, 24, or 32 bytes")
    nonce = os.urandom(12)
    cipher = AESGCM(key_bytes).encrypt(nonce, plaintext.encode("utf-8"), None)
    return base64.b64encode(nonce + cipher).decode("ascii")


def _b64_decode_text(raw: str) -> str:
    """Base64 解码为 UTF-8 明文，兼容 URL-safe 字符集与省略填充。"""
    cleaned = raw.strip()
    if not cleaned:
        return ""
    normalized = cleaned.replace("-", "+").replace("_", "/")
    remainder = len(normalized) % 4
    if remainder == 1:
        raise ValueError("invalid base64 length")
    if remainder:
        normalized = normalized + "=" * (4 - remainder)
    decoded = base64.b64decode(normalized.encode("ascii"), validate=True)
    return decoded.decode("utf-8")


_fn_b64_decode = _make_unary_fn(
    "b64_decode",
    _b64_decode_text,
    error_msg="$b64_decode failed: invalid base64 or UTF-8 input",
)
_fn_b64_encode = _make_unary_fn(
    "b64_encode",
    lambda s: base64.b64encode(s.encode("utf-8")).decode("ascii"),
)


def _parse_literal_ast(node: ast.AST, *, _depth: int = 0) -> Any:
    """解析纯 JSON/Python 字面量 AST（零 eval/exec，仅白名单字面量节点，限深防栈溢出）。"""
    if _depth > 64:
        raise TemplateFunctionError("literal nesting depth exceeds maximum limit")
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


def _fn_json_dumps(pos: list[str], kw: dict[str, str]) -> str:
    """将 JSON 对象/值序列化为紧凑 JSON 字符串（零敏感原文回显）。"""
    if len(pos) == 1 and not kw:
        raw = pos[0]
    elif not pos and "value" in kw and len(kw) == 1:
        raw = kw["value"]
    else:
        raise TemplateFunctionError("$json_dumps requires exactly 1 value argument")
    _check_len(raw, name="value")
    cleaned = raw.strip()
    value: Any
    try:
        value = bounded_json_loads(cleaned, max_depth=64)
    except (JsonDepthLimitError, RecursionError) as exc:
        raise TemplateFunctionError(
            "$json_dumps JSON value exceeds maximum nesting depth"
        ) from exc
    except ValueError:
        try:
            value = _parse_literal_ast(ast.parse(cleaned, mode="eval").body)
        except TemplateFunctionError:
            raise
        except (SyntaxError, ValueError, MemoryError, RecursionError):
            if cleaned[:1] in {"{", "[", '"'}:
                raise TemplateFunctionError("$json_dumps invalid JSON value") from None
            value = raw
    try:
        encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError, RecursionError) as exc:
        raise TemplateFunctionError("$json_dumps value is not JSON serializable") from exc
    if len(encoded) > _MAX_ARG_LEN:
        raise TemplateFunctionError(
            f"$json_dumps output exceeds maximum length {_MAX_ARG_LEN}"
        )
    return encoded


def _fn_regex_extract(pos: list[str], kw: dict[str, str]) -> str:
    """按防 ReDoS 白名单校验后提取正则匹配分组（默认第 0 组）。"""
    if kw or len(pos) not in {2, 3}:
        raise TemplateFunctionError("$regex_extract requires (text, pattern[, group])")
    text = _check_len(pos[0], name="text")
    pattern = _check_len(pos[1], name="pattern")
    group_raw = "0"
    if len(pos) == 3:
        raw_group = pos[2].strip()
        if raw_group.startswith("group="):
            raw_group = raw_group.split("=", 1)[1].strip()
        group_raw = raw_group or "0"
    from api_pilot.engine.extraction.templates import (  # noqa: PLC0415
        _MAX_REGEX_EXPRESSION_LEN,
        _MAX_REGEX_INPUT_CHARS,
        _is_unsafe_regex_pattern,
    )

    if not pattern:
        raise TemplateFunctionError("$regex_extract pattern must not be empty")
    if len(pattern) > _MAX_REGEX_EXPRESSION_LEN:
        raise TemplateFunctionError(
            f"$regex_extract pattern exceeds max length ({_MAX_REGEX_EXPRESSION_LEN})"
        )
    if _is_unsafe_regex_pattern(pattern):
        raise TemplateFunctionError("$regex_extract rejected unsafe regex pattern")
    try:
        match = re.search(pattern, text[:_MAX_REGEX_INPUT_CHARS])
    except re.error as exc:
        raise TemplateFunctionError("$regex_extract invalid regex pattern") from exc
    if match is None:
        raise TemplateFunctionError("$regex_extract pattern matched nothing")
    group: int | str
    if group_raw.lstrip("-").isdigit():
        group = int(group_raw)
        if group < 0:
            raise TemplateFunctionError("$regex_extract group must be non-negative")
    else:
        group = group_raw
    try:
        result = match.group(group)
    except (IndexError, KeyError) as exc:
        raise TemplateFunctionError("$regex_extract group not found") from exc
    return "" if result is None else str(result)


def _make_hmac_b64_fn(
    func_name: str, digest_mod: Any
) -> Callable[[list[str], dict[str, str]], str]:
    def _impl(pos: list[str], kw: dict[str, str]) -> str:
        secret: str
        msg: str
        if len(pos) == 2 and not kw:
            secret, msg = pos
        elif not pos and kw:
            raw_secret: str | None = kw.get("secret")
            if raw_secret is None:
                raw_secret = kw.get("key")
            raw_msg: str | None = kw.get("message")
            if raw_msg is None:
                raw_msg = kw.get("msg")
            if raw_secret is None or raw_msg is None:
                raise TemplateFunctionError(f"${func_name} requires (secret, message)")
            secret, msg = raw_secret, raw_msg
        else:
            raise TemplateFunctionError(f"${func_name} requires (secret, message)")
        _check_len(secret, name="secret")
        _check_len(msg, name="message")
        digest = hmac.new(
            secret.encode("utf-8"), msg.encode("utf-8"), digest_mod
        ).digest()
        return base64.b64encode(digest).decode("ascii")

    return _impl


_fn_hmac_sha256_b64 = _make_hmac_b64_fn("hmac_sha256_b64", hashlib.sha256)
_fn_hmac_sha512_b64 = _make_hmac_b64_fn("hmac_sha512_b64", hashlib.sha512)


def _fn_aes_gcm_decrypt(pos: list[str], kw: dict[str, str]) -> str:
    """AES-GCM 认证解密（支持 nonce+cipher 分离与 12B nonce 封装两种形态）。"""
    func_name = "aes_gcm_decrypt"
    aad_raw = ""
    key_raw = ""
    blob_raw = ""
    nonce_raw: str | None = None
    if not pos and "key" in kw:
        key_raw = kw["key"]
        if "nonce_b64" in kw and "cipher_b64" in kw:
            nonce_raw = _check_len(kw["nonce_b64"], name="nonce_b64").strip()
            blob_raw = _check_len(kw["cipher_b64"], name="cipher_b64").strip()
        elif "ciphertext" in kw or "cipher_b64" in kw:
            nonce_raw = None
            blob_raw = _check_len(
                kw.get("ciphertext", kw.get("cipher_b64", "")),
                name="cipher_b64",
            ).strip()
        else:
            raise TemplateFunctionError(f"${func_name} requires ciphertext/cipher_b64")
        aad_raw = kw.get("aad", "")
    elif len(pos) == 4 and not kw:
        key_raw = pos[0]
        nonce_raw = _check_len(pos[1], name="nonce_b64").strip()
        blob_raw = _check_len(pos[2], name="cipher_b64").strip()
        aad_raw = pos[3]
    elif len(pos) == 3 and not (set(kw) - {"aad"}):
        key_raw = pos[0]
        nonce_raw = _check_len(pos[1], name="nonce_b64").strip()
        blob_raw = _check_len(pos[2], name="cipher_b64").strip()
        aad_raw = kw.get("aad", "")
    elif len(pos) == 2 and not kw:
        key_raw = pos[0]
        nonce_raw = None
        blob_raw = _check_len(pos[1], name="cipher_b64").strip()
    else:
        raise TemplateFunctionError(
            f"${func_name} requires (key, ciphertext_b64) or "
            "(key, nonce_b64, cipher_b64[, aad])"
        )
    key_bytes = _decode_symmetric_key(
        key_raw, allowed_sizes={16, 24, 32}, func_name=func_name, allow_hex=True
    )
    try:
        blob = base64.b64decode(blob_raw.encode("ascii"), validate=True)
    except Exception as exc:
        raise TemplateFunctionError(f"${func_name} invalid base64 input") from exc
    if nonce_raw is None:
        if len(blob) <= 12:
            raise TemplateFunctionError(f"${func_name} ciphertext payload too short")
        nonce, cipher_bytes = blob[:12], blob[12:]
    else:
        try:
            nonce = base64.b64decode(nonce_raw.encode("ascii"), validate=True)
        except Exception as exc:
            raise TemplateFunctionError(f"${func_name} invalid nonce") from exc
        if not nonce:
            raise TemplateFunctionError(f"${func_name} nonce must not be empty")
        cipher_bytes = blob
    if not cipher_bytes:
        raise TemplateFunctionError(f"${func_name} ciphertext must not be empty")
    aad_bytes = None if aad_raw == "" else str(aad_raw).encode("utf-8")
    try:
        plain = AESGCM(key_bytes).decrypt(nonce, cipher_bytes, aad_bytes)
        return plain.decode("utf-8")
    except Exception as exc:
        raise TemplateFunctionError(f"${func_name} decryption failed") from exc


def _fn_aes_cbc_decrypt_custom(pos: list[str], kw: dict[str, str]) -> str:
    """AES-CBC+PKCS7 解密：兼容 (key, ciphertext_b64[, iv]) 与 (key, iv, cipher_b64)。"""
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
            key_raw, allowed_sizes={16, 24, 32}, func_name=func_name, allow_hex=True
        )
        first_err: TemplateFunctionError | None = None
        try:
            return _cbc_decrypt(
                algorithms.AES,
                key_bytes=key_bytes,
                ciphertext_b64=_check_len(second_arg, name="cipher_b64"),
                explicit_iv=_check_len(first_arg, name="iv"),
                func_name=func_name,
                allow_hex=True,
            )
        except TemplateFunctionError as exc:
            first_err = exc
        try:
            return _cbc_decrypt(
                algorithms.AES,
                key_bytes=key_bytes,
                ciphertext_b64=_check_len(first_arg, name="ciphertext"),
                explicit_iv=_check_len(second_arg, name="iv"),
                func_name=func_name,
                allow_hex=True,
            )
        except TemplateFunctionError:
            assert first_err is not None
            raise first_err from None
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
            raise TemplateFunctionError(
                f"${func_name} requires key and ciphertext/cipher_b64"
            )
    else:
        raise TemplateFunctionError(
            f"${func_name} requires (key, ciphertext_b64[, iv]) or (key, iv, cipher_b64)"
        )
    key_bytes = _decode_symmetric_key(
        key_raw, allowed_sizes={16, 24, 32}, func_name=func_name, allow_hex=True
    )
    return _cbc_decrypt(
        algorithms.AES,
        key_bytes=key_bytes,
        ciphertext_b64=_check_len(cipher_raw, name="cipher_b64"),
        explicit_iv=iv_raw,
        func_name=func_name,
        allow_hex=True,
    )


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


def _sm4_cbc_decrypt_bytes(key: bytes, iv: bytes, cipher: bytes) -> str:
    if len(key) != 16 or len(iv) != 16:
        raise ValueError("SM4 key/iv must be 16 bytes")
    if not cipher or len(cipher) % 16 != 0:
        raise ValueError("SM4 ciphertext length must be a positive multiple of 16")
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


def _decode_hex_exact(
    raw: str,
    *,
    byte_length: int | None,
    label: str,
    func_name: str,
) -> bytes:
    cleaned = raw.strip()
    if not cleaned or len(cleaned) % 2 != 0:
        raise TemplateFunctionError(f"${func_name} invalid {label}")
    try:
        decoded = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise TemplateFunctionError(f"${func_name} invalid {label}") from exc
    if byte_length is not None and len(decoded) != byte_length:
        raise TemplateFunctionError(f"${func_name} invalid {label} length")
    return decoded


def _is_hex_string(raw: str, *, exact_bytes: int | None = None, min_bytes: int = 1) -> bool:
    cleaned = raw.strip()
    if not cleaned or len(cleaned) % 2 != 0:
        return False
    if any(ch not in "0123456789abcdefABCDEF" for ch in cleaned):
        return False
    byte_len = len(cleaned) // 2
    if exact_bytes is not None and byte_len != exact_bytes:
        return False
    return byte_len >= min_bytes


def _fn_sm4_cbc_decrypt_custom(pos: list[str], kw: dict[str, str]) -> str:
    """国密 SM4-CBC+PKCS7 解密：兼容 hex 三元组与 Base64 旧格式。"""
    func_name = "sm4_cbc_decrypt"
    if len(pos) == 2 and not kw:
        key_raw, cipher_raw = pos
        key_bytes = _decode_symmetric_key(
            key_raw, allowed_sizes={16}, func_name=func_name
        )
        return _cbc_decrypt(
            algorithms.SM4,
            key_bytes=key_bytes,
            ciphertext_b64=_check_len(cipher_raw, name="ciphertext"),
            explicit_iv=None,
            func_name=func_name,
        )
    if len(pos) == 2 and not (set(kw) - {"iv"}):
        key_raw, cipher_raw = pos
        key_bytes = _decode_symmetric_key(
            key_raw, allowed_sizes={16}, func_name=func_name
        )
        return _cbc_decrypt(
            algorithms.SM4,
            key_bytes=key_bytes,
            ciphertext_b64=_check_len(cipher_raw, name="ciphertext"),
            explicit_iv=kw.get("iv"),
            func_name=func_name,
        )
    if len(pos) == 3 and not kw:
        key_raw, arg1, arg2 = pos
        if (
            _is_hex_string(key_raw, exact_bytes=16)
            and _is_hex_string(arg1, exact_bytes=16)
            and _is_hex_string(arg2, min_bytes=16)
        ):
            try:
                key_bytes = _decode_hex_exact(
                    key_raw, byte_length=16, label="key_hex", func_name=func_name
                )
                iv_bytes = _decode_hex_exact(
                    arg1, byte_length=16, label="iv_hex", func_name=func_name
                )
                cipher_bytes = _decode_hex_exact(
                    arg2, byte_length=None, label="cipher_hex", func_name=func_name
                )
                return _sm4_cbc_decrypt_bytes(key_bytes, iv_bytes, cipher_bytes)
            except TemplateFunctionError:
                raise
            except Exception as exc:
                raise TemplateFunctionError(
                    f"${func_name} decryption failed"
                ) from exc
        key_bytes = _decode_symmetric_key(
            key_raw, allowed_sizes={16}, func_name=func_name
        )
        first_err: TemplateFunctionError | None = None
        try:
            return _cbc_decrypt(
                algorithms.SM4,
                key_bytes=key_bytes,
                ciphertext_b64=_check_len(arg2, name="cipher_b64"),
                explicit_iv=_check_len(arg1, name="iv"),
                func_name=func_name,
            )
        except TemplateFunctionError as exc:
            first_err = exc
        try:
            return _cbc_decrypt(
                algorithms.SM4,
                key_bytes=key_bytes,
                ciphertext_b64=_check_len(arg1, name="ciphertext"),
                explicit_iv=_check_len(arg2, name="iv"),
                func_name=func_name,
            )
        except TemplateFunctionError:
            assert first_err is not None
            raise first_err from None
    if not pos and kw:
        if "key_hex" in kw and "iv_hex" in kw and "cipher_hex" in kw:
            try:
                key_bytes = _decode_hex_exact(
                    kw["key_hex"], byte_length=16, label="key_hex", func_name=func_name
                )
                iv_bytes = _decode_hex_exact(
                    kw["iv_hex"], byte_length=16, label="iv_hex", func_name=func_name
                )
                cipher_bytes = _decode_hex_exact(
                    kw["cipher_hex"],
                    byte_length=None,
                    label="cipher_hex",
                    func_name=func_name,
                )
                return _sm4_cbc_decrypt_bytes(key_bytes, iv_bytes, cipher_bytes)
            except TemplateFunctionError:
                raise
            except Exception as exc:
                raise TemplateFunctionError(
                    f"${func_name} decryption failed"
                ) from exc
        kw_key: str | None = kw.get("key")
        kw_cipher: str | None = kw.get("ciphertext")
        if kw_cipher is None:
            kw_cipher = kw.get("cipher_b64")
        kw_iv = kw.get("iv")
        if kw_key is None or kw_cipher is None:
            raise TemplateFunctionError(
                f"${func_name} requires key/ciphertext or key_hex/iv_hex/cipher_hex"
            )
        key_bytes = _decode_symmetric_key(
            kw_key, allowed_sizes={16}, func_name=func_name
        )
        return _cbc_decrypt(
            algorithms.SM4,
            key_bytes=key_bytes,
            ciphertext_b64=_check_len(kw_cipher, name="ciphertext"),
            explicit_iv=kw_iv,
            func_name=func_name,
        )
    raise TemplateFunctionError(
        f"${func_name} requires (key, ciphertext_b64[, iv]) or "
        "(key_hex, iv_hex, cipher_hex)"
    )


_fn_aes_cbc_encrypt = _make_cbc_fn("aes_cbc_encrypt", algorithms.AES, {16, 24, 32}, encrypt=True)
_fn_aes_cbc_decrypt = _fn_aes_cbc_decrypt_custom
_fn_sm4_cbc_encrypt = _make_cbc_fn("sm4_cbc_encrypt", algorithms.SM4, {16}, encrypt=True)
_fn_sm4_cbc_decrypt = _fn_sm4_cbc_decrypt_custom


def _fn_rsa_oaep_encrypt(pos: list[str], kw: dict[str, str]) -> str:
    pem_raw, plaintext = _extract_pair_args(
        pos, kw, k1="public_key_pem", k2="plaintext", func_name="rsa_oaep_encrypt"
    )
    _check_len(pem_raw, name="public_key_pem")
    _check_len(plaintext, name="plaintext")
    try:
        pub_key = serialization.load_pem_public_key(_normalize_pem(pem_raw))
        if not isinstance(pub_key, rsa.RSAPublicKey):
            raise TemplateFunctionError("$rsa_oaep_encrypt requires an RSA public key")
        cipher = pub_key.encrypt(
            plaintext.encode("utf-8"),
            asym_padding.OAEP(
                mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        return base64.b64encode(cipher).decode("ascii")
    except TemplateFunctionError:
        raise
    except Exception as exc:
        raise TemplateFunctionError("$rsa_oaep_encrypt encryption failed") from exc


def _load_rsa_private_key(pem_raw: str, *, func_name: str) -> rsa.RSAPrivateKey:
    _check_len(pem_raw, name="private_key_pem")
    try:
        priv_key = serialization.load_pem_private_key(_normalize_pem(pem_raw), password=None)
    except Exception as exc:
        raise TemplateFunctionError(f"${func_name} invalid RSA private key") from exc
    if not isinstance(priv_key, rsa.RSAPrivateKey):
        raise TemplateFunctionError(f"${func_name} requires an RSA private key")
    return priv_key


def _fn_rsa_pss_sign(pos: list[str], kw: dict[str, str]) -> str:
    pem_raw, message = _extract_pair_args(
        pos, kw, k1="private_key_pem", k2="message", func_name="rsa_pss_sign"
    )
    _check_len(message, name="message")
    priv_key = _load_rsa_private_key(pem_raw, func_name="rsa_pss_sign")
    try:
        sig = priv_key.sign(
            message.encode("utf-8"),
            asym_padding.PSS(
                mgf=asym_padding.MGF1(hashes.SHA256()),
                salt_length=asym_padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return base64.b64encode(sig).decode("ascii")
    except Exception as exc:
        raise TemplateFunctionError("$rsa_pss_sign signing failed") from exc


def _fn_rsa_pkcs1_sign(pos: list[str], kw: dict[str, str]) -> str:
    pem_raw, message = _extract_pair_args(
        pos, kw, k1="private_key_pem", k2="message", func_name="rsa_pkcs1_sign"
    )
    _check_len(message, name="message")
    priv_key = _load_rsa_private_key(pem_raw, func_name="rsa_pkcs1_sign")
    try:
        sig = priv_key.sign(message.encode("utf-8"), asym_padding.PKCS1v15(), hashes.SHA256())
        return base64.b64encode(sig).decode("ascii")
    except Exception as exc:
        raise TemplateFunctionError("$rsa_pkcs1_sign signing failed") from exc


def _fn_jwt_sign(pos: list[str], kw: dict[str, str]) -> str:
    if len(pos) in {2, 3} and not kw:
        payload_raw = pos[0]
        secret_or_key = pos[1]
        alg = (pos[2] if len(pos) == 3 else "HS256").strip().upper()
    elif not pos and "payload_json" in kw and "secret_or_key" in kw:
        payload_raw = kw["payload_json"]
        secret_or_key = kw["secret_or_key"]
        alg = kw.get("alg", "HS256").strip().upper()
    else:
        raise TemplateFunctionError("$jwt_sign requires (payload_json, secret_or_key[, alg])")
    if alg not in _JWT_ALLOWED_ALGS:
        raise TemplateFunctionError("$jwt_sign unsupported or disallowed algorithm")
    _check_len(payload_raw, name="payload_json")
    _check_len(secret_or_key, name="secret_or_key")
    try:
        claims = bounded_json_loads(payload_raw, max_depth=64)
    except (JsonDepthLimitError, ValueError, RecursionError) as exc:
        raise TemplateFunctionError("$jwt_sign payload must be valid JSON object") from exc
    if not isinstance(claims, dict):
        raise TemplateFunctionError("$jwt_sign payload must be a JSON object")
    signing_key: Any = (
        secret_or_key.replace("\\n", "\n")
        if alg.startswith(("RS", "ES"))
        else secret_or_key
    )
    try:
        token = jwt.encode(claims, signing_key, algorithm=alg)
    except Exception as exc:
        raise TemplateFunctionError("$jwt_sign signing failed") from exc
    return token if isinstance(token, str) else token.decode("utf-8")


_RAW_ARG_REGISTRY: dict[str, Callable[[str], str]] = {
    "calc": _eval_calc_ast,
    "canonical_query": _eval_canonical_query,
    "canonical_json": _eval_canonical_json,
}

_FUNCTION_REGISTRY: dict[str, Callable[[list[str], dict[str, str]], str]] = {
    "random_phone": _fn_random_phone,
    "random_email": _fn_random_email,
    "random_str": _fn_random_str,
    "timestamp": _fn_timestamp,
    "timestamp_ms": _fn_timestamp_ms,
    "uuid": _fn_uuid,
    "random_int": _fn_random_int,
    "random_date": _fn_random_date,
    "date_offset": _fn_date_offset,
    "md5": _fn_md5,
    "sha256": _fn_sha256,
    "sm3": _fn_sm3,
    "hmac_sha1": _make_hmac_fn("hmac_sha1", hashlib.sha1),
    "hmac_sha256": _make_hmac_fn("hmac_sha256", hashlib.sha256),
    "hmac_sha512": _make_hmac_fn("hmac_sha512", hashlib.sha512),
    "hmac_sha256_b64": _fn_hmac_sha256_b64,
    "hmac_sha512_b64": _fn_hmac_sha512_b64,
    "url_encode": _fn_url_encode,
    "url_decode": _fn_url_decode,
    "base64_encode": _fn_base64_encode,
    "base64_decode": _fn_base64_decode,
    "b64_decode": _fn_b64_decode,
    "b64_encode": _fn_b64_encode,
    "json_dumps": _fn_json_dumps,
    "regex_extract": _fn_regex_extract,
    "aes_gcm_encrypt": _fn_aes_gcm_encrypt,
    "aes_gcm_decrypt": _fn_aes_gcm_decrypt,
    "aes_cbc_encrypt": _fn_aes_cbc_encrypt,
    "aes_cbc_decrypt": _fn_aes_cbc_decrypt,
    "sm4_cbc_encrypt": _fn_sm4_cbc_encrypt,
    "sm4_cbc_decrypt": _fn_sm4_cbc_decrypt,
    "rsa_oaep_encrypt": _fn_rsa_oaep_encrypt,
    "rsa_pss_sign": _fn_rsa_pss_sign,
    "rsa_pkcs1_sign": _fn_rsa_pkcs1_sign,
    "jwt_sign": _fn_jwt_sign,
    "json_get": _fn_json_get,
    "join": _fn_join,
    "lower": _fn_lower,
    "upper": _fn_upper,
    "substr": _fn_substr,
    "hex_to_base64": _fn_hex_to_base64,
}


KNOWN_DYNAMIC_FUNCTION_NAMES: frozenset[str] = (
    frozenset(_FUNCTION_REGISTRY) | frozenset(_RAW_ARG_REGISTRY)
)


def evaluate_dynamic_function(expr: str) -> str:
    """在静态白名单注册表中执行 $function 表达式（零 eval/exec，报错零敏感回显）。"""
    stripped = expr.strip()
    match = _FUNC_CALL_RE.match(stripped)
    if not match:
        raise TemplateFunctionError("Invalid dynamic function syntax")

    func_name = match.group(1)
    raw_args = match.group(2)

    raw_handler = _RAW_ARG_REGISTRY.get(func_name)
    if raw_handler is not None:
        if raw_args is None:
            raise TemplateFunctionError(f"${func_name} requires arguments")
        return raw_handler(raw_args)

    handler = _FUNCTION_REGISTRY.get(func_name)
    if handler is None:
        raise TemplateFunctionError(f"Unsupported dynamic function: ${func_name}")

    allowed_kw = _ALLOWED_KWARGS.get(func_name, frozenset())
    pos_args, kw_args = (
        _split_args(raw_args, allowed_kwargs=allowed_kw) if raw_args is not None else ([], {})
    )
    return handler(pos_args, kw_args)


def is_dynamic_function_token(token: str) -> bool:
    """Return True if token starts with '$' indicating a dynamic function invocation."""
    return token.strip().startswith("$")
