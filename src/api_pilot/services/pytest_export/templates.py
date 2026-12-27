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

import base64
import hashlib
import hmac
import json
import os
import random
import re
import string
import time
import uuid
from typing import Any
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


def _canonicalize_obj(val: Any) -> Any:
    if isinstance(val, dict):
        return {
            str(k): _canonicalize_obj(v)
            for k, v in sorted(val.items(), key=lambda i: str(i[0]))
        }
    if isinstance(val, list):
        return [_canonicalize_obj(item) for item in val]
    return val


def _eval_func(token: str) -> str:
    m = _FUNC_RE.match(token.strip())
    if not m:
        raise ValueError(f"Unsupported function syntax: {token}")
    name = m.group(1)
    raw = (m.group(2) or "").strip()
    if name == "canonical_json":
        obj = _canonicalize_obj(json.loads(raw))
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    if name == "canonical_query":
        pairs: list[tuple[str, str]] = []
        if raw.startswith("{"):
            for k, v in json.loads(raw).items():
                if v is not None:
                    pairs.append((str(k), str(v)))
        else:
            for tok in _split_func_args(raw):
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    if k.strip():
                        pairs.append((k.strip(), v.strip().strip("'\\"")))
        pairs.sort(key=lambda item: item[0])
        return "&".join(f"{k}={v}" for k, v in pairs)

    args = _split_func_args(raw) if raw else []
    if _user_hooks is not None and hasattr(_user_hooks, "register_custom_functions"):
        custom_map = _user_hooks.register_custom_functions() or {}
        if name in custom_map and callable(custom_map[name]):
            return str(custom_map[name](*args))

    if name == "timestamp":
        return str(int(time.time()))
    if name == "timestamp_ms":
        return str(int(time.time() * 1000))
    if name == "uuid":
        return str(uuid.uuid4())
    if name == "random_str":
        length = int(args[0]) if args else 10
        return "".join(random.choices(string.ascii_letters + string.digits, k=max(1, length)))
    if name == "random_int":
        lo = int(args[0]) if len(args) >= 1 else 1
        hi = int(args[1]) if len(args) >= 2 else 1000
        return str(random.randint(lo, hi))
    if name == "random_email":
        return f"qa_{uuid.uuid4().hex[:8]}@example.com"
    if name == "random_phone":
        return "138" + "".join(random.choices(string.digits, k=8))
    if name == "md5" and len(args) == 1:
        return hashlib.md5(args[0].encode("utf-8")).hexdigest()
    if name == "sha256" and len(args) == 1:
        return hashlib.sha256(args[0].encode("utf-8")).hexdigest()
    if name == "hmac_sha1" and len(args) == 2:
        return hmac.new(args[0].encode("utf-8"), args[1].encode("utf-8"), hashlib.sha1).hexdigest()
    if name == "hmac_sha256" and len(args) == 2:
        return hmac.new(
            args[0].encode("utf-8"), args[1].encode("utf-8"), hashlib.sha256
        ).hexdigest()
    if name == "hmac_sha512" and len(args) == 2:
        return hmac.new(
            args[0].encode("utf-8"), args[1].encode("utf-8"), hashlib.sha512
        ).hexdigest()
    if name == "url_encode" and len(args) == 1:
        return quote(args[0], safe="")
    if name == "url_decode" and len(args) == 1:
        return unquote(args[0])
    if name == "base64_encode" and len(args) == 1:
        return base64.b64encode(args[0].encode("utf-8")).decode("ascii")
    if name == "base64_decode" and len(args) == 1:
        return base64.b64decode(args[0].encode("ascii")).decode("utf-8")
    if name == "lower" and len(args) == 1:
        return args[0].lower()
    if name == "upper" and len(args) == 1:
        return args[0].upper()
    if name == "hex_to_base64" and len(args) == 1:
        return base64.b64encode(bytes.fromhex("".join(args[0].split()))).decode("ascii")
    if name == "join" and len(args) >= 2:
        return args[0].join(args[1:])
    if name == "substr" and len(args) in {2, 3}:
        start = int(args[1])
        end = int(args[2]) if len(args) == 3 and args[2] != "" else None
        return args[0][start:end]
    if name == "json_get" and len(args) in {2, 3}:
        loaded = json.loads(args[0])
        expr = args[1] if args[1].startswith("$") else f"$.{args[1]}"
        vals = _jsonpath_values(loaded, expr)
        if not vals:
            if len(args) == 3:
                return args[2]
            raise ValueError(f"$json_get path not found: {args[1]}")
        v = vals[0]
        if v is None:
            return ""
        if isinstance(v, bool):
            return "true" if v else "false"
        if isinstance(v, (int, float, str)):
            return str(v)
        return json.dumps(v, ensure_ascii=False, separators=(",", ":"))
    if name == "b64_decode" and len(args) == 1:
        raw = str(args[0]).strip()
        padded = raw + "=" * (-len(raw) % 4)
        return base64.b64decode(
            padded.encode("ascii"), altchars=b"-_", validate=True
        ).decode("utf-8")
    if name == "b64_encode" and len(args) == 1:
        return base64.b64encode(str(args[0]).encode("utf-8")).decode("ascii")
    if name == "json_dumps" and len(args) == 1:
        raw = str(args[0])
        try:
            value = json.loads(raw)
        except Exception:
            value = raw
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if name == "regex_extract" and len(args) in {2, 3}:
        text = str(args[0])[:65536]
        pattern = str(args[1])
        if not pattern or len(pattern) > 500:
            raise ValueError("$regex_extract invalid pattern length")
        match = re.search(pattern, text)
        if match is None:
            raise ValueError("$regex_extract pattern matched nothing")
        group_arg = str(args[2]).strip() if len(args) == 3 else "0"
        group = int(group_arg) if group_arg.lstrip("-").isdigit() else group_arg
        return "" if match.group(group) is None else str(match.group(group))
    if name == "hmac_sha256_b64" and len(args) == 2:
        digest = hmac.new(
            str(args[0]).encode("utf-8"),
            str(args[1]).encode("utf-8"),
            hashlib.sha256,
        ).digest()
        return base64.b64encode(digest).decode("ascii")
    if name == "hmac_sha512_b64" and len(args) == 2:
        digest = hmac.new(
            str(args[0]).encode("utf-8"),
            str(args[1]).encode("utf-8"),
            hashlib.sha512,
        ).digest()
        return base64.b64encode(digest).decode("ascii")
    if name == "aes_cbc_decrypt" and len(args) in {2, 3}:
        from cryptography.hazmat.primitives import padding as _pkcs7
        from cryptography.hazmat.primitives.ciphers import (
            Cipher,
            algorithms as _algo,
            modes as _modes,
        )
        raw_key = str(args[0])
        try:
            key = base64.b64decode(raw_key.encode("ascii"), validate=True)
        except Exception:
            key = raw_key.encode("utf-8")
        if len(key) not in {16, 24, 32}:
            raise ValueError("$aes_cbc_decrypt invalid key")
        def _iv_from(raw_iv: str) -> bytes:
            try:
                iv_b = base64.b64decode(raw_iv.encode("ascii"), validate=True)
                if len(iv_b) == 16:
                    return iv_b
            except Exception:
                pass
            if len(raw_iv.encode("utf-8")) == 16:
                return raw_iv.encode("utf-8")
            raise ValueError("$aes_cbc_decrypt invalid iv")
        if len(args) == 2:
            blob = base64.b64decode(str(args[1]).encode("ascii"), validate=True)
            if len(blob) <= 16:
                raise ValueError("$aes_cbc_decrypt ciphertext too short")
            iv_bytes, ct_bytes = blob[:16], blob[16:]
        else:
            a1, a2 = str(args[1]), str(args[2])
            try:
                iv_bytes = _iv_from(a1)
                ct_bytes = base64.b64decode(a2.encode("ascii"), validate=True)
                if not ct_bytes or len(ct_bytes) % 16 != 0:
                    raise ValueError("bad block")
            except Exception:
                iv_bytes = _iv_from(a2)
                ct_bytes = base64.b64decode(a1.encode("ascii"), validate=True)
        decryptor = _algo.Cipher(
            _algo.AES(key), _modes.CBC(iv_bytes)
        ).decryptor()
        padded = decryptor.update(ct_bytes) + decryptor.finalize()
        unpadder = _pkcs7.PKCS7(128).unpadder()
        plain = unpadder.update(padded) + unpadder.finalize()
        return plain.decode("utf-8")
    if name == "aes_gcm_decrypt" and len(args) in {2, 3, 4}:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        raw_key = str(args[0])
        try:
            key = base64.b64decode(raw_key.encode("ascii"), validate=True)
        except Exception:
            key = raw_key.encode("utf-8")
        if len(key) not in {16, 24, 32}:
            raise ValueError("$aes_gcm_decrypt invalid key")
        if len(args) == 2:
            blob = base64.b64decode(str(args[1]).encode("ascii"), validate=True)
            if len(blob) <= 12:
                raise ValueError("$aes_gcm_decrypt ciphertext too short")
            nonce, ct_bytes = blob[:12], blob[12:]
            aad_bytes = None
        else:
            nonce = base64.b64decode(str(args[1]).encode("ascii"), validate=True)
            ct_bytes = base64.b64decode(str(args[2]).encode("ascii"), validate=True)
            aad_bytes = (
                str(args[3]).encode("utf-8")
                if len(args) == 4 and str(args[3])
                else None
            )
        plain = AESGCM(key).decrypt(nonce, ct_bytes, aad_bytes)
        return plain.decode("utf-8")
    if name == "sm4_cbc_decrypt" and len(args) in {2, 3}:
        from cryptography.hazmat.primitives import padding as _pkcs7
        from cryptography.hazmat.primitives.ciphers import (
            Cipher,
            algorithms as _algo,
            modes as _modes,
        )
        def _sm4_key(raw_key: str) -> bytes:
            cleaned_key = raw_key.strip()
            if len(cleaned_key) == 32:
                try:
                    key_b = bytes.fromhex(cleaned_key)
                    if len(key_b) == 16:
                        return key_b
                except Exception:
                    pass
            try:
                key_b = base64.b64decode(
                    cleaned_key.encode("ascii"), validate=True
                )
                if len(key_b) == 16:
                    return key_b
            except Exception:
                pass
            return cleaned_key.encode("utf-8")
        if len(args) == 2:
            key = _sm4_key(str(args[0]))
            blob = base64.b64decode(str(args[1]).encode("ascii"), validate=True)
            iv_bytes, ct_bytes = blob[:16], blob[16:]
        else:
            s1, s2 = str(args[1]).strip(), str(args[2]).strip()
            is_hex = (
                len(s1) == 32
                and all(c in "0123456789abcdefABCDEF" for c in s1)
                and len(s2) >= 32
                and len(s2) % 2 == 0
                and all(c in "0123456789abcdefABCDEF" for c in s2)
            )
            if is_hex:
                key = bytes.fromhex(str(args[0]).strip())
                iv_bytes = bytes.fromhex(s1)
                ct_bytes = bytes.fromhex(s2)
            else:
                key = _sm4_key(str(args[0]))
                try:
                    iv_bytes = _sm4_key(s1)
                    ct_bytes = base64.b64decode(s2.encode("ascii"), validate=True)
                except Exception:
                    iv_bytes = _sm4_key(s2)
                    ct_bytes = base64.b64decode(s1.encode("ascii"), validate=True)
        decryptor = _algo.Cipher(
            _algo.SM4(key), _modes.CBC(iv_bytes)
        ).decryptor()
        padded = decryptor.update(ct_bytes) + decryptor.finalize()
        unpadder = _pkcs7.PKCS7(128).unpadder()
        plain = unpadder.update(padded) + unpadder.finalize()
        return plain.decode("utf-8")
    raise ValueError(
        f"Function ${name} requires ApiPilot extended runtime or hooks.register_custom_functions()"
    )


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


def _parse_exists_expected(expected: Any) -> bool:
    if expected is None:
        return True
    if isinstance(expected, bool):
        return expected
    if isinstance(expected, str):
        norm = expected.strip().lower()
        if norm in {"", "true", "1", "yes"}:
            return True
        if norm in {"false", "0", "no"}:
            return False
        return True
    return bool(expected)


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
        var_name = rule.get("var_name")
        if not var_name:
            continue
        source = str(rule.get("source") or "json")
        expr = str(rule.get("expression") or rule.get("jsonpath") or "")
        match_mode = str(rule.get("match_mode") or "first")
        found: list[Any] = []
        if source == "json":
            found = _jsonpath_values(resp_json, expr)
        elif source == "header":
            val = resp.headers.get(expr)
            if val is not None:
                found = [val]
        elif source == "cookie":
            val = resp.cookies.get(expr)
            if val is not None:
                found = [val]
        elif source == "regex":
            m = re.search(expr, resp.text)
            if m:
                found = [m.group(1) if m.groups() else m.group(0)]
        elif source == "text":
            expr_low = expr.lower()
            if expr_low == "sse_concat":
                if sse_concat_text is not None:
                    found = [sse_concat_text]
            elif expr_low == "ws_concat":
                if ws_concat_text is not None:
                    found = [ws_concat_text]
            else:
                found = [resp.text.strip() if expr_low == "strip" else resp.text]
        if not found:
            if "default" in rule and rule["default"] is not None:
                ctx[var_name] = rule["default"]
            elif rule.get("required"):
                raise AssertionError(
                    f"Required extract var {var_name!r} not found ({source}:{expr})"
                )
            continue
        if match_mode == "all":
            ctx[var_name] = found
        elif match_mode == "count":
            ctx[var_name] = len(found)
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
) -> None:
    for rule in assertions or []:
        a_type = rule.get("type")
        target = str(render(rule.get("target", ""), ctx))
        expected = render(rule.get("expected"), ctx)
        if a_type == "status_code":
            if isinstance(expected, list):
                assert resp.status_code in expected, f"status {resp.status_code} not in {expected}"
            else:
                assert resp.status_code == expected, f"status {resp.status_code} != {expected}"
        elif a_type == "jsonpath_eq":
            vals = _jsonpath_values(resp_json, target)
            assert vals and vals[0] == expected, f"{target}: {vals} != {expected}"
        elif a_type == "jsonpath_ne":
            vals = _jsonpath_values(resp_json, target)
            assert vals and vals[0] != expected, f"{target}: {vals} == {expected}"
        elif a_type == "jsonpath_in":
            vals = _jsonpath_values(resp_json, target)
            assert vals and isinstance(expected, list) and any(
                vals[0] == item and not (isinstance(vals[0], bool) ^ isinstance(item, bool))
                for item in expected
            ), f"{target}: {vals} not in {expected}"
        elif a_type == "jsonpath_exists":
            vals = _jsonpath_values(resp_json, target)
            want_exists = _parse_exists_expected(expected)
            assert bool(vals) == want_exists, (
                f"{target} existence expected {want_exists}, got {bool(vals)}"
            )
        elif a_type == "jsonpath_contains":
            vals = _jsonpath_values(resp_json, target)
            assert vals and str(expected) in str(vals[0]), (
                f"{target}: {vals} does not contain {expected}"
            )
        elif a_type == "response_time_lt":
            assert duration_ms < float(expected), f"duration {duration_ms}ms >= {expected}ms"
        elif a_type == "header_eq":
            actual = resp.headers.get(target)
            assert actual == str(expected), f"header {target}: {actual!r} != {expected!r}"
        elif a_type == "header_exists":
            want_exists = _parse_exists_expected(expected)
            has_hdr = target.lower() in {k.lower() for k in resp.headers}
            assert has_hdr == want_exists, (
                f"header {target} existence expected {want_exists}, got {has_hdr}"
            )
        elif a_type == "header_contains":
            actual = resp.headers.get(target, "")
            assert str(expected) in actual, f"header {target}: {actual!r} lacks {expected!r}"
        elif a_type == "body_contains":
            assert str(expected) in resp.text, f"body lacks {expected!r}"
        elif a_type == "body_not_contains":
            assert str(expected) not in resp.text, f"body unexpectedly contains {expected!r}"
        elif a_type == "jsonpath_len_eq":
            vals = _jsonpath_values(resp_json, target)
            assert vals and len(vals[0]) == int(expected), f"{target} len != {expected}"
        elif a_type == "jsonpath_len_gte":
            vals = _jsonpath_values(resp_json, target)
            assert vals and len(vals[0]) >= int(expected), f"{target} len < {expected}"
        elif a_type == "jsonpath_len_lte":
            vals = _jsonpath_values(resp_json, target)
            assert vals and len(vals[0]) <= int(expected), f"{target} len > {expected}"
        elif a_type == "jsonpath_gt":
            vals = _jsonpath_values(resp_json, target)
            assert vals and float(vals[0]) > float(expected), f"{target} <= {expected}"
        elif a_type == "jsonpath_gte":
            vals = _jsonpath_values(resp_json, target)
            assert vals and float(vals[0]) >= float(expected), f"{target} < {expected}"
        elif a_type == "jsonpath_lt":
            vals = _jsonpath_values(resp_json, target)
            assert vals and float(vals[0]) < float(expected), f"{target} >= {expected}"
        elif a_type == "jsonpath_lte":
            vals = _jsonpath_values(resp_json, target)
            assert vals and float(vals[0]) <= float(expected), f"{target} > {expected}"
        elif a_type == "repeat_statuses_eq" and repeat_statuses is not None:
            assert repeat_statuses == expected, f"repeat statuses {repeat_statuses} != {expected}"
        elif a_type == "ttfb_lt":
            actual_ttfb: Any = None
            ws_info = _resolve_ws_metrics(ws_metrics)
            if sse_metrics is not None and sse_metrics.get("ttfb_ms") is not None:
                actual_ttfb = sse_metrics.get("ttfb_ms")
            elif ws_info is not None and ws_info.get("ttfb_ms") is not None:
                actual_ttfb = ws_info.get("ttfb_ms")
            assert actual_ttfb is not None, (
                "ttfb_lt requires stream_mode='sse' or websocket"
            )
            assert float(actual_ttfb) < float(expected), (
                f"ttfb {actual_ttfb}ms >= {expected}ms"
            )
        elif a_type == "sse_event_count_gte":
            assert sse_metrics is not None, "sse_event_count_gte requires stream_mode='sse'"
            assert int(sse_metrics.get("event_count") or 0) >= int(expected), (
                f"sse event_count {sse_metrics.get('event_count')} < {expected}"
            )
        elif a_type == "sse_any_data_contains":
            assert sse_metrics is not None, "sse_any_data_contains requires stream_mode='sse'"
            needle = str(expected)
            ev_filter = target.strip()
            events = sse_metrics.get("events") or []
            matched = any(
                (not ev_filter or str(e.get("event") or "message") == ev_filter)
                and needle in str(e.get("data") or "")
                for e in events
                if isinstance(e, dict) and not e.get("is_sentinel")
            )
            assert matched, f"no SSE event contained {needle!r} (filter={ev_filter!r})"
        elif a_type == "sse_concat_contains":
            assert sse_metrics is not None, "sse_concat_contains requires stream_mode='sse'"
            concat = str(sse_metrics.get("concat_text") or "")
            assert str(expected) in concat, f"SSE concat text lacks {expected!r}"
        elif a_type == "sse_last_jsonpath_eq":
            assert sse_metrics is not None, "sse_last_jsonpath_eq requires stream_mode='sse'"
            last_js = sse_metrics.get("last_event_json")
            vals = _jsonpath_values(last_js, target)
            assert vals and vals[0] == expected and not (
                isinstance(vals[0], bool) ^ isinstance(expected, bool)
            ), f"SSE last {target}: {vals} != {expected!r}"
        elif a_type == "ws_message_count_gte":
            ws_info = _resolve_ws_metrics(ws_metrics)
            assert ws_info is not None, "ws_message_count_gte requires websocket request"
            raw_count = ws_info.get("message_count")
            if raw_count is None and isinstance(ws_info.get("messages"), list):
                raw_count = len(ws_info["messages"])
            actual_count = int(raw_count or 0)
            assert actual_count >= int(expected), (
                f"WebSocket message_count {actual_count} < {expected}"
            )
        elif a_type == "ws_any_message_contains":
            ws_info = _resolve_ws_metrics(ws_metrics)
            assert ws_info is not None, (
                "ws_any_message_contains requires websocket request"
            )
            needle = "" if expected is None else str(expected)
            assert needle, "ws_any_message_contains requires a non-empty expected substring"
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
                        candidates.append(json.dumps(msg_json, ensure_ascii=False))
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
            vals = _jsonpath_values(last_ws_json, target)
            assert vals and _ws_json_equal(vals[0], expected), (
                f"WebSocket last {target}: {vals} != {expected!r}"
            )
        elif a_type == "ws_close_code_eq":
            ws_info = _resolve_ws_metrics(ws_metrics)
            assert ws_info is not None, "ws_close_code_eq requires websocket request"
            raw_close = ws_info.get("close_code")
            try:
                actual_close = int(raw_close)
            except (TypeError, ValueError):
                raise AssertionError(
                    f"WebSocket close_code unavailable: {raw_close!r}"
                ) from None
            if isinstance(expected, list):
                matched_close = False
                for item in expected:
                    if isinstance(item, bool):
                        continue
                    try:
                        if int(item) == actual_close:
                            matched_close = True
                            break
                    except (TypeError, ValueError):
                        continue
            else:
                try:
                    matched_close = actual_close == int(expected)
                except (TypeError, ValueError):
                    matched_close = False
            assert matched_close, (
                f"WebSocket close_code expected {expected!r}, got {actual_close}"
            )
        elif a_type == "var_eq":
            found_var, actual_var = _lookup_ctx_var(ctx, target)
            assert found_var, f"Variable '{target}' not found in context"
            same_var = (
                type(actual_var) is type(expected) and actual_var == expected
            ) or (
                not isinstance(actual_var, bool)
                and not isinstance(expected, bool)
                and isinstance(actual_var, (int, float, str))
                and isinstance(expected, (int, float, str))
                and str(actual_var) == str(expected)
            )
            assert same_var, (
                f"Variable '{target}' expected {expected!r}, got {actual_var!r}"
            )
        elif a_type == "var_contains":
            found_var, actual_var = _lookup_ctx_var(ctx, target)
            assert found_var, f"Variable '{target}' not found in context"
            if isinstance(actual_var, str):
                contains_ok = str(expected) in actual_var
            elif isinstance(actual_var, (list, tuple, set)):
                contains_ok = any(item == expected for item in actual_var)
            elif isinstance(actual_var, dict):
                contains_ok = (
                    all(k in actual_var and actual_var[k] == v for k, v in expected.items())
                    if isinstance(expected, dict)
                    else expected in actual_var
                )
            else:
                contains_ok = False
            assert contains_ok, (
                f"Variable '{target}' value {actual_var!r} does not contain {expected!r}"
            )
        elif a_type == "var_jsonpath_eq":
            assert ":" in target, (
                "var_jsonpath_eq requires target format 'var_name:$.a.b'"
            )
            var_name_raw, expr_raw = target.split(":", 1)
            found_var, raw_var_val = _lookup_ctx_var(ctx, var_name_raw)
            assert found_var, f"Variable '{var_name_raw.strip()}' not found in context"
            parsed_var = raw_var_val
            if isinstance(raw_var_val, str):
                try:
                    parsed_var = json.loads(raw_var_val)
                except ValueError:
                    raise AssertionError(
                        f"Variable '{var_name_raw.strip()}' is not valid JSON"
                    ) from None
            path_vals = _jsonpath_values(parsed_var, expr_raw.strip())
            assert path_vals and path_vals[0] == expected and not (
                isinstance(path_vals[0], bool) ^ isinstance(expected, bool)
            ), (
                f"Variable '{var_name_raw.strip()}' JSONPath '{expr_raw.strip()}' "
                f"expected {expected!r}, got {path_vals!r}"
            )


def _should_skip(skip_if: dict[str, Any] | None, ctx: dict[str, Any]) -> str | None:
    if not isinstance(skip_if, dict):
        return None
    var_name = skip_if.get("var")
    if not var_name:
        return None
    op = skip_if.get("op", "not_exists")
    val = ctx.get(var_name)
    if op == "exists" and var_name in ctx and val is not None:
        return f"skip_if: {var_name} exists"
    if op == "not_exists" and (var_name not in ctx or val is None):
        return f"skip_if: {var_name} missing"
    if op == "eq" and val == skip_if.get("value"):
        return f"skip_if: {var_name} == {skip_if.get('value')!r}"
    if op == "ne" and val != skip_if.get("value"):
        return f"skip_if: {var_name} != {skip_if.get('value')!r}"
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


def eval_pre_vars(
    client: httpx.Client,
    case_def: dict[str, Any],
    bundle_config: dict[str, Any],
    ctx: dict[str, Any],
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
    if not steps:
        return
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


def eval_post_vars(
    client: httpx.Client,
    case_def: dict[str, Any],
    bundle_config: dict[str, Any],
    ctx: dict[str, Any],
    resp: httpx.Response,
    resp_json: Any,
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
) -> None:
    skip_reason = _should_skip(case_def.get("skip_if"), ctx)
    if skip_reason:
        import pytest

        pytest.skip(skip_reason)

    for_each = case_def.get("for_each")
    if isinstance(for_each, dict) and for_each.get("items_var"):
        items = ctx.get(str(for_each["items_var"])) or []
        item_var = str(for_each.get("item_var") or for_each.get("item_alias") or "item")
        for entry in items:
            local_ctx = {**ctx, item_var: entry}
            sub = {k: v for k, v in case_def.items() if k != "for_each"}
            run_case(
                client,
                sub,
                base_url=base_url,
                service_urls=service_urls,
                default_headers=default_headers,
                ctx=local_ctx,
                auth_header=auth_header,
                bundle_config=bundle_config,
            )
            ctx.update({k: v for k, v in local_ctx.items() if k != item_var})
        return

    active_cfg = bundle_config or {}
    if _user_hooks is not None and hasattr(_user_hooks, "before_case"):
        _user_hooks.before_case(case_def, ctx, active_cfg)
    eval_pre_vars(client, case_def, active_cfg, ctx)

    req = case_def.get("request") or {}
    method = str(req.get("method") or "GET").upper()
    path = str(render(req.get("path") or "/", ctx))
    url = resolve_url(base_url, service_urls, path)
    rendered_headers = render(req.get("headers") or {}, ctx)
    headers = {**default_headers, **{k: str(v) for k, v in rendered_headers.items()}}
    if auth_header is not None and not any(k.lower() == auth_header[0].lower() for k in headers):
        headers[auth_header[0]] = auth_header[1]
    query = render(req.get("query") or {}, ctx)
    cookies = render(req.get("cookies") or {}, ctx)
    timeout_s = float(req["timeout_ms"]) / 1000.0 if req.get("timeout_ms") else 30.0
    repeat_n = max(1, int(req.get("repeat") or 1))
    retry_cfg = req.get("retry") or {}
    max_retries = max(0, int(retry_cfg.get("max_retries") or 0))
    poll_cfg = req.get("poll_until")

    is_sse = str(req.get("stream_mode") or "").strip().lower() == "sse"
    if is_sse and not any(k.lower() == "accept" for k in headers):
        headers["Accept"] = "text/event-stream"

    ws_cfg = req.get("websocket")
    if isinstance(ws_cfg, dict) and ws_cfg:
        ws_url = _resolve_ws_url(base_url, service_urls, path, query)
        ws_result = _execute_ws_session(ws_url, ws_cfg, headers, ctx)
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
        eval_post_vars(client, case_def, active_cfg, ctx, ws_resp, ws_result.get("json"))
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
        )
        if case_def.get("data_checks"):
            import pytest

            pytest.skip("Requires external data_source configuration for data_checks")
        return

    def _send_sse_once() -> tuple[httpx.Response, dict[str, Any], float]:
        max_events = max(1, min(500, int(req.get("max_events") or 100)))
        stream_to_s = (
            float(req["stream_timeout_ms"]) / 1000.0
            if req.get("stream_timeout_ms")
            else timeout_s
        )
        stop_raw = render(req.get("stop_on_data"), ctx) if req.get("stop_on_data") else None
        sentinel = str(stop_raw).strip() if stop_raw else None
        kwargs: dict[str, Any] = {
            "headers": dict(headers),
            "params": query or None,
            "cookies": cookies or None,
            "timeout": httpx.Timeout(
                connect=min(10.0, stream_to_s),
                read=stream_to_s,
                write=min(10.0, stream_to_s),
                pool=min(10.0, stream_to_s),
            ),
        }
        if req.get("raw_body") is not None:
            kwargs["content"] = str(render(req["raw_body"], ctx)).encode("utf-8")
        elif req.get("form_body") is not None:
            kwargs["data"] = render(req["form_body"], ctx)
        elif isinstance(req.get("graphql"), dict):
            gql = render(req["graphql"], ctx)
            gql_payload: dict[str, Any] = {
                "query": str(gql.get("query") or ""),
                "variables": dict(gql.get("variables") or {}),
            }
            if gql.get("operation_name"):
                gql_payload["operationName"] = str(gql["operation_name"])
            kwargs["json"] = gql_payload
        elif req.get("json_body") is not None:
            kwargs["json"] = render(req["json_body"], ctx)
        if _user_hooks is not None and hasattr(_user_hooks, "before_request"):
            _user_hooks.before_request(kwargs, case_def, ctx)
        t0 = time.perf_counter()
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
                events.append({"event": cur_ev, "id": ev_id, "data": data_str, "is_sentinel": True})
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
            return len([e for e in events if not e.get("is_sentinel")]) >= max_events

        with client.stream(method, url, **kwargs) as r:
            hdr_ms = (time.perf_counter() - t0) * 1000.0
            try:
                for line in r.iter_lines():
                    if ttfb_ms is None:
                        ttfb_ms = (time.perf_counter() - t0) * 1000.0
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
        if _user_hooks is not None and hasattr(_user_hooks, "after_response"):
            _user_hooks.after_response(resp_out, case_def, ctx)
        non_sentinel = [e for e in events if not e.get("is_sentinel")]
        metrics = {
            "ttfb_ms": hdr_ms if ttfb_ms is None else ttfb_ms,
            "event_count": len(non_sentinel),
            "concat_text": "".join(concat_parts),
            "last_event_json": last_json,
            "events": events,
        }
        return resp_out, metrics, (time.perf_counter() - t0) * 1000.0

    def _send_once() -> tuple[httpx.Response, float]:
        kwargs: dict[str, Any] = {
            "headers": dict(headers),
            "params": query or None,
            "cookies": cookies or None,
            "timeout": timeout_s,
        }
        if req.get("raw_body") is not None:
            kwargs["content"] = str(render(req["raw_body"], ctx)).encode("utf-8")
        elif req.get("form_body") is not None:
            kwargs["data"] = render(req["form_body"], ctx)
        elif isinstance(req.get("graphql"), dict):
            gql = render(req["graphql"], ctx)
            gql_payload: dict[str, Any] = {
                "query": str(gql.get("query") or ""),
                "variables": dict(gql.get("variables") or {}),
            }
            if gql.get("operation_name"):
                gql_payload["operationName"] = str(gql["operation_name"])
            kwargs["json"] = gql_payload
        elif req.get("json_body") is not None:
            kwargs["json"] = render(req["json_body"], ctx)
        if _user_hooks is not None and hasattr(_user_hooks, "before_request"):
            _user_hooks.before_request(kwargs, case_def, ctx)
        t0 = time.perf_counter()
        last_exc: Exception | None = None
        for attempt in range(max_retries + 1):
            try:
                r = client.request(method, url, **kwargs)
                if _user_hooks is not None and hasattr(_user_hooks, "after_response"):
                    _user_hooks.after_response(r, case_def, ctx)
                return r, (time.perf_counter() - t0) * 1000.0
            except httpx.HTTPError as exc:
                last_exc = exc
                if attempt >= max_retries:
                    raise
                time.sleep(float(retry_cfg.get("backoff_ms") or 200) / 1000.0)
        assert last_exc is not None
        raise last_exc

    sse_metrics: dict[str, Any] | None = None
    if is_sse:
        resp, sse_metrics, duration_ms = _send_sse_once()
        resp_json = sse_metrics.get("last_event_json")
        repeat_statuses = [resp.status_code]
    elif isinstance(poll_cfg, dict) and poll_cfg.get("until_assertions"):
        deadline = time.monotonic() + float(poll_cfg.get("timeout_ms") or 10000) / 1000.0
        interval_s = float(poll_cfg.get("interval_ms") or 500) / 1000.0
        while True:
            resp, duration_ms = _send_once()
            try:
                resp_json = resp.json()
            except ValueError:
                resp_json = None
            try:
                check_assertions(poll_cfg["until_assertions"], resp, resp_json, duration_ms, ctx)
                break
            except AssertionError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(interval_s)
        repeat_statuses = [resp.status_code]
    else:
        repeat_statuses = []
        resp = None  # type: ignore[assignment]
        duration_ms = 0.0
        for _ in range(repeat_n):
            resp, duration_ms = _send_once()
            repeat_statuses.append(resp.status_code)
        try:
            resp_json = resp.json()
        except ValueError:
            resp_json = None

    eval_post_vars(client, case_def, active_cfg, ctx, resp, resp_json)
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
