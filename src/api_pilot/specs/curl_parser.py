"""cURL command parser converting shell cURL snippets into RequestSpec & TestCaseSpec."""

from __future__ import annotations

import base64
import math
import re
import shlex
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlsplit

from api_pilot.core.sec.redact import JsonDepthLimitError, bounded_json_loads
from api_pilot.schemas.test_case import RequestSpec
from api_pilot.specs.har_parser import (
    _sanitize_har_payload_secrets,
    sanitize_imported_headers,
)

_LINE_CONTINUATION_RE = re.compile(r"\\\r?\n")
_EXPLICIT_URL_PREFIXES = ("http://", "https://", "ws://", "wss://")
_VALUE_OPTIONS: frozenset[str] = frozenset(
    {
        "-o",
        "--output",
        "-E",
        "--connect-timeout",
        "--resolve",
        "-w",
        "--write-out",
        "--cacert",
        "--cert",
        "--key",
        "--capath",
        "--pass",
        "--key-type",
        "--cert-type",
        "--pinnedpubkey",
        "--pubkey",
        "-c",
        "--cookie-jar",
        "--retry",
        "--retry-delay",
        "--retry-max-time",
        "-x",
        "--proxy",
        "--proxy-user",
        "--proxy-header",
        "--proxy-cacert",
        "--proxy-capath",
        "--proxy-cert",
        "--proxy-key",
        "--proxy1.0",
        "--preproxy",
        "--socks4",
        "--socks4a",
        "--socks5",
        "--socks5-hostname",
        "--socks5-gssapi-service",
        "-U",
        "--noproxy",
        "--interface",
        "--limit-rate",
        "--rate",
        "-e",
        "--referer",
        "--max-redirs",
        "--keepalive-time",
        "--ciphers",
        "--tls13-ciphers",
        "--tls-max",
        "--tlsuser",
        "--tlspassword",
        "--unix-socket",
        "--abstract-unix-socket",
        "--connect-to",
        "--dns-servers",
        "--dns-interface",
        "--dns-ipv4-addr",
        "--dns-ipv6-addr",
        "--doh-url",
        "--haproxy-clientip",
        "--oauth2-bearer",
        "--aws-sigv4",
        "--variable",
        "--expand-data",
        "--expand-url",
        "--trace",
        "--trace-ascii",
        "--stderr",
        "-D",
        "--dump-header",
        "-T",
        "--upload-file",
        "-K",
        "--config",
        "-r",
        "--range",
        "-z",
        "--time-cond",
        "--max-filesize",
        "--speed-limit",
        "--speed-time",
        "--expect100-timeout",
        "--form-string",
        "--json",
        "--url-query",
        "--netrc-file",
        "--output-dir",
        "--request-target",
        "--etag-save",
        "--etag-compare",
        "--hsts",
        "--alt-svc",
        "--ech",
        "--proto",
        "--proto-default",
        "--proto-redir",
        "--crlfile",
        "--egd-file",
        "--engine",
        "--random-file",
    }
)
_NO_VALUE_OPTIONS: frozenset[str] = frozenset(
    {
        "-4",
        "--ipv4",
        "-6",
        "--ipv6",
        "-G",
        "--get",
        "-I",
        "--head",
        "-L",
        "--location",
        "--location-trusted",
        "-k",
        "--insecure",
        "-s",
        "--silent",
        "-S",
        "--show-error",
        "-f",
        "--fail",
        "--fail-with-body",
        "--fail-early",
        "-i",
        "--include",
        "-v",
        "--verbose",
        "--compressed",
        "-g",
        "--globoff",
        "-N",
        "--no-buffer",
        "-O",
        "--remote-name",
        "-J",
        "--remote-header-name",
        "-q",
        "--disable",
        "-j",
        "--junk-session-cookies",
        "--no-progress-meter",
        "-p",
        "--proxytunnel",
        "-R",
        "--remote-time",
        "--raw",
        "-0",
        "--http1.0",
        "--http1.1",
        "--http2",
        "--http2-prior-knowledge",
        "--http3",
        "--tlsv1",
        "--tlsv1.0",
        "--tlsv1.1",
        "--tlsv1.2",
        "--tlsv1.3",
        "--ssl",
        "--ssl-reqd",
        "--no-keepalive",
        "-Z",
        "--parallel",
        "--create-dirs",
        "--path-as-is",
        "--tr-encoding",
        "--anyauth",
        "--basic",
        "--digest",
        "--ntlm",
        "--negotiate",
        "--xattr",
        "--no-alpn",
        "--no-npn",
        "--ssl-no-revoke",
        "--netrc",
        "--netrc-optional",
    }
)


def _is_explicit_url(token: str) -> bool:
    return token.lower().startswith(_EXPLICIT_URL_PREFIXES)


def _looks_like_url_candidate(token: str) -> bool:
    """判定 token 是否具备路径/主机形态，避免裸数值参数被误判为 URL。"""
    if not token or token.startswith("-"):
        return False
    if "/" in token:
        return True
    host_part = token.split("?", 1)[0].split("#", 1)[0]
    if not host_part:
        return False
    if host_part.startswith("["):
        return True
    host_only = host_part
    if ":" in host_only:
        host_only, port = host_only.rsplit(":", 1)
        if not port.isdigit():
            return False
    host_only = host_only.rsplit("@", 1)[-1]
    if host_only.lower() == "localhost":
        return True
    labels = host_only.split(".")
    if len(labels) < 2:
        return False
    if all(label.isdigit() for label in labels):
        return len(labels) == 4
    if not all(label and all(ch.isalnum() or ch == "-" for ch in label) for label in labels):
        return False
    return any(ch.isalpha() for ch in labels[-1])


def _looks_like_host_url(token: str) -> bool:
    """判定无 scheme 的合法域名/主机 URL，明确排除 /tmp 等本地文件路径。"""
    if not token or token.startswith("-"):
        return False
    if token.startswith(("/", "./", "../", "\\")):
        return False
    host_part = token.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in host_part:
        host_part = host_part.rsplit("@", 1)[-1]
    if not host_part:
        return False
    if host_part.startswith("["):
        return True
    has_port = False
    host_only = host_part
    if ":" in host_only:
        host_only, port_part = host_only.rsplit(":", 1)
        if not port_part.isdigit():
            return False
        has_port = True
    if not host_only:
        return False
    if host_only.lower() == "localhost":
        return True
    if has_port:
        return True
    labels = host_only.split(".")
    if len(labels) < 2:
        return False
    if all(label.isdigit() for label in labels):
        return len(labels) == 4
    if not all(
        label and all(ch.isalnum() or ch == "-" for ch in label) for label in labels
    ):
        return False
    return any(ch.isalpha() for ch in labels[-1])


def _select_url_token(candidates: list[tuple[str, bool]]) -> str | None:
    for predicate, after_unknown in (
        (_is_explicit_url, False),
        (_looks_like_host_url, False),
        (_is_explicit_url, True),
        (_looks_like_host_url, True),
        (_looks_like_url_candidate, False),
        (_looks_like_url_candidate, True),
    ):
        for token, is_after_unknown in candidates:
            if is_after_unknown == after_unknown and predicate(token):
                return token
    return None


class CurlParseError(ValueError):
    """Raised when a cURL command cannot be parsed into a valid HTTP request."""


@dataclass(slots=True)
class ParsedCurlRequest:
    """Normalized HTTP request extracted from a cURL command."""

    method: str
    path: str
    origin: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    query: dict[str, Any] = field(default_factory=dict)
    json_body: Any = None
    raw_body: str | None = None
    form_body: dict[str, Any] | None = None
    multipart_body: dict[str, Any] | None = None
    timeout_ms: int | None = None

    def to_request_spec(self) -> RequestSpec:
        """Convert parsed cURL fields into a validated RequestSpec."""
        return RequestSpec(
            method=self.method,
            path=self.path,
            headers=dict(self.headers),
            query=dict(self.query),
            json_body=self.json_body,
            raw_body=self.raw_body,
            form_body=dict(self.form_body) if self.form_body is not None else None,
            multipart_body=(
                dict(self.multipart_body) if self.multipart_body is not None else None
            ),
            timeout_ms=self.timeout_ms,
        )


def _consume_opt_value(
    tokens: list[str],
    index: int,
    flag: str,
    inline: str | None,
) -> tuple[str, int]:
    if inline is not None:
        return inline, index + 1
    if index + 1 >= len(tokens):
        raise CurlParseError(f"cURL option {flag!r} expects a value")
    return tokens[index + 1], index + 2


def parse_curl_command(command: str) -> ParsedCurlRequest:
    """Parse a shell cURL command into a normalized ParsedCurlRequest."""
    raw = (command or "").strip()
    if not raw:
        raise CurlParseError("cURL command is empty")

    normalized_cmd = _LINE_CONTINUATION_RE.sub(" ", raw)
    try:
        tokens = shlex.split(normalized_cmd, posix=True)
    except ValueError as exc:
        raise CurlParseError(f"Invalid shell quoting in cURL command: {exc}") from exc

    if not tokens:
        raise CurlParseError("cURL command contains no tokens")

    first = tokens[0].rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
    if first not in {"curl", "curl.exe"}:
        raise CurlParseError("Command must start with 'curl'")

    explicit_method: str | None = None
    force_get = False
    url_token: str | None = None
    url_candidates: list[tuple[str, bool]] = []
    headers: dict[str, str] = {}
    raw_data_items: list[str] = []
    urlencode_items: list[str] = []
    form_parts: dict[str, Any] = {}
    timeout_ms: int | None = None
    pending_unknown_option = False

    idx = 1
    while idx < len(tokens):
        tok = tokens[idx]
        if not tok.startswith("-"):
            url_candidates.append((tok, pending_unknown_option))
            pending_unknown_option = False
            idx += 1
            continue
        pending_unknown_option = False

        if tok in {"-X", "--request"} or tok.startswith("--request="):
            inline = tok.split("=", 1)[1] if "=" in tok else None
            val, idx = _consume_opt_value(tokens, idx, tok, inline)
            explicit_method = val.strip().upper()
            continue
        if tok.startswith("-X") and len(tok) > 2:
            explicit_method = tok[2:].strip().upper()
            idx += 1
            continue

        if tok in {"-H", "--header"} or tok.startswith("--header="):
            inline = tok.split("=", 1)[1] if "=" in tok else None
            val, idx = _consume_opt_value(tokens, idx, tok, inline)
            if ":" in val:
                h_key, h_val = val.split(":", 1)
                headers[h_key.strip()] = h_val.strip()
            continue

        if tok == "--json" or tok.startswith("--json="):
            inline = tok.split("=", 1)[1] if "=" in tok else None
            val, idx = _consume_opt_value(tokens, idx, tok, inline)
            raw_data_items.append(val)
            if not any(k.lower() == "content-type" for k in headers):
                headers["Content-Type"] = "application/json"
            continue

        if tok in {"-d", "--data", "--data-raw", "--data-binary", "--data-ascii"} or tok.startswith(
            ("--data=", "--data-raw=", "--data-binary=", "--data-ascii=")
        ):
            inline = tok.split("=", 1)[1] if "=" in tok else None
            val, idx = _consume_opt_value(tokens, idx, tok, inline)
            raw_data_items.append(val)
            continue

        if tok == "--data-urlencode" or tok.startswith("--data-urlencode="):
            inline = tok.split("=", 1)[1] if "=" in tok else None
            val, idx = _consume_opt_value(tokens, idx, tok, inline)
            urlencode_items.append(val)
            continue

        if tok in {"-F", "--form"} or tok.startswith("--form="):
            inline = tok.split("=", 1)[1] if "=" in tok else None
            val, idx = _consume_opt_value(tokens, idx, tok, inline)
            if "=" not in val:
                raise CurlParseError(f"Invalid -F/--form part: {val!r}")
            f_key, f_val = val.split("=", 1)
            f_key = f_key.strip()
            if f_val.startswith("@"):
                raw_fname = f_val[1:].split(";")[0]
                filename = raw_fname.rsplit("/", 1)[-1].rsplit("\\", 1)[-1] or "file.bin"
                form_parts[f_key] = {
                    "filename": filename,
                    "content": f"<sample content for {filename}>",
                    "content_type": "application/octet-stream",
                }
            else:
                form_parts[f_key] = f_val
            continue

        if tok == "--form-string" or tok.startswith("--form-string="):
            inline = tok.split("=", 1)[1] if "=" in tok else None
            val, idx = _consume_opt_value(tokens, idx, tok, inline)
            if "=" not in val:
                raise CurlParseError(f"Invalid --form-string part: {val!r}")
            f_key, f_val = val.split("=", 1)
            f_key = f_key.strip()
            if not f_key:
                raise CurlParseError(f"Invalid --form-string part: {val!r}")
            # --form-string 始终按字面文本处理，不把 @ 解析为本地文件上传
            form_parts[f_key] = f_val
            continue

        if tok in {"-u", "--user"} or tok.startswith("--user="):
            inline = tok.split("=", 1)[1] if "=" in tok else None
            val, idx = _consume_opt_value(tokens, idx, tok, inline)
            encoded = base64.b64encode(val.encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"Basic {encoded}"
            continue

        if tok in {"-A", "--user-agent"} or tok.startswith("--user-agent="):
            inline = tok.split("=", 1)[1] if "=" in tok else None
            val, idx = _consume_opt_value(tokens, idx, tok, inline)
            headers["User-Agent"] = val
            continue

        if tok in {"-b", "--cookie"} or tok.startswith("--cookie="):
            inline = tok.split("=", 1)[1] if "=" in tok else None
            val, idx = _consume_opt_value(tokens, idx, tok, inline)
            headers["Cookie"] = val
            continue

        if tok in {"-m", "--max-time"} or tok.startswith("--max-time="):
            inline = tok.split("=", 1)[1] if "=" in tok else None
            val, idx = _consume_opt_value(tokens, idx, tok, inline)
            try:
                seconds = float(val)
                if not math.isfinite(seconds) or seconds <= 0:
                    raise ValueError("max-time must be finite and positive")
                timeout_ms = max(100, min(300_000, int(round(seconds * 1000))))
            except (ValueError, OverflowError) as exc:
                raise CurlParseError(f"Invalid --max-time value: {val!r}") from exc
            continue

        if tok == "--url" or tok.startswith("--url="):
            inline = tok.split("=", 1)[1] if "=" in tok else None
            url_token, idx = _consume_opt_value(tokens, idx, tok, inline)
            continue

        if tok in {"-G", "--get"}:
            force_get = True
            idx += 1
            continue

        if tok in _VALUE_OPTIONS:
            _, idx = _consume_opt_value(tokens, idx, tok, None)
            continue

        if tok in _NO_VALUE_OPTIONS:
            idx += 1
            continue

        if tok.startswith("--") and "=" in tok:
            idx += 1
            continue

        if tok.startswith("-"):
            # 未登记选项可能带值：紧随其后的首个非 '-' token 降级为低优先级候选
            pending_unknown_option = True
            idx += 1
            continue

    if url_token is None:
        url_token = _select_url_token(url_candidates)
    if not url_token:
        raise CurlParseError("No target URL found in cURL command")

    # curl 允许省略 scheme 的裸主机形式（如 example.com/api），统一补 http:// 再解析
    normalized_url = url_token
    if "://" not in normalized_url and not normalized_url.startswith("/"):
        normalized_url = f"http://{normalized_url}"
    try:
        split_url = urlsplit(normalized_url)
        parsed_host = split_url.hostname if split_url.scheme else None
        parsed_port = split_url.port if parsed_host else None
    except ValueError as exc:
        raise CurlParseError(f"非法 URL: {exc}") from exc

    origin: str | None = None
    if split_url.scheme and parsed_host:
        host = parsed_host
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        port_part = f":{parsed_port}" if parsed_port is not None else ""
        # 剥离 URL userinfo（user:pass@），严禁凭据进入 preconditions 落库
        origin = f"{split_url.scheme}://{host}{port_part}"
    path = split_url.path or "/"
    if not path.startswith("/"):
        path = f"/{path}"

    query: dict[str, Any] = {}
    if split_url.query:
        for q_key, q_vals in parse_qs(split_url.query, keep_blank_values=True).items():
            query[q_key] = q_vals[0] if len(q_vals) == 1 else q_vals

    json_body: Any = None
    raw_body: str | None = None
    form_body: dict[str, Any] | None = None
    multipart_body: dict[str, Any] | None = dict(form_parts) if form_parts else None

    content_type = next(
        (v.lower() for k, v in headers.items() if k.lower() == "content-type"),
        "",
    )

    if force_get:
        for item in [*raw_data_items, *urlencode_items]:
            for qk, qv in parse_qs(item, keep_blank_values=True).items():
                query[qk] = qv[0] if len(qv) == 1 else qv
    elif multipart_body is None:
        if urlencode_items and not raw_data_items:
            form_body = {}
            for item in urlencode_items:
                if "=" in item:
                    fk, fv = item.split("=", 1)
                    form_body[fk] = fv
                else:
                    form_body[item] = ""
        elif raw_data_items:
            combined_data = "&".join(raw_data_items)
            stripped_data = combined_data.strip()
            looks_json = stripped_data.startswith(("{", "[")) or "json" in content_type
            parsed_as_json = False
            if looks_json:
                try:
                    json_body = bounded_json_loads(combined_data, max_depth=64)
                    parsed_as_json = True
                except (JsonDepthLimitError, RecursionError) as exc:
                    raise CurlParseError(
                        "JSON payload nesting depth exceeds limit"
                    ) from exc
                except ValueError as exc:
                    if "json" in content_type:
                        raise CurlParseError(
                            "Invalid JSON payload in cURL -d/--data"
                        ) from exc
            if not parsed_as_json:
                is_form_content_type = "x-www-form-urlencoded" in content_type
                looks_like_markup = stripped_data.startswith("<")
                if is_form_content_type or (
                    not content_type
                    and "=" in combined_data
                    and not looks_like_markup
                ):
                    form_body = {}
                    for fk, fvs in parse_qs(combined_data, keep_blank_values=True).items():
                        form_body[fk] = fvs[0] if len(fvs) == 1 else fvs
                else:
                    raw_body = combined_data

    if force_get:
        method = "GET"
    elif explicit_method:
        method = explicit_method
    elif (
        json_body is not None
        or raw_body is not None
        or form_body is not None
        or multipart_body is not None
    ):
        method = "POST"
    else:
        method = "GET"

    # Drop explicit Content-Type when multipart_body is used so httpx generates boundary header
    if multipart_body is not None:
        headers = {
            k: v
            for k, v in headers.items()
            if not (k.lower() == "content-type" and "multipart/form-data" in v.lower())
        }

    # 统一将明文认证头、Cookie、Query 与请求体（含 multipart 文本字段）敏感凭据占位符化
    headers = sanitize_imported_headers(headers)
    query = _sanitize_har_payload_secrets(query)
    if json_body is not None:
        json_body = _sanitize_har_payload_secrets(json_body)
    if raw_body is not None:
        raw_body = _sanitize_har_payload_secrets(raw_body)
    if form_body is not None:
        form_body = _sanitize_har_payload_secrets(form_body)
    if multipart_body is not None:
        multipart_body = {
            k: (
                v
                if isinstance(v, dict)
                else _sanitize_har_payload_secrets(v, key_hint=str(k))
            )
            for k, v in multipart_body.items()
        }

    return ParsedCurlRequest(
        method=method,
        path=path,
        origin=origin,
        headers=headers,
        query=query,
        json_body=json_body,
        raw_body=raw_body,
        form_body=form_body,
        multipart_body=multipart_body,
        timeout_ms=timeout_ms,
    )
