"""cURL command parser converting shell cURL snippets into RequestSpec & TestCaseSpec."""

from __future__ import annotations

import base64
import json
import re
import shlex
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlsplit

from api_pilot.schemas.test_case import RequestSpec
from api_pilot.specs.har_parser import (
    _sanitize_har_payload_secrets,
    sanitize_imported_headers,
)

_LINE_CONTINUATION_RE = re.compile(r"\\\r?\n")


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
    headers: dict[str, str] = {}
    raw_data_items: list[str] = []
    urlencode_items: list[str] = []
    form_parts: dict[str, Any] = {}
    timeout_ms: int | None = None

    idx = 1
    while idx < len(tokens):
        tok = tokens[idx]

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
            except ValueError as exc:
                raise CurlParseError(f"Invalid --max-time value: {val!r}") from exc
            timeout_ms = max(100, min(300_000, int(round(seconds * 1000))))
            continue

        if tok == "--url" or tok.startswith("--url="):
            inline = tok.split("=", 1)[1] if "=" in tok else None
            url_token, idx = _consume_opt_value(tokens, idx, tok, inline)
            continue

        if tok in {"-G", "--get"}:
            force_get = True
            idx += 1
            continue

        if tok in {
            "-o",
            "--output",
            "--connect-timeout",
            "--resolve",
            "-w",
            "--write-out",
            "--cacert",
            "--cert",
            "--key",
        }:
            _, idx = _consume_opt_value(tokens, idx, tok, None)
            continue

        if tok.startswith("-"):
            idx += 1
            continue

        if url_token is None:
            url_token = tok
        idx += 1

    if not url_token:
        raise CurlParseError("No target URL found in cURL command")

    split_url = urlsplit(url_token)
    origin: str | None = None
    if split_url.scheme and split_url.hostname:
        host = split_url.hostname
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        try:
            port_part = f":{split_url.port}" if split_url.port is not None else ""
        except ValueError:
            port_part = ""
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
                    json_body = json.loads(combined_data)
                    parsed_as_json = True
                except json.JSONDecodeError:
                    if "json" in content_type:
                        raise CurlParseError("Invalid JSON payload in cURL -d/--data") from None
            if not parsed_as_json:
                if "x-www-form-urlencoded" in content_type or "=" in combined_data:
                    form_body = {}
                    for fk, fvs in parse_qs(combined_data, keep_blank_values=True).items():
                        form_body[fk] = fvs[0] if len(fvs) == 1 else fvs
                else:
                    json_body = combined_data

    if force_get:
        method = "GET"
    elif explicit_method:
        method = explicit_method
    elif json_body is not None or form_body is not None or multipart_body is not None:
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
        form_body=form_body,
        multipart_body=multipart_body,
        timeout_ms=timeout_ms,
    )
