"""`api-pilot init-helper` 子命令：生成可直接运行的本地私有加解密/签名 Helper 微服务脚手架。

设计意图：
- 5 分钟内把企业私有签名/加解密逻辑以受控 HTTP Helper 接入 ApiPilot；
- 生成文件严禁硬编码任何真实密钥，鉴权令牌统一从 `HELPER_AUTH_TOKEN` 环境变量读取；
- 生成后对 Python 脚手架与测试执行 `ast.parse` 语法门禁，避免交付不可用模板。
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from pathlib import Path

from api_pilot.cli.common import EXIT_CONFIG_ERROR, EXIT_SUCCESS

_HELPER_NAME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_-]{0,31}$")

_DEFAULT_AUTH_TOKEN_ENV = "HELPER_AUTH_TOKEN"

_HELPER_APP_TEMPLATE = '''"""ApiPilot 本地 Helper 微服务示例（由 api-pilot init-helper 自动生成）。

端点：
- GET  /health   健康检查（无需鉴权）
- POST /sign     HMAC-SHA256 签名示例
- POST /decrypt  AES-256-GCM 响应解密示例

安全说明：
- 所有非 /health 请求必须携带 `Authorization: Bearer <HELPER_AUTH_TOKEN>`；
- 服务不硬编码任何密钥，签名密钥与解密密钥均由环境变量或 HELPER_AUTH_TOKEN 派生。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

SERVICE_NAME = "__HELPER_NAME__"
DEFAULT_PORT = __HELPER_PORT__


app = FastAPI(
    title=f"ApiPilot Helper - {SERVICE_NAME}",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


def _read_auth_token() -> str:
    """每次请求实时读取环境变量，便于本地开发与容器注入密钥。"""
    return os.environ.get("__AUTH_TOKEN_ENV__", "").strip()


def _signing_key() -> bytes:
    """签名密钥：优先 HELPER_SIGNING_KEY，缺省复用 HELPER_AUTH_TOKEN 原文。"""
    explicit = os.environ.get("HELPER_SIGNING_KEY", "").strip()
    if explicit:
        return explicit.encode("utf-8")
    token = _read_auth_token()
    if not token:
        raise RuntimeError("HELPER_SIGNING_KEY 与 __AUTH_TOKEN_ENV__ 均未配置")
    return token.encode("utf-8")


def _aes_key() -> bytes:
    """AES-256-GCM 密钥：优先 HELPER_AES_KEY_B64（32 字节 Base64），否则由令牌派生。"""
    raw_b64 = os.environ.get("HELPER_AES_KEY_B64", "").strip()
    if raw_b64:
        try:
            decoded = base64.b64decode(raw_b64, validate=True)
        except (ValueError, TypeError) as exc:
            raise RuntimeError("HELPER_AES_KEY_B64 不是合法 Base64") from exc
        if len(decoded) != 32:
            raise RuntimeError("HELPER_AES_KEY_B64 解码后必须为 32 字节")
        return decoded
    token = _read_auth_token()
    if not token:
        raise RuntimeError("__AUTH_TOKEN_ENV__ 未配置")
    return hashlib.sha256(token.encode("utf-8")).digest()


def _canonical_payload(payload: Any) -> str:
    """将待签名载荷规范化为稳定字符串（字符串原样，其余按键排序 JSON 序列化）。"""
    if isinstance(payload, str):
        return payload
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


@app.middleware("http")
async def require_bearer_token(request: Request, call_next: Any) -> Any:
    """除 /health 外统一校验 Bearer Token，使用恒定时间比较防时序侧信道。"""
    if request.url.path in {"/health", "/health/"}:
        return await call_next(request)
    header = request.headers.get("authorization", "")
    scheme, _, provided = header.partition(" ")
    if scheme.lower() != "bearer" or not provided.strip():
        return JSONResponse(status_code=401, content={"detail": "缺少 Bearer Token"})
    expected = _read_auth_token()
    if not expected:
        return JSONResponse(
            status_code=503,
            content={"detail": "__AUTH_TOKEN_ENV__ 未配置，拒绝处理敏感请求"},
        )
    if not hmac.compare_digest(provided.strip().encode("utf-8"), expected.encode("utf-8")):
        return JSONResponse(status_code=401, content={"detail": "Bearer Token 无效"})
    return await call_next(request)


@app.get("/health")
async def health() -> dict[str, Any]:
    """轻量健康检查端点，供本地启动与 ApiPilot 连通性自检探活。"""
    return {"status": "ok", "service": SERVICE_NAME}


@app.post("/sign")
async def sign(body: dict[str, Any]) -> dict[str, Any]:
    """HMAC-SHA256 签名示例：入参 `{payload}`，返回十六进制签名。"""
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="请求体必须为 JSON 对象")
    if "payload" in body:
        payload = body.get("payload")
    elif "message" in body:
        payload = body.get("message")
    elif "data" in body:
        payload = body.get("data")
    else:
        raise HTTPException(status_code=400, detail="请求体必须包含 payload 字段")
    try:
        key = _signing_key()
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    message = _canonical_payload(payload)
    signature = hmac.new(key, message.encode("utf-8"), hashlib.sha256).hexdigest()
    return {
        "algorithm": "HMAC-SHA256",
        "signature": signature,
    }


@app.post("/decrypt")
async def decrypt(body: dict[str, Any]) -> dict[str, Any]:
    """AES-256-GCM 响应解密示例：入参 `{ciphertext_b64, nonce_b64, aad?}`。"""
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="请求体必须为 JSON 对象")
    ciphertext_b64 = str(
        body.get("ciphertext_b64") or body.get("ciphertext") or ""
    ).strip()
    nonce_b64 = str(body.get("nonce_b64") or body.get("nonce") or "").strip()
    if not ciphertext_b64 or not nonce_b64:
        raise HTTPException(
            status_code=400,
            detail="请求体必须包含 ciphertext_b64 与 nonce_b64",
        )
    try:
        ciphertext = base64.b64decode(ciphertext_b64, validate=True)
        nonce = base64.b64decode(nonce_b64, validate=True)
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail="密文或 Nonce 不是合法 Base64") from exc
    raw_aad = body.get("aad")
    aad = str(raw_aad).encode("utf-8") if raw_aad not in (None, "") else None
    try:
        key = _aes_key()
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        # 严禁回显底层密钥或密文细节
        raise HTTPException(status_code=400, detail="AES-GCM 解密失败：密钥或密文不匹配") from exc
    return {"plaintext": plaintext.decode("utf-8", errors="replace")}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=DEFAULT_PORT)
'''

_TEST_HELPER_APP_TEMPLATE = '''"""Helper 微服务单元测试（离线零外部依赖）。"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent))

import helper_app  # noqa: E402


@pytest.fixture()
def client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    monkeypatch.setenv("__AUTH_TOKEN_ENV__", secrets.token_hex(16))
    monkeypatch.delenv("HELPER_SIGNING_KEY", raising=False)
    monkeypatch.delenv("HELPER_AES_KEY_B64", raising=False)
    return TestClient(helper_app.app)


def _token() -> str:
    return os.environ["__AUTH_TOKEN_ENV__"]


def test_health_endpoint_needs_no_token(client: TestClient) -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_sign_requires_bearer_token(client: TestClient) -> None:
    assert client.post("/sign", json={"payload": "hello"}).status_code == 401
    wrong = client.post(
        "/sign",
        json={"payload": "hello"},
        headers={"Authorization": "Bearer wrong-token"},
    )
    assert wrong.status_code == 401


def test_sign_hmac_sha256_matches_expected(client: TestClient) -> None:
    token = _token()
    resp = client.post(
        "/sign",
        json={"payload": "hello"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    expected = hmac.new(token.encode("utf-8"), b"hello", hashlib.sha256).hexdigest()
    assert resp.json()["signature"] == expected


def test_decrypt_aes_gcm_roundtrip(client: TestClient) -> None:
    token = _token()
    key = hashlib.sha256(token.encode("utf-8")).digest()
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, "hello-helper".encode("utf-8"), None)
    resp = client.post(
        "/decrypt",
        json={
            "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        },
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    assert resp.json()["plaintext"] == "hello-helper"
'''

_HELPER_HOOK_CONFIG_TEMPLATE = {
    "__HELPER_NAME__": {
        "url": "http://127.0.0.1:__HELPER_PORT__",
        "method": "POST",
        "headers": {
            "Authorization": "Bearer {{helper_auth_token}}",
            "Content-Type": "application/json",
        },
        "timeout_seconds": 5.0,
        "max_response_bytes": 262144,
        "description": "受控本地 Helper（请用 secret_vars 托管真实令牌）",
    }
}

_README_TEMPLATE = """# ApiPilot 本地 Helper 微服务（`__HELPER_NAME__`）

本目录由 `api-pilot init-helper` 生成，提供可直接运行的受控 HTTP Helper 示例
（`/health`、`/sign`、`/decrypt`），帮助你在 5 分钟内将私有签名/加解密逻辑接入
ApiPilot。切勿在代码中硬编码真实密钥。

## 第 1 步：启动本地 Helper 服务

PowerShell：

```powershell
$env:HELPER_AUTH_TOKEN = "替换为你自己的随机强令牌"
uv run uvicorn helper_app:app --host 127.0.0.1 --port __HELPER_PORT__
```

Bash：

```bash
export HELPER_AUTH_TOKEN="替换为你自己的随机强令牌"
uv run uvicorn helper_app:app --host 127.0.0.1 --port __HELPER_PORT__
```

可选环境变量：`HELPER_SIGNING_KEY`（自定义 HMAC 密钥）、`HELPER_AES_KEY_B64`
（32 字节 Base64 AES-256-GCM 密钥）。未设置时签名复用令牌、解密密钥由令牌 SHA-256 派生。
运行 `uv run pytest test_helper_app.py` 可离线验证模板。

## 第 2 步：接入 ApiPilot 环境的 `helper_hooks`

将 `helper_hook_config.json` 的内容粘贴到测试环境的 `helper_hooks` 配置中，并在环境
`secret_vars` 中添加 `helper_auth_token` 托管真实令牌（模板中仅引用
`{{helper_auth_token}}` 占位符）。本地联调时请将 `127.0.0.1` 加入
`allowed_target_hosts`（或仅在隔离环境开启 `ALLOW_PRIVATE_NETWORK_URLS=true`）。

## 第 3 步：在用例 `pre_vars` 中调用 Helper

```yaml
pre_vars:
  - kind: helper
    helper: __HELPER_NAME__
    path: /sign
    json_body:
      payload: "{{order_id}}"
    extract:
      - var_name: signature
        jsonpath: "$.signature"
```

随后即可在请求头/请求体中使用 `{{signature}}`；解密示例的 `path` 改为 `/decrypt`，
请求体传入 `ciphertext_b64`、`nonce_b64` 与可选 `aad`，并提取 `$.plaintext`。
"""


def register_helper_subparser(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    """向顶层 CLI 解析器注册 `init-helper` 子命令。"""
    helper_p = sub.add_parser(
        "init-helper",
        help="Scaffold a local private signing/decryption HTTP Helper microservice",
    )
    helper_p.add_argument(
        "--out",
        type=str,
        default="./apipilot_helper",
        help="输出目录（默认：./apipilot_helper）",
    )
    helper_p.add_argument(
        "--name",
        type=str,
        default="custom_signer",
        help="Helper hook 名称（默认：custom_signer）",
    )
    helper_p.add_argument(
        "--port",
        type=int,
        default=8099,
        help="本地 Helper 监听端口（默认：8099）",
    )
    helper_p.add_argument(
        "--force",
        action="store_true",
        help="目标目录非空时强制覆盖生成文件",
    )


def _render_template(template: str, *, name: str, port: int) -> str:
    return (
        template.replace("__HELPER_NAME__", name)
        .replace("__HELPER_PORT__", str(port))
        .replace("__AUTH_TOKEN_ENV__", _DEFAULT_AUTH_TOKEN_ENV)
    )


def _validate_generated_python(source: str, *, filename: str) -> None:
    try:
        ast.parse(source, filename=filename)
    except SyntaxError as exc:
        raise ValueError(f"生成的脚手架文件 {filename} 语法非法: {exc}") from exc


def _cmd_init_helper(args: argparse.Namespace) -> int:
    """生成 4 个即用 Helper 脚手架文件并做静态语法校验。"""
    helper_name = str(getattr(args, "name", "custom_signer") or "").strip()
    if not _HELPER_NAME_RE.fullmatch(helper_name):
        print(
            "Error: --name 必须匹配 ^[a-zA-Z][a-zA-Z0-9_-]{0,31}$",
            file=sys.stderr,
        )
        return EXIT_CONFIG_ERROR
    port = int(getattr(args, "port", 8099))
    if not 1 <= port <= 65535:
        print("Error: --port 必须位于 1~65535 之间", file=sys.stderr)
        return EXIT_CONFIG_ERROR

    out_dir = Path(str(getattr(args, "out", "./apipilot_helper") or "./apipilot_helper"))
    force = bool(getattr(args, "force", False))
    if out_dir.exists() and not out_dir.is_dir():
        print(f"Error: --out 目标不是目录: {out_dir}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    if out_dir.is_dir() and any(out_dir.iterdir()) and not force:
        print(
            f"Error: 目标目录非空: {out_dir}；如需覆盖请显式传入 --force",
            file=sys.stderr,
        )
        return EXIT_CONFIG_ERROR

    helper_app_source = _render_template(
        _HELPER_APP_TEMPLATE,
        name=helper_name,
        port=port,
    )
    test_source = _render_template(
        _TEST_HELPER_APP_TEMPLATE,
        name=helper_name,
        port=port,
    )
    try:
        _validate_generated_python(helper_app_source, filename="helper_app.py")
        _validate_generated_python(test_source, filename="test_helper_app.py")
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR

    config_data = json.loads(
        _render_template(
            json.dumps(_HELPER_HOOK_CONFIG_TEMPLATE, ensure_ascii=False, indent=2),
            name=helper_name,
            port=port,
        )
    )
    config_text = json.dumps(config_data, ensure_ascii=False, indent=2) + "\n"
    readme_text = _render_template(_README_TEMPLATE, name=helper_name, port=port)

    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        files: dict[str, str] = {
            "helper_app.py": helper_app_source,
            "test_helper_app.py": test_source,
            "helper_hook_config.json": config_text,
            "README.md": readme_text,
        }
        for filename, content in files.items():
            (out_dir / filename).write_text(content, encoding="utf-8", newline="\n")
    except OSError as exc:
        print(f"Error: 写入脚手架失败: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR

    print(f"Helper 脚手架已生成至: {out_dir.resolve()}")
    print("  - helper_app.py")
    print("  - test_helper_app.py")
    print("  - helper_hook_config.json")
    print("  - README.md")
    print(
        f"下一步：设置 {_DEFAULT_AUTH_TOKEN_ENV} 环境变量后运行 "
        f"uvicorn helper_app:app --port {port}"
    )
    return EXIT_SUCCESS


__all__ = ["_cmd_init_helper", "register_helper_subparser"]
