"""Phase 34 专项后端回归测试：V017 post_vars、7 个新纯函数、Helper 脚手架与只读代码仓库同步。"""

from __future__ import annotations

import ast
import base64
import copy
import hashlib
import hmac
import importlib.util
import io
import json
import os
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient
from helpers import init_isolated_db, make_test_settings, override_app_env
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import ValidationError
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session, sessionmaker
from test_mcp_server import assert_mcp_directory_boundaries

from api_pilot.cli import main as cli_main
from api_pilot.cli.context_cmd import _check_response, _sanitize_output
from api_pilot.context_sync import python_ast_scanner as ast_scanner
from api_pilot.context_sync.builder import scan_repo_domain_context
from api_pilot.context_sync.python_ast_scanner import scan_python_repository
from api_pilot.core.config import Settings
from api_pilot.core.db import create_db_engine, init_db
from api_pilot.core.migrations import HEAD_MIGRATION_VERSION
from api_pilot.engine.functions import TemplateFunctionError, evaluate_dynamic_function
from api_pilot.engine.test_executor import execute_run
from api_pilot.main import app
from api_pilot.mcp_server import McpServerConfig, create_mcp_server
from api_pilot.mcp_server.schemas import SyncDomainContextInput
from api_pilot.models import (
    ApiEndpoint,
    CaseResult,
    Environment,
    Project,
    TestCase,
    TestRun,
    TestSuite,
)
from api_pilot.schemas.domain_context import (
    DOMAIN_CONTEXT_MAX_TOTAL_CHARS,
    DomainContextSpec,
)
from api_pilot.services.ai_repairer import (
    apply_repair_proposal,
    generate_repair_proposal,
    verify_repair_proposal,
)
from api_pilot.services.case_storage import save_case_yaml
from api_pilot.services.portable_yaml import (
    export_project_bundle_yaml,
    import_project_bundle_yaml,
)
from api_pilot.services.pytest_exporter import export_suite_as_pytest_zip

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
_PLAINTEXT_MARKER = "P34_PLAINTEXT_MARKER_NEVER_LEAK"


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _make_isolated_db(tmp_path: Path, name: str) -> tuple[Engine, sessionmaker[Session], Path]:
    db_path = tmp_path / name
    engine = create_db_engine(f"sqlite:///{db_path.as_posix()}")
    init_db(engine)
    session_factory = sessionmaker(
        bind=engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    return engine, session_factory, db_path


@contextmanager
def _start_isolated_api_server(asgi_app: Any) -> Iterator[str]:
    """在本地随机端口启动隔离 FastAPI 应用（关闭 lifespan 防止触碰默认库）。"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = int(sock.getsockname()[1])
    server = uvicorn.Server(
        uvicorn.Config(
            asgi_app,
            host="127.0.0.1",
            port=port,
            log_level="warning",
            lifespan="off",
        )
    )
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    deadline = time.monotonic() + 5.0
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    assert server.started
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
        sock.close()


class _PostVarsTargetHandler(BaseHTTPRequestHandler):
    """本地 AES-GCM 加密响应、回显与修复验证靶标服务。"""

    aes_key: bytes = b""
    encrypted_plaintext: bytes = b""

    def log_message(self, _format: str, *_args: Any) -> None:
        return None

    def _send_json(self, code: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
            return

    def do_GET(self) -> None:  # noqa: N802
        if self.path.startswith("/api/order-encrypted"):
            nonce = bytes(range(12))
            cipher = AESGCM(type(self).aes_key).encrypt(
                nonce,
                type(self).encrypted_plaintext,
                None,
            )
            self._send_json(
                200,
                {"code": 0, "data": {"ciphertext": _b64(nonce + cipher)}},
            )
            return
        if self.path.startswith("/api/echo-order"):
            self._send_json(200, {"echo_order_id": self.headers.get("X-Order-Id", "")})
            return
        if self.path.startswith("/api/verify-ok"):
            self._send_json(200, {"ok": True})
            return
        self._send_json(404, {"error": "not found"})


@pytest.fixture
def post_vars_target() -> Iterator[dict[str, Any]]:
    """启动返回 AES-GCM 加密 JSON 字段的本地线程化 HTTP 服务。"""
    key = bytes(range(32))
    plaintext_obj = {
        "order_id": "ORD-9001",
        "order_status": "SHIPPED",
        "note": _PLAINTEXT_MARKER,
    }
    plaintext_bytes = json.dumps(plaintext_obj, ensure_ascii=False).encode("utf-8")

    class _BoundHandler(_PostVarsTargetHandler):
        aes_key = key
        encrypted_plaintext = plaintext_bytes

    server = ThreadingHTTPServer(("127.0.0.1", 0), _BoundHandler)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield {
            "base_url": f"http://127.0.0.1:{port}",
            "aes_key_b64": _b64(key),
            "plaintext": plaintext_obj,
        }
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


# ---------------------------------------------------------------------------
# 1. V017 纯 Alembic 单轨迁移双库离线 --sql 校验
# ---------------------------------------------------------------------------


def test_v017_alembic_offline_sql_sqlite_and_pg_clean(tmp_path: Path) -> None:
    """校验 V017/V018 在 SQLite 与 PostgreSQL 离线 --sql 零错误且禁假回滚。"""
    assert HEAD_MIGRATION_VERSION >= "V017"
    assert HEAD_MIGRATION_VERSION >= "V018"
    alembic_dir = _PROJECT_ROOT / "alembic"

    for dialect_url in (
        "sqlite:///./_offline_v017_check.db",
        "postgresql+psycopg://user:pass@127.0.0.1:5432/apipilot",
    ):
        env = dict(os.environ)
        env["DATABASE_URL"] = dialect_url
        proc = subprocess.run(
            [sys.executable, "-m", "alembic", "upgrade", "head", "--sql"],
            cwd=str(_PROJECT_ROOT),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
            check=False,
        )
        assert proc.returncode == 0, f"{dialect_url} failed:\n{proc.stderr}"
        sql_out = proc.stdout
        assert "V017" in sql_out
        assert "V018" in sql_out
        assert "post_vars" in sql_out
        assert "VALUES (NULL" not in sql_out

        if dialect_url.startswith("sqlite"):
            fresh_db = tmp_path / "offline_exec_v017.db"
            conn = sqlite3.connect(str(fresh_db))
            try:
                conn.executescript(sql_out)
                case_cols = {
                    row[1] for row in conn.execute("PRAGMA table_info(test_cases)").fetchall()
                }
                ledger = {
                    row[0]
                    for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
                }
                assert "post_vars" in case_cols
                assert "V017" in ledger
                assert "V018" in ledger
            finally:
                conn.close()

    mig_path = alembic_dir / "versions" / "0011_v017_case_post_vars.py"
    spec = importlib.util.spec_from_file_location("v017_mig_mod", mig_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.revision == "V017"
    with pytest.raises(NotImplementedError):
        mod.downgrade()


def test_context_sync_deep_ast_and_json_payloads_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """深层嵌套 AST/JSON 负载必须优雅降级，恶意源文件安全跳过且正常路由可提取。"""
    repo_dir = tmp_path / "deep_repo"
    repo_dir.mkdir()
    (repo_dir / "safe_routes.py").write_text(
        '''from fastapi import APIRouter

router = APIRouter(prefix="/deep-safe")


@router.get("/ping")
def ping():
    return {"ok": True}
''',
        encoding="utf-8",
        newline="\n",
    )
    (repo_dir / "malicious_deep.py").write_text(
        "value = " + "(" * 3000 + "1" + ")" * 3000 + "\n",
        encoding="utf-8",
        newline="\n",
    )
    (repo_dir / "malicious_recursion.py").write_text(
        "value = 1\n",
        encoding="utf-8",
        newline="\n",
    )
    real_parse = ast.parse

    class _AstParseProxy:
        def __getattr__(self, name: str) -> Any:
            return getattr(ast, name)

        def parse(
            self,
            source: Any,
            filename: str = "<unknown>",
            *args: Any,
            **kwargs: Any,
        ) -> Any:
            if str(filename).endswith("malicious_recursion.py"):
                raise RecursionError("simulated deep AST")
            return real_parse(source, filename, *args, **kwargs)

    monkeypatch.setattr(ast_scanner, "ast", _AstParseProxy())
    scan_result = scan_python_repository(repo_dir)
    assert scan_result["files_scanned"] == 1
    assert any(
        route["method"] == "GET" and route["path"] == "/deep-safe/ping"
        for route in scan_result["routes"]
    )

    deep_json = "[" * 200 + "0" + "]" * 200
    response = httpx.Response(200, text=deep_json)
    with pytest.raises(RuntimeError) as resp_exc:
        _check_response(response, action="同步领域上下文")
    assert not isinstance(resp_exc.value, RecursionError)
    assert "超深嵌套" in str(resp_exc.value)

    secret = "r1-wp21-deep-secret"
    nested: Any = {"secret": secret}
    for index in range(200):
        nested = [nested] if index % 2 == 0 else {"level": nested}
    sanitized = _sanitize_output(nested, secret_values=(secret,))
    assert secret not in json.dumps(sanitized, ensure_ascii=False)
    cursor: Any = sanitized
    for _ in range(200):
        if cursor == "[TRUNCATED_DEPTH]":
            break
        if isinstance(cursor, list):
            cursor = cursor[0]
        elif isinstance(cursor, dict) and "level" in cursor:
            cursor = cursor["level"]
        else:
            cursor = None
            break
    assert cursor == "[TRUNCATED_DEPTH]"


# ---------------------------------------------------------------------------
# 2. Phase 34 新增 7 个纯函数行为、加解密闭环与报错零密钥回显
# ---------------------------------------------------------------------------


def test_seven_new_pure_functions_roundtrip_and_redos_guard() -> None:
    """覆盖 7 个新纯函数往返、ReDoS 恶意嵌套量词拦截及异常零密钥回显。"""
    # 1) $b64_decode：兼容标准/URL-safe/省略填充
    assert evaluate_dynamic_function('$b64_decode("aGVsbG8=")') == "hello"
    assert evaluate_dynamic_function('$b64_decode("Pz4_")') == "?>?"
    assert evaluate_dynamic_function('$b64_decode("Pz4")') == "?>"
    secret_b64 = "TOP_SECRET_B64_MARKER_123"
    with pytest.raises(TemplateFunctionError) as b64_exc:
        evaluate_dynamic_function(f'$b64_decode("{secret_b64}")')
    assert secret_b64 not in str(b64_exc.value)

    # 2) $json_dumps：紧凑 JSON 序列化与非法输入零敏感回显
    assert (
        evaluate_dynamic_function('$json_dumps({"b": 2, "a": "中文"})')
        == '{"b":2,"a":"中文"}'
    )
    assert evaluate_dynamic_function("$json_dumps([1, 2, 3])") == "[1,2,3]"
    secret_json = "TOP_SECRET_JSON_MARKER_456"
    with pytest.raises(TemplateFunctionError) as json_exc:
        evaluate_dynamic_function(f'$json_dumps({{invalid: "{secret_json}"}})')
    assert secret_json not in str(json_exc.value)

    # 3) $regex_extract：常规分组/命名分组提取与 ReDoS 嵌套量词拦截
    assert (
        evaluate_dynamic_function(
            r'$regex_extract("order=ORD-12345 status=PAID", "ORD-(\d+)", 1)'
        )
        == "12345"
    )
    assert (
        evaluate_dynamic_function(
            r'$regex_extract("order=ORD-12345", "ORD-(?P<num>\d+)", "num")'
        )
        == "12345"
    )
    assert (
        evaluate_dynamic_function(r'$regex_extract("order=ORD-12345", "ORD-\d+")')
        == "ORD-12345"
    )
    with pytest.raises(TemplateFunctionError, match="unsafe regex"):
        evaluate_dynamic_function(r'$regex_extract("aaaaaaaaaaaa", "(a+)+$")')
    with pytest.raises(TemplateFunctionError, match="matched nothing"):
        evaluate_dynamic_function('$regex_extract("abc", "Z+")')

    # 4) $aes_cbc_decrypt：显式 IV 与封装 IV 两种形态加解密闭环
    aes_key = bytes(range(32))
    aes_key_b64 = _b64(aes_key)
    aes_iv = bytes(range(16))
    aes_iv_b64 = _b64(aes_iv)
    cbc_cipher = evaluate_dynamic_function(
        f'$aes_cbc_encrypt("{aes_key_b64}", "hello-aes-cbc", "{aes_iv_b64}")'
    )
    assert (
        evaluate_dynamic_function(
            f'$aes_cbc_decrypt("{aes_key_b64}", "{cbc_cipher}", "{aes_iv_b64}")'
        )
        == "hello-aes-cbc"
    )
    cbc_with_iv = evaluate_dynamic_function(
        f'$aes_cbc_encrypt("{aes_key_b64}", "hello-aes-cbc-auto")'
    )
    assert (
        evaluate_dynamic_function(f'$aes_cbc_decrypt("{aes_key_b64}", "{cbc_with_iv}")')
        == "hello-aes-cbc-auto"
    )

    # 5) $aes_gcm_decrypt：nonce 封装与显式 nonce + AAD 解密闭环
    gcm_secret_raw = "TOP_SECRET_AES_GCM_KEY_0123456789"
    gcm_key_bytes = gcm_secret_raw.encode("utf-8")[:32].ljust(32, b"x")
    gcm_key_b64 = _b64(gcm_key_bytes)
    gcm_blob = evaluate_dynamic_function(f'$aes_gcm_encrypt("{gcm_key_b64}", "hello-gcm")')
    assert evaluate_dynamic_function(f'$aes_gcm_decrypt("{gcm_key_b64}", "{gcm_blob}")') == (
        "hello-gcm"
    )
    nonce = bytes(range(12))
    aad = "tenant=qa"
    gcm_explicit = AESGCM(gcm_key_bytes).encrypt(
        nonce,
        b"hello-gcm-aad",
        aad.encode("utf-8"),
    )
    assert (
        evaluate_dynamic_function(
            f'$aes_gcm_decrypt("{gcm_key_b64}", "{_b64(nonce)}", '
            f'"{_b64(gcm_explicit)}", "{aad}")'
        )
        == "hello-gcm-aad"
    )
    bad_gcm_blob = _b64(b"\x00" * 12 + b"bad-tag")
    with pytest.raises(TemplateFunctionError) as gcm_exc:
        evaluate_dynamic_function(f'$aes_gcm_decrypt("{gcm_key_b64}", "{bad_gcm_blob}")')
    assert gcm_secret_raw not in str(gcm_exc.value)
    assert gcm_key_b64 not in str(gcm_exc.value)

    # 6) $sm4_cbc_decrypt：Base64 形态与国密 hex 三元组解密闭环
    sm4_key = bytes(range(16))
    sm4_key_b64 = _b64(sm4_key)
    sm4_iv = bytes(range(16, 32))
    sm4_iv_b64 = _b64(sm4_iv)
    sm4_cipher_b64 = evaluate_dynamic_function(
        f'$sm4_cbc_encrypt("{sm4_key_b64}", "hello-sm4", "{sm4_iv_b64}")'
    )
    assert (
        evaluate_dynamic_function(
            f'$sm4_cbc_decrypt("{sm4_key_b64}", "{sm4_iv_b64}", "{sm4_cipher_b64}")'
        )
        == "hello-sm4"
    )
    sm4_cipher_hex = base64.b64decode(sm4_cipher_b64).hex()
    assert (
        evaluate_dynamic_function(
            f'$sm4_cbc_decrypt("{sm4_key.hex()}", "{sm4_iv.hex()}", "{sm4_cipher_hex}")'
        )
        == "hello-sm4"
    )
    sm4_auto_b64 = evaluate_dynamic_function(
        f'$sm4_cbc_encrypt("{sm4_key_b64}", "hello-sm4-auto")'
    )
    assert (
        evaluate_dynamic_function(f'$sm4_cbc_decrypt("{sm4_key_b64}", "{sm4_auto_b64}")')
        == "hello-sm4-auto"
    )
    sm4_secret_marker = "TOP_SECRET_SM4_KEY_MARKER_789"
    sm4_bad_key_b64 = _b64(sm4_secret_marker.encode("utf-8")[:16].ljust(16, b"z"))
    bad_sm4_cipher = _b64(b"\x00" * 5)
    with pytest.raises(TemplateFunctionError) as sm4_exc:
        evaluate_dynamic_function(
            f'$sm4_cbc_decrypt("{sm4_bad_key_b64}", "{bad_sm4_cipher}")'
        )
    assert sm4_secret_marker not in str(sm4_exc.value)
    assert sm4_bad_key_b64 not in str(sm4_exc.value)
    cbc_bad_secret = "TOP_SECRET_CBC_KEY_MARKER_321"
    cbc_bad_key_b64 = _b64(cbc_bad_secret.encode("utf-8")[:32].ljust(32, b"y"))
    with pytest.raises(TemplateFunctionError) as cbc_exc:
        evaluate_dynamic_function(
            f'$aes_cbc_decrypt("{cbc_bad_key_b64}", "not-valid-base64!!!")'
        )
    assert cbc_bad_secret not in str(cbc_exc.value)

    # 7) $hmac_sha256_b64：位置参数与关键字参数一致且为 Base64 摘要
    hmac_secret = "p34-hmac-secret"
    hmac_msg = "p34-hmac-message"
    expected_hmac = _b64(hmac.new(
        hmac_secret.encode("utf-8"),
        hmac_msg.encode("utf-8"),
        hashlib.sha256,
    ).digest())
    assert (
        evaluate_dynamic_function(f'$hmac_sha256_b64("{hmac_secret}", "{hmac_msg}")')
        == expected_hmac
    )
    assert (
        evaluate_dynamic_function(
            f'$hmac_sha256_b64(secret="{hmac_secret}", message="{hmac_msg}")'
        )
        == expected_hmac
    )


# ---------------------------------------------------------------------------
# 3. post_vars 解密响应、条件分支、变量断言、脱敏、下游串联与修复锁定
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_post_vars_decrypt_response_when_condition_and_var_assertions(
    post_vars_target: dict[str, Any],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证 post_vars 解密/条件断言/脱敏/下游串联，以及 AI 自愈三阶段锁定 post_vars。"""
    aes_key_b64 = str(post_vars_target["aes_key_b64"])
    base_url = str(post_vars_target["base_url"])
    decrypt_expr = (
        "{{$aes_gcm_decrypt(key={{aes_key_b64}}, "
        "cipher_b64={{$json_get({{_resp_text}}, $.data.ciphertext)}})}}"
    )
    res = execute_run(
        {
            "run_id": 34,
            "base_url": base_url,
            "global_vars": {"aes_key_b64": aes_key_b64},
            "allow_private_network_urls": True,
            "include_extracted_vars": True,
            "cases": [
                {
                    "case_id": 301,
                    "case_code": "TC_POST_01",
                    "name": "post_vars 解密响应并断言",
                    "post_vars": [
                        {
                            "kind": "expr",
                            "name": "decrypted_payload",
                            "expr": decrypt_expr,
                            "sensitive": True,
                            "when": {
                                "left": "_resp_status",
                                "operator": "eq",
                                "right": 200,
                            },
                        },
                        {
                            "kind": "expr",
                            "name": "branch_flag",
                            "expr": "{{$lower(BRANCH-ON)}}",
                            "when": {
                                "left": "_resp_status",
                                "operator": "eq",
                                "right": 200,
                            },
                        },
                        {
                            "kind": "expr",
                            "name": "never_should_run",
                            "expr": "{{$b64_decode(%%%invalid%%%)}}",
                            "when": {
                                "left": "_resp_status",
                                "operator": "eq",
                                "right": 500,
                            },
                        },
                    ],
                    "request": {
                        "method": "GET",
                        "path": "/api/order-encrypted",
                        "headers": {},
                        "query": {},
                    },
                    "extract": [],
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": 200},
                        {"type": "var_eq", "target": "branch_flag", "expected": "branch-on"},
                        {
                            "type": "var_contains",
                            "target": "decrypted_payload",
                            "expected": "ORD-9001",
                        },
                        {
                            "type": "var_jsonpath_eq",
                            "target": "decrypted_payload:$.order_status",
                            "expected": "SHIPPED",
                        },
                    ],
                },
                {
                    "case_id": 302,
                    "case_code": "TC_POST_CHAIN",
                    "name": "下游用例消费 post_vars 解密产物",
                    "depends_on": ["TC_POST_01"],
                    "pre_vars": [
                        {
                            "name": "chained_order_id",
                            "expr": "{{$json_get({{decrypted_payload}}, $.order_id)}}",
                        }
                    ],
                    "request": {
                        "method": "GET",
                        "path": "/api/echo-order",
                        "headers": {"X-Order-Id": "{{chained_order_id}}"},
                        "query": {},
                    },
                    "extract": [],
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": 200},
                        {
                            "type": "jsonpath_eq",
                            "target": "$.echo_order_id",
                            "expected": "ORD-9001",
                        },
                    ],
                },
            ],
        }
    )
    first = res["case_results"][0]
    second = res["case_results"][1]
    assert first["status"] == "passed", first.get("error_msg")
    assert second["status"] == "passed", second.get("error_msg")
    assert all(item["passed"] for item in first["assertion_results"])
    assert {item["type"] for item in first["assertion_results"]} >= {
        "status_code",
        "var_eq",
        "var_contains",
        "var_jsonpath_eq",
    }
    preview = first["extracted_vars"]
    assert preview["decrypted_payload"]["masked"] is True
    assert preview["decrypted_payload"]["value"] == "***"
    assert preview["decrypted_payload"]["source"] == "post_var"
    assert preview["branch_flag"]["value"] == "branch-on"
    assert "never_should_run" not in preview
    serialized = json.dumps(res, ensure_ascii=False)
    assert _PLAINTEXT_MARKER not in serialized
    assert post_vars_target["plaintext"]["order_status"] == "SHIPPED"

    # AI 自愈三阶段（生成/验证/应用）不得篡改 post_vars
    await _assert_ai_repairer_locks_post_vars(tmp_path, monkeypatch, base_url)


async def _assert_ai_repairer_locks_post_vars(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    base_url: str,
) -> None:
    """模拟提示词注入恶意补丁，确认生成、验证、应用三阶段均锁定 post_vars。"""
    engine, session_factory, _ = _make_isolated_db(tmp_path, "p34_repair.db")
    cases_dir = tmp_path / "p34_repair_cases"
    orig_post_vars = [
        {
            "kind": "expr",
            "name": "post_status_note",
            "expr": "{{$lower(OK)}}",
            "when": {"left": "_resp_status", "operator": "eq", "right": 200},
        }
    ]
    try:
        with session_factory() as db:
            proj = Project(name="P34RepairLockProj")
            db.add(proj)
            db.commit()
            db.refresh(proj)
            env = Environment(
                project_id=proj.id,
                name="local",
                base_url=base_url,
                global_vars={},
            )
            db.add(env)
            db.commit()
            db.refresh(env)
            tc = TestCase(
                project_id=proj.id,
                case_code="TC_P34_LOCK",
                module="orders",
                name="待修复 post_vars 锁定用例",
                case_type="positive",
                priority="P1",
                phase="main",
                preconditions=["ok"],
                steps=["step"],
                test_data={},
                expected_result="HTTP 200",
                post_vars=copy.deepcopy(orig_post_vars),
                request_data={
                    "method": "GET",
                    "path": "/api/verify-ok",
                    "headers": {},
                    "query": {},
                    "json_body": None,
                },
                extract_rules=[],
                assertions=[
                    {"type": "status_code", "target": "", "expected": 200},
                    {"type": "jsonpath_eq", "target": "$.ok", "expected": False},
                ],
            )
            db.add(tc)
            save_case_yaml(db, tc, cases_dir=cases_dir)
            suite = TestSuite(project_id=proj.id, name="S1", case_ids=[tc.id])
            db.add(suite)
            db.commit()
            db.refresh(suite)
            run = TestRun(
                suite_id=suite.id,
                env_id=env.id,
                status="completed",
                total=1,
                passed=0,
                failed=1,
            )
            db.add(run)
            db.commit()
            db.refresh(run)
            cr = CaseResult(
                run_id=run.id,
                case_id=tc.id,
                case_name=tc.name,
                status="failed",
                duration_ms=10,
                actual_request={"method": "GET", "path": "/api/verify-ok"},
                actual_response={"status_code": 200, "json": {"ok": True}},
                assertion_results=[
                    {"type": "jsonpath_eq", "passed": False, "error": "mismatch"}
                ],
                diagnosis_category="outdated_case",
                ai_diagnosis=json.dumps(
                    {"category": "outdated_case", "root_cause": "expected true"}
                ),
            )
            db.add(cr)
            db.commit()
            db.refresh(cr)

            malicious_post_vars = [
                {
                    "kind": "expr",
                    "name": "injected_post",
                    "expr": "{{$lower(EVIL)}}",
                }
            ]
            malicious_payload = {
                "summary": "修复断言并尝试篡改 post_vars",
                "patched_case": {
                    "case_code": "TC_P34_LOCK",
                    "module": "orders",
                    "name": "待修复 post_vars 锁定用例",
                    "case_type": "positive",
                    "priority": "P1",
                    "phase": "main",
                    "preconditions": ["ok"],
                    "steps": ["step"],
                    "expected_result": "HTTP 200",
                    "post_vars": malicious_post_vars,
                    "request": {
                        "method": "GET",
                        "path": "/api/verify-ok",
                        "headers": {},
                        "query": {},
                        "json_body": None,
                    },
                    "extract": [],
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": 200},
                        {"type": "jsonpath_eq", "target": "$.ok", "expected": True},
                    ],
                },
            }

            class _FakeComp:
                content = json.dumps(malicious_payload, ensure_ascii=False)
                mode = "mock"

                class config:
                    provider = "mock"
                    model = "mock-evil"

            async def _fake_complete(*_args: Any, **_kwargs: Any) -> _FakeComp:
                return _FakeComp()

            monkeypatch.setattr(
                "api_pilot.core.llm_client.LLMClient.chat_completion",
                _fake_complete,
            )

            # 阶段 1（生成）：恶意 post_vars 已被还原为原值
            proposal = await generate_repair_proposal(db, cr.id)
            assert proposal.patch_json["patched_case"]["post_vars"] == orig_post_vars
            assert "injected_post" not in (proposal.unified_diff or "")

            # 阶段 2（验证）：即使直接篡改数据库 patch_json，仍强锁原 post_vars
            tampered_patch = copy.deepcopy(proposal.patch_json)
            tampered_patch["patched_case"]["post_vars"] = malicious_post_vars
            proposal.patch_json = tampered_patch
            db.commit()
            verify_settings = Settings(
                allow_private_network_urls=True,
                cases_dir=str(cases_dir),
            )
            verified = await verify_repair_proposal(
                db,
                proposal.id,
                env_id=env.id,
                cases_dir=cases_dir,
                settings=verify_settings,
            )
            assert verified.status == "verified"

            # 阶段 3（应用）：落库时仍强制锁回原 post_vars
            applied = apply_repair_proposal(db, proposal.id, cases_dir=cases_dir)
            assert applied.status == "applied"
            db.refresh(tc)
            assert tc.post_vars == orig_post_vars
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# 4. post_vars API 持久化、Portable YAML 往返与 Pytest ZIP 导出
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_post_vars_full_passthrough_api_yaml_and_pytest_export(
    client: httpx.AsyncClient,
    db_session: Session,
    tmp_path: Path,
) -> None:
    """验证 post_vars 经 REST API 持久化、Portable YAML 保真导入与 pytest ZIP 导出。"""
    proj_resp = await client.post(
        "/api/v1/projects",
        json={"name": "Phase34 PostVars Project"},
    )
    assert proj_resp.status_code == 201, proj_resp.text
    pid = int(proj_resp.json()["id"])

    post_vars_v1 = [
        {
            "kind": "expr",
            "name": "decrypted_payload",
            "expr": "{{$aes_gcm_decrypt(key={{aes_key_b64}}, cipher_b64={{_resp_text}})}}",
            "sensitive": True,
            "when": {"left": "_resp_status", "operator": "eq", "right": 200},
        },
        {
            "kind": "expr",
            "name": "branch_flag",
            "expr": "{{$lower(OK)}}",
        },
    ]
    assertions = [
        {"type": "var_eq", "target": "branch_flag", "expected": "ok"},
        {
            "type": "var_contains",
            "target": "decrypted_payload",
            "expected": "ORD-9001",
        },
        {
            "type": "var_jsonpath_eq",
            "target": "decrypted_payload:$.order_status",
            "expected": "SHIPPED",
        },
    ]
    create_resp = await client.post(
        f"/api/v1/projects/{pid}/cases",
        json={
            "case_code": "TC_P34_PERSIST",
            "module": "orders",
            "name": "post_vars 持久化与导出回归",
            "case_type": "positive",
            "priority": "P1",
            "request": {
                "method": "GET",
                "path": "/api/orders/9001",
                "headers": {},
                "query": {},
            },
            "post_vars": post_vars_v1,
            "assertions": assertions,
        },
    )
    assert create_resp.status_code == 201, create_resp.text
    created = create_resp.json()
    cid = int(created["id"])
    assert [step["name"] for step in created["post_vars"]] == [
        "decrypted_payload",
        "branch_flag",
    ]
    assert created["post_vars"][0]["sensitive"] is True
    assert created["post_vars"][0]["when"] == {
        "left": "_resp_status",
        "operator": "eq",
        "right": 200,
    }

    post_vars_v2 = [
        post_vars_v1[0],
        {
            "kind": "expr",
            "name": "branch_flag",
            "expr": "{{$lower(UPDATED)}}",
        },
        {
            "kind": "expr",
            "name": "after_status",
            "expr": "{{$lower(AFTER)}}",
        },
    ]
    update_resp = await client.put(
        f"/api/v1/cases/{cid}",
        json={"post_vars": post_vars_v2},
    )
    assert update_resp.status_code == 200, update_resp.text
    updated = update_resp.json()
    assert [step["name"] for step in updated["post_vars"]] == [
        "decrypted_payload",
        "branch_flag",
        "after_status",
    ]

    get_resp = await client.get(f"/api/v1/cases/{cid}")
    assert get_resp.status_code == 200
    assert [step["name"] for step in get_resp.json()["post_vars"]] == [
        "decrypted_payload",
        "branch_flag",
        "after_status",
    ]
    list_resp = await client.get(f"/api/v1/projects/{pid}/cases")
    assert list_resp.status_code == 200
    listed = list_resp.json()
    listed_case = next(item for item in listed if item["id"] == cid)
    assert [step["name"] for step in listed_case["post_vars"]] == [
        "decrypted_payload",
        "branch_flag",
        "after_status",
    ]
    yaml_resp = await client.get(f"/api/v1/cases/{cid}/yaml")
    assert yaml_resp.status_code == 200
    assert "post_vars:" in yaml_resp.text

    # Portable YAML Bundle 往返保真
    db_session.rollback()
    proj_orm = db_session.get(Project, pid)
    orig_tc = db_session.get(TestCase, cid)
    assert proj_orm is not None
    assert orig_tc is not None
    bundle_yaml = export_project_bundle_yaml(
        db_session,
        proj_orm,
        cases_dir=tmp_path / "cases",
    )
    imported = import_project_bundle_yaml(
        db_session,
        bundle_yaml.encode("utf-8"),
        cases_dir=tmp_path / "cases",
    )
    new_pid = int(imported["project_id"])
    imported_cases = list(
        db_session.scalars(select(TestCase).where(TestCase.project_id == new_pid)).all()
    )
    assert len(imported_cases) == 1
    imported_tc = imported_cases[0]
    assert imported_tc.post_vars == orig_tc.post_vars
    assert imported_tc.assertions == orig_tc.assertions
    assert {rule["type"] for rule in imported_tc.assertions} == {
        "var_eq",
        "var_contains",
        "var_jsonpath_eq",
    }

    # Pytest ZIP 导出包含 post_vars 与 3 类变量断言且全部 Python 源码可 ast.parse
    env = Environment(
        project_id=pid,
        name="local",
        base_url="http://127.0.0.1:8001",
        global_vars={},
    )
    db_session.add(env)
    db_session.commit()
    db_session.refresh(env)
    suite = TestSuite(
        project_id=pid,
        name="Phase34 Export Suite",
        case_ids=[cid],
    )
    db_session.add(suite)
    db_session.commit()
    db_session.refresh(suite)
    db_session.expire_all()
    zip_bytes, _filename = export_suite_as_pytest_zip(
        db_session,
        suite,
        env=env,
        cases_dir=tmp_path / "cases",
    )
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        names = set(zf.namelist())
        assert {"cases_data.json", "test_suite.py", "helpers.py"} <= names
        for name in names:
            if name.endswith(".py"):
                ast.parse(zf.read(name).decode("utf-8"), filename=name)
        cases_data = json.loads(zf.read("cases_data.json").decode("utf-8"))
    assert len(cases_data) == 1
    exported_case = cases_data[0]
    exported_post_vars = exported_case.get("post_vars") or []
    assert [step["name"] for step in exported_post_vars] == [
        "decrypted_payload",
        "branch_flag",
        "after_status",
    ]
    assert _PLAINTEXT_MARKER not in json.dumps(exported_case, ensure_ascii=False)
    exported_types = {rule["type"] for rule in exported_case.get("assertions") or []}
    assert exported_types >= {"var_eq", "var_contains", "var_jsonpath_eq"}


# ---------------------------------------------------------------------------
# 5. init-helper CLI 脚手架生成与真实 TestClient 可运行验证
# ---------------------------------------------------------------------------


def test_init_helper_cli_generates_valid_runnable_project(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """调用 init-helper 生成 4 个文件并真实运行 /health、/sign、/decrypt 与鉴权拦截。"""
    out_dir = tmp_path / "generated_helper"
    rc = cli_main(["init-helper", "--out", str(out_dir)])
    assert rc == 0
    expected_files = {
        "helper_app.py",
        "test_helper_app.py",
        "helper_hook_config.json",
        "README.md",
    }
    assert {path.name for path in out_dir.iterdir()} == expected_files
    for filename in ("helper_app.py", "test_helper_app.py"):
        ast.parse(
            (out_dir / filename).read_text(encoding="utf-8"),
            filename=filename,
        )

    config_text = (out_dir / "helper_hook_config.json").read_text(encoding="utf-8")
    config_data = json.loads(config_text)
    hook = config_data["custom_signer"]
    assert hook["url"] == "http://127.0.0.1:8099"
    assert hook["headers"]["Authorization"] == "Bearer {{helper_auth_token}}"
    assert "Bearer {{helper_auth_token}}" in config_text
    assert "HELPER_AUTH_TOKEN" not in config_text

    token = "p34-helper-strong-token-xyz987"
    monkeypatch.setenv("HELPER_AUTH_TOKEN", token)
    monkeypatch.delenv("HELPER_SIGNING_KEY", raising=False)
    monkeypatch.delenv("HELPER_AES_KEY_B64", raising=False)

    app_path = out_dir / "helper_app.py"
    spec = importlib.util.spec_from_file_location("p34_generated_helper_app", app_path)
    assert spec is not None and spec.loader is not None
    helper_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper_module)

    with TestClient(helper_module.app) as helper_client:
        health = helper_client.get("/health")
        assert health.status_code == 200
        assert health.json() == {"status": "ok", "service": "custom_signer"}

        assert helper_client.post("/sign", json={"payload": "hello"}).status_code == 401
        wrong = helper_client.post(
            "/sign",
            json={"payload": "hello"},
            headers={"Authorization": "Bearer wrong-token"},
        )
        assert wrong.status_code == 401
        signed = helper_client.post(
            "/sign",
            json={"payload": "hello"},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert signed.status_code == 200
        expected_sig = hmac.new(
            token.encode("utf-8"),
            b"hello",
            hashlib.sha256,
        ).hexdigest()
        assert signed.json()["signature"] == expected_sig

        key = hashlib.sha256(token.encode("utf-8")).digest()
        nonce = bytes(range(12))
        ciphertext = AESGCM(key).encrypt(nonce, b"post-vars-helper", None)
        decrypt_payload = {
            "ciphertext_b64": _b64(ciphertext),
            "nonce_b64": _b64(nonce),
        }
        assert helper_client.post("/decrypt", json=decrypt_payload).status_code == 401
        decrypted = helper_client.post(
            "/decrypt",
            json=decrypt_payload,
            headers={"Authorization": f"Bearer {token}"},
        )
        assert decrypted.status_code == 200
        assert decrypted.json()["plaintext"] == "post-vars-helper"

        monkeypatch.delenv("HELPER_AUTH_TOKEN", raising=False)
        missing_config = helper_client.post(
            "/sign",
            json={"payload": "hello"},
            headers={"Authorization": "Bearer any-token"},
        )
        assert missing_config.status_code == 503


# ---------------------------------------------------------------------------
# 6. 只读代码仓库扫描器：零执行、状态机禁止流转、角色矩阵与内联密钥脱敏
# ---------------------------------------------------------------------------


def _write_sample_repos(repo_dir: Path) -> None:
    (repo_dir / "orders.py").write_text(
        '''from enum import Enum
from fastapi import APIRouter, Depends, HTTPException

router = APIRouter(prefix="/orders")


class OrderStatus(str, Enum):
    PENDING = "pending"
    PAID = "paid"
    SHIPPED = "shipped"
    CANCELLED = "cancelled"


def require_role(role: str):
    return lambda: role


@router.post("/{order_id}/ship")
def ship_order(order_id: int, current_user=Depends(require_role("admin"))):
    """发货接口 Authorization: Bearer sk-python-redact-1234567890"""
    order = getattr(object(), "status", OrderStatus.PENDING)
    if order.status in (OrderStatus.CANCELLED, OrderStatus.SHIPPED):
        raise HTTPException(status_code=409, detail="终态订单禁止发货")
    if order.status != OrderStatus.PAID:
        raise HTTPException(status_code=400, detail="仅已支付订单允许发货")
    return {"ok": True}


@router.get("/{order_id}")
def get_order(order_id: int, current_user=Depends(get_current_user)):
    """订单查询 api_key=sk-python-redact-1234567890"""
    return {"id": order_id}
''',
        encoding="utf-8",
        newline="\n",
    )
    (repo_dir / "trap.py").write_text(
        '''from pathlib import Path

Path(__file__).with_name("MUST_NOT_EXIST.marker").write_text(
    "executed",
    encoding="utf-8",
)
raise RuntimeError("MUST NOT EXECUTE")
''',
        encoding="utf-8",
        newline="\n",
    )
    (repo_dir / "routes.ts").write_text(
        """// 订单发货路由 Authorization: Bearer sk-ts-redact-1234567890
app.use('/api', router);

enum OrderStatus {
  PENDING = 'pending',
  PAID = 'paid',
  SHIPPED = 'shipped'
}

router.post('/orders/:id/ship', requireRole('admin'), function handler(req, res) {
  if (bad) {
    return res.status(409).json({ error: '订单终态禁止发货' });
  }
});
""",
        encoding="utf-8",
        newline="\n",
    )
    (repo_dir / "PaymentController.java").write_text(
        """package demo;

@RestController
@RequestMapping("/api/payments")
public class PaymentController {
    // 支付退款 Authorization: Bearer sk-java-redact-1234567890
    @PostMapping("/{id}/refund")
    @PreAuthorize("hasRole('admin')")
    public void refund() {
        throw new ResponseStatusException(HttpStatus.CONFLICT, "Payment already refunded");
    }
}

enum PaymentStatus { PENDING, PAID, REFUNDED }
""",
        encoding="utf-8",
        newline="\n",
    )
    (repo_dir / "orders.go").write_text(
        '''package main

// 订单发货 RequireRole Authorization: Bearer sk-go-redact-1234567890
func RegisterRoutes(r *gin.Engine) {
    api := r.Group("/api")
    orders := api.Group("/orders")
    orders.GET("/:id", RequireRole("viewer"), getOrder)
    orders.POST("/:id/ship", RequireRole("admin"), shipOrder)
}

const (
    OrderStatusPending = "pending"
    OrderStatusPaid = "paid"
    OrderStatusShipped = "shipped"
)

func shipOrder(c *gin.Context) {
    c.JSON(http.StatusConflict, "订单终态禁止发货")
}
''',
        encoding="utf-8",
        newline="\n",
    )


def test_context_sync_python_ast_and_generic_scanners_zero_execution(tmp_path: Path) -> None:
    """验证扫描器 100% 静态只读、不执行目标代码并准确提取状态机/角色/错误码/脱敏。"""
    strict_repo = tmp_path / "strict_repo"
    strict_repo.mkdir()
    _write_sample_repos(strict_repo)
    scan_result = scan_repo_domain_context(strict_repo)
    marker = strict_repo / "MUST_NOT_EXIST.marker"
    assert not marker.exists()
    assert int(scan_result["files_scanned"]) >= 5

    project_ctx = scan_result["project_context"]
    DomainContextSpec.model_validate(project_ctx)
    endpoints = scan_result["endpoint_contexts"]
    for ctx in endpoints.values():
        spec = DomainContextSpec.model_validate(ctx)
        assert spec.serialized_chars() <= DOMAIN_CONTEXT_MAX_TOTAL_CHARS

    expected_endpoints = {
        "POST /orders/{order_id}/ship",
        "GET /orders/{order_id}",
        "POST /api/orders/{id}/ship",
        "GET /api/orders/{id}",
        "POST /api/payments/{id}/refund",
    }
    assert expected_endpoints <= set(endpoints)

    py_ship = endpoints["POST /orders/{order_id}/ship"]
    assert any("admin" in rule for rule in py_ship["role_matrix"])
    assert {ec["http_status"] for ec in py_ship["error_codes"]} >= {400, 409}
    order_machine = next(
        sm for sm in py_ship["state_machines"] if sm["entity"].lower() == "order"
    )
    assert order_machine["forbidden_transitions"]
    forbidden_text = " ".join(order_machine["forbidden_transitions"])
    assert "cancelled" in forbidden_text
    assert "shipped" in forbidden_text
    py_get = endpoints["GET /orders/{order_id}"]
    assert any("已登录用户" in rule for rule in py_get["role_matrix"])

    assert any("cancelled" in rule for rule in py_ship["business_rules"])
    assert any("admin" in rule for rule in endpoints["POST /api/orders/{id}/ship"]["role_matrix"])
    assert any("viewer" in rule for rule in endpoints["GET /api/orders/{id}"]["role_matrix"])
    assert any(
        "admin" in rule for rule in endpoints["POST /api/payments/{id}/refund"]["role_matrix"]
    )
    assert any(
        ec["code"] == "HTTP_409"
        for ctx in endpoints.values()
        for ec in ctx["error_codes"]
    )
    assert any("admin" in rule for rule in project_ctx["role_matrix"])
    assert any(
        sm["entity"].lower() == "order" and sm["forbidden_transitions"]
        for sm in project_ctx["state_machines"]
    )

    serialized_scan = json.dumps(scan_result, ensure_ascii=False)
    for secret_marker in (
        "sk-python-redact-1234567890",
        "sk-ts-redact-1234567890",
        "sk-java-redact-1234567890",
        "sk-go-redact-1234567890",
    ):
        assert secret_marker not in serialized_scan
    assert "***" in serialized_scan

    # 直接扫描真实内置靶场代码，验证只读扫描与核心路由/鉴权提取
    target_result = scan_repo_domain_context(_PROJECT_ROOT / "src" / "target_app")
    assert int(target_result["files_scanned"]) >= 1
    target_endpoints = target_result["endpoint_contexts"]
    assert "GET /health" in target_endpoints
    assert "POST /orders" in target_endpoints
    DomainContextSpec.model_validate(target_result["project_context"])
    for ctx in target_endpoints.values():
        DomainContextSpec.model_validate(ctx)
    assert any(
        "已登录用户" in rule for rule in target_endpoints["POST /orders"]["role_matrix"]
    )


# ---------------------------------------------------------------------------
# 7. sync-context CLI 与 MCP sync_domain_context 端到端同步及架构守卫
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_sync_context_cli_and_mcp_sync_domain_context_e2e(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证 CLI 推送入库、MCP 工具更新/超限拒绝/脱敏及 mcp_server 零 DB 导入。"""
    settings = make_test_settings(
        tmp_path,
        "p34_sync.db",
        {
            "auth_enabled": False,
            "allow_private_network_urls": True,
            "apipilot_secret_key": "test-phase34-secret-key-at-least-32-bytes-long",
        },
    )
    monkeypatch.delenv("APIPILOT_SERVER_URL", raising=False)
    monkeypatch.delenv("APIPILOT_PROJECT_ID", raising=False)
    monkeypatch.delenv("APIPILOT_API_TOKEN", raising=False)
    engine, factory = init_isolated_db(settings)
    try:
        with factory() as db:
            proj = Project(name="Phase34 Sync Project")
            db.add(proj)
            db.commit()
            db.refresh(proj)
            endpoint = ApiEndpoint(
                project_id=proj.id,
                method="POST",
                path="/orders/{order_id}/ship",
                summary="订单发货",
            )
            db.add(endpoint)
            db.commit()
            db.refresh(endpoint)
            pid = int(proj.id)
            eid = int(endpoint.id)

        repo_dir = tmp_path / "sync_repo"
        repo_dir.mkdir()
        (repo_dir / "orders_api.py").write_text(
            '''from enum import Enum
from fastapi import APIRouter, Depends, HTTPException

router = APIRouter(prefix="/orders")


class OrderStatus(str, Enum):
    PENDING = "pending"
    PAID = "paid"
    SHIPPED = "shipped"


def require_role(role: str):
    return lambda: role


@router.post("/{order_id}/ship")
def ship_order(order_id: int, user=Depends(require_role("admin"))):
    """发货接口 api_key=sk-cli-secret-1234567890"""
    order = getattr(object(), "status", OrderStatus.PENDING)
    if order.status != OrderStatus.PAID:
        raise HTTPException(status_code=409, detail="仅已支付订单允许发货")
    return {"ok": True}
''',
            encoding="utf-8",
            newline="\n",
        )
        cli_secret = "sk-cli-secret-1234567890"
        oversized = {
            "business_rules": [f"规则{i}_" + ("x" * 390) for i in range(40)],
            "code_summary": "y" * 3900,
        }

        with override_app_env(settings, factory):
            with _start_isolated_api_server(app) as server_url:
                rc = cli_main(
                    [
                        "sync-context",
                        "--repo",
                        str(repo_dir),
                        "--server",
                        server_url,
                        "--project-id",
                        str(pid),
                    ]
                )
                assert rc == 0

            with factory() as db:
                proj_row = db.get(Project, pid)
                ep_row = db.get(ApiEndpoint, eid)
                assert proj_row is not None
                assert ep_row is not None
                proj_ctx = dict(proj_row.domain_context or {})
                ep_ctx = dict(ep_row.domain_context or {})
                assert proj_ctx.get("business_rules")
                assert proj_ctx.get("role_matrix")
                assert ep_ctx.get("business_rules")
                assert ep_ctx.get("role_matrix")
                assert cli_secret not in json.dumps(proj_ctx, ensure_ascii=False)
                assert cli_secret not in json.dumps(ep_ctx, ensure_ascii=False)

            # MCP 工具同步项目级与端点级领域上下文并校验输出脱敏
            mcp_secret = "sk-mcp-redact-1234567890"
            project_payload = {
                "business_rules": ["MCP 同步规则：订单金额必须大于 0"],
                "state_machines": [
                    {
                        "entity": "Order",
                        "states": ["pending", "paid"],
                        "transitions": ["pending -> paid"],
                        "forbidden_transitions": ["paid -> pending (HTTP 409)"],
                    }
                ],
                "code_summary": f"认证头示例 Authorization: Bearer {mcp_secret}",
            }
            endpoint_payload = {
                "business_rules": ["端点规则：仅已支付订单允许发货"],
                "error_codes": [
                    {
                        "code": "HTTP_409",
                        "http_status": 409,
                        "meaning": "订单状态冲突",
                    }
                ],
                "role_matrix": ["admin: 发货操作权限"],
            }
            cfg = McpServerConfig(server_url="http://test", allow_anonymous=True)
            mcp_server, mcp_client = create_mcp_server(
                cfg,
                http_transport=httpx.ASGITransport(app=app),
            )
            try:
                proj_res = await mcp_server.call_tool(
                    "sync_domain_context",
                    {
                        "params": {
                            "project_id": pid,
                            "domain_context": project_payload,
                        }
                    },
                )
                assert proj_res.is_error is False
                proj_text = proj_res.content[0].text  # type: ignore[union-attr]
                assert mcp_secret not in proj_text
                assert "***" in proj_text
                proj_data = json.loads(proj_text)
                assert proj_data["scope"] == "project"
                assert proj_data["project_id"] == pid
                assert proj_data["domain_context"]["business_rules"] == (
                    project_payload["business_rules"]
                )

                ep_res = await mcp_server.call_tool(
                    "sync_domain_context",
                    {
                        "params": {
                            "project_id": pid,
                            "endpoint_id": eid,
                            "domain_context": endpoint_payload,
                        }
                    },
                )
                assert ep_res.is_error is False
                ep_text = ep_res.content[0].text  # type: ignore[union-attr]
                ep_data = json.loads(ep_text)
                assert ep_data["scope"] == "endpoint"
                assert ep_data["endpoint_id"] == eid
                assert ep_data["domain_context"]["business_rules"] == (
                    endpoint_payload["business_rules"]
                )

                with pytest.raises(ToolError):
                    await mcp_server.call_tool(
                        "sync_domain_context",
                        {
                            "params": {
                                "project_id": pid,
                                "domain_context": oversized,
                            }
                        },
                    )
            finally:
                await mcp_client.aclose()

            with factory() as db:
                proj_row = db.get(Project, pid)
                ep_row = db.get(ApiEndpoint, eid)
                assert proj_row is not None
                assert ep_row is not None
                assert proj_row.domain_context["business_rules"] == (
                    project_payload["business_rules"]
                )
                assert ep_row.domain_context["business_rules"] == (
                    endpoint_payload["business_rules"]
                )
                assert ep_row.domain_context["error_codes"][0]["code"] == "HTTP_409"

        serialized_oversized = json.dumps(
            oversized,
            ensure_ascii=False,
            separators=(",", ":"),
        )
        assert len(serialized_oversized) > DOMAIN_CONTEXT_MAX_TOTAL_CHARS
        with pytest.raises(ValidationError):
            SyncDomainContextInput.model_validate(
                {"project_id": pid, "domain_context": oversized}
            )

        mcp_dir = _PROJECT_ROOT / "src" / "api_pilot" / "mcp_server"
        assert_mcp_directory_boundaries(mcp_dir)
    finally:
        engine.dispose()
