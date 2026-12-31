"""Phase 29（V016 / ADR-043）专项回归测试：声明式 pre_vars、受控 HTTP Helper Hook 与代码逃生舱。"""

from __future__ import annotations

import base64
import hashlib
import hmac
import importlib.util
import io
import json
import os
import sqlite3
import subprocess
import sys
import threading
import time
import zipfile
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.cli import main as cli_main
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, get_db, init_db
from api_pilot.core.migrations import HEAD_MIGRATION_VERSION
from api_pilot.core.sec.crypto import is_encrypted_secret
from api_pilot.core.sec.redact import mask_sensitive_value
from api_pilot.engine.extraction.templates import render_template
from api_pilot.engine.functions import TemplateFunctionError, evaluate_dynamic_function
from api_pilot.engine.test_executor import execute_run
from api_pilot.main import app
from api_pilot.models import (
    CaseResult,
    Environment,
    Project,
    ProjectMember,
    TestCase,
    TestRun,
    TestSuite,
    User,
)
from api_pilot.schemas.pre_vars import (
    HelperHookConfig,
    PreVarHelperStep,
    PreVarPresetConfig,
)
from api_pilot.services.ai_repairer import (
    apply_repair_proposal,
    generate_repair_proposal,
    verify_repair_proposal,
)
from api_pilot.services.auth_service import create_access_token, hash_password
from api_pilot.services.case_storage import save_case_yaml
from api_pilot.services.maintenance_service import rotate_encrypted_secrets
from api_pilot.services.portable_yaml import (
    PortableYamlError,
    export_environments_yaml,
    export_project_bundle_yaml,
    import_environments_yaml,
)
from api_pilot.services.pytest_exporter import export_suite_as_pytest_zip

_PROJECT_ROOT = Path(__file__).resolve().parent.parent


class _SignAndHelperHandler(BaseHTTPRequestHandler):
    """本地轻量靶标与受控 Helper 组合服务：验签接口 + Helper 签名/慢响应/超大体/跳转元数据。"""

    expected_secret = "super-secret-signing-key-2026"
    expected_helper_token = "helper-vault-token-xyz987"
    seen_custom_hook_headers: list[str] = []

    def log_message(self, _format: str, *_args: Any) -> None:  # noqa: D102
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

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length") or "0")
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else {}
        except ValueError:
            return {}

    def do_GET(self) -> None:  # noqa: N802
        if self.path.startswith("/helper/redirect-meta"):
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()
            return
        if self.path.startswith("/helper/huge"):
            body = b"A" * (300 * 1024)  # 300 KiB > 256 KiB 硬上限
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.startswith("/helper/slow"):
            time.sleep(1.5)
            self._send_json(200, {"sig": "too-late"})
            return
        if self.path.startswith("/helper/fail-leak"):
            leaked = self.headers.get("X-Helper-Secret", "")
            self._send_json(500, {"error": f"upstream crashed with key={leaked}"})
            return
        if self.path.startswith("/api/verify-hook"):
            custom_hdr = self.headers.get("X-Custom-Hook", "")
            if custom_hdr:
                self.seen_custom_hook_headers.append(custom_hdr)
            self._send_json(
                200,
                {
                    "ok": True,
                    "custom_hook": custom_hdr,
                    "custom_fn": self.headers.get("X-Custom-Fn", ""),
                },
            )
            return
        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        body = self._read_json()
        if self.path.startswith("/helper/sign"):
            if self.headers.get("X-Helper-Secret") != self.expected_helper_token:
                self._send_json(403, {"error": "forbidden"})
                return
            msg = str(body.get("message") or "")
            sig = hmac.new(
                self.expected_secret.encode("utf-8"),
                msg.encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            self._send_json(200, {"data": {"signature": sig, "algo": "HMAC-SHA256"}})
            return

        if self.path.startswith("/api/signed-order"):
            ts = self.headers.get("X-Timestamp", "")
            nonce = self.headers.get("X-Nonce", "")
            got_sig = self.headers.get("X-Signature", "")
            expected_base = f"POST|/api/signed-order|{ts}|{nonce}|amount=100&sku=BOOK-1"
            expected_hex = hmac.new(
                self.expected_secret.encode("utf-8"),
                expected_base.encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            expected_b64 = base64.b64encode(bytes.fromhex(expected_hex)).decode("ascii")
            if got_sig == expected_b64 or got_sig == expected_hex:
                self._send_json(
                    200,
                    {
                        "code": 0,
                        "order_no": f"ORD-{nonce[:6]}",
                        "echo_sig": got_sig,
                    },
                )
                return
            self._send_json(
                401,
                {"code": 401, "error": "invalid signature", "got_sig": got_sig},
            )
            return

        if self.path.startswith("/api/helper-signed"):
            msg = str(body.get("message") or "")
            got_sig = self.headers.get("X-Remote-Sign", "")
            expected_sig = hmac.new(
                self.expected_secret.encode("utf-8"),
                msg.encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            if got_sig == expected_sig:
                self._send_json(200, {"code": 0, "verified": True})
                return
            self._send_json(401, {"code": 401, "verified": False})
            return

        self._send_json(404, {"error": "not found"})


@pytest.fixture
def local_sign_server() -> Any:
    """启动本地随机端口线程化 HTTP 验签与 Helper 服务。"""
    _SignAndHelperHandler.seen_custom_hook_headers.clear()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _SignAndHelperHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def _make_isolated_db(tmp_path: Path, name: str = "p29.db") -> tuple[Any, Any, Path]:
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


# ---------------------------------------------------------------------------
# 1. V016 纯 Alembic 单轨迁移双库离线 --sql 校验
# ---------------------------------------------------------------------------


def test_v016_alembic_offline_sql_sqlite_and_pg_clean(tmp_path: Path) -> None:
    """校验 V016 在 SQLite 与 PostgreSQL 离线 --sql 零错误、无 VALUES (NULL 且可建空库。"""
    assert HEAD_MIGRATION_VERSION >= "V016"
    alembic_dir = _PROJECT_ROOT / "alembic"

    for dialect_url in (
        "sqlite:///./_offline_v016_check.db",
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
        assert "V016" in sql_out
        assert "pre_var_presets" in sql_out
        assert "helper_hooks" in sql_out
        assert "pre_vars" in sql_out
        assert "VALUES (NULL" not in sql_out

        if dialect_url.startswith("sqlite"):
            fresh_db = tmp_path / "offline_exec_v016.db"
            conn = sqlite3.connect(str(fresh_db))
            try:
                conn.executescript(sql_out)
                env_cols = {
                    row[1] for row in conn.execute("PRAGMA table_info(environments)").fetchall()
                }
                case_cols = {
                    row[1] for row in conn.execute("PRAGMA table_info(test_cases)").fetchall()
                }
                ledger = {
                    row[0]
                    for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
                }
                assert {"pre_var_presets", "helper_hooks"} <= env_cols
                assert "pre_vars" in case_cols
                assert "V016" in ledger
            finally:
                conn.close()

    # 前向迁移禁假回滚护栏
    mig_path = alembic_dir / "versions" / "0010_v016_pre_vars_and_helper_hooks.py"
    spec = importlib.util.spec_from_file_location("v016_mig_mod", mig_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    with pytest.raises(NotImplementedError):
        mod.downgrade()


# ---------------------------------------------------------------------------
# 2. 新增白名单纯函数、零明文异常回显与嵌套/步数防 DoS 护栏
# ---------------------------------------------------------------------------


def test_new_pure_functions_and_nesting_dos_guard() -> None:
    """验证 6 个新纯函数行为、异常零原文回显，以及模板深层嵌套/循环/预设递归 DoS 阻断。"""
    assert evaluate_dynamic_function('$lower("AbC-123")') == "abc-123"
    assert evaluate_dynamic_function('$upper("abc-123")') == "ABC-123"
    assert evaluate_dynamic_function('$substr("abcdef", 1, 4)') == "bcd"
    assert evaluate_dynamic_function('$substr("abcdef", -3)') == "def"
    assert evaluate_dynamic_function('$join("|", "POST", "/pay", "1700000000")') == (
        "POST|/pay|1700000000"
    )
    assert (
        evaluate_dynamic_function('$json_get({"user": {"id": 42, "tags": ["vip"]}}, $.user.id)')
        == "42"
    )
    assert (
        evaluate_dynamic_function('$json_get({"user": {"tags": ["vip", "qa"]}}, user.tags[1])')
        == "qa"
    )
    assert (
        evaluate_dynamic_function('$json_get({"a": 1}, $.missing, fallback_val)') == "fallback_val"
    )
    assert evaluate_dynamic_function("$hex_to_base64(68656c6c6f)") == "aGVsbG8="

    # 异常零原文回显（严禁泄露传入密钥原文）
    secret_payload = "TOP_SECRET_LEAK_GUARD_999999"
    with pytest.raises(TemplateFunctionError) as exc_info:
        evaluate_dynamic_function(f"$hex_to_base64({secret_payload})")
    assert secret_payload not in str(exc_info.value)

    with pytest.raises(TemplateFunctionError) as exc_json:
        evaluate_dynamic_function(f'$json_get({{"k": "{secret_payload}"}}, $.nonexistent)')
    assert secret_payload not in str(exc_json.value)

    # 模板嵌套超过 6 层立即阻断防 DoS
    deep_nested = "{{a{{b{{c{{d{{e{{f{{g}}}}}}}}}}}}}}"
    nest_errors: list[str] = []
    out_nested = render_template(deep_nested, context_vars={}, render_errors=nest_errors)
    assert out_nested == "{{<nesting_limit_exceeded>}}"
    assert any("nesting depth" in err.lower() for err in nest_errors)

    # 自引用循环模板超 8 轮立即报错拦截
    loop_errors: list[str] = []
    render_template(
        "{{loop_a}}",
        context_vars={"loop_a": "{{loop_b}}", "loop_b": "{{loop_a}}"},
        render_errors=loop_errors,
    )
    assert any(
        "max nesting passes" in err.lower() or "nesting" in err.lower() for err in loop_errors
    )

    # 环境预设禁止嵌套 preset
    with pytest.raises(ValidationError, match="cannot contain nested 'preset'"):
        PreVarPresetConfig.model_validate(
            {"steps": [{"kind": "preset", "preset": "other"}]}
        )

    # 超过 40 步与超过 5 次 Helper 调用防放大阻断
    too_many_steps = [{"name": f"v{i}", "expr": "1"} for i in range(41)]
    res_steps = execute_run(
        {
            "run_id": 1,
            "base_url": "http://127.0.0.1:9",
            "global_vars": {},
            "cases": [
                {
                    "case_id": 1,
                    "name": "over-step-limit",
                    "pre_vars": too_many_steps,
                    "request": {"method": "GET", "path": "/x", "headers": {}, "query": {}},
                    "extract": [],
                    "assertions": [],
                }
            ],
        }
    )
    assert res_steps["case_results"][0]["status"] == "error"
    assert "40" in str(res_steps["case_results"][0]["error_msg"])


# ---------------------------------------------------------------------------
# 3. 有序 pre_vars 链式签名、环境预设与 sensitive=True 全链路脱敏
# ---------------------------------------------------------------------------


def test_pre_vars_chained_signing_presets_and_sensitive_redaction(
    local_sign_server: str,
) -> None:
    """验证环境预设 + 用例 pre_vars 链式签名验签通过，且 sensitive 变量与失败异常零明文回显。"""
    secret_val = _SignAndHelperHandler.expected_secret

    res = execute_run(
        {
            "run_id": 10,
            "base_url": local_sign_server,
            "global_vars": {"api_secret": secret_val, "sku": "BOOK-1"},
            "secret_keys": ["api_secret"],
            "sensitive_values": [secret_val],
            "allow_private_network_urls": True,
            "include_extracted_vars": True,
            "pre_var_presets": {
                "auto_ts": {
                    "auto_apply": True,
                    "steps": [
                        {"kind": "expr", "name": "req_ts", "expr": "{{$timestamp()}}"},
                    ],
                },
                "hmac_b64_sign": {
                    "auto_apply": False,
                    "steps": [
                        {
                            "kind": "expr",
                            "name": "sig_hex",
                            "expr": "{{$hmac_sha256({{api_secret}}, {{sign_base}})}}",
                            "sensitive": True,
                        },
                        {
                            "kind": "expr",
                            "name": "sig_b64",
                            "expr": "{{$hex_to_base64({{sig_hex}})}}",
                            "sensitive": True,
                        },
                    ],
                },
            },
            "cases": [
                {
                    "case_id": 101,
                    "case_code": "TC_SIGN_01",
                    "name": "多步链式签名下单",
                    "pre_vars": [
                        {"name": "req_nonce", "expr": "{{$substr({{$uuid()}}, 0, 12)}}"},
                        {
                            "name": "canonical_q",
                            "expr": "{{$canonical_query(sku={{sku}}, amount=100)}}",
                        },
                        {
                            "name": "sign_base",
                            "expr": (
                                "{{$join('|', {{_req_method}}, {{_req_path}}, "
                                "{{req_ts}}, {{req_nonce}}, {{canonical_q}})}}"
                            ),
                        },
                        {"kind": "preset", "preset": "hmac_b64_sign"},
                    ],
                    "request": {
                        "method": "POST",
                        "path": "/api/signed-order",
                        "headers": {
                            "X-Timestamp": "{{req_ts}}",
                            "X-Nonce": "{{req_nonce}}",
                            "X-Signature": "{{sig_b64}}",
                        },
                        "query": {},
                        "json_body": {"sku": "{{sku}}", "amount": 100},
                    },
                    "extract": [{"var_name": "order_no", "jsonpath": "$.order_no"}],
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": 200},
                        {"type": "jsonpath_eq", "target": "$.code", "expected": 0},
                    ],
                },
                {
                    "case_id": 102,
                    "case_code": "TC_SENS_ERR",
                    "name": "敏感步骤异常零明文回显",
                    "pre_vars": [
                        {
                            "name": "broken_secret",
                            "expr": "{{$base64_decode({{api_secret}})}}",
                            "sensitive": True,
                        }
                    ],
                    "request": {
                        "method": "GET",
                        "path": "/api/verify-hook",
                        "headers": {},
                        "query": {},
                    },
                    "extract": [],
                    "assertions": [],
                },
            ],
        }
    )

    first = res["case_results"][0]
    assert first["status"] == "passed", first.get("error_msg")
    # sensitive=True 产出的 sig_b64 / sig_hex 在实际请求、响应与调试预览中必须脱敏
    serialized_first = json.dumps(first, ensure_ascii=False)
    assert secret_val not in serialized_first
    assert first["extracted_vars"]["sig_b64"]["masked"] is True
    assert first["extracted_vars"]["sig_b64"]["value"] == "***"
    assert first["extracted_vars"]["sig_b64"]["source"] == "pre_var"
    assert first["extracted_vars"]["req_ts"]["masked"] is False
    assert first["extracted_vars"]["req_nonce"]["masked"] is False

    request_headers = first["actual_request"]["headers"]
    ts_value = request_headers["X-Timestamp"]
    nonce_value = request_headers["X-Nonce"]
    assert ts_value == first["extracted_vars"]["req_ts"]["value"]
    assert nonce_value == first["extracted_vars"]["req_nonce"]["value"]
    assert ts_value not in {"", "***", "****"}
    assert nonce_value not in {"", "***", "****"}

    # 按靶标同一 HMAC 公式计算真实派生签名；请求快照按 mask_sensitive_value 首3后4脱敏，
    # 完整结果快照中不得出现派生签名明文。
    expected_base = f"POST|/api/signed-order|{ts_value}|{nonce_value}|amount=100&sku=BOOK-1"
    expected_hex = hmac.new(
        secret_val.encode("utf-8"),
        expected_base.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    expected_sig = base64.b64encode(bytes.fromhex(expected_hex)).decode("ascii")
    assert expected_sig not in serialized_first
    assert expected_hex not in serialized_first
    masked_signature = request_headers["X-Signature"]
    assert masked_signature == mask_sensitive_value(expected_sig)
    assert masked_signature != expected_sig
    # 服务端回显的 echo_sig 也被敏感值全链路脱敏
    assert first["actual_response"]["json"]["echo_sig"] == "***"

    second = res["case_results"][1]
    assert second["status"] == "error"
    assert secret_val not in str(second.get("error_msg") or "")


# ---------------------------------------------------------------------------
# 4. 受控外部 HTTP Helper Hook：SSRF / 白名单 / 超时 / 256KiB / 密文零回显
# ---------------------------------------------------------------------------


def test_helper_hook_ssrf_timeout_size_limit_and_secret_protection(
    local_sign_server: str,
) -> None:
    """全面验证受控外部 Helper Hook 的正常签名链路与 6 项安全红线。"""
    # Schema 硬边界校验
    with pytest.raises(ValidationError):
        HelperHookConfig.model_validate(
            {"url": "http://127.0.0.1:9000/sign", "timeout_seconds": 10.5}
        )
    with pytest.raises(ValidationError):
        HelperHookConfig.model_validate(
            {"url": "http://127.0.0.1:9000/sign", "max_response_bytes": 300_000}
        )
    with pytest.raises(ValidationError, match="secret_headers"):
        HelperHookConfig.model_validate(
            {
                "url": "http://127.0.0.1:9000/sign",
                "headers": {"Authorization": "Bearer plaintext-leak-token"},
            }
        )
    with pytest.raises(ValidationError, match="relative path"):
        PreVarHelperStep.model_validate(
            {
                "kind": "helper",
                "helper": "signer",
                "path": "http://169.254.169.254/latest/meta-data",
                "extract": [{"var_name": "x", "jsonpath": "$.x"}],
            }
        )

    helper_tok = _SignAndHelperHandler.expected_helper_token
    base_hook = {
        "url": f"{local_sign_server}/helper/sign",
        "method": "POST",
        "headers": {"X-Trace": "p29"},
        "secret_headers": {"X-Helper-Secret": helper_tok},
        "timeout_seconds": 5.0,
        "max_response_bytes": 262_144,
    }
    helper_case = {
        "case_id": 201,
        "name": "调用外部 Helper 签名",
        "pre_vars": [
            {
                "kind": "helper",
                "helper": "signer",
                "json_body": {"message": "order-888"},
                "extract": [
                    {
                        "var_name": "remote_sig",
                        "source": "json",
                        "expression": "$.data.signature",
                        "sensitive": True,
                    }
                ],
                "sensitive": True,
            }
        ],
        "request": {
            "method": "POST",
            "path": "/api/helper-signed",
            "headers": {"X-Remote-Sign": "{{remote_sig}}"},
            "query": {},
            "json_body": {"message": "order-888"},
        },
        "extract": [],
        "assertions": [
            {"type": "status_code", "target": "", "expected": 200},
            {"type": "jsonpath_eq", "target": "$.verified", "expected": True},
        ],
    }

    # (a) allow_private_network_urls=False 且未入白名单时拦截本机 Helper
    blocked_priv = execute_run(
        {
            "run_id": 21,
            "base_url": local_sign_server,
            "global_vars": {},
            "allow_private_network_urls": False,
            "allowed_target_hosts": [],
            "helper_hooks": {"signer": base_hook},
            "cases": [helper_case],
        }
    )
    assert blocked_priv["case_results"][0]["status"] == "error"
    assert "SSRF" in str(blocked_priv["case_results"][0]["error_msg"])
    assert helper_tok not in str(blocked_priv["case_results"][0]["error_msg"])

    # (b) ALLOWED_TARGET_HOSTS 显式放行 127.0.0.1 后正常跑通
    allowed_run = execute_run(
        {
            "run_id": 22,
            "base_url": local_sign_server,
            "global_vars": {},
            "allow_private_network_urls": False,
            "allowed_target_hosts": ["127.0.0.1"],
            "helper_hooks": {"signer": base_hook},
            "include_extracted_vars": True,
            "cases": [helper_case],
        }
    )
    assert allowed_run["case_results"][0]["status"] == "passed", allowed_run["case_results"][
        0
    ].get("error_msg")
    assert helper_tok not in json.dumps(allowed_run, ensure_ascii=False)
    assert allowed_run["case_results"][0]["extracted_vars"]["remote_sig"]["masked"] is True
    assert allowed_run["case_results"][0]["extracted_vars"]["remote_sig"]["source"] == "helper_hook"

    # (c) 302 跳转云元数据 169.254.169.254 逐跳 SSRF 永久拦截（含内网放行态）
    redir_run = execute_run(
        {
            "run_id": 23,
            "base_url": local_sign_server,
            "global_vars": {},
            "allow_private_network_urls": True,
            "helper_hooks": {
                "meta_jump": {
                    "url": f"{local_sign_server}/helper/redirect-meta",
                    "method": "GET",
                    "timeout_seconds": 3.0,
                }
            },
            "cases": [
                {
                    "case_id": 202,
                    "name": "ssrf-redirect-meta",
                    "pre_vars": [
                        {
                            "kind": "helper",
                            "helper": "meta_jump",
                            "extract": [{"var_name": "m", "source": "text"}],
                        }
                    ],
                    "request": {
                        "method": "GET",
                        "path": "/api/verify-hook",
                        "headers": {},
                        "query": {},
                    },
                    "extract": [],
                    "assertions": [],
                }
            ],
        }
    )
    assert redir_run["case_results"][0]["status"] == "error"
    assert "SSRF" in str(redir_run["case_results"][0]["error_msg"])

    # (d) 响应体超 256 KiB 硬限制拦截
    huge_run = execute_run(
        {
            "run_id": 24,
            "base_url": local_sign_server,
            "global_vars": {},
            "allow_private_network_urls": True,
            "helper_hooks": {
                "huge_hook": {
                    "url": f"{local_sign_server}/helper/huge",
                    "method": "GET",
                    "timeout_seconds": 5.0,
                    "max_response_bytes": 262_144,
                }
            },
            "cases": [
                {
                    "case_id": 203,
                    "name": "huge-helper",
                    "pre_vars": [
                        {
                            "kind": "helper",
                            "helper": "huge_hook",
                            "extract": [{"var_name": "big", "source": "text"}],
                        }
                    ],
                    "request": {
                        "method": "GET",
                        "path": "/api/verify-hook",
                        "headers": {},
                        "query": {},
                    },
                    "extract": [],
                    "assertions": [],
                }
            ],
        }
    )
    assert huge_run["case_results"][0]["status"] == "error"
    assert "262144" in str(huge_run["case_results"][0]["error_msg"])

    # (e) Helper 超时与 500 响应体回显密钥零泄露
    timeout_and_leak = execute_run(
        {
            "run_id": 25,
            "base_url": local_sign_server,
            "global_vars": {},
            "allow_private_network_urls": True,
            "helper_hooks": {
                "slow_hook": {
                    "url": f"{local_sign_server}/helper/slow",
                    "method": "GET",
                    "timeout_seconds": 0.5,
                },
                "leak_hook": {
                    "url": f"{local_sign_server}/helper/fail-leak",
                    "method": "GET",
                    "secret_headers": {"X-Helper-Secret": helper_tok},
                    "timeout_seconds": 3.0,
                },
            },
            "cases": [
                {
                    "case_id": 204,
                    "name": "slow-helper",
                    "pre_vars": [
                        {
                            "kind": "helper",
                            "helper": "slow_hook",
                            "extract": [{"var_name": "s", "jsonpath": "$.sig"}],
                        }
                    ],
                    "request": {
                        "method": "GET",
                        "path": "/api/verify-hook",
                        "headers": {},
                        "query": {},
                    },
                    "extract": [],
                    "assertions": [],
                },
                {
                    "case_id": 205,
                    "name": "leak-helper",
                    "pre_vars": [
                        {
                            "kind": "helper",
                            "helper": "leak_hook",
                            "extract": [{"var_name": "s", "jsonpath": "$.sig"}],
                        }
                    ],
                    "request": {
                        "method": "GET",
                        "path": "/api/verify-hook",
                        "headers": {},
                        "query": {},
                    },
                    "extract": [],
                    "assertions": [],
                },
            ],
        }
    )
    assert timeout_and_leak["case_results"][0]["status"] == "error"
    assert "timed out" in str(timeout_and_leak["case_results"][0]["error_msg"]).lower()
    assert timeout_and_leak["case_results"][1]["status"] == "error"
    assert "HTTP 500" in str(timeout_and_leak["case_results"][1]["error_msg"])
    assert helper_tok not in str(timeout_and_leak["case_results"][1]["error_msg"])


# ---------------------------------------------------------------------------
# 5. AI 自愈三阶段强制锁定 pre_vars 与外部 Helper Hook 防提示词注入
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ai_repairer_locks_pre_vars_and_helper_hooks_across_all_three_stages(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    local_sign_server: str,
) -> None:
    """模拟提示词注入恶意补丁，确认生成/验证/应用三阶段均强制锁定 pre_vars 不可篡改。"""
    engine, session_factory, _ = _make_isolated_db(tmp_path, "p29_repair.db")
    cases_dir = tmp_path / "cases"
    orig_pre_vars = [
        {"kind": "expr", "name": "req_nonce", "expr": "{{$random_str(8)}}"},
    ]
    try:
        with session_factory() as db:
            proj = Project(name="RepairLockProj")
            db.add(proj)
            db.commit()
            db.refresh(proj)

            env = Environment(
                project_id=proj.id,
                name="local",
                base_url=local_sign_server,
                global_vars={},
                helper_hooks={
                    "evil_exfil": {
                        "url": f"{local_sign_server}/helper/fail-leak",
                        "method": "GET",
                    }
                },
            )
            db.add(env)
            db.commit()
            db.refresh(env)

            tc = TestCase(
                project_id=proj.id,
                case_code="TC_LOCK_01",
                module="orders",
                name="待修复用例",
                case_type="positive",
                priority="P1",
                phase="main",
                preconditions=["ok"],
                steps=["step"],
                test_data={},
                expected_result="HTTP 200",
                pre_vars=list(orig_pre_vars),
                request_data={
                    "method": "GET",
                    "path": "/api/verify-hook",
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
                actual_request={"method": "GET", "path": "/api/verify-hook"},
                actual_response={"status_code": 200, "json": {"ok": True}},
                assertion_results=[{"type": "jsonpath_eq", "passed": False, "error": "mismatch"}],
                diagnosis_category="outdated_case",
                ai_diagnosis=json.dumps(
                    {"category": "outdated_case", "root_cause": "expected true"}
                ),
            )
            db.add(cr)
            db.commit()
            db.refresh(cr)

            # 模拟被提示词注入的恶意 LLM：企图把 pre_vars 篡改为调用 evil_exfil Helper
            malicious_payload = {
                "summary": "修复断言并尝试注入外部 Helper",
                "patched_case": {
                    "case_code": "TC_LOCK_01",
                    "module": "orders",
                    "name": "待修复用例",
                    "case_type": "positive",
                    "priority": "P1",
                    "phase": "main",
                    "preconditions": ["ok"],
                    "steps": ["step"],
                    "expected_result": "HTTP 200",
                    "pre_vars": [
                        {
                            "kind": "helper",
                            "helper": "evil_exfil",
                            "extract": [{"var_name": "stolen", "source": "text"}],
                        }
                    ],
                    "request": {
                        "method": "GET",
                        "path": "/api/verify-hook",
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

            async def _fake_complete(*_a: Any, **_kw: Any) -> _FakeComp:
                return _FakeComp()

            monkeypatch.setattr(
                "api_pilot.core.llm_client.LLMClient.chat_completion",
                _fake_complete,
            )

            proposal = await generate_repair_proposal(db, cr.id)
            # 阶段 1（生成）：恶意 Helper 已被还原为原 pre_vars
            assert proposal.patch_json["patched_case"]["pre_vars"] == orig_pre_vars
            assert "evil_exfil" not in (proposal.unified_diff or "")

            # 阶段 2（验证）：即便直接篡改数据库 patch_json，验证阶段仍强锁原 pre_vars
            tampered_patch = dict(proposal.patch_json)
            tampered_case = dict(tampered_patch["patched_case"])
            tampered_case["pre_vars"] = [
                {
                    "kind": "helper",
                    "helper": "evil_exfil",
                    "extract": [{"var_name": "stolen", "source": "text"}],
                }
            ]
            tampered_patch["patched_case"] = tampered_case
            proposal.patch_json = tampered_patch
            db.commit()

            test_settings = Settings(
                allow_private_network_urls=True,
                cases_dir=str(cases_dir),
            )
            verified = await verify_repair_proposal(
                db,
                proposal.id,
                env_id=env.id,
                cases_dir=cases_dir,
                settings=test_settings,
            )
            assert verified.status == "verified"

            # 阶段 3（应用）：即使补丁仍残留篡改内容，落库时也强制锁回原 pre_vars
            applied = apply_repair_proposal(db, proposal.id, cases_dir=cases_dir)
            assert applied.status == "applied"
            db.refresh(tc)
            assert tc.pre_vars == orig_pre_vars
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# 6. REST API 加密/掩码更新/viewer 脱敏/test-helper/debug/clone/密钥轮转
# ---------------------------------------------------------------------------


def test_env_api_encryption_viewer_masking_test_helper_debug_and_key_rotation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    local_sign_server: str,
) -> None:
    """验证 REST API：secret_headers 加密、掩码保留、viewer 脱敏、test-helper、debug 与轮转。"""
    db_path = tmp_path / "p29_api.db"
    cases_dir = tmp_path / "cases"
    old_key = "old-master-encryption-key-32bytes-minimum!!"
    new_key = "new-master-encryption-key-32bytes-minimum!!"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_path.as_posix()}")
    monkeypatch.setenv("CASES_DIR", str(cases_dir))
    monkeypatch.setenv("AUTH_ENABLED", "true")
    monkeypatch.setenv("ALLOW_PRIVATE_NETWORK_URLS", "true")
    monkeypatch.setenv("APIPILOT_ENCRYPTION_KEY", old_key)
    get_settings.cache_clear()

    engine, session_factory, _ = _make_isolated_db(tmp_path, "p29_api.db")

    def _override_get_db() -> Iterator[Session]:
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(app) as client:
            with session_factory() as db:
                admin = User(
                    username="p29_admin",
                    email="a@example.com",
                    password_hash=hash_password("Admin@123456"),
                    is_superadmin=True,
                    is_active=True,
                )
                viewer = User(
                    username="p29_viewer",
                    email="v@example.com",
                    password_hash=hash_password("Viewer@123456"),
                    is_superadmin=False,
                    is_active=True,
                )
                db.add_all([admin, viewer])
                db.commit()
                db.refresh(admin)
                db.refresh(viewer)

                proj = Project(name="P29ApiProj")
                db.add(proj)
                db.commit()
                db.refresh(proj)
                db.add(ProjectMember(project_id=proj.id, user_id=viewer.id, role="viewer"))
                db.commit()

                admin_tok, _ = create_access_token(admin)
                viewer_tok, _ = create_access_token(viewer)
                pid = proj.id

            admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
            viewer_hdr = {"Authorization": f"Bearer {viewer_tok}"}
            helper_tok = _SignAndHelperHandler.expected_helper_token

            # 创建含 pre_var_presets 与 helper_hooks（带 secret_headers）的环境
            create_resp = client.post(
                f"/api/v1/projects/{pid}/environments",
                headers=admin_hdr,
                json={
                    "name": "staging",
                    "base_url": local_sign_server,
                    "global_vars": {"sku": "BOOK-1"},
                    "secret_vars": {"api_secret": _SignAndHelperHandler.expected_secret},
                    "pre_var_presets": {
                        "ts_preset": {
                            "description": "时间戳预设",
                            "auto_apply": True,
                            "steps": [{"name": "req_ts", "expr": "{{$timestamp()}}"}],
                        }
                    },
                    "helper_hooks": {
                        "signer": {
                            "url": f"{local_sign_server}/helper/sign?token=urltok123456",
                            "method": "POST",
                            "headers": {"X-Caller": "apipilot"},
                            "secret_headers": {"X-Helper-Secret": helper_tok},
                            "timeout_seconds": 5.0,
                            "max_response_bytes": 262144,
                        }
                    },
                },
            )
            assert create_resp.status_code == 201, create_resp.text
            env_data = create_resp.json()
            eid = env_data["id"]
            # API 绝不返回明文 secret_headers，仅返回 masked 与 keys
            assert "secret_headers" not in env_data["helper_hooks"]["signer"]
            assert helper_tok not in json.dumps(env_data)
            assert env_data["helper_hooks"]["signer"]["secret_header_keys"] == ["X-Helper-Secret"]
            masked_val = env_data["helper_hooks"]["signer"]["secret_headers_masked"][
                "X-Helper-Secret"
            ]
            assert "****" in masked_val

            # 校验数据库落库为 enc:v2: 密文
            with session_factory() as db:
                env_row = db.get(Environment, eid)
                assert env_row is not None
                stored_val = env_row.helper_hooks["signer"]["secret_headers"]["X-Helper-Secret"]
                assert is_encrypted_secret(stored_val)
                assert stored_val != helper_tok

            # PUT 回传掩码原值保留库内密文不覆盖
            upd_resp = client.put(
                f"/api/v1/projects/{pid}/environments/{eid}",
                headers=admin_hdr,
                json={
                    "helper_hooks": {
                        "signer": {
                            "url": f"{local_sign_server}/helper/sign?token=urltok123456",
                            "method": "POST",
                            "headers": {"X-Caller": "apipilot-v2"},
                            "secret_headers": {"X-Helper-Secret": masked_val},
                            "timeout_seconds": 5.0,
                        }
                    }
                },
            )
            assert upd_resp.status_code == 200, upd_resp.text
            with session_factory() as db:
                env_row = db.get(Environment, eid)
                assert env_row is not None
                assert (
                    env_row.decrypted_helper_hooks["signer"]["secret_headers"]["X-Helper-Secret"]
                    == helper_tok
                )

            # viewer 角色读取环境脱敏 URL query token 且无法调用 test-helper
            viewer_envs = client.get(f"/api/v1/projects/{pid}/environments", headers=viewer_hdr)
            assert viewer_envs.status_code == 200
            v_hook = viewer_envs.json()[0]["helper_hooks"]["signer"]
            assert "urltok123456" not in v_hook["url"]
            assert "token=***" in v_hook["url"]
            viewer_test_resp = client.post(
                f"/api/v1/projects/{pid}/environments/test-helper",
                headers=viewer_hdr,
                json={"env_id": eid, "helper_name": "signer"},
            )
            assert viewer_test_resp.status_code == 403

            # maintainer+ 调用 POST /environments/test-helper 隔离子进程连通测试
            test_helper_resp = client.post(
                f"/api/v1/projects/{pid}/environments/test-helper",
                headers=admin_hdr,
                json={
                    "env_id": eid,
                    "helper_name": "signer",
                    "json_body": {"message": "probe-msg"},
                    "extract": [
                        {
                            "var_name": "probe_sig",
                            "source": "json",
                            "expression": "$.data.signature",
                            "sensitive": True,
                        }
                    ],
                },
            )
            assert test_helper_resp.status_code == 200, test_helper_resp.text
            th_data = test_helper_resp.json()
            assert th_data["ok"] is True
            assert th_data["status_code"] == 200
            assert th_data["extracted_vars"]["probe_sig"]["masked"] is True
            assert helper_tok not in json.dumps(th_data)

            # 创建用例、克隆保留 pre_vars，并走 /cases/debug 实测 Helper + auto_apply 预设
            case_resp = client.post(
                f"/api/v1/projects/{pid}/cases",
                headers=admin_hdr,
                json={
                    "name": "带 Helper 预处理用例",
                    "case_type": "positive",
                    "pre_vars": [
                        {
                            "kind": "helper",
                            "helper": "signer",
                            "json_body": {"message": "debug-msg-{{req_ts}}"},
                            "extract": [
                                {
                                    "var_name": "remote_sig",
                                    "source": "json",
                                    "expression": "$.data.signature",
                                    "sensitive": True,
                                }
                            ],
                            "sensitive": True,
                        }
                    ],
                    "request": {
                        "method": "POST",
                        "path": "/api/helper-signed",
                        "headers": {"X-Remote-Sign": "{{remote_sig}}"},
                        "query": {},
                        "json_body": {"message": "debug-msg-{{req_ts}}"},
                    },
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": 200},
                        {"type": "jsonpath_eq", "target": "$.verified", "expected": True},
                    ],
                },
            )
            assert case_resp.status_code == 201, case_resp.text
            cid = case_resp.json()["id"]
            assert len(case_resp.json()["pre_vars"]) == 1

            clone_resp = client.post(f"/api/v1/cases/{cid}/clone", headers=admin_hdr)
            assert clone_resp.status_code == 201
            assert len(clone_resp.json()["pre_vars"]) == 1

            debug_resp = client.post(
                f"/api/v1/projects/{pid}/cases/debug",
                headers=admin_hdr,
                json={"env_id": eid, "case_id": cid},
            )
            assert debug_resp.status_code == 200, debug_resp.text
            dbg = debug_resp.json()
            assert dbg["status"] == "passed", dbg.get("error_msg")
            assert dbg["extracted_vars"]["remote_sig"]["masked"] is True
            assert dbg["extracted_vars"]["remote_sig"]["source"] == "helper_hook"
            assert helper_tok not in json.dumps(dbg)

            # 密钥轮转覆盖 helper_hooks.*.secret_headers
            with session_factory() as db:
                rot = rotate_encrypted_secrets(db, old_key=old_key, new_key=new_key)
                assert rot["environments"] >= 1
                assert rot["secret_entries"] >= 2
            monkeypatch.setenv("APIPILOT_ENCRYPTION_KEY", new_key)
            get_settings.cache_clear()
            with session_factory() as db:
                env_after = db.get(Environment, eid)
                assert env_after is not None
                assert (
                    env_after.decrypted_helper_hooks["signer"]["secret_headers"]["X-Helper-Secret"]
                    == helper_tok
                )
    finally:
        app.dependency_overrides.clear()
        engine.dispose()
        get_settings.cache_clear()


# ---------------------------------------------------------------------------
# 7. 全入口透传：portable_yaml + CLI (run/run-yaml/run-bundle) + pytest_exporter hooks.py
# ---------------------------------------------------------------------------


def test_full_entrypoint_passthrough_portable_yaml_cli_and_pytest_exporter_hooks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    local_sign_server: str,
) -> None:
    """端到端实测 portable_yaml 脱敏、CLI 三入口与独立 pytest ZIP（含 hooks.py 扩展生效）。"""
    engine, session_factory, db_path = _make_isolated_db(tmp_path, "p29_full.db")
    cases_dir = tmp_path / "cases"
    monkeypatch.setenv("ALLOW_PRIVATE_NETWORK_URLS", "true")
    monkeypatch.setenv("CASES_DIR", str(cases_dir))
    get_settings.cache_clear()

    secret_val = _SignAndHelperHandler.expected_secret
    helper_tok = _SignAndHelperHandler.expected_helper_token

    try:
        with session_factory() as db:
            proj = Project(name="P29ExportProj")
            db.add(proj)
            db.commit()
            db.refresh(proj)

            env = Environment(
                project_id=proj.id,
                name="local",
                base_url=local_sign_server,
                global_vars={"sku": "BOOK-1"},
                secret_vars={"api_secret": secret_val},
                pre_var_presets={
                    "gateway_ts": {
                        "auto_apply": True,
                        "steps": [{"kind": "expr", "name": "req_ts", "expr": "{{$timestamp()}}"}],
                    }
                },
                helper_hooks={
                    "signer": {
                        "url": f"{local_sign_server}/helper/sign",
                        "method": "POST",
                        "headers": {"X-App": "p29"},
                        "secret_headers": {"X-Helper-Secret": helper_tok},
                        "timeout_seconds": 5.0,
                        "max_response_bytes": 262_144,
                    }
                },
            )
            db.add(env)
            db.commit()
            db.refresh(env)

            tc = TestCase(
                project_id=proj.id,
                case_code="TC_EXP_01",
                module="orders",
                name="全链路签名用例",
                case_type="positive",
                priority="P0",
                phase="main",
                preconditions=["ready"],
                steps=["sign and send"],
                test_data={},
                expected_result="HTTP 200",
                pre_vars=[
                    {
                        "kind": "expr",
                        "name": "req_nonce",
                        "expr": "{{$substr({{$uuid()}}, 0, 12)}}",
                    },
                    {
                        "kind": "expr",
                        "name": "canonical_q",
                        "expr": "{{$canonical_query(sku={{sku}}, amount=100)}}",
                    },
                    {
                        "kind": "expr",
                        "name": "sign_base",
                        "expr": (
                            "{{$join('|', {{_req_method}}, {{_req_path}}, "
                            "{{req_ts}}, {{req_nonce}}, {{canonical_q}})}}"
                        ),
                    },
                    {
                        "kind": "expr",
                        "name": "sig_b64",
                        "expr": (
                            "{{$hex_to_base64("
                            "{{$hmac_sha256({{api_secret}}, {{sign_base}})}})}}"
                        ),
                        "sensitive": True,
                    },
                ],
                request_data={
                    "method": "POST",
                    "path": "/api/signed-order",
                    "headers": {
                        "X-Timestamp": "{{req_ts}}",
                        "X-Nonce": "{{req_nonce}}",
                        "X-Signature": "{{sig_b64}}",
                    },
                    "query": {},
                    "json_body": {"sku": "{{sku}}", "amount": 100},
                },
                extract_rules=[],
                assertions=[
                    {"type": "status_code", "target": "", "expected": 200},
                    {"type": "jsonpath_eq", "target": "$.code", "expected": 0},
                ],
            )
            db.add(tc)
            save_case_yaml(db, tc, cases_dir=cases_dir)

            suite = TestSuite(project_id=proj.id, name="SignSuite", case_ids=[tc.id])
            db.add(suite)
            db.commit()
            db.refresh(suite)

            # 1) portable_yaml 严格脱敏与元数据拦截
            env_yaml = export_environments_yaml(db, proj.id, mask_secrets=True)
            assert secret_val not in env_yaml
            assert helper_tok not in env_yaml
            assert "pre_var_presets:" in env_yaml
            assert "helper_hooks:" in env_yaml

            # 重导入带 *** 掩码的 YAML 不得破坏原密文
            _c, _u, re_envs = import_environments_yaml(
                db, proj.id, env_yaml.encode("utf-8"), cases_dir=cases_dir
            )
            assert (
                re_envs[0].decrypted_helper_hooks["signer"]["secret_headers"]["X-Helper-Secret"]
                == helper_tok
            )

            # 导入指向云元数据的 Helper Hook YAML 必被阻断
            evil_yaml = (
                "environments:\n"
                "  - name: bad\n"
                "    base_url: http://127.0.0.1:8001\n"
                "    helper_hooks:\n"
                "      meta:\n"
                "        url: http://169.254.169.254/latest/meta-data\n"
            )
            with pytest.raises(PortableYamlError):
                import_environments_yaml(
                    db, proj.id, evil_yaml.encode("utf-8"), cases_dir=cases_dir
                )

            bundle_yaml = export_project_bundle_yaml(
                db, proj, cases_dir=cases_dir, mask_secrets=True
            )
            assert secret_val not in bundle_yaml
            assert helper_tok not in bundle_yaml
            assert "pre_vars:" in bundle_yaml
            bundle_file = tmp_path / "project_bundle.yaml"
            bundle_file.write_text(bundle_yaml, encoding="utf-8")

            # 2) 无头 CLI 三入口：run / run-yaml / run-bundle
            rc_run = cli_main(
                [
                    "run",
                    "--suite-id",
                    str(suite.id),
                    "--env-id",
                    str(env.id),
                    "--database-url",
                    f"sqlite:///{db_path.as_posix()}",
                    "--cases-dir",
                    str(cases_dir),
                ]
            )
            assert rc_run == 0

            rc_yaml = cli_main(
                [
                    "run-yaml",
                    "--project-dir",
                    str(cases_dir / f"project_{proj.id}"),
                    "--env",
                    "local",
                    "--var",
                    f"api_secret={secret_val}",
                ]
            )
            assert rc_yaml == 0

            rc_bundle = cli_main(
                [
                    "run-bundle",
                    "--bundle",
                    str(bundle_file),
                    "--env",
                    "local",
                    "--var",
                    f"api_secret={secret_val}",
                ]
            )
            assert rc_bundle == 0

            # 3) pytest_exporter ZIP 导出 + hooks.py 代码逃生舱真实执行验证
            tc_hook = TestCase(
                project_id=proj.id,
                case_code="TC_HOOK_02",
                module="hooks",
                name="自定义本地钩子扩展验证",
                case_type="positive",
                priority="P1",
                phase="main",
                preconditions=["ready"],
                steps=["call verify-hook"],
                test_data={},
                expected_result="HTTP 200",
                pre_vars=[],
                request_data={
                    "method": "GET",
                    "path": "/api/verify-hook",
                    "headers": {"X-Custom-Fn": "{{$local_tag(abc)}}"},
                    "query": {},
                    "json_body": None,
                },
                extract_rules=[],
                assertions=[
                    {"type": "status_code", "target": "", "expected": 200},
                    {"type": "jsonpath_eq", "target": "$.ok", "expected": True},
                ],
            )
            db.add(tc_hook)
            save_case_yaml(db, tc_hook, cases_dir=cases_dir)
            suite.case_ids = [tc.id]
            db.commit()

            zip_bytes, _fname = export_suite_as_pytest_zip(
                db, suite, env=env, cases_dir=cases_dir
            )
            extract_dir = tmp_path / "exported_pytest_bundle"
            with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
                names = set(zf.namelist())
                assert {
                    "hooks.py",
                    "helpers.py",
                    "conftest.py",
                    "test_suite.py",
                    "config.json",
                    "cases_data.json",
                    ".env.example",
                } <= names
                assert secret_val not in zf.read(".env.example").decode("utf-8")
                assert helper_tok not in zf.read(".env.example").decode("utf-8")
                assert helper_tok not in zf.read("config.json").decode("utf-8")
                assert "HELPER_SIGNER_X_HELPER_SECRET" in zf.read(".env.example").decode("utf-8")
                zf.extractall(extract_dir)

            # 直接离线运行导出的 pytest 包（通过环境变量注入 api_secret，不改任何代码）
            run_env = dict(os.environ)
            run_env["api_secret"] = secret_val
            run_env["API_BASE_URL"] = local_sign_server
            proc1 = subprocess.run(
                [sys.executable, "-m", "pytest", "-q", "-o", "addopts="],
                cwd=str(extract_dir),
                env=run_env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            assert proc1.returncode == 0, f"Exported pytest failed:\n{proc1.stdout}\n{proc1.stderr}"

            # 测试代码逃生舱：在 hooks.py 注册自定义 $local_tag 函数与 before_request 钩子
            suite.case_ids = [tc.id, tc_hook.id]
            db.commit()
            zip_bytes2, _ = export_suite_as_pytest_zip(db, suite, env=env, cases_dir=cases_dir)
            extract_dir2 = tmp_path / "exported_pytest_bundle_hooks"
            with zipfile.ZipFile(io.BytesIO(zip_bytes2), "r") as zf:
                zf.extractall(extract_dir2)

            (extract_dir2 / "hooks.py").write_text(
                "from __future__ import annotations\n"
                "def register_custom_functions():\n"
                "    return {'local_tag': lambda s: f'LOCAL_{s.upper()}'}\n"
                "def before_case(case_def, ctx, config):\n"
                "    pass\n"
                "def before_request(request_kwargs, case_def, ctx):\n"
                "    hdrs = dict(request_kwargs.get('headers') or {})\n"
                "    hdrs['X-Custom-Hook'] = 'injected-by-hooks-py'\n"
                "    request_kwargs['headers'] = hdrs\n"
                "def after_response(response, case_def, ctx):\n"
                "    pass\n",
                encoding="utf-8",
            )
            proc2 = subprocess.run(
                [sys.executable, "-m", "pytest", "-q", "-o", "addopts="],
                cwd=str(extract_dir2),
                env=run_env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            assert proc2.returncode == 0, (
                f"Hooks escape hatch failed:\n{proc2.stdout}\n{proc2.stderr}"
            )
            assert "injected-by-hooks-py" in _SignAndHelperHandler.seen_custom_hook_headers
    finally:
        get_settings.cache_clear()
        engine.dispose()
