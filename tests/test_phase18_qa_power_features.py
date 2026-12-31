"""Phase 18（V013）专业 QA 核心能力专项测试。"""

from __future__ import annotations

import ast
import base64
import io
import json
import os
import sqlite3
import subprocess
import sys
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import jwt
import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding, rsa
from fastapi.testclient import TestClient
from openpyxl import Workbook, load_workbook
from sqlalchemy.orm import sessionmaker

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import create_db_engine, get_db, init_db
from api_pilot.core.security import redact_sensitive_payload
from api_pilot.engine.data_checker import (
    DataCheckError,
    _validate_and_parse_pg_dsn,
    run_data_checks,
    validate_readonly_sql,
)
from api_pilot.engine.extractor import render_template
from api_pilot.engine.functions import TemplateFunctionError, evaluate_dynamic_function
from api_pilot.engine.test_executor import execute_run
from api_pilot.main import app
from api_pilot.models import CaseRevision, Environment, Project, TestCase, TestSuite, User
from api_pilot.services.ai_generator import format_environment_context
from api_pilot.services.ai_repairer import _enforce_repair_invariants
from api_pilot.services.auth_service import create_access_token
from api_pilot.services.tabular_ddt import (
    escape_spreadsheet_formula,
    export_ddt_rows,
    parse_tabular_ddt_bytes,
)


def _start_demo_http_server() -> tuple[ThreadingHTTPServer, str]:
    """启动轻量本地 HTTP 靶标服务，用于真实测试多角色鉴权与导出的 Pytest ZIP。"""

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def _send_json(self, code: int, payload: dict[str, object]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
            if self.path == "/login":
                user = body.get("username", "default")
                self._send_json(200, {"token": f"tok-{user}"})
                return
            self._send_json(404, {"detail": "not found"})

        def do_GET(self) -> None:  # noqa: N802
            auth = self.headers.get("Authorization", "")
            if self.path == "/whoami":
                if not auth:
                    self._send_json(401, {"detail": "unauthorized"})
                    return
                self._send_json(200, {"role": auth.replace("Bearer tok-", "")})
                return
            if self.path == "/ping":
                self._send_json(200, {"ok": True, "echo": "pong"})
                return
            self._send_json(404, {"detail": "not found"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}"


def test_t18_1_multiprofile_auth_parallel_and_none() -> None:
    server, base_url = _start_demo_http_server()
    try:
        payload = {
            "run_id": 1,
            "base_url": base_url,
            "parallelism": 3,
            "allow_private_network_urls": True,
            "global_vars": {},
            "auth_config": {
                "type": "http_login",
                "method": "POST",
                "path_or_url": "/login",
                "json_body": {"username": "default_user"},
                "extract_source": "json",
                "extract_expr": "$.token",
                "export_var": "access_token",
                "inject_header": "Authorization",
                "token_prefix": "Bearer",
            },
            "auth_profiles": {
                "admin": {
                    "type": "http_login",
                    "method": "POST",
                    "path_or_url": "/login",
                    "json_body": {"username": "admin_role"},
                    "extract_source": "json",
                    "extract_expr": "$.token",
                    "export_var": "admin_token",
                    "inject_header": "Authorization",
                    "token_prefix": "Bearer",
                },
                "buyer": {
                    "type": "http_login",
                    "method": "POST",
                    "path_or_url": "/login",
                    "json_body": {"username": "buyer_role"},
                    "extract_source": "json",
                    "extract_expr": "$.token",
                    "export_var": "buyer_token",
                    "inject_header": "Authorization",
                    "token_prefix": "Bearer",
                },
            },
            "cases": [
                {
                    "case_id": 1,
                    "case_code": "TC_ADMIN",
                    "name": "管理员身份",
                    "auth_profile": "admin",
                    "request": {"method": "GET", "path": "/whoami"},
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": 200},
                        {"type": "jsonpath_eq", "target": "$.role", "expected": "admin_role"},
                    ],
                },
                {
                    "case_id": 2,
                    "case_code": "TC_BUYER",
                    "name": "买家身份",
                    "auth_profile": "buyer",
                    "request": {"method": "GET", "path": "/whoami"},
                    "assertions": [
                        {"type": "status_code", "target": "", "expected": 200},
                        {"type": "jsonpath_eq", "target": "$.role", "expected": "buyer_role"},
                    ],
                },
                {
                    "case_id": 3,
                    "case_code": "TC_ANON",
                    "name": "匿名访问401",
                    "auth_profile": "none",
                    "request": {"method": "GET", "path": "/whoami"},
                    "assertions": [{"type": "status_code", "target": "", "expected": 401}],
                },
            ],
        }
        result = execute_run(payload)
        assert result["passed"] == 3, result["case_results"]
        assert result["failed"] == 0
    finally:
        server.shutdown()
        server.server_close()


def test_t18_1_prompt_includes_auth_profile_names_only() -> None:
    env = Environment(
        id=1,
        project_id=1,
        name="staging",
        base_url="http://127.0.0.1:8001",
        global_vars={"tenant": "acme"},
        secret_vars={"admin_pwd": "SUPER_SECRET_ENC"},
        auth_profiles={"admin": {"type": "http_login"}, "viewer": {"type": "http_login"}},
    )
    ctx_text, _vars = format_environment_context(env)
    assert ctx_text is not None
    assert "auth_profiles=[admin, viewer]" in ctx_text
    assert "SUPER_SECRET_ENC" not in ctx_text


def test_t18_2_enterprise_crypto_functions_and_no_secret_leak() -> None:
    # 1. AES-CBC 随机 IV 封装与对称解密
    aes_key = base64.b64encode(os.urandom(32)).decode("ascii")
    ct1 = evaluate_dynamic_function(f"$aes_cbc_encrypt('{aes_key}', 'hello-world')")
    ct2 = evaluate_dynamic_function(f"$aes_cbc_encrypt('{aes_key}', 'hello-world')")
    assert ct1 != ct2  # 随机 IV 必须不同
    pt = evaluate_dynamic_function(f"$aes_cbc_decrypt('{aes_key}', '{ct1}')")
    assert pt == "hello-world"

    # 2. 国密 SM3 & SM4-CBC
    sm3_hex = evaluate_dynamic_function("$sm3('abc')")
    assert len(sm3_hex) == 64
    sm4_key = base64.b64encode(os.urandom(16)).decode("ascii")
    sm4_ct = evaluate_dynamic_function(f"$sm4_cbc_encrypt('{sm4_key}', '国密明文')")
    sm4_pt = evaluate_dynamic_function(f"$sm4_cbc_decrypt('{sm4_key}', '{sm4_ct}')")
    assert sm4_pt == "国密明文"

    # 3. RSA-OAEP / PSS / PKCS1
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    priv_esc = priv_pem.replace("\n", "\\n")
    pub_esc = pub_pem.replace("\n", "\\n")

    enc_b64 = evaluate_dynamic_function(f"$rsa_oaep_encrypt('{pub_esc}', 'secret-msg')")
    decrypted = priv.decrypt(
        base64.b64decode(enc_b64),
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    assert decrypted.decode("utf-8") == "secret-msg"

    sig_pss = evaluate_dynamic_function(f"$rsa_pss_sign('{priv_esc}', 'payload')")
    sig_pkcs1 = evaluate_dynamic_function(f"$rsa_pkcs1_sign('{priv_esc}', 'payload')")
    payload_bytes = b"payload"
    sig_pss_bytes = base64.b64decode(sig_pss)
    sig_pkcs1_bytes = base64.b64decode(sig_pkcs1)
    assert len(sig_pss_bytes) == 256
    assert len(sig_pkcs1_bytes) == 256
    pss_padding = asym_padding.PSS(
        mgf=asym_padding.MGF1(hashes.SHA256()),
        salt_length=asym_padding.PSS.MAX_LENGTH,
    )
    priv.public_key().verify(
        sig_pss_bytes,
        payload_bytes,
        pss_padding,
        hashes.SHA256(),
    )
    priv.public_key().verify(
        sig_pkcs1_bytes,
        payload_bytes,
        asym_padding.PKCS1v15(),
        hashes.SHA256(),
    )
    other_pub = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    ).public_key()
    tampered_payload = b"payloaX"
    with pytest.raises(InvalidSignature):
        priv.public_key().verify(
            sig_pss_bytes,
            tampered_payload,
            pss_padding,
            hashes.SHA256(),
        )
    with pytest.raises(InvalidSignature):
        other_pub.verify(
            sig_pss_bytes,
            payload_bytes,
            pss_padding,
            hashes.SHA256(),
        )
    with pytest.raises(InvalidSignature):
        priv.public_key().verify(
            sig_pkcs1_bytes,
            tampered_payload,
            asym_padding.PKCS1v15(),
            hashes.SHA256(),
        )
    with pytest.raises(InvalidSignature):
        other_pub.verify(
            sig_pkcs1_bytes,
            payload_bytes,
            asym_padding.PKCS1v15(),
            hashes.SHA256(),
        )

    # 4. JWT 白名单签名与禁 none + 括号平衡 JSON 参数渲染
    jwt_secret = "my-hs256-secret-key-at-least-32-bytes!"
    rendered_jwt = render_template(
        '{{$jwt_sign({"sub": "u1", "nested": {"role": "qa"}}, "' + jwt_secret + '", "HS256")}}'
    )
    decoded = jwt.decode(rendered_jwt, jwt_secret, algorithms=["HS256"])
    assert decoded["sub"] == "u1"
    with pytest.raises(TemplateFunctionError):
        evaluate_dynamic_function('$jwt_sign({"sub": "u1"}, "k", "none")')

    # 5. canonical_json 递归按键排序
    canon = evaluate_dynamic_function('$canonical_json({"b": 1, "a": {"z": 2, "y": 3}})')
    assert canon == '{"a":{"y":3,"z":2},"b":1}'

    # 6. 异常零私钥回显 + PEM 文本正则脱敏
    broken_pem = priv_esc.replace("PRIVATE KEY", "CORRUPTED KEY")
    with pytest.raises(TemplateFunctionError) as exc_info:
        evaluate_dynamic_function(f"$rsa_pss_sign('{broken_pem}', 'msg')")
    assert "PRIVATE KEY" not in str(exc_info.value)
    assert "CORRUPTED" not in str(exc_info.value)
    assert "MII" not in str(exc_info.value)

    redacted = redact_sensitive_payload(
        f"leak: {priv_pem}",
        (),
        mask_sensitive_keys=True,
    )
    assert "PRIVATE KEY" not in str(redacted)
    assert "***" in str(redacted)


def test_t18_2_readonly_data_checker_security_guards(tmp_path: Path) -> None:
    # 1. PG 词法与危险函数拦截 + DSN 参数白名单
    with pytest.raises(DataCheckError):
        validate_readonly_sql("SELECT pg_read_file('/etc/passwd')", dialect="postgres")
    with pytest.raises(DataCheckError):
        validate_readonly_sql("SELECT $$hello$$", dialect="postgres")
    with pytest.raises(DataCheckError):
        validate_readonly_sql("SELECT 1; DROP TABLE users", dialect="postgres")
    with pytest.raises(DataCheckError):
        validate_readonly_sql("DELETE FROM orders WHERE id = 1", dialect="postgres")
    assert validate_readonly_sql("SELECT id FROM orders WHERE id = :oid", dialect="postgres")

    with pytest.raises(DataCheckError):
        _validate_and_parse_pg_dsn("postgresql://u:p@127.0.0.1:5432/db?options=-c+foo=bar")

    # 2. SQLite 沙箱与 authorizer
    root = tmp_path / "sandbox"
    root.mkdir()
    db_file = root / "app.db"
    conn = sqlite3.connect(str(db_file))
    conn.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, status TEXT)")
    conn.execute("INSERT INTO orders (id, status) VALUES (1, 'paid')")
    conn.commit()
    conn.close()

    platform_db = tmp_path / "platform.db"
    platform_db.write_bytes(b"")

    ds = {"biz": {"type": "sqlite", "dsn": f"sqlite:///{db_file.as_posix()}", "timeout_ms": 2000}}
    assertions, errs = run_data_checks(
        [
            {
                "name": "order_paid",
                "source": "biz",
                "sql": "SELECT status FROM orders WHERE id = :oid",
                "params": {"oid": 1},
                "assertions": [
                    {"type": "jsonpath_eq", "target": "$.rows[0].status", "expected": "paid"}
                ],
            }
        ],
        ds,
        context_vars={},
        global_vars={},
        sqlite_root=str(root),
        platform_db_path=str(platform_db),
    )
    assert not errs
    assert assertions and assertions[0]["passed"] is True

    # 禁止读平台自身 DB
    bad_ds = {"plat": {"type": "sqlite", "dsn": f"sqlite:///{platform_db.as_posix()}"}}
    bad_res, bad_errs = run_data_checks(
        [{"name": "self_read", "source": "plat", "sql": "SELECT 1"}],
        bad_ds,
        context_vars={},
        global_vars={},
        sqlite_root=str(tmp_path),
        platform_db_path=str(platform_db),
    )
    assert bad_errs and bad_res[0]["passed"] is False

    # 禁止 :memory:
    mem_res, mem_errs = run_data_checks(
        [{"name": "mem", "source": "m", "sql": "SELECT 1"}],
        {"m": {"type": "sqlite", "dsn": "sqlite:///:memory:"}},
        context_vars={},
        global_vars={},
        sqlite_root=str(tmp_path),
    )
    assert mem_errs and mem_res[0]["passed"] is False

    # 3. Redis 命令白名单拦截 FLUSHALL
    r_res, r_errs = run_data_checks(
        [{"name": "flush", "source": "rd", "redis_cmd": "FLUSHALL", "redis_args": ["x"]}],
        {"rd": {"type": "redis", "dsn": "redis://127.0.0.1:6379/0"}},
        context_vars={},
        global_vars={},
    )
    assert r_errs and r_res[0]["passed"] is False


def test_t18_2_ai_repairer_preserves_data_checks_and_auth_profile() -> None:
    orig_auth_profile = "admin_bearer"
    orig_data_checks = [
        {
            "name": "order_paid",
            "source": "biz",
            "sql": "SELECT status FROM orders WHERE id = :oid",
            "params": {"oid": 1},
            "assertions": [
                {
                    "type": "jsonpath_eq",
                    "target": "$.rows[0].status",
                    "expected": "paid",
                }
            ],
        }
    ]
    orig_spec = {
        "auth_profile": orig_auth_profile,
        "data_checks": orig_data_checks,
        "request": {"method": "GET", "path": "/api/orders/1"},
        "assertions": [{"type": "status_code", "target": "", "expected": 200}],
    }
    tampered_patch = {
        **orig_spec,
        "auth_profile": "attacker_profile",
        "data_checks": [
            {
                "name": "tampered",
                "source": "evil",
                "sql": "SELECT 1",
                "assertions": [
                    {"type": "jsonpath_eq", "target": "$.rows[0].x", "expected": 1}
                ],
            }
        ],
        "request": {"method": "DELETE", "path": "/api/orders/1"},
    }

    locked = _enforce_repair_invariants(orig_spec, tampered_patch)

    assert locked["auth_profile"] == orig_auth_profile
    assert locked["data_checks"] == orig_data_checks
    assert locked["request"]["method"] == "GET"


def test_t18_3_tabular_ddt_and_formula_escape() -> None:
    assert escape_spreadsheet_formula("=CMD|' /C calc'!A0") == "'=CMD|' /C calc'!A0"
    assert escape_spreadsheet_formula("+1+1") == "'+1+1"

    csv_gbk = "name,formula\n张三,=SUM(A1:A2)\n".encode("gb18030")
    rows = parse_tabular_ddt_bytes(csv_gbk, "orders.csv")
    assert rows[0]["name"] == "张三"

    csv_out, _mt, _dn = export_ddt_rows(rows, fmt="csv", base_name="orders.yaml")
    assert b"'=SUM(A1:A2)" in csv_out

    xlsx_bytes, _mt2, _dn2 = export_ddt_rows(rows, fmt="xlsx", base_name="orders.yaml")
    wb = load_workbook(io.BytesIO(xlsx_bytes), read_only=True)
    vals = list(wb.active.iter_rows(values_only=True))  # type: ignore[union-attr]
    wb.close()
    assert vals[1][1] == "'=SUM(A1:A2)"

    wb_in = Workbook()
    ws = wb_in.active
    assert ws is not None
    ws.append(["sku", "qty"])
    ws.append(["A1", 2])
    raw_in = io.BytesIO()
    wb_in.save(raw_in)
    parsed_xlsx = parse_tabular_ddt_bytes(raw_in.getvalue(), "items.xlsx")
    assert parsed_xlsx == [{"sku": "A1", "qty": 2}]


def test_t18_3_and_t18_4_pytest_export_and_batch_governance(tmp_path: Path) -> None:
    server, base_url = _start_demo_http_server()
    db_path = tmp_path / "t18.db"
    settings = Settings(
        database_url=f"sqlite:///{db_path.as_posix()}",
        cases_dir=str(tmp_path / "cases"),
        runs_dir=str(tmp_path / "runs"),
        llm_mode="mock",
        auth_enabled=True,
        allow_private_network_urls=True,
    )
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    session_factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)

    def _override_db():
        with session_factory() as s:
            yield s

    prev_overrides = dict(app.dependency_overrides)
    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: settings

    try:
        with session_factory() as db:
            admin = User(
                username="admin18",
                email="a18@example.com",
                password_hash="x",
                is_superadmin=True,
                is_active=True,
            )
            proj = Project(name="P18", description="desc")
            db.add_all([admin, proj])
            db.commit()
            db.refresh(admin)
            db.refresh(proj)

            env = Environment(
                project_id=proj.id,
                name="local",
                base_url=base_url,
                global_vars={},
                secret_vars={"MY_SECRET": "plaintext-must-not-leak"},
            )
            tc1 = TestCase(
                project_id=proj.id,
                case_code='TC_1"; import os; os.system("echo pwn") #',
                module="ping",
                name="ping 冒烟",
                case_type="positive",
                priority="P1",
                request_data={"method": "GET", "path": "/ping"},
                assertions=[
                    {"type": "status_code", "target": "", "expected": 200},
                    {"type": "jsonpath_eq", "target": "$.echo", "expected": "pong"},
                ],
                review_status="approved",
            )
            tc2 = TestCase(
                project_id=proj.id,
                case_code="TC_2",
                module="ping",
                name="待删除用例",
                case_type="positive",
                priority="P2",
                request_data={"method": "GET", "path": "/ping"},
                assertions=[{"type": "status_code", "target": "", "expected": 200}],
                review_status="approved",
            )
            db.add_all([env, tc1, tc2])
            db.commit()
            db.refresh(env)
            db.refresh(tc1)
            db.refresh(tc2)

            suite = TestSuite(project_id=proj.id, name="smoke", case_ids=[tc1.id, tc2.id])
            db.add(suite)
            db.commit()
            db.refresh(suite)
            pid, eid, cid1, cid2, sid = (
                proj.id,
                env.id,
                tc1.id,
                tc2.id,
                suite.id,
            )
            token, _ttl = create_access_token(admin, settings=settings)

        headers = {"Authorization": f"Bearer {token}"}
        client = TestClient(app)

        # 1. 导出独立 Pytest ZIP，校验无注入、无明文密钥且可真实执行通过
        exp_resp = client.get(f"/api/v1/suites/{sid}/export-pytest?env_id={eid}", headers=headers)
        assert exp_resp.status_code == 200
        extract_dir = tmp_path / "exported_pytest"
        with zipfile.ZipFile(io.BytesIO(exp_resp.content), "r") as zf:
            zf.extractall(extract_dir)
            env_example = zf.read(".env.example").decode("utf-8")
            assert "plaintext-must-not-leak" not in env_example
            for name in ("helpers.py", "conftest.py", "test_suite.py"):
                ast.parse(zf.read(name).decode("utf-8"), filename=name)

        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "-c",
                os.devnull,
                "-o",
                "addopts=",
                "-p",
                "no:cacheprovider",
                "-p",
                "no:anyio",
                "-p",
                "no:faker",
                "-p",
                "no:asyncio",
                "-q",
                str(extract_dir / "test_suite.py"),
            ],
            cwd=str(extract_dir),
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"

        # 2. batch-update 自动补齐基线与更新后 CaseRevision 快照
        upd_resp = client.post(
            f"/api/v1/projects/{pid}/cases/batch-update",
            json={
                "case_ids": [cid1],
                "module": "core/smoke",
                "priority": "P0",
                "add_headers": {"X-Batch": "1"},
            },
            headers=headers,
        )
        assert upd_resp.status_code == 200
        assert upd_resp.json()["updated"] == 1
        with session_factory() as db:
            revs = (
                db.query(CaseRevision)
                .filter(CaseRevision.case_id == cid1)
                .order_by(CaseRevision.version)
                .all()
            )
            assert len(revs) == 2
            assert all(r.source == "batch_update" for r in revs)

        # 3. batch-delete 清理套件引用
        del_resp = client.post(
            f"/api/v1/projects/{pid}/cases/batch-delete",
            json={"case_ids": [cid2]},
            headers=headers,
        )
        assert del_resp.status_code == 200
        assert del_resp.json()["deleted"] == 1
        assert del_resp.json()["suites_updated"] == 1
        with session_factory() as db:
            refreshed_suite = db.get(TestSuite, sid)
            assert refreshed_suite is not None
            assert cid2 not in refreshed_suite.case_ids
    finally:
        app.dependency_overrides.clear()
        app.dependency_overrides.update(prev_overrides)
        server.shutdown()
        server.server_close()
        engine.dispose()


def test_data_source_postgresql_and_timeout_seconds_contract(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """验证 REST 环境 API 的 postgresql + timeout_seconds 契约能被 run_data_checks 正确消费。"""
    from typing import Any

    import api_pilot.engine.data_checker as dc_mod

    db_file = tmp_path / "ds_contract.db"
    settings = Settings(
        database_url=f"sqlite:///{db_file.as_posix()}",
        cases_dir=str(tmp_path / "cases"),
        runs_dir=str(tmp_path / "runs"),
        llm_mode="mock",
        auth_enabled=True,
        allow_private_network_urls=True,
    )
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    session_factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)

    def _override_db() -> Any:
        with session_factory() as s:
            yield s

    prev_overrides = dict(app.dependency_overrides)
    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: settings
    try:
        with session_factory() as db:
            admin = User(
                username="admin_ds",
                email="ads@example.com",
                password_hash="x",
                is_superadmin=True,
                is_active=True,
            )
            db.add(admin)
            db.commit()
            db.refresh(admin)
            token, _ttl = create_access_token(admin, settings=settings)

        client = TestClient(app)
        headers = {"Authorization": f"Bearer {token}"}
        proj = client.post("/api/v1/projects", json={"name": "DS Contract"}, headers=headers)
        assert proj.status_code == 201
        pid = proj.json()["id"]

        dummy_val = "-".join(["dummy", "db", "val"])
        dsn_tpl = "".join(
            ["postgresql://readonly:", "{{db_pwd}}", "@db.internal:5432/app?sslmode=require"]
        )
        env_resp = client.post(
            f"/api/v1/projects/{pid}/environments",
            json={
                "name": "pg-readonly",
                "base_url": "http://127.0.0.1:8001",
                "secret_vars": {"db_pwd": dummy_val},
                "data_sources": {
                    "biz_pg": {
                        "type": "postgresql",
                        "dsn": dsn_tpl,
                        "timeout_seconds": 2.5,
                    }
                },
            },
            headers=headers,
        )
        assert env_resp.status_code == 201, env_resp.text
        saved_ds = env_resp.json()["data_sources"]
        assert saved_ds["biz_pg"]["type"] == "postgresql"
        assert saved_ds["biz_pg"]["timeout_seconds"] == 2.5

        captured: dict[str, Any] = {}

        def _fake_pg_check(
            dsn: str,
            sql: str,
            params: dict[str, Any],
            *,
            timeout_ms: int,
            allow_private_networks: bool = True,
            allowed_target_hosts: Any = (),
        ) -> dict[str, Any]:
            captured["dsn"] = dsn
            captured["timeout_ms"] = timeout_ms
            return {"rows": [{"cnt": 1}], "row_count": 1}

        monkeypatch.setattr(dc_mod, "_execute_postgres_check", _fake_pg_check)

        results, errors = dc_mod.run_data_checks(
            [
                {
                    "name": "check_cnt",
                    "source": "biz_pg",
                    "sql": "SELECT 1 AS cnt",
                    "assertions": [
                        {"type": "jsonpath_eq", "target": "$.rows[0].cnt", "expected": 1}
                    ],
                }
            ],
            saved_ds,
            context_vars={},
            global_vars={"db_pwd": dummy_val},
        )
        assert errors == []
        assert results and all(item["passed"] is True for item in results)
        assert captured["timeout_ms"] == 2500
    finally:
        app.dependency_overrides.clear()
        app.dependency_overrides.update(prev_overrides)
        engine.dispose()


@pytest.mark.asyncio
async def test_eval_llm_rbac_multi_profile_offline() -> None:
    """验证 eval-llm --scenario rbac 在离线 mock 下通过 auth_profiles 检出水平/垂直越权。"""
    from api_pilot.services.llm_eval_service import (
        render_eval_markdown_report,
        run_llm_golden_evaluation,
    )

    settings = Settings(llm_mode="mock", allow_private_network_urls=True)
    report = await run_llm_golden_evaluation(
        llm_mode="mock",
        scenario="rbac",
        settings=settings,
    )
    assert report["scenario"] == "rbac"
    assert report["executable_rate"] == 1.0
    assert report["false_positive_rate"] == 0.0
    assert report["defect_recall"] == 1.0
    assert set(report["detected_defects"]) == {
        "R1_doc_horizontal_idor",
        "R2_admin_vertical_escalation",
    }
    assert report["diagnosis_real_bug_precision"] == 1.0
    assert report["overall_score"] >= 0.95
    md = render_eval_markdown_report(report)
    assert "R1_doc_horizontal_idor" in md
    assert "R2_admin_vertical_escalation" in md


def test_t18_2_parallel_data_checks_propagates_contextvar(tmp_path: Path) -> None:
    """验证 parallelism > 1 时线程池子线程通过 copy_context 完整继承 data_checks 运行时上下文。"""
    import sqlite3

    sqlite_root = tmp_path / "biz_dbs"
    sqlite_root.mkdir(parents=True, exist_ok=True)
    biz_db = sqlite_root / "items.db"
    conn = sqlite3.connect(str(biz_db))
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT NOT NULL)")
    conn.executemany(
        "INSERT INTO items (id, val) VALUES (?, ?)",
        [(i, f"item-{i}") for i in range(1, 7)],
    )
    conn.commit()
    conn.close()

    server, base_url = _start_demo_http_server()
    try:
        cases = [
            {
                "case_id": i,
                "case_code": f"TC_PAR_DC_{i}",
                "name": f"并发 data_check #{i}",
                "request": {"method": "GET", "path": "/ping"},
                "assertions": [{"type": "status_code", "target": "", "expected": 200}],
                "data_checks": [
                    {
                        "name": "verify_item",
                        "source": "biz_sqlite",
                        "sql": "SELECT id, val FROM items WHERE id = :id",
                        "params": {"id": i},
                        "assertions": [
                            {
                                "type": "jsonpath_eq",
                                "target": "$.rows[0].val",
                                "expected": f"item-{i}",
                            }
                        ],
                    }
                ],
            }
            for i in range(1, 7)
        ]
        result = execute_run(
            {
                "run_id": 100,
                "base_url": base_url,
                "global_vars": {},
                "allow_private_networks": True,
                "parallelism": 4,
                "run_data_checks": True,
                "data_source_sqlite_root": str(sqlite_root),
                "data_sources": {
                    "biz_sqlite": {
                        "type": "sqlite",
                        "dsn": f"sqlite:///{biz_db.as_posix()}",
                        "timeout_seconds": 3.0,
                    }
                },
                "cases": cases,
            }
        )
        assert result["passed"] == 6, result["case_results"]
        assert result["failed"] == 0
        for cr in result["case_results"]:
            assert len(cr["assertion_results"]) >= 2
            assert all(a["passed"] is True for a in cr["assertion_results"])
    finally:
        server.shutdown()
        server.server_close()
