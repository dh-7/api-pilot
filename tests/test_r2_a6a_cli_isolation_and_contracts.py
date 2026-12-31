"""R2-A6a 回归：CLI 执行隔离、统一退出码、trigger 安全边界与密钥轮转防暴露。"""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

import api_pilot.cli.common as cli_common
import api_pilot.services.llm_eval_service as eval_service
from api_pilot.cli import EXIT_CONFIG_ERROR, EXIT_SUCCESS, main as cli_main
from api_pilot.cli.run_cmd import MAX_TRIGGER_RESPONSE_BYTES


class _FakeHttpResponse:
    def __init__(self, status_code: int, payload: Any, *, text: str | None = None) -> None:
        self.status_code = status_code
        self._payload = payload
        self.text = text if text is not None else json.dumps(payload)

    def json(self) -> Any:
        return self._payload


class _FakeTriggerClient:
    """仅暴露 post/get 的轻量化 httpx.Client 替身，验证 trust_env/follow_redirects。"""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self.args = args
        self.kwargs = kwargs
        self.post_calls: list[dict[str, Any]] = []
        self.get_urls: list[str] = []

    def __enter__(self) -> _FakeTriggerClient:
        return self

    def __exit__(self, *_args: Any) -> None:
        return None

    def post(self, url: str, **kwargs: Any) -> _FakeHttpResponse:
        self.post_calls.append({"url": url, **kwargs})
        return _FakeHttpResponse(202, {"run_id": 5})

    def get(self, url: str, **kwargs: Any) -> _FakeHttpResponse:
        self.get_urls.append(url)
        if url.endswith("/report/junit"):
            return _FakeHttpResponse(200, {"ok": True}, text="<testsuite/>")
        return _FakeHttpResponse(
            200,
            {"status": "completed", "passed": 1, "total": 1, "failed": 0},
        )


# ---------------------------------------------------------------------------
# FINAL-P1-38：CLI 默认隔离子进程 + eval-llm 隔离子进程与靶场主机白名单
# ---------------------------------------------------------------------------


def test_final_p1_38_cli_default_execution_uses_isolated_subprocess(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """未传 --timeout 时也必须走 run_isolated_executor，严禁进程内 execute_run。"""
    captured: dict[str, Any] = {}

    def _forbidden_inprocess(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise AssertionError("execute_run must not be called in the main process")

    async def _fake_isolated(
        payload: dict[str, Any],
        *,
        timeout_seconds: float = 60.0,
        settings: Any = None,
    ) -> dict[str, Any]:
        captured["payload"] = payload
        captured["timeout_seconds"] = timeout_seconds
        captured["settings"] = settings
        return {
            "total": 0,
            "passed": 0,
            "failed": 0,
            "skipped": 0,
            "duration_ms": 1,
            "case_results": [],
        }

    monkeypatch.setattr(cli_common, "execute_run", _forbidden_inprocess)
    monkeypatch.setattr(cli_common, "run_isolated_executor", _fake_isolated)
    result = cli_common._execute_run_with_timeout(
        {"run_id": 7, "base_url": "http://127.0.0.1:9", "cases": []}
    )
    assert result["total"] == 0
    assert captured["payload"]["run_id"] == 7
    assert float(captured["timeout_seconds"]) > 0


@pytest.mark.asyncio
async def test_final_p1_38_cli_isolated_execution_inside_running_loop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CLI 在已运行事件循环的异步测试中被调用时仍可完成隔离子进程执行。"""

    async def _fake_isolated(
        payload: dict[str, Any],
        *,
        timeout_seconds: float = 60.0,
        settings: Any = None,
    ) -> dict[str, Any]:
        return {
            "total": len(payload.get("cases") or []),
            "passed": 0,
            "failed": 0,
            "skipped": 0,
            "duration_ms": 1,
            "case_results": [],
        }

    monkeypatch.setattr(cli_common, "run_isolated_executor", _fake_isolated)
    result = cli_common._execute_run_with_timeout({"cases": [{"case_id": 1}]})
    assert result["total"] == 1


@pytest.mark.asyncio
async def test_final_p1_38_eval_llm_uses_isolated_executor_and_locks_local_hosts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """eval-llm 载荷必须收敛为仅允许本地评测靶场主机并经隔离子进程执行。"""
    captured: dict[str, Any] = {}

    async def _fake_isolated(
        payload: dict[str, Any],
        *,
        timeout_seconds: float = 60.0,
        settings: Any = None,
    ) -> dict[str, Any]:
        captured["payload"] = payload
        captured["timeout_seconds"] = timeout_seconds
        captured["settings"] = settings
        return {"total": 0, "passed": 0, "failed": 0, "skipped": 0, "case_results": []}

    def _forbidden_inprocess(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise AssertionError("eval-llm must not call execute_run in-process")

    monkeypatch.setattr(eval_service, "run_isolated_executor", _fake_isolated)
    monkeypatch.setattr(eval_service, "execute_run", _forbidden_inprocess)
    payload = eval_service._build_eval_execution_payload(
        run_id=1,
        base_url="http://127.0.0.1:18080",
        global_vars={"tenant": "eval"},
        auth_payload={"auth_config": {"type": "http_login"}},
        cases=[],
    )
    assert payload["allowed_target_hosts"] == ["127.0.0.1", "localhost"]
    assert payload["allow_private_network_urls"] is False
    assert payload["run_id"] == 1
    assert payload["auth_config"] == {"type": "http_login"}

    result = await eval_service._run_eval_executor(payload, settings=None)
    assert result["case_results"] == []
    assert captured["payload"] == payload
    assert float(captured["timeout_seconds"]) > 0


# ---------------------------------------------------------------------------
# FINAL-P1-101：CLI 统一异常兜底与 0/1/2/3 退出码契约
# ---------------------------------------------------------------------------


def test_final_p1_101_corrupt_archive_returns_config_error_without_traceback(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    bad_archive = tmp_path / "broken.tar.gz"
    bad_archive.write_bytes(b"not a valid tar.gz archive")
    rc = cli_main(
        [
            "restore-backup",
            str(bad_archive),
            "--database-url",
            f"sqlite:///{(tmp_path / 'restore_out.db').as_posix()}",
            "--dry-run",
        ]
    )
    captured = capsys.readouterr()
    assert rc == EXIT_CONFIG_ERROR
    assert "Error:" in captured.err
    assert "Traceback" not in captured.err


def test_final_p1_101_invalid_database_url_returns_config_error(
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = cli_main(
        [
            "run",
            "--suite-id",
            "1",
            "--env-id",
            "1",
            "--database-url",
            "nosuchdriver://localhost/db",
        ]
    )
    captured = capsys.readouterr()
    assert rc == EXIT_CONFIG_ERROR
    assert "Error:" in captured.err
    assert "Traceback" not in captured.err


def test_final_p1_101_trigger_invalid_json_returns_config_error(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    class _BadJsonClient(_FakeTriggerClient):
        def post(self, url: str, **kwargs: Any) -> Any:
            def _raise_decode() -> Any:
                raise json.JSONDecodeError("Expecting value", "not-json", 0)

            return SimpleNamespace(status_code=200, text="not-json", json=_raise_decode)

    monkeypatch.setattr(httpx, "Client", _BadJsonClient)
    rc = cli_main(
        [
            "trigger",
            "--server",
            "http://127.0.0.1:8000",
            "--suite-id",
            "1",
            "--env-id",
            "1",
            "--timeout",
            "1",
        ]
    )
    captured = capsys.readouterr()
    assert rc == EXIT_CONFIG_ERROR
    assert "Expecting value" in captured.err
    assert "Traceback" not in captured.err


def test_final_p1_101_report_write_oserror_returns_config_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(httpx, "Client", _FakeTriggerClient)
    unwritable_target = tmp_path / "report_dir"
    unwritable_target.mkdir()
    rc = cli_main(
        [
            "trigger",
            "--server",
            "http://127.0.0.1:8000",
            "--suite-id",
            "1",
            "--env-id",
            "1",
            "--timeout",
            "2",
            "--junit-out",
            str(unwritable_target),
        ]
    )
    captured = capsys.readouterr()
    assert rc == EXIT_CONFIG_ERROR
    assert "Error:" in captured.err
    assert "Traceback" not in captured.err


# ---------------------------------------------------------------------------
# FINAL-P2-035：trigger 复用 URL 校验、trust_env=False 与有界响应体
# ---------------------------------------------------------------------------


def test_final_p2_035_trigger_validates_server_and_hardens_client(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    created: list[_FakeTriggerClient] = []

    def _factory(*args: Any, **kwargs: Any) -> _FakeTriggerClient:
        client = _FakeTriggerClient(*args, **kwargs)
        created.append(client)
        return client

    monkeypatch.setattr(httpx, "Client", _factory)
    rc = cli_main(
        [
            "trigger",
            "--server",
            "http://127.0.0.1:8000/",
            "--suite-id",
            "1",
            "--env-id",
            "1",
            "--timeout",
            "2",
            "--api-token",
            "ap_live_test_token_123456",
        ]
    )
    assert rc == EXIT_SUCCESS
    assert len(created) == 1
    assert created[0].kwargs["timeout"] == 30.0
    assert created[0].kwargs["trust_env"] is False
    assert created[0].kwargs["follow_redirects"] is False
    assert (
        created[0].post_calls[0]["url"] == "http://127.0.0.1:8000/api/v1/webhooks/trigger"
    )
    capsys.readouterr()

    for bad_server in (
        "ftp://example.com",
        "http://user:pass@example.com",
        "http://169.254.169.254",
    ):
        rc_bad = cli_main(
            [
                "trigger",
                "--server",
                bad_server,
                "--suite-id",
                "1",
                "--env-id",
                "1",
                "--timeout",
                "1",
            ]
        )
        assert rc_bad == EXIT_CONFIG_ERROR
    captured = capsys.readouterr()
    assert "Traceback" not in captured.err


def test_final_p2_035_trigger_blocks_oversize_and_redacts_token(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    secret_token = "ap_live_super_secret_token_123456"

    class _HugeClient(_FakeTriggerClient):
        def post(self, url: str, **kwargs: Any) -> Any:
            return SimpleNamespace(
                status_code=200,
                text="x" * (MAX_TRIGGER_RESPONSE_BYTES + 16),
            )

    monkeypatch.setattr(httpx, "Client", _HugeClient)
    rc = cli_main(
        [
            "trigger",
            "--server",
            "http://127.0.0.1:8000",
            "--suite-id",
            "1",
            "--env-id",
            "1",
            "--timeout",
            "1",
            "--api-token",
            secret_token,
        ]
    )
    captured = capsys.readouterr()
    assert rc == EXIT_CONFIG_ERROR
    assert "maximum allowed size" in captured.err
    assert secret_token not in captured.err

    class _ErrorBodyClient(_FakeTriggerClient):
        def post(self, url: str, **kwargs: Any) -> Any:
            return SimpleNamespace(
                status_code=500,
                text=f"Authorization: Bearer {secret_token} token={secret_token}",
            )

    monkeypatch.setattr(httpx, "Client", _ErrorBodyClient)
    rc_err = cli_main(
        [
            "trigger",
            "--server",
            "http://127.0.0.1:8000",
            "--suite-id",
            "1",
            "--env-id",
            "1",
            "--timeout",
            "1",
            "--api-token",
            secret_token,
        ]
    )
    captured_err = capsys.readouterr()
    assert rc_err == EXIT_CONFIG_ERROR
    assert "Trigger failed (500)" in captured_err.err
    assert secret_token not in captured_err.err


# ---------------------------------------------------------------------------
# FINAL-P2-037：rotate-key 支持环境变量 / stdin 且不回显明文密钥
# ---------------------------------------------------------------------------


def test_final_p2_037_rotate_key_env_stdin_argv_and_no_secret_echo(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db_url = f"sqlite:///{(tmp_path / 'rotate_keys.db').as_posix()}"
    old_key = "old-" + "a" * 40
    new_key = "new-" + "b" * 40
    monkeypatch.delenv("APIPILOT_OLD_ENCRYPTION_KEY", raising=False)
    monkeypatch.delenv("APIPILOT_NEW_ENCRYPTION_KEY", raising=False)

    # 1) 环境变量方式
    monkeypatch.setenv("APIPILOT_OLD_ENCRYPTION_KEY", old_key)
    monkeypatch.setenv("APIPILOT_NEW_ENCRYPTION_KEY", new_key)
    rc_env = cli_main(["rotate-key", "--database-url", db_url])
    assert rc_env == EXIT_SUCCESS
    out_env = json.loads(capsys.readouterr().out)
    assert out_env["rotated"] is True

    # 2) stdin 两行方式
    monkeypatch.delenv("APIPILOT_OLD_ENCRYPTION_KEY", raising=False)
    monkeypatch.delenv("APIPILOT_NEW_ENCRYPTION_KEY", raising=False)
    monkeypatch.setattr(sys, "stdin", io.StringIO(f"{old_key}\n{new_key}\n"))
    rc_stdin = cli_main(["rotate-key", "--stdin", "--database-url", db_url])
    assert rc_stdin == EXIT_SUCCESS
    assert json.loads(capsys.readouterr().out)["rotated"] is True

    # 3) argv 向后兼容并打印不含密钥的安全提示
    rc_argv = cli_main(
        [
            "rotate-key",
            "--old-key",
            old_key,
            "--new-key",
            new_key,
            "--database-url",
            db_url,
        ]
    )
    captured_argv = capsys.readouterr()
    assert rc_argv == EXIT_SUCCESS
    assert old_key not in captured_argv.err
    assert new_key not in captured_argv.err
    assert "Security notice" in captured_argv.err
    assert "stdin" in captured_argv.err

    # 4) 缺失密钥返回配置错误且不打印 traceback
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    rc_missing = cli_main(["rotate-key", "--database-url", db_url])
    captured_missing = capsys.readouterr()
    assert rc_missing == EXIT_CONFIG_ERROR
    assert "Traceback" not in captured_missing.err

    # 5) 轮转失败时错误输出不回显明文密钥
    short_secret = "short-secret-key-123"
    rc_fail = cli_main(
        [
            "rotate-key",
            "--old-key",
            old_key,
            "--new-key",
            short_secret,
            "--database-url",
            db_url,
        ]
    )
    captured_fail = capsys.readouterr()
    assert rc_fail == EXIT_CONFIG_ERROR
    assert old_key not in captured_fail.err
    assert short_secret not in captured_fail.err
    assert "Traceback" not in captured_fail.err
