"""CLI 公共退出码、参数解析、隔离子进程执行与报告落盘辅助函数。"""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from api_pilot.core.config import get_settings
from api_pilot.core.sec.redact import redact_inline_secret_text
from api_pilot.engine.test_executor import execute_run  # noqa: F401  # 兼容既有 monkeypatch 探测
from api_pilot.services.isolated_executor import run_isolated_executor
from api_pilot.services.report_exporter import (
    export_run_html_report,
    export_run_junit_xml,
)
from api_pilot.services.runner.subprocess_exec import (
    _build_subprocess_env,
    resolve_subprocess_cwd,
    resolve_subprocess_rlimit_kwargs,
)

# 统一退出码规范：0 全通过 | 1 用例失败/异常 | 2 参数/配置/文件错误 | 3 超时/中止
EXIT_SUCCESS = 0
EXIT_TEST_FAILED = 1
EXIT_CONFIG_ERROR = 2
EXIT_TIMEOUT_OR_CANCELLED = 3


_DEFAULT_ISOLATED_TIMEOUT_SECONDS = 3600.0


class RunTimeoutError(TimeoutError):
    """CLI 本地执行超过 --timeout 时限。"""


def _format_cli_error(
    error: BaseException | str,
    *,
    secrets: tuple[str, ...] = (),
    max_chars: int = 400,
) -> str:
    """将 CLI 异常转为简洁单行脱敏文本，避免泄露 traceback 与明文凭据。"""
    if isinstance(error, BaseException):
        raw = str(error) or type(error).__name__
    else:
        raw = error or "unknown error"
    cleaned = raw
    for secret in secrets:
        if secret:
            cleaned = cleaned.replace(secret, "***")
    cleaned = redact_inline_secret_text(cleaned)
    single_line = " ".join(cleaned.split())
    if len(single_line) > max_chars:
        single_line = single_line[: max_chars - 3] + "..."
    return single_line


def _run_isolated_sync(payload: dict[str, Any]) -> dict[str, Any]:
    """同步调用异步隔离执行器，兼容当前线程已存在运行中事件循环的场景。"""

    async def _runner() -> dict[str, Any]:
        return await run_isolated_executor(
            payload,
            timeout_seconds=_DEFAULT_ISOLATED_TIMEOUT_SECONDS,
        )

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(_runner())

    def _run_in_new_loop() -> dict[str, Any]:
        return asyncio.run(_runner())

    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(_run_in_new_loop).result()


def _parse_cli_vars(raw_vars: list[str] | None) -> dict[str, Any]:
    """解析重复的 --var key=value 参数，非法格式抛出 ValueError（退出码 2）。"""
    overrides: dict[str, Any] = {}
    if not raw_vars:
        return overrides
    for entry in raw_vars:
        if "=" not in entry:
            raise ValueError(f"Invalid --var entry {entry!r}; expected 'key=value'")
        key, val = entry.split("=", 1)
        clean_key = key.strip()
        if not clean_key:
            raise ValueError(f"Invalid --var entry {entry!r}; variable name cannot be empty")
        overrides[clean_key] = val
    return overrides


def _execute_run_with_timeout(
    payload: dict[str, Any],
    *,
    timeout_seconds: float | None = None,
) -> dict[str, Any]:
    """执行测试套件；默认与显式 --timeout 均在隔离子进程中运行，严禁主进程内执行。"""
    if timeout_seconds is None:
        return _run_isolated_sync(payload)
    if timeout_seconds <= 0:
        raise ValueError("--timeout must be greater than 0")

    with tempfile.TemporaryDirectory(prefix="apipilot_cli_run_") as tmp_dir:
        out_path = Path(tmp_dir) / "output.json"
        stdin_payload = json.dumps(payload, ensure_ascii=False)
        rlimit_kw = resolve_subprocess_rlimit_kwargs(
            get_settings(),
            timeout_seconds=timeout_seconds,
        )
        proc_env = _build_subprocess_env(None, out_path, use_stdin=True, **rlimit_kw)
        try:
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "api_pilot.engine.test_executor",
                    "-",
                    str(out_path),
                ],
                cwd=resolve_subprocess_cwd(Path(tmp_dir)),
                input=stdin_payload,
                env=proc_env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise RunTimeoutError(
                f"Execution timed out after {timeout_seconds}s"
            ) from exc

        if proc.returncode != 0 or not out_path.is_file():
            err_tail = (proc.stderr or proc.stdout or "").strip()[-400:]
            raise RuntimeError(
                f"Executor subprocess failed (code={proc.returncode}): {err_tail}"
            )
        loaded = json.loads(out_path.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            raise RuntimeError("Executor subprocess produced invalid result JSON")
        return loaded


def _write_text_file(path_str: str, content: str) -> None:
    target = Path(path_str)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


def _write_optional_outputs(
    *,
    summary: dict[str, Any],
    case_results: list[dict[str, Any]],
    junit_out: str | None,
    html_out: str | None,
    json_out: str | None,
) -> None:
    if junit_out:
        _write_text_file(junit_out, export_run_junit_xml(summary, case_results))
    if html_out:
        _write_text_file(html_out, export_run_html_report(summary, case_results))
    if json_out:
        _write_text_file(
            json_out,
            json.dumps({**summary, "case_results": case_results}, ensure_ascii=False, indent=2),
        )
