"""隔离 Pytest 子进程环境变量构造、进程树强杀与超时预算计算。"""

from __future__ import annotations

import asyncio
import logging
import math
import os
import signal
import subprocess
import tempfile
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypedDict

SRC_ROOT = Path(__file__).resolve().parent.parent.parent
PROJECT_ROOT = SRC_ROOT.parent
_REPO_ROOT = Path(__file__).resolve().parents[4]


def resolve_subprocess_cwd(fallback_dir: Path | None = None) -> str:
    """源码仓库模式返回 src/；发行 Wheel 安装至 site-packages 时回退至安全可读写目录。"""
    if (_REPO_ROOT / "pyproject.toml").is_file() and PROJECT_ROOT.is_dir():
        return str(PROJECT_ROOT)
    if fallback_dir is not None and fallback_dir.is_dir():
        return str(fallback_dir)
    return tempfile.gettempdir()

_SUBPROCESS_TIMEOUT_SECONDS = 120.0
logger = logging.getLogger(__name__)


_SUBPROCESS_ENV_ALLOWLIST = frozenset(
    {
        "PATH",
        "SYSTEMROOT",
        "SYSTEMDRIVE",
        "COMSPEC",
        "PATHEXT",
        "WINDIR",
        "TEMP",
        "TMP",
        "TMPDIR",
        "HOME",
        "USERPROFILE",
        "HOMEDRIVE",
        "HOMEPATH",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "PYTHONUTF8",
        "PYTHONIOENCODING",
        "PYTHONDONTWRITEBYTECODE",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "VIRTUAL_ENV",
        "UV_CACHE_DIR",
    }
)


def _consume_future_exception(future: asyncio.Future[Any]) -> None:
    """消费后台终止 Future 异常，避免未取回异常触发事件循环告警。"""
    if not future.cancelled():
        with suppress(Exception):
            future.exception()


def _is_loop_closed(loop: asyncio.AbstractEventLoop) -> bool:
    is_closed = getattr(loop, "is_closed", None)
    return bool(is_closed()) if callable(is_closed) else False


@dataclass(slots=True)
class _ActiveRunHandle:
    """In-memory handle used to terminate an active suite subprocess on cancellation."""

    run_id: int
    cancel_requested: bool = False
    shutdown_requested: bool = False
    async_proc: asyncio.subprocess.Process | None = None
    sync_proc: subprocess.Popen[str] | None = None
    task: asyncio.Task[None] | None = None
    loop: asyncio.AbstractEventLoop | None = None

    def __post_init__(self) -> None:
        if self.loop is None:
            with suppress(RuntimeError):
                self.loop = asyncio.get_running_loop()

    def bind_task(self, task: asyncio.Task[None]) -> None:
        """绑定所属任务并记录事件循环，供跨线程安全投递取消。"""
        self.task = task
        with suppress(RuntimeError):
            self.loop = asyncio.get_running_loop()
        if self.loop is None:
            with suppress(Exception):
                self.loop = task.get_loop()

    def _terminate_procs_now(
        self,
        *,
        on_loop: bool,
        loop: asyncio.AbstractEventLoop | None,
    ) -> None:
        procs = [proc for proc in (self.async_proc, self.sync_proc) if proc is not None]
        if not procs:
            return
        if os.name == "nt" and on_loop and loop is not None and not _is_loop_closed(loop):
            executor_fn = getattr(loop, "run_in_executor", None)
            if callable(executor_fn):
                for proc in procs:
                    with suppress(RuntimeError):
                        future = executor_fn(None, _terminate_subprocess_tree, proc)
                        future.add_done_callback(_consume_future_exception)
                return
        for proc in procs:
            with suppress(Exception):
                _terminate_subprocess_tree(proc)

    def _cancel_task_if_idle(self) -> None:
        if (
            self.task is not None
            and not self.task.done()
            and self.async_proc is None
            and self.sync_proc is None
        ):
            with suppress(RuntimeError):
                self.task.cancel()

    def _dispatch_on_loop(self, loop: asyncio.AbstractEventLoop | None = None) -> None:
        target_loop = loop or self.loop
        self._terminate_procs_now(on_loop=True, loop=target_loop)
        self._cancel_task_if_idle()

    def _request_stop(self, *, cancel: bool) -> None:
        if cancel:
            self.cancel_requested = True
        else:
            self.shutdown_requested = True
        try:
            running_loop: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None
        target_loop = self.loop
        if target_loop is None and self.task is not None:
            with suppress(Exception):
                target_loop = self.task.get_loop()
            if target_loop is not None:
                self.loop = target_loop
        if target_loop is not None and running_loop is target_loop:
            self._dispatch_on_loop(target_loop)
            return
        if target_loop is not None and not _is_loop_closed(target_loop):
            with suppress(RuntimeError):
                target_loop.call_soon_threadsafe(self._dispatch_on_loop, target_loop)
                return
        self._terminate_procs_now(on_loop=False, loop=target_loop)
        self._cancel_task_if_idle()

    def request_cancel(self) -> None:
        self._request_stop(cancel=True)

    def request_shutdown(self) -> None:
        self._request_stop(cancel=False)


def _subprocess_group_kwargs() -> dict[str, Any]:
    """Return platform-specific Popen/create_subprocess_exec kwargs for isolated process groups."""
    if os.name == "nt":
        creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        return {"creationflags": creationflags} if creationflags else {}
    return {"start_new_session": True}


def _terminate_subprocess_tree(
    proc: asyncio.subprocess.Process | subprocess.Popen[str] | None,
) -> None:
    """Terminate a subprocess and its process group cleanly across POSIX and Windows."""
    if proc is None:
        return
    pid = getattr(proc, "pid", None)
    is_running = (
        getattr(proc, "returncode", None) is None
        if isinstance(proc, asyncio.subprocess.Process)
        else proc.poll() is None
    )
    if not is_running:
        return
    killpg_fn = getattr(os, "killpg", None)
    sigkill_val = getattr(signal, "SIGKILL", None)
    if (
        os.name != "nt"
        and callable(killpg_fn)
        and isinstance(sigkill_val, int)
        and isinstance(pid, int)
        and pid > 0
    ):
        with suppress(ProcessLookupError, PermissionError, OSError):
            killpg_fn(pid, sigkill_val)
            return
    if os.name == "nt" and isinstance(pid, int) and pid > 0:
        # Windows 上 proc.kill() 仅杀父进程，优先通过 taskkill /T /F 清理整棵进程树防孙进程残留
        with suppress(OSError, subprocess.SubprocessError):
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5.0,
                check=False,
            )
    with suppress(ProcessLookupError, OSError):
        proc.kill()

class SubprocessRlimitKwargs(TypedDict):
    """子进程 POSIX RLIMIT 环境变量关键字参数类型。"""

    cpu_seconds: int | None
    max_memory_mb: int | None
    max_nofile: int | None


def resolve_subprocess_rlimit_kwargs(
    settings: Any | None,
    *,
    timeout_seconds: float,
) -> SubprocessRlimitKwargs:
    """根据配置与超时预算计算子进程 POSIX 资源软上限环境变量参数。"""
    cfg_cpu = int(getattr(settings, "subprocess_cpu_limit_seconds", 0) or 0)
    cfg_mem_mb = int(getattr(settings, "subprocess_max_memory_mb", 0) or 0)
    cfg_nofile = int(getattr(settings, "subprocess_max_nofile", 0) or 0)
    cpu_seconds = cfg_cpu if cfg_cpu > 0 else max(60, int(math.ceil(timeout_seconds)) + 30)
    # 仅在显式配置 >= 256MB 时才限制虚拟地址空间，避免 64 位 Linux 下正常进程被误杀
    max_memory_mb = cfg_mem_mb if cfg_mem_mb >= 256 else None
    max_nofile = cfg_nofile if cfg_nofile > 0 else None
    return {
        "cpu_seconds": cpu_seconds,
        "max_memory_mb": max_memory_mb,
        "max_nofile": max_nofile,
    }


def _build_subprocess_env(
    input_path: Path | None,
    output_path: Path,
    *,
    use_stdin: bool = False,
    stream_path: Path | None = None,
    cpu_seconds: int | None = None,
    max_memory_mb: int | None = None,
    max_nofile: int | None = None,
) -> dict[str, str]:
    """仅透传白名单必需系统环境变量，杜绝主进程密钥与代理配置泄露给 Pytest 子进程。"""
    proc_env: dict[str, str] = {}
    for key, value in os.environ.items():
        if key.upper() in _SUBPROCESS_ENV_ALLOWLIST:
            proc_env[key] = value
    if use_stdin:
        proc_env["APIPILOT_RUN_INPUT"] = "-"
    elif input_path is not None:
        proc_env["APIPILOT_RUN_INPUT"] = str(input_path.resolve())
    proc_env["APIPILOT_RUN_OUTPUT"] = str(output_path.resolve())
    proc_env.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    # 抑制 64 位多核 Linux glibc malloc arena 虚拟地址空间膨胀，防止子进程高并发压测误触内存上限
    proc_env.setdefault("MALLOC_ARENA_MAX", "2")
    if stream_path is not None:
        proc_env["APIPILOT_RUN_STREAM"] = str(stream_path.resolve())
    if cpu_seconds is not None and cpu_seconds > 0:
        proc_env["APIPILOT_SUBPROCESS_CPU_SECONDS"] = str(int(cpu_seconds))
    if max_memory_mb is not None and max_memory_mb > 0:
        proc_env["APIPILOT_SUBPROCESS_MAX_MEMORY_MB"] = str(int(max_memory_mb))
    if max_nofile is not None and max_nofile > 0:
        proc_env["APIPILOT_SUBPROCESS_MAX_NOFILE"] = str(int(max_nofile))

    existing_pythonpath = os.environ.get("PYTHONPATH", "")
    # 仅源码模式注入 src/（PROJECT_ROOT）；Wheel 态禁止将 api_pilot/ 暴露为顶级模块
    if (_REPO_ROOT / "pyproject.toml").is_file() and PROJECT_ROOT.is_dir():
        src_str = str(PROJECT_ROOT)
        if existing_pythonpath:
            parts = existing_pythonpath.split(os.pathsep)
            if src_str not in parts:
                proc_env["PYTHONPATH"] = f"{src_str}{os.pathsep}{existing_pythonpath}"
            else:
                proc_env["PYTHONPATH"] = existing_pythonpath
        else:
            proc_env["PYTHONPATH"] = src_str
    elif existing_pythonpath:
        proc_env["PYTHONPATH"] = existing_pythonpath

    return proc_env


def _close_async_subprocess_transport(
    proc: asyncio.subprocess.Process | None,
) -> None:
    """显式关闭异步子进程底层管道传输句柄，防止 Windows ProactorEventLoop 泄漏告警。"""
    if proc is None:
        return
    transport = getattr(proc, "_transport", None)
    if transport is not None:
        try:
            transport.close()
        except Exception:
            pass


def _run_pytest_subprocess_sync(
    cmd: list[str],
    proc_env: dict[str, str],
    handle: _ActiveRunHandle,
    timeout_seconds: float,
    *,
    stdin_text: str | None = None,
) -> tuple[int, str, str]:
    """Run Pytest in an interruptible Popen subprocess (SelectorEventLoop fallback)."""
    proc = subprocess.Popen(
        cmd,
        cwd=resolve_subprocess_cwd(),
        env=proc_env,
        stdin=subprocess.PIPE if stdin_text is not None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        **_subprocess_group_kwargs(),
    )
    handle.sync_proc = proc
    if handle.cancel_requested:
        handle.request_cancel()
    elif handle.shutdown_requested:
        handle.request_shutdown()

    try:
        stdout_text, stderr_text = proc.communicate(input=stdin_text, timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        _terminate_subprocess_tree(proc)
        with suppress(Exception):
            proc.communicate(timeout=2.0)
        raise
    finally:
        handle.sync_proc = None
    return proc.returncode, stdout_text, stderr_text


def _positive_ms_to_seconds(value: Any, *, default: float) -> float:
    """将正整数毫秒配置转为秒，非法或非正值回退默认值。"""
    if isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0:
        return float(value) / 1000.0
    return default


def _compute_subprocess_timeout(
    execution_cases: list[dict[str, Any]],
    *,
    max_timeout_seconds: int = 7200,
) -> float:
    """Compute a generous subprocess timeout considering repeat, load_profile, and DDT rows."""
    total_case_timeout_s = 0.0
    for item in execution_cases:
        req = item.get("request")
        req_dict = req if isinstance(req, dict) else {}
        single_req_s = _positive_ms_to_seconds(req_dict.get("timeout_ms"), default=30.0)
        if str(req_dict.get("stream_mode") or "").strip().lower() == "sse":
            stream_timeout_s = _positive_ms_to_seconds(
                req_dict.get("stream_timeout_ms"),
                default=max(single_req_s, 30.0),
            )
            single_req_s = max(single_req_s, stream_timeout_s)
        ws_cfg = req_dict.get("websocket")
        if isinstance(ws_cfg, dict):
            connect_timeout_s = _positive_ms_to_seconds(
                ws_cfg.get("connect_timeout_ms"),
                default=5.0,
            )
            ws_total_s = connect_timeout_s
            raw_steps = ws_cfg.get("steps")
            if isinstance(raw_steps, list):
                for step in raw_steps:
                    if not isinstance(step, dict):
                        continue
                    action = str(step.get("action") or "").strip()
                    if action == "wait_ms":
                        raw_wait = step.get("data")
                        if (
                            isinstance(raw_wait, (int, float))
                            and not isinstance(raw_wait, bool)
                            and raw_wait > 0
                        ):
                            ws_total_s += float(raw_wait) / 1000.0
                    elif action == "recv" or action.startswith("send_"):
                        ws_total_s += _positive_ms_to_seconds(
                            step.get("timeout_ms"),
                            default=connect_timeout_s,
                        )
            single_req_s = max(single_req_s, ws_total_s)
        repeat = (
            max(1, int(req_dict.get("repeat", 1)))
            if isinstance(req_dict.get("repeat"), int)
            and not isinstance(req_dict.get("repeat"), bool)
            else 1
        )
        per_exec_s = single_req_s * repeat
        retry_cfg = req_dict.get("retry")
        if isinstance(retry_cfg, dict) and int(retry_cfg.get("max_retries") or 0) > 0:
            retries = min(5, int(retry_cfg.get("max_retries", 0)))
            backoff_s = float(retry_cfg.get("backoff_ms", 200)) / 1000.0
            raw_mult = retry_cfg.get("backoff_multiplier", 2.0)
            try:
                multiplier = float(raw_mult)
            except (TypeError, ValueError):
                multiplier = 2.0
            if not math.isfinite(multiplier):
                multiplier = 2.0
            multiplier = max(1.0, min(5.0, multiplier))
            retry_wait_s = sum(
                backoff_s * (multiplier**attempt) for attempt in range(retries)
            )
            per_exec_s = per_exec_s * (retries + 1) + retry_wait_s
        poll_cfg = req_dict.get("poll_until")
        if isinstance(poll_cfg, dict) and poll_cfg.get("timeout_ms"):
            per_exec_s = max(per_exec_s, float(poll_cfg["timeout_ms"]) / 1000.0 + 10.0)
        delay_s = 0.0
        raw_delay_ms = req_dict.get("delay_before_ms")
        if (
            isinstance(raw_delay_ms, (int, float))
            and not isinstance(raw_delay_ms, bool)
            and raw_delay_ms > 0
        ):
            delay_s = float(raw_delay_ms) / 1000.0
        load_profile = item.get("load_profile")
        if isinstance(load_profile, dict) and load_profile:
            per_exec_s = max(per_exec_s, float(load_profile.get("timeout_seconds", 30.0)) + 15.0)
        per_exec_s += delay_s
        for_each_cfg = item.get("for_each")
        for_each_factor = 1
        if isinstance(for_each_cfg, dict) and for_each_cfg.get("items_var"):
            for_each_factor = max(1, min(50, int(for_each_cfg.get("max_iterations") or 20)))
        row_count = max(1, len(item.get("dataset_rows") or []))
        total_case_timeout_s += per_exec_s * row_count * for_each_factor
    cap = max(120.0, float(max_timeout_seconds))
    return max(_SUBPROCESS_TIMEOUT_SECONDS, min(total_case_timeout_s + 30.0, cap))
