"""跨平台 Playwright E2E 冒烟双服务启动器（Windows / Linux 通用，零污染仓库）。

同时托管：
- target_app: http://127.0.0.1:18001
- api_pilot (含静态托管 frontend/dist): http://127.0.0.1:18000
"""

from __future__ import annotations

import ctypes
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import BinaryIO

REPO_ROOT = Path(__file__).resolve().parent.parent
API_PORT = int(os.environ.get("E2E_API_PORT", "18000"))
TARGET_PORT = int(os.environ.get("E2E_TARGET_PORT", "18001"))
_PR_SET_PDEATHSIG = 1

# 仅继承系统运行必需键，阻断宿主 APIPILOT_*/REDIS_URL/DATABASE_URL/OPENAI_API_KEY 等泄漏。
_BASE_ENV_WHITELIST = (
    "PATH",
    "SYSTEMROOT",
    "COMSPEC",
    "TEMP",
    "TMP",
    "PATHEXT",
    "WINDIR",
    "HOME",
    "USERPROFILE",
    "LANG",
    "LC_ALL",
    "PYTHONUTF8",
    "VIRTUAL_ENV",
)


def _build_base_env() -> dict[str, str]:
    """从宿主环境提取最小系统白名单。"""
    env = {key: os.environ[key] for key in _BASE_ENV_WHITELIST if key in os.environ}
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _build_target_env(base_env: dict[str, str]) -> dict[str, str]:
    """target_app 仅使用最小白名单环境并附加监听主机/端口，绝不继承应用密钥。"""
    env = dict(base_env)
    env["TARGET_HOST"] = "127.0.0.1"
    env["TARGET_PORT"] = str(TARGET_PORT)
    return env


def _build_api_env(
    base_env: dict[str, str],
    *,
    tmp_dir: Path,
    dist_dir: Path,
) -> dict[str, str]:
    """构造 api_pilot 隔离环境：显式强制全部 E2E 参数，避免宿主环境变量或 .env 污染。"""
    env = dict(base_env)
    env.update(
        {
            "APP_ENV": "dev",
            "AUTO_MIGRATE_ON_STARTUP": "true",
            "DATABASE_URL": f"sqlite:///{(tmp_dir / 'e2e.db').as_posix()}",
            "CASES_DIR": str(tmp_dir / "cases"),
            "RUNS_DIR": str(tmp_dir / "runs"),
            "BACKUPS_DIR": str(tmp_dir / "backups"),
            "FRONTEND_DIST_DIR": str(dist_dir),
            "AUTH_ENABLED": "true",
            "INITIAL_ADMIN_USERNAME": "admin",
            "INITIAL_ADMIN_PASSWORD": "E2eAdminPass2026",
            "APIPILOT_SECRET_KEY": "e2e-smoke-secret-key-at-least-32-bytes-long",
            "APIPILOT_ENCRYPTION_KEY": "e2e-smoke-encryption-key-at-least-32-bytes",
            "ALLOW_PRIVATE_NETWORK_URLS": "true",
            "ENABLE_SCHEDULER": "false",
            "REDIS_URL": "",
            "RUN_DISPATCH_MODE": "embedded",
            "LLM_MODE": "mock",
            "WEBHOOK_SECRET": "",
            "METRICS_AUTH_TOKEN": "",
            "YAML_MIRROR_ENABLED": "false",
        }
    )
    env["API_HOST"] = "127.0.0.1"
    env["API_PORT"] = str(API_PORT)
    return env


def _install_parent_death_signal() -> None:
    """在 Linux 上绑定 PR_SET_PDEATHSIG，确保父进程被 SIGKILL 时子进程随同退出。"""
    try:
        libc = ctypes.CDLL("libc.so.6")
        libc.prctl(_PR_SET_PDEATHSIG, signal.SIGTERM, 0, 0, 0)
    except Exception:
        pass


def _dump_log_tail(log_path: Path, label: str, max_bytes: int = 8192) -> None:
    if not log_path.is_file():
        return
    try:
        raw = log_path.read_bytes()[-max_bytes:]
        text = raw.decode("utf-8", errors="replace").strip()
        if text:
            print(f"[E2E] --- {label} log tail ---\n{text}", file=sys.stderr, flush=True)
    except Exception:
        pass


def _wait_health(url: str, timeout_s: float = 30.0) -> None:
    deadline = time.monotonic() + timeout_s
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2.0) as resp:
                if resp.status == 200:
                    return
        except Exception as exc:
            last_err = exc
        time.sleep(0.25)
    raise RuntimeError(f"Service did not become healthy at {url}: {last_err}")


def _terminate_proc(proc: subprocess.Popen[bytes] | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=5.0)
    except Exception:
        try:
            proc.kill()
            proc.wait(timeout=3.0)
        except Exception:
            pass


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="apipilot_e2e_"))
    dist_dir = REPO_ROOT / "frontend" / "dist"
    if not dist_dir.is_dir():
        print(
            f"ERROR: frontend/dist not found at {dist_dir}. Run npm run build first.",
            file=sys.stderr,
        )
        shutil.rmtree(tmp_dir, ignore_errors=True)
        return 2

    common_env = _build_base_env()
    target_env = _build_target_env(common_env)
    api_env = _build_api_env(common_env, tmp_dir=tmp_dir, dist_dir=dist_dir)

    # 与父进程保持同一进程组，并重定向 stdio 到临时日志文件，杜绝子进程持有 CI 管道挂起
    popen_kwargs: dict[str, object] = {
        "cwd": str(REPO_ROOT),
        "stdin": subprocess.DEVNULL,
    }
    if sys.platform != "win32":
        popen_kwargs["preexec_fn"] = _install_parent_death_signal

    target_log_path = tmp_dir / "target.log"
    api_log_path = tmp_dir / "api.log"
    target_log_fh: BinaryIO | None = None
    api_log_fh: BinaryIO | None = None
    target_proc: subprocess.Popen[bytes] | None = None
    api_proc: subprocess.Popen[bytes] | None = None
    stopping = False

    def _handle_stop(_signum: int, _frame: object) -> None:
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGINT, _handle_stop)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_stop)

    try:
        target_log_fh = target_log_path.open("wb")
        target_proc = subprocess.Popen(
            [
                sys.executable,
                "-B",
                "-m",
                "uvicorn",
                "target_app.main:app",
                "--app-dir",
                "src",
                "--host",
                "127.0.0.1",
                "--port",
                str(TARGET_PORT),
                "--log-level",
                "warning",
            ],
            env=target_env,
            stdout=target_log_fh,
            stderr=subprocess.STDOUT,
            **popen_kwargs,  # type: ignore[arg-type]
        )
        try:
            _wait_health(f"http://127.0.0.1:{TARGET_PORT}/health")
        except Exception:
            target_log_fh.flush()
            _dump_log_tail(target_log_path, "target_app")
            raise

        api_log_fh = api_log_path.open("wb")
        api_proc = subprocess.Popen(
            [
                sys.executable,
                "-B",
                "-m",
                "uvicorn",
                "api_pilot.main:app",
                "--app-dir",
                "src",
                "--host",
                "127.0.0.1",
                "--port",
                str(API_PORT),
                "--log-level",
                "warning",
            ],
            env=api_env,
            stdout=api_log_fh,
            stderr=subprocess.STDOUT,
            **popen_kwargs,  # type: ignore[arg-type]
        )
        try:
            _wait_health(f"http://127.0.0.1:{API_PORT}/health")
        except Exception:
            api_log_fh.flush()
            _dump_log_tail(api_log_path, "api_pilot")
            raise

        print(
            f"[E2E] Ready: api=http://127.0.0.1:{API_PORT} target=http://127.0.0.1:{TARGET_PORT}",
            flush=True,
        )

        while not stopping:
            if target_proc.poll() is not None or api_proc.poll() is not None:
                print("[E2E] Child server exited unexpectedly.", file=sys.stderr, flush=True)
                target_log_fh.flush()
                api_log_fh.flush()
                _dump_log_tail(target_log_path, "target_app")
                _dump_log_tail(api_log_path, "api_pilot")
                return 1
            time.sleep(0.3)
        return 0
    finally:
        _terminate_proc(api_proc)
        _terminate_proc(target_proc)
        for fh in (api_log_fh, target_log_fh):
            if fh is not None:
                try:
                    fh.close()
                except Exception:
                    pass
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
