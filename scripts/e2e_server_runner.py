"""跨平台 Playwright E2E 冒烟双服务启动器（Windows / Linux 通用，零污染仓库）。

同时托管：
- target_app: http://127.0.0.1:18001
- api_pilot (含静态托管 frontend/dist): http://127.0.0.1:18000
"""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
API_PORT = int(os.environ.get("E2E_API_PORT", "18000"))
TARGET_PORT = int(os.environ.get("E2E_TARGET_PORT", "18001"))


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
        if sys.platform == "win32":
            proc.terminate()
        else:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        proc.wait(timeout=5.0)
    except Exception:
        try:
            if sys.platform == "win32":
                proc.kill()
            else:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except Exception:
            pass


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="apipilot_e2e_"))
    dist_dir = REPO_ROOT / "frontend" / "dist"
    if not dist_dir.is_dir():
        print(f"ERROR: frontend/dist not found at {dist_dir}. Run npm run build first.", file=sys.stderr)
        shutil.rmtree(tmp_dir, ignore_errors=True)
        return 2

    common_env = os.environ.copy()
    common_env["PYTHONUNBUFFERED"] = "1"
    common_env["PYTHONDONTWRITEBYTECODE"] = "1"

    api_env = dict(common_env)
    api_env.update(
        {
            "APP_ENV": "dev",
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
            "RUN_DISPATCH_MODE": "embedded",
            "LLM_MODE": "mock",
            "YAML_MIRROR_ENABLED": "false",
        }
    )

    popen_kwargs: dict[str, object] = {"cwd": str(REPO_ROOT)}
    if sys.platform != "win32":
        popen_kwargs["start_new_session"] = True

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
            env=common_env,
            **popen_kwargs,  # type: ignore[arg-type]
        )
        _wait_health(f"http://127.0.0.1:{TARGET_PORT}/health")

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
            **popen_kwargs,  # type: ignore[arg-type]
        )
        _wait_health(f"http://127.0.0.1:{API_PORT}/health")
        print(
            f"[E2E] Ready: api=http://127.0.0.1:{API_PORT} target=http://127.0.0.1:{TARGET_PORT}",
            flush=True,
        )

        while not stopping:
            if target_proc.poll() is not None or api_proc.poll() is not None:
                print("[E2E] Child server exited unexpectedly.", file=sys.stderr, flush=True)
                return 1
            time.sleep(0.3)
        return 0
    finally:
        _terminate_proc(api_proc)
        _terminate_proc(target_proc)
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
