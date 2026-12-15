"""受控隔离执行器公共底座：供 AI 自愈验证与生成前实测响应探测共用。

核心安全不变量：
1. 绝不在 FastAPI 主进程直接发送目标业务 HTTP 请求或调用 pytest.main()；
2. 载荷通过 stdin 注入子进程（APIPILOT_RUN_INPUT="-"），含明文密钥的载荷绝不落盘；
3. 子进程仅继承白名单系统环境变量，防止主进程 LLM_API_KEY / APIPILOT_SECRET_KEY 泄露；
4. 与正式套件执行共享同一套 SSRF 开关、目标主机白名单、响应体字节上限与脱敏策略。
"""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.security import parse_csv_list
from api_pilot.models import Environment
from api_pilot.services.runner_service import PROJECT_ROOT, _build_subprocess_env


def build_env_execution_payload(
    env: Environment,
    cases: list[dict[str, Any]],
    *,
    settings: Settings | None = None,
    run_id: int = 0,
    override_vars: dict[str, Any] | None = None,
    mask_request_headers: bool | None = None,
    allow_private_network_urls: bool | None = None,
) -> tuple[dict[str, Any], tuple[str, ...]]:
    """按项目环境与全局安全配置组装与正式执行一致的隔离执行器载荷。"""
    active_settings = settings or get_settings()
    decrypted_secrets = env.decrypted_secret_vars
    secret_keys_tuple = tuple(sorted(decrypted_secrets.keys()))
    effective_global = {**env.effective_global_vars, **dict(override_vars or {})}

    resolved_mask = (
        active_settings.mask_request_headers
        if mask_request_headers is None
        else bool(mask_request_headers)
    )
    resolved_allow_private = (
        active_settings.allow_private_network_urls
        if allow_private_network_urls is None
        else bool(allow_private_network_urls)
    )

    payload: dict[str, Any] = {
        "run_id": run_id,
        "env_id": env.id,
        "base_url": env.base_url,
        "global_vars": effective_global,
        "secret_keys": list(secret_keys_tuple),
        "sensitive_values": [v for v in decrypted_secrets.values() if v],
        "mask_request_headers": resolved_mask,
        "allow_private_network_urls": resolved_allow_private,
        "allowed_target_hosts": list(parse_csv_list(active_settings.allowed_target_hosts)),
        "max_response_bytes": active_settings.max_executor_response_bytes,
        "max_load_concurrency_limit": active_settings.max_load_concurrency_limit,
        "max_load_requests_limit": active_settings.max_load_requests_limit,
        "parallelism": 1,
        "cases": cases,
    }
    return payload, secret_keys_tuple


async def run_isolated_executor(
    payload: dict[str, Any],
    *,
    timeout_seconds: float = 60.0,
) -> dict[str, Any]:
    """在最小环境变量白名单隔离的子进程中通过 stdin 注入执行载荷并返回结果 JSON。"""
    safe_timeout = max(1.0, float(timeout_seconds))
    serialized_input = json.dumps(payload, ensure_ascii=False)

    def _invoke() -> dict[str, Any]:
        with tempfile.TemporaryDirectory(prefix="apipilot_isolated_exec_") as tmp_dir:
            out_path = Path(tmp_dir) / "output.json"
            proc_env = _build_subprocess_env(None, out_path, use_stdin=True)
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "api_pilot.engine.test_executor",
                    "-",
                    str(out_path),
                ],
                cwd=str(PROJECT_ROOT),
                env=proc_env,
                input=serialized_input,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=safe_timeout,
                check=False,
            )
            if proc.returncode != 0 or not out_path.is_file():
                err_tail = (proc.stderr or proc.stdout or "").strip()[-400:]
                raise RuntimeError(
                    f"Isolated executor subprocess failed (code={proc.returncode}): {err_tail}"
                )
            loaded = json.loads(out_path.read_text(encoding="utf-8"))
            if not isinstance(loaded, dict):
                raise RuntimeError("Invalid isolated executor output JSON")
            return loaded

    return await asyncio.to_thread(_invoke)


__all__ = [
    "build_env_execution_payload",
    "run_isolated_executor",
]
