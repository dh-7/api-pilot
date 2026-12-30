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
import threading
import time
from contextlib import suppress
from pathlib import Path
from typing import Any

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.sec.redact import is_pure_placeholder
from api_pilot.core.security import (
    _is_sensitive_key_name,
    parse_csv_list,
    strip_dsn_credentials,
)
from api_pilot.models import Environment
from api_pilot.services.runner.subprocess_exec import (
    resolve_subprocess_cwd,
    resolve_subprocess_rlimit_kwargs,
)
from api_pilot.services.runner_service import (
    _build_subprocess_env,
    _close_async_subprocess_transport,
    _subprocess_group_kwargs,
    _terminate_subprocess_tree,
)


def _collect_sensitive_override_values(
    override_vars: dict[str, Any] | None,
    existing_secret_keys: set[str] | frozenset[str],
) -> tuple[list[str], set[str]]:
    """收集 override_vars 中敏感键及覆盖既有机密键的明文标量，防止覆写后绕过脱敏。"""
    sensitive_vals: list[str] = []
    secret_keys_set: set[str] = set()
    if not isinstance(override_vars, dict):
        return sensitive_vals, secret_keys_set
    existing_keys = {str(key) for key in existing_secret_keys}
    seen_values: set[str] = set()

    def _append_scalar(value: Any) -> None:
        if isinstance(value, bool) or value is None:
            return
        if isinstance(value, str):
            str_val = value.strip()
            if not str_val:
                return
        elif isinstance(value, (int, float)):
            str_val = str(value).strip()
            if len(str_val) < 4:
                return
        else:
            return
        if is_pure_placeholder(str_val):
            return
        if str_val not in seen_values:
            seen_values.add(str_val)
            sensitive_vals.append(str_val)

    def _collect_scalars(node: Any) -> None:
        if isinstance(node, (str, int, float)) and not isinstance(node, bool):
            _append_scalar(node)
        elif isinstance(node, dict):
            for child in node.values():
                _collect_scalars(child)
        elif isinstance(node, (list, tuple)):
            for child in node:
                _collect_scalars(child)

    def _walk_nested(node: Any) -> None:
        if isinstance(node, dict):
            for child_key, child_val in node.items():
                child_key_str = str(child_key)
                if (
                    _is_sensitive_key_name(child_key_str)
                    or child_key_str in existing_keys
                ):
                    _collect_scalars(child_val)
                else:
                    _walk_nested(child_val)
        elif isinstance(node, (list, tuple)):
            for child in node:
                _walk_nested(child)

    for raw_key, raw_value in override_vars.items():
        key_str = str(raw_key)
        if _is_sensitive_key_name(key_str) or key_str in existing_keys:
            secret_keys_set.add(key_str)
            _collect_scalars(raw_value)
        else:
            _walk_nested(raw_value)
    return sensitive_vals, secret_keys_set


def build_raw_env_execution_payload(
    *,
    env_id: int | None,
    base_url: str,
    global_vars: dict[str, Any],
    decrypted_secrets: dict[str, str],
    default_headers: dict[str, Any] | None = None,
    verify_tls: bool = True,
    service_urls: dict[str, str] | None = None,
    auth_config: dict[str, Any] | None = None,
    auth_profiles: dict[str, Any] | None = None,
    data_sources: dict[str, Any] | None = None,
    pre_var_presets: dict[str, Any] | None = None,
    helper_hooks: dict[str, Any] | None = None,
    helper_probe: dict[str, Any] | None = None,
    cases: list[dict[str, Any]],
    settings: Settings | None = None,
    run_id: int = 0,
    override_vars: dict[str, Any] | None = None,
    mask_request_headers: bool | None = None,
    allow_private_network_urls: bool | None = None,
    persist_cookies: bool = False,
    setup_failure_policy: str = "fail_fast",
    include_extracted_vars: bool = False,
    mode: str | None = None,
) -> tuple[dict[str, Any], tuple[str, ...]]:
    """基于纯字典属性组装隔离执行器载荷（避免 db.rollback() 后触碰已过期 ORM 对象）。"""
    active_settings = settings or get_settings()
    existing_secret_keys = set(decrypted_secrets.keys())
    override_sensitive_vals, override_secret_keys = _collect_sensitive_override_values(
        override_vars,
        existing_secret_keys,
    )
    secret_keys_tuple = tuple(sorted(existing_secret_keys | override_secret_keys))
    effective_global = {
        **dict(global_vars or {}),
        **dict(decrypted_secrets or {}),
        **dict(override_vars or {}),
    }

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

    sensitive_vals = [v for v in decrypted_secrets.values() if v]
    for override_val in override_sensitive_vals:
        if override_val not in sensitive_vals:
            sensitive_vals.append(override_val)
    if isinstance(helper_hooks, dict):
        for h_cfg in helper_hooks.values():
            if isinstance(h_cfg, dict) and isinstance(h_cfg.get("secret_headers"), dict):
                for sv in h_cfg["secret_headers"].values():
                    if isinstance(sv, str) and sv and sv not in sensitive_vals:
                        sensitive_vals.append(sv)
    if isinstance(helper_probe, dict):
        p_cfg = helper_probe.get("helper_config")
        if isinstance(p_cfg, dict) and isinstance(p_cfg.get("secret_headers"), dict):
            for sv in p_cfg["secret_headers"].values():
                if isinstance(sv, str) and sv and sv not in sensitive_vals:
                    sensitive_vals.append(sv)

    payload: dict[str, Any] = {
        "run_id": run_id,
        "env_id": env_id,
        "base_url": base_url,
        "global_vars": effective_global,
        "secret_keys": list(secret_keys_tuple),
        "sensitive_values": sensitive_vals,
        "mask_request_headers": resolved_mask,
        "allow_private_network_urls": resolved_allow_private,
        "allowed_target_hosts": list(parse_csv_list(active_settings.allowed_target_hosts)),
        "max_response_bytes": active_settings.max_executor_response_bytes,
        "max_load_concurrency_limit": active_settings.max_load_concurrency_limit,
        "max_load_requests_limit": active_settings.max_load_requests_limit,
        "parallelism": 1,
        "persist_cookies": bool(persist_cookies),
        "setup_failure_policy": (
            setup_failure_policy
            if setup_failure_policy in {"fail_fast", "dependents_only"}
            else "fail_fast"
        ),
        "verify_tls": bool(verify_tls),
        "default_headers": dict(default_headers or {}),
        "service_urls": dict(service_urls or {}),
        "auth_config": dict(auth_config) if isinstance(auth_config, dict) else None,
        "auth_profiles": dict(auth_profiles) if isinstance(auth_profiles, dict) else {},
        "data_sources": dict(data_sources) if isinstance(data_sources, dict) else {},
        "pre_var_presets": dict(pre_var_presets) if isinstance(pre_var_presets, dict) else {},
        "helper_hooks": dict(helper_hooks) if isinstance(helper_hooks, dict) else {},
        "data_source_sqlite_root": active_settings.data_source_sqlite_root,
        "platform_db_path": strip_dsn_credentials(
            active_settings.database_url,
            resolve_sqlite_path=True,
        ),
        "platform_redis_url": strip_dsn_credentials(active_settings.redis_url),
        "run_data_checks": bool(data_sources),
        "cases": cases,
    }
    if helper_probe is not None:
        payload["helper_probe"] = dict(helper_probe)
    if include_extracted_vars:
        payload["include_extracted_vars"] = True
    if mode:
        payload["mode"] = mode
    return payload, secret_keys_tuple


def build_env_execution_payload(
    env: Environment,
    cases: list[dict[str, Any]],
    *,
    settings: Settings | None = None,
    run_id: int = 0,
    override_vars: dict[str, Any] | None = None,
    mask_request_headers: bool | None = None,
    allow_private_network_urls: bool | None = None,
    persist_cookies: bool = False,
    setup_failure_policy: str = "fail_fast",
) -> tuple[dict[str, Any], tuple[str, ...]]:
    """按项目环境与全局安全配置组装与正式执行一致的隔离执行器载荷。"""
    decrypted_secrets = env.decrypted_secret_vars
    auth_cfg = getattr(env, "auth_config", None)
    auth_profiles = getattr(env, "auth_profiles", None)
    data_sources = getattr(env, "data_sources", None)
    pre_var_presets = getattr(env, "pre_var_presets", None)
    helper_hooks = env.decrypted_helper_hooks
    return build_raw_env_execution_payload(
        env_id=env.id,
        base_url=env.base_url,
        global_vars=dict(env.global_vars or {}),
        decrypted_secrets=decrypted_secrets,
        default_headers=dict(getattr(env, "default_headers", None) or {}),
        verify_tls=bool(getattr(env, "verify_tls", True)),
        service_urls=dict(getattr(env, "service_urls", None) or {}),
        auth_config=dict(auth_cfg) if isinstance(auth_cfg, dict) else None,
        auth_profiles=dict(auth_profiles) if isinstance(auth_profiles, dict) else {},
        data_sources=dict(data_sources) if isinstance(data_sources, dict) else {},
        pre_var_presets=dict(pre_var_presets) if isinstance(pre_var_presets, dict) else {},
        helper_hooks=helper_hooks,
        cases=cases,
        settings=settings,
        run_id=run_id,
        override_vars=override_vars,
        mask_request_headers=mask_request_headers,
        allow_private_network_urls=allow_private_network_urls,
        persist_cookies=persist_cookies,
        setup_failure_policy=setup_failure_policy,
    )


async def run_isolated_executor(
    payload: dict[str, Any],
    *,
    timeout_seconds: float = 60.0,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """在最小环境变量白名单隔离的子进程中通过 stdin 注入执行载荷，支持即时取消与进程树清理。"""
    safe_timeout = max(1.0, float(timeout_seconds))
    serialized_input = json.dumps(payload, ensure_ascii=False)
    rlimit_kw = resolve_subprocess_rlimit_kwargs(
        settings or get_settings(),
        timeout_seconds=safe_timeout,
    )

    def _invoke_sync(cancel_evt: threading.Event) -> dict[str, Any]:
        with tempfile.TemporaryDirectory(prefix="apipilot_isolated_exec_") as tmp_dir:
            tmp_root = Path(tmp_dir)
            out_path = tmp_root / "output.json"
            stdout_log = tmp_root / "stdout.log"
            stderr_log = tmp_root / "stderr.log"
            proc_env = _build_subprocess_env(None, out_path, use_stdin=True, **rlimit_kw)
            cmd = [sys.executable, "-B", "-m", "api_pilot.engine.test_executor", "-", str(out_path)]
            # stdout/stderr 重定向至临时文件 + 独立线程喂入 stdin，彻底消除 >64KB OS 管道缓冲区死锁
            with (
                stdout_log.open("w+", encoding="utf-8", errors="replace") as stdout_f,
                stderr_log.open("w+", encoding="utf-8", errors="replace") as stderr_f,
            ):
                proc = subprocess.Popen(
                    cmd,
                    cwd=resolve_subprocess_cwd(tmp_root),
                    env=proc_env,
                    stdin=subprocess.PIPE,
                    stdout=stdout_f,
                    stderr=stderr_f,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    **_subprocess_group_kwargs(),
                )
                assert proc.stdin is not None
                stdin_pipe = proc.stdin

                def _feed_stdin() -> None:
                    try:
                        stdin_pipe.write(serialized_input)
                    except OSError:
                        pass
                    finally:
                        with suppress(OSError):
                            stdin_pipe.close()

                writer_thread = threading.Thread(target=_feed_stdin, daemon=True)
                writer_thread.start()

                deadline = time.monotonic() + safe_timeout
                while proc.poll() is None:
                    if cancel_evt.is_set() or time.monotonic() >= deadline:
                        _terminate_subprocess_tree(proc)
                        with suppress(Exception):
                            proc.wait(timeout=2.0)
                        writer_thread.join(timeout=1.0)
                        if cancel_evt.is_set():
                            raise RuntimeError("Isolated executor cancelled")
                        raise subprocess.TimeoutExpired(cmd, safe_timeout)
                    time.sleep(0.05)

                writer_thread.join(timeout=2.0)
                proc.wait(timeout=2.0)
                stdout_f.flush()
                stderr_f.flush()

            stdout_text = stdout_log.read_text(encoding="utf-8", errors="replace")
            stderr_text = stderr_log.read_text(encoding="utf-8", errors="replace")
            if proc.returncode != 0 or not out_path.is_file():
                err_tail = (stderr_text or stdout_text or "").strip()[-400:]
                raise RuntimeError(
                    f"Isolated executor subprocess failed (code={proc.returncode}): {err_tail}"
                )
            loaded = json.loads(out_path.read_text(encoding="utf-8"))
            if not isinstance(loaded, dict):
                raise RuntimeError("Invalid isolated executor output JSON")
            return loaded

    with tempfile.TemporaryDirectory(prefix="apipilot_isolated_exec_") as tmp_dir:
        out_path = Path(tmp_dir) / "output.json"
        proc_env = _build_subprocess_env(None, out_path, use_stdin=True, **rlimit_kw)
        cmd = [sys.executable, "-B", "-m", "api_pilot.engine.test_executor", "-", str(out_path)]

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                cwd=resolve_subprocess_cwd(Path(tmp_dir)),
                env=proc_env,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                **_subprocess_group_kwargs(),
            )
        except NotImplementedError:
            cancel_evt = threading.Event()
            try:
                return await asyncio.to_thread(_invoke_sync, cancel_evt)
            except asyncio.CancelledError:
                cancel_evt.set()
                raise

        try:
            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                proc.communicate(input=serialized_input.encode("utf-8")),
                timeout=safe_timeout,
            )
        except TimeoutError as exc:
            _terminate_subprocess_tree(proc)
            with suppress(Exception):
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            raise subprocess.TimeoutExpired(cmd, safe_timeout) from exc
        except asyncio.CancelledError:
            _terminate_subprocess_tree(proc)
            with suppress(Exception):
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            raise
        finally:
            _close_async_subprocess_transport(proc)
            await asyncio.sleep(0)

        stdout_text = stdout_bytes.decode("utf-8", errors="replace")
        stderr_text = stderr_bytes.decode("utf-8", errors="replace")
        if proc.returncode != 0 or not out_path.is_file():
            err_tail = (stderr_text or stdout_text or "").strip()[-400:]
            raise RuntimeError(
                f"Isolated executor subprocess failed (code={proc.returncode}): {err_tail}"
            )
        loaded = json.loads(out_path.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            raise RuntimeError("Invalid isolated executor output JSON")
        return loaded


__all__ = [
    "build_env_execution_payload",
    "build_raw_env_execution_payload",
    "run_isolated_executor",
]
