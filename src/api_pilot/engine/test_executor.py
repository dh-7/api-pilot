"""Isolated Pytest subprocess executor facade for TestCaseSpec suites.

具体单用例迭代编排与套件依赖/并发调度分别位于 ``api_pilot.engine.case_runner`` 与
``api_pilot.engine.suite_runner``，本文件作为双入口薄门面（Pytest + ``python -B -m``）
动态透传客户端工厂与运行时符号，保障既有 ``monkeypatch`` 与只读容器 100% 兼容。
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import httpx

# Ensure src/ is importable when pytest invokes this script from outside the repo root.
_SRC_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from api_pilot.core.security import (  # noqa: E402
    create_ssrf_safe_async_httpx_client,
    create_ssrf_safe_httpx_client,
)
from api_pilot.engine.case_runner import (  # noqa: E402, F401
    _DATA_CHECK_RUNTIME_VAR,
    _DEBUG_MAX_EXTRACTED_PREVIEW_CHARS,
    _DEBUG_MAX_EXTRACTED_VARS,
    _DEFAULT_MAX_RESPONSE_BYTES,
    _MAX_DDT_LOAD_ROWS,
    _MAX_DDT_ROWS,
    _MAX_REPEAT_RESPONSES_STORED,
    _MAX_TEXT_PREVIEW,
    _build_debug_extracted_preview,
    _evaluate_skip_if,
    _execute_case_entry as _case_runner_execute_case_entry,
    _execute_single_request_core as _case_runner_execute_single_request_core,
    _finalize_case_outcome,
    _make_skipped_result,
    _resolve_var_path,
    execute_single_case as _case_runner_execute_single_case,
)
from api_pilot.engine.data_checker import run_data_checks  # noqa: E402
from api_pilot.engine.env_auth import (  # noqa: E402
    _EnvAuthManager,
    _MultiProfileAuthRegistry,
)
from api_pilot.engine.http_transport import (  # noqa: E402, F401
    _STRICT_BASE_ORIGIN_ENV,
    _async_send_bounded_request,
    _bound_persisted_json,
    _disable_cookie_persistence,
    _parse_response_cookies,
    _prepare_request_kwargs,
    _send_sse_with_safe_retry,
    _send_with_safe_retry,
)
from api_pilot.engine.load_runner import (  # noqa: E402, F401
    percentile as _percentile,
    run_concurrent_load,
)
from api_pilot.engine.suite_runner import (  # noqa: E402, F401
    _REF_PATH_BRACE_RE,
    _REF_TEMPLATE_VAR_RE,
    _extract_case_declared_vars,
    _extract_referenced_vars,
    _is_stateless_independent,
    execute_suite_run,
)


async def _run_concurrent_load(
    base_url: str,
    raw_request: dict[str, Any],
    effective_context: dict[str, Any],
    global_vars: dict[str, Any],
    load_profile: dict[str, Any],
    *,
    allow_private_networks: bool = True,
    allowed_target_hosts: tuple[str, ...] = (),
    max_response_bytes: int = _DEFAULT_MAX_RESPONSE_BYTES,
    verify_tls: bool = True,
    service_urls: dict[str, Any] | None = None,
    rendered_default_headers: dict[str, str] | None = None,
    auth_header: tuple[str, str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], httpx.Response | None, int]:
    """委托 engine.load_runner 执行并发压测，动态传入当前模块符号以保障 monkeypatch 穿透。"""
    return await run_concurrent_load(
        base_url,
        raw_request,
        effective_context,
        global_vars,
        load_profile,
        async_client_factory=create_ssrf_safe_async_httpx_client,
        disable_cookie_persistence_fn=_disable_cookie_persistence,
        prepare_request_kwargs_fn=_prepare_request_kwargs,
        async_send_bounded_request_fn=_async_send_bounded_request,
        allow_private_networks=allow_private_networks,
        allowed_target_hosts=allowed_target_hosts,
        max_response_bytes=max_response_bytes,
        verify_tls=verify_tls,
        service_urls=service_urls,
        rendered_default_headers=rendered_default_headers,
        auth_header=auth_header,
    )


def _execute_single_request_core(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """动态注入当前模块压测/数据校验/传输符号，委托 case_runner 执行单次核心请求。"""
    kwargs.setdefault("sync_client_factory", create_ssrf_safe_httpx_client)
    kwargs.setdefault("load_runner_fn", _run_concurrent_load)
    kwargs.setdefault("run_data_checks_fn", run_data_checks)
    kwargs.setdefault("prepare_request_kwargs_fn", _prepare_request_kwargs)
    kwargs.setdefault("send_with_safe_retry_fn", _send_with_safe_retry)
    kwargs.setdefault("send_sse_with_safe_retry_fn", _send_sse_with_safe_retry)
    return _case_runner_execute_single_request_core(*args, **kwargs)


def execute_single_case(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """委托 case_runner 执行单用例（含 skip_if 与 for_each），穿透当前模块核心发包函数。"""
    kwargs.setdefault("execute_request_core_fn", _execute_single_request_core)
    return _case_runner_execute_single_case(*args, **kwargs)


def _execute_case_entry(*args: Any, **kwargs: Any) -> str:
    """委托 case_runner 展开 DDT / 跳过 / 执行单条目，穿透当前模块 execute_single_case。"""
    kwargs.setdefault("execute_single_case_fn", execute_single_case)
    return _case_runner_execute_case_entry(*args, **kwargs)


def _execute_run_inner(
    input_payload: dict[str, Any],
    *,
    stream_path: Path | None = None,
) -> dict[str, Any]:
    """动态传入当前模块客户端工厂与入口，委托 suite_runner 执行完整套件调度。"""
    return execute_suite_run(
        input_payload,
        stream_path=stream_path,
        sync_client_factory=create_ssrf_safe_httpx_client,
        disable_cookie_persistence_fn=_disable_cookie_persistence,
        env_auth_manager_cls=_EnvAuthManager,
        auth_registry_cls=_MultiProfileAuthRegistry,
        execute_case_entry_fn=_execute_case_entry,
    )


def execute_run(
    input_payload: dict[str, Any],
    *,
    stream_path: Path | None = None,
) -> dict[str, Any]:
    """Execute an ordered batch of cases with isolated data_check runtime context."""
    strict_base_origin = bool(input_payload.get("strict_base_origin", False))
    previous_strict = os.environ.get(_STRICT_BASE_ORIGIN_ENV)
    if strict_base_origin:
        os.environ[_STRICT_BASE_ORIGIN_ENV] = "1"
    else:
        os.environ.pop(_STRICT_BASE_ORIGIN_ENV, None)
    dc_token = _DATA_CHECK_RUNTIME_VAR.set(
        {
            "enabled": bool(input_payload.get("run_data_checks", True)),
            "sqlite_root": str(input_payload.get("data_source_sqlite_root") or ""),
            "platform_db_path": input_payload.get("platform_db_path"),
            "platform_redis_url": input_payload.get("platform_redis_url"),
        }
    )
    try:
        return _execute_run_inner(input_payload, stream_path=stream_path)
    finally:
        _DATA_CHECK_RUNTIME_VAR.reset(dc_token)
        if previous_strict is None:
            os.environ.pop(_STRICT_BASE_ORIGIN_ENV, None)
        else:
            os.environ[_STRICT_BASE_ORIGIN_ENV] = previous_strict


def execute_run_from_files(
    input_path: Path | None,
    output_path: Path,
    *,
    input_payload: dict[str, Any] | None = None,
    stream_path: Path | None = None,
) -> dict[str, Any]:
    """Read input JSON (from file or memory), stream per-case NDJSON, and persist result JSON."""
    if input_payload is None:
        if input_path is None:
            raise ValueError("Either input_path or input_payload must be provided")
        loaded_payload = json.loads(input_path.read_text(encoding="utf-8"))
    else:
        loaded_payload = input_payload
    result_payload = execute_run(loaded_payload, stream_path=stream_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_out = output_path.with_suffix(".json.tmp")
    tmp_out.write_text(
        json.dumps(result_payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    tmp_out.replace(output_path)
    return result_payload


def _apply_subprocess_rlimits_from_env() -> None:
    """在隔离子进程入口按白名单环境变量施加 POSIX 资源软上限（严禁在主进程调用）。"""
    if os.name == "nt":
        return
    try:
        import resource  # noqa: PLC0415
    except ImportError:
        return

    import logging  # noqa: PLC0415

    rlimit_logger = logging.getLogger(__name__)
    getrlimit_fn = getattr(resource, "getrlimit", None)
    setrlimit_fn = getattr(resource, "setrlimit", None)
    rlim_infinity = getattr(resource, "RLIM_INFINITY", -1)
    if not callable(getrlimit_fn) or not callable(setrlimit_fn):
        return
    specs: tuple[tuple[str, str, int, int], ...] = (
        ("APIPILOT_SUBPROCESS_CPU_SECONDS", "RLIMIT_CPU", 1, 1),
        ("APIPILOT_SUBPROCESS_MAX_MEMORY_MB", "RLIMIT_AS", 1024 * 1024, 256),
        ("APIPILOT_SUBPROCESS_MAX_NOFILE", "RLIMIT_NOFILE", 1, 1),
    )
    for env_key, res_name, multiplier, min_raw in specs:
        raw_val = (os.environ.get(env_key) or "").strip()
        if not raw_val:
            continue
        res_id = getattr(resource, res_name, None)
        if res_id is None:
            continue
        try:
            parsed = int(raw_val)
            if parsed < min_raw:
                continue
            target = parsed * multiplier
            _soft, hard = getrlimit_fn(res_id)
            if hard != rlim_infinity:
                target = min(target, hard)
            setrlimit_fn(res_id, (target, hard))
        except (OSError, ValueError) as exc:
            rlimit_logger.warning("Failed to apply %s from %s: %s", res_name, env_key, exc)


def test_execute_suite() -> None:
    """Pytest entrypoint invoked by runner/worker in an isolated subprocess."""
    _apply_subprocess_rlimits_from_env()
    input_env = os.environ.get("APIPILOT_RUN_INPUT")
    output_env = os.environ.get("APIPILOT_RUN_OUTPUT")
    stream_env = os.environ.get("APIPILOT_RUN_STREAM")
    assert input_env, "APIPILOT_RUN_INPUT environment variable is required"
    assert output_env, "APIPILOT_RUN_OUTPUT environment variable is required"

    stream_path = Path(stream_env) if stream_env else None
    if input_env == "-":
        stdin_stream = sys.__stdin__ if sys.__stdin__ is not None else sys.stdin
        raw_stdin = stdin_stream.buffer.read().decode("utf-8")
        payload = json.loads(raw_stdin)
        execute_run_from_files(
            None,
            Path(output_env),
            input_payload=payload,
            stream_path=stream_path,
        )
        return

    execute_run_from_files(Path(input_env), Path(output_env), stream_path=stream_path)


if __name__ == "__main__":
    _apply_subprocess_rlimits_from_env()
    if len(sys.argv) != 3:
        raise SystemExit(2)
    if sys.argv[1] == "-":
        raw_in = sys.stdin.buffer.read().decode("utf-8")
        execute_run_from_files(None, Path(sys.argv[2]), input_payload=json.loads(raw_in))
    else:
        execute_run_from_files(Path(sys.argv[1]), Path(sys.argv[2]))
