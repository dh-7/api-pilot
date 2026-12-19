"""NDJSON 字节偏移增量流读取与运行输入磁盘快照脱敏清理。"""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
from typing import Any

EXECUTOR_PATH = Path(__file__).resolve().parent.parent / "engine" / "test_executor.py"
SRC_ROOT = Path(__file__).resolve().parent.parent.parent
PROJECT_ROOT = SRC_ROOT.parent

_SUBPROCESS_TIMEOUT_SECONDS = 120.0
_TERMINAL_RUN_STATUSES = frozenset(
    {"completed", "failed", "cancelled", "timed_out", "interrupted"}
)
_background_tasks: set[asyncio.Task[None]] = set()
logger = logging.getLogger(__name__)

def _read_new_stream_lines(
    stream_path: Path | None,
    byte_offset: int,
) -> tuple[list[dict[str, Any]], int]:
    """按字节偏移增量读取已以换行符落盘的完整 NDJSON 行（O(delta)）。"""
    if stream_path is None or not stream_path.is_file():
        return [], byte_offset
    parsed: list[dict[str, Any]] = []
    new_offset = max(0, int(byte_offset))
    try:
        with stream_path.open("rb") as fh:
            fh.seek(new_offset)
            while True:
                raw_line = fh.readline()
                if not raw_line or not raw_line.endswith(b"\n"):
                    # 未写完的半行：不推进偏移，等待下次轮询读取完整行
                    break
                new_offset = fh.tell()
                text = raw_line.decode("utf-8", errors="replace").strip()
                if not text:
                    continue
                try:
                    obj = json.loads(text)
                except json.JSONDecodeError:
                    # 完整换行但 JSON 损坏：记录告警并推进偏移，避免死循环卡死后续行
                    logger.warning(
                        "Skipping malformed NDJSON stream line at offset %d",
                        new_offset,
                    )
                    continue
                if isinstance(obj, dict):
                    parsed.append(obj)
    except OSError:
        return [], byte_offset
    return parsed, new_offset

def _sanitize_run_input_file(input_path: Path | None, secret_keys: tuple[str, ...]) -> None:
    """Erase decrypted environment secrets from runs/{rid}/input.json after run finishes."""
    if input_path is None or not input_path.is_file():
        return
    try:
        loaded = json.loads(input_path.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            return
        modified = False
        if "sensitive_values" in loaded and loaded["sensitive_values"]:
            loaded["sensitive_values"] = []
            modified = True
        gvars = loaded.get("global_vars")
        if isinstance(gvars, dict) and secret_keys:
            for key in secret_keys:
                if key in gvars and gvars[key] != "***":
                    gvars[key] = "***"
                    modified = True
        if modified:
            tmp_path = input_path.with_suffix(".json.tmp")
            tmp_path.write_text(
                json.dumps(loaded, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            tmp_path.replace(input_path)
    except OSError:
        logger.debug("Skipping input.json sanitization for %s", input_path)

def sanitize_stale_run_inputs(runs_dir: Path) -> int:
    """扫描运行目录并擦除服务异常崩溃遗留的 input.json 明文敏感凭据。"""
    if not runs_dir.exists() or not runs_dir.is_dir():
        return 0
    cleaned = 0
    for child in runs_dir.iterdir():
        if not child.is_dir():
            continue
        input_path = child / "input.json"
        if not input_path.is_file():
            continue
        try:
            loaded = json.loads(input_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(loaded, dict):
            continue
        raw_keys = loaded.get("secret_keys")
        secret_keys = (
            tuple(str(k) for k in raw_keys if isinstance(k, str) and k)
            if isinstance(raw_keys, list)
            else ()
        )
        has_secrets = bool(loaded.get("sensitive_values"))
        gvars = loaded.get("global_vars")
        if not has_secrets and isinstance(gvars, dict) and secret_keys:
            has_secrets = any(
                k in gvars and gvars[k] not in {"", "***"}
                for k in secret_keys
            )
        if has_secrets:
            _sanitize_run_input_file(input_path, secret_keys)
            cleaned += 1
    return cleaned
