"""`api-pilot record` CLI 子命令：本地回环反向代理录制或访问日志转 HAR 1.2 并可选推送。"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
from pathlib import Path

from api_pilot.cli.common import EXIT_CONFIG_ERROR, EXIT_SUCCESS
from api_pilot.recorder.access_log import AccessLogParseError, parse_access_log_file
from api_pilot.recorder.har_builder import (
    build_har_document,
    serialize_har_bytes,
    write_har_file_atomic,
)
from api_pilot.recorder.normalizer import TrafficRecorderStore
from api_pilot.recorder.proxy import (
    RecorderProxyError,
    parse_listen_address,
    run_recorder_proxy,
    validate_proxy_target_url,
)
from api_pilot.recorder.uploader import HarUploadError, push_har_to_apipilot


def register_record_subparser(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    """向顶层 CLI 解析器注册 `record` 子命令。"""
    rec_p = sub.add_parser(
        "record",
        help="Record HTTP API traffic via loopback reverse proxy or access logs into HAR 1.2",
    )
    rec_p.add_argument(
        "--listen",
        type=str,
        default="127.0.0.1:8888",
        help="Loopback bind address for reverse proxy (default: 127.0.0.1:8888)",
    )
    rec_p.add_argument(
        "--target",
        type=str,
        default=None,
        help="Upstream target service base URL (required in proxy mode, e.g. http://127.0.0.1:8001)",
    )
    rec_p.add_argument(
        "--from-access-log",
        type=str,
        default=None,
        help="Parse Nginx/JSON access log file offline instead of starting a live proxy",
    )
    rec_p.add_argument(
        "--log-format",
        choices=["auto", "nginx", "json"],
        default="auto",
        help="Access log format when --from-access-log is set (default: auto)",
    )
    rec_p.add_argument(
        "--har-out",
        type=str,
        default=None,
        help="Write deduplicated, redacted HAR 1.2 archive to this path",
    )
    rec_p.add_argument(
        "--server",
        type=str,
        default=None,
        help="Optional ApiPilot server URL to push recorded HAR (or APIPILOT_SERVER_URL env)",
    )
    rec_p.add_argument(
        "--project-id",
        type=int,
        default=None,
        help="Target ApiPilot project ID when pushing recorded HAR",
    )
    rec_p.add_argument(
        "--api-token",
        type=str,
        default=None,
        help="Project-scoped ap_live_ API token (prefer APIPILOT_API_TOKEN env)",
    )
    rec_p.add_argument(
        "--allow-anonymous",
        action="store_true",
        help="Allow pushing HAR without API token (local AUTH_ENABLED=false dev only)",
    )
    rec_p.add_argument(
        "--suite-name",
        type=str,
        default=None,
        help="Optional suite name created on ApiPilot server",
    )
    rec_p.add_argument(
        "--no-suite",
        action="store_true",
        help="Do not auto-create a test suite when pushing HAR to ApiPilot",
    )
    rec_p.add_argument(
        "--path-prefix",
        type=str,
        default=None,
        help="Only record requests whose path starts with this prefix (e.g. /api)",
    )
    rec_p.add_argument(
        "--exclude-prefix",
        action="append",
        default=[],
        help="Exclude paths starting with this prefix (repeatable)",
    )
    rec_p.add_argument(
        "--no-normalize",
        action="store_true",
        help="Disable {id}/{uuid} path parameter normalization during deduplication",
    )
    rec_p.add_argument(
        "--use-normalized-path",
        action="store_true",
        help="Emit normalized template paths (e.g. /orders/{id}) in exported HAR URLs",
    )
    rec_p.add_argument(
        "--max-entries",
        type=int,
        default=500,
        help="Max unique API entries to retain (default: 500)",
    )
    rec_p.add_argument(
        "--duration",
        type=float,
        default=None,
        help="Optional auto-stop duration in seconds for live proxy mode",
    )
    rec_p.add_argument(
        "--max-unique",
        type=int,
        default=None,
        help="Optional auto-stop once N unique API endpoints have been captured",
    )
    rec_p.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="Upstream forwarding timeout in seconds (default: 30)",
    )


def _cmd_record(args: argparse.Namespace) -> int:
    """执行实时本地回环代理录制或离线访问日志转换，支持原子落盘 HAR 1.2 与 API 推送。"""
    server_url = getattr(args, "server", None) or os.environ.get("APIPILOT_SERVER_URL")
    api_token = getattr(args, "api_token", None) or os.environ.get("APIPILOT_API_TOKEN")
    project_id = getattr(args, "project_id", None)
    har_out = getattr(args, "har_out", None)
    access_log_path = getattr(args, "from_access_log", None)

    should_push = bool(project_id is not None)
    if should_push and not server_url:
        print(
            "Error: 指定 --project-id 推送时必须同时提供 --server 或 APIPILOT_SERVER_URL",
            file=sys.stderr,
        )
        return EXIT_CONFIG_ERROR
    if not har_out and not should_push:
        print(
            "Error: 至少指定 --har-out <path> 导出 HAR 或 (--server + --project-id) 推送 ApiPilot",
            file=sys.stderr,
        )
        return EXIT_CONFIG_ERROR

    title = "ApiPilot Recorded Traffic"
    if access_log_path:
        origin = (getattr(args, "target", None) or "http://recorded.local").rstrip("/")
        store = TrafficRecorderStore(
            origin_base_url=origin,
            path_prefix=getattr(args, "path_prefix", None),
            exclude_prefixes=getattr(args, "exclude_prefix", None) or (),
            normalize_paths=not bool(getattr(args, "no_normalize", False)),
            use_normalized_path=bool(getattr(args, "use_normalized_path", False)),
            max_entries=int(getattr(args, "max_entries", 500)),
        )
        try:
            log_stats = parse_access_log_file(
                Path(access_log_path),
                store,
                log_format=getattr(args, "log_format", "auto"),
            )
        except AccessLogParseError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return EXIT_CONFIG_ERROR
        title = f"Access Log ({Path(access_log_path).name})"
        print(
            f"[api-pilot record] 日志解析完成: lines={log_stats.lines_read}, "
            f"parsed={log_stats.lines_parsed}, skipped={log_stats.lines_skipped}, "
            f"unique_api={log_stats.unique_recorded}",
            file=sys.stderr,
        )
    else:
        raw_target = getattr(args, "target", None)
        if not raw_target:
            print(
                "Error: 实时代理模式必须指定 --target http://...（或使用 --from-access-log）",
                file=sys.stderr,
            )
            return EXIT_CONFIG_ERROR
        try:
            listen_host, listen_port = parse_listen_address(
                getattr(args, "listen", "127.0.0.1:8888")
            )
            target_url = validate_proxy_target_url(
                raw_target,
                listen_host=listen_host,
                listen_port=listen_port,
            )
        except RecorderProxyError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return EXIT_CONFIG_ERROR

        store = TrafficRecorderStore(
            origin_base_url=target_url,
            path_prefix=getattr(args, "path_prefix", None),
            exclude_prefixes=getattr(args, "exclude_prefix", None) or (),
            normalize_paths=not bool(getattr(args, "no_normalize", False)),
            use_normalized_path=bool(getattr(args, "use_normalized_path", False)),
            max_entries=int(getattr(args, "max_entries", 500)),
        )
        title = f"Proxy Recording ({target_url})"
        print(
            f"[api-pilot record] 本地回环录制代理已启动: http://{listen_host}:{listen_port} -> "
            f"{target_url}（按 Ctrl+C 停止并导出/推送）",
            file=sys.stderr,
        )
        try:
            asyncio.run(
                run_recorder_proxy(
                    listen_host=listen_host,
                    listen_port=listen_port,
                    target_url=target_url,
                    store=store,
                    duration_seconds=getattr(args, "duration", None),
                    max_unique=getattr(args, "max_unique", None),
                    request_timeout=float(getattr(args, "timeout", 30.0)),
                )
            )
        except KeyboardInterrupt:
            pass

    exchanges = store.list_exchanges()
    stats = store.stats()
    print(
        f"[api-pilot record] 录制汇总: total_seen={stats.total_seen}, "
        f"filtered_static={stats.filtered_static}, filtered_scope={stats.filtered_scope}, "
        f"unique_api={stats.unique_count}",
        file=sys.stderr,
    )
    if not exchanges:
        print("Warning: 未捕获到符合过滤条件的有效 API 请求，未生成输出。", file=sys.stderr)
        return EXIT_SUCCESS

    if har_out:
        har_doc = build_har_document(exchanges, title=title)
        saved_path = write_har_file_atomic(har_doc, Path(har_out))
        print(f"HAR 1.2 exported to: {saved_path} ({len(exchanges)} unique APIs)")

    if should_push and server_url is not None and project_id is not None:
        har_bytes = serialize_har_bytes(exchanges, title=title)
        try:
            res = push_har_to_apipilot(
                har_bytes,
                server_url=server_url,
                project_id=int(project_id),
                api_token=api_token,
                allow_anonymous=bool(getattr(args, "allow_anonymous", False)),
                filename=Path(har_out).name if har_out else "recorded.har",
                path_prefix=getattr(args, "path_prefix", None),
                create_suite=not bool(getattr(args, "no_suite", False)),
                suite_name=getattr(args, "suite_name", None),
                max_entries=int(getattr(args, "max_entries", 500)),
            )
        except HarUploadError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return EXIT_CONFIG_ERROR
        print(
            f"Pushed to project #{project_id}: "
            f"endpoints_created={res.get('endpoints_created', 0)}, "
            f"endpoints_updated={res.get('endpoints_updated', 0)}, "
            f"cases_created={res.get('cases_created', 0)}"
        )

    return EXIT_SUCCESS
