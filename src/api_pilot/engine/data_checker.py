"""声明式只读 PostgreSQL / SQLite / Redis 数据校验执行器（纵深防御，零写操作）。"""

from __future__ import annotations

import ipaddress
import json
import re
import sqlite3
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, unquote, urlparse

from api_pilot.core.security import (
    SSRFBlockedError,
    redact_sensitive_payload,
    resolve_and_pin_host_ips,
)
from api_pilot.engine.extractor import (
    evaluate_assertions,
    extract_variables,
    find_unresolved_placeholders,
    render_template,
)

MAX_DATA_CHECKS_PER_CASE = 10
MAX_SQL_ROWS = 100
MAX_REDIS_HGETALL_FIELDS = 200
MAX_RESULT_BYTES = 64 * 1024  # 64 KiB，防止大 Key 或宽表拖垮执行子进程

_ALLOWED_PG_QUERY_PARAMS = frozenset({"sslmode", "connect_timeout"})
_ALLOWED_REDIS_CMDS = frozenset(
    {"GET", "MGET", "HGET", "HGETALL", "EXISTS", "TTL", "LLEN", "SCARD", "ZSCORE"}
)
_DISALLOWED_SQL_KEYWORDS_RE = re.compile(
    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|TRUNCATE|GRANT|REVOKE|"
    r"COPY|CALL|EXEC|EXECUTE|MERGE|REPLACE|VACUUM|ATTACH|DETACH|PRAGMA|"
    r"REINDEX|LOCK|COMMENT|SET|RESET|SHOW|BEGIN|COMMIT|ROLLBACK|SAVEPOINT|DO)\b",
    re.IGNORECASE,
)
_DISALLOWED_PG_FUNCTIONS_RE = re.compile(
    r"\b("
    r"pg_read_file|pg_read_binary_file|pg_ls_dir|pg_stat_file|"
    r"pg_ls_waldir|pg_ls_logdir|pg_ls_tmpdir|pg_ls_archive_statusdir|"
    r"pg_ls_logicalmapdir|pg_ls_logicalsnapdir|pg_ls_replslotdir|"
    r"lo_get|lo_import|lo_export|lo_open|lo_unlink|lo_from_bytea|lo_put|lo_create|"
    r"dblink|dblink_exec|dblink_connect|"
    r"pg_sleep|pg_sleep_for|pg_sleep_until|"
    r"pg_terminate_backend|pg_cancel_backend|"
    r"pg_advisory_lock|pg_advisory_xact_lock|pg_try_advisory_lock|"
    r"pg_try_advisory_xact_lock|pg_advisory_unlock|pg_advisory_unlock_all|"
    r"set_config|current_setting|pg_reload_conf|"
    r"query_to_xml|query_to_xml_and_xmlschema|table_to_xml|database_to_xml|schema_to_xml|"
    r"pg_switch_wal|pg_create_restore_point|pg_backup_start|pg_backup_stop|"
    r"copy_to|pg_execute_server_program"
    r")\b",
    re.IGNORECASE,
)
_NAMED_PARAM_RE = re.compile(r"(?<!:):([a-zA-Z_][a-zA-Z0-9_]*)")
_SQL_ALLOWED_AUTHORIZER_ACTIONS = frozenset(
    {
        sqlite3.SQLITE_SELECT,
        sqlite3.SQLITE_READ,
        sqlite3.SQLITE_FUNCTION,
    }
)


class DataCheckError(ValueError):
    """只读数据源校验配置非法、安全策略拦截或查询失败时抛出。"""


def _strip_sql_comments_and_literals(sql: str) -> str:
    """词法剥离 SQL 单/多行注释与单引号字符串字面量，并拒绝美元引号 '$$' 与未闭合文本。"""
    if "$$" in sql:
        raise DataCheckError("SQL dollar-quoted literals ($$) are forbidden")
    out: list[str] = []
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""
        # 单行注释 -- ...
        if ch == "-" and nxt == "-":
            i += 2
            while i < n and sql[i] != "\n":
                i += 1
            out.append(" ")
            continue
        # 块注释 /* ... */（禁止嵌套 /*，消除 PG 嵌套注释与 SQLite 非嵌套注释词法分歧）
        if ch == "/" and nxt == "*":
            end = sql.find("*/", i + 2)
            if end == -1:
                raise DataCheckError("Unterminated SQL block comment")
            if "/*" in sql[i + 2 : end]:
                raise DataCheckError("Nested SQL block comments are forbidden")
            i = end + 2
            out.append(" ")
            continue
        # 拒绝 PG 扩展转义字符串 E'...' 与 Unicode 字面量 U&'...'，防反斜杠转义脱同步
        prev_ch = sql[i - 1] if i > 0 else ""
        if ch in {"e", "E"} and nxt == "'" and not (prev_ch.isalnum() or prev_ch == "_"):
            raise DataCheckError("SQL escaped string literals (E'...') are forbidden")
        if (
            ch in {"u", "U"}
            and nxt == "&"
            and i + 2 < n
            and sql[i + 2] in {"'", '"'}
            and not (prev_ch.isalnum() or prev_ch == "_")
        ):
            raise DataCheckError("SQL unicode escaped literals (U&'...' / U&\"...\") are forbidden")
        # 单引号字符串字面量（标准 SQL '' 转义）
        if ch == "'":
            i += 1
            closed = False
            while i < n:
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    closed = True
                    i += 1
                    break
                i += 1
            if not closed:
                raise DataCheckError("Unterminated SQL string literal")
            out.append(" '' ")
            continue
        # 双引号标识符保留字母内容便于识别函数名/表名
        if ch == '"':
            i += 1
            closed = False
            while i < n:
                if sql[i] == '"':
                    if i + 1 < n and sql[i + 1] == '"':
                        i += 2
                        continue
                    closed = True
                    i += 1
                    break
                out.append(sql[i])
                i += 1
            if not closed:
                raise DataCheckError("Unterminated SQL quoted identifier")
            continue
        # 拒绝 PG 带标签美元引号 $tag$
        if ch == "$":
            if re.match(r"\$[a-zA-Z0-9_]*\$", sql[i:]):
                raise DataCheckError("SQL dollar-quoted literals ($tag$) are forbidden")
        out.append(ch)
        i += 1
    return "".join(out)


def validate_readonly_sql(sql: str, *, dialect: str) -> str:
    """强只读 SQL 词法前检：仅放行单条 SELECT 或 WITH ... SELECT，拦截写关键字与危险函数。"""
    raw = (sql or "").strip()
    if not raw:
        raise DataCheckError("SQL query must not be empty")
    stripped = _strip_sql_comments_and_literals(raw).strip()
    # 允许末尾至多一个分号，禁止任何语句中间的分号
    if stripped.endswith(";"):
        stripped = stripped[:-1].strip()
    if ";" in stripped:
        raise DataCheckError("Multiple SQL statements are forbidden")
    if not stripped:
        raise DataCheckError("SQL query contains only comments")

    first_word_match = re.match(r"^([a-zA-Z]+)", stripped)
    first_word = first_word_match.group(1).upper() if first_word_match else ""
    if first_word not in {"SELECT", "WITH"}:
        raise DataCheckError("Only single SELECT or WITH ... SELECT statements are allowed")
    if first_word == "WITH" and not re.search(r"\bSELECT\b", stripped, re.IGNORECASE):
        raise DataCheckError("WITH query must end with a SELECT statement")

    kw_match = _DISALLOWED_SQL_KEYWORDS_RE.search(stripped)
    if kw_match:
        raise DataCheckError(f"Disallowed SQL keyword detected: {kw_match.group(1).upper()}")
    if dialect == "postgres":
        fn_match = _DISALLOWED_PG_FUNCTIONS_RE.search(stripped)
        if fn_match:
            raise DataCheckError(
                f"Disallowed PostgreSQL function detected: {fn_match.group(1)}"
            )
    return raw.rstrip().rstrip(";")


def _coerce_result_size(payload: dict[str, Any]) -> dict[str, Any]:
    """序列化并检查单条数据校验返回值不超过 64 KiB。"""
    try:
        encoded = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
    except Exception as exc:
        raise DataCheckError("Data check result is not JSON serializable") from exc
    if len(encoded) > MAX_RESULT_BYTES:
        raise DataCheckError(
            f"Data check result exceeds maximum allowed size ({MAX_RESULT_BYTES} bytes)"
        )
    loaded = json.loads(encoded.decode("utf-8"))
    if not isinstance(loaded, dict):
        raise DataCheckError("Data check result must serialize to a JSON object")
    return loaded


def _resolve_platform_db_files(platform_db_path: str | None) -> set[Path]:
    """收集平台自身 SQLite DB 及其 -wal/-shm/-journal 旁路路径，严禁 data_checks 自读。"""
    if not platform_db_path or not platform_db_path.strip():
        return set()
    raw = platform_db_path.strip()
    if ":///" in raw:
        scheme_part, rest_part = raw.split(":///", 1)
        scheme_l = scheme_part.lower()
        if scheme_l == "sqlite" or scheme_l.startswith("sqlite+"):
            raw = unquote(rest_part.split("#", 1)[0].split("?", 1)[0]).strip()
        else:
            return set()
    elif raw.lower().startswith("sqlite://"):
        raw = unquote(raw[len("sqlite://") :].split("#", 1)[0].split("?", 1)[0]).strip()
    elif "://" in raw:
        return set()
    else:
        raw = unquote(raw.split("#", 1)[0].split("?", 1)[0]).strip()
    if not raw or raw == ":memory:":
        return set()
    base = Path(raw).resolve()
    return {
        base,
        Path(f"{base}-wal").resolve(),
        Path(f"{base}-shm").resolve(),
        Path(f"{base}-journal").resolve(),
    }


def _extract_sqlite_file_path(dsn: str) -> Path:
    raw = (dsn or "").strip()
    if not raw or ":memory:" in raw.lower():
        raise DataCheckError("SQLite data source must point to an explicit file path")
    if raw.startswith("sqlite:///"):
        path_str = unquote(raw[len("sqlite:///") :])
    elif raw.startswith("sqlite://"):
        raise DataCheckError("Invalid SQLite DSN format; use sqlite:///path/to/file.db")
    else:
        raise DataCheckError("SQLite DSN must start with sqlite:///")
    if not path_str or path_str.strip() == "" or ":memory:" in path_str.lower():
        raise DataCheckError("SQLite data source path must not be empty or :memory:")
    return Path(path_str)


def _execute_sqlite_check(
    dsn: str,
    sql: str,
    params: dict[str, Any],
    *,
    timeout_ms: int,
    sqlite_root: str,
    platform_db_path: str | None,
) -> dict[str, Any]:
    root_text = (sqlite_root or "").strip()
    if not root_text:
        raise DataCheckError(
            "SQLite data source requires DATA_SOURCE_SQLITE_ROOT to be configured"
        )
    root_dir = Path(root_text).resolve()
    target_path = _extract_sqlite_file_path(dsn).resolve()
    if not target_path.is_relative_to(root_dir):
        raise DataCheckError("SQLite data source path is outside DATA_SOURCE_SQLITE_ROOT")
    forbidden_files = _resolve_platform_db_files(platform_db_path)
    if target_path in forbidden_files or target_path.name.endswith(("-wal", "-shm")):
        raise DataCheckError("SQLite data source is forbidden from reading platform database files")
    if not target_path.is_file():
        raise DataCheckError("SQLite data source file does not exist")

    validated_sql = validate_readonly_sql(sql, dialect="sqlite")
    ro_uri = f"{target_path.as_uri()}?mode=ro"
    timeout_sec = max(0.5, min(30.0, timeout_ms / 1000.0))

    conn = sqlite3.connect(ro_uri, uri=True, timeout=timeout_sec)
    try:
        conn.row_factory = sqlite3.Row
        deadline = time.monotonic() + timeout_sec

        def _check_timeout() -> int:
            return 1 if time.monotonic() > deadline else 0

        conn.set_progress_handler(_check_timeout, 1000)

        def _authorizer(
            action: int,
            arg1: str | None,
            arg2: str | None,
            dbname: str | None,
            source: str | None,
        ) -> int:
            if action in _SQL_ALLOWED_AUTHORIZER_ACTIONS:
                return sqlite3.SQLITE_OK
            return sqlite3.SQLITE_DENY

        conn.set_authorizer(_authorizer)
        try:
            cursor = conn.execute(validated_sql, params)
            rows = [dict(row) for row in cursor.fetchmany(MAX_SQL_ROWS)]
        except sqlite3.OperationalError as exc:
            if "interrupted" in str(exc).lower():
                raise DataCheckError(
                    f"SQLite query exceeded timeout ({int(timeout_ms)}ms)"
                ) from exc
            raise
    finally:
        conn.set_progress_handler(None, 0)
        conn.close()

    return _coerce_result_size({"rows": rows, "row_count": len(rows)})


def _validate_and_parse_pg_dsn(
    dsn: str,
) -> tuple[str, int, str, str | None, str | None, dict[str, str]]:
    parsed = urlparse(dsn.strip())
    if parsed.scheme not in {"postgresql", "postgres", "postgresql+psycopg"}:
        raise DataCheckError("PostgreSQL DSN scheme must be postgresql:// or postgres://")
    host = parsed.hostname
    if not host:
        raise DataCheckError("PostgreSQL DSN must specify a host")
    port = int(parsed.port or 5432)
    dbname = (parsed.path or "").lstrip("/") or "postgres"
    user = unquote(parsed.username) if parsed.username is not None else None
    password = unquote(parsed.password) if parsed.password is not None else None
    safe_opts: dict[str, str] = {}
    for k, v in parse_qsl(parsed.query, keep_blank_values=False):
        if k not in _ALLOWED_PG_QUERY_PARAMS:
            raise DataCheckError(f"Disallowed PostgreSQL DSN query parameter: {k}")
        safe_opts[k] = v
    return host, port, dbname, user, password, safe_opts


def _convert_named_params_for_psycopg(
    sql: str, params: dict[str, Any]
) -> tuple[str, dict[str, Any]]:
    """将 ':name' 占位符安全转换为 psycopg3 的 '%(name)s'（避开单引号字面量内部）。"""
    out: list[str] = []
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch == "'":
            out.append(ch)
            i += 1
            while i < n:
                out.append(sql[i])
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        out.append(sql[i + 1])
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        if ch == ":" and (i == 0 or sql[i - 1] != ":"):
            m = _NAMED_PARAM_RE.match(sql, i)
            if m:
                name = m.group(1)
                if name not in params:
                    raise DataCheckError(f"Missing SQL parameter: {name}")
                out.append(f"%({name})s")
                i = m.end()
                continue
        if ch == "%":
            out.append("%%")
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out), dict(params)


def _normalize_ip_or_loopback(raw: str) -> tuple[str | None, bool]:
    """将 IP/IPv4-mapped IPv6 归一化为标准字符串，并标注是否属于回环地址段。"""
    cleaned = raw.strip().lower().strip("[]")
    if not cleaned:
        return None, False
    if cleaned == "localhost":
        return "127.0.0.1", True
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return None, False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return str(addr), bool(addr.is_loopback)


def _extract_authority_host_ports(
    raw_url: str,
    *,
    default_port: int,
    allow_multi_host: bool = False,
) -> list[tuple[str, int]]:
    """提取 DSN 中所有 (host, port) 节点，兼容 libpq 逗号分隔多主机连接串。"""
    if "://" not in raw_url:
        return []
    _scheme, remainder = raw_url.split("://", 1)
    sep_idx = len(remainder)
    for sep in ("/", "?", "#"):
        idx = remainder.find(sep)
        if idx != -1 and idx < sep_idx:
            sep_idx = idx
    authority = remainder[:sep_idx]
    host_spec = authority.rsplit("@", 1)[-1].strip()
    if not host_spec:
        return []
    entries = host_spec.split(",") if allow_multi_host else [host_spec]
    out: list[tuple[str, int]] = []
    for item in entries:
        token = item.strip()
        if not token:
            continue
        if token.startswith("["):
            end_b = token.find("]")
            if end_b == -1:
                continue
            h = token[1:end_b].strip()
            rest = token[end_b + 1 :]
            port = int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else default_port
            if h:
                out.append((h, port))
        elif token.count(":") > 1:
            out.append((token, default_port))
        elif ":" in token:
            h, p_raw = token.rsplit(":", 1)
            h = h.strip()
            port = int(p_raw) if p_raw.isdigit() else default_port
            if h:
                out.append((h, port))
        else:
            out.append((token, default_port))
    return out


def _hosts_may_alias_same_endpoint(
    target_host: str,
    target_ips: Sequence[str],
    platform_host: str,
    port: int,
) -> bool:
    """判定目标主机与平台基础设施主机是否同源（归一化 IPv4-mapped IPv6 与完整回环段）。"""
    t_host = target_host.strip().lower().strip("[]").rstrip(".")
    p_host = platform_host.strip().lower().strip("[]").rstrip(".")
    if t_host == p_host:
        return True

    t_norm_ip, t_is_loop = _normalize_ip_or_loopback(t_host)
    p_norm_ip, p_is_loop = _normalize_ip_or_loopback(p_host)

    target_ip_set: set[str] = set()
    target_has_loopback = t_is_loop
    if t_norm_ip:
        target_ip_set.add(t_norm_ip)
    for raw_ip in target_ips:
        norm_ip, is_loop = _normalize_ip_or_loopback(raw_ip)
        if norm_ip:
            target_ip_set.add(norm_ip)
        if is_loop:
            target_has_loopback = True

    platform_ip_set: set[str] = set()
    platform_has_loopback = p_is_loop
    if p_norm_ip:
        platform_ip_set.add(p_norm_ip)
    else:
        try:
            p_ips = resolve_and_pin_host_ips(p_host, port, allow_private_networks=True)
        except Exception:
            p_ips = ()
        for raw_ip in p_ips:
            norm_ip, is_loop = _normalize_ip_or_loopback(raw_ip)
            if norm_ip:
                platform_ip_set.add(norm_ip)
            if is_loop:
                platform_has_loopback = True

    if target_has_loopback and platform_has_loopback:
        return True
    return bool(target_ip_set & platform_ip_set)


def _extract_dsn_path_and_query(raw_url: str) -> tuple[str, str]:
    """从 DSN（兼容 libpq 逗号分隔多主机）中提取路径与查询字符串。"""
    if "://" not in raw_url:
        return "", ""
    _scheme, remainder = raw_url.split("://", 1)
    sep_idx = len(remainder)
    for sep in ("/", "?", "#"):
        idx = remainder.find(sep)
        if idx != -1 and idx < sep_idx:
            sep_idx = idx
    suffix = remainder[sep_idx:]
    parsed = urlparse(f"http://placeholder{suffix}")
    return parsed.path or "", parsed.query or ""


def _assert_not_platform_pg_target(
    host: str,
    port: int,
    dbname: str,
    pinned_ips: Sequence[str],
    platform_db_url: str | None,
) -> None:
    if not platform_db_url or not platform_db_url.strip():
        return
    cleaned = platform_db_url.strip()
    scheme = cleaned.split("://", 1)[0].lower() if "://" in cleaned else ""
    if scheme != "postgres" and not scheme.startswith("postgresql"):
        return
    path_part, _query = _extract_dsn_path_and_query(cleaned)
    p_db = path_part.lstrip("/") or "postgres"
    if dbname != p_db:
        return
    for p_host, p_port in _extract_authority_host_ports(
        cleaned, default_port=5432, allow_multi_host=True
    ):
        if port == p_port and _hosts_may_alias_same_endpoint(host, pinned_ips, p_host, port):
            raise DataCheckError(
                "PostgreSQL data source is forbidden from querying the platform database"
            )


def _assert_not_platform_redis_target(
    host: str,
    port: int,
    db_index: int,
    pinned_ips: Sequence[str],
    platform_redis_url: str | None,
) -> None:
    if not platform_redis_url or not platform_redis_url.strip():
        return
    cleaned = platform_redis_url.strip()
    scheme = cleaned.split("://", 1)[0].lower() if "://" in cleaned else ""
    if scheme not in {"redis", "rediss"}:
        return
    path_part, query_part = _extract_dsn_path_and_query(cleaned)
    p_db = 0
    path_db = path_part.lstrip("/")
    if path_db.isdigit():
        p_db = int(path_db)
    else:
        for qk, qv in parse_qsl(query_part, keep_blank_values=False):
            if qk.lower() == "db" and qv.isdigit():
                p_db = int(qv)
                break
    if db_index != p_db:
        return
    for p_host, p_port in _extract_authority_host_ports(
        cleaned, default_port=6379, allow_multi_host=False
    ):
        if port == p_port and _hosts_may_alias_same_endpoint(host, pinned_ips, p_host, port):
            raise DataCheckError(
                "Redis data source is forbidden from querying the platform Redis instance"
            )


def _execute_postgres_check(
    dsn: str,
    sql: str,
    params: dict[str, Any],
    *,
    timeout_ms: int,
    allow_private_networks: bool,
    allowed_target_hosts: Sequence[str],
    platform_db_url: str | None = None,
) -> dict[str, Any]:
    host, port, dbname, user, password, safe_opts = _validate_and_parse_pg_dsn(dsn)
    try:
        pinned_ips = resolve_and_pin_host_ips(
            host,
            port,
            allow_private_networks=allow_private_networks,
            allowed_hosts=allowed_target_hosts,
        )
    except SSRFBlockedError as exc:
        raise DataCheckError(f"PostgreSQL host blocked by security policy: {exc}") from exc
    _assert_not_platform_pg_target(host, port, dbname, pinned_ips, platform_db_url)

    validated_sql = validate_readonly_sql(sql, dialect="postgres")
    bound_sql, bound_params = _convert_named_params_for_psycopg(validated_sql, params)
    bounded_timeout_ms = max(500, min(30000, int(timeout_ms)))
    connect_timeout = max(1, min(30, int(safe_opts.get("connect_timeout", "5"))))

    try:
        import psycopg
        from psycopg.rows import dict_row
    except ImportError as exc:
        raise DataCheckError("psycopg driver is not installed") from exc

    # 会话级强只读 + 强制标准字符串语义（禁反斜杠转义）+ 语句超时，叠加 conn.read_only=True
    conn_kwargs: dict[str, Any] = {
        "host": host,
        "hostaddr": pinned_ips[0],
        "port": port,
        "dbname": dbname,
        "connect_timeout": connect_timeout,
        "options": (
            "-c default_transaction_read_only=on "
            "-c standard_conforming_strings=on "
            f"-c statement_timeout={bounded_timeout_ms}"
        ),
    }
    if user is not None:
        conn_kwargs["user"] = user
    if password is not None:
        conn_kwargs["password"] = password
    if "sslmode" in safe_opts:
        conn_kwargs["sslmode"] = safe_opts["sslmode"]

    # prepare_threshold=0 叠加 prepare=True 强制走 Extended Query 协议，禁止回退 Simple Query 多语句
    with psycopg.connect(
        **conn_kwargs,
        autocommit=False,
        prepare_threshold=0,
        row_factory=dict_row,
    ) as conn:
        conn.read_only = True
        with conn.cursor() as cur:
            if isinstance(cur, psycopg.Cursor):
                cur.execute(bound_sql, bound_params or None, prepare=True)
            else:
                cur.execute(bound_sql, bound_params or None)
            rows = [dict(r) for r in cur.fetchmany(MAX_SQL_ROWS)]
        conn.rollback()

    return _coerce_result_size({"rows": rows, "row_count": len(rows)})


def _execute_redis_check(
    dsn: str,
    cmd: str,
    args: list[str],
    *,
    timeout_ms: int,
    allow_private_networks: bool,
    allowed_target_hosts: Sequence[str],
    platform_redis_url: str | None = None,
) -> dict[str, Any]:
    upper_cmd = (cmd or "").strip().upper()
    if upper_cmd not in _ALLOWED_REDIS_CMDS:
        raise DataCheckError(f"Disallowed Redis command: {upper_cmd}")
    if not args or len(args) > 20:
        raise DataCheckError("Redis args count must be between 1 and 20")

    parsed = urlparse(dsn.strip())
    if parsed.scheme not in {"redis", "rediss"}:
        raise DataCheckError("Redis DSN scheme must be redis:// or rediss://")
    host = parsed.hostname
    if not host:
        raise DataCheckError("Redis DSN must specify a host")
    port = int(parsed.port or 6379)
    db_index = int((parsed.path or "/0").lstrip("/") or "0")
    use_tls = parsed.scheme == "rediss"
    try:
        pinned_ips = resolve_and_pin_host_ips(
            host,
            port,
            allow_private_networks=allow_private_networks,
            allowed_hosts=allowed_target_hosts,
        )
    except SSRFBlockedError as exc:
        raise DataCheckError(f"Redis host blocked by security policy: {exc}") from exc
    _assert_not_platform_redis_target(host, port, db_index, pinned_ips, platform_redis_url)

    try:
        import redis
    except ImportError as exc:
        raise DataCheckError("redis client library is not installed") from exc

    timeout_sec = max(0.5, min(30.0, timeout_ms / 1000.0))
    conn_kwargs: dict[str, Any] = {
        "host": pinned_ips[0],
        "port": port,
        "db": db_index,
        "decode_responses": True,
        "socket_connect_timeout": timeout_sec,
        "socket_timeout": timeout_sec,
    }
    if parsed.username is not None:
        conn_kwargs["username"] = unquote(parsed.username)
    if parsed.password is not None:
        conn_kwargs["password"] = unquote(parsed.password)
    if use_tls:
        conn_kwargs["ssl"] = True
        conn_kwargs["server_hostname"] = host

    client = redis.Redis(**conn_kwargs)
    try:
        if upper_cmd == "GET":
            raw_val: Any = client.get(args[0])
        elif upper_cmd == "MGET":
            raw_val = list(client.mget(args))
        elif upper_cmd == "HGET":
            if len(args) != 2:
                raise DataCheckError("HGET requires exactly 2 arguments (key, field)")
            raw_val = client.hget(args[0], args[1])
        elif upper_cmd == "HGETALL":
            if len(args) != 1:
                raise DataCheckError("HGETALL requires exactly 1 argument (key)")
            collected: dict[str, Any] = {}
            truncated = False
            for idx, (hk, hv) in enumerate(client.hscan_iter(args[0], count=100)):
                if idx >= MAX_REDIS_HGETALL_FIELDS:
                    truncated = True
                    break
                collected[str(hk)] = hv
            raw_val = {"fields": collected, "truncated": truncated}
        elif upper_cmd == "EXISTS":
            raw_val = int(client.exists(*args))
        elif upper_cmd == "TTL":
            raw_val = int(client.ttl(args[0]))
        elif upper_cmd == "LLEN":
            raw_val = int(client.llen(args[0]))
        elif upper_cmd == "SCARD":
            raw_val = int(client.scard(args[0]))
        elif upper_cmd == "ZSCORE":
            if len(args) != 2:
                raise DataCheckError("ZSCORE requires exactly 2 arguments (key, member)")
            raw_val = client.zscore(args[0], args[1])
        else:
            raise DataCheckError(f"Disallowed Redis command: {upper_cmd}")
    finally:
        client.close()

    return _coerce_result_size({"value": raw_val, "command": upper_cmd})


def run_data_checks(
    rules: Sequence[dict[str, Any]] | None,
    data_sources: dict[str, Any] | None,
    *,
    context_vars: dict[str, Any],
    global_vars: dict[str, Any],
    sensitive_values: Sequence[str] = (),
    allow_private_networks: bool = True,
    allowed_target_hosts: Sequence[str] = (),
    sqlite_root: str = "",
    platform_db_path: str | None = None,
    platform_redis_url: str | None = None,
    extracted_out: dict[str, Any] | None = None,
    sensitive_out: list[str] | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """顺序执行用例级只读 data_checks，返回 (断言结果列表, 错误列表)。"""
    if not rules:
        return [], []
    if len(rules) > MAX_DATA_CHECKS_PER_CASE:
        return [
            {
                "type": "data_check",
                "target": "data_checks",
                "expected": f"<= {MAX_DATA_CHECKS_PER_CASE}",
                "actual": len(rules),
                "passed": False,
                "error": f"At most {MAX_DATA_CHECKS_PER_CASE} data_checks are allowed per case",
            }
        ], [f"Too many data_checks ({len(rules)} > {MAX_DATA_CHECKS_PER_CASE})"]

    ds_map = data_sources if isinstance(data_sources, dict) else {}
    assertion_results: list[dict[str, Any]] = []
    errors: list[str] = []
    all_secrets = list(sensitive_values)

    for rule in rules:
        if not isinstance(rule, dict):
            continue
        rule_name = str(rule.get("name") or "data_check").strip()
        source_name = str(rule.get("source") or "").strip()
        target_label = f"{source_name}:{rule_name}" if source_name else rule_name
        ds_cfg = ds_map.get(source_name)
        if not isinstance(ds_cfg, dict):
            msg = f"Unknown data_source '{source_name}' in environment"
            assertion_results.append(
                {
                    "type": "data_check",
                    "target": target_label,
                    "expected": "valid data_source",
                    "actual": None,
                    "passed": False,
                    "error": msg,
                }
            )
            errors.append(msg)
            continue

        ds_type = str(ds_cfg.get("type") or "").strip().lower()
        raw_dsn = str(ds_cfg.get("dsn") or "")
        dsn_errors: list[str] = []
        rendered_dsn = render_template(
            raw_dsn,
            context_vars=context_vars,
            global_vars=global_vars,
            render_errors=dsn_errors,
        )
        dsn_unresolved = find_unresolved_placeholders(rendered_dsn)
        if dsn_unresolved or dsn_errors:
            msg = f"Data source '{source_name}' DSN contains unresolved placeholders"
            assertion_results.append(
                {
                    "type": "data_check",
                    "target": target_label,
                    "expected": "resolved DSN",
                    "actual": None,
                    "passed": False,
                    "error": msg,
                }
            )
            errors.append(msg)
            continue
        raw_timeout_sec = ds_cfg.get("timeout_seconds")
        if raw_timeout_sec is not None:
            timeout_ms = max(500, min(10000, int(float(raw_timeout_sec) * 1000)))
        else:
            timeout_ms = max(500, min(10000, int(ds_cfg.get("timeout_ms") or 3000)))

        try:
            if rule.get("sql"):
                raw_sql = str(rule["sql"])
                raw_params = rule.get("params") if isinstance(rule.get("params"), dict) else {}
                p_errors: list[str] = []
                rendered_params = render_template(
                    raw_params,
                    context_vars=context_vars,
                    global_vars=global_vars,
                    render_errors=p_errors,
                )
                p_unresolved = find_unresolved_placeholders(rendered_params)
                if p_unresolved or p_errors:
                    raise DataCheckError(
                        f"Unresolved placeholders in data_check '{rule_name}' params"
                    )
                if ds_type == "sqlite":
                    result_payload = _execute_sqlite_check(
                        str(rendered_dsn),
                        raw_sql,
                        dict(rendered_params),
                        timeout_ms=timeout_ms,
                        sqlite_root=sqlite_root,
                        platform_db_path=platform_db_path,
                    )
                elif ds_type in {"postgres", "postgresql"}:
                    pg_extra: dict[str, Any] = (
                        {"platform_db_url": platform_db_path} if platform_db_path else {}
                    )
                    result_payload = _execute_postgres_check(
                        str(rendered_dsn),
                        raw_sql,
                        dict(rendered_params),
                        timeout_ms=timeout_ms,
                        allow_private_networks=allow_private_networks,
                        allowed_target_hosts=allowed_target_hosts,
                        **pg_extra,
                    )
                else:
                    raise DataCheckError(
                        f"Data source '{source_name}' type '{ds_type}' does not support SQL"
                    )
            elif rule.get("redis_cmd"):
                if ds_type != "redis":
                    raise DataCheckError(
                        f"Data source '{source_name}' type '{ds_type}' does not support Redis"
                    )
                raw_args = list(rule.get("redis_args") or [])
                r_errors: list[str] = []
                rendered_args = render_template(
                    raw_args,
                    context_vars=context_vars,
                    global_vars=global_vars,
                    render_errors=r_errors,
                )
                r_unresolved = find_unresolved_placeholders(rendered_args)
                if r_unresolved or r_errors:
                    raise DataCheckError(
                        f"Unresolved placeholders in data_check '{rule_name}' redis_args"
                    )
                redis_extra: dict[str, Any] = (
                    {"platform_redis_url": platform_redis_url} if platform_redis_url else {}
                )
                result_payload = _execute_redis_check(
                    str(rendered_dsn),
                    str(rule["redis_cmd"]),
                    [str(a) for a in rendered_args],
                    timeout_ms=timeout_ms,
                    allow_private_networks=allow_private_networks,
                    allowed_target_hosts=allowed_target_hosts,
                    **redis_extra,
                )
            else:
                raise DataCheckError(f"data_check '{rule_name}' missing sql or redis_cmd")
        except Exception as exc:
            safe_err = str(
                redact_sensitive_payload(str(exc), all_secrets, mask_sensitive_keys=True)
            )
            assertion_results.append(
                {
                    "type": "data_check",
                    "target": target_label,
                    "expected": "query success",
                    "actual": None,
                    "passed": False,
                    "error": safe_err,
                }
            )
            errors.append(safe_err)
            continue

        extract_rules = rule.get("extract") or []
        if extract_rules:
            dc_local_sens: list[str] = []
            dc_extracted = extract_variables(
                result_payload,
                list(extract_rules),
                context_vars,
                extraction_errors=errors,
                sensitive_values=dc_local_sens,
            )
            if dc_local_sens:
                all_secrets.extend(dc_local_sens)
                if sensitive_out is not None:
                    sensitive_out.extend(dc_local_sens)
            if extracted_out is not None and dc_extracted:
                extracted_out.update(dc_extracted)

        sub_assertions = rule.get("assertions") or []
        if sub_assertions:
            checked = evaluate_assertions(
                sub_assertions,
                status_code=200,
                response_json=result_payload,
                duration_ms=0,
                context_vars=context_vars,
                global_vars=global_vars,
            )
            for item in checked:
                tagged = dict(item)
                tagged["target"] = (
                    f"{target_label} -> {item.get('target')}"
                    if item.get("target")
                    else target_label
                )
                assertion_results.append(
                    redact_sensitive_payload(tagged, all_secrets, mask_sensitive_keys=True)
                )
        else:
            assertion_results.append(
                {
                    "type": "data_check",
                    "target": target_label,
                    "expected": "query success",
                    "actual": result_payload.get("row_count", result_payload.get("value")),
                    "passed": True,
                    "error": None,
                }
            )

    return assertion_results, errors
