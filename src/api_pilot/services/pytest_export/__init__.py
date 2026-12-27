"""独立 pytest + httpx 测试代码包导出子包。

对外统一重导出模板常量、脱敏辅助与 ZIP 打包核心入口，
保持与原 `api_pilot.services.pytest_exporter` 模块符号完全兼容。
"""

from __future__ import annotations

from api_pilot.services.pytest_export.packager import (
    _build_test_suite_py,
    _expand_suite_cases,
    export_cases_as_pytest_zip,
    export_suite_as_pytest_zip,
)
from api_pilot.services.pytest_export.sanitizer import (
    _IDENT_SANITIZE_RE,
    _PLACEHOLDER_VAR_RE,
    _RAW_SECRET_HINT_RE,
    _SENSITIVE_COOKIE_KEY_RE,
    _SENSITIVE_HEADER_KEYS,
    _case_to_export_dict,
    _collect_secret_keys_from_cases,
    _sanitize_cookies,
    _sanitize_headers,
    _sanitize_raw_body_for_export,
    sanitize_test_func_name,
)
from api_pilot.services.pytest_export.templates import (
    _CONFTEST_PY,
    _HELPERS_PY,
    _HOOKS_PY,
)

__all__ = [
    "_CONFTEST_PY",
    "_HELPERS_PY",
    "_HOOKS_PY",
    "_IDENT_SANITIZE_RE",
    "_PLACEHOLDER_VAR_RE",
    "_RAW_SECRET_HINT_RE",
    "_SENSITIVE_COOKIE_KEY_RE",
    "_SENSITIVE_HEADER_KEYS",
    "_build_test_suite_py",
    "_case_to_export_dict",
    "_collect_secret_keys_from_cases",
    "_expand_suite_cases",
    "_sanitize_cookies",
    "_sanitize_headers",
    "_sanitize_raw_body_for_export",
    "export_cases_as_pytest_zip",
    "export_suite_as_pytest_zip",
    "sanitize_test_func_name",
]
