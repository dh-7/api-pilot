"""环境级自动鉴权（OAuth2 Client Credentials / http_login）与并发单飞 401 续期管理器。"""

from __future__ import annotations

import re
import threading
from contextlib import nullcontext
from typing import Any
from urllib.parse import urlsplit

import httpx

from api_pilot.core.sec.redact import JsonDepthLimitError, bounded_json_loads
from api_pilot.core.security import redact_sensitive_payload
from api_pilot.engine.extractor import (
    extract_variables,
    find_unresolved_placeholders,
    render_request_spec,
    render_template,
)
from api_pilot.engine.http_transport import (
    _BorrowedTransport,
    _build_target_url,
    _disable_cookie_persistence,
    _parse_response_cookies,
    _prepare_request_kwargs,
    _send_bounded_request,
)


class _EnvAuthManager:
    """环境级自动鉴权与并发单飞 401 透明续期管理器（全程脱敏）。"""

    def __init__(
        self,
        auth_config: dict[str, Any] | None,
        *,
        client: httpx.Client,
        base_url: str,
        service_urls: dict[str, Any] | None,
        global_vars: dict[str, Any],
        context_vars: dict[str, Any],
        sensitive_values: list[str],
        allow_private_networks: bool,
        allowed_target_hosts: tuple[str, ...],
        max_response_bytes: int,
        sensitive_lock: threading.Lock | None = None,
        write_shared_context: bool = True,
    ) -> None:
        self.cfg = dict(auth_config) if isinstance(auth_config, dict) and auth_config else {}
        self.enabled = bool(self.cfg.get("type"))
        self.client = client
        self.base_url = base_url
        self.service_urls = service_urls or {}
        self.global_vars = global_vars
        self.context_vars = context_vars
        self.sensitive_values = sensitive_values
        self.allow_private_networks = allow_private_networks
        self.allowed_target_hosts = allowed_target_hosts
        self.max_response_bytes = max_response_bytes
        self._sensitive_lock = sensitive_lock
        self._write_shared_context = bool(write_shared_context)
        self._lock = threading.Lock()
        self.token_epoch = 0
        self.refresh_count = 0
        self.max_refreshes = 5
        self.current_token: str | None = None
        self.last_status_code: int | None = None
        self._initialized = False
        self._init_error: str | None = None
        self._cached_auth_endpoint_key: tuple[str, str, str, int, str] | None = None

    @property
    def inject_header(self) -> str:
        return str(self.cfg.get("inject_header") or "Authorization").strip()

    @property
    def token_prefix(self) -> str:
        raw = self.cfg.get("token_prefix")
        return str(raw if raw is not None else "Bearer")

    @property
    def export_var(self) -> str:
        return str(self.cfg.get("export_var") or "access_token").strip()

    @property
    def refresh_on_401(self) -> bool:
        return bool(self.cfg.get("refresh_on_401", True))

    def _normalize_endpoint_key(
        self,
        method: str,
        raw_path: str,
        *,
        context_vars: dict[str, Any] | None = None,
        global_vars: dict[str, Any] | None = None,
    ) -> tuple[str, str, str, int, str] | None:
        """渲染并归一化端点为 (method, scheme, host, port, path)，忽略 query/尾斜杠。"""
        raw_str = str(raw_path or "").strip()
        if not raw_str:
            return None
        rendered = render_template(
            raw_str,
            context_vars=self.context_vars if context_vars is None else context_vars,
            global_vars=self.global_vars if global_vars is None else global_vars,
        )
        rendered_str = "" if rendered is None else str(rendered).strip()
        if not rendered_str or "{{" in rendered_str:
            return None
        try:
            target_url = _build_target_url(
                self.base_url,
                rendered_str,
                service_urls=self.service_urls,
            )
        except ValueError:
            return None
        parts = urlsplit(target_url)
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").lower()
        if not scheme or not host:
            return None
        port = parts.port or (443 if scheme == "https" else 80)
        norm_path = parts.path.rstrip("/") or "/"
        return str(method or "GET").upper(), scheme, host, port, norm_path

    def _get_auth_endpoint_key(self) -> tuple[str, str, str, int, str] | None:
        if self._cached_auth_endpoint_key is not None:
            return self._cached_auth_endpoint_key
        if not self.enabled:
            return None
        auth_type = str(self.cfg.get("type") or "")
        if auth_type == "oauth2_client_credentials":
            auth_method = "POST"
            auth_path = str(self.cfg.get("token_url") or "")
        elif auth_type == "http_login":
            auth_method = str(self.cfg.get("method") or "POST")
            auth_path = str(self.cfg.get("path_or_url") or "/login")
        else:
            return None
        return self._normalize_endpoint_key(auth_method, auth_path)

    def is_auth_endpoint_request(
        self,
        request_spec: dict[str, Any] | None,
        *,
        context_vars: dict[str, Any] | None = None,
        global_vars: dict[str, Any] | None = None,
    ) -> bool:
        """判定请求是否命中默认登录/令牌端点自身，用于跳过多余鉴权注入与 401 续期。"""
        if not self.enabled or not isinstance(request_spec, dict):
            return False
        auth_key = self._get_auth_endpoint_key()
        if auth_key is None:
            return False
        req_key = self._normalize_endpoint_key(
            str(request_spec.get("method") or "GET"),
            str(request_spec.get("path") or ""),
            context_vars=context_vars,
            global_vars=global_vars,
        )
        return req_key is not None and req_key == auth_key

    def _add_sensitive(self, raw_val: str | None) -> None:
        if not raw_val:
            return
        with (self._sensitive_lock or nullcontext()):
            if raw_val not in self.sensitive_values:
                self.sensitive_values.append(raw_val)

    def _build_auth_header_locked(self) -> tuple[str, str] | None:
        if not self.enabled or not self.current_token:
            return None
        prefix = self.token_prefix.strip()
        val = f"{prefix} {self.current_token}" if prefix else self.current_token
        return self.inject_header, val

    def get_auth_snapshot(self) -> tuple[int, str | None, tuple[str, str] | None]:
        """原子获取当前 (token_epoch, current_token, auth_header)，消除并发 401 竞态。"""
        with self._lock:
            return self.token_epoch, self.current_token, self._build_auth_header_locked()

    def _perform_handshake(self) -> str:
        auth_type = str(self.cfg.get("type") or "")
        with httpx.Client(
            transport=_BorrowedTransport(self.client._transport),
            follow_redirects=False,
            timeout=self.client.timeout,
        ) as auth_client:
            _disable_cookie_persistence(auth_client)
            if auth_type == "oauth2_client_credentials":
                def _render_oauth_field(field_name: str, raw_value: Any) -> str:
                    normalized = "" if raw_value is None else str(raw_value)
                    rendered = render_template(
                        normalized,
                        context_vars=self.context_vars,
                        global_vars=self.global_vars,
                    )
                    rendered_str = "" if rendered is None else str(rendered)
                    unresolved = find_unresolved_placeholders(rendered_str)
                    if unresolved:
                        raise ValueError(
                            f"OAuth2 {field_name} contains unresolved placeholder(s): "
                            f"{', '.join(unresolved)}"
                        )
                    return rendered_str.strip()

                token_url = _render_oauth_field("token_url", self.cfg.get("token_url"))
                if not token_url:
                    raise ValueError("OAuth2 token_url cannot be empty")
                client_id = _render_oauth_field("client_id", self.cfg.get("client_id"))
                scope = _render_oauth_field("scope", self.cfg.get("scope"))
                audience = _render_oauth_field("audience", self.cfg.get("audience"))
                secret_key = str(self.cfg.get("client_secret_key") or "").strip()
                secret_val = self.context_vars.get(secret_key)
                if secret_val is None:
                    secret_val = self.global_vars.get(secret_key)
                if not secret_val:
                    raise ValueError(
                        f"Environment secret_vars missing key {secret_key!r} for OAuth2 auth_config"
                    )
                secret_str = str(secret_val)
                self._add_sensitive(secret_str)
                form_data: dict[str, str] = {
                    "grant_type": "client_credentials",
                    "client_id": client_id,
                    "client_secret": secret_str,
                }
                if scope:
                    form_data["scope"] = scope
                if audience:
                    form_data["audience"] = audience
                target_url = _build_target_url(
                    self.base_url,
                    token_url,
                    service_urls=self.service_urls,
                )
                resp = _send_bounded_request(
                    auth_client,
                    {"method": "POST", "url": target_url, "data": form_data},
                    allow_private_networks=self.allow_private_networks,
                    allowed_target_hosts=self.allowed_target_hosts,
                    max_response_bytes=self.max_response_bytes,
                )
                self.last_status_code = resp.status_code
                if not (200 <= resp.status_code < 300):
                    raise RuntimeError(
                        f"OAuth2 token endpoint returned HTTP {resp.status_code}"
                    )
                try:
                    body = bounded_json_loads(resp.text, max_depth=64)
                except (JsonDepthLimitError, ValueError, RecursionError) as exc:
                    raise RuntimeError(
                        "OAuth2 token endpoint returned invalid or excessively nested JSON"
                    ) from exc
                if not isinstance(body, dict) or not body.get("access_token"):
                    raise RuntimeError("OAuth2 token response missing 'access_token'")
                token_val = str(body["access_token"])
            elif auth_type == "http_login":
                raw_req = {
                    "method": str(self.cfg.get("method") or "POST"),
                    "path": str(self.cfg.get("path_or_url") or "/login"),
                    "headers": dict(self.cfg.get("headers") or {}),
                    "query": {},
                    "json_body": self.cfg.get("json_body"),
                    "form_body": self.cfg.get("form_body"),
                }
                render_errs: list[str] = []
                rendered = render_request_spec(
                    raw_req,
                    context_vars=self.context_vars,
                    global_vars=self.global_vars,
                    render_errors=render_errs,
                )
                unresolved = find_unresolved_placeholders(rendered)
                if unresolved:
                    joined_unres = ", ".join(unresolved)
                    raise ValueError(
                        f"Unresolved placeholders in http_login auth_config: {joined_unres}"
                    )
                req_kwargs, _snap = _prepare_request_kwargs(
                    self.base_url,
                    rendered,
                    unresolved,
                    service_urls=self.service_urls,
                )
                resp = _send_bounded_request(
                    auth_client,
                    req_kwargs,
                    allow_private_networks=self.allow_private_networks,
                    allowed_target_hosts=self.allowed_target_hosts,
                    max_response_bytes=self.max_response_bytes,
                )
                self.last_status_code = resp.status_code
                if not (200 <= resp.status_code < 300):
                    raise RuntimeError(
                        f"http_login endpoint returned HTTP {resp.status_code}"
                    )
                resp_json: Any = None
                if resp.text:
                    try:
                        resp_json = bounded_json_loads(resp.text, max_depth=64)
                    except (JsonDepthLimitError, ValueError, RecursionError):
                        resp_json = None
                tmp_ctx: dict[str, Any] = {}
                extract_errs: list[str] = []
                local_sens: list[str] = []
                extract_variables(
                    resp_json,
                    [
                        {
                            "var_name": self.export_var,
                            "source": str(self.cfg.get("extract_source") or "json"),
                            "expression": str(self.cfg.get("extract_expr") or ""),
                            "required": True,
                            "sensitive": True,
                        }
                    ],
                    tmp_ctx,
                    response_headers=dict(resp.headers),
                    response_cookies=_parse_response_cookies(resp),
                    response_text=resp.text,
                    extraction_errors=extract_errs,
                    sensitive_values=local_sens,
                )
                for sv in local_sens:
                    self._add_sensitive(sv)
                if extract_errs or self.export_var not in tmp_ctx or not tmp_ctx[self.export_var]:
                    raise RuntimeError(
                        f"http_login failed to extract {self.export_var}: "
                        + ("; ".join(extract_errs) if extract_errs else "empty token")
                    )
                token_val = str(tmp_ctx[self.export_var])
            else:
                raise ValueError(f"Unsupported environment auth_config type: {auth_type!r}")

        self.current_token = token_val
        if self._write_shared_context:
            self.context_vars[self.export_var] = token_val
        self._add_sensitive(token_val)
        prefix = self.token_prefix.strip()
        if prefix:
            self._add_sensitive(f"{prefix} {token_val}")
        self.token_epoch += 1
        self._initialized = True
        self._cached_auth_endpoint_key = self._get_auth_endpoint_key()
        return token_val

    def ensure_initial(self) -> str | None:
        """执行初始鉴权握手（幂等单飞，锁内缓存失败）；失败时返回脱敏错误摘要而不抛出异常。"""
        if not self.enabled:
            return None
        with self._lock:
            if self._initialized and self.current_token:
                return None
            if self._init_error is not None:
                return self._init_error
            try:
                self._perform_handshake()
                return None
            except Exception as exc:
                with (self._sensitive_lock or nullcontext()):
                    snap_sens = tuple(self.sensitive_values)
                safe_msg = redact_sensitive_payload(
                    str(exc),
                    snap_sens,
                    mask_sensitive_keys=True,
                )
                err_msg = f"Environment auth_config handshake failed: {safe_msg}"
                self._init_error = err_msg
                return err_msg

    def refresh_if_needed(self, seen_epoch: int) -> bool:
        """并发单飞刷新 Token；若已有其他线程完成刷新则直接复用新 epoch。"""
        if not self.enabled or not self.refresh_on_401:
            return False
        with self._lock:
            if self.token_epoch != seen_epoch:
                return True
            if self.refresh_count >= self.max_refreshes:
                return False
            self.refresh_count += 1
            try:
                self._perform_handshake()
                return True
            except Exception:
                return False

    def should_refresh_for_case(
        self,
        raw_request: dict[str, Any],
        assertions: list[dict[str, Any]],
        poll_cfg: dict[str, Any] | None,
        *,
        rendered_request: dict[str, Any] | None = None,
        used_token: str | None = None,
    ) -> bool:
        if not self.enabled or not self.refresh_on_401:
            return False
        # 登录/令牌端点自身返回 401 绝不应触发自动续期重放
        if self.is_auth_endpoint_request(rendered_request or raw_request):
            return False
        # 若用例预期状态码包含 401（如鉴权失败/安全测试），严禁自动刷新掩盖 401
        all_rules = list(assertions)
        if isinstance(poll_cfg, dict) and isinstance(poll_cfg.get("until_assertions"), list):
            all_rules.extend(poll_cfg["until_assertions"])
        for rule in all_rules:
            if not isinstance(rule, dict) or rule.get("type") != "status_code":
                continue
            exp = rule.get("expected")
            if isinstance(exp, int) and exp == 401:
                return False
            if isinstance(exp, str) and "401" in exp:
                return False
            if isinstance(exp, list) and any(str(x).strip() == "401" for x in exp):
                return False

        # 用例显式覆盖注入头时，仅当引用 export_var 或（渲染后）已移除该覆写头才允许自动 401 续期
        inject_lower = self.inject_header.lower()
        export_pattern = re.compile(rf"\{{\{{\s*{re.escape(self.export_var)}\s*\}}\}}")
        if isinstance(rendered_request, dict):
            rendered_headers = rendered_request.get("headers") or {}
            if isinstance(rendered_headers, dict):
                for hk, hv in rendered_headers.items():
                    if str(hk).strip().lower() == inject_lower:
                        hv_str = "" if hv is None else str(hv)
                        # 显式置空或静态非托管令牌（如 invalid/expired）禁止 401 自动续期重试
                        if not hv_str.strip():
                            return False
                        with self._lock:
                            cur_tok = self.current_token
                        # 并行协程可能已刷新 current_token，同时比对快照 used_token 防误拒
                        if (used_token and used_token in hv_str) or (
                            cur_tok and cur_tok in hv_str
                        ):
                            return True
                        return False
            return True

        raw_headers = raw_request.get("headers") or {}
        if isinstance(raw_headers, dict):
            for hk, hv in raw_headers.items():
                if str(hk).strip().lower() == inject_lower:
                    hv_str = "" if hv is None else str(hv)
                    if not export_pattern.search(hv_str):
                        return False
        return True

class _MultiProfileAuthRegistry:
    """多角色身份槽位注册表：默认槽位兼容启动期握手，命名槽位单飞惰性初始化且并行零串权。"""

    def __init__(
        self,
        default_auth_config: dict[str, Any] | None,
        auth_profiles: dict[str, Any] | None,
        *,
        client: httpx.Client,
        base_url: str,
        service_urls: dict[str, Any] | None,
        global_vars: dict[str, Any],
        context_vars: dict[str, Any],
        sensitive_values: list[str],
        allow_private_networks: bool,
        allowed_target_hosts: tuple[str, ...],
        max_response_bytes: int,
        sensitive_lock: threading.Lock | None = None,
    ) -> None:
        self.default_manager = _EnvAuthManager(
            default_auth_config if isinstance(default_auth_config, dict) else None,
            client=client,
            base_url=base_url,
            service_urls=service_urls,
            global_vars=global_vars,
            context_vars=context_vars,
            sensitive_values=sensitive_values,
            allow_private_networks=allow_private_networks,
            allowed_target_hosts=allowed_target_hosts,
            max_response_bytes=max_response_bytes,
            sensitive_lock=sensitive_lock,
            write_shared_context=True,
        )
        self._profile_managers: dict[str, _EnvAuthManager] = {}
        if isinstance(auth_profiles, dict):
            for raw_name, raw_cfg in auth_profiles.items():
                name = str(raw_name).strip()
                if not name or not isinstance(raw_cfg, dict) or not raw_cfg.get("type"):
                    continue
                # 命名槽位严禁写入共享 context_vars，避免并行批次不同角色互相覆盖 Token
                self._profile_managers[name] = _EnvAuthManager(
                    raw_cfg,
                    client=client,
                    base_url=base_url,
                    service_urls=service_urls,
                    global_vars=global_vars,
                    context_vars={},
                    sensitive_values=sensitive_values,
                    allow_private_networks=allow_private_networks,
                    allowed_target_hosts=allowed_target_hosts,
                    max_response_bytes=max_response_bytes,
                    sensitive_lock=sensitive_lock,
                    write_shared_context=False,
                )

    @property
    def all_export_vars(self) -> frozenset[str]:
        names: set[str] = set()
        if self.default_manager.enabled:
            names.add(self.default_manager.export_var)
        for mgr in self._profile_managers.values():
            if mgr.enabled:
                names.add(mgr.export_var)
        return frozenset(names)

    def uses_default_profile(self, case_payload: dict[str, Any]) -> bool:
        """判定用例是否实际使用默认 auth_config 槽位（排除命名/none 槽位与登录端点自身）。"""
        if not self.default_manager.enabled or not isinstance(case_payload, dict):
            return False
        if str(case_payload.get("auth_profile") or "").strip():
            return False
        return not self.default_manager.is_auth_endpoint_request(case_payload.get("request"))

    def ensure_default_if_needed(self, cases: list[dict[str, Any]]) -> str | None:
        """仅当本次可执行集合包含使用默认槽位且非预跳过的用例时才执行启动期握手。"""
        if not self.default_manager.enabled:
            return None
        uses_default = any(
            not str(c.get("pre_skip_reason") or "").strip()
            and self.uses_default_profile(c)
            for c in cases
            if isinstance(c, dict)
        )
        if not uses_default:
            return None
        return self.default_manager.ensure_initial()

    def resolve_for_case(
        self,
        profile_name: str | None,
    ) -> tuple[_EnvAuthManager | None, str | None, bool]:
        """解析用例绑定的鉴权管理器；返回 (manager, error_msg, is_named_profile)。"""
        cleaned = str(profile_name).strip() if profile_name is not None else ""
        if not cleaned:
            return (
                self.default_manager if self.default_manager.enabled else None,
                None,
                False,
            )
        if cleaned.lower() == "none":
            return None, None, False
        mgr = self._profile_managers.get(cleaned)
        if mgr is None:
            return None, f"Unknown auth_profile '{cleaned}' in environment", True
        init_err = mgr.ensure_initial()
        if init_err is not None:
            return None, init_err, True
        return mgr, None, True


__all__ = ["_EnvAuthManager", "_MultiProfileAuthRegistry"]
