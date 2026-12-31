"""企业级 OIDC / OAuth2 + PKCE 单点登录认证服务。"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import re
import secrets
import threading
import time
import weakref
from typing import Any
from urllib.parse import urlencode, urlsplit

import httpx
import jwt
from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.redis_coord import get_coordinator
from api_pilot.core.security import (
    SSRFBlockedError,
    create_ssrf_safe_async_httpx_client,
    parse_csv_list,
    validate_outbound_url,
)
from api_pilot.models import User
from api_pilot.models.base import utc_now
from api_pilot.services.auth_service import create_access_token

_USERNAME_SAFE_RE = re.compile(r"[^A-Za-z0-9._-]+")
_REAL_HTTPX_ASYNC_CLIENT = httpx.AsyncClient
_ALLOWED_OIDC_ALGS = frozenset(
    {
        "RS256",
        "RS384",
        "RS512",
        "ES256",
        "ES384",
        "ES512",
        "PS256",
        "PS384",
        "PS512",
        "EdDSA",
    }
)
_OIDC_ALG_TO_KTY: dict[str, str] = {
    "RS256": "RSA",
    "RS384": "RSA",
    "RS512": "RSA",
    "PS256": "RSA",
    "PS384": "RSA",
    "PS512": "RSA",
    "ES256": "EC",
    "ES384": "EC",
    "ES512": "EC",
    "EdDSA": "OKP",
}


class OIDCAuthError(RuntimeError):
    """OIDC 配置缺失、状态校验失败或令牌验签失败异常。"""

    def __init__(self, message: str, *, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


def _pkce_s256_challenge(code_verifier: str) -> str:
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _build_oidc_http_client(
    settings: Settings,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> httpx.AsyncClient:
    if transport is not None or httpx.AsyncClient is not _REAL_HTTPX_ASYNC_CLIENT:
        return httpx.AsyncClient(transport=transport, follow_redirects=False, timeout=10.0)
    return create_ssrf_safe_async_httpx_client(
        allow_private_networks=settings.allow_private_network_urls,
        allowed_hosts=parse_csv_list(settings.allowed_target_hosts),
        follow_redirects=False,
        timeout=10.0,
    )


_OIDC_META_CACHE_TTL_SECONDS = 300.0
_JWKS_FORCE_REFRESH_COOLDOWN_SECONDS = 30.0
_OIDC_CACHE_LOCK = threading.Lock()
_DISCOVERY_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_JWKS_CACHE: dict[str, tuple[float, list[dict[str, Any]]]] = {}
_JWKS_FORCE_REFRESH_AT: dict[str, float] = {}
_JWKS_REFRESH_LOCKS: weakref.WeakKeyDictionary[
    asyncio.AbstractEventLoop, dict[str, asyncio.Lock]
] = weakref.WeakKeyDictionary()


def clear_oidc_caches() -> None:
    """清空进程内 OIDC Discovery 与 JWKS 元数据缓存及冷却状态。"""
    with _OIDC_CACHE_LOCK:
        _DISCOVERY_CACHE.clear()
        _JWKS_CACHE.clear()
        _JWKS_FORCE_REFRESH_AT.clear()


async def _fetch_oidc_discovery(
    settings: Settings,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    force_refresh: bool = False,
) -> dict[str, Any]:
    url = (settings.oidc_discovery_url or "").strip()
    if not url:
        raise OIDCAuthError("OIDC_DISCOVERY_URL is not configured", status_code=400)

    if not force_refresh:
        now = time.monotonic()
        with _OIDC_CACHE_LOCK:
            cached = _DISCOVERY_CACHE.get(url)
            if cached is not None and (now - cached[0]) < _OIDC_META_CACHE_TTL_SECONDS:
                return dict(cached[1])

    if transport is None:
        try:
            # 保留模块级 validate_outbound_url 符号，兼顾线程池卸载与测试 monkeypatch 穿透
            await asyncio.to_thread(
                validate_outbound_url,
                url,
                allow_private_networks=settings.allow_private_network_urls,
                allowed_hosts=parse_csv_list(settings.allowed_target_hosts),
            )
        except SSRFBlockedError as exc:
            raise OIDCAuthError(f"Blocked OIDC discovery URL: {exc}", status_code=400) from exc

    try:
        async with _build_oidc_http_client(settings, transport=transport) as client:
            resp = await client.get(url)
    except httpx.HTTPError as exc:
        raise OIDCAuthError(
            f"Failed to fetch OIDC discovery document: {exc}",
            status_code=502,
        ) from exc
    if resp.status_code >= 400:
        raise OIDCAuthError(
            f"OIDC discovery endpoint returned HTTP {resp.status_code}",
            status_code=502,
        )
    try:
        data = resp.json()
    except ValueError as exc:
        raise OIDCAuthError(
            f"OIDC discovery returned invalid JSON: {exc}",
            status_code=502,
        ) from exc
    if not isinstance(data, dict) or not data.get("authorization_endpoint"):
        raise OIDCAuthError("Invalid OIDC discovery document", status_code=502)
    doc = dict(data)
    with _OIDC_CACHE_LOCK:
        _DISCOVERY_CACHE[url] = (time.monotonic(), dict(doc))
    return doc


def _mark_jwks_refresh_failure(jwks_uri: str) -> None:
    """记录失败冷却窗口，防止 IdP 故障期并发/重试刷新风暴。"""
    with _OIDC_CACHE_LOCK:
        _JWKS_FORCE_REFRESH_AT[jwks_uri] = time.monotonic()


def _get_jwks_refresh_lock(jwks_uri: str) -> asyncio.Lock:
    """按事件循环与 jwks_uri 分桶获取 single-flight 锁，避免跨 loop 复用 asyncio.Lock。"""
    loop = asyncio.get_running_loop()
    with _OIDC_CACHE_LOCK:
        per_loop = _JWKS_REFRESH_LOCKS.get(loop)
        if per_loop is None:
            per_loop = {}
            _JWKS_REFRESH_LOCKS[loop] = per_loop
        lock = per_loop.get(jwks_uri)
        if lock is None:
            lock = asyncio.Lock()
            per_loop[jwks_uri] = lock
        return lock


async def _fetch_oidc_jwks_keys(
    jwks_uri: str,
    settings: Settings,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    force_refresh: bool = False,
) -> list[dict[str, Any]]:
    now = time.monotonic()
    with _OIDC_CACHE_LOCK:
        cached = _JWKS_CACHE.get(jwks_uri)
        if not force_refresh and cached is not None:
            if (now - cached[0]) < _OIDC_META_CACHE_TTL_SECONDS:
                return [dict(item) for item in cached[1]]

    lock = _get_jwks_refresh_lock(jwks_uri)
    async with lock:
        # 获锁后二次检查缓存与冷却窗口，确保并发协程只触发一次上游刷新
        now = time.monotonic()
        with _OIDC_CACHE_LOCK:
            cached = _JWKS_CACHE.get(jwks_uri)
            if not force_refresh:
                if cached is not None and (now - cached[0]) < _OIDC_META_CACHE_TTL_SECONDS:
                    return [dict(item) for item in cached[1]]
            last_forced = _JWKS_FORCE_REFRESH_AT.get(jwks_uri)
            if (
                last_forced is not None
                and (now - last_forced) < _JWKS_FORCE_REFRESH_COOLDOWN_SECONDS
            ):
                if cached is not None:
                    return [dict(item) for item in cached[1]]
                raise OIDCAuthError(
                    "OIDC JWKS refresh is cooling down after a recent failure",
                    status_code=502,
                )
            if force_refresh:
                # 请求前即写入冷却时间，上游失败时同样触发冷却，杜绝刷新风暴
                _JWKS_FORCE_REFRESH_AT[jwks_uri] = now

        try:
            async with _build_oidc_http_client(settings, transport=transport) as client:
                jwks_resp = await client.get(jwks_uri)
        except httpx.HTTPError as exc:
            _mark_jwks_refresh_failure(jwks_uri)
            raise OIDCAuthError(f"Failed to fetch OIDC JWKS: {exc}", status_code=502) from exc
        if jwks_resp.status_code >= 400:
            _mark_jwks_refresh_failure(jwks_uri)
            raise OIDCAuthError(
                f"OIDC JWKS endpoint returned HTTP {jwks_resp.status_code}",
                status_code=502,
            )
        try:
            jwks_data = jwks_resp.json()
        except ValueError as exc:
            _mark_jwks_refresh_failure(jwks_uri)
            raise OIDCAuthError(
                f"OIDC JWKS returned invalid JSON: {exc}", status_code=502
            ) from exc
        raw_keys = jwks_data.get("keys") if isinstance(jwks_data, dict) else None
        if not isinstance(raw_keys, list) or not raw_keys:
            _mark_jwks_refresh_failure(jwks_uri)
            raise OIDCAuthError("OIDC JWKS contains no signing keys", status_code=502)
        keys = [dict(item) for item in raw_keys if isinstance(item, dict)]
        now_done = time.monotonic()
        with _OIDC_CACHE_LOCK:
            _JWKS_CACHE[jwks_uri] = (now_done, [dict(item) for item in keys])
            if force_refresh:
                _JWKS_FORCE_REFRESH_AT[jwks_uri] = now_done
        return keys


async def build_oidc_authorization_url(
    settings: Settings | None = None,
    *,
    redirect_uri: str | None = None,
    binding_hash: str | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, str]:
    """拉取 OIDC Discovery 文档，生成 PKCE 与防重放/防 Login CSRF state 并返回授权跳转 URL。"""
    active = settings or get_settings()
    if not active.oidc_enabled:
        raise OIDCAuthError("OIDC authentication is disabled", status_code=400)
    if not (active.oidc_client_id or "").strip():
        raise OIDCAuthError("OIDC_CLIENT_ID is not configured", status_code=400)

    configured_redirect = (active.oidc_redirect_uri or "").strip()
    if not configured_redirect:
        raise OIDCAuthError("OIDC_REDIRECT_URI is required", status_code=400)
    if (
        redirect_uri is not None
        and redirect_uri.strip()
        and redirect_uri.strip() != configured_redirect
    ):
        raise OIDCAuthError(
            "OIDC redirect_uri does not match configured callback",
            status_code=400,
        )
    eff_redirect = configured_redirect

    discovery = await _fetch_oidc_discovery(active, transport=transport)

    state = secrets.token_urlsafe(24)
    nonce = secrets.token_urlsafe(24)
    code_verifier = secrets.token_urlsafe(48)
    challenge = _pkce_s256_challenge(code_verifier)

    state_payload: dict[str, Any] = {
        "nonce": nonce,
        "code_verifier": code_verifier,
        "redirect_uri": eff_redirect,
        "discovery": {
            "issuer": discovery.get("issuer", ""),
            "token_endpoint": discovery.get("token_endpoint", ""),
            "jwks_uri": discovery.get("jwks_uri", ""),
        },
    }
    if binding_hash:
        state_payload["binding_hash"] = binding_hash

    await asyncio.to_thread(
        get_coordinator(active).set_ephemeral,
        "oidc_state",
        state,
        state_payload,
        ttl_seconds=300,
    )

    params = {
        "response_type": "code",
        "client_id": active.oidc_client_id.strip(),
        "redirect_uri": eff_redirect,
        "scope": (active.oidc_scopes or "openid profile email").strip(),
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    auth_ep = str(discovery["authorization_endpoint"]).strip()
    split_auth_ep = urlsplit(auth_ep)
    if (
        split_auth_ep.scheme.lower() not in {"http", "https"}
        or not split_auth_ep.netloc
        or "\r" in auth_ep
        or "\n" in auth_ep
    ):
        raise OIDCAuthError("Invalid OIDC authorization_endpoint scheme", status_code=502)
    sep = "&" if "?" in auth_ep else "?"
    return {"authorize_url": f"{auth_ep}{sep}{urlencode(params)}", "state": state}


def _synthesize_unique_username(
    db: Session,
    preferred: str | None,
    email: str | None,
    sub: str,
) -> str:
    raw = (preferred or "").strip()
    if not raw and email and "@" in email:
        raw = email.split("@", 1)[0].strip()
    if not raw:
        raw = f"oidc_{sub[:12]}"
    base = _USERNAME_SAFE_RE.sub("_", raw).strip("_.")[:80] or "oidc_user"
    candidate = base
    idx = 2
    while db.scalars(select(User).where(User.username == candidate)).first() is not None:
        suffix = f"_{idx}"
        candidate = f"{base[: 80 - len(suffix)]}{suffix}"
        idx += 1
    return candidate


async def complete_oidc_callback(
    db: Session,
    *,
    code: str,
    state: str,
    binding_cookie: str | None = None,
    settings: Settings | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[User, str, int]:
    """校验 state 与 Cookie 绑定、以授权码与 PKCE 换取并验签 ID Token 后签发平台 JWT。"""
    active = settings or get_settings()
    if not active.oidc_enabled:
        raise OIDCAuthError("OIDC authentication is disabled", status_code=400)

    if db.in_transaction():
        db.rollback()
    state_data = await asyncio.to_thread(
        get_coordinator(active).pop_ephemeral,
        "oidc_state",
        state,
    )
    if state_data is None:
        raise OIDCAuthError("Invalid or expired OIDC state", status_code=401)

    expected_binding = str(state_data.get("binding_hash") or "")
    if expected_binding:
        if not binding_cookie:
            raise OIDCAuthError("Missing OIDC state binding cookie", status_code=401)
        actual_binding = hashlib.sha256(binding_cookie.encode("utf-8")).hexdigest()
        if not hmac.compare_digest(actual_binding, expected_binding):
            raise OIDCAuthError("OIDC state binding mismatch", status_code=401)

    discovery = dict(state_data.get("discovery") or {})
    token_ep = str(discovery.get("token_endpoint") or "")
    jwks_uri = str(discovery.get("jwks_uri") or "")
    issuer = str(discovery.get("issuer") or "")
    if not token_ep or not jwks_uri or not issuer:
        raise OIDCAuthError("Incomplete OIDC discovery metadata", status_code=502)

    if transport is None:
        allowed_hosts = parse_csv_list(active.allowed_target_hosts)
        for ep_url in (token_ep, jwks_uri):
            try:
                await asyncio.to_thread(
                    validate_outbound_url,
                    ep_url,
                    allow_private_networks=active.allow_private_network_urls,
                    allowed_hosts=allowed_hosts,
                )
            except SSRFBlockedError as exc:
                raise OIDCAuthError(f"Blocked OIDC URL: {exc}", status_code=400) from exc

    token_form: dict[str, str] = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": str(state_data.get("redirect_uri") or active.oidc_redirect_uri),
        "client_id": active.oidc_client_id.strip(),
        "code_verifier": str(state_data.get("code_verifier") or ""),
    }
    if (active.oidc_client_secret or "").strip():
        token_form["client_secret"] = active.oidc_client_secret.strip()

    try:
        async with _build_oidc_http_client(active, transport=transport) as client:
            tok_resp = await client.post(token_ep, data=token_form)
            if tok_resp.status_code >= 400:
                raise OIDCAuthError(
                    f"OIDC token exchange failed with HTTP {tok_resp.status_code}",
                    status_code=401,
                )
            tok_json = tok_resp.json()
    except httpx.HTTPError as exc:
        raise OIDCAuthError(f"OIDC token endpoint request failed: {exc}", status_code=502) from exc
    except ValueError as exc:
        raise OIDCAuthError(
            f"OIDC token endpoint returned invalid JSON: {exc}",
            status_code=502,
        ) from exc
    id_token = tok_json.get("id_token") if isinstance(tok_json, dict) else None
    if not isinstance(id_token, str) or not id_token.strip():
        raise OIDCAuthError("OIDC token response missing id_token", status_code=401)

    try:
        header = jwt.get_unverified_header(id_token)
    except jwt.InvalidTokenError as exc:
        raise OIDCAuthError(f"Malformed OIDC id_token header: {exc}", status_code=401) from exc

    kid = header.get("kid")
    alg = str(header.get("alg") or "")
    if alg not in _ALLOWED_OIDC_ALGS:
        raise OIDCAuthError(f"Unsupported OIDC id_token algorithm: {alg!r}", status_code=401)
    expected_kty = _OIDC_ALG_TO_KTY[alg]

    def _pick_jwk(candidate_keys: list[dict[str, Any]]) -> dict[str, Any] | None:
        for candidate in candidate_keys:
            if candidate.get("use") not in (None, "sig"):
                continue
            if candidate.get("kty") and str(candidate.get("kty")) != expected_kty:
                continue
            if not kid or candidate.get("kid") == kid:
                return candidate
        return None

    keys = await _fetch_oidc_jwks_keys(jwks_uri, active, transport=transport)
    selected_jwk = _pick_jwk(keys)
    if selected_jwk is None:
        # 未知 kid 时强制刷新一次 JWKS 缓存以支持密钥轮转
        keys = await _fetch_oidc_jwks_keys(
            jwks_uri,
            active,
            transport=transport,
            force_refresh=True,
        )
        selected_jwk = _pick_jwk(keys)
    if selected_jwk is None:
        raise OIDCAuthError("No matching JWK found for OIDC id_token", status_code=401)

    try:
        signing_key = jwt.PyJWK.from_dict(selected_jwk).key
        claims = jwt.decode(
            id_token,
            signing_key,
            algorithms=[alg],
            audience=active.oidc_client_id.strip(),
            issuer=issuer,
        )
    except (jwt.PyJWTError, ValueError, KeyError, TypeError) as exc:
        raise OIDCAuthError(f"OIDC id_token verification failed: {exc}", status_code=401) from exc

    expected_nonce = str(state_data.get("nonce") or "")
    if expected_nonce and str(claims.get("nonce") or "") != expected_nonce:
        raise OIDCAuthError("OIDC id_token nonce mismatch", status_code=401)

    sub = str(claims.get("sub") or "").strip()
    if not sub:
        raise OIDCAuthError("OIDC id_token missing sub claim", status_code=401)

    user = db.scalars(
        select(User).where(
            User.auth_provider == "oidc",
            User.external_subject == sub,
        )
    ).first()
    if user is None:
        if not active.oidc_auto_create_user:
            raise OIDCAuthError(
                "SSO user does not exist and auto-provisioning is disabled",
                status_code=403,
            )
        email_val = claims.get("email")
        email_str = (
            str(email_val).strip()
            if isinstance(email_val, str) and email_val.strip()
            else None
        )
        pref = claims.get("preferred_username") or claims.get("name")
        pref_str = str(pref) if isinstance(pref, str) else None
        username = _synthesize_unique_username(db, pref_str, email_str, sub)
        user = User(
            username=username,
            email=email_str,
            password_hash="!oidc-managed",
            auth_provider="oidc",
            external_subject=sub,
            is_superadmin=False,
            is_active=True,
            token_version=1,
            must_change_password=False,
        )
        db.add(user)
        db.flush()
    elif not user.is_active:
        raise OIDCAuthError("OIDC user account is disabled", status_code=403)

    user.last_login_at = utc_now()
    db.commit()
    db.refresh(user)
    token, ttl_seconds = create_access_token(user, settings=active)
    return user, token, ttl_seconds


def create_oidc_exchange_code(
    settings: Settings | None,
    *,
    user_id: int,
    access_token: str,
    expires_in_seconds: int,
    ttl_seconds: int = 30,
) -> str:
    """生成短期一次性 OIDC 登录交换码（防止在 URL Query 中暴露长效 JWT）。"""
    active = settings or get_settings()
    exchange_code = secrets.token_urlsafe(32)
    get_coordinator(active).set_ephemeral(
        "oidc_exchange",
        exchange_code,
        {
            "user_id": int(user_id),
            "access_token": access_token,
            "expires_in_seconds": int(expires_in_seconds),
        },
        ttl_seconds=max(5, int(ttl_seconds)),
    )
    return exchange_code


def consume_oidc_exchange_code(
    db: Session,
    *,
    exchange_code: str,
    settings: Settings | None = None,
) -> tuple[User, str, int]:
    """原子消费一次性 OIDC 登录交换码并签发标准登录载荷。"""
    active = settings or get_settings()
    if not active.oidc_enabled:
        raise OIDCAuthError("OIDC authentication is disabled", status_code=400)
    payload = get_coordinator(active).pop_ephemeral("oidc_exchange", exchange_code.strip())
    if payload is None:
        raise OIDCAuthError("Invalid or expired OIDC exchange code", status_code=401)
    raw_uid = payload.get("user_id")
    token = str(payload.get("access_token") or "")
    ttl_seconds = int(payload.get("expires_in_seconds") or 0)
    if not isinstance(raw_uid, int) or not token:
        raise OIDCAuthError("Malformed OIDC exchange payload", status_code=401)
    user = db.get(User, raw_uid)
    if user is None or not user.is_active:
        raise OIDCAuthError("OIDC user account is missing or disabled", status_code=403)
    return user, token, ttl_seconds
