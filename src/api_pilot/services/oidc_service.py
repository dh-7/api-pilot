"""企业级 OIDC / OAuth2 + PKCE 单点登录认证服务。"""

from __future__ import annotations

import base64
import hashlib
import re
import secrets
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt
from sqlalchemy import select
from sqlalchemy.orm import Session

from api_pilot.core.config import Settings, get_settings
from api_pilot.core.redis_coord import get_coordinator
from api_pilot.core.security import SSRFBlockedError, validate_outbound_url
from api_pilot.models import User
from api_pilot.models.base import utc_now
from api_pilot.services.auth_service import create_access_token

_USERNAME_SAFE_RE = re.compile(r"[^A-Za-z0-9._-]+")


class OIDCAuthError(RuntimeError):
    """OIDC 配置缺失、状态校验失败或令牌验签失败异常。"""

    def __init__(self, message: str, *, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


def _pkce_s256_challenge(code_verifier: str) -> str:
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


async def _fetch_oidc_discovery(
    settings: Settings,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    url = (settings.oidc_discovery_url or "").strip()
    if not url:
        raise OIDCAuthError("OIDC_DISCOVERY_URL is not configured", status_code=400)
    if transport is None:
        try:
            validate_outbound_url(
                url,
                allow_private_networks=settings.allow_private_network_urls,
            )
        except SSRFBlockedError as exc:
            raise OIDCAuthError(f"Blocked OIDC discovery URL: {exc}", status_code=400) from exc

    async with httpx.AsyncClient(transport=transport, timeout=10.0) as client:
        resp = await client.get(url)
    if resp.status_code >= 400:
        raise OIDCAuthError(
            f"OIDC discovery endpoint returned HTTP {resp.status_code}",
            status_code=502,
        )
    data = resp.json()
    if not isinstance(data, dict) or not data.get("authorization_endpoint"):
        raise OIDCAuthError("Invalid OIDC discovery document", status_code=502)
    return dict(data)


async def build_oidc_authorization_url(
    settings: Settings | None = None,
    *,
    redirect_uri: str | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, str]:
    """拉取 OIDC Discovery 文档，生成 PKCE 与防重放 state 并返回授权跳转 URL。"""
    active = settings or get_settings()
    if not active.oidc_enabled:
        raise OIDCAuthError("OIDC authentication is disabled", status_code=400)
    if not (active.oidc_client_id or "").strip():
        raise OIDCAuthError("OIDC_CLIENT_ID is not configured", status_code=400)

    discovery = await _fetch_oidc_discovery(active, transport=transport)
    eff_redirect = (redirect_uri or active.oidc_redirect_uri or "").strip()
    if not eff_redirect:
        raise OIDCAuthError("OIDC redirect_uri is required", status_code=400)

    state = secrets.token_urlsafe(24)
    nonce = secrets.token_urlsafe(24)
    code_verifier = secrets.token_urlsafe(48)
    challenge = _pkce_s256_challenge(code_verifier)

    get_coordinator(active).set_ephemeral(
        "oidc_state",
        state,
        {
            "nonce": nonce,
            "code_verifier": code_verifier,
            "redirect_uri": eff_redirect,
            "discovery": {
                "issuer": discovery.get("issuer", ""),
                "token_endpoint": discovery.get("token_endpoint", ""),
                "jwks_uri": discovery.get("jwks_uri", ""),
            },
        },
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
    auth_ep = str(discovery["authorization_endpoint"])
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
    settings: Settings | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[User, str, int]:
    """校验 state、以授权码与 PKCE 换取并验签 ID Token，自动匹配或建号后签发平台 JWT。"""
    active = settings or get_settings()
    if not active.oidc_enabled:
        raise OIDCAuthError("OIDC authentication is disabled", status_code=400)

    state_data = get_coordinator(active).pop_ephemeral("oidc_state", state)
    if state_data is None:
        raise OIDCAuthError("Invalid or expired OIDC state", status_code=401)

    discovery = dict(state_data.get("discovery") or {})
    token_ep = str(discovery.get("token_endpoint") or "")
    jwks_uri = str(discovery.get("jwks_uri") or "")
    issuer = str(discovery.get("issuer") or "")
    if not token_ep or not jwks_uri or not issuer:
        raise OIDCAuthError("Incomplete OIDC discovery metadata", status_code=502)

    if transport is None:
        for ep_url in (token_ep, jwks_uri):
            try:
                validate_outbound_url(
                    ep_url,
                    allow_private_networks=active.allow_private_network_urls,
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

    async with httpx.AsyncClient(transport=transport, timeout=10.0) as client:
        tok_resp = await client.post(token_ep, data=token_form)
        if tok_resp.status_code >= 400:
            raise OIDCAuthError(
                f"OIDC token exchange failed with HTTP {tok_resp.status_code}",
                status_code=401,
            )
        tok_json = tok_resp.json()
        id_token = tok_json.get("id_token") if isinstance(tok_json, dict) else None
        if not isinstance(id_token, str) or not id_token.strip():
            raise OIDCAuthError("OIDC token response missing id_token", status_code=401)

        jwks_resp = await client.get(jwks_uri)
        if jwks_resp.status_code >= 400:
            raise OIDCAuthError(
                f"OIDC JWKS endpoint returned HTTP {jwks_resp.status_code}",
                status_code=502,
            )
        jwks_data = jwks_resp.json()

    keys = jwks_data.get("keys") if isinstance(jwks_data, dict) else None
    if not isinstance(keys, list) or not keys:
        raise OIDCAuthError("OIDC JWKS contains no signing keys", status_code=502)

    try:
        header = jwt.get_unverified_header(id_token)
    except jwt.InvalidTokenError as exc:
        raise OIDCAuthError(f"Malformed OIDC id_token header: {exc}", status_code=401) from exc

    kid = header.get("kid")
    alg = str(header.get("alg") or "RS256")
    selected_jwk: dict[str, Any] | None = None
    for candidate in keys:
        if isinstance(candidate, dict) and (not kid or candidate.get("kid") == kid):
            selected_jwk = candidate
            break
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
    except jwt.PyJWTError as exc:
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
