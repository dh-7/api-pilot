"""安全底座统一出口 Facade（SSRF 防护、静态加解密、脱敏与有界 YAML 解析）。"""

from __future__ import annotations

import socket  # noqa: F401  # 保留模块引用确保既有 monkeypatch 穿透

from api_pilot.core.sec.crypto import (
    SecretDecryptionError as SecretDecryptionError,
    decrypt_secret_dict as decrypt_secret_dict,
    decrypt_secret_value as decrypt_secret_value,
    encrypt_secret_dict as encrypt_secret_dict,
    encrypt_secret_value as encrypt_secret_value,
    encrypt_secret_value_v1 as encrypt_secret_value_v1,
    generate_api_token as generate_api_token,
    hash_api_token as hash_api_token,
    hash_password as hash_password,
    is_encrypted_secret as is_encrypted_secret,
    mask_secret_dict as mask_secret_dict,
    verify_password as verify_password,
)
from api_pilot.core.sec.redact import (
    _PLACEHOLDER_RE as _PLACEHOLDER_RE,
    UploadSizeExceededError as UploadSizeExceededError,
    _is_sensitive_key_name as _is_sensitive_key_name,
    mask_sensitive_value as mask_sensitive_value,
    mask_webhook_url as mask_webhook_url,
    read_upload_bytes_limited as read_upload_bytes_limited,
    redact_sensitive_payload as redact_sensitive_payload,
    sanitize_headers_snapshot as sanitize_headers_snapshot,
    sanitize_request_snapshot as sanitize_request_snapshot,
    sanitize_response_headers_snapshot as sanitize_response_headers_snapshot,
    strip_dsn_credentials as strip_dsn_credentials,
)
from api_pilot.core.sec.ssrf import (
    _REDIRECT_STATUSES as _REDIRECT_STATUSES,
    SSRFBlockedError as SSRFBlockedError,
    SSRFSafeAsyncBackend as SSRFSafeAsyncBackend,
    SSRFSafeSyncBackend as SSRFSafeSyncBackend,
    create_ssrf_safe_async_httpx_client as create_ssrf_safe_async_httpx_client,
    create_ssrf_safe_httpx_client as create_ssrf_safe_httpx_client,
    fetch_bytes_with_safe_redirects as fetch_bytes_with_safe_redirects,
    is_same_origin as is_same_origin,
    parse_csv_list as parse_csv_list,
    post_json_with_safe_redirects as post_json_with_safe_redirects,
    resolve_and_pin_host as resolve_and_pin_host,
    resolve_and_pin_host_ips as resolve_and_pin_host_ips,
    strip_cross_origin_headers as strip_cross_origin_headers,
    validate_outbound_url as validate_outbound_url,
    validate_outbound_url_async as validate_outbound_url_async,
    validate_static_outbound_url as validate_static_outbound_url,
)
from api_pilot.core.sec.yaml_guard import (
    safe_load_all_yaml_bounded as safe_load_all_yaml_bounded,
    safe_load_yaml_bounded as safe_load_yaml_bounded,
)
