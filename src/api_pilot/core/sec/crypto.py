"""密钥静态加密（AES-256-GCM / enc:v1）、密码哈希与 API Token 生成工具。"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from api_pilot.core.config import get_settings
from api_pilot.core.sec.redact import mask_sensitive_value


class SecretDecryptionError(ValueError):
    """Raised when an enc:v1 ciphertext fails MAC verification or decoding."""



_ENC_V1_PREFIX = "enc:v1:"
_ENC_V2_PREFIX = "enc:v2:"
_PAT_PREFIX = "ap_live_"


def _resolve_encryption_master_key(secret_key: str | None = None) -> bytes:
    """解析静态加密主密钥：显式传参 > APIPILOT_ENCRYPTION_KEY > APIPILOT_SECRET_KEY。"""
    if secret_key is not None and secret_key != "":
        return secret_key.encode("utf-8")
    settings = get_settings()
    explicit_enc_key = (settings.apipilot_encryption_key or "").strip()
    master = explicit_enc_key or settings.apipilot_secret_key
    return master.encode("utf-8")


def _resolve_decryption_candidate_keys(secret_key: str | None = None) -> list[bytes]:
    """解析解密候选主密钥：显式传参仅返回单密钥，否则新密钥优先、旧密钥回退去重保序。"""
    if secret_key is not None and secret_key != "":
        return [secret_key.encode("utf-8")]
    settings = get_settings()
    candidates: list[bytes] = []
    explicit_enc_key = (settings.apipilot_encryption_key or "").strip()
    if explicit_enc_key:
        candidates.append(explicit_enc_key.encode("utf-8"))
    # 兼容旧版仅配置 APIPILOT_SECRET_KEY 时写入的密文；保留原始取值以与加密路径一致
    fallback_secret_key = settings.apipilot_secret_key or ""
    if fallback_secret_key.strip():
        fallback_master = fallback_secret_key.encode("utf-8")
        if fallback_master not in candidates:
            candidates.append(fallback_master)
    return candidates


def _derive_aead_subkeys_from_master(master: bytes) -> tuple[bytes, bytes]:
    """从主密钥派生 v1 加密与 MAC 子密钥。"""
    enc_key = hmac.new(master, b"apipilot-enc-subkey-v1", hashlib.sha256).digest()
    mac_key = hmac.new(master, b"apipilot-mac-subkey-v1", hashlib.sha256).digest()
    return enc_key, mac_key


def _derive_aead_subkeys(secret_key: str | None = None) -> tuple[bytes, bytes]:
    """Derive independent encryption and MAC subkeys from the application master secret."""
    return _derive_aead_subkeys_from_master(_resolve_encryption_master_key(secret_key))


def _derive_aesgcm_key_from_master(master: bytes) -> bytes:
    """从主密钥派生 256-bit AES-GCM 密钥。"""
    return hmac.new(master, b"apipilot-aesgcm-key-v2", hashlib.sha256).digest()


def _derive_aesgcm_key(secret_key: str | None = None) -> bytes:
    """从静态加密主密钥派生 256-bit AES-GCM 密钥。"""
    return _derive_aesgcm_key_from_master(_resolve_encryption_master_key(secret_key))


def _xor_keystream(data: bytes, enc_key: bytes, nonce: bytes) -> bytes:
    """XOR data with an HMAC-SHA256 counter-mode keystream."""
    out = bytearray(len(data))
    block_size = 32
    for block_idx in range((len(data) + block_size - 1) // block_size):
        counter_bytes = block_idx.to_bytes(4, "big")
        stream_block = hmac.new(enc_key, nonce + counter_bytes, hashlib.sha256).digest()
        start = block_idx * block_size
        end = min(start + block_size, len(data))
        for offset in range(end - start):
            out[start + offset] = data[start + offset] ^ stream_block[offset]
    return bytes(out)


def is_encrypted_secret(value: str | None) -> bool:
    """Return True if the string is stored in enc:v1 or enc:v2 envelope format."""
    return isinstance(value, str) and (
        value.startswith(_ENC_V2_PREFIX) or value.startswith(_ENC_V1_PREFIX)
    )


def encrypt_secret_value_v1(plaintext: str, *, secret_key: str | None = None) -> str:
    """Legacy Encrypt-then-MAC (enc:v1:<b64>) helper retained for compatibility testing."""
    if plaintext == "" or is_encrypted_secret(plaintext):
        return plaintext
    enc_key, mac_key = _derive_aead_subkeys(secret_key)
    nonce = secrets.token_bytes(16)
    raw_bytes = plaintext.encode("utf-8")
    ciphertext = _xor_keystream(raw_bytes, enc_key, nonce)
    tag = hmac.new(
        mac_key,
        _ENC_V1_PREFIX.encode("ascii") + nonce + ciphertext,
        hashlib.sha256,
    ).digest()[:16]
    token = base64.urlsafe_b64encode(nonce + ciphertext + tag).decode("ascii")
    return f"{_ENC_V1_PREFIX}{token}"


def encrypt_secret_value(
    plaintext: str,
    *,
    secret_key: str | None = None,
    force: bool = False,
) -> str:
    """使用标准 AES-256-GCM 对敏感字符串进行静态认证加密（enc:v2:<b64>）。

    当 force=True 时无条件加密外部明文输入，防止伪造 enc:v1:/enc:v2: 前缀跳过加密破坏密钥轮转。
    """
    if plaintext == "" or (not force and is_encrypted_secret(plaintext)):
        return plaintext
    aes_key = _derive_aesgcm_key(secret_key)
    nonce = secrets.token_bytes(12)
    raw_bytes = plaintext.encode("utf-8")
    ct_with_tag = AESGCM(aes_key).encrypt(nonce, raw_bytes, _ENC_V2_PREFIX.encode("ascii"))
    token = base64.urlsafe_b64encode(nonce + ct_with_tag).decode("ascii")
    return f"{_ENC_V2_PREFIX}{token}"


def decrypt_secret_value(
    value: str,
    *,
    secret_key: str | None = None,
    strict: bool = False,
) -> str:
    """解密 enc:v2 (AES-256-GCM) 或兼容历史 enc:v1 密文；非密文原样返回。"""
    if not isinstance(value, str):
        return value
    if value.startswith(_ENC_V2_PREFIX):
        b64_part = value[len(_ENC_V2_PREFIX) :]
        try:
            blob = base64.urlsafe_b64decode(b64_part.encode("ascii"))
        except Exception as exc:
            if strict:
                raise SecretDecryptionError("Malformed enc:v2 base64 payload") from exc
            return value
        if len(blob) < 28:
            if strict:
                raise SecretDecryptionError("Truncated enc:v2 ciphertext payload")
            return value
        nonce = blob[:12]
        ct_with_tag = blob[12:]
        aad = _ENC_V2_PREFIX.encode("ascii")
        last_exc: Exception | None = None
        for master in _resolve_decryption_candidate_keys(secret_key):
            aes_key = _derive_aesgcm_key_from_master(master)
            try:
                plaintext_bytes = AESGCM(aes_key).decrypt(nonce, ct_with_tag, aad)
            except Exception as exc:
                last_exc = exc
                continue
            return plaintext_bytes.decode("utf-8")
        raise SecretDecryptionError(
            "Secret decryption failed: AES-GCM authentication mismatch"
        ) from last_exc

    if not value.startswith(_ENC_V1_PREFIX):
        return value
    b64_part = value[len(_ENC_V1_PREFIX) :]
    try:
        blob = base64.urlsafe_b64decode(b64_part.encode("ascii"))
    except Exception as exc:
        if strict:
            raise SecretDecryptionError("Malformed enc:v1 base64 payload") from exc
        return value
    if len(blob) < 32:
        if strict:
            raise SecretDecryptionError("Truncated enc:v1 ciphertext payload")
        return value
    nonce = blob[:16]
    tag = blob[-16:]
    ciphertext = blob[16:-16]
    for master in _resolve_decryption_candidate_keys(secret_key):
        enc_key, mac_key = _derive_aead_subkeys_from_master(master)
        expected_tag = hmac.new(
            mac_key,
            _ENC_V1_PREFIX.encode("ascii") + nonce + ciphertext,
            hashlib.sha256,
        ).digest()[:16]
        if hmac.compare_digest(tag, expected_tag):
            plaintext_bytes = _xor_keystream(ciphertext, enc_key, nonce)
            return plaintext_bytes.decode("utf-8")
    raise SecretDecryptionError("Secret decryption failed: MAC authentication mismatch")


def encrypt_secret_dict(
    mapping: dict[str, Any] | None,
    *,
    secret_key: str | None = None,
    force: bool = False,
) -> dict[str, str]:
    """Encrypt all key-value pairs of a secret dictionary for database persistence."""
    if not isinstance(mapping, dict):
        return {}
    encrypted: dict[str, str] = {}
    for key, val in mapping.items():
        if val is None:
            continue
        str_val = str(val)
        encrypted[str(key)] = encrypt_secret_value(
            str_val,
            secret_key=secret_key,
            force=force,
        )
    return encrypted


def decrypt_secret_dict(
    mapping: dict[str, Any] | None,
    *,
    secret_key: str | None = None,
) -> dict[str, str]:
    """Decrypt all enc:v1 values in a secret dictionary into memory."""
    if not isinstance(mapping, dict):
        return {}
    decrypted: dict[str, str] = {}
    for key, val in mapping.items():
        if val is None:
            continue
        decrypted[str(key)] = decrypt_secret_value(str(val), secret_key=secret_key)
    return decrypted


def mask_secret_dict(mapping: dict[str, Any] | None) -> dict[str, str]:
    """Return a masked view of a secret dictionary (never exposing plaintext or raw ciphertext)."""
    if not isinstance(mapping, dict):
        return {}
    masked: dict[str, str] = {}
    for key, val in mapping.items():
        if val is None:
            continue
        try:
            plain = decrypt_secret_value(str(val))
        except SecretDecryptionError:
            plain = "****"
        # secret_vars 中一律视为真实机密，禁止因包含 {{...}} 跳过脱敏
        masked[str(key)] = (
            mask_sensitive_value(plain, allow_placeholder=False) if plain else "****"
        )
    return masked


def hash_password(password: str) -> str:
    """Hash a user password using random-salted scrypt."""
    salt = secrets.token_bytes(16)
    n_cost, r_cost, p_cost = 16384, 8, 1
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n_cost,
        r=r_cost,
        p=p_cost,
        dklen=32,
    )
    salt_b64 = base64.urlsafe_b64encode(salt).decode("ascii")
    dk_b64 = base64.urlsafe_b64encode(derived).decode("ascii")
    return f"scrypt${n_cost}${r_cost}${p_cost}${salt_b64}${dk_b64}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored scrypt hash in constant time."""
    if not stored_hash or not isinstance(stored_hash, str):
        return False
    parts = stored_hash.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n_cost = int(parts[1])
        r_cost = int(parts[2])
        p_cost = int(parts[3])
        salt = base64.urlsafe_b64decode(parts[4].encode("ascii"))
        expected_dk = base64.urlsafe_b64decode(parts[5].encode("ascii"))
        candidate_dk = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n_cost,
            r=r_cost,
            p=p_cost,
            dklen=len(expected_dk),
        )
    except Exception:
        return False
    return hmac.compare_digest(candidate_dk, expected_dk)


def generate_api_token() -> tuple[str, str, str]:
    """Generate a new Personal/CI API Token and return (raw_token, token_prefix, token_hash)."""
    random_part = secrets.token_urlsafe(24)
    raw_token = f"{_PAT_PREFIX}{random_part}"
    token_prefix = raw_token[:14]
    token_hash = hash_api_token(raw_token)
    return raw_token, token_prefix, token_hash


def hash_api_token(raw_token: str) -> str:
    """Compute SHA-256 hex digest of a raw API token."""
    return hashlib.sha256(raw_token.strip().encode("utf-8")).hexdigest()
