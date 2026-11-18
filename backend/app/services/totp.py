"""RFC 6238 TOTP and encrypted-at-rest MFA secrets/recovery credentials."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import struct
import time
import urllib.parse
from typing import Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.security import SecurityManager


def _encryption_key() -> bytes:
    configured = os.environ.get("COMPLYGUARD_MFA_ENCRYPTION_KEY", "").strip()
    production = os.environ.get("ENVIRONMENT", "development").casefold() in {"prod", "production"}
    if production and len(configured.encode("utf-8")) < 32:
        raise RuntimeError("Set a dedicated COMPLYGUARD_MFA_ENCRYPTION_KEY of at least 32 characters in production")
    material = configured or SecurityManager.DEFAULT_SECRET_KEY
    return hashlib.sha256(b"complyguard/mfa-secret/v1\0" + material.encode("utf-8")).digest()


def encrypt_secret(secret: str) -> str:
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(_encryption_key()).encrypt(nonce, secret.encode("ascii"), b"complyguard-mfa-v1")
    return base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")


def decrypt_secret(ciphertext: str) -> Optional[str]:
    try:
        value = base64.urlsafe_b64decode(ciphertext.encode("ascii"))
        if len(value) < 29:
            return None
        plain = AESGCM(_encryption_key()).decrypt(value[:12], value[12:], b"complyguard-mfa-v1")
        return plain.decode("ascii")
    except Exception:
        return None


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def provisioning_uri(secret: str, email: str, issuer: str = "ComplyGuard AI") -> str:
    label = urllib.parse.quote(f"{issuer}:{email}", safe="")
    return (f"otpauth://totp/{label}?secret={secret}&issuer={urllib.parse.quote(issuer)}"
            "&algorithm=SHA1&digits=6&period=30")


def totp_code(secret: str, counter: Optional[int] = None) -> str:
    key = base64.b32decode(secret + "=" * ((8 - len(secret) % 8) % 8), casefold=True)
    count = int(time.time() // 30) if counter is None else int(counter)
    digest = hmac.new(key, struct.pack(">Q", count), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def matched_totp_step(secret: str, code: str, now: Optional[float] = None) -> Optional[int]:
    if not isinstance(code, str) or len(code) != 6 or not code.isdigit():
        return None
    current = int((time.time() if now is None else now) // 30)
    for step in (current - 1, current, current + 1):
        if hmac.compare_digest(totp_code(secret, step), code):
            return step
    return None


def recovery_codes_key() -> bytes:
    configured = os.environ.get("COMPLYGUARD_MFA_RECOVERY_KEY", "").strip()
    production = os.environ.get("ENVIRONMENT", "development").casefold() in {"prod", "production"}
    if production and len(configured.encode("utf-8")) < 32:
        raise RuntimeError("Set a dedicated COMPLYGUARD_MFA_RECOVERY_KEY of at least 32 characters in production")
    material = configured or SecurityManager.DEFAULT_SECRET_KEY
    return hashlib.sha256(b"complyguard/mfa-recovery/v1\0" + material.encode("utf-8")).digest()


def recovery_hash(code: str) -> str:
    normalized = "".join(character for character in code.upper() if character.isalnum())
    return hmac.new(recovery_codes_key(), normalized.encode("ascii"), hashlib.sha256).hexdigest()


def new_recovery_codes(count: int = 10) -> list[str]:
    result = []
    for _ in range(count):
        value = base64.b32encode(secrets.token_bytes(10)).decode("ascii").rstrip("=")
        result.append(value[:8] + "-" + value[8:16])
    return result
