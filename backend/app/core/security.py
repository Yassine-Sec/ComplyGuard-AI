"""
ComplyGuard AI cryptographic utilities.
These helpers do not establish certification or replace an application security review.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from pathlib import Path
from typing import Dict, Any, Optional, Tuple


def _development_secret() -> str:
    configured = os.environ.get("COMPLYGUARD_SECRET_KEY")
    if configured:
        return configured
    # Stable local sessions and report digests across restarts; keep this file out of Git.
    secret_path = Path(__file__).resolve().parents[2] / "data" / ".dev_secret"
    secret_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        return secret_path.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        generated = secrets.token_hex(48)
        try:
            with secret_path.open("x", encoding="utf-8") as secret_file:
                secret_file.write(generated)
        except FileExistsError:
            return secret_path.read_text(encoding="utf-8").strip()
        try:
            secret_path.chmod(0o600)
        except OSError:
            pass
        return generated


class SecurityManager:
    """Password-hash, session-token, and digest helpers."""

    DEFAULT_SECRET_KEY = _development_secret()
    PBKDF2_ITERATIONS = 600_000  # OWASP & NIST SP 800-132 recommendation for PBKDF2-SHA256
    MIN_VERIFY_ITERATIONS = 100_000
    MAX_VERIFY_ITERATIONS = 2_000_000

    @classmethod
    def hash_password(cls, password: str) -> str:
        """Secure PBKDF2 password hashing with cryptographically random 16-byte salt."""
        salt = secrets.token_bytes(16)
        key = hashlib.pbkdf2_hmac(
            'sha256',
            password.encode('utf-8'),
            salt,
            cls.PBKDF2_ITERATIONS
        )
        # Format: iterations$salt_b64$hash_b64
        return f"{cls.PBKDF2_ITERATIONS}${base64.b64encode(salt).decode('ascii')}${base64.b64encode(key).decode('ascii')}"

    @classmethod
    def verify_password(cls, password: str, hashed_value: str) -> bool:
        """Verify password against stored PBKDF2 hash using constant-time comparison."""
        try:
            parts = hashed_value.split('$')
            if len(parts) != 3:
                return False
            iterations = int(parts[0])
            if not cls.MIN_VERIFY_ITERATIONS <= iterations <= cls.MAX_VERIFY_ITERATIONS:
                return False
            salt = base64.b64decode(parts[1].encode('ascii'), validate=True)
            stored_key = base64.b64decode(parts[2].encode('ascii'), validate=True)
            if len(salt) != 16 or len(stored_key) != hashlib.sha256().digest_size:
                return False
            new_key = hashlib.pbkdf2_hmac(
                'sha256',
                password.encode('utf-8'),
                salt,
                iterations
            )
            return hmac.compare_digest(stored_key, new_key)
        except Exception:
            return False

    @classmethod
    def create_jwt(cls, payload: Dict[str, Any], expires_in_seconds: int = 86400) -> str:
        """Generate a tamper-proof JWT token with HMAC-SHA256 signature."""
        header = {"alg": "HS256", "typ": "JWT"}
        now = int(time.time())
        token_payload = {
            **payload,
            "iat": now,
            "exp": now + expires_in_seconds,
            "iss": "complyguard-ai"
        }

        def _b64url(data: bytes) -> str:
            return base64.urlsafe_b64encode(data).decode('ascii').rstrip('=')

        header_b64 = _b64url(json.dumps(header, separators=(',', ':')).encode('utf-8'))
        payload_b64 = _b64url(json.dumps(token_payload, separators=(',', ':')).encode('utf-8'))
        signing_input = f"{header_b64}.{payload_b64}".encode('ascii')

        signature = hmac.new(
            cls.DEFAULT_SECRET_KEY.encode('utf-8'),
            signing_input,
            hashlib.sha256
        ).digest()
        signature_b64 = _b64url(signature)

        return f"{header_b64}.{payload_b64}.{signature_b64}"

    @classmethod
    def decode_jwt(cls, token: str) -> Optional[Dict[str, Any]]:
        """Verify signature and expiration of a JWT token."""
        try:
            parts = token.split('.')
            if len(parts) != 3:
                return None
            header_b64, payload_b64, sig_b64 = parts

            def _b64decode(s: str) -> bytes:
                if not s or not re.fullmatch(r"[A-Za-z0-9_-]+", s):
                    raise ValueError("Invalid base64url segment")
                padding = 4 - (len(s) % 4)
                if padding != 4:
                    s += '=' * padding
                decoded = base64.urlsafe_b64decode(s.encode('ascii'))
                canonical = base64.urlsafe_b64encode(decoded).decode('ascii').rstrip('=')
                if not hmac.compare_digest(canonical, s.rstrip('=')):
                    raise ValueError("Non-canonical base64url segment")
                return decoded

            header = json.loads(_b64decode(header_b64).decode('utf-8'))
            if header.get("alg") != "HS256" or header.get("typ") != "JWT":
                return None

            signing_input = f"{header_b64}.{payload_b64}".encode('ascii')
            expected_sig = hmac.new(
                cls.DEFAULT_SECRET_KEY.encode('utf-8'),
                signing_input,
                hashlib.sha256
            ).digest()

            provided_sig = _b64decode(sig_b64)
            if not hmac.compare_digest(expected_sig, provided_sig):
                return None

            payload_bytes = _b64decode(payload_b64)
            payload = json.loads(payload_bytes.decode('utf-8'))

            now = time.time()
            # Reject unexpected issuers, missing subjects, future tokens, and expiry.
            if (payload.get("iss") != "complyguard-ai" or not payload.get("sub")
                    or not isinstance(payload.get("exp"), int) or payload["exp"] <= now
                    or not isinstance(payload.get("iat"), int) or payload["iat"] > now + 60):
                return None

            return payload
        except Exception:
            return None

    @classmethod
    def compute_audit_hash(
        cls,
        previous_hash: str,
        log_id: str,
        tenant_id: str,
        actor_email: str,
        action: str,
        resource_type: str,
        resource_id: str,
        payload_changes: Dict[str, Any],
        timestamp: str
    ) -> str:
        """
        Compute a cryptographically chained SHA-256 digest for audit records.
        Changing a stored event should invalidate later links; this does not make storage immutable.
        """
        canonical_payload = json.dumps(payload_changes, sort_keys=True, separators=(',', ':'))
        hash_input = (
            f"{previous_hash}|{log_id}|{tenant_id}|{actor_email}|{action}|"
            f"{resource_type}|{resource_id}|{canonical_payload}|{timestamp}"
        )
        return hashlib.sha256(hash_input.encode('utf-8')).hexdigest()

    @classmethod
    def generate_report_verification_hash(
        cls,
        report_number: str,
        tenant_id: str,
        model_name: str,
        risk_tier: str,
        compliance_score: float,
        issued_at: str
    ) -> str:
        """Generates a report digest for integrity reference, not a certification token."""
        raw_string = f"{report_number}:{tenant_id}:{model_name}:{risk_tier}:{compliance_score:.2f}:{issued_at}:{cls.DEFAULT_SECRET_KEY}"
        return hashlib.sha256(raw_string.encode('utf-8')).hexdigest()
