"""
Test Suite: Security Utilities & Tenant Audit-Chain Integrity
Verifies password hashing, JWT validation, and hash-chain tamper detection.
"""
import unittest
import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from app.core.security import SecurityManager
from app.services.audit_service import ImmutableAuditService


class TestCryptographicAudit(unittest.TestCase):

    def test_pbkdf2_password_hashing(self):
        """Password hashing must use PBKDF2 and constant-time comparison."""
        raw_pass = "EnterpriseCompliance#2026!"
        hashed = SecurityManager.hash_password(raw_pass)
        self.assertTrue(hashed.startswith("600000$"))
        self.assertTrue(SecurityManager.verify_password(raw_pass, hashed))
        self.assertFalse(SecurityManager.verify_password("WrongPassword123", hashed))

    def test_password_verification_bounds_untrusted_hash_parameters(self):
        import base64
        salt = base64.b64encode(b"s" * 16).decode("ascii")
        digest = base64.b64encode(b"d" * 32).decode("ascii")
        self.assertFalse(SecurityManager.verify_password("password", f"999999999${salt}${digest}"))
        self.assertFalse(SecurityManager.verify_password("password", f"1${salt}${digest}"))
        self.assertFalse(SecurityManager.verify_password("password", "600000$!!!$!!!"))

    def test_jwt_tamper_detection(self):
        """Tampered JWT payload must fail cryptographic verification."""
        payload = {"sub": "auditor@enterprise.com", "role": "compliance_officer"}
        token = SecurityManager.create_jwt(payload, expires_in_seconds=3600)

        # Valid decode
        decoded = SecurityManager.decode_jwt(token)
        self.assertIsNotNone(decoded)
        self.assertEqual(decoded["sub"], "auditor@enterprise.com")

        # Tampered token
        parts = token.split('.')
        tampered_token = f"{parts[0]}.eyJob2N1c3BvY3VzIjogdHJ1ZX0.{parts[2]}"
        self.assertIsNone(SecurityManager.decode_jwt(tampered_token))

    def test_jwt_rejects_noncanonical_signature_alias(self):
        """Base64url encodings with the same decoded signature must not alias a valid JWT."""
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        token = SecurityManager.create_jwt({"sub": "user-1"})
        header, payload, signature = token.split(".")
        import base64
        decoded = base64.urlsafe_b64decode(signature + "=")
        for char in alphabet:
            if char == signature[-1]:
                continue
            candidate = signature[:-1] + char
            if base64.urlsafe_b64decode(candidate + "=") == decoded:
                self.assertIsNone(SecurityManager.decode_jwt(f"{header}.{payload}.{candidate}"))
                return
        self.fail("Expected an alternate non-canonical base64url encoding for the signature")

    def test_audit_chain_tamper_detection(self):
        """Modifying any log record must immediately invalidate chain integrity."""
        service = ImmutableAuditService()

        # Add 3 sequential events
        service.record_event("tenant-1", "user1@co.com", "MODEL_ADDED", "MODEL", "m-1", {"name": "Bot1"})
        service.record_event("tenant-1", "user2@co.com", "ASSESSMENT_STARTED", "ASSESSMENT", "a-1", {"score": 50})
        service.record_event("tenant-1", "user1@co.com", "REPORT_ISSUED", "REPORT", "r-1", {"status": "OFFICIAL"})

        # Chain must be 100% pristine
        is_valid, error = service.verify_chain_integrity()
        self.assertTrue(is_valid)
        self.assertIsNone(error)

        # Now simulate a malicious database modification on the second log
        service._logs[1].action = "MALICIOUS_ALTERATION_BY_ATTACKER"

        # Chain verification MUST fail
        is_tampered_valid, tamper_error = service.verify_chain_integrity()
        self.assertFalse(is_tampered_valid)
        self.assertIn("Tampered record", tamper_error)


if __name__ == "__main__":
    unittest.main()
