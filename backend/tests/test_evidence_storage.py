"""Bounded upload, scanner, and private evidence-storage checks."""
import base64
import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from app.services.evidence_service import EvidenceValidationError, inspect_upload, scan_evidence
from app.services.evidence_storage import EvidenceStorage


class _Body:
    def __init__(self, content: bytes):
        self.content = content

    def read(self, limit: int) -> bytes:
        return self.content[:limit]

    def close(self) -> None:
        pass


class _S3:
    def __init__(self, content: bytes = b""):
        self.content = content
        self.puts = []
        self.deletes = []

    def put_object(self, **params):
        self.puts.append(params)
        self.content = params["Body"]

    def get_object(self, **params):
        return {"Body": _Body(self.content)}

    def delete_object(self, **params):
        self.deletes.append(params)


class EvidenceStorageTests(unittest.TestCase):
    def test_accepts_supported_signatures_and_normalizes_customer_file_name(self):
        cases = [
            (" ../risk-note.txt ", "text/plain", b"review note"),
            ("model.json", "application/json", b'{"model":"v1"}'),
            ("file.pdf", "application/pdf", b"%PDF-1.7\n%%EOF"),
            ("image.png", "image/png", b"\x89PNG\r\n\x1a\ncontent"),
            ("image.jpg", "image/jpeg", b"\xff\xd8\xffimage\xff\xd9"),
        ]
        for filename, content_type, content in cases:
            with self.subTest(filename=filename):
                clean_name, clean_type, actual = inspect_upload(
                    filename, content_type, base64.b64encode(content).decode("ascii"),
                )
                self.assertEqual(Path(clean_name).name, clean_name)
                self.assertEqual(clean_type, content_type)
                self.assertEqual(actual, content)

    def test_rejects_bad_signatures_active_formats_malformed_json_and_oversized_files(self):
        invalid = [
            ("payload.html", "text/html", b"<script>alert(1)</script>"),
            ("fake.pdf", "application/pdf", b"ordinary text"),
            ("wrong.json", "application/json", b"{not json}"),
            ("payload.txt", "application/json", b"safe text"),
        ]
        for filename, content_type, content in invalid:
            with self.subTest(filename=filename):
                with self.assertRaises(EvidenceValidationError):
                    inspect_upload(filename, content_type, base64.b64encode(content).decode("ascii"))
        oversized = base64.b64encode(b"a" * (512 * 1024 + 1)).decode("ascii")
        with self.assertRaises(EvidenceValidationError):
            inspect_upload("large.txt", "text/plain", oversized)

    def test_private_local_storage_is_bounded_and_refuses_path_traversal(self):
        with tempfile.TemporaryDirectory() as root:
            storage = EvidenceStorage(root)
            tenant_id = "tenant-" + "a" * 32
            evidence_id = "evidence-" + "b" * 32
            payload = b"private evidence"
            digest = hashlib.sha256(payload).hexdigest()
            key = storage.put(tenant_id, evidence_id, payload, digest)
            self.assertEqual(storage.get(key, len(payload)), payload)
            with self.assertRaises(ValueError):
                storage.get(key, len(payload) - 1)
            with self.assertRaises(ValueError):
                storage.get("../../outside")
            storage.delete(key)
            self.assertFalse((Path(root) / key).exists())

    def test_production_fails_closed_without_private_bucket_and_malware_scanner(self):
        with patch.dict(os.environ, {
            "ENVIRONMENT": "production", "COMPLYGUARD_EVIDENCE_S3_BUCKET": "",
            "COMPLYGUARD_CLAMAV_HOST": "",
        }):
            storage = EvidenceStorage()
            with self.assertRaisesRegex(RuntimeError, "S3-compatible|S3"):
                storage.put("tenant-" + "a" * 32, "evidence-" + "b" * 32, b"x", "00" * 32)
            with self.assertRaisesRegex(RuntimeError, "ClamAV"):
                scan_evidence(b"evidence")

    def test_s3_writes_server_side_encryption_without_public_acl_and_rechecks_size(self):
        payload = b"encrypted in object storage"
        digest = hashlib.sha256(payload).hexdigest()
        with patch.dict(os.environ, {
            "ENVIRONMENT": "production", "COMPLYGUARD_EVIDENCE_S3_BUCKET": "cg-private-evidence",
            "COMPLYGUARD_EVIDENCE_SSE": "AES256", "AWS_REGION": "eu-west-1",
        }):
            storage = EvidenceStorage()
            fake_s3 = _S3()
            storage._client = fake_s3
            key = storage.put("tenant-" + "a" * 32, "evidence-" + "b" * 32, payload, digest)
            params = fake_s3.puts[0]
            self.assertEqual(params["ServerSideEncryption"], "AES256")
            self.assertNotIn("ACL", params)
            self.assertEqual(params["Metadata"]["sha256"], digest)
            self.assertEqual(storage.get(key, len(payload)), payload)
            with self.assertRaises(ValueError):
                storage.get(key, len(payload) - 1)
            storage.delete(key)
            self.assertEqual(fake_s3.deletes[0], {"Bucket": "cg-private-evidence", "Key": key})

    def test_development_upload_is_explicitly_marked_unscanned_without_clamav(self):
        with patch.dict(os.environ, {"ENVIRONMENT": "development", "COMPLYGUARD_CLAMAV_HOST": ""}):
            self.assertEqual(scan_evidence(b"sample"), "NOT_SCANNED_DEVELOPMENT")


if __name__ == "__main__":
    unittest.main()
