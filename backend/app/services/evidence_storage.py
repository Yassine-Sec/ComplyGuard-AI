"""Private storage for evidence artifacts.

Local files are a development adapter only. Production must configure a private
S3 bucket; the service never makes objects public or uses customer filenames as
object keys.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Optional


class EvidenceStorage:
    def __init__(self, local_root: Optional[str] = None):
        default_root = Path(__file__).resolve().parents[2] / "data" / "private-evidence"
        configured_root = local_root or os.environ.get("COMPLYGUARD_EVIDENCE_LOCAL_PATH") or str(default_root)
        self.local_root = Path(configured_root).expanduser().resolve()
        self.bucket = os.environ.get("COMPLYGUARD_EVIDENCE_S3_BUCKET", "").strip()
        self.region = os.environ.get("AWS_REGION", "us-east-1")
        self.endpoint_url = os.environ.get("AWS_ENDPOINT_URL_S3") or None
        self.sse = os.environ.get("COMPLYGUARD_EVIDENCE_SSE", "AES256").strip()
        self.kms_key_id = os.environ.get("COMPLYGUARD_EVIDENCE_KMS_KEY_ID", "").strip()
        self._client = None

    def _production(self) -> bool:
        return os.environ.get("ENVIRONMENT", "development").casefold() in {"production", "prod"}

    def _object_key(self, tenant_id: str, evidence_id: str) -> str:
        # Identifiers are server-generated UUIDs, but still validate before using
        # them in a path or remote key.
        if not re.fullmatch(r"[A-Za-z0-9-]{16,80}", tenant_id) or not re.fullmatch(r"[A-Za-z0-9-]{16,80}", evidence_id):
            raise ValueError("Invalid evidence object identifier")
        return f"evidence/{tenant_id}/{evidence_id}"

    def _s3(self):
        if self._client is None:
            try:
                import boto3
            except ImportError as error:
                raise RuntimeError("Install backend/requirements.txt to enable S3 evidence storage") from error
            self._client = boto3.client("s3", region_name=self.region, endpoint_url=self.endpoint_url)
        return self._client

    def _use_s3(self) -> bool:
        if self.bucket:
            return True
        if self._production():
            raise RuntimeError("Production evidence storage requires COMPLYGUARD_EVIDENCE_S3_BUCKET")
        return False

    def put(self, tenant_id: str, evidence_id: str, content: bytes, sha256: str) -> str:
        key = self._object_key(tenant_id, evidence_id)
        if self._use_s3():
            params = {
                "Bucket": self.bucket,
                "Key": key,
                "Body": content,
                "ContentType": "application/octet-stream",
                "Metadata": {"sha256": sha256},
                "ServerSideEncryption": self.sse,
            }
            if self.sse == "aws:kms" and self.kms_key_id:
                params["SSEKMSKeyId"] = self.kms_key_id
            self._s3().put_object(**params)
            return key

        target = (self.local_root / key).resolve()
        if self.local_root not in target.parents:
            raise ValueError("Evidence path escaped private storage")
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.local_root, 0o700)
            os.chmod(target.parent, 0o700)
        except OSError:
            pass
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        descriptor = os.open(target, flags, 0o600)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
        except Exception:
            target.unlink(missing_ok=True)
            raise
        return key

    def get(self, object_key: str, max_bytes: int = 512 * 1024) -> bytes:
        if self._use_s3():
            response = self._s3().get_object(Bucket=self.bucket, Key=object_key)
            body = response["Body"]
            try:
                content = body.read(max_bytes + 1)
            finally:
                body.close()
            if len(content) > max_bytes:
                raise ValueError("Evidence object exceeds its recorded size")
            return content
        target = (self.local_root / object_key).resolve()
        if self.local_root not in target.parents:
            raise ValueError("Evidence path escaped private storage")
        if target.stat().st_size > max_bytes:
            raise ValueError("Evidence object exceeds its recorded size")
        return target.read_bytes()

    def get_local(self, object_key: str) -> bytes:
        """Read an object from a known local source during a storage migration."""
        target = (self.local_root / object_key).resolve()
        if self.local_root not in target.parents:
            raise ValueError("Evidence path escaped private storage")
        return target.read_bytes()

    def delete(self, object_key: str) -> None:
        if self._use_s3():
            self._s3().delete_object(Bucket=self.bucket, Key=object_key)
            return
        target = (self.local_root / object_key).resolve()
        if self.local_root not in target.parents:
            raise ValueError("Evidence path escaped private storage")
        target.unlink(missing_ok=True)
