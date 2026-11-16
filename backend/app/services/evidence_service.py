"""Evidence input validation and optional production ClamAV gate."""
from __future__ import annotations

import base64
import json
import os
import re
import socket
import struct
from pathlib import PurePath
from typing import Any

MAX_EVIDENCE_BYTES = 512 * 1024


class EvidenceValidationError(ValueError):
    pass


def _safe_filename(value: Any) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 180:
        raise EvidenceValidationError("Choose a file name under 180 characters.")
    basename = PurePath(value.replace("\\", "/")).name
    cleaned = "".join(char for char in basename if char.isalnum() or char in " ._-()").strip(" .")
    if not cleaned or cleaned in {".", ".."}:
        raise EvidenceValidationError("The file name is not valid.")
    return cleaned[:160]


def inspect_upload(filename: Any, declared_type: Any, encoded: Any) -> tuple[str, str, bytes]:
    safe_name = _safe_filename(filename)
    if not isinstance(encoded, str) or not encoded or len(encoded) > (MAX_EVIDENCE_BYTES * 4 // 3 + 8):
        raise EvidenceValidationError("Evidence files must be smaller than 512 KiB.")
    try:
        content = base64.b64decode(encoded, validate=True)
    except (ValueError, TypeError):
        raise EvidenceValidationError("The uploaded file could not be decoded.") from None
    if not content or len(content) > MAX_EVIDENCE_BYTES:
        raise EvidenceValidationError("Evidence files must be smaller than 512 KiB.")

    extension = PurePath(safe_name).suffix.casefold()
    if content.startswith(b"%PDF-") and b"%%EOF" in content[-2048:]:
        detected_type = "application/pdf"
        allowed_extensions = {".pdf"}
    elif content.startswith(b"\x89PNG\r\n\x1a\n"):
        detected_type = "image/png"
        allowed_extensions = {".png"}
    elif content.startswith(b"\xff\xd8\xff") and content.endswith(b"\xff\xd9"):
        detected_type = "image/jpeg"
        allowed_extensions = {".jpg", ".jpeg"}
    else:
        try:
            decoded = content.decode("utf-8")
        except UnicodeDecodeError:
            raise EvidenceValidationError("Use a valid PDF, PNG, JPEG, UTF-8 text, or JSON file.") from None
        if "\x00" in decoded:
            raise EvidenceValidationError("The uploaded text file contains unsupported binary data.")
        if extension == ".json":
            try:
                json.loads(decoded)
            except (ValueError, TypeError):
                raise EvidenceValidationError("The JSON evidence file is malformed.") from None
            detected_type = "application/json"
            allowed_extensions = {".json"}
        elif extension == ".txt" and all(char in "\n\r\t" or ord(char) >= 32 for char in decoded):
            detected_type = "text/plain"
            allowed_extensions = {".txt"}
        else:
            raise EvidenceValidationError("Use a valid PDF, PNG, JPEG, UTF-8 text, or JSON file.")

    if extension not in allowed_extensions:
        raise EvidenceValidationError("The file extension does not match its detected content.")
    if declared_type != detected_type:
        raise EvidenceValidationError("The declared content type does not match the file signature.")
    return safe_name, detected_type, content


def scan_evidence(content: bytes) -> str:
    host = os.environ.get("COMPLYGUARD_CLAMAV_HOST", "").strip()
    if not host:
        if os.environ.get("ENVIRONMENT", "development").casefold() in {"prod", "production"}:
            raise RuntimeError("Production evidence uploads require a configured ClamAV scanner.")
        return "NOT_SCANNED_DEVELOPMENT"
    try:
        port = int(os.environ.get("COMPLYGUARD_CLAMAV_PORT", "3310"))
        with socket.create_connection((host, port), timeout=8) as client:
            client.settimeout(8)
            client.sendall(b"zINSTREAM\0")
            for offset in range(0, len(content), 64 * 1024):
                chunk = content[offset:offset + 64 * 1024]
                client.sendall(struct.pack("!I", len(chunk)) + chunk)
            client.sendall(b"\0\0\0\0")
            response = bytearray()
            while len(response) < 4096:
                part = client.recv(1024)
                if not part:
                    break
                response.extend(part)
                if b"\0" in part or b"\n" in part:
                    break
    except OSError as error:
        raise RuntimeError("The evidence malware scanner is unavailable. Try again later.") from error
    result = bytes(response).decode("utf-8", "replace")
    if "FOUND" in result:
        raise EvidenceValidationError("The file was rejected by the malware scanner.")
    if "OK" not in result:
        raise RuntimeError("The evidence malware scan did not return a clean result.")
    return "CLEAN"
