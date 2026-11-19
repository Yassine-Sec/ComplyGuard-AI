"""Evidence-backed audit package generator. Packages remain tenant-scoped at the API boundary."""
from __future__ import annotations

import io
import json
import re
import zipfile
from datetime import datetime, timezone
from typing import Any

from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer
from xml.sax.saxutils import escape

MAX_PACKAGE_BYTES = 8 * 1024 * 1024


def _safe_name(value: str) -> str:
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("._")[:100]
    return name or "evidence"


def _pdf_summary(data: dict[str, Any]) -> bytes:
    target = io.BytesIO()
    doc = SimpleDocTemplate(target, pagesize=A4, rightMargin=18 * mm, leftMargin=18 * mm,
                            topMargin=18 * mm, bottomMargin=18 * mm, title="Governance evidence package")
    styles = getSampleStyleSheet()
    story = [Paragraph("ComplyGuard AI — Review package", styles["Title"]), Spacer(1, 5 * mm)]
    fields = [
        ("Workspace", data.get("workspace_name", "")),
        ("AI system", data.get("system_name", "")),
        ("Provider and version", f"{data.get('provider', '')} / {data.get('model_version', '')}"),
        ("Lifecycle", data.get("lifecycle_status", "")),
        ("Generated UTC", data.get("generated_at", "")),
        ("Linked evidence files", str(data.get("included_evidence_count", 0))),
        ("Evidence decisions", str(data.get("approval_count", 0))),
        ("Auditor notes", str(data.get("auditor_review_count", 0))),
    ]
    for label, raw_value in fields:
        value = escape(str(raw_value).encode("ascii", "replace").decode("ascii"))
        story.append(Paragraph(f"<b>{label}:</b> {value}", styles["BodyText"]))
        story.append(Spacer(1, 2 * mm))
    story += [Spacer(1, 4 * mm), Paragraph("Scope and limitations", styles["Heading2"])]
    limitations = [
        "This export assembles records and files saved in the selected workspace at the generated time.",
        "It is not a legal opinion, compliance certification, safety guarantee, or independent audit.",
        "Regulatory prompts and screening coverage are partial and require qualified human review.",
    ]
    for item in limitations:
        story.append(Paragraph("• " + item, styles["BodyText"]))
        story.append(Spacer(1, 2 * mm))
    doc.build(story)
    return target.getvalue()


def build_audit_package(manifest: dict[str, Any], evidence_files: list[tuple[dict[str, Any], bytes]]) -> bytes:
    total = sum(len(content) for _, content in evidence_files)
    if total > MAX_PACKAGE_BYTES:
        raise ValueError("The selected evidence exceeds the package size limit")
    if any(len(content) != int(item["size_bytes"]) for item, content in evidence_files):
        raise ValueError("Evidence size differs from its stored record")
    manifest = {**manifest, "generated_at": datetime.now(timezone.utc).isoformat(),
                "included_evidence_count": len(evidence_files)}
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        archive.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8"))
        archive.writestr("executive-summary.pdf", _pdf_summary(manifest))
        archive.writestr("evidence-review-history.json", json.dumps(manifest.get("evidence_reviews", []), ensure_ascii=False, indent=2).encode("utf-8"))
        archive.writestr("external-auditor-notes.json", json.dumps(manifest.get("auditor_reviews", []), ensure_ascii=False, indent=2).encode("utf-8"))
        archive.writestr("audit-events.json", json.dumps(manifest.get("audit_events", []), ensure_ascii=False, indent=2).encode("utf-8"))
        for item, content in evidence_files:
            filename = _safe_name(str(item.get("original_filename", "evidence")))
            archive.writestr(f"evidence/{item['sha256'][:12]}-{filename}", content)
    value = buffer.getvalue()
    if len(value) > MAX_PACKAGE_BYTES:
        raise ValueError("The generated package exceeds the size limit")
    return value
