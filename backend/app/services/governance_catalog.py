"""Small, source-linked governance catalog used by the evidence workflow.

The EU AI Act entries are concise product prompts, not reproductions of the
Regulation and not legal determinations. ISO/IEC 42001 is listed as a framework
reference only; its licensed normative clauses are deliberately not copied.
"""
from __future__ import annotations

from datetime import date
from typing import Any

LAST_VERIFIED = "2026-11-15"
EU_SOURCE = "https://eur-lex.europa.eu/eli/reg/2024/1689"
ISO_SOURCE = "https://www.iso.org/standard/42001"

FRAMEWORKS: tuple[dict[str, Any], ...] = (
    {
        "id": "COMPLYGUARD_BASELINE", "name": "ComplyGuard governance baseline",
        "jurisdiction": "Product-defined", "version": "1.0", "source_url": None,
        "publication_date": None, "effective_date": None,
        "review_status": "PRODUCT_DEFINED", "last_verified_at": LAST_VERIFIED,
        "description": "Internal evidence prompts; not a legal or certification standard.",
    },
    {
        "id": "EU_AI_ACT_V1", "name": "EU Artificial Intelligence Act",
        "jurisdiction": "European Union", "version": "2026-07-27 consolidated text",
        "source_url": EU_SOURCE, "publication_date": "2024-07-12", "effective_date": None,
        "review_status": "NOT_REVIEWED_BY_COUNSEL", "last_verified_at": LAST_VERIFIED,
        "description": "Selected evidence prompts mapped to cited provisions. Applicability needs human review.",
    },
    {
        "id": "ISO_42001", "name": "ISO/IEC 42001:2023",
        "jurisdiction": "International", "version": "2023", "source_url": ISO_SOURCE,
        "publication_date": "2023-12-01", "effective_date": None,
        "review_status": "LICENSED_CONTENT_NOT_LOADED", "last_verified_at": LAST_VERIFIED,
        "description": "Framework reference only. Licensed normative controls are not included.",
    },
)


def _control(
    control_id: str, framework_id: str, provision: str, title: str,
    summary: str, applicability: list[str], priority: str, source_url: str | None,
    *, review_status: str = "NOT_REVIEWED_BY_COUNSEL", version: str = "2026-07-27",
) -> dict[str, Any]:
    return {
        "id": control_id,
        "framework_id": framework_id,
        "provision": provision,
        "title": title,
        "summary": summary,
        "applicability": applicability,
        "priority": priority,
        "version": version,
        "source_url": source_url,
        "publication_date": "2024-07-12" if framework_id == "EU_AI_ACT_V1" else None,
        # Article-specific transition dates are intentionally not inferred here.
        "effective_date": None,
        "review_status": review_status,
        "last_verified_at": LAST_VERIFIED,
    }


CONTROLS: tuple[dict[str, Any], ...] = (
    _control("CG-B01", "COMPLYGUARD_BASELINE", "Internal prompt", "System record",
             "Keep the system purpose, provider, version and lifecycle record current.", ["ALL"], "P1", None,
             review_status="PRODUCT_DEFINED", version="1.0"),
    _control("CG-B02", "COMPLYGUARD_BASELINE", "Internal prompt", "Named accountable owner",
             "Keep an accountable owner and operating department on the system record.", ["ALL"], "P1", None,
             review_status="PRODUCT_DEFINED", version="1.0"),
    _control("CG-B03", "COMPLYGUARD_BASELINE", "Internal prompt", "Human oversight notes",
             "Record who can review, override or stop the system in its operating context.", ["ALL"], "P2", None,
             review_status="PRODUCT_DEFINED", version="1.0"),
    _control("EUAI-A9", "EU_AI_ACT_V1", "Article 9", "Risk management process",
             "Keep evidence of risk identification, evaluation, mitigation and review for the system lifecycle.", ["HIGH_RISK"], "P1", EU_SOURCE),
    _control("EUAI-A10", "EU_AI_ACT_V1", "Article 10", "Data governance",
             "Document relevant data governance, quality checks and known data gaps for the intended use.", ["HIGH_RISK"], "P1", EU_SOURCE),
    _control("EUAI-A11", "EU_AI_ACT_V1", "Article 11", "Technical documentation",
             "Keep technical documentation appropriate to the system and its intended purpose.", ["HIGH_RISK"], "P2", EU_SOURCE),
    _control("EUAI-A12", "EU_AI_ACT_V1", "Article 12", "Record keeping",
             "Retain records needed to understand operation and trace relevant events.", ["HIGH_RISK"], "P2", EU_SOURCE),
    _control("EUAI-A13", "EU_AI_ACT_V1", "Article 13", "Information for deployers",
             "Document information and instructions needed by deployers to interpret and use the system.", ["HIGH_RISK"], "P2", EU_SOURCE),
    _control("EUAI-A14", "EU_AI_ACT_V1", "Article 14", "Human oversight",
             "Document the human oversight measures and their operating safeguards.", ["HIGH_RISK"], "P1", EU_SOURCE),
    _control("EUAI-A15", "EU_AI_ACT_V1", "Article 15", "Accuracy, robustness and cybersecurity",
             "Keep evidence of applicable accuracy, robustness and cybersecurity measures and testing.", ["HIGH_RISK"], "P1", EU_SOURCE),
    _control("EUAI-A50", "EU_AI_ACT_V1", "Article 50", "Transparency interactions and content",
             "Review whether transparency disclosures apply to the system and keep supporting evidence.", ["LIMITED_RISK"], "P1", EU_SOURCE),
)


def framework_rows() -> list[dict[str, Any]]:
    return [dict(item) for item in FRAMEWORKS]


def control_rows() -> list[dict[str, Any]]:
    return [dict(item) for item in CONTROLS]


def controls_for_risk(risk_tier: str | None) -> list[dict[str, Any]]:
    risk = (risk_tier or "").upper()
    rows = []
    for item in CONTROLS:
        applies = item["applicability"]
        if "ALL" in applies or risk in applies:
            rows.append(dict(item))
    return rows
