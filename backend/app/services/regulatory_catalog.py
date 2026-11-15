"""Versioned, source-linked EU AI Act timeline snapshot for human review.

This is a small implementation timeline catalog, not a complete requirements
database or legal interpretation. Amend it only with a reviewed source change.
"""
from __future__ import annotations

from copy import deepcopy
from typing import Any


CATALOG_ID = "eu-ai-act-timeline-2026-11-14"
CATALOG_VERSION = "1.0.0"
SOURCE_REVISION = "02024R1689-20260727"
LAST_VERIFIED_AT = "2026-11-14"
LEGAL_REVIEW_STATUS = "NOT_REVIEWED_BY_COUNSEL"

EUR_LEX_URL = "https://eur-lex.europa.eu/eli/reg/2024/1689"
COMMISSION_TIMELINE_URL = "https://digital-strategy.ec.europa.eu/en/policies/regulatory-framework-ai"
COMMISSION_ENFORCEMENT_URL = "https://digital-strategy.ec.europa.eu/en/policies/enforcement-ai-act"

_ENTRIES: tuple[dict[str, Any], ...] = (
    {
        "requirement_id": "EUAI-ACT-APPLICATION-GENERAL",
        "framework": "EU_AI_ACT",
        "title": "General application date",
        "provision": "Regulation (EU) 2024/1689, Article 113",
        "publication_date": "2024-07-12",
        "effective_date": "2026-08-02",
        "scope": "General application date. Several provisions use separate phased dates listed in this catalog.",
        "source_url": EUR_LEX_URL,
    },
    {
        "requirement_id": "EUAI-ACT-PROHIBITIONS-LITERACY",
        "framework": "EU_AI_ACT",
        "title": "Prohibitions and AI literacy provisions",
        "provision": "Article 113(3)(a), Chapters I and II",
        "publication_date": "2024-07-12",
        "effective_date": "2025-02-02",
        "scope": "Chapter I and II provisions, subject to the explicit Article 113 carve-outs with a later date of 2026-12-02.",
        "source_url": EUR_LEX_URL,
    },
    {
        "requirement_id": "EUAI-ACT-GPAI-OBLIGATIONS",
        "framework": "EU_AI_ACT",
        "title": "General-purpose AI model obligations",
        "provision": "Article 113(3)(b), Chapter V",
        "publication_date": "2024-07-12",
        "effective_date": "2025-08-02",
        "scope": "Provider obligations for general-purpose AI models; actor role and transitional rules must be checked separately.",
        "source_url": EUR_LEX_URL,
    },
    {
        "requirement_id": "EUAI-ACT-HIGH-RISK-ANNEX-III",
        "framework": "EU_AI_ACT",
        "title": "High-risk systems in Annex III",
        "provision": "Article 113(3)(c)(i), Chapter III Sections 1–3 and Annex III",
        "publication_date": "2024-07-12",
        "effective_date": "2027-12-02",
        "scope": "High-risk use cases classified under Article 6(2) and Annex III, subject to applicability, exceptions, and transitional provisions.",
        "source_url": EUR_LEX_URL,
    },
    {
        "requirement_id": "EUAI-ACT-HIGH-RISK-ANNEX-I",
        "framework": "EU_AI_ACT",
        "title": "High-risk systems embedded in regulated products",
        "provision": "Article 113(3)(c)(ii), Article 6(1) and Annex I",
        "publication_date": "2024-07-12",
        "effective_date": "2028-08-02",
        "scope": "High-risk AI systems under Article 6(1) and Annex I; product-sector legislation and transition rules must be checked separately.",
        "source_url": EUR_LEX_URL,
    },
    {
        "requirement_id": "EUAI-ACT-ENFORCEMENT-POWERS",
        "framework": "EU_AI_ACT",
        "title": "AI Office and national authority enforcement powers",
        "provision": "European Commission implementation timeline",
        "publication_date": None,
        "effective_date": "2026-08-02",
        "scope": "Commission and Member State authority enforcement powers for provisions that are applicable on the relevant date.",
        "source_url": COMMISSION_ENFORCEMENT_URL,
    },
)


def get_eu_ai_act_catalog() -> dict[str, Any]:
    """Return a fresh copy so API callers cannot mutate the code-backed source."""
    return {
        "catalog_id": CATALOG_ID,
        "catalog_version": CATALOG_VERSION,
        "framework": "EU_AI_ACT",
        "source_revision": SOURCE_REVISION,
        "last_verified_at": LAST_VERIFIED_AT,
        "review_status": LEGAL_REVIEW_STATUS,
        "source_url": EUR_LEX_URL,
        "timeline_url": COMMISSION_TIMELINE_URL,
        "entries": [
            {
                **deepcopy(entry),
                "catalog_version": CATALOG_VERSION,
                "source_revision": SOURCE_REVISION,
                "last_verified_at": LAST_VERIFIED_AT,
                "review_status": LEGAL_REVIEW_STATUS,
            }
            for entry in _ENTRIES
        ],
        "limitations": [
            "This versioned timeline is not a complete requirements library or a legal applicability decision.",
            "Check the consolidated Regulation, amendments, actor role, system facts, exceptions, and transitional provisions before relying on a date.",
            "The catalog has not been reviewed or approved by legal counsel.",
        ],
    }
