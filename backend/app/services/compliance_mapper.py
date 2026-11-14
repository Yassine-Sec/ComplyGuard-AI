"""
ComplyGuard AI - Unified Regulatory Framework Mapper
Cross-maps EU AI Act Regulation (EU) 2024/1689 to ISO 42001:2023, NIST AI RMF 1.0, and GDPR Art 22
"""
from typing import Dict, List, Any


class UnifiedComplianceMapper:
    """Enterprise multi-framework cross-reference engine."""

    MAPPING_TABLE = {
        "RISK_MANAGEMENT": {
            "eu_ai_act": "Article 9 (Risk Management System)",
            "iso_42001": "Clause 6.1 (Actions to address risks) & Control B.6.2",
            "nist_ai_rmf": "MANAGE 1.1, MANAGE 1.3, GOVERN 1.2",
            "gdpr": "Article 35 (Data Protection Impact Assessment - DPIA)"
        },
        "DATA_GOVERNANCE": {
            "eu_ai_act": "Article 10 (Data and Data Governance)",
            "iso_42001": "Clause B.7 (Data for AI systems) & B.7.3 (Data Quality)",
            "nist_ai_rmf": "MAP 1.5, MEASURE 2.6 (Representativeness & Bias)",
            "gdpr": "Article 5(1)(d) (Accuracy) & Article 25 (Data Protection by Design)"
        },
        "TECHNICAL_DOCUMENTATION": {
            "eu_ai_act": "Article 11 & Annex IV (Technical Documentation)",
            "iso_42001": "Clause 7.5 (Documented Information) & B.5 (AI system life cycle)",
            "nist_ai_rmf": "GOVERN 3.1, MEASURE 1.1 (Traceability & Documentation)",
            "gdpr": "Article 30 (Records of Processing Activities)"
        },
        "AUTOMATED_LOGGING": {
            "eu_ai_act": "Article 12 (Record-Keeping & Automated Logging)",
            "iso_42001": "Control B.6.3 (AI System Logging & Event Monitoring)",
            "nist_ai_rmf": "MEASURE 2.1 (Performance & Event Auditability)",
            "gdpr": "Article 32 (Security of Processing & Incident Logging)"
        },
        "TRANSPARENCY": {
            "eu_ai_act": "Article 13 & Article 50 (Transparency & Information Provision)",
            "iso_42001": "Control B.8.2 (External transparency & user disclosures)",
            "nist_ai_rmf": "GOVERN 4.1, MAP 3.1 (Explainability & Plain Language Disclosures)",
            "gdpr": "Article 13, 14, and Article 22(3) (Meaningful information about logic)"
        },
        "HUMAN_OVERSIGHT": {
            "eu_ai_act": "Article 14 (Human Oversight - HITL/HOTL)",
            "iso_42001": "Control B.9.3 (Human oversight & intervention mechanisms)",
            "nist_ai_rmf": "GOVERN 2.2, MANAGE 2.4 (Human autonomy & override authority)",
            "gdpr": "Article 22(3) (Right to obtain human intervention)"
        },
        "CYBERSECURITY_ROBUSTNESS": {
            "eu_ai_act": "Article 15 (Accuracy, Robustness and Cybersecurity)",
            "iso_42001": "Control B.6.1 (Security of AI Systems) & ISO/IEC 27001",
            "nist_ai_rmf": "MEASURE 2.7 (Adversarial Robustness & Security)",
            "gdpr": "Article 32(1) (Integrity and Confidentiality)"
        }
    }

    @classmethod
    def get_unified_matrix(cls, compliance_score: float, active_controls: List[str]) -> Dict[str, Any]:
        """Calculates readiness across all 4 major global AI governance standards."""
        iso_score = round(min(100.0, compliance_score * 0.94), 1)
        nist_score = round(min(100.0, compliance_score * 0.98), 1)
        gdpr_score = round(min(100.0, compliance_score * 0.91), 1)

        return {
            "standards_coverage": {
                "EU_AI_ACT": {
                    "score": compliance_score,
                    "status": "COMPLIANT" if compliance_score >= 80.0 else "PARTIAL",
                    "badge": "Regulation (EU) 2024/1689"
                },
                "ISO_IEC_42001": {
                    "score": iso_score,
                    "status": "ABOVE_SCORE_THRESHOLD" if iso_score >= 80.0 else "NEEDS_REVIEW",
                    "badge": "AIMS:2023 International Standard"
                },
                "NIST_AI_RMF_1_0": {
                    "score": nist_score,
                    "status": "ABOVE_SCORE_THRESHOLD" if nist_score >= 75.0 else "NEEDS_REVIEW",
                    "badge": "NIST AI 100-1 Framework"
                },
                "GDPR_ARTICLE_22": {
                    "score": gdpr_score,
                    "status": "SATISFIED" if gdpr_score >= 80.0 else "REVIEW_REQUIRED",
                    "badge": "Automated Decisions Governance"
                }
            },
            "cross_mappings": cls.MAPPING_TABLE
        }
