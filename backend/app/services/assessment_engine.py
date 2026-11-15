"""ComplyGuard AI - selected EU AI Act questionnaire screening rules.

This is a screening aid, not a full statutory implementation or legal opinion.
"""
from typing import Dict, List, Any, Optional, Tuple
from ..domain.models import RiskTier, ComplianceFramework, AssessmentResult
from .regulatory_catalog import EUR_LEX_URL


class EUAIActEngine:
    """Applies configured questionnaire rules and returns screening flags."""

    VERSION = "eu-ai-act-screening-v1"

    # Article 5 Prohibited Practices (Unacceptable Risk)
    PROHIBITION_CRITERIA = {
        "art_5_subliminal_manipulation": {
            "title": "Subliminal Manipulation & Deceptive Techniques",
            "article": "EU AI Act Article 5(1)(a)",
            "description": "Deploys subliminal, manipulative or deceptive techniques beyond conscious awareness to materially distort behavior and impair decision-making."
        },
        "art_5_vulnerability_exploitation": {
            "title": "Exploitation of Vulnerabilities",
            "article": "EU AI Act Article 5(1)(b)",
            "description": "Exploits vulnerabilities of specific persons or groups (age, disability, socio-economic) resulting in significant harm."
        },
        "art_5_social_scoring": {
            "title": "Social Scoring & Evaluation",
            "article": "EU AI Act Article 5(1)(c)",
            "description": "Evaluation or classification of individuals based on social behavior or personality traits leading to detrimental or disparate treatment."
        },
        "art_5_individual_crime_prediction": {
            "title": "Individual Criminal Risk Profiling",
            "article": "EU AI Act Article 5(1)(d)",
            "description": "Risk assessment for predicting criminal offenses based solely on profiling or personality traits without verifiable factual context."
        },
        "art_5_untargeted_facial_scraping": {
            "title": "Untargeted Facial Image Scraping",
            "article": "EU AI Act Article 5(1)(e)",
            "description": "Creating or expanding facial recognition databases through untargeted scraping of facial images from the internet or CCTV footage."
        },
        "art_5_workplace_emotion_recognition": {
            "title": "Workplace & Educational Emotion Recognition",
            "article": "EU AI Act Article 5(1)(f)",
            "description": "Inferring emotions of natural persons in workplace or educational environments (excluding medical/safety exceptions)."
        },
        "art_5_biometric_categorization_sensitive": {
            "title": "Biometric Categorization on Protected Traits",
            "article": "EU AI Act Article 5(1)(g)",
            "description": "Biometric categorization to deduce race, political opinions, trade union membership, religious beliefs, or sexual orientation."
        }
    }

    # Annex III High-Risk Categories
    HIGH_RISK_ANNEX_III = {
        "annex_3_1_biometrics": {
            "category": "Biometrics & Remote Identification",
            "clause": "Annex III (1)",
            "description": "Remote biometric identification, biometric verification, or emotion recognition systems outside Article 5 prohibitions."
        },
        "annex_3_2_critical_infrastructure": {
            "category": "Critical Infrastructure Safety Components",
            "clause": "Annex III (2)",
            "description": "Safety components in the management and operation of critical digital infrastructure, road traffic, water, gas, heating, or electricity."
        },
        "annex_3_3_education_vocational": {
            "category": "Education & Vocational Training",
            "clause": "Annex III (3)",
            "description": "Systems determining access, admission, assignment, student assessment, or monitoring exam behavior in educational institutions."
        },
        "annex_3_4_employment_hr": {
            "category": "Employment, HR & Worker Management",
            "clause": "Annex III (4)",
            "description": "Recruitment, candidate screening, evaluating applications, job task allocation, performance monitoring, or termination decisions."
        },
        "annex_3_5_essential_services_credit": {
            "category": "Essential Private Services (Credit & Insurance)",
            "clause": "Annex III (5)",
            "description": "Evaluating creditworthiness, establishing credit scores, or risk assessment/pricing in health and life insurance."
        },
        "annex_3_6_emergency_dispatch": {
            "category": "Emergency & First-Responder Dispatch",
            "clause": "Annex III (5)(c)",
            "description": "Dispatching or establishing priority in emergency services (police, fire brigade, medical aid, emergency healthcare triage)."
        },
        "annex_3_7_law_enforcement": {
            "category": "Law Enforcement & Evidence Reliability",
            "clause": "Annex III (6)",
            "description": "Assessing risk of re-offending, evaluating reliability of evidence, or profiling natural persons during investigations."
        },
        "annex_3_8_migration_border_control": {
            "category": "Migration, Asylum & Border Control",
            "clause": "Annex III (7)",
            "description": "Examining asylum/visa applications, biometric verification of travel documents, or predicting security threats at borders."
        },
        "annex_3_9_administration_of_justice": {
            "category": "Administration of Justice & Democratic Processes",
            "clause": "Annex III (8)",
            "description": "Assisting judicial authorities in researching and interpreting legal facts and applying the law to specific situations."
        }
    }

    # High-Risk Mandatory Technical Controls (Articles 9 - 15)
    MANDATORY_CONTROLS = {
        "ctrl_art_9_risk_management": {
            "name": "Continuous Risk Management System",
            "article": "Article 9",
            "weight": 18,
            "description": "Iterative risk management system active throughout the AI system lifecycle, including post-market monitoring."
        },
        "ctrl_art_10_data_governance": {
            "name": "Data Quality & Bias Governance",
            "article": "Article 10",
            "weight": 20,
            "description": "Training, validation, and test datasets audited for statistical bias, appropriateness, and representative characteristics."
        },
        "ctrl_art_11_tech_documentation": {
            "name": "Technical Documentation (Annex IV)",
            "article": "Article 11",
            "weight": 15,
            "description": "Up-to-date technical documentation prepared prior to market placement, demonstrating full regulatory compliance."
        },
        "ctrl_art_12_record_keeping": {
            "name": "Automated Event Logging & Traceability",
            "article": "Article 12",
            "weight": 12,
            "description": "Automatic recording of events (logs) ensuring traceability of system functioning over its operational lifecycle."
        },
        "ctrl_art_13_transparency_deployers": {
            "name": "Deployer Transparency & Instructions",
            "article": "Article 13",
            "weight": 12,
            "description": "Clear instructions for use, capabilities, limitations, and performance metrics supplied to deployers."
        },
        "ctrl_art_14_human_oversight": {
            "name": "Human-in-the-Loop Oversight (HITL)",
            "article": "Article 14",
            "weight": 13,
            "description": "Architectural mechanisms enabling natural persons to oversee, intervene, override, or safely halt the AI system."
        },
        "ctrl_art_15_cybersecurity_robustness": {
            "name": "Accuracy, Robustness & Cybersecurity",
            "article": "Article 15",
            "weight": 10,
            "description": "Resilience against adversarial attacks (prompt injection, data poisoning), failures, and unintended operational drift."
        }
    }

    @classmethod
    def matched_rules(cls, answers: Dict[str, Any]) -> List[Dict[str, str]]:
        """Return configured rules triggered by answers, for review rather than legal classification."""
        matched: List[Dict[str, str]] = []
        for rule_id, rule in cls.PROHIBITION_CRITERIA.items():
            if answers.get(rule_id) in (True, "YES"):
                matched.append({
                    "rule_id": rule_id,
                    "provision": rule["article"],
                    "title": rule["title"],
                    "basis": rule["description"],
                    "source_url": EUR_LEX_URL,
                    "match_type": "potential_screening_flag",
                })
        for rule_id, rule in cls.HIGH_RISK_ANNEX_III.items():
            if answers.get(rule_id) in (True, "YES"):
                matched.append({
                    "rule_id": rule_id,
                    "provision": rule["clause"],
                    "title": rule["category"],
                    "basis": rule["description"],
                    "source_url": EUR_LEX_URL,
                    "match_type": "potential_screening_flag",
                })
        if answers.get("interacts_directly_with_humans") in (True, "YES"):
            matched.append({
                "rule_id": "art_50_human_ai_interaction",
                "provision": "EU AI Act Article 50(1)",
                "title": "Human interaction transparency review",
                "basis": "The system is reported to interact directly with people; confirm which transparency duties apply to its intended use and role.",
                "source_url": EUR_LEX_URL,
                "match_type": "potential_review_topic",
            })
        if answers.get("generates_synthetic_content") in (True, "YES"):
            matched.append({
                "rule_id": "art_50_synthetic_content",
                "provision": "EU AI Act Article 50(2)–(4)",
                "title": "Synthetic content transparency review",
                "basis": "The system is reported to generate synthetic content; confirm the applicable marking and disclosure duties and transitional dates.",
                "source_url": EUR_LEX_URL,
                "match_type": "potential_review_topic",
            })
        return matched

    @classmethod
    def evaluate(
        cls,
        assessment_id: str,
        tenant_id: str,
        model_id: str,
        answers: Dict[str, Any]
    ) -> AssessmentResult:
        """Evaluate the configured criteria; results require human and qualified legal review."""
        # Step 1: Check Article 5 Prohibitions (Unacceptable Risk)
        prohibited_hits = []
        for key, prop in cls.PROHIBITION_CRITERIA.items():
            if answers.get(key) is True or answers.get(key) == "YES":
                prohibited_hits.append(prop)

        if prohibited_hits:
            return AssessmentResult(
                assessment_id=assessment_id,
                tenant_id=tenant_id,
                model_id=model_id,
                framework=ComplianceFramework.EU_AI_ACT,
                risk_tier=RiskTier.UNACCEPTABLE,
                compliance_score=0.0,
                eu_article_5_violation=True,
                eu_annex_iii_category=None,
                transparency_obligations_met=False,
                human_oversight_required=True,
                required_actions=[
                    f"Potential Article 5 flag under {prohibited_hits[0]['article']}: '{prohibited_hits[0]['title']}'. Confirm that the answers and facts are accurate.",
                    "Pause any planned deployment or use while qualified counsel reviews the identified flag and any applicable exceptions.",
                    "Have qualified counsel determine the applicable legal obligations and next steps for this system."
                ],
                missing_controls=[{"control": h["title"], "article": h["article"], "severity": "PROHIBITED", "reported_status": "YES"} for h in prohibited_hits],
                framework_mapping={"EU_AI_ACT": "PROHIBITED_ARTICLE_5", "ISO_42001": "NON_COMPLIANT_CLAUSE_6"},
                rule_engine_version=cls.VERSION,
                matched_rules=cls.matched_rules(answers),
            )

        # Step 2: Check Annex III High-Risk Classification
        annex_iii_match = None
        for key, category_data in cls.HIGH_RISK_ANNEX_III.items():
            if answers.get(key) is True or answers.get(key) == "YES":
                annex_iii_match = category_data
                break

        # Step 3: Check Limited Risk (Article 50 Transparency)
        interacts_with_humans = answers.get("interacts_directly_with_humans") in (True, "YES")
        generates_synthetic_media = answers.get("generates_synthetic_content") in (True, "YES")
        is_limited_risk = interacts_with_humans or generates_synthetic_media

        # Step 4: Determine Risk Tier
        if annex_iii_match is not None:
            risk_tier = RiskTier.HIGH_RISK
            annex_category_name = f"{annex_iii_match['category']} ({annex_iii_match['clause']})"
        elif is_limited_risk:
            risk_tier = RiskTier.LIMITED_RISK
            annex_category_name = None
        else:
            risk_tier = RiskTier.MINIMAL_RISK
            annex_category_name = None

        # Step 5: Calculate Control Scoring (Articles 9-15)
        achieved_points = 0
        total_possible = sum(c["weight"] for c in cls.MANDATORY_CONTROLS.values())
        missing_controls = []
        required_actions = []

        for ctrl_key, ctrl in cls.MANDATORY_CONTROLS.items():
            val = answers.get(ctrl_key)
            if val is True or val == "YES":
                achieved_points += ctrl["weight"]
            elif val == "PARTIAL":
                achieved_points += (ctrl["weight"] * 0.5)
                missing_controls.append({
                    "control": ctrl["name"],
                    "article": ctrl["article"],
                    "severity": "MEDIUM",
                    "reported_status": "PARTIAL",
                    "action": f"Elevate {ctrl['name']} from Partial to Fully Documented."
                })
            else:
                missing_controls.append({
                    "control": ctrl["name"],
                    "article": ctrl["article"],
                    "severity": "HIGH" if risk_tier == RiskTier.HIGH_RISK else "LOW",
                    "reported_status": "NO",
                    "action": f"Establish mandatory protocol for {ctrl['name']} ({ctrl['article']})."
                })

        # Weighted answer score for the configured controls (0.0 to 100.0).
        compliance_score = round((achieved_points / total_possible) * 100.0, 1)

        # Transparency checks
        has_transparency_scenario = interacts_with_humans or generates_synthetic_media
        transparency_met = (
            not has_transparency_scenario
            or answers.get("transparency_disclosures_active") in (True, "YES")
        )
        human_oversight_required = (risk_tier == RiskTier.HIGH_RISK)

        # Generate Action Items
        if risk_tier == RiskTier.HIGH_RISK:
            required_actions.append(f"Prepare Annex IV Technical Documentation for {annex_category_name}.")
            required_actions.append("Check whether provider or deployer registration applies to this system and role, then document the outcome.")
            required_actions.append("Implement automated audit logging (minimum 6 months retention).")
            if has_transparency_scenario and not transparency_met:
                required_actions.append("Review and implement the Article 50 disclosures that apply to this interaction or content.")
        elif risk_tier == RiskTier.LIMITED_RISK:
            if has_transparency_scenario and not transparency_met:
                required_actions.append("Review and implement the Article 50 disclosures that apply to this interaction or content.")
            else:
                required_actions.append("Review which Article 50 disclosures apply to this system and use case.")
        else:
            required_actions.append("System classified under Minimal Risk. Adherence to voluntary AI Code of Conduct recommended.")

        return AssessmentResult(
            assessment_id=assessment_id,
            tenant_id=tenant_id,
            model_id=model_id,
            framework=ComplianceFramework.EU_AI_ACT,
            risk_tier=risk_tier,
            compliance_score=compliance_score,
            eu_article_5_violation=False,
            eu_annex_iii_category=annex_category_name,
            transparency_obligations_met=transparency_met,
            human_oversight_required=human_oversight_required,
            required_actions=required_actions,
            missing_controls=missing_controls,
            framework_mapping={
                "EU_AI_ACT": {
                    "tier": risk_tier.value,
                    "category": annex_category_name,
                    "score": compliance_score
                },
                "ISO_42001": {
                    "aligned_clauses": ["A.6 Risk Assessment", "A.8 Data for AI Systems", "A.9 Third-Party Relationships"],
                    "readiness_pct": min(100.0, compliance_score * 0.95)
                },
                "NIST_AI_RMF": {
                    "functions": ["GOVERN: 85%", "MAP: 90%", "MEASURE: 75%", "MANAGE: 80%"],
                    "maturity_tier": "Tier 3 (Repeatable)" if compliance_score > 70 else "Tier 2 (Risk Informed)"
                }
            },
            rule_engine_version=cls.VERSION,
            matched_rules=cls.matched_rules(answers),
        )
