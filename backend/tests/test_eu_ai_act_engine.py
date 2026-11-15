"""Test the configured EU AI Act questionnaire screening rules."""
import unittest
import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from app.services.assessment_engine import EUAIActEngine
from app.domain.models import RiskTier


class TestEUAIActEngine(unittest.TestCase):

    def test_each_configured_article_5_rule_flags_unacceptable(self):
        for key in EUAIActEngine.PROHIBITION_CRITERIA:
            with self.subTest(article_5_rule=key):
                result = EUAIActEngine.evaluate("test", "tenant", "model", {key: "YES"})
                self.assertEqual(result.risk_tier, RiskTier.UNACCEPTABLE)

    def test_each_configured_annex_iii_rule_flags_high_risk(self):
        for key in EUAIActEngine.HIGH_RISK_ANNEX_III:
            with self.subTest(annex_iii_rule=key):
                result = EUAIActEngine.evaluate("test", "tenant", "model", {key: "YES"})
                self.assertEqual(result.risk_tier, RiskTier.HIGH_RISK)

    def test_high_risk_without_transparency_scenario_does_not_require_ai_notice(self):
        result = EUAIActEngine.evaluate("test", "tenant", "model", {"annex_3_4_employment_hr": "YES"})
        self.assertFalse(any("Article 50" in action or "informing users" in action for action in result.required_actions))

    def test_transparency_scenario_without_disclosure_requires_review(self):
        result = EUAIActEngine.evaluate("test", "tenant", "model", {"interacts_directly_with_humans": "YES"})
        self.assertEqual(result.risk_tier, RiskTier.LIMITED_RISK)
        self.assertFalse(result.transparency_obligations_met)
        self.assertTrue(any("Article 50" in action for action in result.required_actions))

    def test_findings_include_the_reported_control_answer(self):
        result = EUAIActEngine.evaluate("test", "tenant", "model", {
            "annex_3_4_employment_hr": "YES",
            "ctrl_art_9_risk_management": "PARTIAL",
        })
        risk_control = next(item for item in result.missing_controls if item["article"] == "Article 9")
        self.assertEqual(risk_control["reported_status"], "PARTIAL")
        prohibited = EUAIActEngine.evaluate("test", "tenant", "model", {"art_5_social_scoring": "YES"})
        self.assertEqual(prohibited.missing_controls[0]["reported_status"], "YES")

    def test_article_5_prohibited_social_scoring(self):
        """Must strictly classify social scoring as UNACCEPTABLE RISK with zero score."""
        answers = {
            "art_5_social_scoring": True,
            "ctrl_art_9_risk_management": True
        }
        res = EUAIActEngine.evaluate("test-01", "tenant-01", "model-01", answers)
        self.assertEqual(res.risk_tier, RiskTier.UNACCEPTABLE)
        self.assertEqual(res.compliance_score, 0.0)
        self.assertTrue(res.eu_article_5_violation)
        self.assertTrue(any("Potential Article 5 flag" in act for act in res.required_actions))

    def test_annex_iii_high_risk_hr_recruitment(self):
        """Annex III (4) Employment and candidate screening must be HIGH_RISK."""
        answers = {
            "annex_3_4_employment_hr": True,
            "ctrl_art_9_risk_management": True,
            "ctrl_art_10_data_governance": True,
            "ctrl_art_11_tech_documentation": True,
            "ctrl_art_12_record_keeping": False,
            "ctrl_art_13_transparency_deployers": True,
            "ctrl_art_14_human_oversight": True,
            "ctrl_art_15_cybersecurity_robustness": True,
            "transparency_disclosures_active": True
        }
        res = EUAIActEngine.evaluate("test-02", "tenant-01", "model-02", answers)
        self.assertEqual(res.risk_tier, RiskTier.HIGH_RISK)
        self.assertIn("Employment, HR", res.eu_annex_iii_category)
        self.assertTrue(res.human_oversight_required)
        self.assertGreater(res.compliance_score, 80.0)
        # Should flag Article 12 missing control
        self.assertTrue(any(mc["article"] == "Article 12" for mc in res.missing_controls))

    def test_article_50_limited_risk_customer_chatbot(self):
        """Customer-facing chatbot with human interaction is LIMITED_RISK."""
        answers = {
            "interacts_directly_with_humans": True,
            "transparency_disclosures_active": True,
            "ctrl_art_9_risk_management": True,
            "ctrl_art_15_cybersecurity_robustness": True
        }
        res = EUAIActEngine.evaluate("test-03", "tenant-01", "model-03", answers)
        self.assertEqual(res.risk_tier, RiskTier.LIMITED_RISK)
        self.assertFalse(res.eu_article_5_violation)
        self.assertIsNone(res.eu_annex_iii_category)
        self.assertTrue(res.transparency_obligations_met)

    def test_minimal_risk_internal_classifier(self):
        """Spam filter / code completion tool with no high-risk flags is MINIMAL_RISK."""
        answers = {
            "ctrl_art_15_cybersecurity_robustness": True
        }
        res = EUAIActEngine.evaluate("test-04", "tenant-01", "model-04", answers)
        self.assertEqual(res.risk_tier, RiskTier.MINIMAL_RISK)
        self.assertFalse(res.eu_article_5_violation)


if __name__ == "__main__":
    unittest.main()
