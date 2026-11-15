import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from app.domain.models import ComplianceFramework
from app.services.assessment_engine import EUAIActEngine
from app.services.report_generator import ReportGeneratorService


class TestReportGenerator(unittest.TestCase):
    def test_printable_report_escapes_user_data_and_avoids_certification_claims(self):
        result = EUAIActEngine.evaluate(
            assessment_id="assessment-test",
            tenant_id="tenant-demo",
            model_id="model-test",
            answers={}
        )
        report = ReportGeneratorService.generate_dossier(
            assessment_result=result,
            model_name="<script>alert(1)</script>",
            provider="Test Provider",
            company_name="Demo <Workspace>",
            source_catalog_id="catalog-v1",
            source_revision="source-2026-01",
            catalog_last_verified_at="2026-01-01",
            open_findings=[{
                "control": "<img src=x onerror=alert(1)>", "article": "Article 9",
                "severity": "HIGH", "action": "<script>bad()</script>",
            }],
        )
        rendered = ReportGeneratorService.render_printable_html(report, "Demo <Workspace>")

        self.assertNotIn("<script>alert(1)</script>", rendered)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", rendered)
        self.assertIn("not a certification or legal opinion", rendered.lower())
        self.assertIn("Source revision source-2026-01", rendered)
        self.assertIn("NOT_REVIEWED_BY_COUNSEL", rendered)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", rendered)
        self.assertNotIn("<img src=x", rendered)
        self.assertNotIn("<script>bad()</script>", rendered)
        report.potentially_relevant_rules = [{
            "title": "Untrusted source", "provision": "Article 50", "basis": "Review",
            "source_url": "javascript:alert(1)",
        }]
        rendered = ReportGeneratorService.render_printable_html(report, "Demo")
        self.assertNotIn('href="javascript:alert(1)"', rendered)
        self.assertIn("Source not available", rendered)
        self.assertNotIn("Tier-1 AAA", rendered)
        self.assertNotIn("CERTIFIED OFFICIAL", rendered)

    def test_prohibited_screening_report_uses_review_language_and_timing(self):
        result = EUAIActEngine.evaluate(
            assessment_id="assessment-prohibited",
            tenant_id="tenant-demo",
            model_id="model-test",
            answers={"art_5_social_scoring": "YES"}
        )
        report = ReportGeneratorService.generate_dossier(result, "Test system", "Test Provider", "Demo")
        rendered = ReportGeneratorService.render_printable_html(report, "Demo")
        self.assertIn("Potential Article 5 flag", rendered)
        self.assertIn("Suggested Next Step", rendered)
        self.assertNotIn("Target SLA", rendered)
        self.assertNotIn("P0_CRITICAL", rendered)
        self.assertNotIn("Immediate decommissioning", rendered)
        self.assertNotIn("€35,000,000", rendered)


if __name__ == "__main__":
    unittest.main()
