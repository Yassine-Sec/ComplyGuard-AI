"""Security, tenant isolation, persistence, and customer-facing API tests."""
import hashlib
import hmac
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from app.api.v1.server import ComplyGuardAPIRouter

SCREENING_FIELDS = (
    "art_5_social_scoring", "art_5_subliminal_manipulation", "art_5_vulnerability_exploitation",
    "art_5_individual_crime_prediction", "art_5_untargeted_facial_scraping",
    "art_5_workplace_emotion_recognition", "art_5_biometric_categorization_sensitive",
    "annex_3_4_employment_hr", "annex_3_5_essential_services_credit", "annex_3_1_biometrics",
    "annex_3_2_critical_infrastructure", "annex_3_3_education_vocational", "annex_3_6_emergency_dispatch",
    "annex_3_7_law_enforcement", "annex_3_8_migration_border_control", "annex_3_9_administration_of_justice",
    "interacts_directly_with_humans", "generates_synthetic_content", "transparency_disclosures_active",
)
CONTROL_FIELDS = (
    "ctrl_art_9_risk_management", "ctrl_art_10_data_governance", "ctrl_art_11_tech_documentation",
    "ctrl_art_12_record_keeping", "ctrl_art_13_transparency_deployers", "ctrl_art_14_human_oversight",
    "ctrl_art_15_cybersecurity_robustness",
)


def complete_answers(**overrides):
    answers = {field: "NO" for field in SCREENING_FIELDS + CONTROL_FIELDS}
    answers.update(overrides)
    return answers


class TestAPIRoutes(unittest.TestCase):
    def setUp(self):
        self.router = ComplyGuardAPIRouter(":memory:")
        self.headers = self.register("Owner One", "Northstar Labs", "owner@example.test")

    def register(self, name, company, email):
        status, result, _ = self.router.handle_request("POST", "/api/v1/auth/register", {
            "full_name": name, "company_name": company, "email": email,
            "password": "correct-horse-battery-19",
        }, {})
        self.assertEqual(status, 201, result)
        return {"Authorization": f"Bearer {result['access_token']}"}

    def create_model(self, headers=None, name="Policy assistant"):
        status, result, _ = self.router.handle_request("POST", "/api/v1/models", {
            "name": name, "provider": "Test provider", "business_purpose": "Review policy references.",
        }, headers or self.headers)
        self.assertEqual(status, 201, result)
        return result["model_id"]

    def test_all_customer_routes_require_a_valid_session(self):
        for path in ("/api/v1/models", "/api/v1/reports", "/api/v1/audit/logs", "/api/v1/reports/report-id/printable"):
            with self.subTest(path=path):
                status, _, _ = self.router.handle_request("GET", path, {}, {})
                self.assertEqual(status, 401)
        tampered = {"Authorization": self.headers["Authorization"][:-1] + "x"}
        status, _, _ = self.router.handle_request("GET", "/api/v1/models", {}, tampered)
        self.assertEqual(status, 401)

    def test_login_checks_password_and_logout_revokes_session(self):
        status, _, _ = self.router.handle_request("POST", "/api/v1/auth/login", {"email": "owner@example.test", "password": "incorrect-password"}, {})
        self.assertEqual(status, 401)
        status, result, _ = self.router.handle_request("POST", "/api/v1/auth/login", {"email": "owner@example.test", "password": "correct-horse-battery-19"}, {})
        self.assertEqual(status, 200)
        login_headers = {"Authorization": f"Bearer {result['access_token']}"}
        status, _, _ = self.router.handle_request("POST", "/api/v1/auth/logout", {}, login_headers)
        self.assertEqual(status, 200)
        status, _, _ = self.router.handle_request("GET", "/api/v1/models", {}, login_headers)
        self.assertEqual(status, 401)

    def test_verification_and_password_reset_tokens_are_single_use_and_tenant_bound(self):
        user, tenant = self.router.store.user_by_email("owner@example.test")
        token = "verification-token-for-test"
        digest = hashlib.sha256(token.encode()).hexdigest()
        self.router.store.add_auth_token(digest, user.id, tenant.id, "verify_email", time.time() + 60)
        status, _, _ = self.router.handle_request("POST", "/api/v1/auth/verify-email", {"token": token}, {})
        self.assertEqual(status, 200)
        status, _, _ = self.router.handle_request("POST", "/api/v1/auth/verify-email", {"token": token}, {})
        self.assertEqual(status, 400)

        reset_token = "password-reset-token-for-test"
        reset_digest = hashlib.sha256(reset_token.encode()).hexdigest()
        self.router.store.add_auth_token(reset_digest, user.id, tenant.id, "reset_password", time.time() + 60)
        status, _, _ = self.router.handle_request("POST", "/api/v1/auth/password/reset", {
            "token": reset_token, "password": "correct-horse-battery-2027",
        }, {})
        self.assertEqual(status, 200)
        status, _, _ = self.router.handle_request("GET", "/api/v1/models", {}, self.headers)
        self.assertEqual(status, 401, "Password reset must revoke the prior session")
        status, _, _ = self.router.handle_request("POST", "/api/v1/auth/password/reset", {
            "token": reset_token, "password": "another-correct-horse-2027",
        }, {})
        self.assertEqual(status, 400)
        status, _, _ = self.router.handle_request("POST", "/api/v1/auth/login", {
            "email": user.email, "password": "correct-horse-battery-2027",
        }, {})
        self.assertEqual(status, 200)

    def test_registration_rejects_weak_password_and_duplicate_email(self):
        status, _, _ = self.router.handle_request("POST", "/api/v1/auth/register", {
            "full_name": "Second Owner", "company_name": "Second Company",
            "email": "second@example.test", "password": "short",
        }, {})
        self.assertEqual(status, 400)
        status, _, _ = self.router.handle_request("POST", "/api/v1/auth/register", {
            "full_name": "Duplicate", "company_name": "Another Company",
            "email": "OWNER@example.test", "password": "correct-horse-battery-19",
        }, {})
        self.assertEqual(status, 409)

    def test_tenant_data_isolation_for_models_reports_and_audit(self):
        first_model = self.create_model(name="Northstar only")
        second_headers = self.register("Owner Two", "Southstar Labs", "owner2@example.test")
        status, data, _ = self.router.handle_request("GET", "/api/v1/models", {}, second_headers)
        self.assertEqual(status, 200)
        self.assertEqual(data["models"], [])
        status, _, _ = self.router.handle_request("GET", "/api/v1/reports/secret/printable", {}, second_headers)
        self.assertEqual(status, 404)
        status, logs, _ = self.router.handle_request("GET", "/api/v1/audit/logs", {}, second_headers)
        self.assertEqual(status, 200)
        self.assertNotIn(first_model, json.dumps(logs))

    def test_assessment_rejects_unknown_or_other_tenant_model(self):
        status, body, _ = self.router.handle_request("POST", "/api/v1/assessments/evaluate", {
            "model_id": "not-in-this-workspace", "answers": complete_answers(),
        }, self.headers)
        self.assertEqual(status, 404)
        second_headers = self.register("Owner Two", "Southstar Labs", "owner2@example.test")
        foreign_model = self.create_model(headers=second_headers, name="Private model")
        status, _, _ = self.router.handle_request("POST", "/api/v1/assessments/evaluate", {
            "model_id": foreign_model, "answers": complete_answers(),
        }, self.headers)
        self.assertEqual(status, 404)

    def test_assessment_requires_explicit_answers_and_valid_values(self):
        model_id = self.create_model()
        status, body, _ = self.router.handle_request("POST", "/api/v1/assessments/evaluate", {"model_id": model_id, "answers": {}}, self.headers)
        self.assertEqual(status, 400)
        self.assertEqual(len(body["missing_fields"]), len(SCREENING_FIELDS) + len(CONTROL_FIELDS))
        status, body, _ = self.router.handle_request("POST", "/api/v1/assessments/evaluate", {
            "model_id": model_id, "answers": complete_answers(annex_3_4_employment_hr="MAYBE"),
        }, self.headers)
        self.assertEqual(status, 400)
        self.assertIn("annex_3_4_employment_hr", body["invalid_fields"])

    def test_assessment_report_and_audit_survive_router_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "tenant.sqlite3")
            first = ComplyGuardAPIRouter(path)
            status, result, _ = first.handle_request("POST", "/api/v1/auth/register", {
                "full_name": "Persistent User", "company_name": "Persistent Co",
                "email": "persistent@example.test", "password": "correct-horse-battery-19",
            }, {})
            self.assertEqual(status, 201)
            auth = {"Authorization": f"Bearer {result['access_token']}"}
            status, model, _ = first.handle_request("POST", "/api/v1/models", {
                "name": "Support assistant", "business_purpose": "Answer customer support questions.",
            }, auth)
            self.assertEqual(status, 201)
            model_id = model["model_id"]
            status, assessment, _ = first.handle_request("POST", "/api/v1/assessments/evaluate", {
                "model_id": model_id,
                "answers": complete_answers(interacts_directly_with_humans="YES", ctrl_art_14_human_oversight="PARTIAL"),
            }, auth)
            self.assertEqual(status, 200)
            second = ComplyGuardAPIRouter(path)
            status, models, _ = second.handle_request("GET", "/api/v1/models", {}, auth)
            self.assertEqual(status, 200)
            self.assertEqual(models["models"][0]["id"], model_id)
            status, report, content_type = second.handle_request("GET", f"/api/v1/reports/{assessment['report']['id']}/printable", {}, auth)
            self.assertEqual((status, content_type), (200, "text/html"))
            self.assertIn("Support assistant", report)
            status, audit, _ = second.handle_request("GET", "/api/v1/audit/logs", {}, auth)
            self.assertEqual(status, 200)
            self.assertEqual(audit["chain_integrity_status"], "PRISTINE")
            status, history, _ = second.handle_request("GET", "/api/v1/reports", {}, auth)
            self.assertEqual(status, 200)
            self.assertEqual([item["id"] for item in history["reports"]], [assessment["report"]["id"]])
            status, separate, _ = second.handle_request("POST", "/api/v1/auth/register", {
                "full_name": "Separate Owner", "company_name": "Separate Company",
                "email": "separate@example.test", "password": "correct-horse-battery-19",
            }, {})
            self.assertEqual(status, 201)
            other_headers = {"Authorization": f"Bearer {separate['access_token']}"}
            status, foreign_history, _ = second.handle_request("GET", "/api/v1/reports", {}, other_headers)
            self.assertEqual((status, foreign_history["reports"]), (200, []))

    def test_owner_can_export_and_confirm_permanent_workspace_deletion(self):
        model_id = self.create_model()
        status, export, _ = self.router.handle_request("GET", "/api/v1/account/export", {}, self.headers)
        self.assertEqual(status, 200)
        self.assertEqual(len(export["models"]), 1)
        self.assertEqual(export["models"][0]["id"], model_id)
        self.assertNotIn("password_hash", json.dumps(export))
        status, _, _ = self.router.handle_request("POST", "/api/v1/account/delete", {
            "password": "incorrect-password", "confirmation": "Northstar Labs",
        }, self.headers)
        self.assertEqual(status, 401)
        status, result, _ = self.router.handle_request("POST", "/api/v1/account/delete", {
            "password": "correct-horse-battery-19", "confirmation": "Northstar Labs",
        }, self.headers)
        self.assertEqual(status, 200)
        self.assertEqual(len(self.router.store.models_for_tenant("unrelated-tenant")), 0)
        status, _, _ = self.router.handle_request("GET", "/api/v1/models", {}, self.headers)
        self.assertEqual(status, 401)

    def test_sqlite_backup_is_consistent_and_restorable(self):
        with tempfile.TemporaryDirectory() as directory:
            source = str(Path(directory) / "source.sqlite3")
            backup = str(Path(directory) / "backup.sqlite3")
            router = ComplyGuardAPIRouter(source)
            status, result, _ = router.handle_request("POST", "/api/v1/auth/register", {
                "full_name": "Backup Owner", "company_name": "Backup Company",
                "email": "backup@example.test", "password": "correct-horse-battery-19",
            }, {})
            self.assertEqual(status, 201)
            auth = {"Authorization": f"Bearer {result['access_token']}"}
            status, _, _ = router.handle_request("POST", "/api/v1/models", {
                "name": "Backed up assistant", "business_purpose": "test backup",
            }, auth)
            self.assertEqual(status, 201)
            router.store.backup(backup)
            restored = ComplyGuardAPIRouter(backup)
            status, models, _ = restored.handle_request("GET", "/api/v1/models", {}, auth)
            self.assertEqual(status, 200)
            self.assertEqual(models["models"][0]["name"], "Backed up assistant")

    def test_unknown_report_is_not_returned(self):
        status, body, content_type = self.router.handle_request("GET", "/api/v1/reports/not-a-real-report/printable", {}, self.headers)
        self.assertEqual((status, content_type), (404, "text/html"))
        self.assertIn("Report Not Found", body)

    def test_lead_capture_requires_consent_and_records_request(self):
        status, _, _ = self.router.handle_request("POST", "/api/v1/leads", {
            "name": "Avery Example", "email": "avery@example.test", "company": "Example Co", "consent": False,
        }, {})
        self.assertEqual(status, 400)
        status, result, _ = self.router.handle_request("POST", "/api/v1/leads", {
            "name": "Avery Example", "email": "avery@example.test", "company": "Example Co",
            "interest": "Walkthrough", "consent": True,
        }, {})
        self.assertEqual(status, 201)
        self.assertEqual(len(self.router.store.sales_leads()), 1)

    def test_billing_checkout_fails_closed_without_provider_configuration(self):
        status, _, _ = self.router.handle_request("POST", "/api/v1/billing/checkout", {
            "plan_tier": "professional", "billing_period": "monthly",
        }, self.headers)
        self.assertEqual(status, 503)

    def test_billing_portal_fails_closed_without_provider_configuration(self):
        status, result, _ = self.router.handle_request("GET", "/api/v1/billing/status", {}, self.headers)
        self.assertEqual(status, 200)
        self.assertFalse(result["billing_portal_available"])
        status, _, _ = self.router.handle_request("POST", "/api/v1/billing/portal", {}, self.headers)
        self.assertEqual(status, 503)

    def test_stripe_webhook_requires_valid_signature_and_is_idempotent(self):
        payload = {"id": "evt_unit_1", "type": "customer.subscription.updated", "data": {"object": {}}}
        raw = json.dumps(payload, separators=(",", ":"))
        os.environ["STRIPE_WEBHOOK_SECRET"] = "whsec_unit_test"
        try:
            status, _, _ = self.router.handle_request("POST", "/api/v1/billing/webhook", payload, {"_raw_body": raw, "Stripe-Signature": "t=1,v1=bad"})
            self.assertEqual(status, 400)
            timestamp = int(time.time())
            digest = hmac.new(b"whsec_unit_test", f"{timestamp}.{raw}".encode(), hashlib.sha256).hexdigest()
            headers = {"_raw_body": raw, "Stripe-Signature": f"t={timestamp},v1={digest}"}
            status, result, _ = self.router.handle_request("POST", "/api/v1/billing/webhook", payload, headers)
            self.assertEqual(status, 200)
            self.assertFalse(result.get("duplicate", False))
            status, result, _ = self.router.handle_request("POST", "/api/v1/billing/webhook", payload, headers)
            self.assertEqual(status, 200)
            self.assertTrue(result["duplicate"])
        finally:
            os.environ.pop("STRIPE_WEBHOOK_SECRET", None)


if __name__ == "__main__":
    unittest.main()
