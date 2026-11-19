"""Security, tenant isolation, persistence, and customer-facing API tests."""
import hashlib
import hmac
import json
import os
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import unittest
import base64
from pathlib import Path
from http.cookies import SimpleCookie
from http.server import ThreadingHTTPServer
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from app.api.v1 import server as api_server
from app.api.v1.server import ComplyGuardAPIRouter
from app.services.evidence_storage import EvidenceStorage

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
        self.evidence_dir = tempfile.TemporaryDirectory()
        self.router = ComplyGuardAPIRouter(":memory:", evidence_storage=EvidenceStorage(self.evidence_dir.name))
        self.headers = self.register("Owner One", "Northstar Labs", "owner@example.test")

    def tearDown(self):
        self.evidence_dir.cleanup()

    def register(self, name, company, email):
        status, result, _ = self.router.handle_request("POST", "/api/v1/auth/register", {
            "full_name": name, "company_name": company, "email": email,
            "password": "correct-horse-battery-19", "consent": True,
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
        for path in ("/api/v1/models", "/api/v1/reports", "/api/v1/audit/logs", "/api/v1/regulatory/catalog", "/api/v1/frameworks", "/api/v1/assessments", "/api/v1/models/model-id/readiness", "/api/v1/models/model-id/evidence", "/api/v1/evidence/evidence-id/download", "/api/v1/reports/report-id/printable"):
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

    def test_contributor_can_update_inventory_but_cannot_run_assessments(self):
        model_id = self.create_model()
        with self.router.store._connect() as db:
            db.execute("UPDATE users SET role='developer' WHERE email=?", ("owner@example.test",))
        status, session, _ = self.router.handle_request("POST", "/api/v1/auth/login", {
            "email": "owner@example.test", "password": "correct-horse-battery-19",
        }, {})
        self.assertEqual(status, 200)
        contributor = {"Authorization": f"Bearer {session['access_token']}"}
        status, _, _ = self.router.handle_request("POST", "/api/v1/models", {
            "name": "Contributor system", "business_purpose": "Add inventory details.",
        }, contributor)
        self.assertEqual(status, 201)
        status, result, _ = self.router.handle_request("POST", "/api/v1/assessments/evaluate", {
            "model_id": model_id, "answers": complete_answers(),
        }, contributor)
        self.assertEqual(status, 403, result)

    def test_expired_transient_security_state_is_pruned_without_unlocking_active_limits(self):
        now = time.time()
        user, tenant = self.router.store.user_by_email("owner@example.test")
        with self.router.store._connect() as db:
            db.execute("INSERT INTO login_attempts(attempt_key,count,first_attempt,blocked_until) VALUES(?,?,?,?)",
                       ("expired-attempt", 3, now - 3600, now - 1))
            db.execute("INSERT INTO login_attempts(attempt_key,count,first_attempt,blocked_until) VALUES(?,?,?,?)",
                       ("active-block", 9, now - 3600, now + 60))
        self.assertTrue(self.router.store.record_login_attempt("fresh-attempt", now))
        with self.router.store._connect() as db:
            remaining = {row["attempt_key"] for row in db.execute("SELECT attempt_key FROM login_attempts")}
        self.assertNotIn("expired-attempt", remaining)
        self.assertIn("active-block", remaining)
        self.assertFalse(self.router.store.record_login_attempt("active-block", now))

        self.router.store.add_session("expired-session", user.id, tenant.id, now - 1)
        self.router.store.add_session("current-session", user.id, tenant.id, now + 3600)
        self.router.store.add_auth_token("expired-token", user.id, tenant.id, "verify_email", now - 1)
        self.router.store.add_auth_token("current-token", user.id, tenant.id, "verify_email", now + 3600)
        with self.router.store._connect() as db:
            sessions = {row["jti"] for row in db.execute("SELECT jti FROM auth_sessions")}
            tokens = {row["token_hash"] for row in db.execute("SELECT token_hash FROM auth_tokens")}
        self.assertNotIn("expired-session", sessions)
        self.assertIn("current-session", sessions)
        self.assertNotIn("expired-token", tokens)
        self.assertIn("current-token", tokens)

    def test_cookie_sessions_require_origin_and_double_submit_csrf_for_writes(self):
        status, result, _ = self.router.handle_request("POST", "/api/v1/auth/login", {
            "email": "owner@example.test", "password": "correct-horse-battery-19",
        }, {})
        self.assertEqual(status, 200)
        cookies = f"cg_session={result['access_token']}; cg_csrf=test-csrf-token"
        browser = {"Cookie": cookies, "Origin": "http://127.0.0.1:4174"}

        status, _, _ = self.router.handle_request("GET", "/api/v1/auth/me", {}, browser)
        self.assertEqual(status, 200)
        status, _, _ = self.router.handle_request("POST", "/api/v1/models", {
            "name": "No CSRF", "business_purpose": "Must be denied.",
        }, browser)
        self.assertEqual(status, 403)

        missing_origin = {"Cookie": cookies, "X-CSRF-Token": "test-csrf-token"}
        status, _, _ = self.router.handle_request("POST", "/api/v1/models", {
            "name": "No Origin", "business_purpose": "Must be denied.",
        }, missing_origin)
        self.assertEqual(status, 403)

        forged_origin = {**browser, "Origin": "https://attacker.example", "X-CSRF-Token": "test-csrf-token"}
        status, _, _ = self.router.handle_request("POST", "/api/v1/models", {
            "name": "Foreign Origin", "business_purpose": "Must be denied.",
        }, forged_origin)
        self.assertEqual(status, 403)

        valid = {**browser, "X-CSRF-Token": "test-csrf-token"}
        status, _, _ = self.router.handle_request("POST", "/api/v1/models", {
            "name": "Verified CSRF", "business_purpose": "May be created.",
        }, valid)
        self.assertEqual(status, 201)

    def test_http_browser_login_sets_httponly_cookie_and_hides_bearer_token(self):
        router = ComplyGuardAPIRouter(":memory:")
        with patch.object(api_server, "api_router", router), patch.dict(os.environ, {
            "COMPLYGUARD_ALLOWED_ORIGINS": "http://127.0.0.1:4174",
            "ENVIRONMENT": "development",
        }):
            server = ThreadingHTTPServer(("127.0.0.1", 0), api_server.ComplyGuardHTTPRequestHandler)
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                url = f"http://127.0.0.1:{server.server_address[1]}/api/v1/auth/register"
                request = urllib.request.Request(url, data=json.dumps({
                    "full_name": "Browser Owner", "company_name": "Cookie Labs",
                    "email": "browser@example.test", "password": "correct-horse-battery-19", "consent": True,
                }).encode(), headers={
                    "Content-Type": "application/json", "Origin": "http://127.0.0.1:4174",
                }, method="POST")
                with urllib.request.urlopen(request, timeout=5) as response:
                    result = json.loads(response.read())
                    response_headers = response.headers
                    self.assertEqual(response.status, 201)
                    self.assertEqual(response_headers.get("Access-Control-Allow-Credentials"), "true")
                    self.assertNotIn("access_token", result)
                    cookies = SimpleCookie()
                    for cookie_header in response_headers.get_all("Set-Cookie", []):
                        cookies.load(cookie_header)
                    session = cookies["cg_session"]
                    csrf = cookies["cg_csrf"].value
                    self.assertTrue(session["httponly"])
                    self.assertEqual(session["samesite"], "Lax")
                    self.assertTrue(csrf)

                cookie_header = f"cg_session={session.value}; cg_csrf={csrf}"
                me = urllib.request.Request(url.replace("/auth/register", "/auth/me"), headers={
                    "Origin": "http://127.0.0.1:4174", "Cookie": cookie_header,
                })
                with urllib.request.urlopen(me, timeout=5) as response:
                    self.assertEqual(response.status, 200)
                    self.assertEqual(json.loads(response.read())["user"]["email"], "browser@example.test")

                create_url = url.replace("/auth/register", "/models")
                denied = urllib.request.Request(create_url, data=json.dumps({
                    "name": "Blocked", "business_purpose": "No CSRF header.",
                }).encode(), headers={
                    "Content-Type": "application/json", "Origin": "http://127.0.0.1:4174",
                    "Cookie": cookie_header,
                }, method="POST")
                with self.assertRaises(urllib.error.HTTPError) as failure:
                    urllib.request.urlopen(denied, timeout=5)
                self.assertEqual(failure.exception.code, 403)
                failure.exception.close()

                approved = urllib.request.Request(create_url, data=json.dumps({
                    "name": "Allowed", "business_purpose": "Valid CSRF header.",
                }).encode(), headers={
                    "Content-Type": "application/json", "Origin": "http://127.0.0.1:4174",
                    "Cookie": cookie_header, "X-CSRF-Token": csrf,
                }, method="POST")
                with urllib.request.urlopen(approved, timeout=5) as response:
                    self.assertEqual(response.status, 201)

                logout = urllib.request.Request(url.replace("/auth/register", "/auth/logout"), data=b"{}", headers={
                    "Content-Type": "application/json", "Origin": "http://127.0.0.1:4174",
                    "Cookie": cookie_header, "X-CSRF-Token": csrf,
                }, method="POST")
                with urllib.request.urlopen(logout, timeout=5) as response:
                    self.assertEqual(response.status, 200)
                    self.assertTrue(all("Max-Age=0" in value for value in response.headers.get_all("Set-Cookie", [])))

                with patch.dict(os.environ, {"ENVIRONMENT": "production"}):
                    login = urllib.request.Request(url.replace("/auth/register", "/auth/login"), data=json.dumps({
                        "email": "browser@example.test", "password": "correct-horse-battery-19",
                    }).encode(), headers={
                        "Content-Type": "application/json", "Origin": "http://127.0.0.1:4174",
                    }, method="POST")
                    with urllib.request.urlopen(login, timeout=5) as response:
                        self.assertEqual(response.status, 200)
                        self.assertNotIn("access_token", json.loads(response.read()))
                        production_cookies = "\n".join(response.headers.get_all("Set-Cookie", []))
                        self.assertIn("__Host-cg_session=", production_cookies)
                        self.assertIn("; Secure", production_cookies)
            finally:
                server.shutdown()
                server.server_close()
                worker.join(timeout=5)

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
            "email": "second@example.test", "password": "short", "consent": True,
        }, {})
        self.assertEqual(status, 400)
        status, _, _ = self.router.handle_request("POST", "/api/v1/auth/register", {
            "full_name": "Duplicate", "company_name": "Another Company",
            "email": "OWNER@example.test", "password": "correct-horse-battery-19", "consent": True,
        }, {})
        self.assertEqual(status, 409)

    def test_registration_requires_terms_and_privacy_consent(self):
        status, result, _ = self.router.handle_request("POST", "/api/v1/auth/register", {
            "full_name": "No Consent", "company_name": "No Consent Co",
            "email": "no-consent@example.test", "password": "correct-horse-battery-19",
            "consent": False,
        }, {})
        self.assertEqual(status, 400)
        self.assertIn("Accept the terms and privacy notice", result["error"])
        self.assertIsNone(self.router.store.user_by_email("no-consent@example.test"))

    def test_registration_plan_choice_cannot_grant_paid_entitlement(self):
        status, result, _ = self.router.handle_request("POST", "/api/v1/auth/register", {
            "full_name": "Plan Selection Owner", "company_name": "Plan Selection Workspace",
            "email": "plan-selection@example.test", "password": "correct-horse-battery-2026",
            "plan_tier": "enterprise", "consent": True,
        }, {})
        self.assertEqual(status, 201)
        self.assertEqual(result["user"]["plan_tier"], "starter")
        headers = {"Authorization": f"Bearer {result['access_token']}"}
        status, billing, _ = self.router.handle_request("GET", "/api/v1/billing/status", {}, headers)
        self.assertEqual(status, 200)
        self.assertEqual(billing["plan_tier"], "starter")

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

    def test_model_inventory_persists_lifecycle_metadata_and_tenant_owner(self):
        status, result, _ = self.router.handle_request("POST", "/api/v1/models", {
            "name": "Hiring assistant", "provider": "Example Labs", "base_model_version": "v3",
            "business_purpose": "Summarize candidate applications.", "department": "People Operations",
            "lifecycle_status": "pilot", "data_sources": ["Candidate CVs", "Interview notes"],
            "deployment_context": "Recruiters review summaries before decisions.",
            "human_oversight": "Recruiter can reject or override every suggestion.",
        }, self.headers)
        self.assertEqual(status, 201)
        status, inventory, _ = self.router.handle_request("GET", "/api/v1/models", {}, self.headers)
        self.assertEqual(status, 200)
        item = next(row for row in inventory["models"] if row["id"] == result["model_id"])
        self.assertEqual(item["lifecycle_status"], "pilot")
        self.assertEqual(item["department"], "People Operations")
        self.assertEqual(item["owner_name"], "Owner One")
        self.assertEqual(item["data_sources"], ["Candidate CVs", "Interview notes"])
        self.assertIsNone(item["last_review_date"])

    def test_model_update_validates_atomically_and_audits_lifecycle_transition(self):
        model_id = self.create_model()
        status, update, _ = self.router.handle_request("PATCH", f"/api/v1/models/{model_id}", {
            "department": "Operations", "lifecycle_status": "pilot",
            "data_sources": ["Approved knowledge base"],
        }, self.headers)
        self.assertEqual(status, 200)
        self.assertEqual(update["model"]["lifecycle_status"], "pilot")
        self.assertEqual(update["model"]["data_sources"], ["Approved knowledge base"])
        tenant = self.router.store.user_by_email("owner@example.test")[1]
        update_event = next(event for event in self.router.store.audit_logs(tenant.id) if event.action == "AI_SYSTEM_UPDATED")
        self.assertEqual(update_event.payload_changes["lifecycle_status"], {"from": "development", "to": "pilot"})
        self.assertNotIn("Approved knowledge base", json.dumps(update_event.payload_changes))

        status, invalid, _ = self.router.handle_request("PATCH", f"/api/v1/models/{model_id}", {
            "department": "Should not partially save", "lifecycle_status": "unknown",
        }, self.headers)
        self.assertEqual(status, 400)
        self.assertEqual(self.router.store.model_for_tenant(tenant.id, model_id).department, "Operations")
        status, _, _ = self.router.handle_request("PATCH", f"/api/v1/models/{model_id}", {
            "owner_user_id": "some-other-user",
        }, self.headers)
        self.assertEqual(status, 400)

        other_headers = self.register("Owner Two", "Southstar Labs", "owner2@example.test")
        status, _, _ = self.router.handle_request("PATCH", f"/api/v1/models/{model_id}", {"lifecycle_status": "retired"}, other_headers)
        self.assertEqual(status, 404)

    def test_framework_catalog_and_evidence_coverage_are_source_linked_and_tenant_scoped(self):
        status, catalog, _ = self.router.handle_request("GET", "/api/v1/frameworks", {}, self.headers)
        self.assertEqual(status, 200)
        frameworks = {item["id"]: item for item in catalog["frameworks"]}
        self.assertIn("EU_AI_ACT_V1", frameworks)
        self.assertEqual(frameworks["EU_AI_ACT_V1"]["review_status"], "NOT_REVIEWED_BY_COUNSEL")
        self.assertIn("ISO_42001", frameworks)
        self.assertEqual(frameworks["ISO_42001"]["controls"], [])
        self.assertEqual(frameworks["ISO_42001"]["review_status"], "LICENSED_CONTENT_NOT_LOADED")

        model_id = self.create_model(name="Evidence workflow assistant")
        status, readiness, _ = self.router.handle_request("GET", f"/api/v1/models/{model_id}/readiness", {}, self.headers)
        self.assertEqual(status, 200)
        self.assertFalse(readiness["scope_established"])
        self.assertEqual(readiness["total_controls"], 3)
        self.assertEqual(readiness["evidence_coverage_percent"], 0)
        self.assertIn("not a compliance score", readiness["measurement"])

        raw = b'{"owner":"workspace","reviewed":true}'
        status, uploaded, _ = self.router.handle_request("POST", "/api/v1/evidence", {
            "model_id": model_id, "control_id": "CG-B01", "file_name": "system-record.json",
            "content_type": "application/json", "content_base64": base64.b64encode(raw).decode("ascii"),
        }, self.headers)
        self.assertEqual(status, 201, uploaded)
        artifact = uploaded["evidence"]
        self.assertEqual(artifact["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(artifact["review_status"], "PENDING_REVIEW")
        self.assertEqual(artifact["scan_status"], "NOT_SCANNED_DEVELOPMENT")
        self.assertNotIn("object_key", artifact)

        status, readiness, _ = self.router.handle_request("GET", f"/api/v1/models/{model_id}/readiness", {}, self.headers)
        self.assertEqual(status, 200)
        self.assertEqual(readiness["evidence_coverage_percent"], 33)
        self.assertEqual(readiness["covered_controls"], 1)
        self.assertEqual(readiness["controls"][0]["status"], "IN_REVIEW")

        evidence_id = artifact["id"]
        status, downloaded, _ = self.router.handle_request("GET", f"/api/v1/evidence/{evidence_id}/download", {}, self.headers)
        self.assertEqual(status, 200)
        self.assertEqual(downloaded["content_type"], "application/octet-stream")
        self.assertEqual(base64.b64decode(downloaded["content_base64"]), raw)
        second_headers = self.register("Owner Two", "Southstar Labs", "owner2@example.test")
        status, _, _ = self.router.handle_request("GET", f"/api/v1/evidence/{evidence_id}/download", {}, second_headers)
        self.assertEqual(status, 404)

        tenant = self.router.store.user_by_email("owner@example.test")[1]
        actions = [event.action for event in self.router.store.audit_logs(tenant.id)]
        self.assertIn("EVIDENCE_UPLOADED", actions)
        self.assertIn("EVIDENCE_DOWNLOADED", actions)
        export = self.router.store.export_workspace(tenant.id)
        self.assertEqual(len(export["evidence_artifacts"]), 1)
        self.assertNotIn("object_key", export["evidence_artifacts"][0])

    def test_evidence_upload_rejects_active_formats_and_controls_outside_scope(self):
        model_id = self.create_model(name="Scope-bound system")
        body = {
            "model_id": model_id, "control_id": "EUAI-A9", "file_name": "payload.html",
            "content_type": "text/html", "content_base64": base64.b64encode(b"<script>alert(1)</script>").decode("ascii"),
        }
        status, _, _ = self.router.handle_request("POST", "/api/v1/evidence", body, self.headers)
        self.assertEqual(status, 400)
        body.update({"control_id": "EUAI-A9", "file_name": "risk-notes.txt", "content_type": "text/plain", "content_base64": base64.b64encode(b"Risk review").decode("ascii")})
        status, _, _ = self.router.handle_request("POST", "/api/v1/evidence", body, self.headers)
        self.assertEqual(status, 400)
        status, items, _ = self.router.handle_request("GET", f"/api/v1/models/{model_id}/evidence", {}, self.headers)
        self.assertEqual(status, 200)
        self.assertEqual(items["evidence"], [])

    def test_readiness_uses_the_saved_risk_screening_to_expand_control_scope(self):
        model_id = self.create_model(name="Hiring recommendation system")
        status, result, _ = self.router.handle_request("POST", "/api/v1/assessments/evaluate", {
            "model_id": model_id,
            "answers": complete_answers(annex_3_4_employment_hr="YES"),
        }, self.headers)
        self.assertEqual(status, 200, result)
        self.assertEqual(result["risk_tier"], "HIGH_RISK")
        status, readiness, _ = self.router.handle_request("GET", f"/api/v1/models/{model_id}/readiness", {}, self.headers)
        self.assertEqual(status, 200)
        self.assertTrue(readiness["scope_established"])
        self.assertEqual(readiness["risk_tier"], "HIGH_RISK")
        self.assertEqual(readiness["total_controls"], 10)
        self.assertEqual({item["id"] for item in readiness["controls"] if item["id"].startswith("EUAI-")}, {
            "EUAI-A9", "EUAI-A10", "EUAI-A11", "EUAI-A12", "EUAI-A13", "EUAI-A14", "EUAI-A15",
        })

    def test_regulatory_catalog_is_authenticated_versioned_and_source_linked(self):
        status, _, _ = self.router.handle_request("GET", "/api/v1/regulatory/catalog", {}, {})
        self.assertEqual(status, 401)
        status, catalog, _ = self.router.handle_request("GET", "/api/v1/regulatory/catalog", {}, self.headers)
        self.assertEqual(status, 200)
        self.assertEqual(catalog["framework"], "EU_AI_ACT")
        self.assertEqual(catalog["review_status"], "NOT_REVIEWED_BY_COUNSEL")
        self.assertTrue(catalog["source_revision"])
        self.assertTrue(all(item["source_url"].startswith("https://eur-lex.europa.eu/") or item["source_url"].startswith("https://digital-strategy.ec.europa.eu/") for item in catalog["entries"]))
        dates = {item["requirement_id"]: item["effective_date"] for item in catalog["entries"]}
        self.assertEqual(dates["EUAI-ACT-HIGH-RISK-ANNEX-III"], "2027-12-02")
        self.assertEqual(dates["EUAI-ACT-HIGH-RISK-ANNEX-I"], "2028-08-02")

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
                "email": "persistent@example.test", "password": "correct-horse-battery-19", "consent": True,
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
                "answers": {**complete_answers(interacts_directly_with_humans="YES", ctrl_art_14_human_oversight="PARTIAL"), "unrecognized_field": "do not persist"},
            }, auth)
            self.assertEqual(status, 200)
            self.assertEqual(assessment["provenance"]["review_status"], "PENDING_HUMAN_REVIEW")
            self.assertEqual(assessment["provenance"]["source_revision"], "02024R1689-20260727")
            self.assertNotIn("unrecognized_field", assessment["provenance"]["inputs_snapshot"]["answers"])
            self.assertTrue(assessment["provenance"]["open_findings"])
            status, saved_assessment, _ = first.handle_request("GET", f"/api/v1/assessments/{assessment['assessment_id']}", {}, auth)
            self.assertEqual(status, 200)
            self.assertEqual(saved_assessment["assessment_id"], assessment["assessment_id"])
            status, assessment_list, _ = first.handle_request("GET", "/api/v1/assessments", {}, auth)
            self.assertEqual(status, 200)
            self.assertEqual(assessment_list["assessments"][0]["assessment_id"], assessment["assessment_id"])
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
            report_record = second.store.report_for_tenant(second.store.user_by_email("persistent@example.test")[1].id, assessment["report"]["id"])
            self.assertEqual(report_record.source_revision, "02024R1689-20260727")
            self.assertEqual(report_record.catalog_review_status, "NOT_REVIEWED_BY_COUNSEL")
            self.assertTrue(report_record.open_findings)
            self.assertIn("Source revision 02024R1689-20260727", report)
            self.assertIn("Open control findings", report)
            status, separate, _ = second.handle_request("POST", "/api/v1/auth/register", {
                "full_name": "Separate Owner", "company_name": "Separate Company",
                "email": "separate@example.test", "password": "correct-horse-battery-19", "consent": True,
            }, {})
            self.assertEqual(status, 201)
            other_headers = {"Authorization": f"Bearer {separate['access_token']}"}
            status, foreign_history, _ = second.handle_request("GET", "/api/v1/reports", {}, other_headers)
            self.assertEqual((status, foreign_history["reports"]), (200, []))
            status, foreign_assessment, _ = second.handle_request("GET", f"/api/v1/assessments/{assessment['assessment_id']}", {}, other_headers)
            self.assertEqual((status, foreign_assessment["error"]), (404, "Assessment not found."))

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
                "email": "backup@example.test", "password": "correct-horse-battery-19", "consent": True,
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

    def test_public_plan_catalog_does_not_offer_checkout_without_valid_return_origin(self):
        with patch.dict(os.environ, {
            "ENVIRONMENT": "production",
            "STRIPE_SECRET_KEY": "sk_test_catalog_only",
            "STRIPE_WEBHOOK_SECRET": "",
            "COMPLYGUARD_STRIPE_PRICE_PROFESSIONAL_MONTHLY": "price_catalog_only",
        }, clear=False):
            os.environ.pop("COMPLYGUARD_PUBLIC_URL", None)
            plans = api_server.BillingService.public_catalog()
            professional = next(plan for plan in plans if plan["id"] == "professional")
            self.assertFalse(professional["billing_options"]["monthly"]["available"])
            os.environ["COMPLYGUARD_PUBLIC_URL"] = "http://complyguard.example"
            plans = api_server.BillingService.public_catalog()
            professional = next(plan for plan in plans if plan["id"] == "professional")
            self.assertFalse(professional["billing_options"]["monthly"]["available"])
            os.environ["COMPLYGUARD_PUBLIC_URL"] = "https://complyguard.example"
            plans = api_server.BillingService.public_catalog()
            professional = next(plan for plan in plans if plan["id"] == "professional")
            self.assertFalse(professional["billing_options"]["monthly"]["available"])
            os.environ["STRIPE_SECRET_KEY"] = "sk_live_catalog_only"
            plans = api_server.BillingService.public_catalog()
            professional = next(plan for plan in plans if plan["id"] == "professional")
            self.assertFalse(professional["billing_options"]["monthly"]["available"])
            os.environ["STRIPE_WEBHOOK_SECRET"] = "whsec_catalog_only"
            plans = api_server.BillingService.public_catalog()
            professional = next(plan for plan in plans if plan["id"] == "professional")
            self.assertTrue(professional["billing_options"]["monthly"]["available"])

    def test_billing_portal_fails_closed_without_provider_configuration(self):
        status, result, _ = self.router.handle_request("GET", "/api/v1/billing/status", {}, self.headers)
        self.assertEqual(status, 200)
        self.assertFalse(result["billing_portal_available"])
        status, _, _ = self.router.handle_request("POST", "/api/v1/billing/portal", {}, self.headers)
        self.assertEqual(status, 503)

    def test_billing_management_is_restricted_to_workspace_owner_and_admin(self):
        for role in ("compliance_officer", "developer", "auditor_readonly"):
            with self.subTest(role=role):
                with self.router.store._connect() as db:
                    db.execute("UPDATE users SET role=? WHERE email=?", (role, "owner@example.test"))
                status, session, _ = self.router.handle_request("POST", "/api/v1/auth/login", {
                    "email": "owner@example.test", "password": "correct-horse-battery-19",
                }, {})
                self.assertEqual(status, 200)
                role_headers = {"Authorization": f"Bearer {session['access_token']}"}
                for path, body in (
                    ("/api/v1/billing/checkout", {"plan_tier": "professional", "billing_period": "monthly"}),
                    ("/api/v1/billing/portal", {}),
                ):
                    status, result, _ = self.router.handle_request("POST", path, body, role_headers)
                    self.assertEqual(status, 403, result)

    def test_workspace_admin_can_reach_billing_configuration_check(self):
        with self.router.store._connect() as db:
            db.execute("UPDATE users SET role='admin' WHERE email=?", ("owner@example.test",))
        status, session, _ = self.router.handle_request("POST", "/api/v1/auth/login", {
            "email": "owner@example.test", "password": "correct-horse-battery-19",
        }, {})
        self.assertEqual(status, 200)
        admin_headers = {"Authorization": f"Bearer {session['access_token']}"}
        status, _, _ = self.router.handle_request("POST", "/api/v1/billing/checkout", {
            "plan_tier": "professional", "billing_period": "monthly",
        }, admin_headers)
        self.assertEqual(status, 503)  # Authorized, but the payment provider is not configured.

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
