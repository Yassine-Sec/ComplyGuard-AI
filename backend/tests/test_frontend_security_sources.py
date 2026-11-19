"""Regression checks for strict script CSP on served customer pages."""
from html.parser import HTMLParser
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[2]
SERVED_PAGES = (
    ROOT / "frontend" / "index.html",
    ROOT / "website" / "index.html",
    ROOT / "website" / "demo.html",
    ROOT / "website" / "privacy.html",
    ROOT / "website" / "terms.html",
)


class ScriptSourceAudit(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.inline_handlers = []
        self.inline_scripts = []
        self._inline_script_open = False
        self._inline_script_text = []

    def handle_starttag(self, tag, attributes):
        attrs = dict(attributes)
        for name in attrs:
            if name.lower().startswith("on"):
                self.inline_handlers.append((tag, name))
        if tag.lower() == "script":
            self._inline_script_open = not bool(attrs.get("src"))
            self._inline_script_text = []

    def handle_data(self, data):
        if self._inline_script_open:
            self._inline_script_text.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "script" and self._inline_script_open:
            if "".join(self._inline_script_text).strip():
                self.inline_scripts.append("".join(self._inline_script_text).strip())
            self._inline_script_open = False
            self._inline_script_text = []


class FrontendSecuritySourceTests(unittest.TestCase):
    def test_customer_pages_have_no_inline_script_or_event_handler(self):
        for page in SERVED_PAGES:
            with self.subTest(page=page.name):
                parser = ScriptSourceAudit()
                parser.feed(page.read_text(encoding="utf-8"))
                self.assertEqual(parser.inline_handlers, [])
                self.assertEqual(parser.inline_scripts, [])

    def test_first_party_scripts_are_external_and_present(self):
        for asset in (
            ROOT / "frontend" / "app.js",
            ROOT / "frontend" / "tailwind.config.js",
            ROOT / "website" / "site.js",
            ROOT / "website" / "demo.js",
        ):
            with self.subTest(asset=asset.name):
                self.assertTrue(asset.is_file())
                self.assertGreater(asset.stat().st_size, 0)

    def test_interactive_sample_is_explicitly_fictional_and_offline(self):
        page = (ROOT / "website/demo.html").read_text(encoding="utf-8")
        script = (ROOT / "website/demo.js").read_text(encoding="utf-8")
        self.assertIn("Northstar Applied Systems is fictional", page)
        self.assertIn('id="coverage-number">85%', page)
        self.assertIn('id="coverage-count">17', page)
        self.assertIn('id="coverage-total">20', page)
        self.assertIn("does not measure compliance", page)
        self.assertNotIn("fetch(", script)
        self.assertIn("data-filter=\"missing\"", page)
        self.assertIn("data-demo-view=\"evidence\"", page)

    def test_nginx_script_policy_rejects_unsafe_inline(self):
        config = (ROOT / "frontend" / "nginx.conf").read_text(encoding="utf-8")
        match = re.search(r"script-src ([^;]+)", config)
        self.assertIsNotNone(match)
        self.assertNotIn("'unsafe-inline'", match.group(1))

    def test_backend_security_headers_cover_direct_api_and_html_responses(self):
        server = (ROOT / "backend/app/api/v1/server.py").read_text(encoding="utf-8")
        for header in (
            "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy",
            "Permissions-Policy", "Content-Security-Policy", "Cache-Control",
        ):
            with self.subTest(header=header):
                self.assertIn(f'"{header}"', server)
        self.assertIn("script-src 'none'", server)
        self.assertIn("frame-ancestors 'none'", server)

    def test_browser_sessions_use_http_only_cookies_and_csrf_instead_of_local_storage(self):
        server = (ROOT / "backend/app/api/v1/server.py").read_text(encoding="utf-8")
        main = (ROOT / "backend/main.py").read_text(encoding="utf-8")
        app = (ROOT / "frontend/app.js").read_text(encoding="utf-8")
        self.assertIn("HttpOnly; SameSite=Lax", server)
        self.assertIn("X-CSRF-Token", server)
        self.assertIn("Access-Control-Allow-Credentials", server)
        self.assertIn("allow_credentials=True", main)
        self.assertIn("async def secure_api_responses", main)
        self.assertIn("_security_response_headers", main)
        self.assertIn("credentials: 'include'", app)
        self.assertIn("headers['X-CSRF-Token']", app)
        self.assertIn("payload.consent = payload.consent === 'on'", app)
        self.assertIn('if body.get("consent") is not True:', server)
        self.assertNotIn("localStorage.setItem('complyguard_access_token'", app)
        self.assertIn("localStorage.removeItem('complyguard_access_token')", app)

    def test_dynamic_customer_content_is_escaped_before_html_insertion(self):
        app = (ROOT / "frontend/app.js").read_text(encoding="utf-8")
        for expression in (
            "escapeHtml(model.name)", "escapeHtml(model.purpose", "escapeHtml(model.provider)",
            "escapeHtml(log.actor_email)", "escapeHtml(log.resource_id)",
            "escapeHtml(report.model_name", "escapeHtml(report.report_number)",
            "escapeHtml(latestReport.executive_summary)", "escapeHtml(item.sample)",
            "escapeHtml(result.sanitized_preview)",
        ):
            with self.subTest(expression=expression):
                self.assertIn(expression, app)

    def test_workspace_navigation_has_no_pricing_menu_and_closes_after_selection(self):
        workspace = (ROOT / "frontend/index.html").read_text(encoding="utf-8")
        app = (ROOT / "frontend/app.js").read_text(encoding="utf-8")
        self.assertNotIn('data-action="open-pricing"', workspace)
        self.assertNotIn('id="pricing-modal"', workspace)
        self.assertNotIn('value="plans"', workspace)
        self.assertIn('id="workspace-mobile-navigation"', workspace)
        self.assertIn("[data-view-nav]", app)
        self.assertIn("removeAttribute('open')", app)

    def test_registration_exposes_plan_choice_without_assuming_paid_activation(self):
        workspace = (ROOT / "frontend/index.html").read_text(encoding="utf-8")
        app = (ROOT / "frontend/app.js").read_text(encoding="utf-8")
        self.assertIn('id="registration-plan-list"', workspace)
        self.assertIn("Paid features activate only after a confirmed checkout.", workspace)
        self.assertIn("registrationPlans = Array.isArray(data?.plans)", app)
        self.assertIn("option.available === true", app)
        self.assertIn("clearRequestedPlan();", app)

    def test_paid_plan_selection_opens_review_page_before_hosted_checkout(self):
        workspace = (ROOT / "frontend/index.html").read_text(encoding="utf-8")
        styles = (ROOT / "frontend/workspace.css").read_text(encoding="utf-8")
        app = (ROOT / "frontend/app.js").read_text(encoding="utf-8")
        self.assertIn('id="view-checkout"', workspace)
        self.assertIn('id="checkout-start-button"', workspace)
        self.assertIn('id="checkout-period-list"', workspace)
        self.assertIn("Stripe will show the final amount and terms before you confirm.", workspace)
        self.assertIn("Your current Starter workspace remains available", workspace)
        self.assertIn("renderCheckoutView(plan);", app)
        self.assertIn("switchView('checkout');", app)
        self.assertIn("location.assign(checkoutUrl.href)", app)
        self.assertIn("checkoutUrl.hostname !== 'checkout.stripe.com'", app)
        self.assertIn("Payment is awaiting Stripe confirmation.", app)
        self.assertIn("No payment was made.", app)
        self.assertIn("[data-checkout-period", app)
        self.assertIn("prefers-reduced-motion: reduce", styles)
        checkout = app[app.index("async function continueWithRequestedPlan") : app.index("function clearRequestedPlan")]
        self.assertNotIn("api('/billing/checkout'", checkout)


if __name__ == "__main__":
    unittest.main()
