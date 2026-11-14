"""Regression checks for strict script CSP on served customer pages."""
from html.parser import HTMLParser
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[2]
SERVED_PAGES = (
    ROOT / "frontend" / "index.html",
    ROOT / "website" / "index.html",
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
        ):
            with self.subTest(asset=asset.name):
                self.assertTrue(asset.is_file())
                self.assertGreater(asset.stat().st_size, 0)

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

    def test_dynamic_customer_content_is_escaped_before_html_insertion(self):
        app = (ROOT / "frontend/app.js").read_text(encoding="utf-8")
        for expression in (
            "escapeHtml(model.name)", "escapeHtml(model.purpose", "escapeHtml(model.provider)",
            "escapeHtml(log.actor_email)", "escapeHtml(log.resource_id)",
            "escapeHtml(report.model_name", "escapeHtml(report.report_number)",
            "escapeHtml(latestReport.executive_summary)", "escapeHtml(item.sample)",
            "escapeHtml(result.sanitized_preview)", "escapeHtml(plan.summary)",
        ):
            with self.subTest(expression=expression):
                self.assertIn(expression, app)


if __name__ == "__main__":
    unittest.main()
