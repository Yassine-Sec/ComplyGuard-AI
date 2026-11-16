"""ComplyGuard API with password auth, tenant-scoped access, and durable storage."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import smtplib
import time
import urllib.parse
import urllib.request
import uuid
import base64
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional, Tuple

from app.core.security import SecurityManager
from app.db.store import SQLiteStore
from app.domain.models import (
    AIModelRecord, ComplianceReport, DataClassification, DeploymentType,
    LifecycleStatus, ModelStatus, PlanTier, Tenant, User, UserRole,
)
from app.services.assessment_engine import EUAIActEngine
from app.services.billing_service import BillingService
from app.services.compliance_mapper import UnifiedComplianceMapper
from app.services.evidence_service import EvidenceValidationError, inspect_upload, scan_evidence
from app.services.evidence_storage import EvidenceStorage
from app.services.governance_catalog import controls_for_risk
from app.services.pii_guardrails import GuardrailsScanner
from app.services.report_generator import ReportGeneratorService
from app.services.regulatory_catalog import get_eu_ai_act_catalog


ASSESSMENT_SCREENING_FIELDS = (
    "art_5_social_scoring", "art_5_subliminal_manipulation", "art_5_vulnerability_exploitation",
    "art_5_individual_crime_prediction", "art_5_untargeted_facial_scraping",
    "art_5_workplace_emotion_recognition", "art_5_biometric_categorization_sensitive",
    "annex_3_4_employment_hr", "annex_3_5_essential_services_credit", "annex_3_1_biometrics",
    "annex_3_2_critical_infrastructure", "annex_3_3_education_vocational", "annex_3_6_emergency_dispatch",
    "annex_3_7_law_enforcement", "annex_3_8_migration_border_control", "annex_3_9_administration_of_justice",
    "interacts_directly_with_humans", "generates_synthetic_content", "transparency_disclosures_active",
)
ASSESSMENT_CONTROL_FIELDS = (
    "ctrl_art_9_risk_management", "ctrl_art_10_data_governance", "ctrl_art_11_tech_documentation",
    "ctrl_art_12_record_keeping", "ctrl_art_13_transparency_deployers", "ctrl_art_14_human_oversight",
    "ctrl_art_15_cybersecurity_robustness",
)
PUBLIC_ROUTES = {
    ("GET", "/api/health"), ("GET", "/api/v1/health"),
    ("POST", "/api/v1/auth/register"), ("POST", "/api/v1/auth/login"),
    ("POST", "/api/v1/auth/password/forgot"), ("POST", "/api/v1/auth/password/reset"),
    ("POST", "/api/v1/auth/verify-email"), ("POST", "/api/v1/auth/verification/resend"),
    ("POST", "/api/v1/leads"), ("GET", "/api/v1/billing/plans"),
    ("POST", "/api/v1/billing/webhook"),
}
PASSWORD_MIN_LENGTH = 12
SESSION_SECONDS = 3600
ASSESSMENT_SCHEMA_VERSION = "assessment-schema-v1"
BILLING_ADMIN_ROLES = frozenset({UserRole.OWNER, UserRole.ADMIN})
_DUMMY_PASSWORD_HASH = SecurityManager.hash_password("invalid-credential-padding")


def _header(headers: Dict[str, Any], name: str, default: str = "") -> str:
    wanted = name.casefold()
    for key, value in headers.items():
        if str(key).casefold() == wanted:
            return str(value)
    return default


def _json_error(message: str, status: int) -> Tuple[int, Dict[str, Any], str]:
    return status, {"error": message}, "application/json"


def _safe_equal(left: str, right: str) -> bool:
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


def _security_response_headers(content_type: str) -> Dict[str, str]:
    if content_type.startswith("text/html"):
        csp = "default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; img-src data:; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    else:
        csp = "default-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    return {
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        "Content-Security-Policy": csp,
        "Cache-Control": "no-store",
    }


def _allowed_origins() -> set[str]:
    configured = os.environ.get("COMPLYGUARD_ALLOWED_ORIGINS")
    if configured is None:
        configured = "http://127.0.0.1:4174,http://localhost:4174,http://127.0.0.1:4175,http://localhost:4175"
    return {item.strip() for item in configured.split(",") if item.strip()}


def _cookie_value(headers: Dict[str, Any], name: str) -> str:
    jar = SimpleCookie()
    try:
        jar.load(_header(headers, "Cookie"))
    except Exception:
        return ""
    morsel = jar.get(name)
    return morsel.value if morsel else ""


def _session_cookie_name() -> str:
    return "__Host-cg_session" if os.environ.get("ENVIRONMENT", "development").lower() in {"prod", "production"} else "cg_session"


def _session_response_headers(method: str, path: str, headers: Dict[str, Any], status: int, payload: Any) -> tuple[Any, list[str]]:
    """Set browser-only session cookies, while preserving Bearer responses for API clients."""
    clean_path = urllib.parse.urlparse(path).path
    secure = os.environ.get("ENVIRONMENT", "development").lower() in {"prod", "production"}
    secure_flag = "; Secure" if secure else ""
    cookie_name = _session_cookie_name()
    cookie_headers: list[str] = []

    if status in {200, 201} and isinstance(payload, dict) and isinstance(payload.get("access_token"), str):
        token = payload["access_token"]
        csrf_token = secrets.token_urlsafe(32)
        cookie_headers.append(f"{cookie_name}={token}; Path=/; Max-Age={SESSION_SECONDS}; HttpOnly; SameSite=Lax{secure_flag}")
        cookie_headers.append(f"cg_csrf={csrf_token}; Path=/; Max-Age={SESSION_SECONDS}; SameSite=Lax{secure_flag}")
        if _header(headers, "Origin"):
            payload = {key: value for key, value in payload.items() if key not in {"access_token", "token_type"}}
    elif clean_path in {"/api/v1/auth/logout", "/api/v1/auth/password/reset"} and method.upper() == "POST" and status == 200:
        cookie_headers.append(f"{cookie_name}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax{secure_flag}")
        cookie_headers.append(f"cg_csrf=; Path=/; Max-Age=0; SameSite=Lax{secure_flag}")
    return payload, cookie_headers


class ComplyGuardAPIRouter:
    """API dispatcher. Authenticated handlers always resolve tenant from the session."""

    def __init__(self, db_path: Optional[str] = None, seed_demo: bool = False, evidence_storage: Optional[EvidenceStorage] = None):
        database_url = os.environ.get("COMPLYGUARD_DATABASE_URL") if db_path is None else None
        if database_url:
            from app.db.postgres_store import PostgresStore
            self.store = PostgresStore(database_url)
        else:
            self.store = SQLiteStore(db_path)
        self.evidence_storage = evidence_storage or EvidenceStorage()
        # Kept only for backwards constructor compatibility; customer instances are never seeded.
        if seed_demo:
            self._seed_demo_data()

    def _seed_demo_data(self) -> None:
        """Test-only fixture seeding. Never enable this on a public deployment."""
        demo = Tenant(id="tenant-demo-01", name="ComplyGuard Sample", slug=f"sample-{uuid.uuid4().hex[:8]}", plan_tier=PlanTier.STARTER, subscription_status="active")
        user = User(id="user-demo-01", email=f"demo-{uuid.uuid4().hex[:8]}@example.invalid", full_name="Sample workspace", password_hash=SecurityManager.hash_password(secrets.token_urlsafe(24)), role=UserRole.OWNER, tenant_id=demo.id, is_verified=True)
        self.store.create_workspace(demo, user)

    @staticmethod
    def _email_verification_required() -> bool:
        configured = os.environ.get("COMPLYGUARD_REQUIRE_EMAIL_VERIFICATION")
        if configured is not None:
            return configured.lower() in {"1", "true", "yes"}
        return os.environ.get("ENVIRONMENT", "development").lower() in {"production", "prod"}

    @staticmethod
    def _smtp_configured() -> bool:
        return bool(os.environ.get("COMPLYGUARD_SMTP_HOST") and os.environ.get("COMPLYGUARD_FROM_EMAIL"))

    @classmethod
    def _send_email(cls, recipient: str, subject: str, text: str) -> bool:
        host = os.environ.get("COMPLYGUARD_SMTP_HOST", "")
        sender = os.environ.get("COMPLYGUARD_FROM_EMAIL", "")
        if not host or not sender:
            return False
        message = EmailMessage()
        message["From"] = sender
        message["To"] = recipient
        message["Subject"] = subject
        message.set_content(text)
        port = int(os.environ.get("COMPLYGUARD_SMTP_PORT", "587"))
        with smtplib.SMTP(host, port, timeout=12) as smtp:
            smtp.ehlo()
            smtp.starttls()
            smtp.ehlo()
            username = os.environ.get("COMPLYGUARD_SMTP_USERNAME")
            password = os.environ.get("COMPLYGUARD_SMTP_PASSWORD")
            if username:
                smtp.login(username, password or "")
            smtp.send_message(message)
        return True

    @staticmethod
    def _validate_password(password: Any) -> bool:
        return isinstance(password, str) and PASSWORD_MIN_LENGTH <= len(password) <= 128 and not password.isspace()

    @staticmethod
    def _slug(company: str) -> str:
        base = re.sub(r"[^a-z0-9]+", "-", company.casefold()).strip("-")[:42] or "workspace"
        return f"{base}-{secrets.token_hex(4)}"

    def _issue_session(self, user: User, tenant: Tenant) -> Dict[str, Any]:
        now = int(time.time())
        jti = secrets.token_urlsafe(24)
        expires = now + SESSION_SECONDS
        self.store.add_session(jti, user.id, tenant.id, expires)
        token = SecurityManager.create_jwt({
            "sub": user.id,
            "tenant_id": tenant.id,
            "role": user.role.value,
            "jti": jti,
        }, expires_in_seconds=SESSION_SECONDS)
        return {
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": SESSION_SECONDS,
            "user": self._public_user(user, tenant),
        }

    @staticmethod
    def _public_user(user: User, tenant: Tenant) -> Dict[str, Any]:
        return {
            "id": user.id,
            "email": user.email,
            "name": user.full_name,
            "role": user.role.value,
            "tenant_id": tenant.id,
            "workspace_name": tenant.name,
            "plan_tier": tenant.plan_tier.value,
        }

    @staticmethod
    def _evidence_payload(item: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "id": item["id"], "system_id": item["system_id"],
            "file_name": item["original_filename"], "content_type": item["content_type"],
            "size_bytes": item["size_bytes"], "sha256": item["sha256"],
            "uploaded_by": item["uploaded_by"], "review_status": item["review_status"],
            "scan_status": item["scan_status"], "uploaded_at": item["uploaded_at"],
            "control_ids": item["control_ids"],
        }

    def _system_readiness(self, tenant_id: str, model_id: str) -> Optional[Dict[str, Any]]:
        model = self.store.model_for_tenant(tenant_id, model_id)
        if not model:
            return None
        assessment = self.store.latest_assessment_for_model(tenant_id, model_id)
        risk_tier = (assessment or {}).get("risk_tier")
        controls = controls_for_risk(risk_tier)
        self.store.ensure_control_status(tenant_id, model_id, [item["id"] for item in controls])
        statuses = self.store.control_statuses(tenant_id, model_id)
        evidence = self.store.evidence_for_system(tenant_id, model_id)
        evidence_by_control: Dict[str, list[Dict[str, Any]]] = {}
        for artifact in evidence:
            payload = self._evidence_payload(artifact)
            for control_id in artifact["control_ids"]:
                evidence_by_control.setdefault(control_id, []).append(payload)
        control_rows = []
        covered = 0
        for control in controls:
            linked = evidence_by_control.get(control["id"], [])
            status = statuses.get(control["id"], "MISSING")
            if linked and status == "MISSING":
                status = "IN_REVIEW"
            if status in {"IN_REVIEW", "APPROVED"}:
                covered += 1
            control_rows.append({**control, "status": status, "evidence": linked})
        total = len(control_rows)
        return {
            "system_id": model_id,
            "system_name": model.name,
            "framework_id": "EU_AI_ACT_V1",
            "framework_version": "2026-07-27 consolidated text",
            "risk_tier": risk_tier,
            "scope_established": assessment is not None,
            "evidence_coverage_percent": round(covered * 100 / total) if total else 0,
            "covered_controls": covered,
            "total_controls": total,
            "open_controls": total - covered,
            "measurement": "Evidence coverage only; this is not a compliance score or legal conclusion.",
            "controls": control_rows,
        }

    def _authenticate(self, headers: Dict[str, Any], method: str = "GET") -> Tuple[Optional[Tuple[User, Tenant, Dict[str, Any]]], Optional[Tuple[int, Dict[str, Any], str]]]:
        authorization = _header(headers, "Authorization")
        cookie_session = False
        if authorization.startswith("Bearer "):
            token = authorization[7:].strip()
        else:
            token = _cookie_value(headers, _session_cookie_name())
            cookie_session = bool(token)
        if not token:
            return None, _json_error("Authentication required.", 401)
        if cookie_session and method.upper() not in {"GET", "HEAD", "OPTIONS"}:
            origin = _header(headers, "Origin")
            cookie_csrf = _cookie_value(headers, "cg_csrf")
            request_csrf = _header(headers, "X-CSRF-Token")
            if origin not in _allowed_origins() or not cookie_csrf or not request_csrf or not _safe_equal(cookie_csrf, request_csrf):
                return None, _json_error("The request could not be verified. Refresh the page and try again.", 403)
        claims = SecurityManager.decode_jwt(token)
        if not claims:
            return None, _json_error("Session is invalid or expired. Sign in again.", 401)
        tenant_claim = claims.get("tenant_id")
        if not isinstance(tenant_claim, str) or not tenant_claim:
            return None, _json_error("Session is invalid or expired. Sign in again.", 401)
        pair = self.store.user_by_id(str(claims.get("sub", "")), tenant_claim)
        if not pair:
            return None, _json_error("Session is invalid or expired. Sign in again.", 401)
        user, tenant = pair
        jti = str(claims.get("jti", ""))
        if (claims.get("tenant_id") != tenant.id or claims.get("role") != user.role.value
                or not jti or not self.store.session_is_active(jti, user.id, tenant.id, time.time())):
            return None, _json_error("Session is invalid or expired. Sign in again.", 401)
        return (user, tenant, claims), None

    @staticmethod
    def _trial_active(tenant: Tenant) -> bool:
        if tenant.subscription_status == "active":
            return True
        if tenant.subscription_status != "trialing" or not tenant.trial_ends_at:
            return False
        try:
            return datetime.fromisoformat(tenant.trial_ends_at).timestamp() > time.time()
        except ValueError:
            return False

    def _write_access(self, tenant: Tenant) -> Optional[Tuple[int, Dict[str, Any], str]]:
        if self._trial_active(tenant):
            return None
        return _json_error("The workspace trial has ended. Choose a plan to continue making changes.", 402)

    def _handle_register(self, body: Dict[str, Any], headers: Dict[str, Any]) -> Tuple[int, Dict[str, Any], str]:
        remote = _header(headers, "X-Real-IP", _header(headers, "X-Forwarded-For", "local").split(",")[0].strip())
        registration_key = "register:" + hashlib.sha256(remote.encode()).hexdigest()
        if not self.store.record_login_attempt(registration_key, time.time()):
            return _json_error("Too many account creation requests. Try again in 15 minutes.", 429)
        full_name = str(body.get("full_name", "")).strip()
        company = str(body.get("company_name", "")).strip()
        email = str(body.get("email", "")).strip().casefold()
        password = body.get("password", "")
        if not full_name or len(full_name) > 120 or not company or len(company) > 120:
            return _json_error("Enter your name and a workspace name (up to 120 characters).", 400)
        if len(email) > 254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
            return _json_error("Enter a valid email address.", 400)
        if not self._validate_password(password):
            return _json_error(f"Use a password between {PASSWORD_MIN_LENGTH} and 128 characters.", 400)
        if body.get("consent") is not True:
            return _json_error("Accept the terms and privacy notice before creating a workspace.", 400)
        require_verification = self._email_verification_required()
        if require_verification and not self._smtp_configured():
            return _json_error("Email verification is required, but SMTP is not configured. Ask the administrator to finish email setup.", 503)

        now = datetime.now(timezone.utc)
        tenant = Tenant(
            id=str(uuid.uuid4()), name=company, slug=self._slug(company),
            plan_tier=PlanTier.STARTER, subscription_status="trialing",
            trial_ends_at=(now + timedelta(days=14)).isoformat(),
        )
        user = User(
            id=str(uuid.uuid4()), email=email, full_name=full_name,
            password_hash=SecurityManager.hash_password(password), role=UserRole.OWNER,
            tenant_id=tenant.id, is_verified=not require_verification,
        )
        try:
            self.store.create_workspace(tenant, user)
        except Exception as error:
            if "UNIQUE constraint failed: users.email" in str(error) or "users_email_lower_unique" in str(error):
                return _json_error("An account with this email already exists. Sign in instead.", 409)
            raise

        self.store.record_audit_event(
            tenant_id=tenant.id, actor_id=user.id, actor_email=user.email,
            action="WORKSPACE_CREATED", resource_type="TENANT", resource_id=tenant.id,
            payload_changes={"workspace_name": tenant.name, "terms_and_privacy_consent": True},
        )
        if require_verification:
            try:
                self._send_verification(user, tenant.id)
            except Exception:
                return _json_error("The account was created, but email delivery failed. Ask the administrator to configure SMTP, then resend verification.", 503)
            return 202, {"verification_required": True, "message": "Check your email for a verification link before signing in."}, "application/json"
        return 201, self._issue_session(user, tenant), "application/json"

    def _send_verification(self, user: User, tenant_id: str) -> None:
        token = secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode()).hexdigest()
        self.store.add_auth_token(digest, user.id, tenant_id, "verify_email", time.time() + 24 * 3600)
        base = os.environ.get("COMPLYGUARD_PUBLIC_URL", "http://127.0.0.1:3000").rstrip("/")
        link = f"{base}/workspace/?verify={urllib.parse.quote(token)}"
        self._send_email(user.email, "Verify your ComplyGuard account", f"Verify your email within 24 hours:\n\n{link}\n")

    def _handle_login(self, body: Dict[str, Any], headers: Dict[str, Any]) -> Tuple[int, Dict[str, Any], str]:
        email = str(body.get("email", "")).strip().casefold()
        password = body.get("password", "")
        if len(email) > 254 or not isinstance(password, str) or len(password) > 128:
            return _json_error("Email or password is incorrect.", 401)
        remote = _header(headers, "X-Real-IP", _header(headers, "X-Forwarded-For", "local").split(",")[0].strip())
        attempt_key = hashlib.sha256(f"{email}|{remote}".encode()).hexdigest()
        ip_attempt_key = "login-ip:" + hashlib.sha256(remote.encode()).hexdigest()
        if not self.store.record_login_attempt(ip_attempt_key, time.time(), limit=80):
            return _json_error("Too many sign-in attempts from this network. Try again later.", 429)
        if not self.store.record_login_attempt(attempt_key, time.time()):
            return _json_error("Too many sign-in attempts. Try again in 15 minutes.", 429)
        pair = self.store.user_by_email(email)
        password_valid = SecurityManager.verify_password(password, pair[0].password_hash if pair else _DUMMY_PASSWORD_HASH)
        if not pair or not password_valid:
            return _json_error("Email or password is incorrect.", 401)
        user, tenant = pair
        if not user.is_verified:
            return _json_error("Verify your email before signing in.", 403)
        self.store.clear_login_attempts(attempt_key)
        return 200, self._issue_session(user, tenant), "application/json"

    def _stripe_checkout(self, user: User, tenant: Tenant, body: Dict[str, Any]) -> Tuple[int, Dict[str, Any], str]:
        tier = str(body.get("plan_tier", "")).lower()
        period = str(body.get("billing_period", "monthly")).lower()
        valid_tiers = {item["id"] for item in BillingService.DEFINITIONS}
        if tier not in valid_tiers or period not in {"monthly", "annual"}:
            return _json_error("Choose a valid plan and billing period.", 400)
        price_id = BillingService.price_id(tier, period)
        secret = os.environ.get("STRIPE_SECRET_KEY", "")
        if not secret or not price_id or not BillingService.checkout_ready(tier, period):
            return _json_error("Checkout is not fully configured for this deployment. No charge was made.", 503)
        base = os.environ.get("COMPLYGUARD_PUBLIC_URL", "").rstrip("/")
        if not base or (os.environ.get("ENVIRONMENT", "development").lower() in {"prod", "production"} and not base.startswith("https://")):
            return _json_error("Set COMPLYGUARD_PUBLIC_URL to the deployed HTTPS origin before enabling checkout.", 503)
        form = urllib.parse.urlencode({
            "mode": "subscription",
            "line_items[0][price]": price_id,
            "line_items[0][quantity]": "1",
            "success_url": f"{base}/workspace/?checkout=success",
            "cancel_url": f"{base}/workspace/?checkout=cancelled",
            "client_reference_id": tenant.id,
            "customer_email": user.email,
            "metadata[tenant_id]": tenant.id,
            "metadata[plan_tier]": tier,
            "subscription_data[metadata][tenant_id]": tenant.id,
            "subscription_data[metadata][plan_tier]": tier,
        }).encode()
        request = urllib.request.Request(
            "https://api.stripe.com/v1/checkout/sessions", data=form,
            headers={"Authorization": f"Bearer {secret}", "Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                result = json.loads(response.read().decode("utf-8"))
        except Exception:
            return _json_error("The payment provider did not create a checkout session. No charge was made; try again or contact sales.", 502)
        if not result.get("url"):
            return _json_error("The payment provider returned an incomplete checkout session.", 502)
        return 200, {"checkout_url": result["url"], "session_id": result.get("id")}, "application/json"

    def _stripe_portal(self, tenant: Tenant) -> Tuple[int, Dict[str, Any], str]:
        secret = os.environ.get("STRIPE_SECRET_KEY", "")
        base = os.environ.get("COMPLYGUARD_PUBLIC_URL", "").rstrip("/")
        if not secret or not tenant.stripe_customer_id:
            return _json_error("Billing management is available after a subscription is configured.", 503)
        if not base or (os.environ.get("ENVIRONMENT", "development").lower() in {"prod", "production"} and not base.startswith("https://")):
            return _json_error("Set COMPLYGUARD_PUBLIC_URL to the deployed HTTPS origin before enabling billing management.", 503)
        form = urllib.parse.urlencode({
            "customer": tenant.stripe_customer_id,
            "return_url": f"{base}/workspace/",
        }).encode()
        request = urllib.request.Request(
            "https://api.stripe.com/v1/billing_portal/sessions", data=form,
            headers={"Authorization": f"Bearer {secret}", "Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                result = json.loads(response.read().decode("utf-8"))
        except Exception:
            return _json_error("The billing provider could not open billing management. Try again or contact sales.", 502)
        if not result.get("url"):
            return _json_error("The billing provider returned an incomplete portal session.", 502)
        return 200, {"portal_url": result["url"]}, "application/json"

    @staticmethod
    def _verify_stripe_signature(raw_body: str, signature_header: str) -> bool:
        secret = os.environ.get("STRIPE_WEBHOOK_SECRET", "")
        if not secret or not signature_header:
            return False
        parts = {}
        for piece in signature_header.split(","):
            if "=" in piece:
                key, value = piece.split("=", 1)
                parts.setdefault(key, []).append(value)
        try:
            timestamp = int(parts["t"][0])
        except (KeyError, ValueError, IndexError):
            return False
        if abs(time.time() - timestamp) > 300:
            return False
        signed = f"{timestamp}.{raw_body}".encode()
        expected = hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()
        return any(_safe_equal(expected, signature) for signature in parts.get("v1", []))

    def _handle_webhook(self, body: Dict[str, Any], headers: Dict[str, Any]) -> Tuple[int, Dict[str, Any], str]:
        raw_body = _header(headers, "_raw_body")
        if not raw_body or not self._verify_stripe_signature(raw_body, _header(headers, "Stripe-Signature")):
            return _json_error("Invalid payment provider signature.", 400)
        event_id = str(body.get("id", ""))
        event_type = str(body.get("type", ""))
        data = (body.get("data") or {}).get("object") or {}
        if not event_id or not event_type:
            return _json_error("Malformed payment provider event.", 400)
        if event_type == "checkout.session.completed":
            metadata = data.get("metadata") or {}
            tenant_id = metadata.get("tenant_id") or data.get("client_reference_id")
            tier = metadata.get("plan_tier")
            if tenant_id and tier in {item["id"] for item in BillingService.DEFINITIONS}:
                self.store.update_subscription(
                    str(tenant_id), status="active", customer_id=data.get("customer"),
                    subscription_id=data.get("subscription"), plan_tier=str(tier),
                )
        elif event_type in {"customer.subscription.updated", "customer.subscription.deleted"}:
            tenant = self.store.tenant_by_customer(str(data.get("customer", "")))
            if tenant:
                metadata = data.get("metadata") or {}
                tier = metadata.get("plan_tier")
                self.store.update_subscription(
                    tenant.id,
                    status="canceled" if event_type.endswith("deleted") else str(data.get("status", "past_due")),
                    customer_id=data.get("customer"), subscription_id=data.get("id"),
                    plan_tier=tier if tier in {item["id"] for item in BillingService.DEFINITIONS} else None,
                )
        if not self.store.mark_billing_event(event_id, event_type):
            return 200, {"received": True, "duplicate": True}, "application/json"
        return 200, {"received": True}, "application/json"

    def handle_request(self, method: str, path: str, body: Dict[str, Any], headers: Dict[str, Any]) -> Tuple[int, Any, str]:
        clean_path = urllib.parse.urlparse(path).path
        method = method.upper()
        body = body if isinstance(body, dict) else {}
        origin = _header(headers, "Origin")
        if origin and origin not in _allowed_origins():
            return _json_error("This request origin is not allowed.", 403)
        if (method, clean_path) in {("GET", "/api/health"), ("GET", "/api/v1/health")}:
            return 200, {"status": "HEALTHY", "version": "1.1.0", "storage": self.store.storage_backend, "authentication": "required", "audit_integrity": "checked_per_workspace"}, "application/json"

        if (method, clean_path) == ("POST", "/api/v1/auth/register"):
            try:
                return self._handle_register(body, headers)
            except Exception:
                return _json_error("Account could not be created. Check the details and try again.", 500)
        if (method, clean_path) == ("POST", "/api/v1/auth/login"):
            return self._handle_login(body, headers)
        if (method, clean_path) == ("POST", "/api/v1/auth/verify-email"):
            token = str(body.get("token", ""))
            consumed = self.store.consume_auth_token(hashlib.sha256(token.encode()).hexdigest(), "verify_email", time.time()) if token else None
            if not consumed or not self.store.set_user_verified(*consumed):
                return _json_error("Verification link is invalid or expired.", 400)
            return 200, {"verified": True, "message": "Email verified. You can now sign in."}, "application/json"
        if (method, clean_path) == ("POST", "/api/v1/auth/verification/resend"):
            pair = self.store.user_by_email(str(body.get("email", "")).strip().casefold())
            if pair and not pair[0].is_verified and self._smtp_configured():
                try:
                    self._send_verification(pair[0], pair[1].id)
                except Exception:
                    pass
            return 202, {"message": "If the account needs verification, a fresh link has been sent."}, "application/json"
        if (method, clean_path) == ("POST", "/api/v1/auth/password/forgot"):
            email = str(body.get("email", "")).strip().casefold()
            pair = self.store.user_by_email(email)
            if pair and self._smtp_configured():
                token = secrets.token_urlsafe(32)
                self.store.add_auth_token(hashlib.sha256(token.encode()).hexdigest(), pair[0].id, pair[1].id, "reset_password", time.time() + 3600)
                base = os.environ.get("COMPLYGUARD_PUBLIC_URL", "http://127.0.0.1:3000").rstrip("/")
                try:
                    self._send_email(email, "Reset your ComplyGuard password", f"Reset your password within one hour:\n\n{base}/workspace/?reset={urllib.parse.quote(token)}\n")
                except Exception:
                    pass
            return 202, {"message": "If the account exists and email is configured, reset instructions will arrive shortly.", "email_delivery_configured": self._smtp_configured()}, "application/json"
        if (method, clean_path) == ("POST", "/api/v1/auth/password/reset"):
            token = str(body.get("token", ""))
            password = body.get("password", "")
            if not self._validate_password(password):
                return _json_error(f"Use a password between {PASSWORD_MIN_LENGTH} and 128 characters.", 400)
            consumed = self.store.consume_auth_token(hashlib.sha256(token.encode()).hexdigest(), "reset_password", time.time()) if token else None
            if not consumed or not self.store.set_user_password(consumed[0], consumed[1], SecurityManager.hash_password(password)):
                return _json_error("Password reset link is invalid or expired.", 400)
            self.store.revoke_user_sessions(*consumed)
            return 200, {"message": "Password updated. Sign in with your new password."}, "application/json"
        if (method, clean_path) == ("POST", "/api/v1/leads"):
            remote = _header(headers, "X-Real-IP", _header(headers, "X-Forwarded-For", "local").split(",")[0].strip())
            attempt_key = "lead:" + hashlib.sha256(remote.encode()).hexdigest()
            if not self.store.record_login_attempt(attempt_key, time.time()):
                return _json_error("Too many requests. Try again later.", 429)
            if body.get("website"):
                return 202, {"message": "Request received."}, "application/json"
            name, email, company = (str(body.get(key, "")).strip() for key in ("name", "email", "company"))
            interest = str(body.get("interest", "")).strip()[:1500]
            if not body.get("consent") or not name or len(name) > 120 or not company or len(company) > 120 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
                return _json_error("Complete the contact fields and privacy consent.", 400)
            lead_id = str(uuid.uuid4())
            self.store.create_lead(lead_id=lead_id, name=name, email=email.casefold(), company=company, interest=interest)
            recipient = os.environ.get("COMPLYGUARD_SALES_EMAIL", "")
            notified = False
            if recipient and self._smtp_configured():
                try:
                    notified = self._send_email(recipient, f"ComplyGuard sales request · {company}", f"Name: {name}\nEmail: {email}\nCompany: {company}\nInterest: {interest}\nLead id: {lead_id}")
                except Exception:
                    notified = False
            return 201, {"message": "Your request is saved.", "lead_id": lead_id, "team_notified": notified}, "application/json"
        if (method, clean_path) == ("GET", "/api/v1/billing/plans"):
            return 200, {"plans": BillingService.public_catalog(), "trial_days": 14}, "application/json"
        if (method, clean_path) == ("POST", "/api/v1/billing/webhook"):
            return self._handle_webhook(body, headers)

        authenticated, auth_error = self._authenticate(headers, method)
        if auth_error:
            return auth_error
        user, tenant, claims = authenticated

        if clean_path == "/api/v1/regulatory/catalog" and method == "GET":
            return 200, get_eu_ai_act_catalog(), "application/json"
        if clean_path == "/api/v1/frameworks" and method == "GET":
            return 200, {"frameworks": self.store.framework_catalog()}, "application/json"

        if clean_path == "/api/v1/auth/me" and method == "GET":
            return 200, {"user": self._public_user(user, tenant), "subscription": {
                "status": tenant.subscription_status, "plan_tier": tenant.plan_tier.value,
                "trial_ends_at": tenant.trial_ends_at,
            }}, "application/json"
        if clean_path == "/api/v1/auth/logout" and method == "POST":
            self.store.revoke_session(str(claims["jti"]), user.id, tenant.id)
            return 200, {"message": "Signed out."}, "application/json"
        if clean_path == "/api/v1/billing/status" and method == "GET":
            return 200, {
                "status": tenant.subscription_status,
                "plan_tier": tenant.plan_tier.value,
                "trial_ends_at": tenant.trial_ends_at,
                "trial_active": self._trial_active(tenant),
                "checkout_configured": any(BillingService.checkout_ready(item["id"], period) for item in BillingService.DEFINITIONS for period in ("monthly", "annual")),
                "billing_portal_available": bool(tenant.stripe_customer_id and os.environ.get("STRIPE_SECRET_KEY")),
            }, "application/json"
        if clean_path == "/api/v1/billing/checkout" and method == "POST":
            if user.role not in BILLING_ADMIN_ROLES:
                return _json_error("Only workspace owners and administrators can manage billing.", 403)
            return self._stripe_checkout(user, tenant, body)
        if clean_path == "/api/v1/billing/portal" and method == "POST":
            if user.role not in BILLING_ADMIN_ROLES:
                return _json_error("Only workspace owners and administrators can manage billing.", 403)
            return self._stripe_portal(tenant)
        if clean_path == "/api/v1/sales/leads" and method == "GET":
            allowlist = {email.strip().casefold() for email in os.environ.get("COMPLYGUARD_ADMIN_EMAILS", "").split(",") if email.strip()}
            if user.email not in allowlist:
                return _json_error("Not found.", 404)
            return 200, {"leads": self.store.sales_leads()}, "application/json"
        if clean_path == "/api/v1/account/export" and method == "GET":
            if user.role not in {UserRole.OWNER, UserRole.ADMIN}:
                return _json_error("Only workspace administrators can export workspace data.", 403)
            return 200, self.store.export_workspace(tenant.id), "application/json"
        if clean_path == "/api/v1/account/delete" and method == "POST":
            if user.role != UserRole.OWNER:
                return _json_error("Only the workspace owner can close this workspace.", 403)
            if not _safe_equal(str(body.get("confirmation", "")), tenant.name):
                return _json_error("Type the exact workspace name to confirm deletion.", 400)
            if not SecurityManager.verify_password(str(body.get("password", "")), user.password_hash):
                return _json_error("The password is incorrect.", 401)
            try:
                for artifact in self.store.evidence_for_tenant(tenant.id):
                    self.evidence_storage.delete(artifact["object_key"])
            except Exception:
                return _json_error("Private evidence could not be fully removed. Workspace deletion was stopped; retry after storage is available.", 503)
            self.store.delete_workspace(tenant.id)
            return 200, {"message": "Workspace and its stored records were deleted."}, "application/json"

        if method in {"POST", "PUT", "PATCH", "DELETE"}:
            if user.role == UserRole.AUDITOR_READONLY and clean_path != "/api/v1/auth/password/change":
                return _json_error("This account has read-only access.", 403)
            if user.role == UserRole.DEVELOPER:
                contributor_paths = (
                    (method == "POST" and clean_path in {
                        "/api/v1/auth/logout", "/api/v1/auth/password/change",
                        "/api/v1/models", "/api/v1/evidence", "/api/v1/guardrails/scan",
                    })
                    or (method == "PATCH" and clean_path.startswith("/api/v1/models/")
                        and clean_path.count("/") == 4)
                )
                if not contributor_paths:
                    return _json_error("Contributor access is limited to system records, evidence, and personal account security.", 403)
            write_error = self._write_access(tenant)
            if write_error and clean_path not in {"/api/v1/auth/password/change", "/api/v1/account/delete"}:
                return write_error

        if clean_path == "/api/v1/models" and method == "GET":
            records = self.store.models_for_tenant(tenant.id)
            return 200, {"models": [self._model_payload(model) for model in records], "total": len(records)}, "application/json"
        if clean_path == "/api/v1/models" and method == "POST":
            name = str(body.get("name", "")).strip()
            purpose = str(body.get("business_purpose", "")).strip()
            if not name or len(name) > 160 or len(purpose) > 2000:
                return _json_error("Enter a model name and a purpose (maximum 2,000 characters).", 400)
            provider = str(body.get("provider", "Unspecified")).strip()
            version = str(body.get("base_model_version", "Unspecified")).strip()
            department = str(body.get("department", "")).strip()
            deployment_context = str(body.get("deployment_context", "")).strip()
            human_oversight = str(body.get("human_oversight", "")).strip()
            data_sources = body.get("data_sources", [])
            if (not provider or len(provider) > 120 or len(version) > 120
                    or len(department) > 120 or len(deployment_context) > 2000
                    or len(human_oversight) > 2000):
                return _json_error("Review the provider, version, department, deployment context, and oversight field lengths.", 400)
            if (not isinstance(data_sources, list) or len(data_sources) > 20
                    or any(not isinstance(item, str) or not item.strip() or len(item.strip()) > 120 for item in data_sources)):
                return _json_error("Data sources must be a list of up to 20 named sources (120 characters each).", 400)
            normalized_sources = list(dict.fromkeys(item.strip() for item in data_sources))
            current_count = len(self.store.models_for_tenant(tenant.id))
            plan = next(item for item in BillingService.DEFINITIONS if item["id"] == tenant.plan_tier.value)
            if current_count >= plan["max_ai_models"]:
                return _json_error("This plan has reached its model limit. Choose a higher plan to add another system.", 402)
            try:
                model = AIModelRecord(
                    tenant_id=tenant.id, name=name,
                    provider=provider,
                    base_model_version=version or "Unspecified",
                    business_purpose=purpose,
                    deployment_type=DeploymentType(body.get("deployment_type", "cloud_api")),
                    data_classification=DataClassification(body.get("data_classification", "internal")),
                    status=ModelStatus.IN_ASSESSMENT,
                    lifecycle_status=LifecycleStatus(body.get("lifecycle_status", "development")),
                    department=department,
                    owner_user_id=user.id,
                    data_sources=normalized_sources,
                    deployment_context=deployment_context,
                    human_oversight=human_oversight,
                    vendor_risk_score=max(0, min(100, int(body.get("vendor_risk_score", 20)))),
                )
            except (ValueError, TypeError):
                return _json_error("Choose valid deployment, lifecycle, and data-classification values.", 400)
            self.store.save_model(model)
            self.store.record_audit_event(
                tenant_id=tenant.id, actor_id=user.id, actor_email=user.email,
                action="MODEL_REGISTERED", resource_type="AI_MODEL", resource_id=model.id,
                payload_changes={"name": model.name, "provider": model.provider, "lifecycle_status": model.lifecycle_status.value},
                ip_address=_header(headers, "X-Real-IP", ""),
            )
            return 201, {"model_id": model.id, "message": "AI system added to this workspace."}, "application/json"

        if clean_path.startswith("/api/v1/models/") and clean_path.endswith("/readiness") and method == "GET":
            model_id = clean_path.removeprefix("/api/v1/models/").removesuffix("/readiness").strip("/")
            if not model_id or "/" in model_id:
                return _json_error("AI system not found in this workspace.", 404)
            readiness = self._system_readiness(tenant.id, model_id)
            return (200, readiness, "application/json") if readiness else _json_error("AI system not found in this workspace.", 404)

        if clean_path.startswith("/api/v1/models/") and clean_path.endswith("/evidence") and method == "GET":
            model_id = clean_path.removeprefix("/api/v1/models/").removesuffix("/evidence").strip("/")
            if not model_id or "/" in model_id or not self.store.model_for_tenant(tenant.id, model_id):
                return _json_error("AI system not found in this workspace.", 404)
            items = self.store.evidence_for_system(tenant.id, model_id)
            return 200, {"evidence": [self._evidence_payload(item) for item in items]}, "application/json"

        if clean_path == "/api/v1/evidence" and method == "POST":
            model_id = str(body.get("model_id", ""))
            control_id = str(body.get("control_id", ""))
            if not model_id or not control_id:
                return _json_error("Choose an AI system and an applicable control.", 400)
            model = self.store.model_for_tenant(tenant.id, model_id)
            if not model:
                return _json_error("AI system not found in this workspace.", 404)
            readiness = self._system_readiness(tenant.id, model_id)
            control = next((item for item in readiness["controls"] if item["id"] == control_id), None) if readiness else None
            if not control:
                return _json_error("That control is not in the current evidence scope for this system.", 400)
            try:
                file_name, content_type, content = inspect_upload(body.get("file_name"), body.get("content_type"), body.get("content_base64"))
                scan_status = scan_evidence(content)
            except EvidenceValidationError as error:
                return _json_error(str(error), 400)
            except RuntimeError:
                return _json_error("Secure evidence storage or malware scanning is not available. Try again later.", 503)

            evidence_id = str(uuid.uuid4())
            digest = hashlib.sha256(content).hexdigest()
            try:
                object_key = self.evidence_storage.put(tenant.id, evidence_id, content, digest)
                self.store.save_evidence_artifact(
                    evidence_id=evidence_id, tenant_id=tenant.id, system_id=model_id,
                    control_id=control_id, original_filename=file_name, content_type=content_type,
                    size_bytes=len(content), sha256=digest, object_key=object_key,
                    uploaded_by=user.id, scan_status=scan_status,
                )
            except RuntimeError:
                try:
                    if "object_key" in locals():
                        self.evidence_storage.delete(object_key)
                except Exception:
                    pass
                return _json_error("Secure evidence storage is not configured. No evidence was saved.", 503)
            except Exception:
                try:
                    if "object_key" in locals():
                        self.evidence_storage.delete(object_key)
                except Exception:
                    pass
                return _json_error("The evidence record could not be saved. Please try again.", 500)

            self.store.record_audit_event(
                tenant_id=tenant.id, actor_id=user.id, actor_email=user.email,
                action="EVIDENCE_UPLOADED", resource_type="EVIDENCE_ARTIFACT", resource_id=evidence_id,
                payload_changes={"system_id": model_id, "control_id": control_id, "sha256": digest, "size_bytes": len(content), "scan_status": scan_status},
                ip_address=_header(headers, "X-Real-IP", ""),
            )
            stored = self.store.evidence_artifact_for_tenant(tenant.id, evidence_id)
            return 201, {"evidence": self._evidence_payload(stored), "message": "Evidence uploaded and linked for human review."}, "application/json"

        if clean_path.startswith("/api/v1/evidence/") and clean_path.endswith("/download") and method == "GET":
            evidence_id = clean_path.removeprefix("/api/v1/evidence/").removesuffix("/download").strip("/")
            if not evidence_id or "/" in evidence_id:
                return _json_error("Evidence was not found in this workspace.", 404)
            artifact = self.store.evidence_artifact_for_tenant(tenant.id, evidence_id)
            if not artifact:
                return _json_error("Evidence was not found in this workspace.", 404)
            try:
                content = self.evidence_storage.get(artifact["object_key"], int(artifact["size_bytes"]))
            except (OSError, RuntimeError, ValueError):
                return _json_error("Evidence is not available from private storage.", 503)
            digest = hashlib.sha256(content).hexdigest()
            if len(content) != int(artifact["size_bytes"]) or not hmac.compare_digest(digest, artifact["sha256"]):
                return _json_error("Evidence integrity verification failed.", 500)
            self.store.record_audit_event(
                tenant_id=tenant.id, actor_id=user.id, actor_email=user.email,
                action="EVIDENCE_DOWNLOADED", resource_type="EVIDENCE_ARTIFACT", resource_id=evidence_id,
                payload_changes={"system_id": artifact["system_id"], "sha256": digest, "size_bytes": artifact["size_bytes"]},
                ip_address=_header(headers, "X-Real-IP", ""),
            )
            return 200, {
                "file_name": artifact["original_filename"], "content_type": "application/octet-stream",
                "sha256": digest, "content_base64": base64.b64encode(content).decode("ascii"),
            }, "application/json"

        if clean_path.startswith("/api/v1/models/") and method == "PATCH":
            model_id = clean_path.removeprefix("/api/v1/models/")
            if not model_id or "/" in model_id:
                return _json_error("AI system not found in this workspace.", 404)
            model = self.store.model_for_tenant(tenant.id, model_id)
            if not model:
                return _json_error("AI system not found in this workspace.", 404)
            allowed_fields = {
                "name", "provider", "base_model_version", "business_purpose", "deployment_type",
                "data_classification", "lifecycle_status", "department", "data_sources",
                "deployment_context", "human_oversight",
            }
            unknown_fields = sorted(set(body) - allowed_fields)
            if unknown_fields:
                return _json_error("One or more fields cannot be changed through this route.", 400)
            if not body:
                return _json_error("Provide at least one field to update.", 400)

            updates: Dict[str, Any] = {}
            string_fields = {
                "name": (160, True), "provider": (120, True), "base_model_version": (120, False),
                "business_purpose": (2000, True), "department": (120, False),
                "deployment_context": (2000, False), "human_oversight": (2000, False),
            }
            for field_name, (limit, required) in string_fields.items():
                if field_name not in body:
                    continue
                value = body[field_name]
                if not isinstance(value, str) or len(value.strip()) > limit or (required and not value.strip()):
                    return _json_error(f"Review the {field_name.replace('_', ' ')} field; its maximum length is {limit} characters.", 400)
                updates[field_name] = value.strip()
            if "data_sources" in body:
                data_sources = body["data_sources"]
                if (not isinstance(data_sources, list) or len(data_sources) > 20
                        or any(not isinstance(item, str) or not item.strip() or len(item.strip()) > 120 for item in data_sources)):
                    return _json_error("Data sources must be a list of up to 20 named sources (120 characters each).", 400)
                updates["data_sources"] = list(dict.fromkeys(item.strip() for item in data_sources))
            enum_fields = {
                "deployment_type": (DeploymentType, "deployment"),
                "data_classification": (DataClassification, "data classification"),
                "lifecycle_status": (LifecycleStatus, "lifecycle"),
            }
            try:
                for field_name, (enum_type, label) in enum_fields.items():
                    if field_name in body:
                        updates[field_name] = enum_type(body[field_name])
            except (ValueError, TypeError):
                return _json_error(f"Choose a valid {label} value.", 400)

            previous_lifecycle = model.lifecycle_status.value
            for field_name, value in updates.items():
                setattr(model, field_name, value)
            self.store.save_model(model)
            audit_changes: Dict[str, Any] = {"updated_fields": sorted(updates)}
            if model.lifecycle_status.value != previous_lifecycle:
                audit_changes["lifecycle_status"] = {"from": previous_lifecycle, "to": model.lifecycle_status.value}
            self.store.record_audit_event(
                tenant_id=tenant.id, actor_id=user.id, actor_email=user.email,
                action="AI_SYSTEM_UPDATED", resource_type="AI_MODEL", resource_id=model.id,
                payload_changes=audit_changes,
                ip_address=_header(headers, "X-Real-IP", ""),
            )
            return 200, {"model": self._model_payload(model), "message": "AI system updated."}, "application/json"

        if clean_path == "/api/v1/assessments" and method == "GET":
            items = self.store.assessments_for_tenant(tenant.id)
            return 200, {"assessments": [{
                "assessment_id": item.get("assessment_id"),
                "model_id": item.get("model_id"),
                "risk_tier": item.get("risk_tier"),
                "created_at": item.get("provenance", {}).get("created_at"),
                "review_status": item.get("provenance", {}).get("review_status"),
                "rule_engine_version": item.get("provenance", {}).get("rule_engine_version"),
            } for item in items]}, "application/json"
        if clean_path.startswith("/api/v1/assessments/") and method == "GET":
            assessment_id = clean_path.removeprefix("/api/v1/assessments/")
            if not assessment_id or "/" in assessment_id:
                return _json_error("Assessment not found.", 404)
            item = self.store.assessment_for_tenant(tenant.id, assessment_id)
            return (200, item, "application/json") if item else _json_error("Assessment not found.", 404)

        if clean_path == "/api/v1/assessments/evaluate" and method == "POST":
            model_id = str(body.get("model_id", ""))
            model = self.store.model_for_tenant(tenant.id, model_id)
            if not model:
                return _json_error("AI system not found in this workspace.", 404)
            answers = body.get("answers", {})
            if not isinstance(answers, dict):
                return _json_error("Assessment answers must be an object.", 400)
            missing = [key for key in ASSESSMENT_SCREENING_FIELDS + ASSESSMENT_CONTROL_FIELDS if key not in answers]
            invalid_screening = [key for key in ASSESSMENT_SCREENING_FIELDS if key in answers and answers[key] not in ("YES", "NO")]
            invalid_controls = [key for key in ASSESSMENT_CONTROL_FIELDS if key in answers and answers[key] not in ("YES", "NO", "PARTIAL")]
            if missing or invalid_screening or invalid_controls:
                return 400, {"error": "Answer every screening question and select a status for every control.", "missing_fields": missing, "invalid_fields": invalid_screening + invalid_controls}, "application/json"
            answers = {key: answers[key] for key in ASSESSMENT_SCREENING_FIELDS + ASSESSMENT_CONTROL_FIELDS}
            result = EUAIActEngine.evaluate(
                assessment_id=f"assess-{uuid.uuid4()}", tenant_id=tenant.id, model_id=model_id, answers=answers,
            )
            catalog = get_eu_ai_act_catalog()
            open_findings = [
                {**finding, "source_url": catalog["source_url"], "status": "OPEN"}
                for finding in result.missing_controls
            ]
            model.last_assessment_at = result.evaluated_at
            model.status = ModelStatus.HIGH_RISK_FLAGGED if result.risk_tier.value == "HIGH_RISK" else ModelStatus.PROHIBITED if result.risk_tier.value == "UNACCEPTABLE" else ModelStatus.IN_ASSESSMENT
            self.store.save_model(model)
            report = ReportGeneratorService.generate_dossier(
                assessment_result=result, model_name=model.name, provider=model.provider, company_name=tenant.name,
                model_version=model.base_model_version, created_by=user.id,
                source_catalog_id=catalog["catalog_id"], source_revision=catalog["source_revision"],
                catalog_last_verified_at=catalog["last_verified_at"], catalog_review_status=catalog["review_status"],
                open_findings=open_findings,
            )
            if result.risk_tier.value == "UNACCEPTABLE":
                explanation = "One or more answers matched a configured Article 5 screening rule. Confirm the facts and any exceptions with qualified reviewers."
            elif result.risk_tier.value == "HIGH_RISK":
                explanation = "At least one answer matched a configured Annex III screening category. This is a review flag, not an automatic legal classification."
            elif result.risk_tier.value == "LIMITED_RISK":
                explanation = "The answers indicate a configured transparency review topic. Confirm which duties apply to this system and use."
            else:
                explanation = "No configured Article 5 or Annex III screening rule matched the submitted answers. Other requirements may still apply."
            response = {
                "assessment_id": result.assessment_id, "model_id": model_id,
                "risk_tier": result.risk_tier.value, "compliance_score": result.compliance_score,
                "eu_annex_iii_category": result.eu_annex_iii_category,
                "eu_article_5_violation": result.eu_article_5_violation,
                "human_oversight_required": result.human_oversight_required,
                "transparency_obligations_met": result.transparency_obligations_met,
                "required_actions": result.required_actions, "missing_controls": result.missing_controls,
                "provenance": {
                    "assessment_version": ASSESSMENT_SCHEMA_VERSION,
                    "rule_engine_version": result.rule_engine_version,
                    "source_catalog_id": catalog["catalog_id"],
                    "source_revision": catalog["source_revision"],
                    "catalog_version": catalog["catalog_version"],
                    "catalog_last_verified_at": catalog["last_verified_at"],
                    "catalog_review_status": catalog["review_status"],
                    "created_by": user.id,
                    "created_at": result.evaluated_at,
                    "review_status": "PENDING_HUMAN_REVIEW",
                    "reviewed_by": None,
                    "decision_reason": None,
                    "basis": "Configured screening questionnaire answers and the saved AI system record.",
                    "explanation": explanation,
                    "inputs_snapshot": {
                        "answers": answers,
                        "system": {
                            "name": model.name,
                            "provider": model.provider,
                            "model_version": model.base_model_version,
                            "business_purpose": model.business_purpose,
                            "lifecycle_status": model.lifecycle_status.value,
                            "owner_user_id": model.owner_user_id or None,
                            "department": model.department,
                            "deployment_context": model.deployment_context,
                            "data_sources": model.data_sources,
                            "human_oversight": model.human_oversight,
                            "last_review_date": model.last_review_date,
                            "last_assessment_at": model.last_assessment_at,
                            "deployment_type": model.deployment_type.value,
                            "data_classification": model.data_classification.value,
                        },
                    },
                    "matched_rules": result.matched_rules,
                    "open_findings": open_findings,
                    "limitations": [
                        "This is a configured screening result, not an automated legal determination or certification.",
                        "The screening set is partial and does not assess all exceptions, roles, sector laws, or transition rules.",
                        "A human reviewer and qualified legal advice are not recorded by this assessment.",
                    ],
                },
                "unified_framework_matrix": UnifiedComplianceMapper.get_unified_matrix(result.compliance_score, []),
                "report": {"id": report.id, "report_number": report.report_number,
                           "verification_hash": report.verification_hash, "executive_summary": report.executive_summary,
                           "remediation_roadmap": report.remediation_roadmap, "issued_at": report.issued_at,
                           "report_version": report.report_version, "assessment_version": report.assessment_version,
                           "rule_engine_version": report.rule_engine_version, "review_status": report.review_status,
                           "source_catalog_id": report.source_catalog_id, "source_revision": report.source_revision,
                           "catalog_last_verified_at": report.catalog_last_verified_at,
                           "catalog_review_status": report.catalog_review_status,
                           "created_by": report.created_by, "reviewed_by": report.reviewed_by,
                           "decision_reason": report.decision_reason, "data_scope": report.data_scope,
                           "provider": report.provider, "model_version": report.model_version,
                           "potentially_relevant_rules": report.potentially_relevant_rules,
                           "open_findings": report.open_findings,
                           "limitations": report.limitations},
            }
            self.store.save_assessment(result.assessment_id, tenant.id, model_id, response)
            self.store.save_report(report)
            self.store.record_audit_event(
                tenant_id=tenant.id, actor_id=user.id, actor_email=user.email,
                action="ASSESSMENT_COMPLETED", resource_type="COMPLIANCE_ASSESSMENT", resource_id=result.assessment_id,
                payload_changes={"risk_tier": result.risk_tier.value, "score": result.compliance_score, "report_number": report.report_number},
                ip_address=_header(headers, "X-Real-IP", ""),
            )
            return 200, response, "application/json"

        if clean_path == "/api/v1/reports" and method == "GET":
            reports = self.store.reports_for_tenant(tenant.id)
            return 200, {"reports": [{
                "id": report.id,
                "report_number": report.report_number,
                "assessment_id": report.assessment_id,
                "model_name": report.model_name,
                "risk_tier": report.risk_tier.value,
                "compliance_score": report.compliance_score,
                "issued_at": report.issued_at,
                "report_version": report.report_version,
                "assessment_version": report.assessment_version,
                "rule_engine_version": report.rule_engine_version,
                "review_status": report.review_status,
                "reviewed_by": report.reviewed_by,
                "decision_reason": report.decision_reason,
                "source_catalog_id": report.source_catalog_id,
                "source_revision": report.source_revision,
                "catalog_review_status": report.catalog_review_status,
                "open_findings_count": len(report.open_findings),
            } for report in reports]}, "application/json"

        if clean_path.startswith("/api/v1/reports/") and clean_path.endswith("/printable") and method == "GET":
            report_id = clean_path.split("/")[4]
            report = self.store.report_for_tenant(tenant.id, report_id)
            if not report:
                return 404, "<h1>Report Not Found</h1>", "text/html"
            return 200, ReportGeneratorService.render_printable_html(report, tenant.name), "text/html"

        if clean_path == "/api/v1/guardrails/scan" and method == "POST":
            input_text = body.get("text", "")
            if not isinstance(input_text, str) or len(input_text) > 50000:
                return _json_error("Text must be a string no longer than 50,000 characters.", 400)
            scan_results = GuardrailsScanner.scan_text(input_text)
            self.store.record_audit_event(
                tenant_id=tenant.id, actor_id=user.id, actor_email=user.email,
                action="GUARDRAILS_SCAN_EXECUTED", resource_type="GUARDRAILS_SCAN", resource_id=str(uuid.uuid4()),
                payload_changes={"risk_level": scan_results["risk_level"], "pii_detected_count": scan_results["pii_detected_count"], "adversarial_injection_detected": scan_results["adversarial_injection_detected"]},
                ip_address=_header(headers, "X-Real-IP", ""),
            )
            return 200, scan_results, "application/json"

        if clean_path == "/api/v1/audit/logs" and method == "GET":
            logs = self.store.audit_logs(tenant.id)
            valid, error = self.store.verify_audit_chain(tenant.id)
            return 200, {
                "logs": [{
                    "id": item.id, "actor_email": item.actor_email, "action": item.action,
                    "resource_type": item.resource_type, "resource_id": item.resource_id,
                    "ip_address": item.ip_address, "previous_hash": item.previous_hash[:16] + "...",
                    "current_hash": item.current_hash[:16] + "...", "timestamp": item.timestamp,
                } for item in logs],
                "chain_integrity_status": "PRISTINE" if valid else "CORRUPTED", "integrity_error": error,
            }, "application/json"

        return _json_error("Endpoint not found.", 404)

    def _model_payload(self, model: AIModelRecord) -> Dict[str, Any]:
        owner_record = self.store.user_by_id(model.owner_user_id, tenant_id=model.tenant_id) if model.owner_user_id else None
        owner = owner_record[0] if owner_record else None
        return {
            "id": model.id, "name": model.name, "provider": model.provider,
            "version": model.base_model_version, "purpose": model.business_purpose,
            "deployment": model.deployment_type.value, "classification": model.data_classification.value,
            "status": model.status.value, "vendor_risk_score": model.vendor_risk_score,
            "lifecycle_status": model.lifecycle_status.value,
            "department": model.department,
            "owner_user_id": model.owner_user_id or None,
            "owner_name": owner.full_name if owner else None,
            "owner_email": owner.email if owner else None,
            "data_sources": model.data_sources,
            "deployment_context": model.deployment_context,
            "human_oversight": model.human_oversight,
            "last_review_date": model.last_review_date,
            "last_assessment_at": model.last_assessment_at,
            "created_at": model.created_at,
        }


api_router = ComplyGuardAPIRouter()


class ComplyGuardHTTPRequestHandler(BaseHTTPRequestHandler):
    server_version = "ComplyGuardAPI"

    def _set_headers(self, status: int, content_type: str = "application/json", extra_headers: Optional[list[str]] = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type + ("; charset=utf-8" if content_type.startswith("text/") or content_type == "application/json" else ""))
        for name, value in _security_response_headers(content_type).items():
            self.send_header(name, value)
        origin = self.headers.get("Origin", "")
        allowed = _allowed_origins()
        if origin in allowed:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, PATCH, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, Stripe-Signature, X-CSRF-Token")
            self.send_header("Access-Control-Allow-Credentials", "true")
        for cookie in extra_headers or []:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()

    def do_OPTIONS(self) -> None:
        self._set_headers(204)

    def do_GET(self) -> None:
        status, payload, content_type = api_router.handle_request("GET", self.path, {}, dict(self.headers))
        payload, response_headers = _session_response_headers("GET", self.path, dict(self.headers), status, payload)
        self._set_headers(status, content_type, response_headers)
        self.wfile.write(payload.encode("utf-8") if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False).encode("utf-8"))

    def _handle_json_request(self, method: str) -> None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length < 0 or length > 1_000_000:
            status, payload, content_type = _json_error("Request body is too large.", 413)
        else:
            raw = self.rfile.read(length) if length else b"{}"
            try:
                payload_data = json.loads(raw.decode("utf-8"))
                if not isinstance(payload_data, dict):
                    raise ValueError("Expected a JSON object")
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                status, payload, content_type = _json_error("Send a valid JSON object.", 400)
            else:
                headers = dict(self.headers)
                headers["_raw_body"] = raw.decode("utf-8")
                headers["X-Real-IP"] = self.client_address[0]
                status, payload, content_type = api_router.handle_request(method, self.path, payload_data, headers)
        payload, response_headers = _session_response_headers(method, self.path, dict(self.headers), status, payload)
        self._set_headers(status, content_type, response_headers)
        self.wfile.write(payload.encode("utf-8") if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False).encode("utf-8"))

    def do_POST(self) -> None:
        self._handle_json_request("POST")

    def do_PATCH(self) -> None:
        self._handle_json_request("PATCH")


def run_standalone_server(port: int = 8000) -> None:
    if os.environ.get("ENVIRONMENT", "development").lower() in {"production", "prod"}:
        secret = os.environ.get("COMPLYGUARD_SECRET_KEY", "")
        public_url = os.environ.get("COMPLYGUARD_PUBLIC_URL", "")
        if len(secret) < 64 or secret.lower().startswith(("replace-", "change-me", "your-secret")):
            raise RuntimeError("Configure COMPLYGUARD_SECRET_KEY as a unique random value of at least 64 characters.")
        if not public_url.startswith("https://"):
            raise RuntimeError("Configure COMPLYGUARD_PUBLIC_URL with the public HTTPS origin.")
    httpd = ThreadingHTTPServer(("", port), ComplyGuardHTTPRequestHandler)
    print(f"[ComplyGuard AI] API listening on port {port}")
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()
        close_store = getattr(api_router.store, "close", None)
        if callable(close_store):
            close_store()
