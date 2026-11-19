"""Subscription checkout configuration and public plan catalogue."""
import os
from urllib.parse import urlsplit
from typing import Any, Dict, List
from ..domain.models import PlanTier


class BillingService:
    DEFINITIONS = (
        {
            "id": PlanTier.STARTER.value,
            "name": "Starter",
            "max_ai_models": 3,
            "summary": "A focused workspace for a small AI inventory.",
            "features": ["System register", "Configured EU AI Act screening", "Printable assessment records"],
        },
        {
            "id": PlanTier.PROFESSIONAL.value,
            "name": "Professional",
            "max_ai_models": 15,
            "summary": "More room for a cross-functional governance team.",
            "features": ["Everything in Starter", "Illustrative framework mapping", "PII and prompt-injection checks", "Tenant audit trail"],
        },
        {
            "id": PlanTier.ENTERPRISE.value,
            "name": "Enterprise",
            "max_ai_models": 100,
            "summary": "A guided conversation for larger or more complex programmes.",
            "features": ["Everything in Professional", "Up to 100 registered systems", "Contact-led scoping"],
        },
    )

    @staticmethod
    def price_id(plan_tier: str, billing_period: str) -> str:
        key = f"COMPLYGUARD_STRIPE_PRICE_{plan_tier.upper()}_{billing_period.upper()}"
        return os.environ.get(key, "").strip()

    @classmethod
    def checkout_ready(cls, plan_tier: str, billing_period: str) -> bool:
        public_url = os.environ.get("COMPLYGUARD_PUBLIC_URL", "").strip().rstrip("/")
        is_production = os.environ.get("ENVIRONMENT", "development").lower() in {"prod", "production"}
        stripe_secret = os.environ.get("STRIPE_SECRET_KEY", "").strip()
        parsed_url = urlsplit(public_url)
        secure_origin_ready = bool(parsed_url.netloc) and not parsed_url.username and not parsed_url.password
        secure_origin_ready = secure_origin_ready and (parsed_url.scheme.lower() == "https" if is_production else parsed_url.scheme.lower() in {"http", "https"})
        live_mode_ready = not is_production or stripe_secret.startswith("sk_live_")
        webhook_ready = os.environ.get("STRIPE_WEBHOOK_SECRET", "").strip().startswith("whsec_")
        return bool(stripe_secret and live_mode_ready and webhook_ready and cls.price_id(plan_tier, billing_period) and secure_origin_ready)

    @classmethod
    def public_catalog(cls) -> List[Dict[str, Any]]:
        plans = []
        for definition in cls.DEFINITIONS:
            plan = dict(definition)
            plan["billing_options"] = {
                period: {
                    "available": cls.checkout_ready(plan["id"], period),
                    "display": "Ready for secure checkout" if cls.checkout_ready(plan["id"], period) else "Checkout not configured",
                }
                for period in ("monthly", "annual")
            }
            plans.append(plan)
        return plans
