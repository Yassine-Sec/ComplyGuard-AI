"""Subscription checkout configuration and public plan catalogue."""
import os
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
        return bool(os.environ.get("STRIPE_SECRET_KEY") and cls.price_id(plan_tier, billing_period))

    @classmethod
    def public_catalog(cls) -> List[Dict[str, Any]]:
        stripe_configured = bool(os.environ.get("STRIPE_SECRET_KEY"))
        plans = []
        for definition in cls.DEFINITIONS:
            plan = dict(definition)
            plan["billing_options"] = {
                period: {
                    "available": bool(stripe_configured and cls.price_id(plan["id"], period)),
                    "display": "Configured in Stripe" if stripe_configured and cls.price_id(plan["id"], period) else "Pricing not configured",
                }
                for period in ("monthly", "annual")
            }
            plans.append(plan)
        return plans
