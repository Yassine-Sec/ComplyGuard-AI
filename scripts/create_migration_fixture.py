"""Create disposable, multi-tenant SQLite data for the CI migration rehearsal."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from app.api.v1.server import ASSESSMENT_CONTROL_FIELDS, ASSESSMENT_SCREENING_FIELDS, ComplyGuardAPIRouter


PRIMARY_EMAIL = "ci-customer@complyguard.invalid"
ISOLATION_EMAIL = "ci-customer+isolation@complyguard.invalid"
PASSWORD = "correct-horse-battery-2026"
MODEL_NAME = "CI Customer Support Assistant"


def require(status: int, expected: int, result: dict, action: str) -> dict:
    if status != expected:
        raise RuntimeError(f"SQLite migration fixture failed to {action}: HTTP {status}, {result}")
    return result


def create_account(router: ComplyGuardAPIRouter, *, email: str, name: str, company: str) -> str:
    status, result, _ = router.handle_request("POST", "/api/v1/auth/register", {
        "full_name": name,
        "company_name": company,
        "email": email,
        "password": PASSWORD,
        "consent": True,
    }, {})
    result = require(status, 201, result, "register a fixture account")
    return f"Bearer {result['access_token']}"


def build(database_path: Path) -> None:
    if database_path.exists():
        raise FileExistsError(f"Refusing to overwrite migration fixture: {database_path}")
    database_path.parent.mkdir(parents=True, exist_ok=True)
    os.environ["COMPLYGUARD_REQUIRE_EMAIL_VERIFICATION"] = "false"
    router = ComplyGuardAPIRouter(str(database_path))

    primary = {"Authorization": create_account(
        router,
        email=PRIMARY_EMAIL,
        name="ComplyGuard CI Migration Owner",
        company="ComplyGuard CI Workspace",
    )}
    status, model, _ = router.handle_request("POST", "/api/v1/models", {
        "name": MODEL_NAME,
        "provider": "CI migration provider",
        "business_purpose": "Answer support questions with a human review path.",
    }, primary)
    model = require(status, 201, model, "register a fixture AI system")

    answers = {field: "NO" for field in ASSESSMENT_SCREENING_FIELDS + ASSESSMENT_CONTROL_FIELDS}
    answers["interacts_directly_with_humans"] = "YES"
    answers["ctrl_art_14_human_oversight"] = "PARTIAL"
    status, assessment, _ = router.handle_request("POST", "/api/v1/assessments/evaluate", {
        "model_id": model["model_id"],
        "answers": answers,
    }, primary)
    assessment = require(status, 200, assessment, "create a fixture assessment/report")
    if not assessment.get("report", {}).get("id"):
        raise RuntimeError("SQLite migration fixture assessment did not produce a report")

    create_account(
        router,
        email=ISOLATION_EMAIL,
        name="ComplyGuard CI Isolation Owner",
        company="ComplyGuard CI Isolated Workspace",
    )
    status, lead, _ = router.handle_request("POST", "/api/v1/leads", {
        "name": "CI Migration Contact",
        "email": "ci-sales-contact@example.invalid",
        "company": "ComplyGuard CI Workspace",
        "interest": "Migration rehearsal",
        "consent": True,
    }, {})
    require(status, 201, lead, "save a consented fixture lead")
    print(f"Created two-tenant SQLite migration source with AI model, assessment, report, audit, and lead: {database_path}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", required=True, type=Path)
    args = parser.parse_args()
    build(args.database.expanduser().resolve())


if __name__ == "__main__":
    main()
