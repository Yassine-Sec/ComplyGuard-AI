"""Exercise the customer workflow through the Compose Nginx entry point."""
from __future__ import annotations

import argparse
import json
import time
import urllib.error
import urllib.request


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
MODEL_NAME = "CI Customer Support Assistant"
REPORT_TEXT = "CI Customer Support Assistant"


def request(
    base_url: str,
    path: str,
    *,
    method: str = "GET",
    token: str = "",
    payload: dict | None = None,
    allow_status: tuple[int, ...] = (),
):
    headers = {"Accept": "application/json"}
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(base_url.rstrip("/") + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            return response.status, response.headers, response.read()
    except urllib.error.HTTPError as error:
        body = error.read().decode("utf-8", errors="replace")
        if error.code in allow_status:
            return error.code, error.headers, body.encode("utf-8")
        raise AssertionError(f"{method} {path} returned {error.code}: {body}") from error


def expect(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def wait_for_health(base_url: str) -> None:
    last_error: Exception | None = None
    for _ in range(40):
        try:
            status, _, body = request(base_url, "/api/health")
            data = json.loads(body)
            expect(status == 200 and data.get("status") == "HEALTHY", "API health endpoint is not healthy")
            expect(data.get("storage") == "postgresql", f"Expected PostgreSQL runtime, got {data.get('storage')!r}")
            return
        except Exception as error:  # retry while containers and migrations start
            last_error = error
            time.sleep(2)
    raise AssertionError(f"Compose API did not become healthy: {last_error}")


def inspect_public_pages(base_url: str) -> None:
    for path in ("/", "/workspace/"):
        status, headers, body = request(base_url, path)
        expect(status == 200, f"{path} did not return HTTP 200")
        expect("text/html" in headers.get("Content-Type", ""), f"{path} did not serve HTML")
        expect(bool(body.strip()), f"{path} served an empty response")
        expect(headers.get("X-Content-Type-Options") == "nosniff", f"{path} lacks the expected MIME-sniffing header")
        expect(bool(headers.get("Content-Security-Policy")), f"{path} lacks the expected CSP")


def sign_in(base_url: str, email: str, password: str) -> str:
    status, _, body = request(base_url, "/api/v1/auth/login", method="POST", payload={"email": email, "password": password})
    data = json.loads(body)
    expect(status == 200 and bool(data.get("access_token")), "Customer sign-in did not return an access token")
    return data["access_token"]


def verify_workspace(base_url: str, token: str) -> str:
    status, _, body = request(base_url, "/api/v1/models", token=token)
    models = json.loads(body).get("models", [])
    expect(status == 200 and any(item.get("name") == MODEL_NAME for item in models), "The persisted AI system is missing")

    status, _, body = request(base_url, "/api/v1/reports", token=token)
    reports = json.loads(body).get("reports", [])
    matching = [item for item in reports if item.get("model_name") == MODEL_NAME]
    expect(status == 200 and matching, "The persisted assessment report is missing")
    report_id = matching[0]["id"]

    status, headers, body = request(base_url, f"/api/v1/reports/{report_id}/printable", token=token)
    expect(status == 200 and "text/html" in headers.get("Content-Type", ""), "Printable report did not render")
    expect(REPORT_TEXT in body.decode("utf-8", errors="replace"), "Printable report omitted the registered AI system")

    status, _, body = request(base_url, "/api/v1/audit/logs", token=token)
    audit = json.loads(body)
    expect(status == 200 and audit.get("chain_integrity_status") == "PRISTINE", "The customer audit chain did not verify")
    return report_id


def verify_tenant_isolation(base_url: str, email: str, password: str, report_id: str) -> None:
    local_part, domain = email.split("@", 1)
    token = sign_in(base_url, f"{local_part}+isolation@{domain}", password)
    status, _, body = request(base_url, "/api/v1/models", token=token)
    expect(status == 200 and json.loads(body).get("models") == [], "Migrated second tenant can read another tenant's AI system")
    status, _, _ = request(
        base_url,
        f"/api/v1/reports/{report_id}/printable",
        token=token,
        allow_status=(404,),
    )
    expect(status == 404, "Migrated second tenant can open another tenant's report")


def create_customer_flow(base_url: str, email: str, password: str) -> None:
    status, _, body = request(base_url, "/api/v1/auth/register", method="POST", payload={
        "full_name": "ComplyGuard CI Buyer Journey",
        "company_name": "ComplyGuard CI Workspace",
        "email": email,
        "password": password,
        "consent": True,
    })
    registered = json.loads(body)
    expect(status == 201 and registered.get("access_token"), "Customer registration failed")
    token = registered["access_token"]

    status, _, body = request(base_url, "/api/v1/models", method="POST", token=token, payload={
        "name": MODEL_NAME,
        "provider": "CI provider",
        "business_purpose": "Answer support questions with a human review path.",
    })
    model = json.loads(body)
    expect(status == 201 and model.get("model_id"), "Customer could not register an AI system")

    answers = {field: "NO" for field in SCREENING_FIELDS + CONTROL_FIELDS}
    answers["interacts_directly_with_humans"] = "YES"
    answers["ctrl_art_14_human_oversight"] = "PARTIAL"
    status, _, body = request(base_url, "/api/v1/assessments/evaluate", method="POST", token=token, payload={
        "model_id": model["model_id"],
        "answers": answers,
    })
    assessment = json.loads(body)
    expect(status == 200 and assessment.get("report", {}).get("id"), "Customer assessment/report workflow failed")
    report_id = verify_workspace(base_url, token)

    local_part, domain = email.split("@", 1)
    isolation_email = f"{local_part}+isolation@{domain}"
    status, _, body = request(base_url, "/api/v1/auth/register", method="POST", payload={
        "full_name": "ComplyGuard CI Isolation Check",
        "company_name": "ComplyGuard CI Isolated Workspace",
        "email": isolation_email,
        "password": password,
        "consent": True,
    })
    isolated = json.loads(body)
    expect(status == 201 and isolated.get("access_token"), "Second tenant could not be created for isolation check")
    other_token = isolated["access_token"]
    status, _, body = request(base_url, "/api/v1/models", token=other_token)
    expect(status == 200 and json.loads(body).get("models") == [], "Second tenant can read the first tenant's AI system")
    status, _, _ = request(
        base_url,
        f"/api/v1/reports/{report_id}/printable",
        token=other_token,
        allow_status=(404,),
    )
    expect(status == 404, "Second tenant can open the first tenant's report")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--email", default="ci-customer@complyguard.invalid")
    parser.add_argument("--password", default="correct-horse-battery-2026")
    parser.add_argument("--existing-account", action="store_true", help="sign into the saved customer and verify persisted records")
    parser.add_argument("--api-only", action="store_true", help="skip static page checks when targeting the backend directly")
    parser.add_argument("--check-isolation", action="store_true", help="check the migrated second tenant cannot read the primary tenant")
    args = parser.parse_args()

    wait_for_health(args.base_url)
    if not args.api_only:
        inspect_public_pages(args.base_url)
    if args.existing_account:
        token = sign_in(args.base_url, args.email, args.password)
        report_id = verify_workspace(args.base_url, token)
        if args.check_isolation:
            verify_tenant_isolation(args.base_url, args.email, args.password, report_id)
    else:
        create_customer_flow(args.base_url, args.email, args.password)
    print(f"Customer workflow passed at {args.base_url}")


if __name__ == "__main__":
    main()
