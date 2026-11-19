"""ComplyGuard API entry point (FastAPI-compatible and standard-library runtime)."""
import sys
import os
import json

# Add backend directory to python path
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

if os.environ.get("ENVIRONMENT", "development").lower() in {"production", "prod"}:
    production_secret = os.environ.get("COMPLYGUARD_SECRET_KEY", "")
    public_url = os.environ.get("COMPLYGUARD_PUBLIC_URL", "")
    if len(production_secret) < 64 or production_secret.lower().startswith(("replace-", "change-me", "your-secret")):
        raise RuntimeError("Configure COMPLYGUARD_SECRET_KEY as a unique random value of at least 64 characters.")
    if not public_url.startswith("https://"):
        raise RuntimeError("Configure COMPLYGUARD_PUBLIC_URL with the public HTTPS origin.")
    for key_name in ("COMPLYGUARD_MFA_ENCRYPTION_KEY", "COMPLYGUARD_MFA_RECOVERY_KEY", "COMPLYGUARD_GUARD_FINGERPRINT_KEY"):
        value = os.environ.get(key_name, "")
        if len(value.encode("utf-8")) < 32 or value.lower().startswith(("replace-", "change-me", "your-")):
            raise RuntimeError(f"Configure {key_name} as an independent random secret of at least 32 characters.")

try:
    from fastapi import FastAPI, Request
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.responses import JSONResponse, HTMLResponse
    from app.api.v1.server import api_router, run_standalone_server, _session_response_headers, _security_response_headers

    app = FastAPI(
        title="ComplyGuard AI Workspace API",
        version="1.1.0",
        description="Early-stage, tenant-scoped AI governance workflow with selected EU AI Act screening rules. Not a legal opinion, compliance certification, or independent ISO audit."
    )

    close_store = getattr(api_router.store, "close", None)
    if callable(close_store):
        app.add_event_handler("shutdown", close_store)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=[item.strip() for item in os.environ.get(
            "COMPLYGUARD_ALLOWED_ORIGINS",
            "http://127.0.0.1:4174,http://localhost:4174,http://127.0.0.1:4175,http://localhost:4175",
        ).split(",") if item.strip()],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def secure_api_responses(request: Request, call_next):
        response = await call_next(request)
        if request.url.path.startswith("/api/"):
            content_type = response.headers.get("content-type", "application/json")
            for name, value in _security_response_headers(content_type).items():
                response.headers.setdefault(name, value)
        return response

    @app.api_route("/api/{full_path:path}", methods=["GET", "POST", "PATCH", "OPTIONS"])
    async def proxy_router(request: Request, full_path: str):
        method = request.method
        if method == "OPTIONS":
            return JSONResponse({"status": "OK"})
        body = {}
        headers = dict(request.headers)
        if method in {"POST", "PATCH"}:
            try:
                raw_body = await request.body()
                body = json.loads(raw_body.decode("utf-8"))
                headers["_raw_body"] = raw_body.decode("utf-8")
            except Exception:
                body = {}
        status, response_data, content_type = api_router.handle_request(method, f"/api/{full_path}", body, headers)
        response_data, cookie_headers = _session_response_headers(method, f"/api/{full_path}", headers, status, response_data)
        if content_type == "text/html":
            response = HTMLResponse(content=response_data, status_code=status)
        else:
            response = JSONResponse(content=response_data, status_code=status)
        for cookie in cookie_headers:
            response.headers.append("set-cookie", cookie)
        return response

except ImportError:
    # Fallback to zero-dependency enterprise HTTP server when running in environments without FastAPI installed
    from app.api.v1.server import run_standalone_server

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8000))
    run_standalone_server(port)
