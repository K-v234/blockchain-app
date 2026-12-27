"""HTTP layer: versioned JSON API (bearer tokens) and server-rendered screens (cookie + CSRF).

Run: uvicorn --factory shadowchain.app:from_env
"""

from __future__ import annotations

import hmac
import json
import logging
import os
import time
import uuid
from collections import defaultdict, deque
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Body, Depends, FastAPI, Form, Header, Request
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import text

from .db import make_engine
from .service import Actor, Problem, Service

MAX_BODY = 16_384
log = logging.getLogger("shadowchain")
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))


def create_app(service: Service, secure_cookies: bool = True, rate_limit: int = 20) -> FastAPI:
    app = FastAPI(title="ShadowChain Outcome Assurance", version="0.1")
    attempts: dict[str, deque] = defaultdict(deque)  # per process

    @app.middleware("http")
    async def guard(request: Request, call_next):
        request_id = uuid.uuid4().hex
        path = request.url.path
        if request.method == "POST":
            body = bytearray()
            async for chunk in request.stream():
                body.extend(chunk)
                if len(body) > MAX_BODY:
                    return JSONResponse({"error": "request too large"}, 413)
            request._body = bytes(body)
            if path in ("/login", "/register", "/v1/login", "/v1/organisations"):
                seen, now = attempts[request.client.host if request.client else "?"], time.monotonic()
                while seen and now - seen[0] > 60:
                    seen.popleft()
                if len(seen) >= rate_limit:
                    return JSONResponse({"error": "too many attempts"}, 429)
                seen.append(now)
        response = await call_next(request)
        response.headers.update({
            "X-Request-ID": request_id, "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"})
        if not path.startswith("/docs"):
            response.headers["Content-Security-Policy"] = (
                "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
        log.info(json.dumps({"id": request_id, "method": request.method,
                             "path": path.replace("\n", ""), "status": response.status_code}))
        return response

    @app.exception_handler(Problem)
    async def problem(request: Request, exc: Problem):
        if exc.status == 401 and request.url.path.startswith("/ui"):
            return RedirectResponse("/login", 303)
        return JSONResponse({"error": exc.message}, exc.status)

    def actor(authorization: str = Header(default="")) -> Actor:
        scheme, _, token = authorization.partition(" ")
        return service.authenticate(token if scheme == "Bearer" else "")

    @app.get("/health")
    def health():
        return {"ok": True}

    @app.get("/ready")
    def ready():
        try:
            with service.engine.connect() as conn:
                conn.execute(text("SELECT 1 FROM orgs LIMIT 1"))
        except Exception:
            return JSONResponse({"ok": False}, 503)
        return {"ok": True}

    # --- JSON API
    @app.post("/v1/organisations", status_code=201)
    def register(data: dict = Body(...)):
        return {"id": service.register(data.get("organisation"), data.get("email"), data.get("password"))}

    @app.post("/v1/login")
    def login(data: dict = Body(...)):
        return {"token": service.login(data.get("email"), data.get("password"))}

    @app.post("/v1/logout")
    def logout(who: Actor = Depends(actor)):
        service.revoke_token(who, who.token_id)
        return {"ok": True}

    @app.post("/v1/users", status_code=201)
    def add_user(data: dict = Body(...), who: Actor = Depends(actor)):
        return service.add_user(who, data.get("email"), data.get("password"), data.get("role"))

    @app.post("/v1/api-keys", status_code=201)
    def add_key(data: dict = Body(...), who: Actor = Depends(actor)):
        return service.create_api_key(who, data.get("role"))

    @app.post("/v1/api-keys/{key_id}/revoke")
    def revoke_key(key_id: str, who: Actor = Depends(actor)):
        service.revoke_token(who, key_id)
        return {"ok": True}

    @app.get("/v1/connectors")
    def connectors(who: Actor = Depends(actor)):
        return service.list_connectors(who)

    @app.post("/v1/connectors", status_code=201)
    def add_connector(data: dict = Body(...), who: Actor = Depends(actor)):
        return service.add_connector(who, data.get("name"), data.get("role"), data.get("operator"),
                                     data.get("public_key"))

    @app.post("/v1/connectors/{connector_id}/revoke")
    def revoke_connector(connector_id: str, who: Actor = Depends(actor)):
        service.revoke_connector(who, connector_id)
        return {"ok": True}

    @app.post("/v1/webhooks/{connector_id}")
    def webhook(connector_id: str, receipt: dict = Body(...)):
        return service.ingest(connector_id, receipt)

    @app.post("/v1/operations", status_code=201)
    def create_operation(data: dict = Body(...), who: Actor = Depends(actor),
                         idempotency_key: str = Header(default="")):
        return service.create_operation(who, idempotency_key, data.get("reference"),
                                        data.get("amount_minor"), data.get("currency"))

    @app.get("/v1/operations")
    def operations(limit: int = 50, offset: int = 0, who: Actor = Depends(actor)):
        return service.list_operations(who, limit, offset)

    @app.get("/v1/operations/{operation_id}")
    def operation(operation_id: str, who: Actor = Depends(actor)):
        return service.get_operation(who, operation_id)

    @app.post("/v1/operations/{operation_id}/export")
    def export(operation_id: str, who: Actor = Depends(actor)):
        return service.export(who, operation_id)

    @app.get("/v1/trust")
    def trust(who: Actor = Depends(actor)):
        return service.trust(who)

    @app.get("/v1/audit-log")
    def audit_log(limit: int = 100, who: Actor = Depends(actor)):
        return service.audit_log(who, limit)

    # --- screens
    def page(request, name, status=200, **context):
        return templates.TemplateResponse(request, name, context, status_code=status)

    def session(request: Request) -> Actor:
        who = service.authenticate(request.cookies.get("session", ""))
        if not who.csrf:
            raise Problem(401, "sign in required")
        return who

    def signed_in(token):
        response = RedirectResponse("/ui", 303)
        response.set_cookie("session", token, httponly=True, samesite="strict", secure=secure_cookies,
                            max_age=8 * 3600)
        return response

    @app.get("/")
    def root():
        return RedirectResponse("/ui", 303)

    @app.get("/login")
    def login_page(request: Request):
        return page(request, "login.html")

    @app.post("/login")
    def login_form(request: Request, email: str = Form(""), password: str = Form("")):
        try:
            return signed_in(service.login(email, password))
        except Problem as exc:
            return page(request, "login.html", exc.status, error=exc.message)

    @app.post("/register")
    def register_form(request: Request, organisation: str = Form(""), email: str = Form(""),
                      password: str = Form("")):
        try:
            service.register(organisation, email, password)
            return signed_in(service.login(email, password))
        except Problem as exc:
            return page(request, "login.html", exc.status, error=exc.message)

    @app.post("/logout")
    def logout_form(request: Request, csrf: str = Form(""), who: Actor = Depends(session)):
        if not hmac.compare_digest(csrf.encode(), who.csrf.encode()):
            raise Problem(403, "bad CSRF token")
        service.revoke_token(who, who.token_id)
        response = RedirectResponse("/login", 303)
        response.delete_cookie("session")
        return response

    @app.get("/ui")
    def overview(request: Request, status: str = "", q: str = "", who: Actor = Depends(session)):
        every = service.list_operations(who, 200)
        counts = defaultdict(int)
        for item in every:
            counts[item["outcome"]["status"]] += 1
        shown = [i for i in every if (not status or i["outcome"]["status"] == status)
                 and q.lower() in i["reference"].lower()]
        return page(request, "operations.html", who=who, items=shown, counts=dict(counts), q=q,
                    total=len(every), connectors=service.list_connectors(who))

    @app.get("/ui/operations/{operation_id}")
    def detail(request: Request, operation_id: str, who: Actor = Depends(session)):
        return page(request, "operation.html", who=who, op=service.get_operation(who, operation_id))

    return app


def from_env() -> FastAPI:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(os.environ["SHADOWCHAIN_SIGNING_KEY"]))
    service = Service(make_engine(os.environ["DATABASE_URL"]), key)
    return create_app(service, secure_cookies=os.environ.get("INSECURE_COOKIES") != "1")
