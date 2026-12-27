"""HTTP layer: the JSON API (bearer tokens). Screens live in web.py.

Run: uvicorn --factory shadowchain.app:from_env
"""

from __future__ import annotations

import json
import logging
import os
import time
import uuid
from collections import defaultdict, deque

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Body, Depends, FastAPI, Header, Request
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import text
from sqlalchemy.exc import DataError

from experiments.settlement_evidence.core import EvidenceError

from . import web
from .db import make_engine
from .evidence import verify_bundle
from .service import Actor, Problem, Service

MAX_BODY = 16_384
MAX_UPLOAD = 1_000_000
log = logging.getLogger("shadowchain")


def create_app(service: Service, secure_cookies: bool = True, rate_limit: int = 20,
               allow_signup: bool = False, ingest_limit: int = 600) -> FastAPI:
    app = FastAPI(title="ShadowChain Outcome Assurance", version="0.2")
    attempts: dict[tuple, deque] = defaultdict(deque)  # per process
    service.register_signing_key()

    def limited(key, limit) -> bool:
        seen, now = attempts[key], time.monotonic()
        while seen and now - seen[0] > 60:
            seen.popleft()
        if len(seen) >= limit:
            return True
        seen.append(now)
        return False

    @app.middleware("http")
    async def guard(request: Request, call_next):
        request_id = uuid.uuid4().hex
        path = request.url.path
        if request.method == "POST":
            big = path in ("/v1/proofs/verify", "/ui/connectors") or path.endswith(("/import", "/verify"))
            body = bytearray()
            async for chunk in request.stream():
                body.extend(chunk)
                if len(body) > (MAX_UPLOAD if big else MAX_BODY):
                    return JSONResponse({"error": "request too large"}, 413)
            request._body = bytes(body)
            client = request.client.host if request.client else "?"
            auth = path in ("/login", "/register", "/reset", "/v1/login", "/v1/organisations", "/v1/password-reset")
            if auth and limited(("auth", client), rate_limit):
                return JSONResponse({"error": "too many attempts"}, 429)
            if path.startswith(("/v1/webhooks/", "/v1/hooks/")) and limited(("ingest", client), ingest_limit):
                return JSONResponse({"error": "too many requests"}, 429)
        response = await call_next(request)
        response.headers.update({
            "X-Request-ID": request_id, "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"})
        if secure_cookies:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        if not path.startswith(("/docs", "/redoc")):
            response.headers["Content-Security-Policy"] = (
                "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
        log.info(json.dumps({"id": request_id, "method": request.method,
                             "path": path.replace("\n", ""), "status": response.status_code}))
        return response

    @app.exception_handler(Problem)
    async def problem(request: Request, exc: Problem):
        if exc.status == 401 and request.url.path.startswith("/ui"):
            return RedirectResponse("/login", 303)
        if request.url.path.startswith("/ui"):
            return web.error_page(request, exc)
        return JSONResponse({"error": exc.message}, exc.status)

    @app.exception_handler(UnicodeError)
    @app.exception_handler(DataError)
    async def unstorable(request: Request, exc: Exception):
        """Lone surrogates, or NUL bytes on PostgreSQL: bad input, not a server fault."""
        return await problem(request, Problem(422, "the request contains characters that cannot be stored"))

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
                conn.execute(text("SELECT 1 FROM signing_keys LIMIT 1"))
        except Exception:
            return JSONResponse({"ok": False}, 503)
        return {"ok": True}

    # --- identity
    @app.post("/v1/organisations", status_code=201)
    def register(data: dict = Body(...)):
        if not allow_signup:
            raise Problem(403, "registration is closed")
        return {"id": service.register(data.get("organisation"), data.get("email"), data.get("password"))}

    @app.post("/v1/login")
    def login(data: dict = Body(...)):
        return {"token": service.login(data.get("email"), data.get("password"), data.get("code", ""))}

    @app.post("/v1/logout")
    def logout(who: Actor = Depends(actor)):
        service.revoke_token(who, who.token_id)
        return {"ok": True}

    @app.post("/v1/mfa/start")
    def mfa_start(who: Actor = Depends(actor)):
        return service.mfa_start(who)

    @app.post("/v1/mfa/confirm")
    def mfa_confirm(data: dict = Body(...), who: Actor = Depends(actor)):
        service.mfa_confirm(who, data.get("code"))
        return {"ok": True}

    @app.get("/v1/users")
    def users(who: Actor = Depends(actor)):
        return service.list_users(who)

    @app.post("/v1/users", status_code=201)
    def add_user(data: dict = Body(...), who: Actor = Depends(actor)):
        return service.add_user(who, data.get("email"), data.get("password"), data.get("role"))

    @app.post("/v1/users/{user_id}/disable")
    def disable_user(user_id: str, who: Actor = Depends(actor)):
        service.disable_user(who, user_id)
        return {"ok": True}

    @app.post("/v1/users/{user_id}/reset")
    def issue_reset(user_id: str, who: Actor = Depends(actor)):
        return service.issue_reset(who, user_id)

    @app.post("/v1/password-reset")
    def password_reset(data: dict = Body(...)):
        service.reset_password(data.get("code"), data.get("password"))
        return {"ok": True}

    @app.get("/v1/api-keys")
    def keys(who: Actor = Depends(actor)):
        return service.list_api_keys(who)

    @app.post("/v1/api-keys", status_code=201)
    def add_key(data: dict = Body(...), who: Actor = Depends(actor)):
        return service.create_api_key(who, data.get("role"))

    @app.post("/v1/api-keys/{key_id}/revoke")
    def revoke_key(key_id: str, who: Actor = Depends(actor)):
        service.revoke_token(who, key_id)
        return {"ok": True}

    # --- connectors and ingestion
    @app.get("/v1/connectors")
    def connectors(who: Actor = Depends(actor)):
        return service.list_connectors(who)

    @app.post("/v1/connectors", status_code=201)
    def add_connector(data: dict = Body(...), who: Actor = Depends(actor)):
        return service.add_connector(who, data.get("name"), data.get("role"), data.get("operator"),
                                     data.get("public_key"), data.get("authentication", "ed25519"),
                                     data.get("adapter", "generic"))

    @app.post("/v1/connectors/{connector_id}/rotate")
    def rotate(connector_id: str, data: dict = Body(default={}), who: Actor = Depends(actor)):
        return service.rotate_connector(who, connector_id, data.get("public_key"))

    @app.post("/v1/connectors/{connector_id}/keys/{key_id}/compromised")
    def compromised(connector_id: str, key_id: str, who: Actor = Depends(actor)):
        service.mark_compromised(who, connector_id, key_id)
        return {"ok": True}

    @app.post("/v1/connectors/{connector_id}/revoke")
    def revoke_connector(connector_id: str, who: Actor = Depends(actor)):
        service.revoke_connector(who, connector_id)
        return {"ok": True}

    @app.post("/v1/connectors/{connector_id}/import")
    async def import_csv(connector_id: str, request: Request, who: Actor = Depends(actor)):
        return service.import_csv(who, connector_id, await request.body())

    @app.post("/v1/webhooks/{connector_id}")
    def signed_receipt(connector_id: str, receipt: dict = Body(...)):
        return service.ingest(connector_id, receipt)

    @app.post("/v1/hooks/{connector_id}")
    async def hmac_hook(connector_id: str, request: Request, x_timestamp: str = Header(default=""),
                        x_signature: str = Header(default="")):
        return service.webhook(connector_id, await request.body(), x_timestamp, x_signature)

    # --- operations, exceptions, proofs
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

    @app.get("/v1/exceptions")
    def exceptions(state: str = "", who: Actor = Depends(actor)):
        return service.list_exceptions(who, state)

    @app.get("/v1/exceptions/{exception_id}")
    def exception(exception_id: str, who: Actor = Depends(actor)):
        return service.get_exception(who, exception_id)

    @app.post("/v1/exceptions/{exception_id}")
    def change_exception(exception_id: str, data: dict = Body(...), who: Actor = Depends(actor)):
        service.update_exception(who, exception_id, data.get("state"), data.get("assignee"), data.get("note"))
        return service.get_exception(who, exception_id)

    @app.get("/v1/checkpoints")
    def checkpoints(who: Actor = Depends(actor)):
        return service.list_checkpoints(who)

    @app.post("/v1/checkpoints", status_code=201)
    def checkpoint(who: Actor = Depends(actor)):
        return service.checkpoint(who)

    @app.get("/v1/log")
    def log_leaves(start: int = 0, who: Actor = Depends(actor)):
        return service.log_leaves(who, start)

    @app.post("/v1/proofs/verify")
    def verify(data: dict = Body(...), who: Actor = Depends(actor)):
        """Convenience only: this server checking its own export is not independent."""
        try:
            return {"valid": True, "outcome": verify_bundle(data.get("bundle"), service.trust(who),
                                                           data.get("witness_log"))}
        except EvidenceError as exc:
            return {"valid": False, "error": str(exc)}

    @app.get("/v1/trust")
    def trust(who: Actor = Depends(actor)):
        return service.trust(who)

    @app.get("/v1/keys")
    def registry(who: Actor = Depends(actor)):
        return service.key_registry(who)

    @app.get("/v1/policy")
    def policy(who: Actor = Depends(actor)):
        return service.get_policy(who)

    @app.post("/v1/policy")
    def set_policy(data: dict = Body(...), who: Actor = Depends(actor)):
        return service.set_policy(who, data.get("settlement_sla_seconds"))

    @app.get("/v1/audit-log")
    def audit_log(limit: int = 100, who: Actor = Depends(actor)):
        return service.audit_log(who, limit)

    web.attach(app, service, secure_cookies, allow_signup)
    return app


def from_env() -> FastAPI:
    from .witness import HttpWitness

    logging.basicConfig(level=logging.INFO, format="%(message)s")
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(os.environ["SHADOWCHAIN_SIGNING_KEY"]))
    url = os.environ.get("SHADOWCHAIN_WITNESS_URL")
    service = Service(make_engine(os.environ["DATABASE_URL"]), key,
                      bytes.fromhex(os.environ["SHADOWCHAIN_SECRET_KEY"]),
                      HttpWitness(url) if url else None)
    return create_app(service, secure_cookies=os.environ.get("INSECURE_COOKIES") != "1",
                      allow_signup=os.environ.get("ALLOW_SIGNUP") == "1")
