"""Server-rendered screens: cookie session, CSRF token on every state change, no JavaScript."""

from __future__ import annotations

import hmac
import json
import time
from collections import Counter
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates

from experiments.settlement_evidence.core import EvidenceError

from .evidence import verify_bundle
from .service import PERMISSIONS, Actor, Problem, Service

templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
templates.env.filters["when"] = lambda t: time.strftime("%Y-%m-%d %H:%M:%SZ", time.gmtime(t)) if t else "-"


def error_page(request: Request, exc: Problem):
    return templates.TemplateResponse(request, "error.html", {"error": exc.message, "can": set()},
                                      status_code=exc.status)


def attach(app: FastAPI, service: Service, secure_cookies: bool, allow_signup: bool) -> None:
    def page(request, name, status=200, **context):
        who = context.get("who")
        context["can"] = PERMISSIONS[who.role] if who else set()
        return templates.TemplateResponse(request, name, context, status_code=status)

    def session(request: Request) -> Actor:
        who = service.authenticate(request.cookies.get("session", ""))
        if not who.csrf:
            raise Problem(401, "sign in required")
        return who

    async def form(request: Request) -> tuple[Actor, dict]:
        who = session(request)
        data = await request.form(max_files=1, max_fields=20, max_part_size=1_000_000)
        if not hmac.compare_digest(str(data.get("csrf", "")).encode(), who.csrf.encode()):
            raise Problem(403, "bad CSRF token")
        return who, data

    def signed_in(token):
        response = RedirectResponse("/ui", 303)
        response.set_cookie("session", token, httponly=True, samesite="strict", secure=secure_cookies,
                            max_age=8 * 3600)
        return response

    def login_screen(request, status=200, **context):
        return page(request, "login.html", status, signup=allow_signup, **context)

    @app.get("/", include_in_schema=False)
    def root():
        return RedirectResponse("/ui", 303)

    @app.get("/login", include_in_schema=False)
    def login_page(request: Request):
        return login_screen(request)

    @app.post("/login", include_in_schema=False)
    async def login_form(request: Request):
        data = await request.form()
        try:
            return signed_in(service.login(data.get("email", ""), data.get("password", ""), data.get("code", "")))
        except Problem as exc:
            return login_screen(request, exc.status, error=exc.message)

    @app.post("/register", include_in_schema=False)
    async def register_form(request: Request):
        data = await request.form()
        try:
            if not allow_signup:
                raise Problem(403, "registration is closed")
            service.register(data.get("organisation"), data.get("email"), data.get("password"))
            return signed_in(service.login(data.get("email"), data.get("password")))
        except Problem as exc:
            return login_screen(request, exc.status, error=exc.message)

    @app.post("/reset", include_in_schema=False)
    async def reset_form(request: Request):
        data = await request.form()
        try:
            service.reset_password(data.get("code", ""), data.get("password", ""))
            return login_screen(request, message="Password changed. Sign in; MFA has been turned off.")
        except Problem as exc:
            return login_screen(request, exc.status, error=exc.message)

    @app.post("/logout", include_in_schema=False)
    async def logout_form(request: Request):
        who, _ = await form(request)
        service.revoke_token(who, who.token_id)
        response = RedirectResponse("/login", 303)
        response.delete_cookie("session")
        return response

    @app.get("/ui", include_in_schema=False)
    def overview(request: Request, status: str = "", q: str = ""):
        who = session(request)
        every = service.list_operations(who, 200)
        counts = Counter(i["outcome"]["status"] for i in every)
        shown = [i for i in every if (not status or i["outcome"]["status"] == status)
                 and q.lower() in i["reference"].lower()]
        severity = Counter(x["severity"] for x in service.list_exceptions(who)
                           if x["state"] in ("open", "investigating"))
        return page(request, "operations.html", who=who, items=shown, counts=counts, q=q,
                    total=len(every), severity=severity)

    @app.post("/ui/operations", include_in_schema=False)
    async def create_operation(request: Request):
        who, data = await form(request)
        amount = str(data.get("amount_minor", ""))
        reference = data.get("reference", "")
        made = service.create_operation(who, f"ui:{reference}"[:128], reference,
                                        int(amount) if amount.isascii() and amount.isdigit() and len(amount) < 19 else 0,
                                        str(data.get("currency", "")).upper())
        return RedirectResponse(f"/ui/operations/{made['id']}", 303)

    def detail_screen(request, who, operation_id):
        return page(request, "operation.html", who=who, op=service.get_operation(who, operation_id))

    @app.get("/ui/operations/{operation_id}", include_in_schema=False)
    def detail(request: Request, operation_id: str):
        return detail_screen(request, session(request), operation_id)

    @app.post("/ui/operations/{operation_id}/export", include_in_schema=False)
    async def export(request: Request, operation_id: str):
        who, _ = await form(request)
        return Response(json.dumps(service.export(who, operation_id)), media_type="application/json",
                        headers={"Content-Disposition": "attachment; filename=bundle.json"})

    @app.post("/ui/trust", include_in_schema=False)
    async def trust(request: Request):
        who, _ = await form(request)
        return JSONResponse(service.trust(who), headers={"Content-Disposition": "attachment; filename=trust.json"})

    @app.get("/ui/exceptions", include_in_schema=False)
    def exception_list(request: Request, state: str = ""):
        who = session(request)
        return page(request, "exceptions.html", who=who, items=service.list_exceptions(who, state))

    @app.get("/ui/exceptions/{exception_id}", include_in_schema=False)
    def exception_detail(request: Request, exception_id: str):
        who = session(request)
        return page(request, "exception.html", who=who, item=service.get_exception(who, exception_id))

    @app.post("/ui/exceptions/{exception_id}", include_in_schema=False)
    async def exception_change(request: Request, exception_id: str):
        who, data = await form(request)
        try:
            service.update_exception(who, exception_id, data.get("state"), data.get("assignee"), data.get("note"))
        except Problem as exc:
            return page(request, "exception.html", exc.status, who=who, error=exc.message,
                        item=service.get_exception(who, exception_id))
        return RedirectResponse(f"/ui/exceptions/{exception_id}", 303)

    def connector_screen(request, who, status=200, **context):
        return page(request, "connectors.html", status, who=who, items=service.list_connectors(who), **context)

    @app.get("/ui/connectors", include_in_schema=False)
    def connectors(request: Request):
        return connector_screen(request, session(request))

    @app.post("/ui/connectors", include_in_schema=False)
    async def connector_action(request: Request):
        who, data = await form(request)
        action, target = data.get("action"), data.get("id", "")
        try:
            result = None
            if action == "create":
                result = service.add_connector(who, data.get("name"), data.get("role"), data.get("operator"),
                                               data.get("public_key") or None, data.get("authentication"),
                                               data.get("adapter"))
            elif action == "rotate":
                result = service.rotate_connector(who, target, data.get("public_key") or None)
            elif action == "compromised":
                service.mark_compromised(who, target, data.get("key_id"))
            elif action == "revoke":
                service.revoke_connector(who, target)
            elif action == "import":
                upload = data.get("file")
                if not hasattr(upload, "read"):
                    raise Problem(422, "choose a CSV file")
                result = service.import_csv(who, target, await upload.read())
            else:
                raise Problem(422, "unknown action")
        except Problem as exc:
            return connector_screen(request, who, exc.status, error=exc.message)
        return connector_screen(request, who, result=json.dumps(result, indent=2) if result else "Done")

    def verify_screen(request, who, **context):
        return page(request, "verify.html", who=who, **context)

    @app.get("/ui/verify", include_in_schema=False)
    def verify_page(request: Request):
        return verify_screen(request, session(request))

    @app.post("/ui/verify", include_in_schema=False)
    async def verify_upload(request: Request):
        who, data = await form(request)
        try:
            upload = data.get("file")
            bundle = json.loads(await upload.read())
            result = verify_bundle(bundle, service.trust(who))
            return verify_screen(request, who, result=json.dumps(result, indent=2),
                                 result_title="Verification result")
        except (AttributeError, ValueError, EvidenceError, RecursionError) as exc:
            return verify_screen(request, who, error=f"Not valid: {exc}")

    def admin_screen(request, who, status=200, **context):
        return page(request, "admin.html", status, who=who, users=service.list_users(who),
                    keys=service.list_api_keys(who), registry=service.key_registry(who),
                    policy=service.get_policy(who), checkpoints=service.list_checkpoints(who),
                    audit=service.audit_log(who, 50), **context)

    @app.get("/ui/admin", include_in_schema=False)
    def admin(request: Request):
        who = session(request)
        who.need("manage")
        return admin_screen(request, who)

    @app.post("/ui/admin", include_in_schema=False)
    async def admin_action(request: Request):
        who, data = await form(request)
        who.need("manage")
        action, target = data.get("action"), data.get("id", "")
        try:
            result = None
            if action == "user":
                service.add_user(who, data.get("email"), data.get("password"), data.get("role"))
            elif action == "disable":
                service.disable_user(who, target)
            elif action == "reset":
                result = service.issue_reset(who, target)
            elif action == "apikey":
                result = service.create_api_key(who, data.get("role"))
            elif action == "revoke":
                service.revoke_token(who, target)
            elif action == "policy":
                sla = data.get("sla", "")
                service.set_policy(who, int(sla) if sla.isdigit() else -1)
            elif action == "checkpoint":
                service.checkpoint(who)
            else:
                raise Problem(422, "unknown action")
        except Problem as exc:
            return admin_screen(request, who, exc.status, error=exc.message)
        return admin_screen(request, who, result=json.dumps(result, indent=2) if result else "Done")

    def account_screen(request, who, status=200, **context):
        return page(request, "account.html", status, who=who, **context)

    @app.get("/ui/account", include_in_schema=False)
    def account(request: Request):
        return account_screen(request, session(request))

    @app.post("/ui/account", include_in_schema=False)
    async def account_action(request: Request):
        who, data = await form(request)
        try:
            if data.get("action") == "start":
                return account_screen(request, who, enrol=service.mfa_start(who))
            service.mfa_confirm(who, data.get("code"))
            return account_screen(request, who, message="MFA is on.")
        except Problem as exc:
            return account_screen(request, who, exc.status, error=exc.message)
