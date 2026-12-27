"""Tenant-scoped use cases. Every query filters on the caller's org_id."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
import uuid
from dataclasses import dataclass

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from cryptography.fernet import Fernet
from sqlalchemy import func, insert, select, update
from sqlalchemy.exc import IntegrityError

from assurance.outcome import Sources
from experiments.settlement_evidence.core import (EvidenceError, ProviderSimulator,
                                                  canonical_json)

from . import checkpoints as cp
from . import connectors as cx
from . import db, evidence

PERMISSIONS = {
    "owner": {"read", "operate", "export", "manage", "audit", "grant_admin"},
    "admin": {"read", "operate", "export", "manage", "audit"},
    "operator": {"read", "operate"},
    "auditor": {"read", "export", "audit"},
    "viewer": {"read"},
}
SESSION_SECONDS = 8 * 3600
DEFAULT_SLA = 24 * 3600
STATES = {"open": {"investigating", "resolved", "dismissed"},
          "investigating": {"open", "resolved", "dismissed"},
          "resolved": {"open"}, "dismissed": {"open"}}
hasher = PasswordHasher()
_DUMMY = hasher.hash("not-a-real-password")


class Problem(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


@dataclass
class Actor:
    org_id: str
    name: str
    role: str
    token_id: str
    csrf: str | None = None

    def need(self, permission: str) -> None:
        if permission not in PERMISSIONS[self.role]:
            raise Problem(403, "your role does not allow this")


def new_id() -> str:
    return uuid.uuid4().hex


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _text(value, field: str, limit: int = 128) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise Problem(422, f"{field} is required (at most {limit} characters)")
    return value.strip()


def _log(conn, org_id, actor, action, target):
    conn.execute(insert(db.audit).values(id=new_id(), org_id=org_id, actor=actor, action=action,
                                         target=target, at=int(time.time())))


class Service:
    def __init__(self, engine, signing_key, secret_key: bytes, witness=None):
        if len(secret_key) < 32:
            raise ValueError("secret key must be at least 32 bytes")
        self.engine, self.key, self.master, self.witness = engine, signing_key, secret_key, witness
        self.fernet = Fernet(base64.urlsafe_b64encode(cx.derive_secret(secret_key, "totp", "", 0)))

    @property
    def public_key_hex(self) -> str:
        return cp.public_hex(self.key)

    def register_signing_key(self):
        k = db.signing_keys
        with self.engine.begin() as conn:
            row = conn.execute(select(k).where(k.c.public_key == self.public_key_hex)).first()
            if row and row.revoked_at:
                raise RuntimeError("the configured signing key has been revoked")
            if not row:
                conn.execute(insert(k).values(public_key=self.public_key_hex, created_at=int(time.time())))

    # --- identity
    def _new_user(self, conn, org_id, email, password, role):
        email = _text(email, "email", 254).lower()
        if "@" not in email or not isinstance(password, str) or not 12 <= len(password) <= 200:
            raise Problem(422, "a valid email and a password of 12-200 characters are required")
        user_id = new_id()
        conn.execute(insert(db.users).values(id=user_id, org_id=org_id, email=email, role=role,
                                             password_hash=hasher.hash(password)))
        return user_id

    def register(self, organisation, email, password):
        org_id = new_id()
        try:
            with self.engine.begin() as conn:
                conn.execute(insert(db.orgs).values(id=org_id, name=_text(organisation, "organisation", 100)))
                self._new_user(conn, org_id, email, password, "owner")
                _log(conn, org_id, email.lower(), "org.register", org_id)
        except IntegrityError:
            raise Problem(409, "that account cannot be created")
        return org_id

    def _issue(self, conn, org_id, role, kind, user_id=None):
        token, token_id = secrets.token_urlsafe(32), new_id()
        conn.execute(insert(db.tokens).values(
            id=token_id, org_id=org_id, kind=kind, token_hash=_digest(token), user_id=user_id, role=role,
            csrf=secrets.token_hex(32) if kind == "session" else None,
            expires_at=int(time.time()) + SESSION_SECONDS if kind == "session" else None))
        return token, token_id

    def _security(self, conn, user_id, org_id):
        t = db.user_security
        row = conn.execute(select(t).where(t.c.user_id == user_id)).first()
        if not row:
            conn.execute(insert(t).values(user_id=user_id, org_id=org_id, totp_enabled=0))
            row = conn.execute(select(t).where(t.c.user_id == user_id)).first()
        return row

    def _totp_step(self, security, code):
        """Return the matched time step; a step cannot be used twice."""
        totp = pyotp.TOTP(self.fernet.decrypt(security.totp_secret.encode()).decode())
        now = int(time.time())
        for drift in (-1, 0, 1):
            step = now // 30 + drift
            if hmac.compare_digest(totp.at(step * 30).encode(), str(code).encode()):
                if security.totp_last_step is None or step > security.totp_last_step:
                    return step
        return None

    def login(self, email, password, code="") -> str:
        t = db.user_security
        with self.engine.begin() as conn:
            user = conn.execute(select(db.users).where(db.users.c.email == str(email).strip().lower())).first()
            try:
                hasher.verify(user.password_hash if user else _DUMMY, str(password)[:200])
            except VerificationError:
                user = None
            security = self._security(conn, user.id, user.org_id) if user else None
            if security and security.disabled_at:
                user = None
            if user and security.totp_enabled:
                step = self._totp_step(security, code)
                if step is None:
                    user = None
                else:
                    fresh = (t.c.totp_last_step.is_(None)) | (t.c.totp_last_step < step)
                    if not conn.execute(update(t).where(t.c.user_id == user.id, fresh)
                                        .values(totp_last_step=step)).rowcount:
                        user = None
            if not user:
                raise Problem(401, "wrong email, password or code")
            token, _ = self._issue(conn, user.org_id, user.role, "session", user.id)
            _log(conn, user.org_id, user.email, "session.login", user.id)
        return token

    def _user_of(self, conn, actor):
        row = conn.execute(select(db.tokens.c.user_id).where(db.tokens.c.id == actor.token_id)).scalar_one()
        if not row:
            raise Problem(403, "API keys cannot do this")
        return row

    def mfa_start(self, actor):
        t = db.user_security
        secret = pyotp.random_base32()
        with self.engine.begin() as conn:
            user_id = self._user_of(conn, actor)
            if self._security(conn, user_id, actor.org_id).totp_enabled:
                raise Problem(409, "MFA is already on")
            conn.execute(update(t).where(t.c.user_id == user_id)
                         .values(totp_secret=self.fernet.encrypt(secret.encode()).decode()))
        return {"secret": secret, "uri": pyotp.TOTP(secret).provisioning_uri(name=actor.name, issuer_name="ShadowChain")}

    def mfa_confirm(self, actor, code):
        t = db.user_security
        with self.engine.begin() as conn:
            user_id = self._user_of(conn, actor)
            security = self._security(conn, user_id, actor.org_id)
            step = self._totp_step(security, code) if security.totp_secret else None
            if step is None:
                raise Problem(422, "wrong code")
            conn.execute(update(t).where(t.c.user_id == user_id).values(totp_enabled=1, totp_last_step=step))
            t2 = db.tokens  # sessions opened with a password alone must not outlive enrolment
            conn.execute(update(t2).where(t2.c.user_id == user_id, t2.c.id != actor.token_id,
                                          t2.c.revoked_at.is_(None)).values(revoked_at=int(time.time())))
            _log(conn, actor.org_id, actor.name, "mfa.enable", user_id)

    def _managed_user(self, conn, actor, user_id):
        actor.need("manage")
        u = db.users
        user = conn.execute(select(u).where(u.c.id == user_id, u.c.org_id == actor.org_id)).first()
        if not user:
            raise Problem(404, "not found")
        if user.role in ("owner", "admin"):
            actor.need("grant_admin")
        return user

    def _end_sessions(self, conn, user_id):
        t = db.tokens
        conn.execute(update(t).where(t.c.user_id == user_id, t.c.revoked_at.is_(None))
                     .values(revoked_at=int(time.time())))

    def _revoke_keys_made_by(self, conn, org_id, email):
        a, t = db.audit, db.tokens
        made = select(a.c.target).where(a.c.org_id == org_id, a.c.actor == email, a.c.action == "apikey.create")
        conn.execute(update(t).where(t.c.org_id == org_id, t.c.id.in_(made), t.c.revoked_at.is_(None))
                     .values(revoked_at=int(time.time())))

    def disable_user(self, actor, user_id):
        with self.engine.begin() as conn:
            user = self._managed_user(conn, actor, user_id)
            if user.role == "owner":
                raise Problem(409, "an owner cannot be disabled")
            self._security(conn, user_id, actor.org_id)
            conn.execute(update(db.user_security).where(db.user_security.c.user_id == user_id)
                         .values(disabled_at=int(time.time())))
            self._end_sessions(conn, user_id)
            self._revoke_keys_made_by(conn, actor.org_id, user.email)
            _log(conn, actor.org_id, actor.name, "user.disable", user_id)

    def issue_reset(self, actor, user_id):
        """Administrator-mediated recovery: hand the one-time code to the user out of band."""
        code = secrets.token_urlsafe(32)
        with self.engine.begin() as conn:
            self._managed_user(conn, actor, user_id)
            self._security(conn, user_id, actor.org_id)
            conn.execute(update(db.user_security).where(db.user_security.c.user_id == user_id)
                         .values(reset_hash=_digest(code), reset_expires=int(time.time()) + 3600))
            _log(conn, actor.org_id, actor.name, "user.reset_issued", user_id)
        return {"reset_code": code}

    def reset_password(self, code, password):
        if not isinstance(password, str) or not 12 <= len(password) <= 200:
            raise Problem(422, "password must be 12-200 characters")
        t = db.user_security
        with self.engine.begin() as conn:
            row = conn.execute(select(t).where(t.c.reset_hash == _digest(str(code)))).first()
            if not row or row.reset_expires < time.time() or row.disabled_at:
                raise Problem(401, "invalid or expired code")
            used = conn.execute(update(t).where(t.c.user_id == row.user_id, t.c.reset_hash == row.reset_hash)
                                .values(reset_hash=None, totp_enabled=0, totp_secret=None)).rowcount
            if not used:
                raise Problem(401, "invalid or expired code")
            conn.execute(update(db.users).where(db.users.c.id == row.user_id)
                         .values(password_hash=hasher.hash(password)))
            self._end_sessions(conn, row.user_id)
            _log(conn, row.org_id, "recovery", "user.password_reset", row.user_id)

    def list_users(self, actor):
        actor.need("manage")
        u, t = db.users, db.user_security
        with self.engine.connect() as conn:
            rows = conn.execute(select(u.c.id, u.c.email, u.c.role, t.c.totp_enabled, t.c.disabled_at)
                                .select_from(u.outerjoin(t, t.c.user_id == u.c.id))
                                .where(u.c.org_id == actor.org_id).order_by(u.c.email))
            return [dict(r._mapping) for r in rows]

    def list_api_keys(self, actor):
        actor.need("manage")
        t = db.tokens
        with self.engine.connect() as conn:
            rows = conn.execute(select(t.c.id, t.c.role, t.c.revoked_at).where(
                t.c.org_id == actor.org_id, t.c.kind == "apikey").order_by(t.c.id))
            return [dict(r._mapping) for r in rows]

    def authenticate(self, token: str) -> Actor:
        t = db.tokens
        with self.engine.connect() as conn:
            row = conn.execute(select(t).where(t.c.token_hash == _digest(token or ""))).first()
            if not row or row.revoked_at or (row.expires_at and row.expires_at < time.time()):
                raise Problem(401, "sign in required")
            name = f"apikey:{row.id[:8]}"
            if row.user_id:
                name = conn.execute(select(db.users.c.email).where(db.users.c.id == row.user_id)).scalar_one()
        return Actor(row.org_id, name, row.role, row.id, row.csrf)

    def _check_grant(self, actor, role):
        actor.need("manage")
        if not isinstance(role, str) or role not in PERMISSIONS:
            raise Problem(422, "unknown role")
        if role in ("owner", "admin"):
            actor.need("grant_admin")

    def add_user(self, actor, email, password, role):
        self._check_grant(actor, role)
        try:
            with self.engine.begin() as conn:
                user_id = self._new_user(conn, actor.org_id, email, password, role)
                _log(conn, actor.org_id, actor.name, "user.create", user_id)
        except IntegrityError:
            raise Problem(409, "that account cannot be created")
        return {"id": user_id, "role": role}

    def create_api_key(self, actor, role):
        self._check_grant(actor, role)
        if role in ("owner", "admin"):  # a key has no MFA and no expiry
            raise Problem(422, "API keys cannot have administrative roles")
        with self.engine.begin() as conn:
            token, token_id = self._issue(conn, actor.org_id, role, "apikey")
            _log(conn, actor.org_id, actor.name, "apikey.create", token_id)
        return {"id": token_id, "api_key": token, "role": role}

    def revoke_token(self, actor, token_id):
        if token_id != actor.token_id:
            actor.need("manage")
        t = db.tokens
        with self.engine.begin() as conn:
            row = conn.execute(select(t).where(t.c.id == token_id, t.c.org_id == actor.org_id)).first()
            if not row:
                raise Problem(404, "not found")
            if row.role in ("owner", "admin") and token_id != actor.token_id:
                actor.need("grant_admin")
            conn.execute(update(t).where(t.c.id == token_id).values(revoked_at=int(time.time())))
            _log(conn, actor.org_id, actor.name, "token.revoke", token_id)

    # --- connectors and keys
    def add_connector(self, actor, name, role, operator, public_key=None,
                      authentication="ed25519", adapter="generic"):
        actor.need("manage")
        if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", name):
            raise Problem(422, "name must be lowercase letters, digits, dot, underscore or hyphen")
        if role not in ("provider", "bank"):
            raise Problem(422, "role must be provider or bank")
        if authentication not in ("ed25519", "hmac", "csv") or adapter not in cx.ADAPTERS:
            raise Problem(422, "unknown authentication method or adapter")
        connector_id = new_id()
        if authentication == "ed25519":
            public_key = self._public_key(public_key)
        else:
            public_key = cp.public_hex(cx.attestation_key(self.master, connector_id))
        try:
            with self.engine.begin() as conn:
                conn.execute(insert(db.connectors).values(
                    id=connector_id, org_id=actor.org_id, name=name, role=role,
                    operator=_text(operator, "operator", 64).lower(), public_key=public_key))
                conn.execute(insert(db.connector_settings).values(
                    connector_id=connector_id, org_id=actor.org_id, authentication=authentication,
                    adapter=adapter, secret_version=1, error_count=0))
                _log(conn, actor.org_id, actor.name, "connector.create", connector_id)
        except IntegrityError:
            raise Problem(409, "a connector with that name exists")
        result = {"id": connector_id}
        if authentication == "hmac":
            result["webhook_secret"] = cx.derive_secret(self.master, "webhook", connector_id, 1).hex()
        return result

    def _public_key(self, value):
        if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
            raise Problem(422, "public_key must be 64 hex characters (Ed25519)")
        return value

    def _connector(self, conn, actor, connector_id):
        c, s = db.connectors, db.connector_settings
        row = conn.execute(select(c, s.c.authentication, s.c.adapter, s.c.secret_version)
                           .join(s, s.c.connector_id == c.c.id)
                           .where(c.c.id == connector_id, c.c.org_id == actor.org_id)).first()
        if not row:
            raise Problem(404, "not found")
        return row

    def rotate_connector(self, actor, connector_id, public_key=None):
        """New key or secret. The old Ed25519 key stays valid for what it already signed."""
        actor.need("manage")
        with self.engine.begin() as conn:
            row = self._connector(conn, actor, connector_id)
            result = {"id": connector_id}
            if row.authentication == "ed25519":
                k = db.connector_keys
                key_id, now = new_id(), int(time.time())
                conn.execute(update(k).where(k.c.connector_id == connector_id, k.c.retired_at.is_(None))
                             .values(retired_at=now))
                conn.execute(insert(k).values(id=key_id, org_id=actor.org_id, connector_id=connector_id,
                                              public_key=self._public_key(public_key), created_at=now))
                result["key_id"] = key_id
            elif row.authentication == "hmac":
                s = db.connector_settings
                version = row.secret_version + 1
                conn.execute(update(s).where(s.c.connector_id == connector_id).values(secret_version=version))
                result["webhook_secret"] = cx.derive_secret(self.master, "webhook", connector_id, version).hex()
            else:
                raise Problem(409, "this connector has no key to rotate")
            _log(conn, actor.org_id, actor.name, "connector.rotate", connector_id)
        return result

    def mark_compromised(self, actor, connector_id, key_id):
        actor.need("manage")
        k, now = db.connector_keys, int(time.time())
        with self.engine.begin() as conn:
            row = self._connector(conn, actor, connector_id)
            if key_id == connector_id:  # the original key has no row yet
                if not conn.execute(select(k.c.id).where(k.c.id == key_id)).first():
                    conn.execute(insert(k).values(id=key_id, org_id=actor.org_id, connector_id=connector_id,
                                                  public_key=row.public_key, created_at=0, retired_at=now))
            done = conn.execute(update(k).where(k.c.id == key_id, k.c.connector_id == connector_id,
                                                k.c.org_id == actor.org_id).values(compromised_at=now)).rowcount
            if not done:
                raise Problem(404, "not found")
            _log(conn, actor.org_id, actor.name, "key.compromised", key_id)
        self.refresh_exceptions(actor.org_id)

    def revoke_connector(self, actor, connector_id):
        actor.need("manage")
        c = db.connectors
        with self.engine.begin() as conn:
            done = conn.execute(update(c).where(c.c.id == connector_id, c.c.org_id == actor.org_id)
                                .values(revoked_at=int(time.time()))).rowcount
            if not done:
                raise Problem(404, "not found")
            _log(conn, actor.org_id, actor.name, "connector.revoke", connector_id)

    def list_connectors(self, actor):
        actor.need("read")
        c, s = db.connectors, db.connector_settings
        with self.engine.connect() as conn:
            rows = conn.execute(select(c.c.id, c.c.name, c.c.role, c.c.operator, c.c.revoked_at,
                                       s.c.authentication, s.c.adapter, s.c.last_success_at,
                                       s.c.last_error_at, s.c.last_error, s.c.error_count)
                                .join(s, s.c.connector_id == c.c.id)
                                .where(c.c.org_id == actor.org_id).order_by(c.c.name))
            return [dict(r._mapping) for r in rows]

    def _entries(self, conn, org_id):
        c, s, k = db.connectors, db.connector_settings, db.connector_keys
        keys = conn.execute(select(k).where(k.c.org_id == org_id)).all()
        rows = conn.execute(select(c, s.c.authentication).join(s, s.c.connector_id == c.c.id)
                            .where(c.c.org_id == org_id).order_by(c.c.name)).all()
        entries = []
        for r in rows:
            own = {x.id: (x.public_key, x.compromised_at) for x in keys if x.connector_id == r.id}
            own.setdefault(r.id, (r.public_key, None))
            entries += [{"provider_id": r.name, "key_id": key_id, "public_key": public, "role": r.role,
                         "operator": r.operator, "authentication": r.authentication,
                         "compromised": bool(bad)} for key_id, (public, bad) in sorted(own.items())]
        return entries

    def key_registry(self, actor):
        actor.need("export")
        k = db.signing_keys
        with self.engine.connect() as conn:
            signing = [dict(r._mapping) for r in conn.execute(select(k).order_by(k.c.created_at))]
            return {"signing_keys": signing, "source_keys": self._entries(conn, actor.org_id)}

    def trust(self, actor):
        registry = self.key_registry(actor)
        result = {"assembler_keys": [k["public_key"] for k in registry["signing_keys"] if not k["revoked_at"]],
                  "witness_keys": [], "sources": registry["source_keys"]}
        return result

    # --- verification policy
    def _policy(self, conn, org_id):
        p = db.policies
        row = conn.execute(select(p).where(p.c.org_id == org_id).order_by(p.c.version.desc()).limit(1)).first()
        return (row.version, row.settlement_sla_seconds) if row else (1, DEFAULT_SLA)

    def get_policy(self, actor):
        actor.need("read")
        with self.engine.connect() as conn:
            version, sla = self._policy(conn, actor.org_id)
        return {"version": version, "settlement_sla_seconds": sla}

    def set_policy(self, actor, sla):
        actor.need("manage")
        if type(sla) is not int or not 0 <= sla <= 30 * 86400:
            raise Problem(422, "settlement_sla_seconds must be between 0 and 30 days")
        with self.engine.begin() as conn:
            version = self._policy(conn, actor.org_id)[0] + 1
            conn.execute(insert(db.policies).values(id=new_id(), org_id=actor.org_id, version=version,
                                                    settlement_sla_seconds=sla, created_at=int(time.time())))
            _log(conn, actor.org_id, actor.name, "policy.update", f"v{version}")
        return {"version": version, "settlement_sla_seconds": sla}

    # --- operations and events
    def create_operation(self, actor, idempotency_key, reference, amount_minor, currency):
        actor.need("operate")
        values = {"reference": _text(reference, "reference"),
                  "idempotency_key": _text(idempotency_key, "idempotency_key"),
                  "amount_minor": amount_minor, "currency": currency}
        if type(amount_minor) is not int or not 0 < amount_minor < 2**63:
            raise Problem(422, "amount_minor must be a positive integer")
        if not isinstance(currency, str) or not re.fullmatch(r"[A-Z]{3}", currency):
            raise Problem(422, "currency must be three uppercase letters")
        o = db.operations
        op_id = new_id()
        try:
            with self.engine.begin() as conn:
                conn.execute(insert(o).values(id=op_id, org_id=actor.org_id,
                                              created_at=int(time.time()), **values))
                _log(conn, actor.org_id, actor.name, "operation.create", op_id)
        except IntegrityError:
            with self.engine.connect() as conn:
                row = conn.execute(select(o).where(
                    o.c.org_id == actor.org_id, o.c.idempotency_key == values["idempotency_key"])).first()
            if row and all(getattr(row, k) == v for k, v in values.items()):
                return {"id": row.id, "created": False}
            raise Problem(409, "reference or idempotency key already used")
        return {"id": op_id, "created": True}

    def _source(self, conn, connector_id):
        c, s = db.connectors, db.connector_settings
        row = conn.execute(select(c, s.c.authentication, s.c.adapter, s.c.secret_version)
                           .join(s, s.c.connector_id == c.c.id).where(c.c.id == str(connector_id))).first()
        if not row or row.revoked_at:
            raise Problem(401, "unknown or revoked connector")
        return row

    def _health(self, connector_id, error=None):
        s, now = db.connector_settings, int(time.time())
        values = {"last_success_at": now} if error is None else {
            "last_error_at": now, "last_error": error[:200], "error_count": s.c.error_count + 1}
        with self.engine.begin() as conn:
            conn.execute(update(s).where(s.c.connector_id == str(connector_id)).values(**values))

    def ingest(self, connector_id, receipt):
        """Ed25519 connectors: authenticated by the source's own signature."""
        with self.engine.connect() as conn:
            source = self._source(conn, connector_id)
        if source.authentication != "ed25519":
            raise Problem(401, "this connector does not accept signed receipts")
        return self._accept(source, receipt)

    def webhook(self, connector_id, body: bytes, timestamp: str, signature: str):
        """HMAC connectors: shared-secret authentication, not third-party proof."""
        with self.engine.connect() as conn:
            source = self._source(conn, connector_id)
        secret = cx.derive_secret(self.master, "webhook", source.id, source.secret_version)
        if source.authentication != "hmac" or not cx.check_hmac(secret, timestamp, body, signature, time.time()):
            if source.authentication == "hmac":
                self._health(source.id, "bad signature or stale timestamp")
            raise Problem(401, "webhook authentication failed")
        return self._accept_payload(source, body)

    def import_csv(self, actor, connector_id, content: bytes):
        actor.need("operate")
        with self.engine.connect() as conn:
            source = self._connector(conn, actor, connector_id)
        if source.authentication != "csv" or source.revoked_at:
            raise Problem(409, "not an active CSV connector")
        try:
            rows = cx.parse_csv(content)
        except EvidenceError as exc:
            self._health(source.id, str(exc))
            raise Problem(422, str(exc))
        results = []
        for number, row in enumerate(rows, start=2):
            try:
                results.append({"row": number, **self._accept_payload(source, json.dumps(row).encode())})
            except Problem as exc:
                results.append({"row": number, "accepted": False, "error": exc.message})
        with self.engine.begin() as conn:
            _log(conn, actor.org_id, actor.name, "csv.import",
                 f"{connector_id[:8]}:{hashlib.sha256(content).hexdigest()}")
        return results

    def _accept_payload(self, source, body: bytes):
        """Normalize, then attest with ShadowChain's per-connector key."""
        adapter = "generic" if source.authentication == "csv" else source.adapter
        try:
            event = {**cx.normalize(adapter, body), "provider_id": source.name}
            signer = ProviderSimulator(source.name, source.id, cx.attestation_key(self.master, source.id))
            receipt = signer.sign_event(event)
        except (EvidenceError, TypeError) as exc:
            self._health(source.id, str(exc))
            raise Problem(422, str(exc))
        return self._accept(source, receipt)

    def _accept(self, source, receipt):
        try:
            for attempt in range(8):
                try:
                    result = self._store(source, receipt)
                    break
                except IntegrityError:  # another writer took the sequence or log position
                    if attempt == 7:
                        raise Problem(503, "busy, send again")
                    time.sleep(0.01 * attempt)
        except Problem as exc:
            if exc.status != 503:
                self._health(source.id, exc.message)
            if exc.status == 409:
                self.refresh_exceptions(source.org_id)
            raise
        self._health(source.id)
        self.refresh_exceptions(source.org_id, result.pop("operation_id"))
        return result

    def _store(self, source, receipt):
        o, e = db.operations, db.events
        conflict = False
        with self.engine.begin() as conn:
            entries = [x for x in self._entries(conn, source.org_id) if x["provider_id"] == source.name]
            current = conn.execute(select(db.connector_keys.c.id).where(
                db.connector_keys.c.connector_id == source.id,
                db.connector_keys.c.retired_at.is_(None))).scalar() or source.id
            try:
                payload = Sources(entries).registry.verify_receipt(receipt)
                text = canonical_json(receipt).decode()
            except (EvidenceError, TypeError, ValueError, RecursionError):
                raise Problem(400, "invalid or untrusted receipt")
            if payload["provider_id"] != source.name:
                raise Problem(400, "receipt was not signed by this connector")
            if any(x["key_id"] == receipt["key_id"] and x["compromised"] for x in entries):
                raise Problem(400, "signing key is marked compromised")
            operation = conn.execute(select(o).where(
                o.c.org_id == source.org_id,
                o.c.reference == payload["payment_reference"]).with_for_update()).first()
            if not operation:
                raise Problem(404, "no operation with that reference")
            earlier = conn.execute(select(e).where(
                e.c.connector_id == source.id,
                e.c.source_event_id == payload["provider_event_id"])).first()
            if earlier:
                if json.loads(earlier.receipt)["payload"] == payload:
                    return {"accepted": False, "duplicate": True, "operation_id": operation.id}
                for op_id in {earlier.operation_id, operation.id}:
                    conn.execute(insert(db.quarantine).values(
                        id=new_id(), org_id=source.org_id, operation_id=op_id, connector_id=source.id,
                        reason="a source changed an event it had already sent", receipt=text,
                        received_at=int(time.time())))
                    # logged as well, so a witness can show that a conflict was later hidden
                    self._append_log(conn, source.org_id,
                                     cp.conflict_tag(source.org_id, self._reference(conn, op_id)),
                                     hashlib.sha256(text.encode()).hexdigest())
                conflict = True
            elif receipt["key_id"] != current:
                raise Problem(400, "signed with a retired key")
            else:
                last = conn.execute(select(e.c.seq, e.c.hash).where(e.c.operation_id == operation.id)
                                    .order_by(e.c.seq.desc()).limit(1)).first()
                record = {"seq": last.seq + 1 if last else 1, "received_at": int(time.time()),
                          "receipt": json.loads(text), "prev_hash": last.hash if last else evidence.ZERO_HASH}
                digest = evidence.record_hash(operation.reference, record)
                conn.execute(insert(e).values(
                    id=new_id(), org_id=source.org_id, operation_id=operation.id, seq=record["seq"],
                    connector_id=source.id, source_event_id=payload["provider_event_id"], receipt=text,
                    received_at=record["received_at"], prev_hash=record["prev_hash"], hash=digest))
                self._append_log(conn, source.org_id, cp.tag(source.org_id, operation.reference), digest)
        if conflict:  # raised after commit so the quarantine row is kept
            raise Problem(409, "event id reused with different contents")
        return {"accepted": True, "duplicate": False, "operation_id": operation.id}

    def _append_log(self, conn, org_id, entry_tag, digest):
        lg = db.log_entries
        size = conn.execute(select(func.count()).select_from(lg).where(lg.c.org_id == org_id)).scalar_one()
        conn.execute(insert(lg).values(id=new_id(), org_id=org_id, position=size, tag=entry_tag,
                                       record_hash=digest))

    def _reference(self, conn, operation_id):
        o = db.operations
        return conn.execute(select(o.c.reference).where(o.c.id == operation_id)).scalar_one()

    def _load(self, conn, org_id, row):
        e, q = db.events, db.quarantine
        records = [{"seq": r.seq, "received_at": r.received_at, "receipt": json.loads(r.receipt),
                    "prev_hash": r.prev_hash, "hash": r.hash}
                   for r in conn.execute(select(e).where(
                       e.c.operation_id == row.id, e.c.org_id == org_id).order_by(e.c.seq))]
        rejected = sorted({r.reason for r in conn.execute(select(q.c.reason).where(
            q.c.operation_id == row.id, q.c.org_id == org_id))})
        operation = {k: getattr(row, k) for k in ("id", "reference", "amount_minor", "currency", "created_at")}
        return operation, records, self._entries(conn, org_id), rejected, self._policy(conn, org_id)[0]

    def _missing(self, conn, org_id, operation, records):
        """Compare this operation with the event log: deletion must not go unnoticed."""
        lg = db.log_entries
        logged = set(conn.execute(select(lg.c.record_hash).where(
            lg.c.org_id == org_id, lg.c.tag == cp.tag(org_id, operation["reference"]))).scalars())
        if logged - {r["hash"] for r in records}:
            return True
        q = db.quarantine
        conflicts = conn.execute(select(func.count()).select_from(lg).where(
            lg.c.org_id == org_id, lg.c.tag == cp.conflict_tag(org_id, operation["reference"]))).scalar_one()
        kept = conn.execute(select(func.count()).select_from(q).where(
            q.c.org_id == org_id, q.c.operation_id == operation["id"])).scalar_one()
        return kept < conflicts

    def _view(self, conn, org_id, row):
        operation, records, trust, rejected, policy = self._load(conn, org_id, row)
        try:
            if self._missing(conn, org_id, operation, records):
                raise EvidenceError("an event in the log is missing from storage")
            outcome = evidence.derive(operation, records, trust, rejected, policy)
        except (EvidenceError, KeyError, TypeError) as exc:
            outcome = {"status": "conflicting", "evidence_level": None, "policy": f"policy-v{policy}",
                       "reasons": [f"stored evidence failed verification: {exc}"], "tampered": True,
                       "next_step": "Stop. Investigate possible tampering."}
        return {**operation, "outcome": outcome}, records

    def _operation_row(self, conn, org_id, operation_id):
        o = db.operations
        row = conn.execute(select(o).where(o.c.id == operation_id, o.c.org_id == org_id)).first()
        if not row:
            raise Problem(404, "not found")
        return row

    def get_operation(self, actor, operation_id):
        actor.need("read")
        with self.engine.connect() as conn:
            view, records = self._view(conn, actor.org_id, self._operation_row(conn, actor.org_id, operation_id))
        return {**view, "records": records}

    def list_operations(self, actor, limit=50, offset=0):
        actor.need("read")
        o = db.operations
        with self.engine.connect() as conn:
            rows = conn.execute(select(o).where(o.c.org_id == actor.org_id)
                                .order_by(o.c.created_at.desc(), o.c.id)
                                .limit(min(max(limit, 1), 200)).offset(max(offset, 0))).all()
            return [self._view(conn, actor.org_id, row)[0] for row in rows]

    def export(self, actor, operation_id):
        actor.need("export")
        with self.engine.begin() as conn:
            row = self._operation_row(conn, actor.org_id, operation_id)
            operation, records, trust, rejected, policy = self._load(conn, actor.org_id, row)
            try:
                if self._missing(conn, actor.org_id, operation, records):
                    raise EvidenceError("missing")
                anchor = self._anchor(conn, actor.org_id, records, operation["reference"])
                bundle = evidence.build_bundle(operation, records, trust, rejected, policy, self.key, anchor)
            except EvidenceError:
                raise Problem(409, "stored evidence failed verification; export refused")
            _log(conn, actor.org_id, actor.name, "proof.export", operation_id)
        return bundle

    # --- checkpoints
    def _log_leaves(self, conn, org_id):
        lg = db.log_entries
        return [{"tag": r.tag, "record_hash": r.record_hash} for r in conn.execute(
            select(lg).where(lg.c.org_id == org_id).order_by(lg.c.position))]

    def _latest_checkpoint(self, conn, org_id):
        c = db.checkpoints
        return conn.execute(select(c).where(c.c.org_id == org_id).order_by(c.c.size.desc()).limit(1)).first()

    def _anchor(self, conn, org_id, records, reference):
        latest = self._latest_checkpoint(conn, org_id)
        if not latest:
            return None
        entries = self._log_leaves(conn, org_id)[:latest.size]
        leaves = [cp.leaf(x) for x in entries]
        checkpoint = json.loads(latest.body)
        k = db.signing_keys
        if conn.execute(select(k.c.revoked_at).where(k.c.public_key == checkpoint["public_key"])).scalar():
            return None  # create a new checkpoint under the current key
        if len(leaves) != latest.size or cp.root(leaves).hex() != checkpoint["root"]:
            raise EvidenceError("event log was rewritten after its checkpoint")
        index = {x["record_hash"]: i for i, x in enumerate(entries)}
        proofs = {r["hash"]: {"index": index[r["hash"]], "path": cp.inclusion_proof(leaves, index[r["hash"]])}
                  for r in records if r["hash"] in index}
        return {"checkpoint": checkpoint, "proofs": proofs,
                "attestation": json.loads(latest.witness_receipt) if latest.witness_receipt else None}

    def checkpoint(self, actor):
        """Sign the current log head and, if configured, publish it to the witness."""
        actor.need("export")
        c = db.checkpoints
        with self.engine.begin() as conn:
            entries = self._log_leaves(conn, actor.org_id)
            latest = self._latest_checkpoint(conn, actor.org_id)
            leaves = [cp.leaf(x) for x in entries]
            if latest and (latest.size > len(leaves)
                           or cp.root(leaves[:latest.size]).hex() != json.loads(latest.body)["root"]):
                raise Problem(409, "history no longer matches the last checkpoint")
            same_size = bool(latest and latest.size == len(leaves))
            if same_size and json.loads(latest.body)["public_key"] == self.public_key_hex:
                body = json.loads(latest.body)
            else:
                body = cp.sign(self.key, cp.CHECKPOINT_DOMAIN, {
                    "org_id": actor.org_id, "size": len(leaves), "root": cp.root(leaves).hex(),
                    "created_at": int(time.time()), "public_key": self.public_key_hex})
                if same_size:  # the signing key was rotated
                    conn.execute(update(c).where(c.c.id == latest.id).values(body=json.dumps(body),
                                                                             witness_receipt=None))
                    latest = None
                else:
                    conn.execute(insert(c).values(id=new_id(), org_id=actor.org_id, size=len(leaves),
                                                  body=json.dumps(body)))
                _log(conn, actor.org_id, actor.name, "checkpoint.create", body["root"])
        attestation = None
        if self.witness:
            try:
                seen = len(self.witness.state(actor.org_id)["leaves"])
                if seen > len(entries) or (seen == len(entries) and latest and latest.size == seen
                                           and latest.witness_receipt):
                    if seen > len(entries):
                        raise EvidenceError("witness holds more events than this database")
                    attestation = json.loads(latest.witness_receipt)
                else:
                    attestation = self.witness.submit(body, entries[seen:])
            except (EvidenceError, KeyError, TypeError) as exc:
                raise Problem(502, f"checkpoint signed but not witnessed: {exc}")
            with self.engine.begin() as conn:
                conn.execute(update(c).where(c.c.org_id == actor.org_id, c.c.size == body["size"])
                             .values(witness_receipt=json.dumps(attestation)))
        return {"checkpoint": body, "attestation": attestation}

    def log_leaves(self, actor, start=0):
        """For an external witness: tags and hashes only."""
        actor.need("export")
        with self.engine.connect() as conn:
            return {"org_id": actor.org_id, "leaves": self._log_leaves(conn, actor.org_id)[max(start, 0):]}

    def list_checkpoints(self, actor):
        actor.need("read")
        c = db.checkpoints
        with self.engine.connect() as conn:
            rows = conn.execute(select(c).where(c.c.org_id == actor.org_id).order_by(c.c.size.desc()).limit(50))
            return [{"checkpoint": json.loads(r.body),
                     "attestation": json.loads(r.witness_receipt) if r.witness_receipt else None} for r in rows]

    # --- exceptions
    def refresh_exceptions(self, org_id, operation_id=None):
        """Raise or reopen exceptions from current evidence. Never closes one by itself."""
        o, x = db.operations, db.exceptions
        query = select(o).where(o.c.org_id == org_id)
        if operation_id:
            query = query.where(o.c.id == operation_id)
        try:
            with self.engine.begin() as conn:
                sla = self._policy(conn, org_id)[1]
                for row in conn.execute(query).all():
                    view, records = self._view(conn, org_id, row)
                    found = self._classify(view["outcome"], row.created_at + sla <= time.time())
                    self._mark_cleared(conn, org_id, row.id, view["outcome"], found)
                    if not found:
                        continue
                    classification, severity = found
                    hashes = json.dumps([r["hash"] for r in records])
                    text = "; ".join(view["outcome"]["reasons"])
                    old = conn.execute(select(x).where(x.c.operation_id == row.id,
                                                       x.c.classification == classification)).first()
                    now = int(time.time())
                    if not old:
                        exception_id = new_id()
                        conn.execute(insert(x).values(
                            id=exception_id, org_id=org_id, operation_id=row.id, classification=classification,
                            severity=severity, state="open", explanation=text, evidence=hashes,
                            created_at=now, updated_at=now))
                        self._history(conn, org_id, exception_id, "system", "opened", text)
                    elif old.evidence != hashes or old.explanation != text:
                        state = "open" if old.state in ("resolved", "dismissed") else old.state
                        conn.execute(update(x).where(x.c.id == old.id).values(
                            state=state, explanation=text, evidence=hashes, updated_at=now))
                        self._history(conn, org_id, old.id, "system",
                                      "reopened" if state != old.state else "evidence", text)
        except IntegrityError:
            pass  # a concurrent refresh created the same exception

    def _mark_cleared(self, conn, org_id, operation_id, outcome, found):
        """A late record can remove the condition. A person still has to close the exception."""
        x = db.exceptions
        if outcome["status"] not in ("confirmed", "failed"):
            return
        text = f"Condition cleared: the operation is now {outcome['status']}. Close after review."
        rows = conn.execute(select(x).where(
            x.c.operation_id == operation_id, x.c.org_id == org_id, x.c.state.in_(["open", "investigating"]),
            x.c.classification.in_(["missing_settlement", "no_evidence"]), x.c.explanation != text)).all()
        for row in rows:
            conn.execute(update(x).where(x.c.id == row.id).values(explanation=text, updated_at=int(time.time())))
            self._history(conn, org_id, row.id, "system", "cleared", text)

    def _classify(self, outcome, overdue):
        if outcome.get("tampered"):
            return "integrity_failure", "critical"
        status = outcome["status"]
        if status == "conflicting":
            return "conflicting_evidence", "high"
        if status == "reversed":
            return "reversal", "medium"
        if overdue and status == "pending":
            return "missing_settlement", "medium"
        if overdue and status == "unknown":
            return "no_evidence", "low"
        return None

    def _history(self, conn, org_id, exception_id, actor, action, detail):
        conn.execute(insert(db.exception_history).values(
            org_id=org_id, exception_id=exception_id, actor=actor, action=action, detail=detail,
            at=int(time.time())))

    def list_exceptions(self, actor, state=""):
        actor.need("read")
        self.refresh_exceptions(actor.org_id)  # also catches time-based and tampering cases
        x, o = db.exceptions, db.operations
        query = select(x, o.c.reference).join(o, o.c.id == x.c.operation_id).where(x.c.org_id == actor.org_id)
        if state:
            query = query.where(x.c.state == state)
        with self.engine.connect() as conn:
            rows = conn.execute(query.order_by(x.c.updated_at.desc()).limit(500))
            return [{**dict(r._mapping), "evidence": json.loads(r.evidence)} for r in rows]

    def _exception_row(self, conn, org_id, exception_id):
        x = db.exceptions
        row = conn.execute(select(x).where(x.c.id == exception_id, x.c.org_id == org_id)).first()
        if not row:
            raise Problem(404, "not found")
        return row

    def get_exception(self, actor, exception_id):
        actor.need("read")
        h = db.exception_history
        with self.engine.connect() as conn:
            row = self._exception_row(conn, actor.org_id, exception_id)
            history = [{k: getattr(r, k) for k in ("actor", "action", "detail", "at")} for r in conn.execute(
                select(h).where(h.c.exception_id == row.id).order_by(h.c.seq))]
        return {**dict(row._mapping), "evidence": json.loads(row.evidence), "history": history,
                "allowed_states": sorted(STATES[row.state])}

    def update_exception(self, actor, exception_id, state=None, assignee=None, note=None):
        actor.need("operate")
        x = db.exceptions
        note = _text(note, "note", 2000) if note else None
        with self.engine.begin() as conn:
            row = self._exception_row(conn, actor.org_id, exception_id)
            changes = {}
            if assignee:
                u = db.users
                found = conn.execute(select(u.c.email).where(
                    u.c.org_id == actor.org_id, u.c.email == str(assignee).lower(),
                    u.c.role.in_(["owner", "admin", "operator"]))).first()
                if not found:
                    raise Problem(422, "assignee must be an operator or administrator here")
                changes["assignee"] = found.email
                self._history(conn, actor.org_id, row.id, actor.name, "assigned", found.email)
            if state and state != row.state:
                if state not in STATES[row.state]:
                    raise Problem(409, f"cannot move from {row.state} to {state}")
                if state in ("resolved", "dismissed") and not note:
                    raise Problem(422, "a note is required to close an exception")
                changes["state"] = state
                self._history(conn, actor.org_id, row.id, actor.name, state, note or "")
            elif note:
                self._history(conn, actor.org_id, row.id, actor.name, "note", note)
            elif not changes:
                raise Problem(422, "nothing to change")
            conn.execute(update(x).where(x.c.id == row.id).values(updated_at=int(time.time()), **changes))
            _log(conn, actor.org_id, actor.name, "exception.update", row.id)

    def audit_log(self, actor, limit=100):
        actor.need("audit")
        a = db.audit
        with self.engine.connect() as conn:
            rows = conn.execute(select(a).where(a.c.org_id == actor.org_id)
                                .order_by(a.c.at.desc()).limit(min(max(limit, 1), 500)))
            return [{k: getattr(r, k) for k in ("actor", "action", "target", "at")} for r in rows]
