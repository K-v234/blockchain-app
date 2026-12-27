"""Tenant-scoped use cases. Every query filters on the caller's org_id."""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import time
import uuid
from dataclasses import dataclass

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from cryptography.hazmat.primitives import serialization
from sqlalchemy import insert, select, update
from sqlalchemy.exc import IntegrityError

from assurance.outcome import Sources
from experiments.settlement_evidence.core import EvidenceError, canonical_json

from . import db, evidence

PERMISSIONS = {
    "owner": {"read", "operate", "export", "manage", "audit", "grant_admin"},
    "admin": {"read", "operate", "export", "manage", "audit"},
    "operator": {"read", "operate"},
    "auditor": {"read", "export", "audit"},
    "viewer": {"read"},
}
SESSION_SECONDS = 8 * 3600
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
    def __init__(self, engine, signing_key):
        self.engine, self.key = engine, signing_key

    @property
    def public_key_hex(self) -> str:
        return self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()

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

    def login(self, email, password) -> str:
        with self.engine.begin() as conn:
            user = conn.execute(select(db.users).where(db.users.c.email == str(email).strip().lower())).first()
            try:
                hasher.verify(user.password_hash if user else _DUMMY, str(password)[:200])
            except VerificationError:
                user = None
            if not user:
                raise Problem(401, "wrong email or password")
            token, _ = self._issue(conn, user.org_id, user.role, "session", user.id)
            _log(conn, user.org_id, user.email, "session.login", user.id)
        return token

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
        if role not in PERMISSIONS:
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

    # --- connectors
    def add_connector(self, actor, name, role, operator, public_key):
        actor.need("manage")
        if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", name):
            raise Problem(422, "name must be lowercase letters, digits, dot, underscore or hyphen")
        if role not in ("provider", "bank"):
            raise Problem(422, "role must be provider or bank")
        if not isinstance(public_key, str) or not re.fullmatch(r"[0-9a-f]{64}", public_key):
            raise Problem(422, "public_key must be 64 hex characters (Ed25519)")
        connector_id = new_id()
        try:
            with self.engine.begin() as conn:
                conn.execute(insert(db.connectors).values(
                    id=connector_id, org_id=actor.org_id, name=name, role=role,
                    operator=_text(operator, "operator", 64).lower(), public_key=public_key))
                _log(conn, actor.org_id, actor.name, "connector.create", connector_id)
        except IntegrityError:
            raise Problem(409, "a connector with that name exists")
        return {"id": connector_id}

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
        c = db.connectors
        with self.engine.connect() as conn:
            rows = conn.execute(select(c).where(c.c.org_id == actor.org_id).order_by(c.c.name))
            return [{k: getattr(r, k) for k in ("id", "name", "role", "operator", "public_key", "revoked_at")}
                    for r in rows]

    def _entries(self, conn, org_id):
        rows = conn.execute(select(db.connectors).where(db.connectors.c.org_id == org_id))
        return [{"provider_id": r.name, "key_id": r.id, "public_key": r.public_key, "role": r.role,
                 "operator": r.operator} for r in rows]

    def trust(self, actor):
        actor.need("export")
        with self.engine.connect() as conn:
            return {"assembler_public_key": self.public_key_hex, "sources": self._entries(conn, actor.org_id)}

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

    def ingest(self, connector_id, receipt):
        """Authenticated by the source signature, not by a user session."""
        for attempt in range(5):
            try:
                return self._ingest(connector_id, receipt)
            except IntegrityError:  # concurrent writer took this sequence number
                if attempt == 4:
                    raise Problem(503, "busy, send again")

    def _ingest(self, connector_id, receipt):
        c, o, e = db.connectors, db.operations, db.events
        conflict = False
        with self.engine.begin() as conn:
            source = conn.execute(select(c).where(c.c.id == str(connector_id))).first()
            if not source or source.revoked_at:
                raise Problem(401, "unknown or revoked connector")
            try:
                sources = Sources(self._entries(conn, source.org_id))
                payload = sources.registry.verify_receipt(receipt)
                text = canonical_json(receipt).decode()
            except (EvidenceError, TypeError, ValueError, RecursionError):
                raise Problem(400, "invalid or untrusted receipt")
            if receipt["key_id"] != source.id or payload["provider_id"] != source.name:
                raise Problem(400, "receipt was not signed by this connector")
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
                    return {"accepted": False, "duplicate": True}
                for op_id in {earlier.operation_id, operation.id}:
                    conn.execute(insert(db.quarantine).values(
                        id=new_id(), org_id=source.org_id, operation_id=op_id, connector_id=source.id,
                        reason="a source changed an event it had already sent", receipt=text,
                        received_at=int(time.time())))
                conflict = True
            else:
                last = conn.execute(select(e.c.seq, e.c.hash).where(e.c.operation_id == operation.id)
                                    .order_by(e.c.seq.desc()).limit(1)).first()
                record = {"seq": last.seq + 1 if last else 1, "received_at": int(time.time()),
                          "receipt": json.loads(text), "prev_hash": last.hash if last else evidence.ZERO_HASH}
                conn.execute(insert(e).values(
                    id=new_id(), org_id=source.org_id, operation_id=operation.id, seq=record["seq"],
                    connector_id=source.id, source_event_id=payload["provider_event_id"], receipt=text,
                    received_at=record["received_at"], prev_hash=record["prev_hash"],
                    hash=evidence.record_hash(operation.reference, record)))
        if conflict:  # raised after commit so the quarantine row is kept
            raise Problem(409, "event id reused with different contents")
        return {"accepted": True, "duplicate": False}

    def _load(self, conn, actor, row):
        e, q = db.events, db.quarantine
        records = [{"seq": r.seq, "received_at": r.received_at, "receipt": json.loads(r.receipt),
                    "prev_hash": r.prev_hash, "hash": r.hash}
                   for r in conn.execute(select(e).where(
                       e.c.operation_id == row.id, e.c.org_id == actor.org_id).order_by(e.c.seq))]
        rejected = sorted({r.reason for r in conn.execute(select(q.c.reason).where(
            q.c.operation_id == row.id, q.c.org_id == actor.org_id))})
        operation = {k: getattr(row, k) for k in ("id", "reference", "amount_minor", "currency", "created_at")}
        return operation, records, rejected, Sources(self._entries(conn, actor.org_id))

    def _view(self, operation, records, rejected, sources):
        try:
            outcome = evidence.derive(operation, records, sources, rejected)
        except (EvidenceError, KeyError, TypeError) as exc:
            outcome = {"status": "conflicting", "evidence_level": None, "policy": evidence.POLICY,
                       "reasons": [f"stored evidence failed verification: {exc}"],
                       "next_step": "Stop. Investigate possible tampering."}
        return {**operation, "outcome": outcome}

    def get_operation(self, actor, operation_id):
        actor.need("read")
        o = db.operations
        with self.engine.connect() as conn:
            row = conn.execute(select(o).where(o.c.id == operation_id, o.c.org_id == actor.org_id)).first()
            if not row:
                raise Problem(404, "not found")
            operation, records, rejected, sources = self._load(conn, actor, row)
        return {**self._view(operation, records, rejected, sources), "records": records}

    def list_operations(self, actor, limit=50, offset=0):
        actor.need("read")
        o = db.operations
        with self.engine.connect() as conn:
            rows = conn.execute(select(o).where(o.c.org_id == actor.org_id)
                                .order_by(o.c.created_at.desc(), o.c.id)
                                .limit(min(max(limit, 1), 200)).offset(max(offset, 0))).all()
            return [self._view(*self._load(conn, actor, row)) for row in rows]

    def export(self, actor, operation_id):
        actor.need("export")
        o = db.operations
        with self.engine.begin() as conn:
            row = conn.execute(select(o).where(o.c.id == operation_id, o.c.org_id == actor.org_id)).first()
            if not row:
                raise Problem(404, "not found")
            operation, records, rejected, sources = self._load(conn, actor, row)
            try:
                bundle = evidence.build_bundle(operation, records, sources, rejected, self.key)
            except EvidenceError:
                raise Problem(409, "stored evidence failed verification; export refused")
            _log(conn, actor.org_id, actor.name, "proof.export", operation_id)
        return bundle

    def audit_log(self, actor, limit=100):
        actor.need("audit")
        a = db.audit
        with self.engine.connect() as conn:
            rows = conn.execute(select(a).where(a.c.org_id == actor.org_id)
                                .order_by(a.c.at.desc()).limit(min(max(limit, 1), 500)))
            return [{k: getattr(r, k) for k in ("actor", "action", "target", "at")} for r in rows]
