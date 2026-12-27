"""Observe-only ingestion API over SQLite.

Run: ASSURANCE_TRUST=trust.json ASSURANCE_TOKEN=... ASSURANCE_KEY=<64 hex> \
     uvicorn --factory assurance.api:from_env

Events are authenticated by the source's signature. Reads need a bearer token.
Single tenant: every token holder sees every payment.
"""

import hmac
import json
import os
import sqlite3
from contextlib import closing

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Depends, FastAPI, Header, HTTPException, Request

from experiments.settlement_evidence.core import EvidenceError, canonical_json

from .outcome import Sources, build_bundle, resolve

MAX_BODY = 16_384
UNRESOLVED = {"pending", "unknown", "conflicting"}


def create_app(db_path: str, sources: Sources, token: str, key: Ed25519PrivateKey) -> FastAPI:
    if len(token) < 16:
        raise ValueError("token must be at least 16 characters")

    def connect():
        return sqlite3.connect(db_path)

    with closing(connect()) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS events (provider TEXT, event_id TEXT, "
                   "payment TEXT, receipt TEXT, PRIMARY KEY (provider, event_id))")
        # A source that changes an event under the same id is evidence too.
        db.execute("CREATE TABLE IF NOT EXISTS rejected (payment TEXT, receipt TEXT UNIQUE)")

    def authorised(authorization: str = Header(default="")) -> None:
        if not hmac.compare_digest(authorization.encode(), f"Bearer {token}".encode()):
            raise HTTPException(401, "missing or wrong token")

    def receipts(db, payment):
        rows = db.execute("SELECT receipt FROM events WHERE payment = ? ORDER BY rowid", (payment,))
        return [json.loads(row[0]) for row in rows]

    def outcome(db, payment):
        result = resolve(payment, receipts(db, payment), sources)
        if db.execute("SELECT 1 FROM rejected WHERE payment = ?", (payment,)).fetchone():
            result.update(status="conflicting",
                          next_step="Do not retry or reverse. A source changed an earlier event.")
            result["reasons"].append("a source changed an event it had already sent")
        return result

    app = FastAPI(title="ShadowChain Outcome Assurance", docs_url=None, redoc_url=None, openapi_url=None)

    @app.post("/events")
    async def ingest(request: Request):
        raw = bytearray()
        async for chunk in request.stream():
            raw.extend(chunk)
            if len(raw) > MAX_BODY:
                raise HTTPException(413, "receipt too large")
        try:
            receipt = json.loads(raw)
            event = sources.registry.verify_receipt(receipt)
            text = canonical_json(receipt).decode()
        except (ValueError, TypeError, RecursionError):
            raise HTTPException(400, "invalid or untrusted receipt")
        identity = (event["provider_id"], event["provider_event_id"])
        payment = event["payment_reference"]
        with closing(connect()) as db, db:
            added = db.execute("INSERT OR IGNORE INTO events VALUES (?, ?, ?, ?)",
                               (*identity, payment, text)).rowcount
            if not added:
                stored = db.execute("SELECT receipt FROM events WHERE provider = ? AND event_id = ?",
                                    identity).fetchone()[0]
                if json.loads(stored)["payload"] != event:
                    original = json.loads(stored)["payload"]["payment_reference"]
                    for ref in {original, payment}:
                        db.execute("INSERT OR IGNORE INTO rejected VALUES (?, ?)",
                                   (ref, text if ref == payment else text + " "))
                    db.commit()
                    raise HTTPException(409, "event id reused with different contents")
        return {"accepted": bool(added), "payment_reference": payment}

    @app.get("/payments/{payment:path}/outcome", dependencies=[Depends(authorised)])
    def get_outcome(payment: str):
        with closing(connect()) as db:
            try:
                return outcome(db, payment)
            except EvidenceError as exc:
                raise HTTPException(400, str(exc))

    @app.get("/payments/{payment:path}/bundle", dependencies=[Depends(authorised)])
    def get_bundle(payment: str):
        with closing(connect()) as db:
            if db.execute("SELECT 1 FROM rejected WHERE payment = ?", (payment,)).fetchone():
                raise HTTPException(409, "payment has a changed event; investigate before exporting")
            found = receipts(db, payment)
        if not found:
            raise HTTPException(404, "no evidence for this payment")
        return build_bundle(payment, found, sources, key)

    @app.get("/exceptions", dependencies=[Depends(authorised)])
    def exceptions():
        with closing(connect()) as db:
            payments = db.execute("SELECT payment FROM events UNION SELECT payment FROM rejected").fetchall()
            results = [outcome(db, row[0]) for row in payments]
        return [r for r in results if r["status"] in UNRESOLVED]

    return app


def from_env() -> FastAPI:
    with open(os.environ["ASSURANCE_TRUST"], encoding="utf-8") as f:
        trust = json.load(f)
    return create_app(
        os.environ.get("ASSURANCE_DB", "assurance.db"),
        Sources(trust["sources"]),
        os.environ["ASSURANCE_TOKEN"],
        Ed25519PrivateKey.from_private_bytes(bytes.fromhex(os.environ["ASSURANCE_KEY"])),
    )
