"""Provider-neutral adapters and webhook authentication.

An adapter turns a source's own format into normalized events. None of these
is a real bank or payment-provider integration.
"""

from __future__ import annotations

import csv
import hashlib
import hmac
import io
import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from experiments.settlement_evidence.core import EvidenceError

TOLERANCE_SECONDS = 300
MAX_ROWS = 500
CSV_COLUMNS = ["event_id", "reference", "status", "amount_minor", "currency", "occurred_at"]
SYNTHETIC_PSP_STATUS = {"AUTHORIZED": "authorised", "QUEUED": "submitted", "ACKNOWLEDGED": "accepted",
                        "PAID_OUT": "settled", "DECLINED": "failed", "RETURNED": "reversed"}


def _event(event_id, reference, status, amount, currency, occurred_at):
    return {"schema_version": 1, "provider_event_id": event_id, "payment_reference": reference,
            "event_type": f"payment.{status}", "amount_minor": amount, "currency": currency,
            "occurred_at": occurred_at, "source_sequence": 0, "transaction_reference": None}


def _generic(data: dict) -> dict:
    return _event(data["event_id"], data["reference"], data["status"], data["amount_minor"],
                  data["currency"], data["occurred_at"])


def _synthetic_psp(data: dict) -> dict:
    return _event(data["id"], data["merchant_ref"], SYNTHETIC_PSP_STATUS[data["state"]],
                  data["value"]["minor"], data["value"]["ccy"], data["time"])


ADAPTERS = {"generic": _generic, "synthetic-psp": _synthetic_psp}


def normalize(adapter: str, body: bytes) -> dict:
    try:
        return ADAPTERS[adapter](json.loads(body))
    except (KeyError, TypeError, ValueError, RecursionError) as exc:
        raise EvidenceError(f"payload does not fit the {adapter} adapter") from exc


def parse_csv(content: bytes) -> list[dict]:
    """Return rows as generic payloads. The whole file is rejected if its shape is wrong."""
    try:
        reader = csv.DictReader(io.StringIO(content.decode("utf-8-sig")), strict=True)
        if reader.fieldnames != CSV_COLUMNS:
            raise EvidenceError("expected columns: " + ",".join(CSV_COLUMNS))
        rows = list(reader)
    except (UnicodeDecodeError, csv.Error) as exc:
        raise EvidenceError("file is not valid UTF-8 CSV") from exc
    if not 0 < len(rows) <= MAX_ROWS or any(None in r or None in r.values() for r in rows):
        raise EvidenceError(f"expected 1-{MAX_ROWS} complete rows")
    for row in rows:
        amount = row["amount_minor"]
        if not (amount.isascii() and amount.isdigit() and len(amount) <= 18):
            raise EvidenceError("amount_minor must be a whole number")
        row["amount_minor"] = int(amount)
    return rows


def derive_secret(master: bytes, purpose: str, connector_id: str, version: int) -> bytes:
    return hmac.new(master, f"{purpose}:{connector_id}:{version}".encode(), hashlib.sha256).digest()


def attestation_key(master: bytes, connector_id: str) -> Ed25519PrivateKey:
    """ShadowChain's own signature over HMAC/CSV evidence. It proves what ShadowChain
    recorded, NOT that the source signed anything."""
    return Ed25519PrivateKey.from_private_bytes(derive_secret(master, "attest", connector_id, 0))


def check_hmac(secret: bytes, timestamp: str, body: bytes, signature: str, now: float) -> bool:
    if not (timestamp.isascii() and timestamp.isdigit() and len(timestamp) < 12):
        return False
    expected = hmac.new(secret, timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected.encode(), signature.encode()) and \
        abs(now - int(timestamp)) <= TOLERANCE_SECONDS
