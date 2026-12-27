"""Hash-chained event records, outcome derivation and proof bundles. No I/O."""

from __future__ import annotations

import base64
import binascii
import hashlib
import time
import uuid
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from assurance.outcome import NEXT_STEPS, Sources, resolve
from experiments.settlement_evidence.core import EvidenceError, canonical_json

RECORD_DOMAIN = b"SHADOWCHAIN:OPERATION_RECORD:V1\x00"
BUNDLE_DOMAIN = b"SHADOWCHAIN:OPERATION_BUNDLE:V1\x00"
ZERO_HASH = "0" * 64
POLICY = "policy-v1"
RECORD_FIELDS = {"seq", "received_at", "receipt", "prev_hash", "hash"}


def record_hash(reference: str, record: dict[str, Any]) -> str:
    body = {k: record[k] for k in ("seq", "received_at", "receipt", "prev_hash")}
    return hashlib.sha256(RECORD_DOMAIN + canonical_json({"reference": reference, **body})).hexdigest()


def check_chain(reference: str, records: list[dict[str, Any]]) -> None:
    previous = ZERO_HASH
    for number, record in enumerate(records, start=1):
        if set(record) != RECORD_FIELDS or record["seq"] != number or record["prev_hash"] != previous:
            raise EvidenceError(f"evidence chain broken at record {number}")
        if record_hash(reference, record) != record["hash"]:
            raise EvidenceError(f"record {number} was altered")
        previous = record["hash"]


def _conflict(outcome: dict[str, Any], reason: str) -> None:
    outcome.update(status="conflicting", next_step=NEXT_STEPS["conflicting"])
    outcome["reasons"].append(reason)


def derive(operation: dict[str, Any], records: list[dict[str, Any]], sources: Sources,
           rejected: list[str]) -> dict[str, Any]:
    """Derive the outcome of one operation. Source claims are never modified."""
    reference = operation["reference"]
    check_chain(reference, records)
    receipts = [r["receipt"] for r in records]
    outcome = resolve(reference, receipts, sources)
    expected = (operation["amount_minor"], operation["currency"])
    if any((r["payload"]["amount_minor"], r["payload"]["currency"]) != expected for r in receipts):
        _conflict(outcome, "evidence does not match the requested amount or currency")
    for reason in rejected:
        _conflict(outcome, reason)
    outcome["policy"] = POLICY
    return outcome


def build_bundle(operation: dict[str, Any], records: list[dict[str, Any]], sources: Sources,
                 rejected: list[str], key: Ed25519PrivateKey) -> dict[str, Any]:
    body = {
        "version": 1,
        "bundle_id": uuid.uuid4().hex,
        "exported_at": int(time.time()),
        "operation": {k: operation[k] for k in ("reference", "amount_minor", "currency")},
        "records": records,
        "rejected": rejected,
        "outcome": derive(operation, records, sources, rejected),
    }
    signature = key.sign(BUNDLE_DOMAIN + canonical_json(body))
    return {**body, "signature": base64.b64encode(signature).decode()}


def verify_bundle(bundle: Any, sources: Sources, assembler_public_key: bytes) -> dict[str, Any]:
    fields = {"version", "bundle_id", "exported_at", "operation", "records", "rejected", "outcome", "signature"}
    try:
        if set(bundle) != fields or bundle["version"] != 1:
            raise EvidenceError("unsupported bundle")
        body = {k: v for k, v in bundle.items() if k != "signature"}
        Ed25519PublicKey.from_public_bytes(assembler_public_key).verify(
            base64.b64decode(bundle["signature"], validate=True), BUNDLE_DOMAIN + canonical_json(body))
        outcome = derive(bundle["operation"], bundle["records"], sources, bundle["rejected"])
    except InvalidSignature as exc:
        raise EvidenceError("invalid bundle signature") from exc
    except (KeyError, TypeError, AttributeError, binascii.Error) as exc:
        raise EvidenceError("malformed bundle") from exc
    if outcome != bundle["outcome"]:
        raise EvidenceError("stated outcome does not follow from the evidence")
    return outcome
