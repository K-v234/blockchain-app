"""Deterministic outcome resolution and portable proof bundles (observe-only).

Builds on the signed-receipt experiment. Source roles and operators come from
the verifier's own trust configuration, never from a receipt or a bundle.
"""

from __future__ import annotations

import base64
import binascii
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from experiments.settlement_evidence.core import EvidenceError, TrustRegistry, canonical_json

BUNDLE_DOMAIN = b"SHADOWCHAIN:PROOF_BUNDLE:V1\x00"
ROLES = {"provider", "bank"}

NEXT_STEPS = {
    "confirmed": "No action. Keep the proof bundle.",
    "pending": "Do not retry. Obtain the bank or settlement record.",
    "failed": "Confirm with the bank that no funds moved before any retry.",
    "reversed": "Reconcile the returned funds before any new payout.",
    "unknown": "Do not retry. Query the provider using the original reference.",
    "conflicting": "Do not retry or reverse. Escalate to manual investigation.",
}


class Sources:
    """Trusted signing keys plus each source's role and operator."""

    def __init__(self, entries: list[dict[str, str]]) -> None:
        self.registry = TrustRegistry()
        self.info: dict[tuple[str, str], tuple[str, str]] = {}
        self.by_provider: dict[str, tuple[str, str]] = {}
        for entry in entries:
            if entry["role"] not in ROLES or not entry["operator"]:
                raise EvidenceError("each source needs a valid role and operator")
            provider, identity = entry["provider_id"], (entry["role"], entry["operator"])
            if self.by_provider.setdefault(provider, identity) != identity:
                raise EvidenceError("one source cannot have two roles or operators")
            self.registry.register(provider, entry["key_id"], bytes.fromhex(entry["public_key"]))


def resolve(payment_reference: str, receipts: list[dict[str, Any]], sources: Sources) -> dict[str, Any]:
    """Resolve one payment from signed receipts. Order of receipts is irrelevant."""
    events: dict[tuple[str, str], dict[str, Any]] = {}
    for receipt in receipts:
        event = sources.registry.verify_receipt(receipt)
        if event["payment_reference"] != payment_reference:
            raise EvidenceError("receipt belongs to a different payment")
        identity = (event["provider_id"], event["provider_event_id"])
        if events.setdefault(identity, event) != event:
            raise EvidenceError("same provider event id with different contents")

    claims: dict[str, list[tuple[str, str]]] = {}
    for event in events.values():
        kind = event["event_type"].split(".")[1]
        claims.setdefault(kind, []).append(sources.by_provider[event["provider_id"]])

    reasons: list[str] = []
    money = {(e["amount_minor"], e["currency"]) for e in events.values()}
    support: list[tuple[str, str]] = []
    if not events:
        status = "unknown"
        reasons.append("no evidence")
    elif len(money) > 1:
        status = "conflicting"
        reasons.append("sources disagree on amount or currency")
    elif "failed" in claims and ("settled" in claims or "reversed" in claims):
        status = "conflicting"
        reasons.append("failure claimed alongside settlement or reversal")
    elif "reversed" in claims:
        status, support = "reversed", claims["reversed"]
        reasons.append("a source reports a reversal")
    elif "failed" in claims:
        status, support = "failed", claims["failed"]
        reasons.append("a source reports failure and none reports settlement")
    elif any(role == "bank" for role, _ in claims.get("settled", [])):
        status, support = "confirmed", claims["settled"]
        reasons.append("a bank source reports settlement")
    else:
        status = "pending"
        support = claims.get("settled", [])
        reasons.append("no bank source reports settlement")

    # E2 needs two distinct operators behind the same claim. E3 is not implemented.
    operators = {operator for _, operator in support}
    level = None if not events else ("E2" if len(operators) >= 2 else "E1")
    return {
        "payment_reference": payment_reference,
        "status": status,
        "evidence_level": level,
        "reasons": reasons,
        "next_step": NEXT_STEPS[status],
        "event_count": len(events),
    }


def build_bundle(payment_reference: str, receipts: list[dict[str, Any]], sources: Sources,
                 assembler_key: Ed25519PrivateKey) -> dict[str, Any]:
    body = {
        "version": 1,
        "outcome": resolve(payment_reference, receipts, sources),
        "receipts": receipts,
    }
    signature = assembler_key.sign(BUNDLE_DOMAIN + canonical_json(body))
    return {**body, "assembler_signature": base64.b64encode(signature).decode("ascii")}


def verify_bundle(bundle: dict[str, Any], sources: Sources, assembler_public_key: bytes) -> dict[str, Any]:
    """Check the assembler and source signatures, then recompute the outcome."""
    if not isinstance(bundle, dict) or set(bundle) != {"version", "outcome", "receipts", "assembler_signature"}:
        raise EvidenceError("bundle fields do not match the schema")
    if bundle["version"] != 1:
        raise EvidenceError("unsupported bundle version")
    body = {key: bundle[key] for key in ("version", "outcome", "receipts")}
    try:
        signature = base64.b64decode(bundle["assembler_signature"], validate=True)
        Ed25519PublicKey.from_public_bytes(assembler_public_key).verify(
            signature, BUNDLE_DOMAIN + canonical_json(body))
    except (binascii.Error, TypeError, ValueError, InvalidSignature) as exc:
        raise EvidenceError("invalid assembler signature") from exc
    outcome = resolve(body["outcome"]["payment_reference"], body["receipts"], sources)
    if outcome != body["outcome"]:
        raise EvidenceError("stated outcome does not follow from the receipts")
    return outcome
