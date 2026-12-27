"""Hash-chained records, outcome derivation and proof bundles. No I/O."""

from __future__ import annotations

import hashlib
import time
import uuid
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from assurance.outcome import NEXT_STEPS, Sources, resolve
from experiments.settlement_evidence.core import EvidenceError, canonical_json

from . import checkpoints as cp

RECORD_DOMAIN = b"SHADOWCHAIN:OPERATION_RECORD:V1\x00"
BUNDLE_DOMAIN = b"SHADOWCHAIN:OPERATION_BUNDLE:V1\x00"
ZERO_HASH = "0" * 64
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


def derive(operation: dict[str, Any], records: list[dict[str, Any]], trust: list[dict[str, Any]],
           rejected: list[str], policy: int) -> dict[str, Any]:
    """Derive one outcome. `trust` entries: provider_id, key_id, public_key, role, operator,
    authentication (ed25519 | hmac | csv) and optional compromised."""
    reference = operation["reference"]
    check_chain(reference, records)
    sources = Sources(trust)
    info = {(t["provider_id"], t["key_id"]): t for t in trust}
    receipts = [r["receipt"] for r in records]
    for receipt in receipts:
        sources.registry.verify_receipt(receipt)
    entry = {id(r): info[(r["payload"]["provider_id"], r["key_id"])] for r in receipts}
    # Uploaded files are unauthenticated (E0): shown, but they cannot establish an outcome.
    trusted = [r for r in receipts if entry[id(r)]["authentication"] != "csv"]
    outcome = resolve(reference, trusted, sources)
    if len(trusted) < len(receipts):
        outcome["reasons"].append("unverified uploaded evidence is present and cannot confirm an outcome")
        outcome["event_count"] = len(receipts)
        if not trusted:
            outcome["evidence_level"] = "E0"
    expected = (operation["amount_minor"], operation["currency"])
    if any((r["payload"]["amount_minor"], r["payload"]["currency"]) != expected for r in receipts):
        _conflict(outcome, "evidence does not match the requested amount or currency")
    if any(entry[id(r)].get("compromised") for r in receipts):
        _conflict(outcome, "evidence was signed with a key marked compromised")
    for reason in rejected:
        _conflict(outcome, reason)
    outcome["policy"] = f"policy-v{policy}"
    return outcome


def build_bundle(operation, records, trust, rejected, policy, key: Ed25519PrivateKey,
                 anchor: dict | None = None) -> dict[str, Any]:
    """anchor: {"checkpoint", "attestation" | None, "proofs": {record_hash: {index, path}}}"""
    body = {
        "version": 2,
        "bundle_id": uuid.uuid4().hex,
        "exported_at": int(time.time()),
        "operation": {k: operation[k] for k in ("reference", "amount_minor", "currency")},
        "records": records,
        "rejected": rejected,
        "policy": policy,
        "anchor": anchor,
        "outcome": derive(operation, records, trust, rejected, policy),
        "public_key": cp.public_hex(key),
    }
    return cp.sign(key, BUNDLE_DOMAIN, body)


def verify_bundle(bundle: Any, trust: dict[str, Any], witness_state: dict | None = None) -> dict[str, Any]:
    """Verify with trust material obtained separately from the bundle.

    Returns the outcome plus `integrity`: what was actually established.
    """
    fields = {"version", "bundle_id", "exported_at", "operation", "records", "rejected", "policy",
              "anchor", "outcome", "public_key", "signature"}
    try:
        if set(bundle) != fields or bundle["version"] != 2:
            raise EvidenceError("unsupported bundle")
        operators = set(trust["assembler_keys"])  # revoked keys are left out of this list
        witnesses = set(trust.get("witness_keys", []))
        cp.check_signature(bundle, BUNDLE_DOMAIN, operators, "public_key")
        records, reference = bundle["records"], bundle["operation"]["reference"]
        outcome = derive(bundle["operation"], records, trust["sources"], bundle["rejected"], bundle["policy"])
        if outcome != bundle["outcome"]:
            raise EvidenceError("stated outcome does not follow from the evidence")
        integrity = {"checkpointed_records": 0, "total_records": len(records), "witnessed": False,
                     "compared_with_witness_log": False}
        anchor, org_tag = bundle["anchor"], None
        if anchor:
            checkpoint = anchor["checkpoint"]
            cp.check_signature(checkpoint, cp.CHECKPOINT_DOMAIN, operators, "public_key")
            org_tag = cp.tag(checkpoint["org_id"], reference)
            for record in records:
                proof = anchor["proofs"].get(record["hash"])
                if proof:
                    found = cp.root_from_proof(cp.leaf({"tag": org_tag, "record_hash": record["hash"]}),
                                               proof["index"], checkpoint["size"], proof["path"])
                    if found.hex() != checkpoint["root"]:
                        raise EvidenceError("invalid Merkle proof")
                    integrity["checkpointed_records"] += 1
            attestation = anchor["attestation"]
            if attestation and witnesses:
                cp.check_signature(attestation, cp.WITNESS_DOMAIN, witnesses, "witness_key")
                if any(attestation[k] != checkpoint[k] for k in ("org_id", "size", "root")):
                    raise EvidenceError("witness attested a different checkpoint")
                integrity["witnessed"] = True
        if witness_state is not None:
            integrity.update(_compare(witness_state, trust, bundle, witnesses))
    except (KeyError, TypeError, AttributeError, ValueError, RecursionError) as exc:
        if isinstance(exc, EvidenceError):
            raise
        raise EvidenceError("malformed bundle or trust file") from exc
    return {**outcome, "integrity": integrity}


def _compare(state, trust, bundle, witnesses) -> dict:
    """The witness log must be authentic, and everything it saw for this operation must be present."""
    leaves, attestations = state["leaves"], state["attestations"]
    if not attestations:
        raise EvidenceError("witness log has no attestation")
    latest = attestations[-1]
    cp.check_signature(latest, cp.WITNESS_DOMAIN, witnesses, "witness_key")
    if latest["size"] != len(leaves) or cp.root([cp.leaf(x) for x in leaves]).hex() != latest["root"]:
        raise EvidenceError("witness log does not match its attestation")
    org_id, reference = latest["org_id"], bundle["operation"]["reference"]
    if bundle["anchor"] and bundle["anchor"]["checkpoint"]["org_id"] != org_id:
        raise EvidenceError("witness log belongs to a different organisation")
    wanted, conflicts = cp.tag(org_id, reference), cp.conflict_tag(org_id, reference)
    present = {r["hash"] for r in bundle["records"]}
    seen = [x for x in leaves if x["tag"] == wanted]
    if any(x["record_hash"] not in present for x in seen):
        raise EvidenceError("history was truncated or rewritten: a witnessed event is missing")
    if any(x["tag"] == conflicts for x in leaves) and not bundle["rejected"]:
        raise EvidenceError("a witnessed conflicting event was hidden")
    return {"compared_with_witness_log": True, "witnessed_events": len(seen)}
