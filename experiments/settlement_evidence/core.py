"""Minimal signed-receipt and tamper-evident evidence-log prototype.

This module records provider assertions. It does not prove that a payment
actually settled, operate a blockchain, or provide distributed consensus.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

RECEIPT_DOMAIN = b"SHADOWCHAIN:SETTLEMENT_RECEIPT:V1\x00"
LOG_DOMAIN = b"SHADOWCHAIN:EVIDENCE_LOG_RECORD:V1\x00"
ZERO_HASH = "0" * 64
MAX_AMOUNT_MINOR = (2**63) - 1
EVENT_TYPES = {
    "payment.initiated",
    "payment.authorised",
    "payment.accepted",
    "payment.submitted",
    "payment.settled",
    "payment.failed",
    "payment.reversed",
}
TERMINAL_OUTCOMES = {
    "payment.settled": "settled",
    "payment.failed": "failed",
    "payment.reversed": "reversed",
}
EVENT_FIELDS = {
    "schema_version",
    "provider_id",
    "provider_event_id",
    "payment_reference",
    "event_type",
    "amount_minor",
    "currency",
    "occurred_at",
    "source_sequence",
    "transaction_reference",
}


class EvidenceError(ValueError):
    """Raised when an event, signature, or evidence log is invalid."""


def canonical_json(value: Any) -> bytes:
    """Return the one canonical JSON representation used for signing/hashing."""
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise EvidenceError(f"value is not canonical-JSON serialisable: {exc}") from exc


def _sha256(domain: bytes, value: Any) -> str:
    return hashlib.sha256(domain + canonical_json(value)).hexdigest()


def _require_text(value: Any, field: str, max_length: int = 128) -> str:
    if not isinstance(value, str) or not value or len(value) > max_length:
        raise EvidenceError(f"{field} must be a non-empty string of at most {max_length} characters")
    if value.strip() != value:
        raise EvidenceError(f"{field} must not contain leading or trailing whitespace")
    return value


def validate_event(payload: dict[str, Any]) -> dict[str, Any]:
    """Validate and return a detached copy of a normalized provider event."""
    if not isinstance(payload, dict):
        raise EvidenceError("event payload must be an object")
    if set(payload) != EVENT_FIELDS:
        missing = sorted(EVENT_FIELDS - set(payload))
        extra = sorted(set(payload) - EVENT_FIELDS)
        raise EvidenceError(f"event fields mismatch (missing={missing}, extra={extra})")

    if type(payload["schema_version"]) is not int or payload["schema_version"] != 1:
        raise EvidenceError("schema_version must be integer 1")

    provider_id = _require_text(payload["provider_id"], "provider_id", 64)
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]*", provider_id):
        raise EvidenceError("provider_id must use lowercase letters, digits, dot, underscore or hyphen")

    _require_text(payload["provider_event_id"], "provider_event_id")
    _require_text(payload["payment_reference"], "payment_reference")

    if not isinstance(payload["event_type"], str) or payload["event_type"] not in EVENT_TYPES:
        raise EvidenceError(f"event_type must be one of: {', '.join(sorted(EVENT_TYPES))}")

    amount = payload["amount_minor"]
    if type(amount) is not int or not 1 <= amount <= MAX_AMOUNT_MINOR:
        raise EvidenceError(f"amount_minor must be an integer between 1 and {MAX_AMOUNT_MINOR}")

    currency = payload["currency"]
    if not isinstance(currency, str) or not re.fullmatch(r"[A-Z]{3}", currency):
        raise EvidenceError("currency must be a three-letter uppercase code")

    occurred_at = payload["occurred_at"]
    if not isinstance(occurred_at, str):
        raise EvidenceError("occurred_at must be an ISO-8601 timestamp with a timezone")
    try:
        parsed_time = datetime.fromisoformat(occurred_at.replace("Z", "+00:00"))
    except ValueError as exc:
        raise EvidenceError("occurred_at must be a valid ISO-8601 timestamp") from exc
    if parsed_time.tzinfo is None or parsed_time.utcoffset() is None:
        raise EvidenceError("occurred_at must include an explicit timezone")

    sequence = payload["source_sequence"]
    if type(sequence) is not int or sequence < 0:
        raise EvidenceError("source_sequence must be a non-negative integer")

    tx_ref = payload["transaction_reference"]
    if tx_ref is not None:
        _require_text(tx_ref, "transaction_reference")

    return dict(payload)


def _receipt_message(key_id: str, payload: dict[str, Any]) -> bytes:
    return RECEIPT_DOMAIN + canonical_json({"key_id": key_id, "payload": payload})


@dataclass
class ProviderSimulator:
    """Test provider that signs normalized events with an ephemeral Ed25519 key."""

    provider_id: str
    key_id: str
    private_key: Ed25519PrivateKey

    @classmethod
    def create(cls, provider_id: str, key_id: str = "demo-ed25519-v1") -> "ProviderSimulator":
        _require_text(provider_id, "provider_id", 64)
        _require_text(key_id, "key_id", 64)
        return cls(provider_id, key_id, Ed25519PrivateKey.generate())

    @property
    def public_key_bytes(self) -> bytes:
        return self.private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def sign_event(self, event: dict[str, Any]) -> dict[str, Any]:
        payload = validate_event(event)
        if payload["provider_id"] != self.provider_id:
            raise EvidenceError("event provider_id does not match the signing provider")
        signature = self.private_key.sign(_receipt_message(self.key_id, payload))
        return {
            "key_id": self.key_id,
            "payload": payload,
            "signature": base64.b64encode(signature).decode("ascii"),
        }


class TrustRegistry:
    """Out-of-band allow-list of provider signing keys.

    Public keys embedded in receipts are deliberately not trusted. The caller
    must register a key through a separately trusted configuration path.
    """

    def __init__(self) -> None:
        self._keys: dict[tuple[str, str], bytes] = {}

    def register(self, provider_id: str, key_id: str, public_key_bytes: bytes) -> None:
        provider_id = _require_text(provider_id, "provider_id", 64)
        key_id = _require_text(key_id, "key_id", 64)
        if not isinstance(public_key_bytes, bytes) or len(public_key_bytes) != 32:
            raise EvidenceError("Ed25519 public key must be exactly 32 bytes")
        key = (provider_id, key_id)
        if key in self._keys:
            raise EvidenceError(f"key is already registered: {provider_id}/{key_id}")
        self._keys[key] = public_key_bytes

    def verify_receipt(self, receipt: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(receipt, dict) or set(receipt) != {"key_id", "payload", "signature"}:
            raise EvidenceError("receipt envelope must contain exactly key_id, payload and signature")
        key_id = _require_text(receipt["key_id"], "key_id", 64)
        payload = validate_event(receipt["payload"])
        public_bytes = self._keys.get((payload["provider_id"], key_id))
        if public_bytes is None:
            raise EvidenceError("untrusted provider signing key")
        signature_text = receipt["signature"]
        if not isinstance(signature_text, str):
            raise EvidenceError("signature must be base64 text")
        try:
            signature = base64.b64decode(signature_text, validate=True)
            Ed25519PublicKey.from_public_bytes(public_bytes).verify(
                signature, _receipt_message(key_id, payload)
            )
        except (binascii.Error, ValueError, InvalidSignature) as exc:
            raise EvidenceError("invalid provider signature") from exc
        return payload


@dataclass(frozen=True)
class VerificationReport:
    valid: bool
    entries: int
    head_hash: str
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "entries": self.entries,
            "head_hash": self.head_hash,
            "errors": list(self.errors),
        }


class EvidenceLedger:
    """Single-writer JSONL evidence log with a verifiable hash-linked history."""

    def __init__(self, path: str | Path, trust_registry: TrustRegistry) -> None:
        self.path = Path(path)
        self.trust_registry = trust_registry

    def _read_lines(self) -> list[str]:
        if not self.path.exists():
            return []
        try:
            return self.path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            raise EvidenceError(f"cannot read evidence log: {exc}") from exc

    def verify(self) -> VerificationReport:
        errors: list[str] = []
        previous_hash = ZERO_HASH
        seen_events: set[tuple[str, str]] = set()
        count = 0

        for line_number, line in enumerate(self._read_lines(), start=1):
            if not line.strip():
                errors.append(f"line {line_number}: blank lines are not permitted")
                continue
            try:
                record = json.loads(line)
                expected_fields = {
                    "sequence", "previous_hash", "receipt", "recorded_at", "record_hash"
                }
                if not isinstance(record, dict) or set(record) != expected_fields:
                    raise EvidenceError("record fields do not match the schema")
                sequence = record["sequence"]
                if type(sequence) is not int or sequence != count + 1:
                    raise EvidenceError("record sequence is not contiguous")
                if record["previous_hash"] != previous_hash:
                    raise EvidenceError("previous_hash does not match the preceding record")
                recorded_at = record["recorded_at"]
                if not isinstance(recorded_at, str):
                    raise EvidenceError("recorded_at must be text")
                try:
                    parsed_recorded_at = datetime.fromisoformat(recorded_at.replace("Z", "+00:00"))
                except ValueError as exc:
                    raise EvidenceError("recorded_at must be a valid ISO-8601 timestamp") from exc
                if parsed_recorded_at.tzinfo is None or parsed_recorded_at.utcoffset() is None:
                    raise EvidenceError("recorded_at must include a timezone")

                body = {
                    "sequence": sequence,
                    "previous_hash": record["previous_hash"],
                    "receipt": record["receipt"],
                    "recorded_at": recorded_at,
                }
                calculated_hash = _sha256(LOG_DOMAIN, body)
                if record["record_hash"] != calculated_hash:
                    raise EvidenceError("record_hash does not match record contents")

                payload = self.trust_registry.verify_receipt(record["receipt"])
                identity = (payload["provider_id"], payload["provider_event_id"])
                if identity in seen_events:
                    raise EvidenceError("duplicate provider event in evidence history")
                seen_events.add(identity)
                previous_hash = calculated_hash
                count += 1
            except (json.JSONDecodeError, EvidenceError, TypeError, KeyError) as exc:
                errors.append(f"line {line_number}: {exc}")
                # Do not advance the trusted head from an invalid record.

        return VerificationReport(
            valid=not errors,
            entries=count,
            head_hash=previous_hash,
            errors=tuple(errors),
        )

    def append(self, receipt: dict[str, Any]) -> dict[str, Any]:
        current = self.verify()
        if not current.valid:
            raise EvidenceError("refusing to append to an invalid evidence log: " + "; ".join(current.errors))

        payload = self.trust_registry.verify_receipt(receipt)
        existing = self._read_lines()
        for line in existing:
            record = json.loads(line)
            prior = record["receipt"]["payload"]
            if (prior["provider_id"], prior["provider_event_id"]) == (
                payload["provider_id"], payload["provider_event_id"]
            ):
                raise EvidenceError("replayed provider event")

        body = {
            "sequence": current.entries + 1,
            "previous_hash": current.head_hash,
            "receipt": receipt,
            "recorded_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
        record = {**body, "record_hash": _sha256(LOG_DOMAIN, body)}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with self.path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False))
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
        except OSError as exc:
            raise EvidenceError(f"cannot append evidence record: {exc}") from exc
        return record

    def records(self) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        for line in self._read_lines():
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise EvidenceError(f"malformed evidence log: {exc}") from exc
        return records


def reconcile_payment(ledger: EvidenceLedger, payment_reference: str) -> dict[str, Any]:
    """Compare signed provider assertions without inventing settlement finality."""
    payment_reference = _require_text(payment_reference, "payment_reference")
    verification = ledger.verify()
    if not verification.valid:
        raise EvidenceError("cannot reconcile an invalid evidence log")

    claims: list[dict[str, Any]] = []
    for record in ledger.records():
        payload = record["receipt"]["payload"]
        if payload["payment_reference"] != payment_reference:
            continue
        claims.append({
            "provider_id": payload["provider_id"],
            "provider_event_id": payload["provider_event_id"],
            "event_type": payload["event_type"],
            "amount_minor": payload["amount_minor"],
            "currency": payload["currency"],
            "occurred_at": payload["occurred_at"],
            "transaction_reference": payload["transaction_reference"],
            "evidence_hash": record["record_hash"],
            "signature_verified": True,
        })

    if not claims:
        status = "no_evidence"
    else:
        amounts = {claim["amount_minor"] for claim in claims}
        currencies = {claim["currency"] for claim in claims}
        provider_ids = {claim["provider_id"] for claim in claims}
        terminal_by_provider: dict[str, set[str]] = {}
        for claim in claims:
            outcome = TERMINAL_OUTCOMES.get(claim["event_type"])
            if outcome:
                terminal_by_provider.setdefault(claim["provider_id"], set()).add(outcome)

        terminal_outcomes = {outcome for values in terminal_by_provider.values() for outcome in values}
        terminal_providers = {
            provider for provider, values in terminal_by_provider.items() if values
        }

        if len(amounts) > 1:
            status = "amount_mismatch"
        elif len(currencies) > 1:
            status = "currency_mismatch"
        elif len(terminal_outcomes) > 1:
            status = "conflicting_terminal_claims"
        elif len(provider_ids) >= 2 and len(terminal_providers) >= 2 and len(terminal_outcomes) == 1:
            status = "multi_provider_agreement"
        else:
            status = "correlated_but_unconfirmed"

    return {
        "payment_reference": payment_reference,
        "status": status,
        "provider_count": len({claim["provider_id"] for claim in claims}),
        "claim_count": len(claims),
        "claims": claims,
        "evidence_log_valid": verification.valid,
        "warning": (
            "Provider signatures prove which registered key made each assertion. "
            "They do not prove that funds moved, that a provider's source data is true, "
            "or that an underlying blockchain reached protocol finality."
        ),
    }
