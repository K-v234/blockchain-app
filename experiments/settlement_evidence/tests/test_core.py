from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from experiments.settlement_evidence.core import (
    EvidenceError,
    EvidenceLedger,
    ProviderSimulator,
    TrustRegistry,
    reconcile_payment,
)

PAYMENT = "payment-test-001"
TIME = "2026-12-23T01:00:00Z"


def event(provider: str, event_id: str, event_type: str = "payment.settled", amount: int = 125_000):
    return {
        "schema_version": 1,
        "provider_id": provider,
        "provider_event_id": event_id,
        "payment_reference": PAYMENT,
        "event_type": event_type,
        "amount_minor": amount,
        "currency": "INR",
        "occurred_at": TIME,
        "source_sequence": 1,
        "transaction_reference": f"ref-{provider}",
    }


class SettlementEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.psp = ProviderSimulator.create("test-psp", "psp-key-v1")
        self.bank = ProviderSimulator.create("test-bank", "bank-key-v1")
        self.trust = TrustRegistry()
        self.trust.register(self.psp.provider_id, self.psp.key_id, self.psp.public_key_bytes)
        self.trust.register(self.bank.provider_id, self.bank.key_id, self.bank.public_key_bytes)
        self.ledger = EvidenceLedger(Path(self.temp_dir.name) / "evidence.jsonl", self.trust)

    def test_valid_provider_receipts_are_appended_and_verified(self):
        self.ledger.append(self.psp.sign_event(event("test-psp", "psp-1")))
        self.ledger.append(self.bank.sign_event(event("test-bank", "bank-1")))
        report = self.ledger.verify()
        self.assertTrue(report.valid, report.errors)
        self.assertEqual(report.entries, 2)
        self.assertEqual(len(report.head_hash), 64)

    def test_tampered_signed_payload_is_rejected(self):
        receipt = self.psp.sign_event(event("test-psp", "psp-1"))
        receipt["payload"]["amount_minor"] = 1
        with self.assertRaisesRegex(EvidenceError, "invalid provider signature"):
            self.trust.verify_receipt(receipt)

    def test_unregistered_key_is_rejected(self):
        unknown = ProviderSimulator.create("unknown-provider", "unknown-key")
        receipt = unknown.sign_event(event("unknown-provider", "unknown-1"))
        with self.assertRaisesRegex(EvidenceError, "untrusted provider signing key"):
            self.trust.verify_receipt(receipt)

    def test_replayed_provider_event_is_rejected(self):
        receipt = self.psp.sign_event(event("test-psp", "psp-1"))
        self.ledger.append(receipt)
        with self.assertRaisesRegex(EvidenceError, "replayed provider event"):
            self.ledger.append(receipt)

    def test_hash_link_detects_record_tampering(self):
        self.ledger.append(self.psp.sign_event(event("test-psp", "psp-1")))
        lines = self.ledger.path.read_text(encoding="utf-8").splitlines()
        record = json.loads(lines[0])
        record["recorded_at"] = "2026-12-23T02:00:00Z"
        self.ledger.path.write_text(json.dumps(record) + "\n", encoding="utf-8")
        report = self.ledger.verify()
        self.assertFalse(report.valid)
        self.assertIn("record_hash does not match record contents", report.errors[0])

    def test_amount_mismatch_is_reported(self):
        self.ledger.append(self.psp.sign_event(event("test-psp", "psp-1", amount=125_000)))
        self.ledger.append(self.bank.sign_event(event("test-bank", "bank-1", amount=125_100)))
        result = reconcile_payment(self.ledger, PAYMENT)
        self.assertEqual(result["status"], "amount_mismatch")

    def test_currency_mismatch_is_reported(self):
        bank_event = event("test-bank", "bank-1")
        bank_event["currency"] = "USD"
        self.ledger.append(self.psp.sign_event(event("test-psp", "psp-1")))
        self.ledger.append(self.bank.sign_event(bank_event))
        result = reconcile_payment(self.ledger, PAYMENT)
        self.assertEqual(result["status"], "currency_mismatch")

    def test_conflicting_terminal_claims_are_reported(self):
        self.ledger.append(self.psp.sign_event(event("test-psp", "psp-1", "payment.settled")))
        self.ledger.append(self.bank.sign_event(event("test-bank", "bank-1", "payment.failed")))
        result = reconcile_payment(self.ledger, PAYMENT)
        self.assertEqual(result["status"], "conflicting_terminal_claims")

    def test_two_provider_agreement_is_not_claimed_as_protocol_finality(self):
        self.ledger.append(self.psp.sign_event(event("test-psp", "psp-1")))
        self.ledger.append(self.bank.sign_event(event("test-bank", "bank-1")))
        result = reconcile_payment(self.ledger, PAYMENT)
        self.assertEqual(result["status"], "multi_provider_agreement")
        self.assertIn("do not prove that funds moved", result["warning"])

    def test_one_provider_terminal_claim_remains_unconfirmed(self):
        self.ledger.append(self.psp.sign_event(event("test-psp", "psp-1")))
        result = reconcile_payment(self.ledger, PAYMENT)
        self.assertEqual(result["status"], "correlated_but_unconfirmed")

    def test_zero_amount_is_rejected(self):
        invalid = event("test-psp", "psp-1", amount=0)
        with self.assertRaisesRegex(EvidenceError, "amount_minor"):
            self.psp.sign_event(invalid)

    def test_non_string_event_type_is_rejected(self):
        invalid = event("test-psp", "psp-1")
        invalid["event_type"] = []
        with self.assertRaisesRegex(EvidenceError, "event_type"):
            self.psp.sign_event(invalid)

    def test_malformed_log_timestamp_is_reported(self):
        self.ledger.append(self.psp.sign_event(event("test-psp", "psp-1")))
        lines = self.ledger.path.read_text(encoding="utf-8").splitlines()
        record = json.loads(lines[0])
        record["recorded_at"] = "not-a-timestamp"
        self.ledger.path.write_text(json.dumps(record) + "\n", encoding="utf-8")
        report = self.ledger.verify()
        self.assertFalse(report.valid)
        self.assertIn("recorded_at must be a valid ISO-8601 timestamp", report.errors[0])

    def test_timestamp_without_timezone_is_rejected(self):
        invalid = event("test-psp", "psp-1")
        invalid["occurred_at"] = "2026-12-23T01:00:00"
        with self.assertRaisesRegex(EvidenceError, "explicit timezone"):
            self.psp.sign_event(invalid)

    def test_invalid_log_cannot_be_extended(self):
        self.ledger.path.parent.mkdir(parents=True, exist_ok=True)
        self.ledger.path.write_text("not-json\n", encoding="utf-8")
        with self.assertRaisesRegex(EvidenceError, "refusing to append"):
            self.ledger.append(self.psp.sign_event(event("test-psp", "psp-1")))


if __name__ == "__main__":
    unittest.main()
