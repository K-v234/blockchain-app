import copy
import itertools
import json
import os
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from assurance.outcome import Sources, build_bundle, resolve, verify_bundle
from assurance.verify import main
from experiments.settlement_evidence.core import EvidenceError, ProviderSimulator

REF = "pay-1"


def raw(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class OutcomeTests(unittest.TestCase):
    def setUp(self):
        self.sims = {n: ProviderSimulator.create(n) for n in ("psp", "bank")}
        self.entries = [
            {"provider_id": n, "key_id": s.key_id, "public_key": s.public_key_bytes.hex(),
             "role": "bank" if n == "bank" else "provider", "operator": n}
            for n, s in self.sims.items()]
        self.sources = Sources(self.entries)

    def receipt(self, who, kind, amount=100, event_id=None):
        return self.sims[who].sign_event({
            "schema_version": 1, "provider_id": who, "provider_event_id": event_id or f"{who}-{kind}",
            "payment_reference": REF, "event_type": f"payment.{kind}", "amount_minor": amount,
            "currency": "INR", "occurred_at": "2026-12-27T00:00:00Z", "source_sequence": 1,
            "transaction_reference": None})

    def check(self, receipts, status, level):
        for order in itertools.permutations(receipts):
            out = resolve(REF, list(order), self.sources)
            self.assertEqual((out["status"], out["evidence_level"]), (status, level))

    def test_states(self):
        r = self.receipt
        self.check([], "unknown", None)
        self.check([r("psp", "submitted")], "pending", "E1")
        self.check([r("psp", "settled")], "pending", "E1")
        self.check([r("bank", "settled")], "confirmed", "E1")
        self.check([r("psp", "settled"), r("bank", "settled")], "confirmed", "E2")
        self.check([r("psp", "failed")], "failed", "E1")
        self.check([r("bank", "settled"), r("bank", "reversed")], "reversed", "E1")
        self.check([r("psp", "failed"), r("bank", "settled")], "conflicting", "E1")
        self.check([r("psp", "settled"), r("bank", "settled", 90)], "conflicting", "E1")

    def test_duplicates_are_idempotent_and_changed_duplicates_fail(self):
        one = self.receipt("bank", "settled")
        self.assertEqual(resolve(REF, [one, one], self.sources)["event_count"], 1)
        with self.assertRaises(EvidenceError):
            resolve(REF, [one, self.receipt("bank", "settled", 5)], self.sources)

    def test_bundle_verification_and_tampering(self):
        key = Ed25519PrivateKey.generate()
        bundle = build_bundle(REF, [self.receipt("bank", "settled")], self.sources, key)
        self.assertEqual(verify_bundle(bundle, self.sources, raw(key))["status"], "confirmed")
        for path, value in ((("outcome", "status"), "failed"), (("receipts",), [])):
            bad = copy.deepcopy(bundle)
            target = bad if len(path) == 1 else bad[path[0]]
            target[path[-1]] = value
            with self.assertRaises(EvidenceError):
                verify_bundle(bad, self.sources, raw(key))
        with self.assertRaises(EvidenceError):
            verify_bundle(bundle, self.sources, raw(Ed25519PrivateKey.generate()))

        with tempfile.TemporaryDirectory() as d:
            paths = [os.path.join(d, n) for n in ("bundle.json", "trust.json")]
            for path, data in zip(paths, (bundle, {"assembler_public_key": raw(key).hex(),
                                                   "sources": self.entries})):
                with open(path, "w") as f:
                    json.dump(data, f)
            self.assertEqual(main(paths), 0)


if __name__ == "__main__":
    unittest.main()
