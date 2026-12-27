import os
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from assurance.api import create_app
from assurance.outcome import Sources, verify_bundle
from tests import test_outcome as base

TOKEN = "t" * 20


class ApiTests(unittest.TestCase):
    setUp_sources = base.OutcomeTests.setUp
    receipt = base.OutcomeTests.receipt

    def setUp(self):
        self.setUp_sources()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.key = Ed25519PrivateKey.generate()
        self.db = os.path.join(self.tmp.name, "a.db")
        self.client = TestClient(create_app(self.db, self.sources, TOKEN, self.key))
        self.auth = {"Authorization": f"Bearer {TOKEN}"}

    def post(self, receipt):
        return self.client.post("/events", json=receipt)

    def get(self, path):
        return self.client.get(path, headers=self.auth)

    def test_flow(self):
        self.assertTrue(self.post(self.receipt("psp", "settled")).json()["accepted"])
        self.assertEqual(self.get("/payments/pay-1/outcome").json()["status"], "pending")
        self.assertEqual(len(self.get("/exceptions").json()), 1)
        bank = self.receipt("bank", "settled")
        self.post(bank)
        self.assertFalse(self.post(bank).json()["accepted"])
        self.assertEqual(self.get("/exceptions").json(), [])
        bundle = self.get("/payments/pay-1/bundle").json()
        public = base.raw(self.key)
        self.assertEqual(verify_bundle(bundle, self.sources, public)["status"], "confirmed")

    def test_changed_event_becomes_conflict(self):
        self.post(self.receipt("bank", "settled"))
        self.assertEqual(self.post(self.receipt("bank", "settled", 5)).status_code, 409)
        self.assertEqual(self.get("/payments/pay-1/outcome").json()["status"], "conflicting")
        self.assertEqual(self.get("/payments/pay-1/bundle").status_code, 409)

    def test_rejects_bad_input_and_missing_token(self):
        forged = self.receipt("bank", "settled")
        forged["payload"]["amount_minor"] = 1
        self.assertEqual(self.post(forged).status_code, 400)
        self.assertEqual(self.client.post("/events", content=b"[" * 20000).status_code, 413)
        for path in ("/exceptions", "/payments/pay-1/outcome", "/payments/pay-1/bundle"):
            self.assertEqual(self.client.get(path).status_code, 401)


if __name__ == "__main__":
    unittest.main()
