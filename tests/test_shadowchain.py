import copy
import json
import os
import subprocess
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from sqlalchemy import text

from assurance.outcome import Sources
from experiments.settlement_evidence.core import EvidenceError, ProviderSimulator
from scripts.demo import run, signed
from shadowchain.app import create_app
from shadowchain.db import make_engine, metadata
from shadowchain.evidence import verify_bundle
from shadowchain.service import Service
from shadowchain.verify import main

ROOT = Path(__file__).resolve().parents[1]
PASSWORD = "synthetic-password-1"


class ShadowChainTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        url = os.environ.get("TEST_DATABASE_URL") or f"sqlite:///{self.tmp.name}/t.db"
        self.engine = make_engine(url)
        self.addCleanup(self.engine.dispose)
        metadata.drop_all(self.engine)
        with self.engine.begin() as conn:
            conn.execute(text("DROP TABLE IF EXISTS alembic_version"))
        os.environ["DATABASE_URL"] = url
        config = Config(str(ROOT / "alembic.ini"))
        config.set_main_option("script_location", str(ROOT / "migrations"))
        command.upgrade(config, "head")
        self.service = Service(self.engine, Ed25519PrivateKey.generate())
        self.client = TestClient(create_app(self.service, secure_cookies=False, rate_limit=1000))
        self.auth = self.org("a@example.test")

    def org(self, email):
        self.call("post", "/v1/organisations", json={"organisation": "Synthetic", "email": email,
                                                     "password": PASSWORD})
        return self.login(email)

    def login(self, email):
        token = self.call("post", "/v1/login", json={"email": email, "password": PASSWORD}).json()["token"]
        return {"Authorization": f"Bearer {token}"}

    def call(self, method, url, auth=None, key=None, **kwargs):
        headers = dict(auth or {})
        if key:
            headers["Idempotency-Key"] = key
        return self.client.request(method, url, headers=headers, **kwargs)

    def setup_operation(self, reference="pay-1", role="bank"):
        sim = ProviderSimulator.create("synthetic-bank")
        connector = self.call("post", "/v1/connectors", self.auth, json={
            "name": sim.provider_id, "role": role, "operator": "bank",
            "public_key": sim.public_key_bytes.hex()}).json()["id"]
        operation = self.call("post", "/v1/operations", self.auth, reference, json={
            "reference": reference, "amount_minor": 100, "currency": "INR"}).json()["id"]
        return sim, connector, operation

    def send(self, sim, connector, claim="settled", amount=100, reference="pay-1"):
        return self.client.post(f"/v1/webhooks/{connector}",
                                json=signed(sim, connector, reference, claim, amount))

    def status(self, operation):
        return self.call("get", f"/v1/operations/{operation}", self.auth).json()["outcome"]["status"]

    def test_migration_matches_schema(self):
        with self.engine.connect() as conn:
            self.assertEqual(compare_metadata(MigrationContext.configure(conn), metadata), [])

    def test_duplicate_changed_and_amount_mismatch(self):
        sim, connector, operation = self.setup_operation()
        self.assertEqual(self.status(operation), "unknown")
        self.assertTrue(self.send(sim, connector).json()["accepted"])
        self.assertTrue(self.send(sim, connector).json()["duplicate"])
        self.assertEqual(self.status(operation), "confirmed")
        self.assertEqual(self.send(sim, connector, amount=5).status_code, 409)
        self.assertEqual(self.status(operation), "conflicting")

    def test_wrong_amount_conflicts(self):
        sim, connector, operation = self.setup_operation()
        self.send(sim, connector, amount=99)
        self.assertEqual(self.status(operation), "conflicting")

    def test_forged_and_revoked_are_refused(self):
        sim, connector, _ = self.setup_operation()
        forged = signed(sim, connector, "pay-1", "settled", 100)
        forged["payload"]["amount_minor"] = 1
        self.assertEqual(self.client.post(f"/v1/webhooks/{connector}", json=forged).status_code, 400)
        self.call("post", f"/v1/connectors/{connector}/revoke", self.auth)
        self.assertEqual(self.send(sim, connector).status_code, 401)

    def test_edited_database_row_is_detected(self):
        sim, connector, operation = self.setup_operation()
        self.send(sim, connector)
        with self.engine.begin() as conn:
            conn.execute(text("UPDATE events SET received_at = received_at - 1"))
        self.assertEqual(self.status(operation), "conflicting")
        self.assertEqual(self.call("post", f"/v1/operations/{operation}/export", self.auth).status_code, 409)

    def test_tenant_isolation(self):
        _, connector, operation = self.setup_operation()
        other = self.org("b@example.test")
        self.assertEqual(self.call("get", "/v1/operations", other).json(), [])
        self.assertEqual(self.call("get", "/v1/connectors", other).json(), [])
        self.assertEqual(self.call("get", f"/v1/operations/{operation}", other).status_code, 404)
        self.assertEqual(self.call("post", f"/v1/operations/{operation}/export", other).status_code, 404)
        self.assertEqual(self.call("post", f"/v1/connectors/{connector}/revoke", other).status_code, 404)

    def test_roles(self):
        for role in ("admin", "viewer"):
            self.call("post", "/v1/users", self.auth,
                      json={"email": f"{role}@example.test", "password": PASSWORD, "role": role})
        viewer, admin = self.login("viewer@example.test"), self.login("admin@example.test")
        body = {"reference": "r", "amount_minor": 1, "currency": "INR"}
        self.assertEqual(self.call("post", "/v1/operations", viewer, "k", json=body).status_code, 403)
        self.assertEqual(self.call("post", "/v1/api-keys", viewer, json={"role": "viewer"}).status_code, 403)
        self.assertEqual(self.call("get", "/v1/audit-log", viewer).status_code, 403)
        self.assertEqual(self.call("post", "/v1/api-keys", admin, json={"role": "owner"}).status_code, 403)

    def test_api_key_revocation_and_logout(self):
        made = self.call("post", "/v1/api-keys", self.auth, json={"role": "viewer"}).json()
        key = {"Authorization": f"Bearer {made['api_key']}"}
        self.assertEqual(self.call("get", "/v1/operations", key).status_code, 200)
        self.call("post", f"/v1/api-keys/{made['id']}/revoke", self.auth)
        self.assertEqual(self.call("get", "/v1/operations", key).status_code, 401)
        self.call("post", "/v1/logout", self.auth)
        self.assertEqual(self.call("get", "/v1/operations", self.auth).status_code, 401)

    def test_operation_idempotency(self):
        body = {"reference": "r", "amount_minor": 1, "currency": "INR"}
        first = self.call("post", "/v1/operations", self.auth, "k", json=body).json()
        again = self.call("post", "/v1/operations", self.auth, "k", json=body).json()
        self.assertEqual((again["id"], again["created"]), (first["id"], False))
        changed = {**body, "amount_minor": 2}
        self.assertEqual(self.call("post", "/v1/operations", self.auth, "k", json=changed).status_code, 409)

    def test_concurrent_identical_delivery_stores_once(self):
        sim, connector, operation = self.setup_operation()
        receipt = signed(sim, connector, "pay-1", "settled", 100)
        with ThreadPoolExecutor(4) as pool:
            list(pool.map(lambda _: self.service.ingest(connector, receipt), range(8)))
        records = self.call("get", f"/v1/operations/{operation}", self.auth).json()["records"]
        self.assertEqual(len(records), 1)

    def test_demo_bundle_and_offline_verifier(self):
        out = Path(self.tmp.name) / "demo"
        self.assertEqual(run(self.client, out), {
            "corroborated": "confirmed", "accepted-unconfirmed": "pending", "duplicate": "confirmed",
            "missing-event": "unknown", "contradiction": "conflicting", "reversed": "reversed",
            "forged": 400})
        self.assertEqual(main([str(out / "bundle.json"), str(out / "trust.json")]), 0)
        self.assertEqual(main([str(out / "tampered.json"), str(out / "trust.json")]), 1)
        bundle = json.loads((out / "bundle.json").read_text())
        trust = json.loads((out / "trust.json").read_text())
        sources, key = Sources(trust["sources"]), bytes.fromhex(trust["assembler_public_key"])
        for change in (lambda b: b["records"].pop(0), lambda b: b["records"].reverse(),
                       lambda b: b["outcome"].update(status="failed")):
            bad = copy.deepcopy(bundle)
            change(bad)
            with self.assertRaises(EvidenceError):
                verify_bundle(bad, sources, key)

    def test_screens_escape_and_require_csrf(self):
        self.call("post", "/v1/operations", self.auth, "k", json={
            "reference": "<script>x</script>", "amount_minor": 1, "currency": "INR"})
        self.assertEqual(self.client.get("/ui", follow_redirects=False).status_code, 303)
        self.client.post("/login", data={"email": "a@example.test", "password": PASSWORD})
        page = self.client.get("/ui")
        self.assertIn("&lt;script&gt;", page.text)
        self.assertNotIn("<script>", page.text)
        self.assertEqual(self.client.post("/logout", data={"csrf": "wrong"}).status_code, 403)

    def test_limits(self):
        self.assertEqual(self.client.post("/v1/login", content=b"x" * 20000).status_code, 413)
        strict = TestClient(create_app(self.service, rate_limit=2))
        codes = [strict.post("/v1/login", json={}).status_code for _ in range(3)]
        self.assertEqual(codes, [401, 401, 429])


if __name__ == "__main__":
    unittest.main()
