import copy
import hashlib
import hmac
import json
import os
import re
import subprocess
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pyotp
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from sqlalchemy import text

from assurance.outcome import Sources
from experiments.settlement_evidence.core import EvidenceError, ProviderSimulator
from scripts.demo import run
from shadowchain.app import create_app
from shadowchain.db import make_engine, metadata
from shadowchain.checkpoints import public_hex
from shadowchain.evidence import build_bundle, verify_bundle
from shadowchain.witness import Witness
from shadowchain.service import Service
from shadowchain.verify import main

ROOT = Path(__file__).resolve().parents[1]
PASSWORD = "synthetic-password-1"
SECRET = b"s" * 32


def signed(sim, connector_id, reference, claim, amount, event_id=None):
    sim.key_id = connector_id
    return sim.sign_event({
        "schema_version": 1, "provider_id": sim.provider_id,
        "provider_event_id": event_id or f"{reference}-{claim}", "payment_reference": reference,
        "event_type": f"payment.{claim}", "amount_minor": amount, "currency": "INR",
        "occurred_at": "2026-12-27T00:00:00Z", "source_sequence": 1, "transaction_reference": None})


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
        self.key = Ed25519PrivateKey.generate()
        self.service = Service(self.engine, self.key, SECRET)
        self.client = TestClient(create_app(self.service, secure_cookies=False, rate_limit=1000,
                                            allow_signup=True))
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

    def test_demo_and_offline_verifier(self):
        out = Path(self.tmp.name) / "demo"
        self.assertEqual(run(self.client, out, quiet=True), {
            "provider_says_paid": "pending", "delayed_bank_record": "confirmed", "duplicate_added": 0,
            "provider_timeout": "pending", "missing_evidence": "unknown", "conflicting": "conflicting",
            "reversal": "reversed", "forged_webhook": 401, "after_forgery": "unknown",
            "exceptions": ["conflicting_evidence", "missing_settlement", "missing_settlement", "no_evidence", "no_evidence",
                           "reversal"]})
        paths = [str(out / n) for n in ("bundle.json", "trust.json", "witness-log.json")]
        self.assertEqual(main(paths), 0)
        self.assertEqual(main([str(out / "tampered.json"), paths[1]]), 1)
        bundle, trust, log = (json.loads(Path(p).read_text()) for p in paths)
        result = verify_bundle(bundle, trust, log)["integrity"]
        self.assertEqual(result["checkpointed_records"], result["total_records"])
        self.assertTrue(result["compared_with_witness_log"])
        for change in (lambda b: b["records"].pop(0), lambda b: b["records"].reverse(),
                       lambda b: b["anchor"]["proofs"].clear()):
            bad = copy.deepcopy(bundle)
            change(bad)
            with self.assertRaises(EvidenceError):
                verify_bundle(bad, trust, log)
        with self.assertRaises(EvidenceError):
            verify_bundle(bundle, {**trust, "assembler_keys": []})  # revoked signing key

    def test_operator_with_key_and_database_cannot_hide_witnessed_history(self):
        sim, connector, operation = self.setup_operation()
        self.send(sim, connector)
        self.send(sim, connector, "reversed")
        self.call("post", "/v1/checkpoints", self.auth)
        witness_key = Ed25519PrivateKey.generate()
        witness = Witness(Path(self.tmp.name) / "w", witness_key, {public_hex(self.key)})
        log = self.call("get", "/v1/log", self.auth).json()
        checkpoint = self.call("get", "/v1/checkpoints", self.auth).json()[0]["checkpoint"]
        witness.submit(checkpoint, log["leaves"])
        honest = self.call("post", f"/v1/operations/{operation}/export", self.auth).json()
        trust = self.call("get", "/v1/trust", self.auth).json()
        trust["witness_keys"] = [public_hex(witness_key)]
        state = witness.state(log["org_id"])

        with self.engine.begin() as conn:  # erase the reversal everywhere
            conn.execute(text("DELETE FROM events WHERE seq = 2"))
            conn.execute(text("DELETE FROM log_entries WHERE position = 1"))
            conn.execute(text("DELETE FROM checkpoints"))
        records = self.call("get", f"/v1/operations/{operation}", self.auth).json()["records"]
        forged = build_bundle(honest["operation"], records, trust["sources"], [], 1, self.key)
        self.assertEqual(verify_bundle(forged, trust)["status"], "confirmed")  # undetectable alone
        with self.assertRaisesRegex(EvidenceError, "truncated"):
            verify_bundle(forged, trust, state)
        self.call("post", "/v1/checkpoints", self.auth)
        rewritten = self.call("get", "/v1/checkpoints", self.auth).json()[0]["checkpoint"]
        with self.assertRaises(EvidenceError):
            witness.submit(rewritten, [])

    def test_deleted_event_raises_integrity_exception(self):
        sim, connector, operation = self.setup_operation()
        self.send(sim, connector)
        with self.engine.begin() as conn:
            conn.execute(text("DELETE FROM events"))
        found = self.call("get", "/v1/exceptions", self.auth).json()
        self.assertEqual([(x["classification"], x["severity"]) for x in found], [("integrity_failure", "critical")])

    def test_late_bank_record_marks_exception_cleared_but_leaves_it_open(self):
        self.call("post", "/v1/policy", self.auth, json={"settlement_sla_seconds": 0})
        sim, connector, _ = self.setup_operation()
        self.send(sim, connector, "submitted")
        self.send(sim, connector, "settled")
        found = {x["classification"]: x for x in self.call("get", "/v1/exceptions", self.auth).json()}
        self.assertEqual(found["missing_settlement"]["state"], "open")
        self.assertIn("Condition cleared", found["missing_settlement"]["explanation"])

    def test_exception_lifecycle_permissions_and_isolation(self):
        sim, connector, _ = self.setup_operation()
        self.send(sim, connector, amount=99)
        item = self.call("get", "/v1/exceptions", self.auth).json()[0]
        url = f"/v1/exceptions/{item['id']}"
        self.call("post", "/v1/users", self.auth,
                  json={"email": "v@example.test", "password": PASSWORD, "role": "viewer"})
        viewer, other = self.login("v@example.test"), self.org("b@example.test")
        self.assertEqual(self.call("post", url, viewer, json={"note": "x"}).status_code, 403)
        self.assertEqual(self.call("get", url, other).status_code, 404)
        self.assertEqual(self.call("post", url, other, json={"note": "x"}).status_code, 404)
        self.assertEqual(self.call("post", url, self.auth, json={"state": "resolved"}).status_code, 422)
        self.assertEqual(self.call("post", url, self.auth, json={"assignee": "v@example.test"}).status_code, 422)
        done = self.call("post", url, self.auth, json={
            "state": "resolved", "assignee": "a@example.test", "note": "checked"}).json()
        self.assertEqual((done["state"], done["assignee"]), ("resolved", "a@example.test"))
        self.send(sim, connector, "reversed", amount=99)  # new evidence reopens it
        again = self.call("get", url, self.auth).json()
        self.assertEqual(again["state"], "open")
        self.assertIn("reopened", [h["action"] for h in again["history"]])

    def test_hmac_rejects_bad_signature_stale_time_and_wrong_shape(self):
        made = self.call("post", "/v1/connectors", self.auth, json={
            "name": "hook", "role": "provider", "operator": "x", "authentication": "hmac"}).json()
        secret, url = bytes.fromhex(made["webhook_secret"]), f"/v1/hooks/{made['id']}"

        def post(body, stamp, key=secret):
            mac = hmac.new(key, str(stamp).encode() + b"." + body, hashlib.sha256).hexdigest()
            return self.client.post(url, content=body, headers={
                "X-Timestamp": str(stamp), "X-Signature": mac}).status_code

        now = int(time.time())
        self.assertEqual(post(b"{}", now, b"k" * 32), 401)
        self.assertEqual(post(b"{}", now - 3600), 401)
        self.assertEqual(post(b"{}", now), 422)
        self.assertEqual(self.call("get", "/v1/connectors", self.auth).json()[0]["error_count"], 3)
        self.call("post", f"/v1/connectors/{made['id']}/rotate", self.auth, json={})
        self.assertEqual(post(b"{}", now), 401)

    def test_csv_is_unverified_and_cannot_confirm(self):
        _, _, operation = self.setup_operation()
        made = self.call("post", "/v1/connectors", self.auth, json={
            "name": "statement", "role": "bank", "operator": "bank", "authentication": "csv"}).json()
        url = f"/v1/connectors/{made['id']}/import"
        content = (b"event_id,reference,status,amount_minor,currency,occurred_at\n"
                   b"row1,pay-1,settled,100,INR,2026-12-27T00:00:00Z\n")
        self.assertTrue(self.call("post", url, self.auth, content=content).json()[0]["accepted"])
        self.assertTrue(self.call("post", url, self.auth, content=content).json()[0]["duplicate"])
        outcome = self.call("get", f"/v1/operations/{operation}", self.auth).json()["outcome"]
        self.assertEqual((outcome["status"], outcome["evidence_level"]), ("unknown", "E0"))
        self.assertEqual(self.call("post", url, self.auth, content=b"a,b\n1,2\n").status_code, 422)
        self.assertEqual(self.call("post", url, self.auth, content=b"x" * 1_000_001).status_code, 413)

    def test_key_rotation_and_compromise(self):
        sim, connector, operation = self.setup_operation()
        self.send(sim, connector)
        new = ProviderSimulator.create(sim.provider_id)
        key_id = self.call("post", f"/v1/connectors/{connector}/rotate", self.auth,
                           json={"public_key": new.public_key_bytes.hex()}).json()["key_id"]
        self.assertEqual(self.send(sim, connector, "reversed").status_code, 400)  # retired key
        self.assertEqual(self.status(operation), "confirmed")  # old evidence still verifies
        self.assertTrue(self.client.post(f"/v1/webhooks/{connector}",
                                         json=signed(new, key_id, "pay-1", "reversed", 100)).json()["accepted"])
        self.call("post", f"/v1/connectors/{connector}/keys/{connector}/compromised", self.auth)
        self.assertEqual(self.status(operation), "conflicting")

    def test_signing_key_rotation_and_revocation(self):
        sim, connector, operation = self.setup_operation()
        self.send(sim, connector)
        self.service.checkpoint(self.service.authenticate(self.auth["Authorization"][7:]))
        new = Service(self.engine, Ed25519PrivateKey.generate(), SECRET)
        client = TestClient(create_app(new, rate_limit=1000))
        with self.engine.begin() as conn:
            conn.execute(text("UPDATE signing_keys SET revoked_at = 1 WHERE public_key = :k"),
                         {"k": self.service.public_key_hex})
        export = f"/v1/operations/{operation}/export"
        bundle = client.post(export, headers=self.auth).json()
        self.assertIsNone(bundle["anchor"])  # the old checkpoint is no longer used
        client.post("/v1/checkpoints", headers=self.auth)
        bundle = client.post(export, headers=self.auth).json()
        trust = client.get("/v1/trust", headers=self.auth).json()
        self.assertEqual(verify_bundle(bundle, trust)["integrity"]["checkpointed_records"], 1)
        with self.assertRaises(RuntimeError):
            create_app(self.service)

    def test_mfa_recovery_and_disable(self):
        start = self.call("post", "/v1/mfa/start", self.auth).json()
        totp = pyotp.TOTP(start["secret"])
        self.assertEqual(self.call("post", "/v1/mfa/confirm", self.auth,
                                   json={"code": totp.now()}).status_code, 200)
        login = {"email": "a@example.test", "password": PASSWORD}
        self.assertEqual(self.client.post("/v1/login", json=login).status_code, 401)
        # the confirming code cannot be replayed
        self.assertEqual(self.client.post("/v1/login", json={**login, "code": totp.now()}).status_code, 401)
        later = totp.at(int(time.time()) + 30)
        self.assertEqual(self.client.post("/v1/login", json={**login, "code": later}).status_code, 200)

        user = self.call("post", "/v1/users", self.auth,
                         json={"email": "u@example.test", "password": PASSWORD, "role": "operator"}).json()["id"]
        session = self.login("u@example.test")
        code = self.call("post", f"/v1/users/{user}/reset", self.auth).json()["reset_code"]
        body = {"code": code, "password": "another-password-2"}
        self.assertEqual(self.client.post("/v1/password-reset", json=body).status_code, 200)
        self.assertEqual(self.client.post("/v1/password-reset", json=body).status_code, 401)  # single use
        self.assertEqual(self.call("get", "/v1/operations", session).status_code, 401)
        self.call("post", f"/v1/users/{user}/disable", self.auth)
        self.assertEqual(self.client.post("/v1/login", json={
            "email": "u@example.test", "password": "another-password-2"}).status_code, 401)

    def test_unstorable_characters_are_refused_not_a_server_error(self):
        for value in ("\ud800", "a\u0000b"):
            body = json.dumps({"reference": value, "amount_minor": 1, "currency": "INR"})
            response = self.client.post("/v1/operations", content=body, headers={
                **self.auth, "Content-Type": "application/json", "Idempotency-Key": "k-" + str(len(value))})
            self.assertLess(response.status_code, 500)

    def test_account_changes_end_old_access(self):
        user = self.call("post", "/v1/users", self.auth, json={
            "email": "adm@example.test", "password": PASSWORD, "role": "admin"}).json()
        admin, stale = self.login("adm@example.test"), self.login("adm@example.test")
        key = self.call("post", "/v1/api-keys", admin, json={"role": "operator"}).json()
        keyed = {"Authorization": "Bearer " + key["api_key"]}
        secret = self.call("post", "/v1/mfa/start", admin).json()["secret"]
        self.call("post", "/v1/mfa/confirm", admin, json={"code": pyotp.TOTP(secret).now()})
        self.assertEqual(self.client.get("/v1/operations", headers=stale).status_code, 401)
        self.assertEqual(self.client.get("/v1/operations", headers=admin).status_code, 200)
        self.assertEqual(self.client.get("/v1/operations", headers=keyed).status_code, 200)
        self.call("post", f"/v1/users/{user['id']}/disable", self.auth)
        self.assertEqual(self.client.get("/v1/operations", headers=keyed).status_code, 401)

    def test_api_keys_cannot_be_administrative(self):
        for role in ("owner", "admin"):
            response = self.client.post("/v1/api-keys", headers=self.auth, json={"role": role})
            self.assertEqual(response.status_code, 422)

    def test_registration_closed_by_default(self):
        closed = TestClient(create_app(self.service))
        self.assertEqual(closed.post("/v1/organisations", json={}).status_code, 403)

    def test_every_screen_renders_and_acts(self):
        sim, connector, operation = self.setup_operation()
        self.send(sim, connector, amount=99)
        self.client.post("/login", data={"email": "a@example.test", "password": PASSWORD})
        item = self.call("get", "/v1/exceptions", self.auth).json()[0]["id"]
        for path in ("/ui", f"/ui/operations/{operation}", "/ui/exceptions", f"/ui/exceptions/{item}",
                     "/ui/connectors", "/ui/verify", "/ui/admin", "/ui/account"):
            self.assertEqual(self.client.get(path).status_code, 200, path)
        csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', self.client.get("/ui/admin").text)[1]

        def post(path, **data):
            return self.client.post(path, data={"csrf": csrf, **data})

        for data in ({"action": "user", "email": "n@example.test", "password": PASSWORD, "role": "viewer"},
                     {"action": "apikey", "role": "viewer"}, {"action": "policy", "sla": "60"},
                     {"action": "checkpoint"}):
            self.assertEqual(post("/ui/admin", **data).status_code, 200, data["action"])
        self.assertEqual(post(f"/ui/exceptions/{item}", state="investigating").status_code, 200)
        bundle = post(f"/ui/operations/{operation}/export")
        self.assertIn("Not valid", self.client.post("/ui/verify", data={"csrf": csrf},
                                                    files={"file": ("b.json", b"{}")}).text)
        self.assertIn("total_records", self.client.post("/ui/verify", data={"csrf": csrf},
                                                       files={"file": ("b.json", bundle.content)}).text)
        made = post("/ui/connectors", action="create", name="st", role="bank", operator="b",
                    authentication="csv", adapter="generic")
        self.assertIn("&#34;id&#34;", made.text)
        for path in ("/ui/admin", "/ui/connectors", f"/ui/exceptions/{item}"):
            self.assertEqual(self.client.post(path, data={"action": "x"}).status_code, 403)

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
