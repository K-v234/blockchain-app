"""A real witness process, reached over HTTP, attacked by an operator who holds everything else."""

import copy
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from sqlalchemy import text

from experiments.settlement_evidence.core import EvidenceError, ProviderSimulator
from shadowchain.app import create_app
from shadowchain.checkpoints import public_hex
from shadowchain.db import make_engine, metadata
from shadowchain.evidence import build_bundle, verify_bundle
from shadowchain.service import Problem, Service
from shadowchain.witness import HttpWitness
from tests.test_shadowchain import PASSWORD, SECRET, signed

ROOT = Path(__file__).resolve().parents[1]


class WitnessProcessTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.key, witness_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        self.witness_public = public_hex(witness_key)
        self.env = {**os.environ, "WITNESS_KEY": witness_key.private_bytes_raw().hex(),
                    "WITNESS_OPERATOR_KEYS": public_hex(self.key), "WITNESS_DIR": f"{self.tmp.name}/w"}
        self.process = None
        self.addCleanup(self.stop)
        self.start()

        self.engine = make_engine(f"sqlite:///{self.tmp.name}/db")
        self.addCleanup(self.engine.dispose)
        metadata.create_all(self.engine)
        self.service = Service(self.engine, self.key, SECRET, HttpWitness(self.url))
        client = TestClient(create_app(self.service, rate_limit=1000))
        self.service.register("Synthetic", "o@example.test", PASSWORD)
        self.who = self.service.authenticate(self.service.login("o@example.test", PASSWORD))
        self.bank = ProviderSimulator.create("synthetic-bank")
        self.connector = self.service.add_connector(
            self.who, self.bank.provider_id, "bank", "bank", self.bank.public_key_bytes.hex())["id"]
        self.operation = self.service.create_operation(self.who, "k", "pay-1", 100, "INR")["id"]
        del client

    def start(self):
        self.process = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "--factory", "shadowchain.witness:from_env",
             "--port", str(self.port), "--log-level", "critical"], cwd=ROOT, env=self.env)
        for _ in range(100):
            try:
                httpx.get(f"{self.url}/logs/{'0' * 32}", timeout=1).raise_for_status()
                return
            except httpx.HTTPError:
                time.sleep(0.1)
        self.fail("witness did not start")

    def stop(self):
        if self.process:
            self.process.kill()
            self.process.wait()
            self.process = None

    def send(self, claim, amount=100, event_id=None):
        return self.service.ingest(self.connector, signed(
            self.bank, self.connector, "pay-1", claim, amount, event_id))

    def own_trust(self):
        """What an auditor assembles from their own records, not from the server."""
        return {"assembler_keys": [public_hex(self.key)], "witness_keys": [self.witness_public],
                "sources": [{"provider_id": self.bank.provider_id, "key_id": self.connector,
                             "public_key": self.bank.public_key_bytes.hex(), "role": "bank",
                             "operator": "bank", "authentication": "ed25519"}]}

    def witness_log(self):
        return httpx.get(f"{self.url}/logs/{self.who.org_id}").json()

    def forge(self, honest, records=None, rejected=()):
        """The operator re-signs whatever they like with the real signing key."""
        return build_bundle(honest["operation"], honest["records"] if records is None else records,
                            self.own_trust()["sources"], list(rejected), 1, self.key)

    def test_downtime_restart_and_recovery(self):
        self.send("settled")
        self.assertIsNotNone(self.service.checkpoint(self.who)["attestation"])
        self.stop()
        self.send("reversed")  # ingestion does not depend on the witness
        with self.assertRaises(Problem) as caught:
            self.service.checkpoint(self.who)
        self.assertEqual(caught.exception.status, 502)
        self.assertIsNone(self.service.export(self.who, self.operation)["anchor"]["attestation"])
        self.start()
        self.assertEqual(self.service.checkpoint(self.who)["attestation"]["size"], 2)
        self.stop()
        self.start()  # state survives a restart
        self.assertEqual(len(self.witness_log()["leaves"]), 2)

    def test_response_lost_after_witness_accepted(self):
        self.send("settled")
        real = self.service.witness.submit

        def lose_response(*args):
            real(*args)
            raise EvidenceError("connection reset")

        self.service.witness.submit = lose_response
        with self.assertRaises(Problem):
            self.service.checkpoint(self.who)
        self.service.witness.submit = real
        self.assertEqual(self.service.checkpoint(self.who)["attestation"]["size"], 1)

    def test_unreachable_and_hung_witness(self):
        self.send("settled")
        import signal
        os.kill(self.process.pid, signal.SIGSTOP)
        self.service.witness.client.timeout = httpx.Timeout(0.5)
        try:
            with self.assertRaises(Problem):
                self.service.checkpoint(self.who)
        finally:
            os.kill(self.process.pid, signal.SIGCONT)

    def test_independent_party_detects_attacks(self):
        self.send("settled")
        self.send("reversed")
        self.service.checkpoint(self.who)
        honest = self.service.export(self.who, self.operation)
        log, trust = self.witness_log(), self.own_trust()
        self.assertEqual(verify_bundle(honest, trust, log)["integrity"]["witnessed_events"], 2)
        first, second = honest["records"]
        attacks = {
            "truncation": self.forge(honest, [first]),
            "deletion of all": self.forge(honest, []),
        }
        for name, bad in attacks.items():
            with self.subTest(name), self.assertRaisesRegex(EvidenceError, "truncated"):
                verify_bundle(bad, trust, log)
        reordered = copy.deepcopy(honest)
        reordered["records"] = [second, first]
        altered = copy.deepcopy(honest)
        altered["anchor"]["checkpoint"]["root"] = "0" * 64
        altered_log = copy.deepcopy(log)
        altered_log["leaves"].pop()
        for name, args in {"reorder": (reordered, trust, log), "checkpoint": (altered, trust, log),
                           "witness log": (honest, trust, altered_log),
                           "untrusted witness": (honest, {**trust, "witness_keys": []}, log)}.items():
            with self.subTest(name), self.assertRaises(EvidenceError):
                verify_bundle(*args)

    def test_witness_refuses_rewritten_history(self):
        self.send("settled")
        self.send("reversed")
        self.service.checkpoint(self.who)
        with self.engine.begin() as conn:
            conn.execute(text("DELETE FROM events WHERE seq = 2"))
            conn.execute(text("DELETE FROM log_entries WHERE position = 1"))
            conn.execute(text("DELETE FROM checkpoints"))
        with self.assertRaises(Problem) as caught:
            self.service.checkpoint(self.who)
        self.assertEqual(caught.exception.status, 502)
        self.assertEqual(len(self.witness_log()["leaves"]), 2)

    def test_hidden_conflict_is_detected(self):
        self.send("settled")
        with self.assertRaises(Problem):
            self.send("settled", amount=5)
        self.service.checkpoint(self.who)
        honest = self.service.export(self.who, self.operation)
        log, trust = self.witness_log(), self.own_trust()
        self.assertEqual(verify_bundle(honest, trust, log)["status"], "conflicting")
        forged = self.forge(honest)
        self.assertEqual(verify_bundle(forged, trust)["status"], "confirmed")
        with self.assertRaisesRegex(EvidenceError, "hidden"):
            verify_bundle(forged, trust, log)
        with self.engine.begin() as conn:
            conn.execute(text("DELETE FROM quarantine"))
        self.assertTrue(self.service.get_operation(self.who, self.operation)["outcome"]["tampered"])

    def test_documented_gaps(self):
        """These PASS verification. They are limits, not protections."""
        self.send("settled")
        self.service.checkpoint(self.who)
        stale = self.witness_log()
        self.send("reversed")  # never checkpointed
        honest = self.service.export(self.who, self.operation)
        forged = self.forge(honest, honest["records"][:1])
        self.assertEqual(verify_bundle(forged, self.own_trust(), stale)["status"], "confirmed")


if __name__ == "__main__":
    unittest.main()
