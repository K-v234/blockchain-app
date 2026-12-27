"""Synthetic supplier-payout demonstration. Every party and payment here is made up.

    python -m scripts.demo http://127.0.0.1:8000 [output-dir]

Needs ALLOW_SIGNUP=1. The script plays the payment provider, the bank and the
customer's own witness.
"""

import hashlib
import hmac
import json
import secrets
import sys
import time
import uuid
from pathlib import Path

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from experiments.settlement_evidence.core import ProviderSimulator
from shadowchain.checkpoints import public_hex
from shadowchain.witness import Witness

AMOUNT = 250000  # minor units
PSP_STATES = ["AUTHORIZED", "QUEUED", "ACKNOWLEDGED", "PAID_OUT"]


class Demo:
    def __init__(self, client):
        self.client = client
        password, email = secrets.token_urlsafe(18), f"demo-{uuid.uuid4().hex[:8]}@example.test"
        self.login = (email, password)
        self.call("POST", "/v1/organisations", json={"organisation": "SYNTHETIC Acme Payouts",
                                                      "email": email, "password": password})
        token = self.call("POST", "/v1/login", json={"email": email, "password": password})["token"]
        self.auth = {"Authorization": f"Bearer {token}"}
        self.call("POST", "/v1/policy", json={"settlement_sla_seconds": 0})  # overdue at once, for the demo
        psp = self.call("POST", "/v1/connectors", json={
            "name": "synthetic-psp", "role": "provider", "operator": "psp-co",
            "authentication": "hmac", "adapter": "synthetic-psp"})
        self.psp, self.psp_secret = psp["id"], bytes.fromhex(psp["webhook_secret"])
        self.bank = ProviderSimulator.create("synthetic-bank")
        self.bank.key_id = self.call("POST", "/v1/connectors", json={
            "name": self.bank.provider_id, "role": "bank", "operator": "bank-co",
            "public_key": self.bank.public_key_bytes.hex()})["id"]

    def call(self, method, url, headers=None, **kwargs):
        response = self.client.request(method, url, headers={**getattr(self, "auth", {}), **(headers or {})},
                                       **kwargs)
        response.raise_for_status()
        return response.json()

    def payout(self, name):
        reference = f"SYNTHETIC-{name}-{uuid.uuid4().hex[:6]}"
        operation = self.call("POST", "/v1/operations", headers={"Idempotency-Key": reference}, json={
            "reference": reference, "amount_minor": AMOUNT, "currency": "INR"})["id"]
        return reference, operation

    def provider(self, reference, state, secret=None):
        """A provider webhook in the provider's own format, HMAC signed. Returns the HTTP status."""
        body = json.dumps({"id": f"{reference}-{state}", "merchant_ref": reference, "state": state,
                           "value": {"minor": AMOUNT, "ccy": "INR"}, "time": "2026-12-27T00:00:00Z"}).encode()
        stamp = str(int(time.time()))
        mac = hmac.new(secret or self.psp_secret, stamp.encode() + b"." + body, hashlib.sha256).hexdigest()
        return self.client.post(f"/v1/hooks/{self.psp}", content=body,
                                headers={"X-Timestamp": stamp, "X-Signature": mac}).status_code

    def bank_says(self, reference, claim):
        receipt = self.bank.sign_event({
            "schema_version": 1, "provider_id": self.bank.provider_id,
            "provider_event_id": f"{reference}-{claim}", "payment_reference": reference,
            "event_type": f"payment.{claim}", "amount_minor": AMOUNT, "currency": "INR",
            "occurred_at": "2026-12-27T00:05:00Z", "source_sequence": 1, "transaction_reference": None})
        return self.client.post(f"/v1/webhooks/{self.bank.key_id}", json=receipt).status_code

    def status(self, operation):
        return self.call("GET", f"/v1/operations/{operation}")["outcome"]["status"]


def run(client, out: Path, quiet=False) -> dict:
    demo, results = Demo(client), {}
    say = (lambda *a: None) if quiet else print

    reference, payout = demo.payout("supplier-payout")
    for state in PSP_STATES:
        demo.provider(reference, state)
    results["provider_says_paid"] = demo.status(payout)
    say(f"Provider says PAID_OUT. ShadowChain: {results['provider_says_paid']} (no bank record yet)")
    demo.bank_says(reference, "settled")
    results["delayed_bank_record"] = demo.status(payout)
    say(f"Delayed bank record arrives: {results['delayed_bank_record']}")

    before = len(demo.call("GET", f"/v1/operations/{payout}")["records"])
    demo.provider(reference, "PAID_OUT")
    results["duplicate_added"] = len(demo.call("GET", f"/v1/operations/{payout}")["records"]) - before

    ref, op = demo.payout("timeout")
    demo.provider(ref, "QUEUED")
    results["provider_timeout"] = demo.status(op)
    _, op = demo.payout("no-evidence")
    results["missing_evidence"] = demo.status(op)
    ref, op = demo.payout("conflict")
    demo.provider(ref, "DECLINED")
    demo.bank_says(ref, "settled")
    results["conflicting"] = demo.status(op)
    ref, op = demo.payout("returned")
    demo.bank_says(ref, "settled")
    demo.bank_says(ref, "reversed")
    results["reversal"] = demo.status(op)
    ref, op = demo.payout("forged")
    results["forged_webhook"] = demo.provider(ref, "PAID_OUT", secret=b"x" * 32)
    results["after_forgery"] = demo.status(op)

    open_items = demo.call("GET", "/v1/exceptions?state=open")
    results["exceptions"] = sorted(x["classification"] for x in open_items)
    worst = next(x for x in open_items if x["classification"] == "conflicting_evidence")
    demo.call("POST", f"/v1/exceptions/{worst['id']}", json={"state": "investigating",
                                                              "note": "SYNTHETIC: asking the bank"})

    out.mkdir(parents=True, exist_ok=True)
    demo.call("POST", "/v1/checkpoints")
    # The customer's own witness: its key and copy of the log never touch the server.
    trust = demo.call("GET", "/v1/trust")
    witness_key = Ed25519PrivateKey.generate()
    witness = Witness(out / "witness", witness_key, set(trust["assembler_keys"]))
    log = demo.call("GET", "/v1/log")
    latest = demo.call("GET", "/v1/checkpoints")[0]["checkpoint"]
    witness.submit(latest, log["leaves"])
    trust["witness_keys"] = [public_hex(witness_key)]
    bundle = demo.call("POST", f"/v1/operations/{payout}/export")
    for name, data in (("bundle.json", bundle), ("trust.json", trust),
                       ("witness-log.json", witness.state(log["org_id"]))):
        (out / name).write_text(json.dumps(data))
    bundle["outcome"]["status"] = "failed"
    (out / "tampered.json").write_text(json.dumps(bundle))
    say(f"SYNTHETIC demo login: {demo.login[0]} / {demo.login[1]}")
    return results


if __name__ == "__main__":
    with httpx.Client(base_url=sys.argv[1], timeout=30) as http:
        print(json.dumps(run(http, Path(sys.argv[2] if len(sys.argv) > 2 else "demo-output")), indent=2))
