"""Synthetic demonstration against a running server. All data is made up.

python -m scripts.demo http://127.0.0.1:8000 [output-dir]
"""

import json
import secrets
import sys
import uuid
from pathlib import Path

import httpx

from experiments.settlement_evidence.core import ProviderSimulator

SCENARIOS = {  # name: list of (source, claim, amount)
    "corroborated": [("psp", "settled", 5000), ("bank", "settled", 5000)],
    "accepted-unconfirmed": [("psp", "submitted", 5000)],
    "duplicate": [("bank", "settled", 5000), ("bank", "settled", 5000)],
    "missing-event": [],
    "contradiction": [("psp", "failed", 5000), ("bank", "settled", 5000)],
    "reversed": [("bank", "settled", 5000), ("bank", "reversed", 5000)],
}


def signed(sim, connector_id, reference, claim, amount):
    sim.key_id = connector_id
    return sim.sign_event({
        "schema_version": 1, "provider_id": sim.provider_id,
        "provider_event_id": f"{reference}-{claim}", "payment_reference": reference,
        "event_type": f"payment.{claim}", "amount_minor": amount, "currency": "INR",
        "occurred_at": "2026-12-27T00:00:00Z", "source_sequence": 1, "transaction_reference": None})


def run(client, out: Path | None = None) -> dict:
    password, email = secrets.token_urlsafe(18), f"demo-{uuid.uuid4().hex[:8]}@example.test"

    def call(method, url, **kwargs):
        response = client.request(method, url, **kwargs)
        response.raise_for_status()
        return response.json()

    call("POST", "/v1/organisations", json={"organisation": "SYNTHETIC Demo", "email": email,
                                             "password": password})
    token = call("POST", "/v1/login", json={"email": email, "password": password})["token"]
    auth = {"Authorization": f"Bearer {token}"}
    sources = {}
    for name, role in (("psp", "provider"), ("bank", "bank")):
        sim = ProviderSimulator.create(f"synthetic-{name}")
        connector = call("POST", "/v1/connectors", headers=auth, json={
            "name": sim.provider_id, "role": role, "operator": name,
            "public_key": sim.public_key_bytes.hex()})["id"]
        sources[name] = (sim, connector)
    results = {}
    for name, events in SCENARIOS.items():
        reference = f"SYNTHETIC-{name}-{uuid.uuid4().hex[:6]}"
        operation = call("POST", "/v1/operations", headers={**auth, "Idempotency-Key": reference},
                         json={"reference": reference, "amount_minor": 5000, "currency": "INR"})["id"]
        for source, claim, amount in events:
            sim, connector = sources[source]
            call("POST", f"/v1/webhooks/{connector}", json=signed(sim, connector, reference, claim, amount))
        results[name] = call("GET", f"/v1/operations/{operation}", headers=auth)["outcome"]["status"]
        if name == "corroborated" and out:
            out.mkdir(parents=True, exist_ok=True)
            bundle = call("POST", f"/v1/operations/{operation}/export", headers=auth)
            (out / "bundle.json").write_text(json.dumps(bundle))
            (out / "trust.json").write_text(json.dumps(call("GET", "/v1/trust", headers=auth)))
            bundle["operation"]["amount_minor"] = 1
            (out / "tampered.json").write_text(json.dumps(bundle))
    sim, connector = sources["bank"]
    forged = signed(sim, connector, "SYNTHETIC-forged", "settled", 5000)
    forged["payload"]["amount_minor"] = 9
    results["forged"] = client.post(f"/v1/webhooks/{connector}", json=forged).status_code
    print(f"SYNTHETIC demo login: {email} / {password}")
    return results


if __name__ == "__main__":
    with httpx.Client(base_url=sys.argv[1], timeout=10) as http:
        print(json.dumps(run(http, Path(sys.argv[2] if len(sys.argv) > 2 else "demo-output")), indent=2))
