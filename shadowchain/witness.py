"""Witness: keeps its own copy of log leaves and countersigns only append-only growth.

It gives independence ONLY if a different party runs it, on different
infrastructure, with its own key. Run:
    WITNESS_KEY=<64 hex> WITNESS_DIR=./witness uvicorn --factory shadowchain.witness:from_env --port 8100
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Body, FastAPI, HTTPException

from experiments.settlement_evidence.core import EvidenceError

from .checkpoints import (CHECKPOINT_DOMAIN, WITNESS_DOMAIN, check_signature, leaf, public_hex,
                          root, sign)


class Witness:
    def __init__(self, directory: str | Path, key: Ed25519PrivateKey, operator_keys: set[str]):
        self.dir, self.key, self.operator_keys = Path(directory), key, set(operator_keys)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()

    def state(self, org_id: str) -> dict:
        if not re.fullmatch(r"[0-9a-f]{32}", org_id):
            raise EvidenceError("invalid log id")
        path = self.dir / f"{org_id}.json"
        return json.loads(path.read_text()) if path.exists() else {"leaves": [], "attestations": []}

    def submit(self, checkpoint: dict, new_leaves: list[dict]) -> dict:
        check_signature(checkpoint, CHECKPOINT_DOMAIN, self.operator_keys, "public_key")
        with self.lock:
            state = self.state(checkpoint["org_id"])
            leaves = state["leaves"] + [{"tag": x["tag"], "record_hash": x["record_hash"]} for x in new_leaves]
            if checkpoint["size"] != len(leaves) or checkpoint["root"] != root([leaf(x) for x in leaves]).hex():
                raise EvidenceError("checkpoint does not extend the witnessed log")
            attestation = sign(self.key, WITNESS_DOMAIN, {
                "org_id": checkpoint["org_id"], "size": checkpoint["size"], "root": checkpoint["root"],
                "witnessed_at": int(time.time()), "witness_key": public_hex(self.key)})
            state = {"leaves": leaves, "attestations": state["attestations"] + [attestation]}
            temp = self.dir / f"{checkpoint['org_id']}.tmp"
            temp.write_text(json.dumps(state))
            temp.replace(self.dir / f"{checkpoint['org_id']}.json")
        return attestation


class HttpWitness:
    """Client for a witness at an operator-configured URL."""

    def __init__(self, url: str):
        import httpx
        self.client = httpx.Client(base_url=url, timeout=10, follow_redirects=False)

    def _call(self, method: str, url: str, **kwargs):
        try:
            response = self.client.request(method, url, **kwargs)
            response.raise_for_status()
            return response.json()
        except Exception as exc:
            raise EvidenceError("witness unavailable or refused the checkpoint") from exc

    def state(self, org_id):
        return self._call("GET", f"/logs/{org_id}")

    def submit(self, checkpoint, new_leaves):
        return self._call("POST", "/checkpoints", json={"checkpoint": checkpoint, "leaves": new_leaves})


def create_app(witness: Witness) -> FastAPI:
    app = FastAPI(title="ShadowChain witness")

    @app.get("/logs/{org_id}")
    def log(org_id: str):
        try:
            return witness.state(org_id)
        except EvidenceError as exc:
            raise HTTPException(400, str(exc))

    @app.post("/checkpoints")
    def submit(data: dict = Body(...)):
        try:
            return witness.submit(data["checkpoint"], data["leaves"])
        except (EvidenceError, KeyError, TypeError) as exc:
            raise HTTPException(409, str(exc))

    return app


def from_env() -> FastAPI:
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(os.environ["WITNESS_KEY"]))
    operators = os.environ["WITNESS_OPERATOR_KEYS"].split(",")
    return create_app(Witness(os.environ.get("WITNESS_DIR", "witness"), key, set(operators)))
