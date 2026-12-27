"""Merkle checkpoints over an organisation's append-only event log (RFC 6962 hashing).

A leaf is (operation tag, record hash): no payment data. A witness that keeps the
leaves can show offline that a bundle left out an event it had already seen.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from experiments.settlement_evidence.core import EvidenceError, canonical_json

CHECKPOINT_DOMAIN = b"SHADOWCHAIN:CHECKPOINT:V1\x00"
WITNESS_DOMAIN = b"SHADOWCHAIN:WITNESS:V1\x00"


def public_hex(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def sign(key: Ed25519PrivateKey, domain: bytes, body: dict) -> dict:
    return {**body, "signature": base64.b64encode(key.sign(domain + canonical_json(body))).decode()}


def check_signature(signed: dict, domain: bytes, trusted: set[str], field: str) -> None:
    try:
        public = signed[field]
        if public not in trusted:
            raise EvidenceError("signer is not trusted")
        body = {k: v for k, v in signed.items() if k != "signature"}
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public)).verify(
            base64.b64decode(signed["signature"], validate=True), domain + canonical_json(body))
    except (InvalidSignature, KeyError, TypeError, ValueError, binascii.Error) as exc:
        raise EvidenceError("invalid signature") from exc


def tag(org_id: str, reference: str) -> str:
    return hashlib.sha256(canonical_json([org_id, reference])).hexdigest()


def conflict_tag(org_id: str, reference: str) -> str:
    return hashlib.sha256(canonical_json(["conflict", org_id, reference])).hexdigest()


def leaf(entry: dict[str, str]) -> bytes:
    return hashlib.sha256(b"\x00" + canonical_json([entry["tag"], entry["record_hash"]])).digest()


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(n: int) -> int:
    return 1 << ((n - 1).bit_length() - 1)


def root(leaves: list[bytes]) -> bytes:
    if not leaves:
        return hashlib.sha256().digest()
    if len(leaves) == 1:
        return leaves[0]
    k = _split(len(leaves))
    return _node(root(leaves[:k]), root(leaves[k:]))


def inclusion_proof(leaves: list[bytes], index: int) -> list[str]:
    if len(leaves) <= 1:
        return []
    k = _split(len(leaves))
    if index < k:
        return inclusion_proof(leaves[:k], index) + [root(leaves[k:]).hex()]
    return inclusion_proof(leaves[k:], index - k) + [root(leaves[:k]).hex()]


def root_from_proof(leaf_hash: bytes, index: int, size: int, proof: list[str]) -> bytes:
    if type(index) is not int or type(size) is not int or not 0 <= index < size:
        raise EvidenceError("invalid proof position")
    if size == 1:
        if proof:
            raise EvidenceError("invalid proof length")
        return leaf_hash
    if not proof:
        raise EvidenceError("invalid proof length")
    k, sibling = _split(size), bytes.fromhex(proof[-1])
    if index < k:
        return _node(root_from_proof(leaf_hash, index, k, proof[:-1]), sibling)
    return _node(sibling, root_from_proof(leaf_hash, index - k, size - k, proof[:-1]))
